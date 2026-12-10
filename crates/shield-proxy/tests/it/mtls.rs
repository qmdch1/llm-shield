//! D2: mTLS client certificate verification and identity mapping.
use crate::common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::*;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use shield_config::Config;
use shield_core::{Detector, DetectorError, Finding, InspectCtx, Registry, Stage};
use tokio::net::TcpListener;

/// Records `ctx.source.user_id` of every inspected request.
#[derive(Default)]
struct UserCapture(Mutex<Vec<Option<String>>>);

#[async_trait]
impl Detector for UserCapture {
    fn id(&self) -> &'static str {
        "test.user_capture"
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt]
    }
    async fn inspect(&self, ctx: &InspectCtx, _text: &str) -> Result<Vec<Finding>, DetectorError> {
        self.0.lock().unwrap().push(ctx.source.user_id.clone());
        Ok(Vec::new())
    }
}

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
}

fn ca(name: &str) -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(DnType::CommonName, name);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = p.self_signed(&key).unwrap();
    Ca {
        pem: cert.pem(),
        issuer: Issuer::new(p, key),
    }
}

/// (cert PEM, key PEM)
fn leaf(ca: &Ca, cn: &str, sans: Vec<SanType>) -> (String, String) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.subject_alt_names = sans;
    let cert = p.signed_by(&key, &ca.issuer).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn email(s: &str) -> SanType {
    SanType::Rfc822Name(s.try_into().unwrap())
}
fn dns(s: &str) -> SanType {
    SanType::DnsName(s.try_into().unwrap())
}

struct Pki {
    dir: PathBuf,
    ca_pem: String,
    alice: (String, String),
    bob: (String, String),
    mallory: (String, String),
}

fn pki() -> Pki {
    let dir = std::env::temp_dir().join(format!("shield-mtls-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let root = ca("Test Client CA");
    let server_ca = ca("Test Server CA");
    let (srv_cert, srv_key) = leaf(
        &server_ca,
        "shield",
        vec![SanType::IpAddress("127.0.0.1".parse().unwrap())],
    );
    std::fs::write(
        dir.join("server.pem"),
        format!("{srv_cert}{}", server_ca.pem),
    )
    .unwrap();
    std::fs::write(dir.join("server.key"), srv_key).unwrap();
    std::fs::write(dir.join("client-ca.pem"), &root.pem).unwrap();
    let other = ca("Untrusted CA");
    Pki {
        alice: leaf(&root, "alice-cn", vec![email("alice@corp.example")]),
        bob: leaf(&root, "bob-cn", vec![dns("bob.svc.example")]),
        mallory: leaf(&other, "alice-cn", vec![email("alice@corp.example")]),
        ca_pem: server_ca.pem,
        dir,
    }
}

async fn start_tls(pki: &Pki, tls_extra: &str) -> (String, Arc<UserCapture>) {
    let (up, _mock) = start_mock().await;
    let d = pki.dir.display();
    let yaml = format!(
        "{}tls:\n  cert: \"{d}/server.pem\"\n  key: \"{d}/server.key\"\n  client_ca: \"{d}/client-ca.pem\"\n{tls_extra}",
        base_yaml(up)
    );
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("config"));
    let acceptor = shield_proxy::tls::acceptor(config.tls.as_ref())
        .unwrap()
        .unwrap();
    let capture = Arc::new(UserCapture::default());
    let registry = Registry::new().with_detector(capture.clone());
    let state = shield_proxy::AppState::new(config, registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        shield_proxy::serve(listener, state, Some(acceptor), std::future::pending())
            .await
            .unwrap();
    });
    (format!("https://{addr}"), capture)
}

fn client(pki: &Pki, identity: Option<&(String, String)>) -> reqwest::Client {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(pki.ca_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let cfg = match identity {
        Some((cert, key)) => {
            let certs = CertificateDer::pem_slice_iter(cert.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
            b.with_client_auth_cert(certs, key).unwrap()
        }
        None => b.with_no_client_auth(),
    };
    shield_proxy::tls::http_client_builder()
        .tls_backend_preconfigured(cfg)
        .no_proxy()
        .build()
        .unwrap()
}

async fn chat(url: &str, c: &reqwest::Client) -> Result<u16, reqwest::Error> {
    c.post(format!("{url}/v1/chat/completions"))
        .bearer_auth(CLIENT_KEY)
        .json(&chat_body("hi", false))
        .send()
        .await
        .map(|r| r.status().as_u16())
}

fn cleanup(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn required_mode_verifies_and_maps_identity() {
    let pki = pki();
    let (url, users) = start_tls(
        &pki,
        "  client_allowed_identities: [\"alice@corp.example\"]\n  client_identity_as_user: true\n",
    )
    .await;

    // No certificate / untrusted CA: the handshake fails.
    assert!(chat(&url, &client(&pki, None)).await.is_err());
    assert!(chat(&url, &client(&pki, Some(&pki.mallory))).await.is_err());

    // Trusted and allowed: identity becomes the user id.
    assert_eq!(
        chat(&url, &client(&pki, Some(&pki.alice))).await.unwrap(),
        200
    );
    assert_eq!(
        users.0.lock().unwrap().last().cloned().flatten().as_deref(),
        Some("alice@corp.example")
    );

    // Trusted but not allowed: 403 before reaching detectors / upstream.
    let n = users.0.lock().unwrap().len();
    assert_eq!(
        chat(&url, &client(&pki, Some(&pki.bob))).await.unwrap(),
        403
    );
    assert_eq!(users.0.lock().unwrap().len(), n);
    cleanup(&pki.dir);
}

#[tokio::test]
async fn optional_mode_accepts_clients_without_certificates() {
    let pki = pki();
    let (url, users) = start_tls(
        &pki,
        "  client_auth: optional\n  client_identity_as_user: true\n",
    )
    .await;
    assert_eq!(chat(&url, &client(&pki, None)).await.unwrap(), 200);
    assert_eq!(users.0.lock().unwrap().last().cloned().flatten(), None);
    // Any identity is accepted without an allowlist; the first SAN wins.
    assert_eq!(
        chat(&url, &client(&pki, Some(&pki.bob))).await.unwrap(),
        200
    );
    assert_eq!(
        users.0.lock().unwrap().last().cloned().flatten().as_deref(),
        Some("bob.svc.example")
    );
    // Presented certificates must still chain to the client CA.
    assert!(chat(&url, &client(&pki, Some(&pki.mallory))).await.is_err());
    cleanup(&pki.dir);
}

#[tokio::test]
async fn identity_mapping_is_opt_in() {
    let pki = pki();
    let (url, users) = start_tls(&pki, "").await;
    assert_eq!(
        chat(&url, &client(&pki, Some(&pki.alice))).await.unwrap(),
        200
    );
    assert_eq!(users.0.lock().unwrap().last().cloned().flatten(), None);
    cleanup(&pki.dir);
}

#[test]
fn client_cert_identities_order() {
    let root = ca("CA");
    let (pem, _) = leaf(
        &root,
        "the-cn",
        vec![dns("svc.example"), email("ops@corp.example")],
    );
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let c = shield_proxy::mtls::ClientCert::from_der(&der).unwrap();
    assert_eq!(
        c.identities,
        vec!["ops@corp.example", "svc.example", "the-cn"]
    );
    assert_eq!(c.allowed_identity(&[]), Some("ops@corp.example"));
    assert_eq!(c.allowed_identity(&["the-cn".into()]), Some("the-cn"));
    assert_eq!(c.allowed_identity(&["nobody".into()]), None);
}

/// `tls.hsts_max_age_s`: `Strict-Transport-Security` on every response of
/// a TLS API listener (success, refusals, liveness), never when 0.
#[tokio::test]
async fn hsts_header_on_tls_listener_only_when_configured() {
    let pki = pki();
    let (url, _) = start_tls(
        &pki,
        "  client_auth: optional\n  hsts_max_age_s: 31536000\n",
    )
    .await;
    let c = client(&pki, None);
    let ok = c
        .post(format!("{url}/v1/chat/completions"))
        .bearer_auth(CLIENT_KEY)
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!(
        ok.headers()["strict-transport-security"],
        "max-age=31536000"
    );
    // Refusals and the liveness endpoint carry it too.
    for r in [
        c.post(format!("{url}/v1/chat/completions"))
            .json(&chat_body("hi", false))
            .send()
            .await
            .unwrap(),
        c.get(format!("{url}/nope")).send().await.unwrap(),
        c.get(format!("{url}/healthz")).send().await.unwrap(),
    ] {
        assert_eq!(
            r.headers()["strict-transport-security"],
            "max-age=31536000",
            "{}",
            r.status()
        );
    }

    // 0 (the default): no header.
    let (url, _) = start_tls(&pki, "  client_auth: optional\n").await;
    let r = c.get(format!("{url}/healthz")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("strict-transport-security").is_none());
    cleanup(&pki.dir);
}

/// The same configuration served without TLS (plain listener): never HSTS.
#[tokio::test]
async fn hsts_header_never_on_plaintext_listener() {
    let pki = pki();
    let (up, _mock) = start_mock().await;
    let d = pki.dir.display();
    let yaml = format!(
        "{}tls:\n  cert: \"{d}/server.pem\"\n  key: \"{d}/server.key\"\n  hsts_max_age_s: 600\n",
        base_yaml(up)
    );
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("config"));
    let state = shield_proxy::AppState::new(config, Registry::new()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        shield_proxy::serve(listener, state, None, std::future::pending())
            .await
            .unwrap();
    });
    let c = shield_proxy::tls::http_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let r = c
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(CLIENT_KEY)
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("strict-transport-security").is_none());
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    cleanup(&pki.dir);
}
