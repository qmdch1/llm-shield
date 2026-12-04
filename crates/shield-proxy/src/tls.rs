//! Optional TLS termination (rustls, ring provider) with optional client
//! certificate verification (mTLS, D2).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;
use shield_config::{ClientAuthMode, TlsConfig, TlsVersion};
use tokio_rustls::TlsAcceptor;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read certificate {0}: {1}")]
    Cert(String, String),
    #[error("cannot read private key {0}: {1}")]
    Key(String, String),
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("cannot load client CA bundle {0}: {1}")]
    ClientCa(String, String),
}

/// Builds a TLS acceptor, or `None` if TLS is disabled / not configured.
pub fn acceptor(cfg: Option<&TlsConfig>) -> Result<Option<TlsAcceptor>, TlsError> {
    let Some(cfg) = cfg.filter(|c| c.enabled) else {
        return Ok(None);
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cfg.cert)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .map_err(|e| TlsError::Cert(cfg.cert.display().to_string(), e.to_string()))?;
    let key = PrivateKeyDer::from_pem_file(&cfg.key)
        .map_err(|e| TlsError::Key(cfg.key.display().to_string(), e.to_string()))?;

    let versions: &[&rustls::SupportedProtocolVersion] = match cfg.min_version {
        TlsVersion::V1_2 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        TlsVersion::V1_3 => &[&rustls::version::TLS13],
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)?;
    let builder = match &cfg.client_ca {
        None => builder.with_no_client_auth(),
        Some(path) => {
            let ca_err = |e: String| TlsError::ClientCa(path.display().to_string(), e);
            let mut roots = RootCertStore::empty();
            for c in CertificateDer::pem_file_iter(path).map_err(|e| ca_err(e.to_string()))? {
                roots
                    .add(c.map_err(|e| ca_err(e.to_string()))?)
                    .map_err(|e| ca_err(e.to_string()))?;
            }
            if roots.is_empty() {
                return Err(ca_err("no certificates".into()));
            }
            let mut v = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            if cfg.client_auth == ClientAuthMode::Optional {
                v = v.allow_unauthenticated();
            }
            let verifier = v.build().map_err(|e| ca_err(e.to_string()))?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let mut server = builder.with_single_cert(certs, key)?;
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some(TlsAcceptor::from(Arc::new(server))))
}

/// Serves `router` on `listener` over TLS (the admin listener, D83) until
/// `shutdown` resolves, then lets in-flight connections finish (up to 30s).
///
/// Handshakes are bounded by `handshake_timeout`, like on the API
/// listener. When `allowed_identities` is `Some` (client certificates are
/// verified, `client_ca` set), a request on a connection whose verified
/// certificate has no identity in the list (any identity when the list is
/// empty) gets 403 before it reaches the router; connections without a
/// certificate (`client_auth: optional`) continue, the bearer token
/// still applies.
pub async fn serve_router_tls(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    acceptor: TlsAcceptor,
    allowed_identities: Option<Vec<String>>,
    handshake_timeout: Duration,
    shutdown: impl Future<Output = ()> + Send,
) {
    use crate::mtls::ClientCert;
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::server::conn::auto;
    use hyper_util::server::graceful::GracefulShutdown;
    use tower::ServiceExt;

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(handshake_timeout);
    let graceful = GracefulShutdown::new();
    let allowed = Arc::new(allowed_identities);
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            res = listener.accept() => match res {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "admin accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let _ = stream.set_nodelay(true);
        let (builder, router, acceptor, allowed) = (
            builder.clone(),
            router.clone(),
            acceptor.clone(),
            allowed.clone(),
        );
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let tls_stream =
                match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::debug!(%peer, error = %e, "admin TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%peer, "admin TLS handshake timed out");
                        return;
                    }
                };
            let cert_ok = match (&*allowed, tls_stream.get_ref().1.peer_certificates()) {
                (Some(list), Some(certs)) => certs
                    .first()
                    .and_then(|der| ClientCert::from_der(der))
                    .is_some_and(|c| c.allowed_identity(list).is_some()),
                _ => true,
            };
            let svc =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let router = router.clone();
                    async move {
                        if !cert_ok {
                            tracing::warn!(%peer, "admin client certificate identity not allowed");
                            return Ok(forbidden_cert());
                        }
                        router.oneshot(req.map(axum::body::Body::new)).await
                    }
                });
            let conn = builder.serve_connection(TokioIo::new(tls_stream), svc);
            if let Err(e) = watcher.watch(conn.into_owned()).await {
                tracing::debug!(%peer, error = %e, "admin connection error");
            }
        });
    }
    drop(listener);
    tokio::select! {
        _ = graceful.shutdown() => {}
        _ = tokio::time::sleep(Duration::from_secs(30)) => {
            tracing::warn!("admin graceful shutdown timed out");
        }
    }
}

fn forbidden_cert() -> axum::response::Response {
    axum::response::Response::builder()
        .status(http::StatusCode::FORBIDDEN)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::CACHE_CONTROL, "no-store")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(axum::body::Body::from(
            r#"{"error":"forbidden","reason":"client_certificate_not_allowed"}"#,
        ))
        .expect("static response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
        SanType,
    };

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

    fn leaf(ca: &Ca, cn: &str, sans: Vec<SanType>) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.subject_alt_names = sans;
        let cert = p.signed_by(&key, &ca.issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn client(server_ca: &str, identity: Option<&(String, String)>) -> reqwest::Client {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(server_ca.as_bytes()) {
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
        reqwest::Client::builder()
            .use_preconfigured_tls(cfg)
            .no_proxy()
            .build()
            .unwrap()
    }

    /// Starts `serve_router_tls` with a client CA and an identity
    /// allowlist; returns the base URL, the server CA, and client certs.
    async fn start(
        client_auth: &str,
        allowed: &[&str],
    ) -> (
        String,
        String,
        (String, String),
        (String, String),
        (String, String),
        std::path::PathBuf,
    ) {
        let dir = std::env::temp_dir().join(format!("shield-admin-tls-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let client_ca = ca("Client CA");
        let server_ca = ca("Server CA");
        let other = ca("Untrusted CA");
        let (srv_cert, srv_key) = leaf(
            &server_ca,
            "shield",
            vec![SanType::IpAddress("127.0.0.1".parse().unwrap())],
        );
        let san = |s: &str| SanType::DnsName(s.try_into().unwrap());
        let alice = leaf(&client_ca, "alice", vec![san("alice.example")]);
        let bob = leaf(&client_ca, "bob", vec![san("bob.example")]);
        let mallory = leaf(&other, "alice", vec![san("alice.example")]);
        std::fs::write(dir.join("s.pem"), format!("{srv_cert}{}", server_ca.pem)).unwrap();
        std::fs::write(dir.join("s.key"), srv_key).unwrap();
        std::fs::write(dir.join("ca.pem"), &client_ca.pem).unwrap();
        let cfg: TlsConfig = serde_json::from_value(serde_json::json!({
            "cert": dir.join("s.pem"), "key": dir.join("s.key"),
            "client_ca": dir.join("ca.pem"), "client_auth": client_auth,
            "client_allowed_identities": allowed,
        }))
        .unwrap();
        let acc = acceptor(Some(&cfg)).unwrap().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = axum::Router::new().route("/ping", axum::routing::get(|| async { "pong" }));
        let allow = Some(cfg.client_allowed_identities.clone());
        tokio::spawn(serve_router_tls(
            listener,
            router,
            acc,
            allow,
            Duration::from_secs(5),
            std::future::pending(),
        ));
        (
            format!("https://{addr}"),
            server_ca.pem,
            alice,
            bob,
            mallory,
            dir,
        )
    }

    async fn get(url: &str, c: &reqwest::Client) -> Result<(u16, String), reqwest::Error> {
        let r = c.get(format!("{url}/ping")).send().await?;
        Ok((r.status().as_u16(), r.text().await?))
    }

    #[tokio::test]
    async fn admin_tls_with_mtls_enforces_identity_allowlist() {
        let (url, sca, alice, bob, mallory, dir) = start("required", &["alice.example"]).await;
        // Allowed identity.
        assert_eq!(
            get(&url, &client(&sca, Some(&alice))).await.unwrap(),
            (200, "pong".into())
        );
        // Chains to the CA but identity not allowed: 403, not routed.
        let (st, body) = get(&url, &client(&sca, Some(&bob))).await.unwrap();
        assert_eq!(st, 403);
        assert!(body.contains("client_certificate_not_allowed"), "{body}");
        // No certificate / untrusted CA: handshake fails.
        assert!(get(&url, &client(&sca, None)).await.is_err());
        assert!(get(&url, &client(&sca, Some(&mallory))).await.is_err());
        // Plain HTTP on the TLS port gets nothing.
        let plain = reqwest::Client::builder().no_proxy().build().unwrap();
        assert!(get(&url.replace("https", "http"), &plain).await.is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn admin_tls_optional_client_auth_accepts_anonymous() {
        let (url, sca, _alice, bob, _m, dir) = start("optional", &["alice.example"]).await;
        assert_eq!(get(&url, &client(&sca, None)).await.unwrap().0, 200);
        assert_eq!(get(&url, &client(&sca, Some(&bob))).await.unwrap().0, 403);
        let _ = std::fs::remove_dir_all(dir);
    }
}
