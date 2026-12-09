//! `shield health`: liveness probe for container health checks (no curl in
//! the image). `GET <base>/healthz`; exit 0 on 200, 1 otherwise.
//!
//! mTLS: when the API listener requires client certificates
//! (`tls.client_ca` with `client_auth: required`) the probe has none to
//! present, so the HTTP request cannot succeed. For a loopback target the
//! probe then counts the listener as alive when the TLS handshake got as
//! far as the server's certificate request and the server proved its key
//! (its handshake signature verified): that work is done by the same
//! runtime that serves requests, so a hung or dead process fails it. An
//! HTTP answer other than 2xx is always unhealthy. `--client-cert` /
//! `--client-key` present a certificate instead (full `/healthz` check).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::ResolvesClientCert;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use shield_config::Config;

use crate::init::{host_is_loopback, http_client, split_host_port};

/// Fallback when neither `--url` nor a loadable config is available.
const DEFAULT_BASE: &str = "http://127.0.0.1:8443";

#[derive(Debug, clap::Args)]
pub struct HealthArgs {
    /// Base URL of the running Shield (default: derived from the config,
    /// else http://127.0.0.1:8443).
    #[arg(long)]
    pub url: Option<String>,
    /// Request timeout in seconds.
    #[arg(long, default_value_t = 3)]
    pub timeout: u64,
    /// Client certificate (PEM) to present when the listener requires
    /// mTLS; with --client-key.
    #[arg(long, requires = "client_key")]
    pub client_cert: Option<PathBuf>,
    /// Private key (PEM) of --client-cert.
    #[arg(long, requires = "client_cert")]
    pub client_key: Option<PathBuf>,
}

/// The probe URL: `--url` (a full `/healthz` URL or a base), else the
/// config's API listener.
pub fn probe_url(url: Option<&str>, cfg: Option<&Config>) -> String {
    let base = match (url, cfg) {
        (Some(u), _) => u.trim_end_matches('/').to_string(),
        (None, Some(c)) => crate::doctor::api_base_url(c),
        (None, None) => DEFAULT_BASE.to_string(),
    };
    if base.ends_with(shield_proxy::HEALTH_PATH) {
        base
    } else {
        format!("{base}{}", shield_proxy::HEALTH_PATH)
    }
}

/// Returns the process exit code.
pub fn run(args: HealthArgs, config: Option<&Path>) -> i32 {
    let cfg = if args.url.is_none() {
        Config::load(crate::setup::resolve_config_path(config)).ok()
    } else {
        None
    };
    let url = probe_url(args.url.as_deref(), cfg.as_ref());
    let identity = match (&args.client_cert, &args.client_key) {
        (Some(c), Some(k)) => Some((c.as_path(), k.as_path())),
        _ => None,
    };
    match check_with(&url, Duration::from_secs(args.timeout.max(1)), identity) {
        Ok(Alive::Http) => 0,
        Ok(Alive::ClientCertRequired) => {
            eprintln!(
                "healthy: {url}: TLS listener alive (it requires a client certificate; pass \
                 --client-cert/--client-key for a full check)"
            );
            0
        }
        Err(e) => {
            eprintln!("unhealthy: {url}: {e}");
            1
        }
    }
}

/// How the probe decided the listener is alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alive {
    /// `/healthz` answered 2xx.
    Http,
    /// mTLS required and no certificate presented: the handshake reached
    /// the server's certificate request and its signature verified.
    ClientCertRequired,
}

/// GETs `url`, presenting the client certificate `identity` (`(cert,
/// key)` PEM files) if given. Loopback targets accept any server
/// certificate (a liveness probe sends nothing secret and the serving
/// certificate rarely names 127.0.0.1).
pub fn check_with(
    url: &str,
    timeout: Duration,
    identity: Option<(&Path, &Path)>,
) -> anyhow::Result<Alive> {
    let loopback = split_host_port(url).is_some_and(|(h, _)| host_is_loopback(&h));
    let https = url.starts_with("https://");
    let trace = Arc::new(HandshakeTrace::default());
    let client = match (https && loopback, identity) {
        (true, _) => loopback_tls_client(timeout, identity, &trace)?,
        (false, None) => http_client(timeout, false)?,
        (false, Some((cert, key))) => {
            let mut pem = std::fs::read(cert)?;
            pem.extend_from_slice(b"\n");
            pem.extend_from_slice(&std::fs::read(key)?);
            shield_proxy::tls::http_client_builder()
                .timeout(timeout)
                .connect_timeout(timeout)
                .identity(reqwest::Identity::from_pem(&pem)?)
                .no_proxy()
                .build()?
        }
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        match client.get(url).send().await {
            Ok(resp) => {
                anyhow::ensure!(resp.status().is_success(), "HTTP {}", resp.status());
                Ok(Alive::Http)
            }
            // Transport failure after the server demanded a client
            // certificate we do not have, and proved its key.
            Err(_) if identity.is_none() && trace.cert_required_by_live_server() => {
                Ok(Alive::ClientCertRequired)
            }
            Err(e) => Err(e.into()),
        }
    })
}

/// What the TLS handshake of a loopback probe got to.
#[derive(Debug, Default)]
struct HandshakeTrace {
    /// The server sent a CertificateRequest.
    cert_requested: AtomicBool,
    /// The server's handshake signature verified against its certificate.
    server_signed: AtomicBool,
}

impl HandshakeTrace {
    fn cert_required_by_live_server(&self) -> bool {
        self.cert_requested.load(Ordering::Relaxed) && self.server_signed.load(Ordering::Relaxed)
    }
}

/// rustls client for loopback targets: any server certificate is accepted
/// (as `danger_accept_invalid_certs`), but its handshake signature is
/// verified and recorded; without an identity, client certificate requests
/// are recorded and answered with no certificate.
fn loopback_tls_client(
    timeout: Duration,
    identity: Option<(&Path, &Path)>,
    trace: &Arc<HandshakeTrace>,
) -> anyhow::Result<reqwest::Client> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServerCert {
            provider,
            trace: trace.clone(),
        }));
    let config = match identity {
        Some((cert, key)) => {
            let certs = CertificateDer::pem_file_iter(cert)
                .and_then(|it| it.collect::<Result<Vec<_>, _>>())
                .map_err(|e| anyhow::anyhow!("--client-cert {}: {e}", cert.display()))?;
            let key = PrivateKeyDer::from_pem_file(key)
                .map_err(|e| anyhow::anyhow!("--client-key {}: {e}", key.display()))?;
            builder.with_client_auth_cert(certs, key)?
        }
        None => builder.with_client_cert_resolver(Arc::new(NoClientCert(trace.clone()))),
    };
    Ok(shield_proxy::tls::http_client_builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .use_preconfigured_tls(config)
        .no_proxy()
        .build()?)
}

#[derive(Debug)]
struct AnyServerCert {
    provider: Arc<CryptoProvider>,
    trace: Arc<HandshakeTrace>,
}

impl AnyServerCert {
    fn signed(
        &self,
        r: Result<HandshakeSignatureValid, rustls::Error>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if r.is_ok() {
            self.trace.server_signed.store(true, Ordering::Relaxed);
        }
        r
    }
}

impl ServerCertVerifier for AnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signed(rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signed(rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Records a client certificate request and answers it with none.
#[derive(Debug)]
struct NoClientCert(Arc<HandshakeTrace>);

impl ResolvesClientCert for NoClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.0.cert_requested.store(true, Ordering::Relaxed);
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(probe_url(None, None), "http://127.0.0.1:8443/healthz");
        assert_eq!(
            probe_url(Some("https://shield:9443/"), None),
            "https://shield:9443/healthz"
        );
        assert_eq!(
            probe_url(Some("http://h:1/healthz"), None),
            "http://h:1/healthz"
        );
        let cfg = Config::from_yaml_str_with(
            "listen: { api: '0.0.0.0:7000' }\nupstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n",
            |_| None,
        )
        .unwrap();
        assert_eq!(probe_url(None, Some(&cfg)), "http://127.0.0.1:7000/healthz");
    }

    #[test]
    fn probes_a_live_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for status in ["200 OK", "503 Service Unavailable"] {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\ncontent-length: 3\r\nconnection: close\r\n\r\nok\n"
                );
            }
        });
        let url = probe_url(Some(&format!("http://{addr}")), None);
        assert_eq!(
            check_with(&url, Duration::from_secs(2), None).unwrap(),
            Alive::Http
        );
        assert!(check_with(&url, Duration::from_secs(2), None).is_err());
        server.join().unwrap();
        // Nothing listening any more.
        assert!(check_with(&url, Duration::from_millis(500), None).is_err());
    }
}
