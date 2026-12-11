//! Everything [`crate::check`] and [`crate::start`] can fail on: the node
//! name, the secret file, the TLS files and the peer URLs. Nothing here
//! binds or connects.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::RootCertStore;
use shield_config::{ClusterConfig, ClusterTlsConfig};
use tokio_rustls::TlsAcceptor;

use crate::protocol::{valid_node_name, Secret};
use crate::ClusterError;

/// A validated peer.
#[derive(Debug, Clone)]
pub(crate) struct PeerTarget {
    pub(crate) name: String,
    /// Base URL without a trailing slash.
    pub(crate) url: String,
    pub(crate) https: bool,
}

/// Everything start-up needs besides the node name, checked.
pub(crate) struct Common {
    pub(crate) secret: Secret,
    pub(crate) acceptor: Option<TlsAcceptor>,
    pub(crate) client_tls: rustls::ClientConfig,
    pub(crate) peers: Vec<PeerTarget>,
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// This instance's name: `cluster.node`, else `notify.node`, else the
/// host name. Must be a valid name and differ from every peer's.
pub(crate) fn node_name(
    cfg: &ClusterConfig,
    notify_node: Option<&str>,
) -> Result<String, ClusterError> {
    let name = cfg
        .node
        .clone()
        .or_else(|| notify_node.map(str::to_string))
        .filter(|n| !n.is_empty())
        .or_else(host_name)
        .ok_or_else(|| {
            ClusterError::Node("no cluster.node, notify.node or host name to use".into())
        })?;
    if !valid_node_name(&name) {
        return Err(ClusterError::Node(format!(
            "{name:?} is not a valid node name (1..=64 characters of [A-Za-z0-9._-]); set \
             cluster.node"
        )));
    }
    if cfg.peers.iter().any(|p| p.name == name) {
        return Err(ClusterError::Node(format!(
            "this instance's name {name:?} is also listed in cluster.peers"
        )));
    }
    Ok(name)
}

/// The short host name, when it is a valid node name.
fn host_name() -> Option<String> {
    let names = shield_core::browser::system_hostnames();
    names
        .iter()
        .find(|n| !n.ends_with(".local"))
        .or_else(|| names.first())
        .map(|n| n.split('.').next().unwrap_or(n).to_string())
        .filter(|n| valid_node_name(n))
}

/// Reads the shared secret: the key-file permission rules of the history
/// keys (refused when writable by group / others or by another owner),
/// surrounding whitespace ignored, at least 32 bytes. The error never
/// contains the secret.
pub(crate) fn load_secret(path: &Path) -> Result<Secret, ClusterError> {
    let fail = |m: String| ClusterError::Secret(m);
    shield_history::crypto::check_key_file_permissions(path).map_err(|e| fail(e.to_string()))?;
    let bytes =
        std::fs::read(path).map_err(|e| fail(format!("cannot read {}: {e}", path.display())))?;
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    Secret::new(bytes[start..end].to_vec()).map_err(|m| fail(format!("{}: {m}", path.display())))
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(|found| found.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificate in {}", path.display()));
    }
    Ok(certs)
}

/// The listener's TLS acceptor (HTTP/1.1, no client certificates: peers
/// authenticate every message with the shared secret).
pub(crate) fn acceptor(tls: &ClusterTlsConfig) -> Result<TlsAcceptor, ClusterError> {
    let fail = |m: String| ClusterError::Tls(m);
    let certs = certificates(&tls.cert).map_err(fail)?;
    let key = PrivateKeyDer::from_pem_file(&tls.key)
        .map_err(|e| fail(format!("cannot read {}: {e}", tls.key.display())))?;
    let provider = provider();
    // Also checks that the key belongs to the certificate.
    CertifiedKey::from_der(certs.clone(), key.clone_key(), &provider).map_err(|e| {
        fail(format!(
            "{} / {}: {e}",
            tls.cert.display(),
            tls.key.display()
        ))
    })?;
    let mut server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| fail(format!("TLS setup: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            fail(format!(
                "{} / {}: {e}",
                tls.cert.display(),
                tls.key.display()
            ))
        })?;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server)))
}

/// Roots the peers' certificates are verified against: `cluster.tls.ca`,
/// else the operating system's trust store (only loaded when a peer is
/// `https://`).
fn roots(cfg: &ClusterConfig, any_https: bool) -> Result<RootCertStore, ClusterError> {
    let fail = |m: String| ClusterError::Tls(m);
    let mut roots = RootCertStore::empty();
    if let Some(ca) = cfg.tls.as_ref().and_then(|t| t.ca.as_ref()) {
        for cert in certificates(ca).map_err(fail)? {
            roots
                .add(cert)
                .map_err(|e| fail(format!("bad CA certificate in {}: {e}", ca.display())))?;
        }
        return Ok(roots);
    }
    if any_https {
        let found = rustls_native_certs::load_native_certs();
        roots.add_parsable_certificates(found.certs);
        if roots.is_empty() {
            let why = found
                .errors
                .first()
                .map(|e| format!(": {e}"))
                .unwrap_or_default();
            return Err(fail(format!(
                "the system trust store holds no usable certificate{why}; set cluster.tls.ca"
            )));
        }
    }
    Ok(roots)
}

/// The TLS configuration of the senders: the peers' certificates are
/// always verified (no switch to turn that off).
fn client_tls(roots: RootCertStore) -> Result<rustls::ClientConfig, ClusterError> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| ClusterError::Tls(format!("TLS setup: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// A loopback host (`127.0.0.0/8`, `::1`, `localhost`).
fn loopback_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn peer_target(name: &str, url: &str) -> Result<PeerTarget, ClusterError> {
    let fail = |message: String| ClusterError::Peer {
        name: name.to_string(),
        message,
    };
    let parsed = reqwest::Url::parse(url).map_err(|e| fail(format!("url {url:?}: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| fail(format!("url {url:?} has no host")))?;
    let https = match parsed.scheme() {
        "https" => true,
        "http" if loopback_host(host) => false,
        "http" => {
            return Err(fail(format!(
                "url {url:?}: http:// is only allowed for loopback; use https://"
            )))
        }
        other => return Err(fail(format!("url {url:?}: unsupported scheme {other}"))),
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        return Err(fail(format!(
            "url {url:?} must be a base URL (scheme, host, port) without path, query or \
             credentials"
        )));
    }
    Ok(PeerTarget {
        name: name.to_string(),
        url: url.trim_end_matches('/').to_string(),
        https,
    })
}

/// Checks everything start-up needs besides the node name.
pub(crate) fn plan_common(cfg: &ClusterConfig) -> Result<Common, ClusterError> {
    if cfg.peers.is_empty() {
        return Err(ClusterError::Config("cluster.peers is empty".into()));
    }
    let listen = cfg
        .listen
        .ok_or_else(|| ClusterError::Config("cluster.listen is not set".into()))?;
    if !listen.ip().is_loopback() && cfg.tls.is_none() {
        return Err(ClusterError::Config(format!(
            "cluster.listen {listen} is not loopback: cluster.tls (cert, key) is required"
        )));
    }
    if cfg.queue_size == 0 {
        return Err(ClusterError::Config(
            "cluster.queue_size must be > 0".into(),
        ));
    }
    let secret_file = cfg
        .secret_file
        .as_deref()
        .ok_or_else(|| ClusterError::Config("cluster.secret_file is not set".into()))?;
    let secret = load_secret(secret_file)?;
    let mut peers = Vec::with_capacity(cfg.peers.len());
    for p in &cfg.peers {
        if !valid_node_name(&p.name) {
            return Err(ClusterError::Peer {
                name: p.name.clone(),
                message: "not a valid node name (1..=64 characters of [A-Za-z0-9._-])".into(),
            });
        }
        if peers.iter().any(|t: &PeerTarget| t.name == p.name) {
            return Err(ClusterError::Peer {
                name: p.name.clone(),
                message: "listed twice".into(),
            });
        }
        peers.push(peer_target(&p.name, &p.url)?);
    }
    let acceptor = cfg.tls.as_ref().map(acceptor).transpose()?;
    let any_https = peers.iter().any(|p| p.https);
    let client_tls = client_tls(roots(cfg, any_https)?)?;
    Ok(Common {
        secret,
        acceptor,
        client_tls,
        peers,
    })
}

/// The HTTP client of the senders.
pub(crate) fn http_client(
    tls: rustls::ClientConfig,
    version: &str,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, ClusterError> {
    // reqwest is built without a crypto provider of its own (see the
    // workspace manifest): install ring process-wide first.
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(2)
        .user_agent(format!("shield-cluster/{version}"))
        .build()
        .map_err(|e| ClusterError::Tls(format!("HTTP client: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_urls() {
        assert!(
            peer_target("b", "https://shield-02.corp:9443")
                .unwrap()
                .https
        );
        assert_eq!(
            peer_target("b", "https://shield-02.corp:9443/")
                .unwrap()
                .url,
            "https://shield-02.corp:9443"
        );
        for ok in ["http://127.0.0.1:9", "http://[::1]:9", "http://localhost:9"] {
            assert!(!peer_target("b", ok).unwrap().https, "{ok}");
        }
        for bad in [
            "http://10.0.0.2:9443",
            "http://localhost.evil.example:9443",
            "ftp://a:1",
            "https://a:1/path",
            "https://u:p@a:1",
            "https://a:1/?q",
            "not a url",
        ] {
            assert!(peer_target("b", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn secret_files_follow_the_key_file_rules() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cluster.key");
        std::fs::write(&p, format!("  {}\n", "ab".repeat(32))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            load_secret(&p).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o622)).unwrap();
            let e = load_secret(&p).unwrap_err().to_string();
            assert!(e.contains("writable"), "{e}");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::write(&p, "short\n").unwrap();
        let e = load_secret(&p).unwrap_err().to_string();
        assert!(e.contains("at least 32"), "{e}");
        assert!(
            !e.contains("short"),
            "the secret is never in the error: {e}"
        );
        assert!(load_secret(&dir.path().join("missing")).is_err());
    }
}
