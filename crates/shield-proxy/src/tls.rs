//! Optional TLS termination (rustls, ring provider) with optional client
//! certificate verification (mTLS, D2).
//!
//! Certificate rotation: a listener's certificate chain and key are served
//! by a [`CertSwap`] resolver instead of a fixed certificate. A reload
//! loads and checks the new files first ([`CertSwap::prepare`]) and swaps
//! them in afterwards ([`CertSwap::install`]); every handshake that starts
//! after the swap presents the new certificate. A handshake picks its
//! certificate once (an `Arc` snapshot, when the ClientHello is processed),
//! so connections that are mid-handshake or already established are not
//! affected. The other TLS settings (versions, client CA) are part of the
//! listener and need a restart.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::RootCertStore;
use shield_config::{AdminConfig, ClientAuthMode, TlsConfig, TlsVersion};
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

/// Installs rustls' ring provider as the process-wide default (a no-op
/// when a provider is already installed). reqwest is built with
/// `rustls-no-provider` (its `rustls` feature would bring aws-lc-rs, C
/// code): it takes the process default and panics when there is none.
pub fn install_crypto_provider() {
    shield_tls::install_crypto_provider();
}

/// `reqwest::Client::builder()` after [`install_crypto_provider`]: use it
/// for every HTTP client (upstream, JWKS, CLI, tests).
pub fn http_client_builder() -> reqwest::ClientBuilder {
    install_crypto_provider();
    reqwest::Client::builder()
}

/// Builds a TLS acceptor, or `None` if TLS is disabled / not configured.
pub fn acceptor(cfg: Option<&TlsConfig>) -> Result<Option<TlsAcceptor>, TlsError> {
    Ok(reloadable_acceptor(cfg)?.map(|(acceptor, _)| acceptor))
}

/// Like [`acceptor`], with the handle that swaps the listener's
/// certificate and key at runtime (certificate rotation on reload).
pub fn reloadable_acceptor(
    cfg: Option<&TlsConfig>,
) -> Result<Option<(TlsAcceptor, CertSwap)>, TlsError> {
    let Some(cfg) = cfg.filter(|c| c.enabled) else {
        return Ok(None);
    };
    let certs = CertSwap::load(cfg)?;
    let swap = CertSwap {
        inner: Arc::new(CertResolver {
            current: ArcSwap::new(certs),
        }),
    };

    let versions: &[&rustls::SupportedProtocolVersion] = match cfg.min_version {
        TlsVersion::V1_2 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        TlsVersion::V1_3 => &[&rustls::version::TLS13],
    };
    let provider = shield_tls::shared_crypto_provider();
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
    let mut server = builder.with_cert_resolver(swap.inner.clone());
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some((TlsAcceptor::from(Arc::new(server)), swap)))
}

/// The certificate chain and key a TLS listener presents, swappable while
/// it runs (see the module docs). Cheap to clone.
#[derive(Clone, Debug)]
pub struct CertSwap {
    inner: Arc<CertResolver>,
}

/// A checked certificate chain and key, ready for [`CertSwap::install`].
#[derive(Debug)]
pub struct PreparedCert {
    certs: Arc<CertifiedKey>,
    /// The chain differs from the one being served.
    pub changed: bool,
}

impl CertSwap {
    /// Reads `cfg.cert` / `cfg.key` and checks that the key belongs to the
    /// certificate (the same checks as at startup).
    fn load(cfg: &TlsConfig) -> Result<Arc<CertifiedKey>, TlsError> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cfg.cert)
            .and_then(|it| it.collect::<Result<Vec<_>, _>>())
            .map_err(|e| TlsError::Cert(cfg.cert.display().to_string(), e.to_string()))?;
        let key = PrivateKeyDer::from_pem_file(&cfg.key)
            .map_err(|e| TlsError::Key(cfg.key.display().to_string(), e.to_string()))?;
        let provider = shield_tls::crypto_provider();
        Ok(Arc::new(CertifiedKey::from_der(certs, key, &provider)?))
    }

    /// Loads and checks the files named by `cfg` (re-read even when the
    /// paths did not change: rotation usually replaces the files in place).
    /// Nothing is served from them until [`Self::install`].
    pub fn prepare(&self, cfg: &TlsConfig) -> Result<PreparedCert, TlsError> {
        let certs = Self::load(cfg)?;
        let changed = certs.cert != self.inner.current.load().cert;
        Ok(PreparedCert { certs, changed })
    }

    /// Serves `cert` to every handshake that starts from now on.
    pub fn install(&self, cert: PreparedCert) {
        self.inner.current.store(cert.certs);
    }

    /// The end-entity certificate being served (DER).
    pub fn current_leaf(&self) -> Option<CertificateDer<'static>> {
        self.inner.current.load().cert.first().cloned()
    }
}

#[derive(Debug)]
struct CertResolver {
    current: ArcSwap<CertifiedKey>,
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.load_full())
    }
}

/// Connection caps of the admin listener (`admin.max_connections`,
/// `admin.max_connections_per_ip`, D83).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminConnLimits {
    /// Open connections in total.
    pub max_connections: usize,
    /// Open connections per peer address (IPv6 per /64).
    pub max_connections_per_ip: usize,
}

impl AdminConnLimits {
    pub fn from_config(cfg: &AdminConfig) -> Self {
        Self {
            max_connections: cfg.max_connections,
            max_connections_per_ip: cfg.max_connections_per_ip,
        }
    }
}

/// IPv6 admin peers are counted per /64 (like the API listener's default).
const ADMIN_V6_PREFIX: u8 = 64;
/// At most one "connection cap reached" warning per this interval.
const ADMIN_REJECT_LOG_EVERY: Duration = Duration::from_secs(60);
/// An admin connection with no request in flight is closed after this many
/// request-head timeouts (at least 2 s), counted from its last request or,
/// for a connection that never sends one, from `accept`.
const ADMIN_IDLE_FACTOR: u32 = 2;
/// Admin connections are closed gracefully at this age.
const ADMIN_MAX_CONNECTION_AGE: Duration = Duration::from_secs(600);

/// Serves the admin `router` on `listener` until `shutdown` resolves, then
/// lets in-flight connections finish (up to 30s). `tls`: the acceptor and
/// the optional client identity allowlist; `None` serves plaintext.
///
/// Connection caps (`limits`) are checked right after `accept`: a
/// connection over the per-address or the total cap is closed before the
/// TLS handshake (or, plaintext, before any byte is read), and a warning is
/// logged at most once a minute with the number of rejections.
///
/// Request heads (and TLS handshakes) are bounded by `handshake_timeout`,
/// like on the API listener. A connection with no request in flight (one
/// that never sends a byte, an HTTP/2 connection that only sent its
/// preface, an idle keep-alive) is closed after twice that (at least 2 s),
/// and every connection is closed gracefully after 10 minutes, so idle
/// sockets cannot hold the connection slots and lock operators out of
/// `shield unblock` / `shield reload`. When the allowlist is `Some` (client
/// certificates are verified, `client_ca` set), a request on a connection
/// whose verified certificate has no identity in the list (any identity
/// when the list is empty) gets 403 before it reaches the router;
/// connections without a certificate (`client_auth: optional`) continue,
/// the bearer token still applies.
///
/// Every request carries the TCP peer (canonical IP) as
/// `axum::extract::ConnectInfo<SocketAddr>`, plaintext or TLS.
pub async fn serve_admin(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    tls: Option<(TlsAcceptor, Option<Vec<String>>)>,
    handshake_timeout: Duration,
    limits: AdminConnLimits,
    shutdown: impl Future<Output = ()> + Send,
) {
    serve_admin_with_drain(
        listener,
        router,
        tls,
        handshake_timeout,
        limits,
        Duration::from_secs(30),
        shutdown,
    )
    .await
}

/// [`serve_admin`] that waits at most `drain` for in-flight connections
/// after `shutdown` resolved (the binary passes `listen.drain_timeout()`,
/// so the admin and API listeners drain at the same time, within one
/// shutdown budget).
pub async fn serve_admin_with_drain(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    tls: Option<(TlsAcceptor, Option<Vec<String>>)>,
    handshake_timeout: Duration,
    limits: AdminConnLimits,
    drain: Duration,
    shutdown: impl Future<Output = ()> + Send,
) {
    use crate::mtls::ClientCert;
    use crate::ratelimit::Counter;
    use crate::server::{drive, ConnLimits, ConnStats, CountedBody, End};
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::server::conn::auto;
    use tower::ServiceExt;

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(handshake_timeout);
    // An HTTP/2 peer that sends its preface and then nothing would otherwise
    // keep the connection: graceful close waits for a PING ack that never
    // comes. Keep-alive pings bound that wait to the handshake timeout.
    let ping = handshake_timeout.max(Duration::from_secs(1));
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(ping))
        .keep_alive_timeout(ping);
    // No admin client speaks h2c, so plaintext admin is HTTP/1.1 only, like
    // the main listener without `allow_h2c`.
    if tls.is_none() {
        builder = builder.http1_only();
    }
    let conn_limits = ConnLimits {
        handshake_timeout,
        idle: Some(
            handshake_timeout
                .saturating_mul(ADMIN_IDLE_FACTOR)
                .max(Duration::from_secs(2)),
        ),
        max_age: Some(ADMIN_MAX_CONNECTION_AGE),
        max_streams_per_sec: 0,
    };
    // Server shutdown: every connection closes gracefully; the drain below
    // waits until all of them have returned their slot.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(());
    let tls = tls.map(|(acceptor, allowed)| (acceptor, Arc::new(allowed)));
    let per_ip = Counter::new(limits.max_connections_per_ip.max(1), ADMIN_V6_PREFIX);
    let total_slots = crate::clock::permits(limits.max_connections.max(1));
    let slots = Arc::new(tokio::sync::Semaphore::new(total_slots));
    let mut rejected: u64 = 0;
    let mut last_warn: Option<tokio::time::Instant> = None;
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
        let peer = std::net::SocketAddr::new(peer.ip().to_canonical(), peer.port());
        // Connection caps (D83), before any TLS work.
        let ip_guard = per_ip.try_acquire(&peer.ip());
        let slot = ip_guard
            .as_ref()
            .and_then(|_| slots.clone().try_acquire_owned().ok());
        let (Some(ip_guard), Some(slot)) = (ip_guard, slot) else {
            drop(stream);
            rejected += 1;
            let now = tokio::time::Instant::now();
            if last_warn.is_none_or(|t| now.duration_since(t) >= ADMIN_REJECT_LOG_EVERY) {
                tracing::warn!(
                    %peer,
                    rejected,
                    max_connections = limits.max_connections,
                    max_connections_per_ip = limits.max_connections_per_ip,
                    "admin connection cap reached; connections closed"
                );
                last_warn = Some(now);
                rejected = 0;
            }
            continue;
        };
        let _ = stream.set_nodelay(true);
        let accepted = tokio::time::Instant::now();
        let (builder, router, tls) = (builder.clone(), router.clone(), tls.clone());
        let stop = stop_rx.clone();
        tokio::spawn(async move {
            let _caps = (ip_guard, slot);
            // Requests in flight, for the idle close.
            let stats = Arc::new(ConnStats::new(0));
            let svc = |cert_ok: bool| {
                let stats = stats.clone();
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let router = router.clone();
                    let (stream, _) = stats.open(false);
                    async move {
                        let resp = if cert_ok {
                            // The peer for the handlers (the admin API keys its
                            // failed-login throttle by client IP).
                            let mut req = req.map(axum::body::Body::new);
                            req.extensions_mut()
                                .insert(axum::extract::ConnectInfo(peer));
                            router.oneshot(req).await?
                        } else {
                            tracing::warn!(%peer, "admin client certificate identity not allowed");
                            forbidden_cert()
                        };
                        Ok::<_, std::convert::Infallible>(resp.map(|inner| CountedBody {
                            inner,
                            _stream: stream,
                        }))
                    }
                })
            };
            let end = match tls {
                None => {
                    let conn = builder.serve_connection(TokioIo::new(stream), svc(true));
                    drive(
                        conn,
                        |c| c.graceful_shutdown(),
                        &stats,
                        conn_limits,
                        accepted,
                        stop,
                    )
                    .await
                }
                Some((acceptor, allowed)) => {
                    let tls_stream = match tokio::time::timeout(
                        handshake_timeout,
                        acceptor.accept(stream),
                    )
                    .await
                    {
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
                    let conn = builder.serve_connection(TokioIo::new(tls_stream), svc(cert_ok));
                    drive(
                        conn,
                        |c| c.graceful_shutdown(),
                        &stats,
                        conn_limits,
                        accepted,
                        stop,
                    )
                    .await
                }
            };
            if let End::Closed(Err(e)) = end {
                tracing::debug!(%peer, error = %e, "admin connection error");
            }
        });
    }
    drop(listener);
    let _ = stop_tx.send(());
    // Every connection task holds one slot until it ends.
    let all = u32::try_from(total_slots).unwrap_or(u32::MAX);
    if tokio::time::timeout(drain, slots.acquire_many(all))
        .await
        .is_err()
    {
        tracing::warn!(
            "admin graceful shutdown timed out after {}s",
            drain.as_secs()
        );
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
        let provider = shield_tls::shared_crypto_provider();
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
        http_client_builder()
            .tls_backend_preconfigured(cfg)
            .no_proxy()
            .build()
            .unwrap()
    }

    /// Starts `serve_admin` (TLS) with a client CA and an identity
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
        start_with(
            client_auth,
            allowed,
            AdminConnLimits::from_config(&AdminConfig::default()),
        )
        .await
    }

    /// Like [`start`] with explicit connection caps.
    async fn start_with(
        client_auth: &str,
        allowed: &[&str],
        limits: AdminConnLimits,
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
        let router = test_router();
        let allow = Some(cfg.client_allowed_identities.clone());
        tokio::spawn(serve_admin(
            listener,
            router,
            Some((acc, allow)),
            Duration::from_secs(5),
            limits,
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
        get_path(url, "/ping", c).await
    }

    async fn get_path(
        url: &str,
        path: &str,
        c: &reqwest::Client,
    ) -> Result<(u16, String), reqwest::Error> {
        let r = c.get(format!("{url}{path}")).send().await?;
        Ok((r.status().as_u16(), r.text().await?))
    }

    /// `/ping` and `/peer` (the `ConnectInfo` the listener inserted).
    fn test_router() -> axum::Router {
        use axum::extract::ConnectInfo;
        axum::Router::new()
            .route("/ping", axum::routing::get(|| async { "pong" }))
            .route(
                "/peer",
                axum::routing::get(
                    |ConnectInfo(p): ConnectInfo<std::net::SocketAddr>| async move {
                        p.ip().to_string()
                    },
                ),
            )
    }

    /// Admin handlers see the client address (per-IP failed-login
    /// throttle), over TLS and plaintext.
    #[tokio::test]
    async fn admin_requests_carry_the_peer_address() {
        let (url, sca, alice, _bob, _m, dir) = start("required", &["alice.example"]).await;
        assert_eq!(
            get_path(&url, "/peer", &client(&sca, Some(&alice)))
                .await
                .unwrap(),
            (200, "127.0.0.1".into())
        );
        let _ = std::fs::remove_dir_all(dir);
        let addr = start_plain(AdminConnLimits::from_config(&AdminConfig::default())).await;
        let c = http_client_builder().no_proxy().build().unwrap();
        assert_eq!(
            get_path(&format!("http://{addr}"), "/peer", &c)
                .await
                .unwrap(),
            (200, "127.0.0.1".into())
        );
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
        let plain = http_client_builder().no_proxy().build().unwrap();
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

    /// Reads until EOF or `wait`: true when the server closed the
    /// connection in time.
    async fn closed_within(c: &mut tokio::net::TcpStream, wait: Duration) -> bool {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 256];
        loop {
            match tokio::time::timeout(wait, c.read(&mut buf)).await {
                Err(_) => return false,
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => {}
            }
        }
    }

    /// Starts a plaintext admin listener with `limits`; returns its address.
    async fn start_plain(limits: AdminConnLimits) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = test_router();
        tokio::spawn(serve_admin(
            listener,
            router,
            None,
            Duration::from_secs(5),
            limits,
            std::future::pending(),
        ));
        addr
    }

    async fn plain_ping(addr: std::net::SocketAddr) -> Result<u16, reqwest::Error> {
        let c = http_client_builder().no_proxy().build().unwrap();
        Ok(c.get(format!("http://{addr}/ping"))
            .send()
            .await?
            .status()
            .as_u16())
    }

    /// Opens `n` connections that the listener keeps (none closed within
    /// 100 ms). The server frees a slot only when it notices a close, so a
    /// connection dropped just before (e.g. a finished ping) may still hold
    /// one for a moment on a slow machine: retry until all `n` are held.
    async fn hold(addr: std::net::SocketAddr, n: usize) -> Vec<tokio::net::TcpStream> {
        for _ in 0..100 {
            let mut held = Vec::new();
            for _ in 0..n {
                held.push(tokio::net::TcpStream::connect(addr).await.unwrap());
            }
            let mut all = true;
            for c in &mut held {
                all &= !closed_within(c, Duration::from_millis(100)).await;
            }
            if all {
                return held;
            }
            drop(held);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("could not hold {n} connections");
    }

    /// Retries `f` until it returns `Ok` (a freed slot is noticed
    /// asynchronously), up to 5 s.
    async fn eventually<T, E: std::fmt::Debug, F, Fut>(mut f: F) -> T
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, E>>,
    {
        let mut last = None;
        for _ in 0..100 {
            match f().await {
                Ok(v) => return v,
                Err(e) => last = Some(e),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("never succeeded: {last:?}");
    }

    /// Both caps on the plaintext admin listener: connections over the
    /// cap are closed at once; a freed slot is reusable.
    #[tokio::test]
    async fn admin_plain_connection_caps() {
        use tokio::net::TcpStream;
        for limits in [
            AdminConnLimits {
                max_connections: 64,
                max_connections_per_ip: 2,
            },
            AdminConnLimits {
                max_connections: 2,
                max_connections_per_ip: 16,
            },
        ] {
            let addr = start_plain(limits).await;
            assert_eq!(plain_ping(addr).await.unwrap(), 200, "{limits:?}");
            let mut held = hold(addr, 2).await;
            let (h2, mut h1) = (held.pop().unwrap(), held.pop().unwrap());
            let mut over = TcpStream::connect(addr).await.unwrap();
            assert!(
                closed_within(&mut over, Duration::from_secs(1)).await,
                "{limits:?}: over the cap must be closed"
            );
            assert!(plain_ping(addr).await.is_err(), "{limits:?}");
            // Holders are not affected.
            assert!(!closed_within(&mut h1, Duration::from_millis(200)).await);
            drop(h2);
            assert_eq!(
                eventually(|| plain_ping(addr)).await,
                200,
                "{limits:?}: slot freed"
            );
            drop(h1);
        }
    }

    /// TLS admin listener: a connection over the per-IP cap is closed
    /// before the handshake (no ClientHello needed, closed long before the
    /// 5 s handshake timeout); once a slot frees up, TLS clients get in.
    #[tokio::test]
    async fn admin_tls_connection_cap_closes_before_handshake() {
        use tokio::net::TcpStream;
        let limits = AdminConnLimits {
            max_connections: 64,
            max_connections_per_ip: 1,
        };
        let (url, sca, alice, _bob, _m, dir) = start_with("required", &[], limits).await;
        let addr = url.trim_start_matches("https://").to_string();
        let sock: std::net::SocketAddr = addr.parse().unwrap();
        let mut holder = hold(sock, 1).await.pop().unwrap();
        let mut over = TcpStream::connect(&addr).await.unwrap();
        assert!(closed_within(&mut over, Duration::from_secs(1)).await);
        assert!(get(&url, &client(&sca, Some(&alice))).await.is_err());
        // The holder is still waiting in its handshake.
        assert!(!closed_within(&mut holder, Duration::from_millis(200)).await);
        drop(holder);
        let c = client(&sca, Some(&alice));
        assert_eq!(eventually(|| get(&url, &c)).await, (200, "pong".into()));
        let _ = std::fs::remove_dir_all(dir);
    }
}
