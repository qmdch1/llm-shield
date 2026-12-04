//! Accept loop with hyper-util (HTTP/1 + HTTP/2), header limits, timeouts,
//! per-IP connection cap, optional TLS and graceful shutdown.
//!
//! Plaintext listeners speak HTTP/1 only unless `inbound.http.allow_h2c`
//! is set (D107); HTTP/2 over TLS is negotiated with ALPN.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::handler::ConnInfo;
use crate::mtls::ClientCert;
use crate::origin::BrowserGuard;
use crate::state::AppState;

const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// Serves the API on `listener` until `shutdown` resolves, then waits (up to
/// 30s) for in-flight connections to finish.
pub async fn serve(
    listener: TcpListener,
    state: AppState,
    tls: Option<TlsAcceptor>,
    shutdown: impl Future<Output = ()> + Send,
) -> std::io::Result<()> {
    let limits = state.config().inbound.http.clone();
    let trusted = state.config().auto_block.trusted_proxies.clone();
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(limits.header_read_timeout_s))
        .max_buf_size(limits.max_header_bytes.max(8192))
        .max_headers(limits.max_headers)
        .keep_alive(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(limits.http2_max_concurrent_streams)
        .max_header_list_size(limits.max_header_bytes as u32)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(
            limits.http2_keep_alive_timeout_s.max(1),
        ));
    if tls.is_none() && !limits.allow_h2c {
        builder = builder.http1_only();
    }

    // Browser origin / Host policy (D106), compiled once (reads the host
    // name and TLS certificate) and attached to every request.
    let browser = Arc::new(BrowserGuard::from_config(state.config()));
    let router = state.router().layer(axum::Extension(browser));
    let graceful = GracefulShutdown::new();
    let handshake_timeout = Duration::from_secs(limits.header_read_timeout_s);

    let housekeeping = {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                state.housekeeping();
            }
        })
    };

    let integrity = state.spawn_integrity_probe();

    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            res = listener.accept() => match res {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        // Canonical peer: a dual-stack (`[::]`) listener reports IPv4
        // clients as `::ffff:a.b.c.d`; every list and counter sees IPv4.
        let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
        // Per-IP connection cap (D4). Trusted reverse proxies carry many
        // clients over their connections and are exempt.
        let conn_guard = if crate::client_ip::is_trusted(&peer.ip(), &trusted) {
            None
        } else {
            match state.inner.connections.try_acquire(&peer.ip()) {
                Some(g) => Some(g),
                None => {
                    tracing::debug!(%peer, "per-ip connection limit reached");
                    drop(stream);
                    continue;
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let builder = builder.clone();
        let router = router.clone();
        let tls = tls.clone();
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let _conn_guard = conn_guard;
            serve_conn(
                stream,
                peer,
                builder,
                router,
                tls,
                watcher,
                handshake_timeout,
            )
            .await;
        });
    }

    housekeeping.abort();
    if let Some(h) = integrity {
        h.abort();
    }
    drop(listener);
    tokio::select! {
        _ = graceful.shutdown() => tracing::info!("all connections closed"),
        _ = tokio::time::sleep(SHUTDOWN_GRACE) => tracing::warn!("graceful shutdown timed out"),
    }
    // D45/D75: save risk scores after the last requests, so a restart does
    // not hand a probing principal a clean slate.
    let st = state.clone();
    let _ = tokio::task::spawn_blocking(move || st.flush_risk_state()).await;
    Ok(())
}

async fn serve_conn(
    stream: TcpStream,
    peer: SocketAddr,
    builder: auto::Builder<TokioExecutor>,
    router: axum::Router,
    tls: Option<TlsAcceptor>,
    watcher: hyper_util::server::graceful::Watcher,
    handshake_timeout: Duration,
) {
    let is_tls = tls.is_some();
    let make_svc = move |client_cert: Option<Arc<ClientCert>>| {
        hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
            let router = router.clone();
            let client_cert = client_cert.clone();
            async move {
                let mut req = req.map(Body::new);
                req.extensions_mut().insert(ConnInfo { peer, tls: is_tls });
                if let Some(c) = client_cert {
                    req.extensions_mut().insert(c);
                }
                router.oneshot(req).await
            }
        })
    };
    let result = match tls {
        Some(acceptor) => {
            let tls_stream =
                match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::debug!(%peer, error = %e, "TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%peer, "TLS handshake timed out");
                        return;
                    }
                };
            // Verified by rustls during the handshake (mTLS).
            let client_cert = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .and_then(|der| ClientCert::from_der(der))
                .map(Arc::new);
            let conn = builder.serve_connection(TokioIo::new(tls_stream), make_svc(client_cert));
            watcher.watch(conn.into_owned()).await
        }
        None => {
            let conn = builder.serve_connection(TokioIo::new(stream), make_svc(None));
            watcher.watch(conn.into_owned()).await
        }
    };
    if let Err(e) = result {
        tracing::debug!(%peer, error = %e, "connection error");
    }
}
