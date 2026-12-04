//! Accept loop with hyper-util (HTTP/1 + HTTP/2), header limits, timeouts,
//! connection limits, optional TLS and graceful shutdown.
//!
//! Plaintext listeners speak HTTP/1 only unless `inbound.http.allow_h2c`
//! is set (D107); HTTP/2 over TLS is negotiated with ALPN.
//!
//! Connection limits (`inbound.http`, D4/D5):
//!
//! - `max_connections`: open connections in total. A slot is taken before
//!   `accept`, so at the limit the listener stops accepting and new
//!   connections wait in the kernel backlog until one closes. Trusted
//!   proxies count too.
//! - `max_connections_per_ip`: per peer address (trusted proxies exempt);
//!   a connection over it is closed right after `accept`.
//!
//!   Hitting either cap emits an aggregated transport event (OPS-1: one per
//!   address and rule per window), not a log line per connection.
//! - `http2_idle_timeout_s`: a connection with no open stream for this long
//!   is closed gracefully (GOAWAY). Idle HTTP/1 keep-alive connections are
//!   already closed by `header_read_timeout_s` (hyper times the wait for
//!   the next request head).
//! - `max_connection_age_s`: a connection older than this is closed
//!   gracefully; in-flight requests finish first.
//!
//! HTTP/2 Rapid Reset (CVE-2023-44487, D7): hyper's limits on streams the
//! client resets before they are accepted
//! (`http2_max_pending_accept_reset_streams`) and on streams Shield resets
//! for protocol errors (`http2_max_local_error_reset_streams`) end the
//! connection with GOAWAY. On top of that, a connection that opens more
//! than `http2_max_streams_per_sec` streams within a second is dropped, an
//! `h2_stream_flood` event is emitted and the peer gets a block-list
//! violation. The rate is checked in fixed windows: a burst can reach up
//! to twice the limit before it is caught.
//!
//! Peer addresses are canonical: a dual-stack listener's `::ffff:a.b.c.d`
//! is handled as `a.b.c.d` by every list and counter.
//!
//! Per request the connection only touches two atomic counters (streams
//! opened, streams open) and compares the first with the rate window;
//! timers and the rest of the checks are per connection.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::response::IntoResponse;
use hyper::body::{Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::handler::{spawn_connection_event, ConnEvent, ConnInfo};
use crate::mtls::ClientCert;
use crate::origin::BrowserGuard;
use crate::state::AppState;

const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);
/// The idle check runs this many times per `http2_idle_timeout_s`; a
/// connection is closed after that many consecutive quiet checks, i.e.
/// between 1x and 1.25x the timeout after its last stream ended.
const IDLE_CHECKS: u32 = 4;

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
        ))
        .max_pending_accept_reset_streams(limits.http2_max_pending_accept_reset_streams)
        .max_local_error_reset_streams(limits.http2_max_local_error_reset_streams);
    if tls.is_none() && !limits.allow_h2c {
        builder = builder.http1_only();
    }

    // Browser origin / Host policy (D106), compiled once (reads the host
    // name and TLS certificate) and attached to every request.
    let browser = Arc::new(BrowserGuard::from_config(state.config()));
    let router = state.router().layer(axum::Extension(browser));
    let conn_limits = ConnLimits {
        handshake_timeout: Duration::from_secs(limits.header_read_timeout_s),
        idle: (limits.http2_idle_timeout_s > 0)
            .then(|| Duration::from_secs(limits.http2_idle_timeout_s)),
        max_age: (limits.max_connection_age_s > 0)
            .then(|| Duration::from_secs(limits.max_connection_age_s)),
        max_streams_per_sec: u64::from(limits.http2_max_streams_per_sec),
    };
    // Global open-connection cap (D4); `0` = none.
    let slots =
        (limits.max_connections > 0).then(|| Arc::new(Semaphore::new(limits.max_connections)));
    // Server-wide graceful shutdown: every connection task holds a
    // receiver; `closed()` resolves when the last one is gone.
    let (stop_tx, stop_rx) = watch::channel(());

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
        // Take a global slot before accepting; at the limit, stop accepting
        // until a connection closes (new ones wait in the backlog).
        let slot = match &slots {
            None => None,
            Some(sem) => match sem.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    spawn_connection_event(
                        &state,
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        ConnEvent::MaxConnections,
                        || format!("limit {}", limits.max_connections),
                    );
                    tokio::select! {
                        p = sem.clone().acquire_owned() => p.ok(),
                        _ = &mut shutdown => break,
                    }
                }
            },
        };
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
                    spawn_connection_event(
                        &state,
                        peer.ip(),
                        ConnEvent::MaxConnectionsPerIp,
                        || format!("limit {}", limits.max_connections_per_ip),
                    );
                    drop(stream);
                    continue;
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let conn = Conn {
            builder: builder.clone(),
            router: router.clone(),
            tls: tls.clone(),
            limits: conn_limits,
            stop: stop_rx.clone(),
            accepted: Instant::now(),
            state: state.clone(),
        };
        tokio::spawn(async move {
            let _slot = slot;
            let _conn_guard = conn_guard;
            conn.serve(stream, peer).await;
        });
    }

    housekeeping.abort();
    if let Some(h) = integrity {
        h.abort();
    }
    drop(listener);
    drop(stop_rx);
    let _ = stop_tx.send(());
    tokio::select! {
        _ = stop_tx.closed() => tracing::info!("all connections closed"),
        _ = tokio::time::sleep(SHUTDOWN_GRACE) => tracing::warn!("graceful shutdown timed out"),
    }
    // D45/D75/D68: save risk scores and quota counters after the last
    // requests, so a restart neither hands a probing principal a clean slate
    // nor refills a spent token quota.
    let st = state.clone();
    let _ = tokio::task::spawn_blocking(move || st.flush_state()).await;
    Ok(())
}

/// Per-connection limits (from `inbound.http`).
#[derive(Clone, Copy)]
struct ConnLimits {
    handshake_timeout: Duration,
    /// Close after this long without an open stream.
    idle: Option<Duration>,
    /// Close gracefully at this age.
    max_age: Option<Duration>,
    /// HTTP/2 streams per connection per second (`0` = no limit).
    max_streams_per_sec: u64,
}

/// Stream counters of one connection, shared with its request service.
struct ConnStats {
    /// Requests (HTTP/2 streams) received so far.
    opened: AtomicU64,
    /// Requests whose response has not been fully sent (or reset) yet.
    active: AtomicUsize,
    /// HTTP/2 streams allowed per rate window (`0` = no limit).
    max_per_window: u64,
    /// `opened` when the current rate window started.
    window_base: AtomicU64,
    /// Start of the current rate window (touched only when the count in
    /// the window exceeds the limit).
    window_start: std::sync::Mutex<Instant>,
    /// Set once the stream rate was exceeded; wakes the connection task.
    flooded: AtomicBool,
    flood: Notify,
}

/// Length of the HTTP/2 stream-rate window.
const STREAM_WINDOW: Duration = Duration::from_secs(1);

impl ConnStats {
    fn new(max_streams_per_sec: u64) -> Self {
        Self {
            opened: AtomicU64::new(0),
            active: AtomicUsize::new(0),
            max_per_window: max_streams_per_sec,
            window_base: AtomicU64::new(0),
            window_start: std::sync::Mutex::new(Instant::now()),
            flooded: AtomicBool::new(false),
            flood: Notify::new(),
        }
    }

    /// Counts a new stream; it stays open until the guard is dropped. The
    /// flag is true when the HTTP/2 stream rate is exceeded (the stream is
    /// refused and the connection dropped).
    fn open(self: &Arc<Self>, h2: bool) -> (StreamGuard, bool) {
        let n = self.opened.fetch_add(1, Ordering::Relaxed) + 1;
        self.active.fetch_add(1, Ordering::Relaxed);
        let guard = StreamGuard(self.clone());
        if !h2 || self.max_per_window == 0 {
            return (guard, false);
        }
        if self.flooded.load(Ordering::Relaxed) {
            return (guard, true);
        }
        let in_window = n.saturating_sub(self.window_base.load(Ordering::Relaxed));
        if in_window > self.max_per_window && self.window_exceeded(n) {
            self.flooded.store(true, Ordering::Relaxed);
            self.flood.notify_one();
            return (guard, true);
        }
        (guard, false)
    }

    /// More than the limit since the window started: true when that was
    /// within one window, otherwise a new window starts at this stream.
    #[cold]
    fn window_exceeded(&self, n: u64) -> bool {
        let now = Instant::now();
        let mut start = self.window_start.lock().unwrap_or_else(|e| e.into_inner());
        if now.duration_since(*start) < STREAM_WINDOW {
            return true;
        }
        *start = now;
        self.window_base.store(n - 1, Ordering::Relaxed);
        false
    }
}

/// One open stream; dropped with the response body (sent or reset) or with
/// the request future (cancelled before a response).
struct StreamGuard(Arc<ConnStats>);

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Response body that keeps its stream counted as open until hyper drops
/// it. A plain wrapper (no allocation), delegating everything.
struct CountedBody {
    inner: Body,
    _stream: StreamGuard,
}

impl hyper::body::Body for CountedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// How a connection ended.
enum End<E> {
    /// The connection future finished (client closed, error, or a
    /// graceful close completed).
    Closed(Result<(), E>),
    /// HTTP/2 stream flood: dropped without waiting for in-flight streams.
    Flood,
}

/// Idle detection: closes after [`IDLE_CHECKS`] consecutive checks that saw
/// no open stream and no new one.
struct IdleWatch {
    tick: tokio::time::Interval,
    quiet: u32,
    last_opened: u64,
}

impl IdleWatch {
    fn new(timeout: Duration) -> Self {
        let period = (timeout / IDLE_CHECKS).max(Duration::from_millis(1));
        let mut tick = tokio::time::interval_at(Instant::now() + period, period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            tick,
            quiet: 0,
            last_opened: 0,
        }
    }

    /// After a tick: true when the connection has been idle long enough.
    fn idle(&mut self, stats: &ConnStats) -> bool {
        let opened = stats.opened.load(Ordering::Relaxed);
        if opened == self.last_opened && stats.active.load(Ordering::Relaxed) == 0 {
            self.quiet += 1;
        } else {
            self.quiet = 0;
            self.last_opened = opened;
        }
        self.quiet >= IDLE_CHECKS
    }
}

async fn idle_tick(w: &mut Option<IdleWatch>) {
    match w {
        Some(w) => {
            w.tick.tick().await;
        }
        None => std::future::pending().await,
    }
}

/// Drives one connection: completes it, or starts a graceful close on
/// server shutdown, idle timeout or max age (in-flight requests finish).
/// A stream flood ends it at once (the connection is dropped).
async fn drive<C, E>(
    conn: C,
    graceful: fn(Pin<&mut C>),
    stats: &ConnStats,
    limits: ConnLimits,
    accepted: Instant,
    mut stop: watch::Receiver<()>,
) -> End<E>
where
    C: Future<Output = Result<(), E>>,
{
    tokio::pin!(conn);
    let age = async {
        match limits.max_age {
            Some(a) => tokio::time::sleep_until(accepted + a).await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(age);
    let mut idle = limits.idle.map(IdleWatch::new);
    let mut closing = false;
    loop {
        tokio::select! {
            res = conn.as_mut() => return End::Closed(res),
            () = stats.flood.notified() => return End::Flood,
            _ = stop.changed(), if !closing => {
                closing = true;
                graceful(conn.as_mut());
            }
            () = &mut age, if !closing => {
                tracing::debug!("connection reached max age; closing");
                closing = true;
                graceful(conn.as_mut());
            }
            () = idle_tick(&mut idle), if !closing => {
                if idle.as_mut().is_some_and(|w| w.idle(stats)) {
                    tracing::debug!("connection idle; closing");
                    closing = true;
                    graceful(conn.as_mut());
                }
            }
        }
    }
}

/// Everything a connection task needs.
struct Conn {
    builder: auto::Builder<TokioExecutor>,
    router: axum::Router,
    tls: Option<TlsAcceptor>,
    limits: ConnLimits,
    stop: watch::Receiver<()>,
    accepted: Instant,
    state: AppState,
}

impl Conn {
    async fn serve(self, stream: TcpStream, peer: SocketAddr) {
        let Conn {
            builder,
            router,
            tls,
            limits,
            stop,
            accepted,
            state,
        } = self;
        let is_tls = tls.is_some();
        let stats = Arc::new(ConnStats::new(limits.max_streams_per_sec));
        let make_svc = |client_cert: Option<Arc<ClientCert>>| {
            let stats = stats.clone();
            hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                let router = router.clone();
                let client_cert = client_cert.clone();
                let (stream, flood) = stats.open(req.version() == http::Version::HTTP_2);
                async move {
                    if flood {
                        // The connection is being dropped; do no work.
                        let resp = crate::error::ApiError::rate_limited(1).into_response();
                        return Ok(resp.map(|inner| CountedBody {
                            inner,
                            _stream: stream,
                        }));
                    }
                    let mut req = req.map(Body::new);
                    req.extensions_mut().insert(ConnInfo { peer, tls: is_tls });
                    if let Some(c) = client_cert {
                        req.extensions_mut().insert(c);
                    }
                    let resp = router.oneshot(req).await?;
                    Ok::<_, std::convert::Infallible>(resp.map(|inner| CountedBody {
                        inner,
                        _stream: stream,
                    }))
                }
            })
        };
        let end = match tls {
            Some(acceptor) => {
                let tls_stream =
                    match tokio::time::timeout(limits.handshake_timeout, acceptor.accept(stream))
                        .await
                    {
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
                let conn =
                    builder.serve_connection(TokioIo::new(tls_stream), make_svc(client_cert));
                drive(
                    conn,
                    |c| c.graceful_shutdown(),
                    &stats,
                    limits,
                    accepted,
                    stop,
                )
                .await
            }
            None => {
                let conn = builder.serve_connection(TokioIo::new(stream), make_svc(None));
                drive(
                    conn,
                    |c| c.graceful_shutdown(),
                    &stats,
                    limits,
                    accepted,
                    stop,
                )
                .await
            }
        };
        match end {
            End::Closed(Err(e)) => tracing::debug!(%peer, error = %e, "connection error"),
            End::Closed(Ok(())) => {}
            End::Flood => {
                spawn_connection_event(&state, peer.ip(), ConnEvent::H2StreamFlood, || {
                    format!(
                        "more than {} streams in {}s",
                        limits.max_streams_per_sec,
                        STREAM_WINDOW.as_secs()
                    )
                });
            }
        }
    }
}
