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
//! violation. The rate is a sliding window (see [`StreamWindow`]): no span
//! of one second ever admits more than the limit, and the full limit is
//! available as a burst.
//!
//! Peer addresses are canonical: a dual-stack listener's `::ffff:a.b.c.d`
//! is handled as `a.b.c.d` by every list and counter.
//!
//! Per request the connection touches two atomic counters (streams opened,
//! streams open) and, on HTTP/2 with a stream rate limit, its own
//! (uncontended, per-connection) rate window; timers and the rest of the
//! checks are per connection. Nothing on the request path is shared
//! between connections.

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
    /// HTTP/2 stream rate window (`None` = no limit). Only this
    /// connection's service touches it (hyper calls it from the connection
    /// task), so the lock is never contended.
    rate: Option<std::sync::Mutex<StreamWindow>>,
    /// Time base of the rate window.
    born: Instant,
    /// Set once the stream rate was exceeded; wakes the connection task.
    flooded: AtomicBool,
    flood: Notify,
}

/// Length of the HTTP/2 stream-rate window.
const STREAM_WINDOW: Duration = Duration::from_secs(1);
/// Sub-slots per [`STREAM_WINDOW`].
const STREAM_SLOTS: usize = 20;
/// Width of one sub-slot.
const STREAM_SLOT_NANOS: u64 = STREAM_WINDOW.as_nanos() as u64 / STREAM_SLOTS as u64;

/// Sliding-window stream counter (D7) with constant memory: the window is
/// cut into [`STREAM_SLOTS`] slots and a stream is admitted while the
/// current slot plus the [`STREAM_SLOTS`] before it hold fewer than
/// `limit` admitted streams.
///
/// Any closed one-second span `[t, t + 1s]` lies inside the slots counted
/// when its last stream was admitted (it starts at most `STREAM_SLOTS`
/// slots before that one), so no such span ever admits more than `limit`,
/// and `limit` streams may arrive at once. The price is that a stream can
/// stay counted for up to one extra slot (1.05 s instead of 1 s): the
/// sustained rate is slightly below `limit` per second, never above it.
struct StreamWindow {
    limit: u64,
    /// Newest slot seen (slot number since the connection started).
    head: u64,
    /// Admitted streams per slot, ring-indexed by slot number.
    counts: [u32; STREAM_SLOTS + 1],
    /// Sum of `counts`.
    total: u64,
}

impl StreamWindow {
    fn new(limit: u64) -> Self {
        Self {
            limit,
            head: 0,
            counts: [0; STREAM_SLOTS + 1],
            total: 0,
        }
    }

    /// Admits (and counts) one stream at `elapsed` nanoseconds since the
    /// connection started; false when that would exceed the limit.
    fn admit(&mut self, elapsed: u64) -> bool {
        const RING: u64 = STREAM_SLOTS as u64 + 1;
        let slot = elapsed / STREAM_SLOT_NANOS;
        if slot > self.head {
            // Slots that fall out of the window are cleared (all of them
            // after a pause of a full ring or more).
            let first = self.head + 1;
            let last = slot.min(self.head + RING);
            for s in first..=last {
                let c = &mut self.counts[(s % RING) as usize];
                self.total -= u64::from(*c);
                *c = 0;
            }
            self.head = slot;
        }
        if self.total >= self.limit {
            return false;
        }
        self.counts[(self.head % RING) as usize] += 1;
        self.total += 1;
        true
    }
}

impl ConnStats {
    fn new(max_streams_per_sec: u64) -> Self {
        Self {
            opened: AtomicU64::new(0),
            active: AtomicUsize::new(0),
            rate: (max_streams_per_sec > 0)
                .then(|| std::sync::Mutex::new(StreamWindow::new(max_streams_per_sec))),
            born: Instant::now(),
            flooded: AtomicBool::new(false),
            flood: Notify::new(),
        }
    }

    /// Counts a new stream; it stays open until the guard is dropped. The
    /// flag is true when the HTTP/2 stream rate is exceeded (the stream is
    /// refused and the connection dropped).
    fn open(self: &Arc<Self>, h2: bool) -> (StreamGuard, bool) {
        self.opened.fetch_add(1, Ordering::Relaxed);
        self.active.fetch_add(1, Ordering::Relaxed);
        let guard = StreamGuard(self.clone());
        let Some(rate) = self.rate.as_ref().filter(|_| h2) else {
            return (guard, false);
        };
        if self.flooded.load(Ordering::Relaxed) {
            return (guard, true);
        }
        let elapsed = self.born.elapsed().as_nanos() as u64;
        let admitted = rate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .admit(elapsed);
        if !admitted {
            self.flooded.store(true, Ordering::Relaxed);
            self.flood.notify_one();
            return (guard, true);
        }
        (guard, false)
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

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;
    const SEC: u64 = 1_000 * MS;

    /// How many of `n` streams offered at `at` (ns) are admitted.
    fn offer(w: &mut StreamWindow, at: u64, n: usize) -> usize {
        (0..n).filter(|_| w.admit(at)).count()
    }

    /// Largest number of admissions inside any closed span of `span` ns.
    fn max_in_span(times: &[u64], span: u64) -> usize {
        let mut best = 0;
        let mut lo = 0;
        for hi in 0..times.len() {
            while times[hi] - times[lo] > span {
                lo += 1;
            }
            best = best.max(hi - lo + 1);
        }
        best
    }

    #[test]
    fn full_limit_is_a_burst() {
        let mut w = StreamWindow::new(10);
        assert_eq!(offer(&mut w, 0, 10), 10);
        assert!(!w.admit(0));
    }

    /// The fixed-window weakness: a full burst at the end of one window and
    /// another right after the boundary. Here the second burst is refused
    /// until a full second has passed since the first.
    #[test]
    fn window_boundary_cannot_double_the_limit() {
        let mut w = StreamWindow::new(10);
        assert_eq!(offer(&mut w, 999 * MS, 10), 10);
        assert_eq!(offer(&mut w, 1_001 * MS, 10), 0, "just past the boundary");
        assert_eq!(offer(&mut w, 1_998 * MS, 10), 0, "still within 1 s");
        // After the window (plus at most one slot) has passed: a new burst.
        assert_eq!(offer(&mut w, 999 * MS + SEC + STREAM_SLOT_NANOS, 10), 10);
    }

    #[test]
    fn sustained_rate_is_bounded_and_recovers() {
        let mut w = StreamWindow::new(100);
        // 1000 streams/s offered evenly for 3 s.
        let mut admitted = Vec::new();
        for i in 0..3000u64 {
            let t = i * MS;
            if w.admit(t) {
                admitted.push(t);
            }
        }
        assert!(max_in_span(&admitted, SEC) <= 100);
        // Roughly the limit per second gets through (never more).
        assert!(admitted.len() >= 3 * 100 * 9 / 10, "{}", admitted.len());
        assert!(admitted.len() <= 3 * 100, "{}", admitted.len());
        // After a long pause the whole burst is available again.
        assert_eq!(offer(&mut w, 60 * SEC, 100), 100);
    }

    /// Randomised arrival patterns: no closed one-second span ever holds
    /// more than the limit.
    #[test]
    fn no_one_second_span_exceeds_the_limit() {
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        for limit in [1u64, 3, 10, 57, 500] {
            let mut w = StreamWindow::new(limit);
            let mut t = 0u64;
            let mut admitted = Vec::new();
            for _ in 0..20_000 {
                // Mostly tight bursts, sometimes pauses around a slot or a
                // window boundary.
                t += match rng.random_range(0..10) {
                    0 => rng.random_range(0..2 * SEC),
                    1 => STREAM_SLOT_NANOS - 1,
                    _ => rng.random_range(0..5 * MS),
                };
                if w.admit(t) {
                    admitted.push(t);
                }
            }
            assert!(
                max_in_span(&admitted, SEC) as u64 <= limit,
                "limit {limit}: {}",
                max_in_span(&admitted, SEC)
            );
            assert!(
                admitted.len() as u64 > limit,
                "limit {limit}: some admitted"
            );
        }
    }

    #[test]
    fn conn_stats_flags_flood_only_on_h2() {
        let st = Arc::new(ConnStats::new(2));
        for _ in 0..5 {
            assert!(!st.open(false).1, "HTTP/1 is never rate limited");
        }
        assert!(!st.open(true).1);
        assert!(!st.open(true).1);
        assert!(st.open(true).1);
        assert!(st.open(true).1, "stays flagged");
        let off = Arc::new(ConnStats::new(0));
        assert!((0..100).all(|_| !off.open(true).1));
    }
}
