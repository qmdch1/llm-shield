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
//! - `max_connections_per_ip`: per peer address (trusted proxies exempt).
//!   A connection over it gets a minimal `429 Too Many Requests` with
//!   `Retry-After: 1` (after the TLS handshake on a TLS listener) and is
//!   closed; the whole exchange is bounded by [`OVER_CAP_BUDGET`]. At most
//!   [`OVER_CAP_RESPONDERS`] such answers run at once (and
//!   [`OVER_CAP_RESPONDERS_PER_IP`] per address), so they cost a bounded
//!   amount and cannot be held open slowloris-style; beyond that (a flood)
//!   connections are closed right after `accept`. These answers do not
//!   count toward `max_connections`.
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
//! between connections except the current configuration snapshot, loaded
//! once per request from a [`LiveState`] (lock-free; see
//! [`crate::reload`]): a reload applies to the next request, also on a
//! keep-alive connection, while requests in flight finish with the
//! snapshot they started with.
//!
//! Listener settings (`inbound.http`, `listen`, the TLS versions and
//! client CA, trusted proxies) are read once when serving starts; a reload
//! changes them only after a restart. The TLS certificate itself is
//! swapped by [`crate::tls::CertSwap`].
//!
//! Shutdown (when the `shutdown` future resolves): accepting stops, risk
//! and quota state is saved at once (before waiting for anything, so a
//! supervisor's SIGKILL during the drain cannot lose it), in-flight
//! connections get `listen.drain_timeout()` to finish, and the state is
//! saved again. Background tasks (housekeeping, integrity probe) are
//! supervised: a panic is logged and the task restarted ([`supervise`]).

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

use shield_core::{
    Action, Category, EventKind, Finding, Registry, SecurityEvent, Severity, Source, Stage,
};

use crate::handler::{spawn_connection_event, ConnEvent, ConnInfo};
use crate::mtls::ClientCert;
use crate::ratelimit::Counter;
use crate::reload::LiveState;
use crate::state::AppState;

/// Over-cap connections (`max_connections_per_ip`) answered with a `429`
/// at the same time; more are closed right after `accept`.
pub const OVER_CAP_RESPONDERS: usize = 64;
/// Same, per peer address (IPv6 per `rate_limit.ipv6_prefix`).
pub const OVER_CAP_RESPONDERS_PER_IP: usize = 4;
/// Time an over-cap connection gets for its TLS handshake, request head
/// and the `429`; then it is dropped.
pub const OVER_CAP_BUDGET: Duration = Duration::from_secs(1);
/// Longest wait for one save of the risk / quota state files at shutdown.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(3);
/// Housekeeping period.
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(60);
/// [`supervise`] backoff: first restart delay, cap, and the run time
/// after which a panic counts as a fresh failure again.
const SUPERVISE_MIN_BACKOFF: Duration = Duration::from_secs(1);
const SUPERVISE_MAX_BACKOFF: Duration = Duration::from_secs(60);
const SUPERVISE_RESET: Duration = Duration::from_secs(300);
/// The idle check runs this many times per `http2_idle_timeout_s`; a
/// connection is closed after that many consecutive quiet checks, i.e.
/// between 1x and 1.25x the timeout after its last stream ended.
const IDLE_CHECKS: u32 = 4;

/// Serves the API on `listener` until `shutdown` resolves, then saves the
/// risk / quota state, waits up to `listen.drain_timeout()` (20 s by
/// default) for in-flight connections to finish, and saves the state again.
///
/// Components the state runs without ([`AppState::disabled_components`])
/// are announced as `system.degraded` events when serving starts.
pub async fn serve(
    listener: TcpListener,
    state: AppState,
    tls: Option<TlsAcceptor>,
    shutdown: impl Future<Output = ()> + Send,
) -> std::io::Result<()> {
    serve_live(listener, LiveState::new(state), tls, shutdown).await
}

/// [`serve`] for a reloadable configuration: every request uses the
/// snapshot `live` holds when it arrives ([`LiveState::install`] swaps it).
/// Listener settings come from the snapshot current at the start.
pub async fn serve_live(
    listener: TcpListener,
    live: LiveState,
    tls: Option<TlsAcceptor>,
    shutdown: impl Future<Output = ()> + Send,
) -> std::io::Result<()> {
    let state = live.state();
    let limits = state.config().inbound.http.clone();
    let trusted = state.config().auto_block.trusted_proxies.clone();
    let drain = state.config().listen.drain_timeout();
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
    let h1_only = tls.is_none() && !limits.allow_h2c;
    if h1_only {
        builder = builder.http1_only();
    }

    let conn_limits = ConnLimits {
        handshake_timeout: Duration::from_secs(limits.header_read_timeout_s),
        idle: (limits.http2_idle_timeout_s > 0)
            .then(|| Duration::from_secs(limits.http2_idle_timeout_s)),
        max_age: (limits.max_connection_age_s > 0)
            .then(|| Duration::from_secs(limits.max_connection_age_s)),
        max_streams_per_sec: u64::from(limits.http2_max_streams_per_sec),
    };
    // Global open-connection cap (D4); `0` = none.
    let slots = (limits.max_connections > 0).then(|| {
        Arc::new(Semaphore::new(crate::clock::permits(
            limits.max_connections,
        )))
    });
    // Server-wide graceful shutdown: every connection task holds a
    // receiver; `closed()` resolves when the last one is gone.
    let (stop_tx, stop_rx) = watch::channel(());

    // Background tasks, restarted if they panic: a dead housekeeping task
    // would never prune the maps or save the state again.
    let (bg_stop, bg_stop_rx) = watch::channel(false);
    let housekeeping = {
        let live = live.clone();
        supervise("housekeeping", bg_stop_rx.clone(), move || {
            tokio::spawn(housekeeping_loop(live.clone()))
        })
    };
    let integrity = state.integrity_probe_runs().then(|| {
        let state = state.clone();
        supervise("integrity_probe", bg_stop_rx.clone(), move || {
            state
                .spawn_integrity_probe()
                .unwrap_or_else(|| tokio::spawn(async {}))
        })
    });
    for (component, reason) in state.disabled_components() {
        announce_degraded(state.registry(), component, reason).await;
    }
    let over_cap = OverCap {
        slots: Arc::new(Semaphore::new(OVER_CAP_RESPONDERS)),
        per_ip: Counter::new(
            OVER_CAP_RESPONDERS_PER_IP,
            state.config().inbound.rate_limit.ipv6_prefix,
        ),
        h1_only,
    };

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
                        &live.state(),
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
                        &live.state(),
                        peer.ip(),
                        ConnEvent::MaxConnectionsPerIp,
                        || format!("limit {}", limits.max_connections_per_ip),
                    );
                    // Not counted against `max_connections`: the answer
                    // has its own small, time-bounded budget.
                    drop(slot);
                    over_cap.answer(stream, peer, tls.clone());
                    continue;
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let conn = Conn {
            builder: builder.clone(),
            live: live.clone(),
            tls: tls.clone(),
            limits: conn_limits,
            stop: stop_rx.clone(),
            accepted: Instant::now(),
        };
        tokio::spawn(async move {
            let _slot = slot;
            let _conn_guard = conn_guard;
            conn.serve(stream, peer).await;
        });
    }

    let _ = bg_stop.send(true);
    housekeeping.abort();
    if let Some(h) = integrity {
        h.abort();
    }
    drop(listener);
    drop(stop_rx);
    let _ = stop_tx.send(());
    let drain_until = crate::clock::after(Instant::now(), drain);
    tracing::info!(
        open_connections = stop_tx.receiver_count(),
        drain_s = drain.as_secs(),
        "API listener stopped accepting; saving state, then waiting for in-flight requests"
    );
    // D45/D75/D68: save risk scores and quota counters so a restart neither
    // hands a probing principal a clean slate nor refills a spent token
    // quota. First right away (a supervisor may SIGKILL during the drain),
    // then again for what the drained requests changed.
    flush_state(&live.state()).await;
    tokio::select! {
        _ = stop_tx.closed() => tracing::info!("all API connections closed"),
        _ = tokio::time::sleep_until(drain_until) => tracing::warn!(
            open_connections = stop_tx.receiver_count(),
            "graceful shutdown timed out after {}s (listen.shutdown_grace_s); closing the remaining API connections",
            drain.as_secs()
        ),
    }
    flush_state(&live.state()).await;
    Ok(())
}

/// Housekeeping of the current snapshot (its rate limiters; the rest of
/// the state is shared by every snapshot).
async fn housekeeping_loop(live: LiveState) {
    let mut tick = tokio::time::interval(HOUSEKEEPING_EVERY);
    loop {
        tick.tick().await;
        live.state().housekeeping();
    }
}

/// Saves the risk / quota state off the async workers, waiting at most
/// [`FLUSH_TIMEOUT`].
async fn flush_state(state: &AppState) {
    let st = state.clone();
    let job = tokio::task::spawn_blocking(move || st.flush_state());
    if tokio::time::timeout(FLUSH_TIMEOUT, job).await.is_err() {
        tracing::warn!(
            "saving risk/quota state takes longer than {}s; continuing the shutdown",
            FLUSH_TIMEOUT.as_secs()
        );
    }
}

/// Runs the task `start()` returns and, each time it panics, logs the
/// panic as an error and starts a new one after a backoff (1 s, doubling
/// up to 60 s; back to 1 s after 5 minutes without a panic). Supervision
/// ends when the task returns, is cancelled, or `stop` is true. Aborting
/// the returned handle aborts the running task too.
pub fn supervise<F>(
    name: &'static str,
    mut stop: watch::Receiver<bool>,
    mut start: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut() -> tokio::task::JoinHandle<()> + Send + 'static,
{
    tokio::spawn(async move {
        let mut backoff = SUPERVISE_MIN_BACKOFF;
        loop {
            let started = Instant::now();
            let mut task = AbortOnDrop(start());
            let err = match (&mut task.0).await {
                Ok(()) => return,
                Err(e) if e.is_cancelled() => return,
                Err(e) => e,
            };
            if *stop.borrow() {
                return;
            }
            if started.elapsed() >= SUPERVISE_RESET {
                backoff = SUPERVISE_MIN_BACKOFF;
            }
            tracing::error!(
                task = name,
                error = %err,
                restart_in_s = backoff.as_secs(),
                "background task panicked; restarting it"
            );
            tokio::select! {
                () = tokio::time::sleep(backoff) => {}
                _ = stop.wait_for(|v| *v) => return,
            }
            backoff = (backoff * 2).min(SUPERVISE_MAX_BACKOFF);
        }
    })
}

/// Aborts the task when dropped (the supervisor was aborted).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Publishes one `system.degraded` event (severity high) saying that the
/// optional `component` is not running, and why. For components disabled
/// at startup (unreadable files, refused settings, bind failures).
pub async fn announce_degraded(registry: &Registry, component: &str, reason: &str) {
    let finding = Finding::deterministic(
        component.to_string(),
        "component_disabled",
        Category::DetectorFailure,
    )
    .with_stage(Stage::Transport)
    .with_evidence(reason);
    let ev = SecurityEvent::new(
        EventKind::SystemDegraded,
        Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(Severity::High)
    .with_findings(vec![finding])
    .with_reason(format!("{component} is not running: {reason}"));
    registry.publish(&ev).await;
}

/// Budget for answering connections over `max_connections_per_ip`.
struct OverCap {
    slots: Arc<Semaphore>,
    per_ip: Arc<Counter>,
    h1_only: bool,
}

impl OverCap {
    /// Answers `stream` with a `429` in its own task when the budget
    /// allows, else closes it at once.
    fn answer(&self, stream: TcpStream, peer: SocketAddr, tls: Option<TlsAcceptor>) {
        let Some(ip_slot) = self.per_ip.try_acquire(&peer.ip()) else {
            return;
        };
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            return;
        };
        let h1_only = self.h1_only;
        tokio::spawn(async move {
            let _slots = (slot, ip_slot);
            let _ =
                tokio::time::timeout(OVER_CAP_BUDGET, answer_over_cap(stream, tls, h1_only)).await;
        });
    }
}

/// `429 Too Many Requests` + `Retry-After: 1` for every request on the
/// connection, closed after the first answer (HTTP/1: `Connection: close`;
/// HTTP/2: GOAWAY). The caller bounds the time.
async fn answer_over_cap(stream: TcpStream, tls: Option<TlsAcceptor>, h1_only: bool) {
    let _ = stream.set_nodelay(true);
    let answered = Arc::new(Notify::new());
    let svc = {
        let answered = answered.clone();
        hyper::service::service_fn(move |_req: hyper::Request<Incoming>| {
            answered.notify_one();
            async {
                Ok::<_, std::convert::Infallible>(
                    crate::error::ApiError::rate_limited(1).into_response(),
                )
            }
        })
    };
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder.http1().keep_alive(false);
    builder.http2().max_concurrent_streams(1);
    match tls {
        Some(acceptor) => {
            let Ok(tls_stream) = acceptor.accept(stream).await else {
                return;
            };
            drive_once(
                builder.serve_connection(TokioIo::new(tls_stream), svc),
                &answered,
            )
            .await;
        }
        None => {
            if h1_only {
                builder = builder.http1_only();
            }
            drive_once(
                builder.serve_connection(TokioIo::new(stream), svc),
                &answered,
            )
            .await;
        }
    }
}

/// Drives `conn` and closes it gracefully once a request was answered.
async fn drive_once<I, S>(conn: auto::Connection<'_, I, S, TokioExecutor>, answered: &Notify)
where
    S: hyper::service::Service<hyper::Request<Incoming>, Response = axum::response::Response>,
    S::Future: Send + 'static,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => return,
        () = answered.notified() => conn.as_mut().graceful_shutdown(),
    }
    let _ = conn.await;
}

/// Per-connection limits (from `inbound.http`; the admin listener builds
/// its own, see `tls::serve_admin_with_drain`).
#[derive(Clone, Copy)]
pub(crate) struct ConnLimits {
    pub(crate) handshake_timeout: Duration,
    /// Close after this long without an open stream.
    pub(crate) idle: Option<Duration>,
    /// Close gracefully at this age.
    pub(crate) max_age: Option<Duration>,
    /// HTTP/2 streams per connection per second (`0` = no limit).
    pub(crate) max_streams_per_sec: u64,
}

/// Stream counters of one connection, shared with its request service.
pub(crate) struct ConnStats {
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
    pub(crate) fn new(max_streams_per_sec: u64) -> Self {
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
    pub(crate) fn open(self: &Arc<Self>, h2: bool) -> (StreamGuard, bool) {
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
pub(crate) struct StreamGuard(Arc<ConnStats>);

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Response body that keeps its stream counted as open until hyper drops
/// it. A plain wrapper (no allocation), delegating everything.
pub(crate) struct CountedBody {
    pub(crate) inner: Body,
    pub(crate) _stream: StreamGuard,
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
pub(crate) enum End<E> {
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
        let mut tick =
            tokio::time::interval_at(crate::clock::after(Instant::now(), period), period);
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
pub(crate) async fn drive<C, E>(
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
            Some(a) => tokio::time::sleep_until(crate::clock::after(accepted, a)).await,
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
    /// The configuration snapshot, loaded per request.
    live: LiveState,
    tls: Option<TlsAcceptor>,
    limits: ConnLimits,
    stop: watch::Receiver<()>,
    accepted: Instant,
}

impl Conn {
    async fn serve(self, stream: TcpStream, peer: SocketAddr) {
        let Conn {
            builder,
            live,
            tls,
            limits,
            stop,
            accepted,
        } = self;
        let is_tls = tls.is_some();
        let stats = Arc::new(ConnStats::new(limits.max_streams_per_sec));
        let make_svc = |client_cert: Option<Arc<ClientCert>>| {
            let stats = stats.clone();
            let live = live.clone();
            hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                // The snapshot current now serves this whole request.
                let router = live.router();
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
                // Verified by rustls during the handshake (mTLS). A
                // certificate rustls accepted but x509-parser cannot read
                // counts as one with no identity, so the identity
                // allowlist refuses it instead of being skipped.
                let client_cert = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|der| {
                        Arc::new(ClientCert::from_der(der).unwrap_or_else(|| {
                            tracing::debug!(%peer, "client certificate not parseable");
                            ClientCert {
                                identities: Vec::new(),
                            }
                        }))
                    });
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
                spawn_connection_event(&live.state(), peer.ip(), ConnEvent::H2StreamFlood, || {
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
        use rand::{RngExt, SeedableRng};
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

    // ------------------------------------------------ serve: caps, shutdown

    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_state(extra: &str) -> AppState {
        let cfg = shield_config::Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n\
                 history: {{ url: 'sqlite::memory:' }}\n{extra}"
            ),
            |_| None,
        )
        .unwrap();
        AppState::new(Arc::new(cfg), Registry::new()).unwrap()
    }

    struct Running {
        addr: SocketAddr,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        task: tokio::task::JoinHandle<std::io::Result<()>>,
    }

    async fn run(state: AppState, tls: Option<TlsAcceptor>) -> Running {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve(listener, state, tls, async {
            let _ = rx.await;
        }));
        Running {
            addr,
            stop: Some(tx),
            task,
        }
    }

    /// Reads until EOF or `wait`: (text, closed by the server).
    async fn read_until_close(c: &mut TcpStream, wait: Duration) -> (String, bool) {
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        let deadline = Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, c.read(&mut buf)).await {
                Err(_) => return (String::from_utf8_lossy(&out).into_owned(), false),
                Ok(Ok(0) | Err(_)) => return (String::from_utf8_lossy(&out).into_owned(), true),
                Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            }
        }
    }

    #[tokio::test]
    async fn over_per_ip_cap_gets_429_with_retry_after() {
        let r = run(
            test_state("inbound: { http: { max_connections_per_ip: 1 } }\n"),
            None,
        )
        .await;
        let _holder = TcpStream::connect(r.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut c = TcpStream::connect(r.addr).await.unwrap();
        c.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let (text, closed) = read_until_close(&mut c, Duration::from_secs(3)).await;
        let lower = text.to_ascii_lowercase();
        assert!(lower.starts_with("http/1.1 429"), "{text}");
        assert!(lower.contains("retry-after: 1"), "{text}");
        assert!(lower.contains("connection: close"), "{text}");
        assert!(closed, "closed after the answer");
    }

    /// A client that sends nothing cannot hold an answer slot longer than
    /// the budget; beyond the per-address budget connections are closed at
    /// once (flood path).
    #[tokio::test]
    async fn over_cap_answers_are_bounded_and_floods_dropped() {
        let r = run(
            test_state("inbound: { http: { max_connections_per_ip: 1 } }\n"),
            None,
        )
        .await;
        let _holder = TcpStream::connect(r.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut idle = Vec::new();
        for _ in 0..OVER_CAP_RESPONDERS_PER_IP {
            idle.push(TcpStream::connect(r.addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut extra = TcpStream::connect(r.addr).await.unwrap();
        let t = Instant::now();
        let (text, closed) = read_until_close(&mut extra, Duration::from_millis(800)).await;
        assert!(
            closed && text.is_empty(),
            "flood: closed without an answer: {text:?}"
        );
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );
        for mut c in idle {
            let (_, closed) = read_until_close(&mut c, OVER_CAP_BUDGET * 3).await;
            assert!(closed, "idle answer slot released within the budget");
        }
    }

    /// TLS listener: the 429 comes after the handshake.
    #[tokio::test]
    async fn over_per_ip_cap_gets_429_after_tls() {
        let dir = std::env::temp_dir().join(format!("shield-overcap-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        std::fs::write(dir.join("c.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("k.pem"), key.serialize_pem()).unwrap();
        let tls_cfg: shield_config::TlsConfig = serde_json::from_value(serde_json::json!({
            "cert": dir.join("c.pem"), "key": dir.join("k.pem"),
        }))
        .unwrap();
        let acceptor = crate::tls::acceptor(Some(&tls_cfg)).unwrap();
        let r = run(
            test_state("inbound: { http: { max_connections_per_ip: 1 } }\n"),
            acceptor,
        )
        .await;
        let _holder = TcpStream::connect(r.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let client = crate::tls::http_client_builder()
            .tls_danger_accept_invalid_certs(true)
            .no_proxy()
            .build()
            .unwrap();
        let resp = client
            .get(format!("https://{}/healthz", r.addr))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 429);
        assert_eq!(resp.headers()["retry-after"], "1");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Shutdown saves the quota state right away, while an in-flight
    /// request still holds the drain, and returns within the drain budget.
    #[tokio::test]
    async fn shutdown_saves_state_before_draining_and_respects_the_grace() {
        let dir = std::env::temp_dir().join(format!("shield-drain-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("sqlite://{}", dir.join("h.db").display());
        let cfg = shield_config::Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n\
                 history: {{ url: '{url}' }}\nlisten: {{ shutdown_grace_s: 3 }}\n"
            ),
            |_| None,
        )
        .unwrap();
        let drain = cfg.listen.drain_timeout();
        assert_eq!(drain, Duration::from_secs(2));
        let state = AppState::new(Arc::new(cfg), Registry::new()).unwrap();
        let mut r = run(state.clone(), None).await;
        // After the first housekeeping pass (at start, nothing to save).
        tokio::time::sleep(Duration::from_millis(100)).await;
        state
            .inner
            .quota
            .reserve("key:a", 10, 1_000)
            .unwrap()
            .settle(7);
        // An in-flight request: authenticated POST whose body never completes.
        let mut c = TcpStream::connect(r.addr).await.unwrap();
        c.write_all(
            b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\n\
              Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"model\":",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let state_file = dir.join(crate::quota::STATE_FILE);
        assert!(!state_file.exists());
        let t0 = Instant::now();
        let _ = r.stop.take().unwrap().send(());
        // Saved long before the drain ends, while the request is in flight.
        while !state_file.exists() {
            assert!(
                t0.elapsed() < Duration::from_secs(1),
                "state not saved first"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !r.task.is_finished(),
            "still draining the in-flight request"
        );
        tokio::time::timeout(drain + Duration::from_secs(2), &mut r.task)
            .await
            .expect("serve returns within the drain budget")
            .unwrap()
            .unwrap();
        assert!(
            t0.elapsed() >= drain - Duration::from_millis(100),
            "{:?}",
            t0.elapsed()
        );
        let saved = std::fs::read_to_string(&state_file).unwrap();
        assert!(saved.contains("key:a"), "{saved}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(start_paused = true)]
    async fn supervise_restarts_panicking_tasks_until_stopped() {
        let runs = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);
        let r = runs.clone();
        let h = supervise("test", stop_rx, move || {
            let n = r.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if n < 2 {
                    panic!("boom {n}");
                }
                std::future::pending::<()>().await
            })
        });
        // Two panics: restarted after 1 s, then after 2 s.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(runs.load(Ordering::SeqCst), 3);
        assert!(!h.is_finished());
        // Aborting the supervisor aborts the task it runs.
        h.abort();
        let _ = h.await;
        drop(stop_tx);

        // Stopped: a panic is not followed by a restart.
        let runs = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);
        let r = runs.clone();
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let mut go_rx = Some(go_rx);
        let h = supervise("test", stop_rx, move || {
            r.fetch_add(1, Ordering::SeqCst);
            let go = go_rx.take();
            tokio::spawn(async move {
                if let Some(go) = go {
                    let _ = go.await;
                }
                panic!("boom");
            })
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        stop_tx.send(true).unwrap();
        go_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("supervision ends")
            .unwrap();
        assert_eq!(runs.load(Ordering::SeqCst), 1);

        // A task that returns ends supervision.
        let (_stop_tx, stop_rx) = watch::channel(false);
        let h = supervise("test", stop_rx, || tokio::spawn(async {}));
        tokio::time::timeout(Duration::from_secs(1), h)
            .await
            .expect("ends")
            .unwrap();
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
