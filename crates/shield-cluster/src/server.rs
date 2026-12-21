//! The peer listener: serves only `POST /cluster/v1/changes`,
//! `POST /cluster/v1/blocks`, `POST /cluster/v1/usage` and
//! `POST /cluster/v1/halts`, each request authenticated (signature,
//! timestamp window, nonce, known sender) before its body is used.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use shield_block::halt::HaltBoard;
use shield_block::{AutoBlock, RemoteOutcome};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::peer::{Peer, Stop};
use crate::protocol::{
    digest, halt_digest, read_halts_at, read_signed, unix_ms_now, wire_halts, wire_snapshot,
    write_signed, AuthError, BlocksRequest, BlocksResponse, ChangesRequest, ChangesResponse,
    HaltsRequest, HaltsResponse, Signer, UsageRequest, UsageResponse, BLOCKS_PATH, CHANGES_PATH,
    HALTS_PATH, MAX_BATCH, MAX_REQUEST_BODY, MAX_SKEW, MAX_USAGE_ENTRIES, USAGE_PATH, VERSION,
};
use crate::usage::{decode, UsageExchange};

/// Open connections in total / per address.
const MAX_CONNECTIONS: usize = 64;
const MAX_CONNECTIONS_PER_IP: usize = 16;
/// TLS handshake, request head and body must arrive within this.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections are closed gracefully at this age.
const MAX_CONNECTION_AGE: Duration = Duration::from_secs(300);
/// Refused requests per address and minute before the address is answered
/// with 429 without any further work. (Per address, not per IPv6 /64:
/// peers that share a subnet must not share a throttle with whatever else
/// is on it. The throttle only saves work; the shared secret is not
/// guessable.)
const MAX_REFUSALS_PER_MINUTE: u32 = 30;
/// Window of [`MAX_REFUSALS_PER_MINUTE`].
const REFUSAL_WINDOW: Duration = Duration::from_secs(60);
/// Addresses whose refusals are counted at once. When the table is full
/// of addresses refused within the last minute, a new address is not
/// counted (it is refused normally, just not throttled): the table never
/// grows beyond this, whatever number of addresses sends requests.
const MAX_REFUSAL_CLIENTS: usize = 4096;
/// Nonces remembered (each for twice the clock-skew window).
const NONCE_CAP: usize = 100_000;
/// Rejection / cap warnings.
const WARN_EVERY: Duration = Duration::from_secs(60);

pub(crate) struct Server {
    pub(crate) node: String,
    pub(crate) signer: Signer,
    pub(crate) blocks: Arc<AutoBlock>,
    pub(crate) peers: HashMap<String, Arc<Peer>>,
    /// `cluster.share` shares something.
    pub(crate) share: bool,
    /// The proxy's side of shared usage, once attached
    /// ([`crate::Cluster::share_usage`]).
    pub(crate) usage: OnceLock<Arc<dyn UsageExchange>>,
    /// The kill switch, once attached ([`crate::Cluster::share_halts`]).
    pub(crate) halts: OnceLock<Arc<HaltBoard>>,
    nonces: Mutex<NonceCache>,
    pub(crate) rejected: AtomicU64,
    pub(crate) last_rejection: Mutex<Option<String>>,
    refusals: Mutex<Refusals>,
    warn: Mutex<(Option<Instant>, u64)>,
    /// Restarts of the listener task after a panic, and the latest one.
    pub(crate) restarts: AtomicU64,
    pub(crate) last_task_error: Mutex<Option<String>>,
    /// Debug builds only: the listener panics at its next connection.
    #[cfg(debug_assertions)]
    pub(crate) panic_listener: std::sync::atomic::AtomicBool,
}

/// Refused requests per address within the current minute (bounded, see
/// [`MAX_REFUSAL_CLIENTS`]).
struct Refusals {
    /// Canonical address -> (start of its minute, refusals).
    by_client: HashMap<IpAddr, (Instant, u32)>,
    /// No entry's minute ends before this (a lower bound), so a full table
    /// is only swept when the sweep can free something.
    next_expiry: Instant,
}

impl Refusals {
    fn new() -> Self {
        Self {
            by_client: HashMap::new(),
            next_expiry: Instant::now(),
        }
    }

    /// Counts a refusal of `client` at `now` (not counted when the table
    /// is full of live entries).
    fn count(&mut self, client: IpAddr, now: Instant) {
        if !self.by_client.contains_key(&client) {
            if self.by_client.len() >= MAX_REFUSAL_CLIENTS {
                if now < self.next_expiry {
                    return;
                }
                self.by_client
                    .retain(|_, (start, _)| now.duration_since(*start) < REFUSAL_WINDOW);
                self.next_expiry = self
                    .by_client
                    .values()
                    .map(|(start, _)| *start + REFUSAL_WINDOW)
                    .min()
                    .unwrap_or(now);
                if self.by_client.len() >= MAX_REFUSAL_CLIENTS {
                    return;
                }
            }
            self.next_expiry = self.next_expiry.min(now + REFUSAL_WINDOW);
        }
        let e = self.by_client.entry(client).or_insert((now, 0));
        if now.duration_since(e.0) >= REFUSAL_WINDOW {
            *e = (now, 0);
        }
        e.1 = e.1.saturating_add(1);
    }

    /// `client` was refused too often within its current minute.
    fn throttled(&self, client: IpAddr, now: Instant) -> bool {
        self.by_client.get(&client).is_some_and(|(start, n)| {
            now.duration_since(*start) < REFUSAL_WINDOW && *n >= MAX_REFUSALS_PER_MINUTE
        })
    }
}

impl Server {
    pub(crate) fn new(
        node: String,
        signer: Signer,
        blocks: Arc<AutoBlock>,
        peers: HashMap<String, Arc<Peer>>,
        share: bool,
    ) -> Self {
        Self {
            node,
            signer,
            blocks,
            peers,
            share,
            usage: OnceLock::new(),
            halts: OnceLock::new(),
            nonces: Mutex::new(NonceCache::default()),
            rejected: AtomicU64::new(0),
            last_rejection: Mutex::new(None),
            refusals: Mutex::new(Refusals::new()),
            warn: Mutex::new((None, 0)),
            restarts: AtomicU64::new(0),
            last_task_error: Mutex::new(None),
            #[cfg(debug_assertions)]
            panic_listener: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Too many refused requests from `ip` this minute.
    fn throttled(&self, ip: IpAddr) -> bool {
        self.refusals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .throttled(ip.to_canonical(), Instant::now())
    }

    /// Counts and (rate-limited) logs a refused request. Never logs
    /// headers or bodies.
    fn refuse(&self, ip: IpAddr, status: StatusCode, reason: &str) -> Response<Full<Bytes>> {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        *self
            .last_rejection
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(format!("{reason} (from {ip})"));
        self.refusals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .count(ip.to_canonical(), Instant::now());
        let mut w = self.warn.lock().unwrap_or_else(|e| e.into_inner());
        if w.0.is_some_and(|at| at.elapsed() < WARN_EVERY) {
            w.1 += 1;
        } else {
            tracing::warn!(
                peer_ip = %ip,
                reason,
                refused_since_last_warning = w.1,
                "cluster listener refused a request"
            );
            *w = (Some(Instant::now()), 0);
        }
        plain(status, reason)
    }

    async fn handle(&self, req: Request<Incoming>, ip: IpAddr) -> Response<Full<Bytes>> {
        if self.throttled(ip) {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return plain(StatusCode::TOO_MANY_REQUESTS, "too many refused requests");
        }
        let path = req.uri().path().to_string();
        if req.method() != Method::POST
            || (path != CHANGES_PATH
                && path != BLOCKS_PATH
                && path != USAGE_PATH
                && path != HALTS_PATH)
        {
            return self.refuse(ip, StatusCode::NOT_FOUND, "not found");
        }
        let too_long = req
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|n| n > MAX_REQUEST_BODY as u64);
        if too_long {
            return self.refuse(ip, StatusCode::PAYLOAD_TOO_LARGE, "body too large");
        }
        let signed = match read_signed(req.headers()) {
            Ok(s) => s,
            Err(e) => return self.refuse(ip, StatusCode::UNAUTHORIZED, e.as_str()),
        };
        let Some(peer) = self.peers.get(&signed.node).cloned() else {
            return self.refuse(
                ip,
                StatusCode::UNAUTHORIZED,
                AuthError::UnknownSender.as_str(),
            );
        };
        let body = Limited::new(req.into_body(), MAX_REQUEST_BODY);
        let body = match tokio::time::timeout(IO_TIMEOUT, body.collect()).await {
            Ok(Ok(b)) => b.to_bytes(),
            Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
                return self.refuse(ip, StatusCode::PAYLOAD_TOO_LARGE, "body too large")
            }
            Ok(Err(_)) => return plain(StatusCode::BAD_REQUEST, "unreadable body"),
            Err(_) => return self.refuse(ip, StatusCode::REQUEST_TIMEOUT, "body timeout"),
        };
        let now = unix_ms_now();
        if let Err(e) = self
            .signer
            .verify_request(&signed, "POST", &path, &body, now)
        {
            return self.refuse(ip, StatusCode::UNAUTHORIZED, e.as_str());
        }
        let fresh = self
            .nonces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(&signed.nonce, now);
        match fresh {
            Nonce::Fresh => {}
            Nonce::Replayed => {
                return self.refuse(ip, StatusCode::UNAUTHORIZED, "replayed nonce");
            }
            Nonce::Full => {
                return plain(StatusCode::SERVICE_UNAVAILABLE, "busy");
            }
        }
        let result = if path == CHANGES_PATH {
            self.changes(&peer, &body)
        } else if path == USAGE_PATH {
            if !self.share {
                // Permanent for the sender: this instance shares no usage.
                return plain(StatusCode::NOT_FOUND, "usage sharing is off here");
            }
            let Some(exchange) = self.usage.get().cloned() else {
                // The proxy is still starting: the sender retries soon.
                return plain(StatusCode::SERVICE_UNAVAILABLE, "usage sharing not ready");
            };
            self.usage(&peer, exchange.as_ref(), &body)
        } else if path == HALTS_PATH {
            let Some(board) = self.halts.get().cloned() else {
                // The proxy is still starting: the sender retries soon.
                return plain(StatusCode::SERVICE_UNAVAILABLE, "halts not ready");
            };
            // Taking halts writes the halt record: off the async workers.
            let (node, peer) = (self.node.clone(), peer.clone());
            tokio::task::spawn_blocking(move || halt_list(&node, &peer, &board, &body))
                .await
                .unwrap_or(Err("halts not taken"))
        } else {
            self.block_list(&body)
        };
        let (status, out) = match result {
            Ok(out) => (StatusCode::OK, out),
            Err(reason) => return self.refuse(ip, StatusCode::BAD_REQUEST, reason),
        };
        let s = self
            .signer
            .sign_response(&self.node, &signed.nonce, status.as_u16(), &path, &out);
        let mut resp = Response::new(Full::new(Bytes::from(out)));
        *resp.status_mut() = status;
        write_signed(resp.headers_mut(), &s);
        resp.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        resp
    }

    fn changes(&self, peer: &Peer, body: &[u8]) -> Result<Vec<u8>, &'static str> {
        let req: ChangesRequest = serde_json::from_slice(body).map_err(|_| "unreadable changes")?;
        if req.v != VERSION {
            return Err("unsupported protocol version");
        }
        if req.changes.len() > MAX_BATCH {
            return Err("too many changes in one request");
        }
        let mut out = ChangesResponse::default();
        let now = unix_ms_now();
        for wc in &req.changes {
            let change = match wc.to_change_at(now) {
                Ok(c) => c,
                Err(why) => {
                    out.invalid += 1;
                    tracing::warn!(
                        cluster_peer = %peer.name,
                        reason = %why,
                        "cluster change from a peer refused"
                    );
                    continue;
                }
            };
            match self.blocks.apply_remote(&change, &peer.name) {
                RemoteOutcome::Applied => out.applied += 1,
                RemoteOutcome::Duplicate => out.duplicate += 1,
                RemoteOutcome::Stale => out.stale += 1,
                RemoteOutcome::Ignored => out.ignored += 1,
            }
        }
        peer.received
            .fetch_add(u64::from(out.applied), Ordering::Relaxed);
        peer.stale
            .fetch_add(u64::from(out.stale), Ordering::Relaxed);
        Ok(serde_json::to_vec(&out).unwrap_or_default())
    }

    fn usage(
        &self,
        peer: &Peer,
        exchange: &dyn UsageExchange,
        body: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        let req: UsageRequest = serde_json::from_slice(body).map_err(|_| "unreadable usage")?;
        if req.v != VERSION {
            return Err("unsupported protocol version");
        }
        if req.len() > MAX_USAGE_ENTRIES {
            return Err("too many usage entries in one request");
        }
        let mut out = UsageResponse {
            v: VERSION,
            ..Default::default()
        };
        // A retry of a request applied before (its answer was lost) is
        // acknowledged without counting the usage twice.
        if !peer.usage_seen.fresh(req.boot, req.seq) {
            out.duplicate = true;
            return Ok(serde_json::to_vec(&out).unwrap_or_default());
        }
        let (usage, invalid) = decode(&req, Instant::now());
        out.invalid = invalid;
        if invalid > 0 {
            tracing::warn!(cluster_peer = %peer.name, invalid, "cluster usage entries from a peer refused");
        }
        let done = exchange.apply(&peer.name, usage);
        out.applied = done.applied;
        out.dropped = done.dropped;
        peer.usage_counters
            .received
            .fetch_add(u64::from(done.applied), Ordering::Relaxed);
        peer.usage_counters
            .refused
            .fetch_add(u64::from(done.dropped + invalid), Ordering::Relaxed);
        Ok(serde_json::to_vec(&out).unwrap_or_default())
    }

    fn block_list(&self, body: &[u8]) -> Result<Vec<u8>, &'static str> {
        let req: BlocksRequest = serde_json::from_slice(body).map_err(|_| "unreadable request")?;
        if req.v != VERSION {
            return Err("unsupported protocol version");
        }
        let snap = self.blocks.replication_snapshot();
        let d = digest(&snap);
        let same = d == req.digest;
        let (blocks, tombstones) = if same {
            (Vec::new(), Vec::new())
        } else {
            wire_snapshot(&snap)
        };
        let resp = BlocksResponse {
            v: VERSION,
            node: self.node.clone(),
            digest: d,
            same,
            blocks,
            tombstones,
        };
        Ok(serde_json::to_vec(&resp).unwrap_or_default())
    }
}

fn plain(status: StatusCode, text: &str) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(format!("{text}\n"))));
    *r.status_mut() = status;
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

enum Nonce {
    Fresh,
    Replayed,
    Full,
}

/// Nonces seen within the acceptance window (a message is acceptable for
/// at most twice [`MAX_SKEW`] after it arrives), bounded: when full, new
/// messages are refused (never a replay accepted).
#[derive(Default)]
struct NonceCache {
    seen: HashMap<String, i64>,
    order: VecDeque<(i64, String)>,
}

impl NonceCache {
    fn insert(&mut self, nonce: &str, now_ms: i64) -> Nonce {
        while let Some((exp, _)) = self.order.front() {
            if *exp > now_ms {
                break;
            }
            if let Some((exp, n)) = self.order.pop_front() {
                if self.seen.get(&n) == Some(&exp) {
                    self.seen.remove(&n);
                }
            }
        }
        if self.seen.contains_key(nonce) {
            return Nonce::Replayed;
        }
        if self.seen.len() >= NONCE_CAP {
            return Nonce::Full;
        }
        let keep = i64::try_from(MAX_SKEW.as_millis() * 2).unwrap_or(i64::MAX);
        let exp = now_ms.saturating_add(keep);
        self.seen.insert(nonce.to_string(), exp);
        self.order.push_back((exp, nonce.to_string()));
        Nonce::Fresh
    }
}

/// One slot per open connection of an address.
struct IpSlot {
    ip: IpAddr,
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl IpSlot {
    fn acquire(open: &Arc<Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr) -> Option<Self> {
        let mut m = open.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(ip).or_insert(0);
        if *n >= MAX_CONNECTIONS_PER_IP {
            return None;
        }
        *n += 1;
        Some(Self {
            ip,
            open: open.clone(),
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut m = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

/// Merges the caller's halts, then answers with this instance's (or
/// `same`). Merging first lets one request carry a halt both ways.
fn halt_list(
    node: &str,
    peer: &Peer,
    board: &HaltBoard,
    body: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let req: HaltsRequest = serde_json::from_slice(body).map_err(|_| "unreadable halts")?;
    if req.v != VERSION {
        return Err("unsupported protocol version");
    }
    let (remote, bad) = read_halts_at(&req.halts, &req.tombstones, unix_ms_now());
    if bad > 0 {
        board.note_unreadable(bad);
        tracing::warn!(cluster_peer = %peer.name, unreadable = bad, "cluster peer sent halts that cannot be read or are stamped too far ahead of this clock; skipped");
    }
    let applied = board.merge_remote(&remote, &peer.name);
    peer.halts_received
        .fetch_add(applied as u64, Ordering::Relaxed);
    let own = board.replication_snapshot();
    let d = halt_digest(&own);
    let same = d == req.digest;
    let (halts, tombstones) = if same {
        (Vec::new(), Vec::new())
    } else {
        wire_halts(&own)
    };
    let resp = HaltsResponse {
        v: VERSION,
        node: node.to_string(),
        digest: d,
        same,
        halts,
        tombstones,
    };
    Ok(serde_json::to_vec(&resp).unwrap_or_default())
}

/// Accepts connections until shutdown is asked for; open connections are
/// then closed gracefully.
pub(crate) async fn serve(
    server: Arc<Server>,
    listener: Arc<TcpListener>,
    tls: Option<TlsAcceptor>,
    mut stop: Stop,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let (close_tx, close_rx) = watch::channel(false);
    let mut capped: (Option<Instant>, u64) = (None, 0);
    loop {
        if stop.borrow().is_some() {
            break;
        }
        let (stream, peer) = tokio::select! {
            res = listener.accept() => match res {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "cluster listener accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            changed = stop.changed() => {
                if changed.is_err() {
                    break;
                }
                continue;
            }
        };
        #[cfg(debug_assertions)]
        if server.panic_listener.swap(false, Ordering::Relaxed) {
            panic!("cluster listener panic requested by a test");
        }
        let ip = peer.ip().to_canonical();
        let ip_slot = IpSlot::acquire(&per_ip, ip);
        let slot = ip_slot
            .as_ref()
            .and_then(|_| slots.clone().try_acquire_owned().ok());
        let (Some(ip_slot), Some(slot)) = (ip_slot, slot) else {
            drop(stream);
            capped.1 += 1;
            if capped.0.is_none_or(|t| t.elapsed() >= WARN_EVERY) {
                tracing::warn!(peer_ip = %ip, refused = capped.1, "cluster listener connection cap reached; connections closed");
                capped = (Some(Instant::now()), 0);
            }
            continue;
        };
        let _ = stream.set_nodelay(true);
        let server = server.clone();
        let tls = tls.clone();
        let close = close_rx.clone();
        tokio::spawn(async move {
            let _caps = (ip_slot, slot);
            match tls {
                None => connection(server, TokioIo::new(stream), ip, close).await,
                Some(acceptor) => {
                    match tokio::time::timeout(IO_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(s)) => connection(server, TokioIo::new(s), ip, close).await,
                        Ok(Err(e)) => {
                            tracing::debug!(peer_ip = %ip, error = %e, "cluster TLS handshake failed")
                        }
                        Err(_) => tracing::debug!(peer_ip = %ip, "cluster TLS handshake timed out"),
                    }
                }
            }
        });
    }
    drop(listener);
    let _ = close_tx.send(true);
}

async fn connection<I>(
    server: Arc<Server>,
    io: TokioIo<I>,
    ip: IpAddr,
    mut close: watch::Receiver<bool>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
        let server = server.clone();
        async move { Ok::<_, Infallible>(server.handle(req, ip).await) }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(IO_TIMEOUT)
        .keep_alive(true)
        .serve_connection(io, svc);
    tokio::pin!(conn);
    let age = tokio::time::sleep(MAX_CONNECTION_AGE);
    tokio::pin!(age);
    let mut closing = false;
    loop {
        tokio::select! {
            res = conn.as_mut() => {
                if let Err(e) = res {
                    tracing::debug!(peer_ip = %ip, error = %e, "cluster connection error");
                }
                return;
            }
            _ = &mut age, if !closing => {
                conn.as_mut().graceful_shutdown();
                closing = true;
            }
            changed = close.changed(), if !closing => {
                let _ = changed;
                conn.as_mut().graceful_shutdown();
                closing = true;
            }
        }
    }
}

/// The address the listener is bound to (for stats).
pub(crate) fn local_addr(l: &TcpListener) -> Option<SocketAddr> {
    l.local_addr().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Secret;
    use std::net::Ipv6Addr;

    fn server() -> Server {
        let blocks = Arc::new(AutoBlock::with_options(
            &shield_config::AutoBlockConfig::default(),
            None,
            Default::default(),
        ));
        let signer = Signer::new(Secret::new(vec![7u8; 32]).unwrap());
        Server::new("a".into(), signer, blocks, HashMap::new(), true)
    }

    fn tracked(s: &Server) -> usize {
        s.refusals.lock().unwrap().by_client.len()
    }

    /// Refusals before authentication are counted in a bounded table,
    /// however many addresses send them within a minute.
    #[test]
    fn refused_addresses_are_counted_in_a_bounded_table() {
        let s = server();
        let first: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        for _ in 0..MAX_REFUSALS_PER_MINUTE {
            assert!(!s.throttled(first));
            s.refuse(first, StatusCode::UNAUTHORIZED, "test");
        }
        assert!(s.throttled(first));
        for i in 0..20_000u128 {
            let ip = IpAddr::V6(Ipv6Addr::from((0x2001_0db8_u128 << 96) | (i << 64) | 7));
            s.refuse(ip, StatusCode::UNAUTHORIZED, "test");
        }
        assert!(tracked(&s) <= 4096, "{} addresses tracked", tracked(&s));
        assert_eq!(MAX_REFUSAL_CLIENTS, 4096);
        // Tracked addresses are still counted and throttled.
        assert!(s.throttled(first));
        // Per address: a peer that shares the /64 (or a NAT-free subnet) is
        // not throttled by another address's refusals; IPv4-mapped is IPv4.
        assert!(!s.throttled("2001:db8:1:2::2".parse().unwrap()));
        let mut r = Refusals::new();
        let t0 = Instant::now();
        let v4: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        for _ in 0..MAX_REFUSALS_PER_MINUTE {
            r.count(v4.to_canonical(), t0);
        }
        assert!(r.throttled("192.0.2.7".parse().unwrap(), t0));
        assert!(!r.throttled("192.0.2.8".parse().unwrap(), t0));
        // A minute later the count starts again.
        let later = t0 + REFUSAL_WINDOW;
        assert!(!r.throttled("192.0.2.7".parse().unwrap(), later));
    }

    /// A full table makes room once entries are older than a minute, and
    /// is swept only when that can free something.
    #[test]
    fn a_full_refusal_table_is_swept_when_entries_expire() {
        let mut r = Refusals::new();
        let t0 = Instant::now();
        for i in 0..MAX_REFUSAL_CLIENTS as u32 {
            r.count(IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i)), t0);
        }
        let new = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        r.count(new, t0 + Duration::from_secs(30));
        assert!(!r.by_client.contains_key(&new), "full of live entries");
        assert_eq!(r.next_expiry, t0 + REFUSAL_WINDOW);
        r.count(new, t0 + REFUSAL_WINDOW);
        assert_eq!(r.by_client.len(), 1);
        assert!(r.by_client.contains_key(&new));
    }

    #[test]
    fn nonces_are_single_use_within_the_window() {
        let mut c = NonceCache::default();
        assert!(matches!(c.insert("a", 1_000), Nonce::Fresh));
        assert!(matches!(c.insert("a", 2_000), Nonce::Replayed));
        // Forgotten after twice the window (the timestamp check refuses
        // the message by then anyway).
        let later = 1_000 + 2 * MAX_SKEW.as_millis() as i64 + 1;
        assert!(matches!(c.insert("a", later), Nonce::Fresh));
    }
}
