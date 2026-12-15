//! The peer listener: serves only `POST /cluster/v1/changes` and
//! `POST /cluster/v1/blocks`, each request authenticated (signature,
//! timestamp window, nonce, known sender) before its body is used.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use shield_block::{AutoBlock, RemoteOutcome};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::peer::{Peer, Stop};
use crate::protocol::{
    digest, read_signed, unix_ms_now, wire_snapshot, write_signed, AuthError, BlocksRequest,
    BlocksResponse, ChangesRequest, ChangesResponse, Signer, BLOCKS_PATH, CHANGES_PATH, MAX_BATCH,
    MAX_REQUEST_BODY, MAX_SKEW, VERSION,
};

/// Open connections in total / per address.
const MAX_CONNECTIONS: usize = 64;
const MAX_CONNECTIONS_PER_IP: usize = 16;
/// TLS handshake, request head and body must arrive within this.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections are closed gracefully at this age.
const MAX_CONNECTION_AGE: Duration = Duration::from_secs(300);
/// Refused requests per address and minute before the address is answered
/// with 429 without any further work.
const MAX_REFUSALS_PER_MINUTE: u32 = 30;
/// Nonces remembered (each for twice the clock-skew window).
const NONCE_CAP: usize = 100_000;
/// Rejection / cap warnings.
const WARN_EVERY: Duration = Duration::from_secs(60);

pub(crate) struct Server {
    pub(crate) node: String,
    pub(crate) signer: Signer,
    pub(crate) blocks: Arc<AutoBlock>,
    pub(crate) peers: HashMap<String, Arc<Peer>>,
    nonces: Mutex<NonceCache>,
    pub(crate) rejected: AtomicU64,
    pub(crate) last_rejection: Mutex<Option<String>>,
    refusals: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    warn: Mutex<(Option<Instant>, u64)>,
    /// Restarts of the listener task after a panic, and the latest one.
    pub(crate) restarts: AtomicU64,
    pub(crate) last_task_error: Mutex<Option<String>>,
    /// Debug builds only: the listener panics at its next connection.
    #[cfg(debug_assertions)]
    pub(crate) panic_listener: std::sync::atomic::AtomicBool,
}

impl Server {
    pub(crate) fn new(
        node: String,
        signer: Signer,
        blocks: Arc<AutoBlock>,
        peers: HashMap<String, Arc<Peer>>,
    ) -> Self {
        Self {
            node,
            signer,
            blocks,
            peers,
            nonces: Mutex::new(NonceCache::default()),
            rejected: AtomicU64::new(0),
            last_rejection: Mutex::new(None),
            refusals: Mutex::new(HashMap::new()),
            warn: Mutex::new((None, 0)),
            restarts: AtomicU64::new(0),
            last_task_error: Mutex::new(None),
            #[cfg(debug_assertions)]
            panic_listener: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Too many refused requests from `ip` this minute.
    fn throttled(&self, ip: IpAddr) -> bool {
        let r = self.refusals.lock().unwrap_or_else(|e| e.into_inner());
        r.get(&ip).is_some_and(|(start, n)| {
            start.elapsed() < Duration::from_secs(60) && *n >= MAX_REFUSALS_PER_MINUTE
        })
    }

    /// Counts and (rate-limited) logs a refused request. Never logs
    /// headers or bodies.
    fn refuse(&self, ip: IpAddr, status: StatusCode, reason: &str) -> Response<Full<Bytes>> {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        *self
            .last_rejection
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(format!("{reason} (from {ip})"));
        {
            let mut r = self.refusals.lock().unwrap_or_else(|e| e.into_inner());
            if r.len() > 10_000 {
                r.retain(|_, (start, _)| start.elapsed() < Duration::from_secs(60));
            }
            let e = r.entry(ip).or_insert((Instant::now(), 0));
            if e.0.elapsed() >= Duration::from_secs(60) {
                *e = (Instant::now(), 0);
            }
            e.1 = e.1.saturating_add(1);
        }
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
        if req.method() != Method::POST || (path != CHANGES_PATH && path != BLOCKS_PATH) {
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
        for wc in &req.changes {
            let Ok(change) = wc.to_change() else {
                out.invalid += 1;
                continue;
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
