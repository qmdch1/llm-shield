//! One peer: its change queue, the sender task that pushes changes, the
//! comparison task that repairs, the halt exchange, and their counters.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use shield_block::halt::HaltBoard;
use shield_block::{AutoBlock, Change, MergeOutcome, ReplicationSnapshot};
use shield_core::datetime::UtcDateTime;
use tokio::sync::{watch, Notify};
use tokio::time::{sleep, sleep_until, Instant};

use crate::protocol::{
    digest, halts_request, read_halts_at, read_signed, read_snapshot_at, unix_ms_now, write_signed,
    BlocksRequest, BlocksResponse, ChangesRequest, ChangesResponse, HaltsResponse, Signer,
    WireChange, BLOCKS_PATH, CHANGES_PATH, HALTS_PATH, MAX_BATCH, MAX_REQUEST_BODY,
    MAX_RESPONSE_BODY, VERSION,
};
use crate::queue::Queue;
use crate::usage::{Backlog, Seen, UsageCounters};
use crate::{PeerStats, Timing};

/// Failure warnings per peer.
const WARN_EVERY: Duration = Duration::from_secs(60);
/// Pause between attempts while flushing at shutdown.
const SHUTDOWN_RETRY: Duration = Duration::from_millis(100);
/// Time to flush once every handle is gone without a shutdown.
const ORPHAN_BUDGET: Duration = Duration::from_secs(1);
const MAX_ERROR_CHARS: usize = 200;
/// Records merged per lock acquisition during a comparison.
const MERGE_CHUNK: usize = 1000;

/// What the tasks of every peer share.
pub(crate) struct Link {
    pub(crate) node: String,
    pub(crate) signer: Signer,
    pub(crate) client: reqwest::Client,
    pub(crate) blocks: Arc<AutoBlock>,
    pub(crate) timing: Timing,
    pub(crate) sync_interval: Duration,
}

/// State and counters of one peer.
pub(crate) struct Peer {
    pub(crate) name: String,
    pub(crate) url: String,
    pub(crate) queue: Queue<Arc<Change>>,
    /// Usage waiting to be sent to this peer (`cluster.share`).
    pub(crate) usage: Backlog,
    /// Sequence number of the latest usage request to this peer.
    pub(crate) usage_seq: AtomicU64,
    pub(crate) usage_counters: UsageCounters,
    /// The latest usage request applied from this peer.
    pub(crate) usage_seen: Seen,
    connected: AtomicBool,
    sent: AtomicU64,
    failed: AtomicU64,
    last_error: Mutex<Option<String>>,
    last_sync: Mutex<Option<UtcDateTime>>,
    /// Changes received from this peer that changed the state here.
    pub(crate) received: AtomicU64,
    /// Changes received from this peer that were already known here.
    pub(crate) stale: AtomicU64,
    /// Restarts of this peer's sender and comparison tasks after a panic.
    pub(crate) restarts: AtomicU64,
    adopted: AtomicU64,
    released: AtomicU64,
    /// Asks the comparison task for a comparison now (after a reconnect).
    sync_now: Notify,
    /// Asks the halt task for an exchange now (a halt changed here, or
    /// after a reconnect).
    pub(crate) halt_now: Notify,
    /// Halt changes taken from this peer, failed halt exchanges and the
    /// latest failure.
    pub(crate) halts_received: AtomicU64,
    halt_failed: AtomicU64,
    halt_last_error: Mutex<Option<String>>,
    halt_warn: Mutex<Warn>,
    warn: Mutex<Warn>,
    /// Debug builds only: the sender panics before its next request.
    #[cfg(debug_assertions)]
    pub(crate) panic_sender: AtomicBool,
    /// Debug builds only: the comparison task panics before its next run.
    #[cfg(debug_assertions)]
    pub(crate) panic_sync: AtomicBool,
}

#[derive(Default)]
struct Warn {
    last: Option<Instant>,
    unreported: u64,
}

impl Peer {
    pub(crate) fn new(name: String, url: String, capacity: usize, usage_keys: usize) -> Self {
        Self {
            name,
            url,
            queue: Queue::new(capacity),
            usage: Backlog::new(usage_keys),
            usage_seq: AtomicU64::new(0),
            usage_counters: UsageCounters::default(),
            usage_seen: Seen::default(),
            connected: AtomicBool::new(false),
            sent: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            last_error: Mutex::new(None),
            last_sync: Mutex::new(None),
            received: AtomicU64::new(0),
            stale: AtomicU64::new(0),
            restarts: AtomicU64::new(0),
            adopted: AtomicU64::new(0),
            released: AtomicU64::new(0),
            sync_now: Notify::new(),
            halt_now: Notify::new(),
            halts_received: AtomicU64::new(0),
            halt_failed: AtomicU64::new(0),
            halt_last_error: Mutex::new(None),
            halt_warn: Mutex::new(Warn::default()),
            warn: Mutex::new(Warn::default()),
            #[cfg(debug_assertions)]
            panic_sender: AtomicBool::new(false),
            #[cfg(debug_assertions)]
            panic_sync: AtomicBool::new(false),
        }
    }

    /// The peer's sender (`sender: true`) or comparison task panicked and
    /// is restarted: counted, named in `last_error`; after a sender panic
    /// the link is shown as not connected until a request succeeds again
    /// (which also starts a comparison). A change that was being sent at
    /// two sender panics in a row is given up (counted in `dropped`) so
    /// one change cannot stop the peer's queue for good.
    pub(crate) fn task_panicked(
        &self,
        sender: bool,
        why: &str,
        last_head: &mut Option<Arc<Change>>,
    ) {
        self.restarts.fetch_add(1, Ordering::Relaxed);
        let what = if sender { "sender" } else { "comparison" };
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(format!("{what} task panicked ({}); restarted", clip(why)));
        if !sender {
            return;
        }
        self.connected.store(false, Ordering::Relaxed);
        let head = self.queue.first_in_flight();
        let repeat = head
            .as_ref()
            .zip(last_head.as_ref())
            .is_some_and(|(a, b)| Arc::ptr_eq(a, b));
        if repeat {
            self.queue.give_up_first();
            *last_head = None;
        } else {
            *last_head = head;
        }
    }

    pub(crate) fn stats(&self) -> PeerStats {
        PeerStats {
            name: self.name.clone(),
            url: self.url.clone(),
            connected: self.connected.load(Ordering::Relaxed),
            queued: self.queue.len(),
            sent: self.sent.load(Ordering::Relaxed),
            dropped: self.queue.dropped(),
            failed: self.failed.load(Ordering::Relaxed),
            last_error: self
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            last_sync: *self.last_sync.lock().unwrap_or_else(|e| e.into_inner()),
            received: self.received.load(Ordering::Relaxed),
            stale: self.stale.load(Ordering::Relaxed),
            restarts: self.restarts.load(Ordering::Relaxed),
            adopted: self.adopted.load(Ordering::Relaxed),
            released: self.released.load(Ordering::Relaxed),
            usage_backlog: self.usage.len(),
            usage_sent: self.usage_counters.sent.load(Ordering::Relaxed),
            usage_dropped: self.usage.dropped.load(Ordering::Relaxed),
            usage_failed: self.usage_counters.failed.load(Ordering::Relaxed),
            usage_received: self.usage_counters.received.load(Ordering::Relaxed),
            usage_refused: self.usage_counters.refused.load(Ordering::Relaxed),
            usage_last_error: self
                .usage_counters
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            halts_received: self.halts_received.load(Ordering::Relaxed),
            halt_failed: self.halt_failed.load(Ordering::Relaxed),
            halt_last_error: self
                .halt_last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    /// A request succeeded. After a failure: log it and compare at once
    /// (changes may have been dropped meanwhile).
    fn up(&self) {
        if !self.connected.swap(true, Ordering::Relaxed) {
            if self.failed.load(Ordering::Relaxed) > 0 {
                tracing::info!(cluster_peer = %self.name, "cluster peer reachable again");
            }
            self.sync_now.notify_one();
            self.halt_now.notify_one();
        }
    }

    /// A halt exchange failed: counted, kept as `halt_last_error`, warned
    /// at most once per [`WARN_EVERY`]. Apart from the link state, which
    /// the change sender and the comparison report: a peer of an older
    /// version without the halt exchange must not look disconnected.
    pub(crate) fn halt_down(&self, error: &str) {
        let error = clip(error);
        self.halt_failed.fetch_add(1, Ordering::Relaxed);
        *self
            .halt_last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(error.clone());
        let mut w = self.halt_warn.lock().unwrap_or_else(|e| e.into_inner());
        if w.last.is_some_and(|at| at.elapsed() < WARN_EVERY) {
            w.unreported += 1;
            return;
        }
        tracing::warn!(
            cluster_peer = %self.name,
            error = %error,
            failures_since_last_warning = w.unreported,
            "cluster halt exchange failed; retried"
        );
        w.last = Some(Instant::now());
        w.unreported = 0;
    }

    /// Counts a failure and warns: the first one, then at most once per
    /// [`WARN_EVERY`] with the number of failures in between.
    fn down(&self, what: &str, error: &str) {
        let error = clip(error);
        self.connected.store(false, Ordering::Relaxed);
        self.failed.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(format!("{what}: {error}"));
        let mut w = self.warn.lock().unwrap_or_else(|e| e.into_inner());
        if w.last.is_some_and(|at| at.elapsed() < WARN_EVERY) {
            w.unreported += 1;
            return;
        }
        tracing::warn!(
            cluster_peer = %self.name,
            error = %error,
            failures_since_last_warning = w.unreported,
            queued = self.queue.len(),
            dropped = self.queue.dropped(),
            "cluster {what} failed; changes stay queued and are retried"
        );
        w.last = Some(Instant::now());
        w.unreported = 0;
    }
}

/// `s` as one line of at most [`MAX_ERROR_CHARS`] characters: control,
/// bidi and zero-width characters become spaces. Error answers of a peer
/// are not signed, and this text reaches the log and the status page.
pub(crate) fn clip(s: &str) -> String {
    let unsafe_char = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    };
    let mut out: String = s
        .chars()
        .take(MAX_ERROR_CHARS)
        .map(|c| if unsafe_char(c) { ' ' } else { c })
        .collect();
    if s.chars().nth(MAX_ERROR_CHARS).is_some() {
        out.push('…');
    }
    out
}

/// An error with its causes (reqwest hides the TLS reason in the chain).
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let m = c.to_string();
        if !s.contains(&m) {
            s.push_str(": ");
            s.push_str(&m);
        }
        cur = c.source();
    }
    s
}

#[derive(Debug)]
pub(crate) enum CallError {
    /// Connect / TLS / timeout / I/O: retried.
    Transport(String),
    /// The peer answered with an error status.
    Status(u16, String),
    /// The answer cannot be trusted or read: retried.
    Response(String),
}

impl CallError {
    /// The peer refused the content itself: sending it again cannot help.
    pub(crate) fn permanent(&self) -> bool {
        matches!(self, CallError::Status(400 | 404 | 413 | 422, _))
    }

    pub(crate) fn message(&self) -> String {
        match self {
            CallError::Transport(m) | CallError::Response(m) => m.clone(),
            CallError::Status(s, m) if m.is_empty() => format!("HTTP {s}"),
            CallError::Status(s, m) => format!("HTTP {s}: {m}"),
        }
    }
}

/// One signed `POST` to `peer`; the response is size-limited and its
/// signature checked.
pub(crate) async fn call(
    link: &Link,
    peer: &Peer,
    path: &str,
    body: Vec<u8>,
) -> Result<Bytes, CallError> {
    let signed = link.signer.sign_request(&link.node, "POST", path, &body);
    let mut headers = http::HeaderMap::new();
    write_signed(&mut headers, &signed);
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    let resp = link
        .client
        .post(format!("{}{path}", peer.url))
        .headers(headers)
        .body(body)
        .send()
        .await
        .map_err(|e| CallError::Transport(chain(&e)))?;
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BODY as u64)
    {
        return Err(CallError::Response("response too large".into()));
    }
    let mut buf: Vec<u8> = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| CallError::Transport(chain(&e)))?;
        if buf.len() + chunk.len() > MAX_RESPONSE_BODY {
            return Err(CallError::Response("response too large".into()));
        }
        buf.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let text = String::from_utf8_lossy(&buf[..buf.len().min(200)])
            .trim()
            .to_string();
        return Err(CallError::Status(status.as_u16(), text));
    }
    let s = read_signed(&resp_headers)
        .map_err(|e| CallError::Response(format!("response: {}", e.as_str())))?;
    link.signer
        .verify_response(
            &s,
            &peer.name,
            &signed.nonce,
            status.as_u16(),
            path,
            &buf,
            unix_ms_now(),
        )
        .map_err(|e| CallError::Response(format!("response: {}", e.as_str())))?;
    Ok(Bytes::from(buf))
}

/// The JSON body of the first changes of `batch` that fit in a request,
/// and how many that is (0: the first change alone is too large).
fn encode_batch(batch: &[Arc<Change>]) -> (Vec<u8>, usize) {
    let mut n = batch.len().min(MAX_BATCH);
    while n > 0 {
        let req = ChangesRequest {
            v: VERSION,
            changes: batch[..n].iter().map(|c| WireChange::from(&**c)).collect(),
        };
        let body = serde_json::to_vec(&req).unwrap_or_default();
        if body.len() <= MAX_REQUEST_BODY {
            return (body, n);
        }
        n /= 2;
    }
    (Vec::new(), 0)
}

pub(crate) type Stop = watch::Receiver<Option<Instant>>;

/// Shutdown was asked for, or every handle is gone.
pub(crate) fn stopping(stop: &Stop) -> bool {
    stop.borrow().is_some() || stop.has_changed().is_err()
}

/// Resolves at the shutdown deadline (or shortly after the last handle
/// went away without a shutdown).
pub(crate) async fn deadline(mut stop: Stop) {
    loop {
        let at = *stop.borrow_and_update();
        match at {
            Some(at) => {
                tokio::select! {
                    _ = sleep_until(at) => return,
                    changed = stop.changed() => {
                        if changed.is_err() {
                            return sleep_until(at).await;
                        }
                    }
                }
            }
            None => {
                if stop.changed().await.is_err() {
                    return sleep(ORPHAN_BUDGET).await;
                }
            }
        }
    }
}

/// Waits before another attempt; a shutdown cuts the wait short.
pub(crate) async fn pause(delay: Duration, stop: &mut Stop) {
    if stopping(stop) {
        sleep(SHUTDOWN_RETRY).await;
        return;
    }
    tokio::select! {
        _ = sleep(delay) => {}
        _ = stop.changed() => {}
    }
}

struct Backoff {
    current: Duration,
    min: Duration,
    max: Duration,
}

impl Backoff {
    fn new(t: &Timing) -> Self {
        Self {
            current: t.retry_min,
            min: t.retry_min,
            max: t.retry_max.max(t.retry_min),
        }
    }

    fn next(&mut self) -> Duration {
        let d = self.current;
        self.current = (d * 2).min(self.max);
        d
    }

    fn reset(&mut self) {
        self.current = self.min;
    }
}

/// Pushes queued changes to the peer, in order, until shutdown (then
/// flushes until the deadline).
pub(crate) async fn run_sender(link: Arc<Link>, peer: Arc<Peer>, stop: Stop) {
    tokio::select! {
        _ = send_loop(&link, &peer, stop.clone()) => {}
        _ = deadline(stop) => {}
    }
    let unsent = peer.queue.len();
    if unsent > 0 {
        tracing::warn!(cluster_peer = %peer.name, unsent, "cluster changes not sent at shutdown; the peer repairs them at its next comparison");
    }
}

async fn send_loop(link: &Link, peer: &Peer, mut stop: Stop) {
    let mut backoff = Backoff::new(&link.timing);
    loop {
        let batch = peer.queue.take(MAX_BATCH);
        if batch.is_empty() {
            if stopping(&stop) {
                return;
            }
            tokio::select! {
                _ = peer.queue.ready.notified() => {}
                _ = stop.changed() => {}
            }
            continue;
        }
        let (body, n) = encode_batch(&batch);
        if n == 0 {
            peer.queue.done(1);
            peer.down("send", "a change is larger than a request may be; dropped");
            continue;
        }
        #[cfg(debug_assertions)]
        if peer.panic_sender.swap(false, Ordering::Relaxed) {
            panic!("cluster sender panic requested by a test");
        }
        match call(link, peer, CHANGES_PATH, body).await {
            Ok(bytes) => {
                // Counted before the queue shrinks: whoever sees the queue
                // empty sees every acknowledged change counted.
                peer.sent.fetch_add(n as u64, Ordering::Relaxed);
                peer.queue.done(n);
                if let Ok(r) = serde_json::from_slice::<ChangesResponse>(&bytes) {
                    if r.invalid > 0 {
                        tracing::warn!(cluster_peer = %peer.name, invalid = r.invalid, "cluster peer could not read some changes (version mismatch?)");
                    }
                }
                peer.up();
                backoff.reset();
            }
            Err(e) if e.permanent() => {
                peer.queue.done(n);
                peer.down("send", &format!("{}; {n} changes dropped", e.message()));
            }
            Err(e) => {
                peer.down("send", &e.message());
                pause(backoff.next(), &mut stop).await;
            }
        }
    }
}

/// Compares the block list with the peer's every `sync_interval` (first
/// after `timing.initial_sync`, and at once after a reconnect).
pub(crate) async fn run_sync(link: Arc<Link>, peer: Arc<Peer>, mut stop: Stop) {
    if let Some(first) = link.timing.initial_sync {
        tokio::select! {
            _ = sleep(first) => {}
            _ = peer.sync_now.notified() => {}
            _ = stop.changed() => {}
        }
    } else {
        tokio::select! {
            _ = sleep(link.sync_interval) => {}
            _ = peer.sync_now.notified() => {}
            _ = stop.changed() => {}
        }
    }
    loop {
        if stopping(&stop) {
            return;
        }
        #[cfg(debug_assertions)]
        if peer.panic_sync.swap(false, Ordering::Relaxed) {
            panic!("cluster comparison panic requested by a test");
        }
        match sync_once(&link, &peer).await {
            Ok(out) => {
                *peer.last_sync.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(UtcDateTime::now());
                peer.adopted
                    .fetch_add(out.adopted as u64, Ordering::Relaxed);
                peer.released
                    .fetch_add(out.released as u64, Ordering::Relaxed);
                peer.up();
            }
            Err(e) => peer.down("comparison", &e.message()),
        }
        tokio::select! {
            _ = sleep(link.sync_interval) => {}
            _ = peer.sync_now.notified() => {}
            _ = stop.changed() => {}
        }
    }
}

async fn sync_once(link: &Link, peer: &Peer) -> Result<MergeOutcome, CallError> {
    let snap = link.blocks.replication_snapshot();
    let body = serde_json::to_vec(&BlocksRequest {
        v: VERSION,
        digest: digest(&snap),
    })
    .unwrap_or_default();
    drop(snap);
    let bytes = call(link, peer, BLOCKS_PATH, body).await?;
    let resp: BlocksResponse = serde_json::from_slice(&bytes)
        .map_err(|e| CallError::Response(format!("unreadable block list: {e}")))?;
    if resp.v != VERSION {
        return Err(CallError::Response(format!(
            "protocol version {} (expected {VERSION})",
            resp.v
        )));
    }
    if resp.node != peer.name {
        return Err(CallError::Response(format!(
            "the peer calls itself {:?}",
            resp.node
        )));
    }
    if resp.same {
        return Ok(MergeOutcome::default());
    }
    let (remote, bad) = read_snapshot_at(&resp.blocks, &resp.tombstones, unix_ms_now());
    if bad > 0 {
        tracing::warn!(cluster_peer = %peer.name, unreadable = bad, "cluster peer sent block list entries that cannot be read or are stamped too far ahead of this clock; skipped");
    }
    Ok(merge_chunked(&link.blocks, remote, &peer.name).await)
}

/// Exchanges halts with the peer: soon after start (so an instance that
/// starts while a halt is in effect takes it), at once after a halt
/// changed here or the link came back, else every `sync_interval`; a
/// failed exchange is retried with back-off.
pub(crate) async fn run_halts(
    link: Arc<Link>,
    peer: Arc<Peer>,
    board: Arc<HaltBoard>,
    mut stop: Stop,
) {
    let first = link.timing.initial_sync.unwrap_or(link.sync_interval);
    tokio::select! {
        _ = sleep(first) => {}
        _ = peer.halt_now.notified() => {}
        _ = stop.changed() => {}
    }
    let mut backoff = Backoff::new(&link.timing);
    loop {
        if stopping(&stop) {
            return;
        }
        let wait = match halts_once(&link, &peer, board.clone()).await {
            Ok(n) => {
                peer.halts_received.fetch_add(n as u64, Ordering::Relaxed);
                backoff.reset();
                link.sync_interval
            }
            Err(e) => {
                if matches!(e, CallError::Status(404, _)) {
                    peer.halt_down(&format!(
                        "{}: the peer does not take halt exchanges (an earlier version?); halts \
                         are not replicated with it until it is upgraded",
                        e.message()
                    ));
                } else {
                    peer.halt_down(&e.message());
                }
                if e.permanent() {
                    link.sync_interval
                } else {
                    backoff.next()
                }
            }
        };
        tokio::select! {
            _ = sleep(wait) => {}
            _ = peer.halt_now.notified() => {}
            _ = stop.changed() => {}
        }
    }
}

/// One exchange: sends this instance's halts, merges the peer's answer.
/// The number of changes taken from the answer.
async fn halts_once(link: &Link, peer: &Peer, board: Arc<HaltBoard>) -> Result<usize, CallError> {
    let body = halts_request(&board.replication_snapshot());
    let bytes = call(link, peer, HALTS_PATH, body).await?;
    let resp: HaltsResponse = serde_json::from_slice(&bytes)
        .map_err(|e| CallError::Response(format!("unreadable halts: {e}")))?;
    if resp.v != VERSION {
        return Err(CallError::Response(format!(
            "protocol version {} (expected {VERSION})",
            resp.v
        )));
    }
    if resp.node != peer.name {
        return Err(CallError::Response(format!(
            "the peer calls itself {:?}",
            resp.node
        )));
    }
    if resp.same {
        return Ok(0);
    }
    let (remote, bad) = read_halts_at(&resp.halts, &resp.tombstones, unix_ms_now());
    if bad > 0 {
        board.note_unreadable(bad);
        tracing::warn!(cluster_peer = %peer.name, unreadable = bad, "cluster peer sent halts that cannot be read or are stamped too far ahead of this clock; skipped");
    }
    // Taking halts writes the halt record: off the async workers.
    let name = peer.name.clone();
    tokio::task::spawn_blocking(move || board.merge_remote(&remote, &name))
        .await
        .map_err(|e| CallError::Response(format!("halts not taken: {e}")))
}

/// Merges a peer's list a chunk at a time, so the block list lock is never
/// held for a whole large list (tombstones first, then blocks).
async fn merge_chunked(
    blocks: &AutoBlock,
    remote: ReplicationSnapshot,
    peer: &str,
) -> MergeOutcome {
    let mut total = MergeOutcome::default();
    for chunk in remote.tombstones.chunks(MERGE_CHUNK) {
        let part = ReplicationSnapshot {
            blocks: Vec::new(),
            tombstones: chunk.to_vec(),
        };
        let o = blocks.merge_remote_snapshot(&part, peer);
        total.released += o.released;
        tokio::task::yield_now().await;
    }
    for chunk in remote.blocks.chunks(MERGE_CHUNK) {
        let part = ReplicationSnapshot {
            blocks: chunk.to_vec(),
            tombstones: Vec::new(),
        };
        let o = blocks.merge_remote_snapshot(&part, peer);
        total.adopted += o.adopted;
        tokio::task::yield_now().await;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The text of an error answer is not authenticated (only successful
    /// answers are signed): what reaches `last_error` (status page) and
    /// the log is one line of printable text, at most 200 characters.
    #[test]
    fn peer_errors_are_one_printable_line() {
        let p = Peer::new("b".into(), "http://127.0.0.1:1".into(), 4, 4);
        p.down(
            "send",
            "HTTP 500: denied\n2026-12-01T00:00:00Z ERROR forged line\r\u{1b}[31m\u{202e}x",
        );
        let e = p.stats().last_error.unwrap();
        assert!(!e.chars().any(|c| c.is_control()), "{e:?}");
        assert!(!e.contains('\u{202e}'), "{e:?}");
        assert!(e.starts_with("send: HTTP 500: denied 2026-12-01"), "{e:?}");
        let long = "x".repeat(500);
        p.down("send", &long);
        let e = p.stats().last_error.unwrap();
        assert!(
            e.chars().count() <= "send: ".len() + MAX_ERROR_CHARS + 1,
            "{e}"
        );
    }
}
