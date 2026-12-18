//! Shared usage (`cluster.share`): rate-limit, quota and risk usage
//! exchanged between the instances. The crate docs ("Shared usage")
//! describe the model and its bounds; this module holds the plain data
//! the proxy hands over ([`Usage`], [`UsageExchange`]), the per-peer
//! backlog that merges usage while a peer is slow or unreachable, the
//! sender task and the receiver's de-duplication.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{sleep, Instant};
use uuid::Uuid;

use crate::peer::{call, pause, stopping, CallError, Link, Peer, Stop};
use crate::protocol::{
    UsageRequest, UsageResponse, WireRate, WireRisk, WireTokens, MAX_FINGERPRINTS, MAX_RATE_OFFSET,
    MAX_REQUEST_BODY, MAX_RISK_ADD, MAX_TOKENS, MAX_USAGE_ENTRIES, USAGE_PATH, VERSION,
};

/// A rate entry whose virtual arrival time lies further in the past has
/// no outstanding usage left worth sending (every bucket has refilled a
/// minute's worth since); it is pruned from the backlog and refused by
/// the receiver.
pub const STALE_RATE: Duration = Duration::from_secs(60);
/// Risk contributions that decayed below this are pruned.
const NEGLIGIBLE_RISK: f64 = 0.01;
/// Encoded size kept below the request limit (headroom for the envelope
/// and for numbers that grow between attempts).
const BODY_BUDGET: usize = MAX_REQUEST_BODY - 16 * 1024;

/// Requests served from one rate-limit bucket since the last report.
#[derive(Debug, Clone, PartialEq)]
pub struct RateUsage {
    /// Which limiter (`ip`, `ip_auth`, `key`, `user`, `jwt_user`,
    /// `jwt_org`).
    pub limiter: String,
    /// The bucket key, in parts.
    pub key: Vec<String>,
    /// Requests served.
    pub n: u32,
    /// Virtual arrival time of those requests: the theoretical arrival
    /// time (GCRA) of a bucket that saw only them.
    pub v: Instant,
    /// Emission interval of the bucket (one request).
    pub cell: Duration,
}

/// Tokens charged to a quota bucket on a UTC day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenUsage {
    pub bucket: String,
    /// `YYYY-MM-DD` (UTC).
    pub day: String,
    pub tokens: u64,
}

/// A cumulative-risk contribution.
#[derive(Debug, Clone, PartialEq)]
pub struct RiskUsage {
    pub principal: String,
    /// Score added (before decay).
    pub add: f64,
    /// When it was added.
    pub at: Instant,
    /// Decay time constant (`inbound.risk.window`).
    pub window: Duration,
    /// Fingerprints of the content counted.
    pub fingerprints: Vec<u64>,
}

/// Usage handed from the proxy to the cluster (and back).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Usage {
    pub rates: Vec<RateUsage>,
    pub tokens: Vec<TokenUsage>,
    pub risk: Vec<RiskUsage>,
}

impl Usage {
    pub fn len(&self) -> usize {
        self.rates.len() + self.tokens.len() + self.risk.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Outcome of [`UsageExchange::apply`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsageApplied {
    pub applied: u32,
    /// Not taken (kind not shared here, table full, too old).
    pub dropped: u32,
}

/// The proxy side of shared usage. Both calls must be cheap and must not
/// block for long: they run on the cluster's tasks.
pub trait UsageExchange: Send + Sync + 'static {
    /// Usage recorded locally since the last call (taken: the next call
    /// returns only newer usage).
    fn drain(&self) -> Usage;
    /// Applies usage reported by the peer `peer`.
    fn apply(&self, peer: &str, usage: Usage) -> UsageApplied;
}

/// Usage of the next request to one peer, merged per key while the peer
/// is slow or unreachable, so memory grows with the number of distinct
/// keys (at most `max_keys` of each kind), not with time.
pub(crate) struct Backlog {
    state: Mutex<BacklogState>,
    max_keys: usize,
    /// Wakes the peer's usage sender.
    pub(crate) ready: Notify,
    /// Entries dropped (backlog full, or refused by the peer for good).
    pub(crate) dropped: AtomicU64,
}

#[derive(Default)]
struct BacklogState {
    rates: HashMap<(String, Vec<String>), RateEntry>,
    tokens: HashMap<(String, String), u64>,
    risk: HashMap<String, RiskEntry>,
    /// Taken by the sender and not acknowledged yet: retried as is (same
    /// sequence number) until acknowledged.
    in_flight: Option<InFlight>,
}

#[derive(Clone, Copy)]
struct RateEntry {
    n: u32,
    v: Instant,
    cell: Duration,
}

#[derive(Clone)]
struct RiskEntry {
    add: f64,
    at: Instant,
    window: Duration,
    fingerprints: Vec<u64>,
}

/// One request's usage, retried until acknowledged.
#[derive(Clone)]
pub(crate) struct InFlight {
    pub(crate) seq: u64,
    pub(crate) usage: Usage,
}

/// Decays `add` from `from` to `to` with time constant `window`.
fn decay(add: f64, from: Instant, to: Instant, window: Duration) -> f64 {
    let dt = to.saturating_duration_since(from).as_secs_f64();
    let w = window.as_secs_f64().max(1e-3);
    add * (-dt / w).exp()
}

/// Merges `b` (requests served after those of `a`) into `a`: the GCRA
/// fold over both sets of requests, starting from any arrival time `x`,
/// is `max(x + (n_a + n_b) * cell, v_a + n_b * cell, v_b)`; the last two
/// terms are the merged virtual arrival time.
fn merge_rate(a: &mut RateEntry, b: RateEntry) {
    let n = u64::from(b.n);
    let shifted = a.v + b.cell.saturating_mul(u32::try_from(n).unwrap_or(u32::MAX));
    a.v = shifted.max(b.v);
    a.n = a.n.saturating_add(b.n);
    a.cell = b.cell;
}

fn merge_risk(a: &mut RiskEntry, b: RiskEntry) {
    // Both expressed at the later time, so nothing decays twice.
    let (later, earlier_add, earlier_at) = if b.at >= a.at {
        (b.at, a.add, a.at)
    } else {
        (a.at, b.add, b.at)
    };
    let later_add = if b.at >= a.at { b.add } else { a.add };
    a.add = (later_add + decay(earlier_add, earlier_at, later, b.window)).min(MAX_RISK_ADD);
    a.at = later;
    a.window = b.window;
    for fp in b.fingerprints {
        if a.fingerprints.len() >= MAX_FINGERPRINTS {
            break;
        }
        if !a.fingerprints.contains(&fp) {
            a.fingerprints.push(fp);
        }
    }
}

impl Backlog {
    pub(crate) fn new(max_keys: usize) -> Self {
        Self {
            state: Mutex::new(BacklogState::default()),
            max_keys: max_keys.max(1),
            ready: Notify::new(),
            dropped: AtomicU64::new(0),
        }
    }

    fn state(&self) -> MutexGuard<'_, BacklogState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Adds newer usage; usage of a new key beyond `max_keys` is dropped
    /// and counted.
    pub(crate) fn merge(&self, u: &Usage) {
        let mut dropped = 0u64;
        {
            let mut st = self.state();
            let cap = self.max_keys;
            for r in &u.rates {
                let e = RateEntry {
                    n: r.n,
                    v: r.v,
                    cell: r.cell,
                };
                let k = (r.limiter.clone(), r.key.clone());
                let full = st.rates.len() >= cap;
                match st.rates.get_mut(&k) {
                    Some(a) => merge_rate(a, e),
                    None if !full => {
                        st.rates.insert(k, e);
                    }
                    None => dropped += 1,
                }
            }
            for t in &u.tokens {
                let k = (t.bucket.clone(), t.day.clone());
                let full = st.tokens.len() >= cap;
                // Summed only up to what one entry may carry.
                match st.tokens.get_mut(&k) {
                    Some(n) => *n = n.saturating_add(t.tokens).min(MAX_TOKENS),
                    None if !full => {
                        st.tokens.insert(k, t.tokens.min(MAX_TOKENS));
                    }
                    None => dropped += 1,
                }
            }
            for r in &u.risk {
                let e = RiskEntry {
                    add: r.add.min(MAX_RISK_ADD),
                    at: r.at,
                    window: r.window,
                    fingerprints: r.fingerprints.clone(),
                };
                let full = st.risk.len() >= cap;
                match st.risk.get_mut(&r.principal) {
                    Some(a) => merge_risk(a, e),
                    None if !full => {
                        st.risk.insert(r.principal.clone(), e);
                    }
                    None => dropped += 1,
                }
            }
        }
        if dropped > 0 {
            self.dropped.fetch_add(dropped, Ordering::Relaxed);
        }
        if !u.is_empty() {
            self.ready.notify_one();
        }
    }

    /// The request to send: the one in flight, else the next one taken
    /// from the backlog (`seq` assigns its sequence number), `None` when
    /// there is nothing to send. Rate entries that went stale and risk
    /// entries that decayed away are pruned first.
    pub(crate) fn take(&self, now: Instant, seq: impl FnOnce() -> u64) -> Option<InFlight> {
        let mut st = self.state();
        if let Some(f) = &st.in_flight {
            return Some(f.clone());
        }
        st.rates
            .retain(|_, e| now.saturating_duration_since(e.v) <= STALE_RATE);
        st.risk
            .retain(|_, e| decay(e.add, e.at, now, e.window) >= NEGLIGIBLE_RISK);
        if st.rates.is_empty() && st.tokens.is_empty() && st.risk.is_empty() {
            return None;
        }
        let mut usage = Usage::default();
        let mut budget = BODY_BUDGET;
        let mut room = MAX_USAGE_ENTRIES;
        // Tokens first (they never expire), then risk, then rates.
        let keys: Vec<(String, String)> = st.tokens.keys().cloned().collect();
        for k in keys {
            let size = k.0.len() * 6 + 64;
            if room == 0 || size > budget {
                break;
            }
            if let Some(tokens) = st.tokens.remove(&k) {
                budget -= size;
                room -= 1;
                usage.tokens.push(TokenUsage {
                    bucket: k.0,
                    day: k.1,
                    tokens,
                });
            }
        }
        let keys: Vec<String> = st.risk.keys().cloned().collect();
        for k in keys {
            let size = k.len() * 6 + 96 + 21 * MAX_FINGERPRINTS;
            if room == 0 || size > budget {
                break;
            }
            if let Some(e) = st.risk.remove(&k) {
                budget -= size;
                room -= 1;
                usage.risk.push(RiskUsage {
                    principal: k,
                    add: e.add,
                    at: e.at,
                    window: e.window,
                    fingerprints: e.fingerprints,
                });
            }
        }
        let keys: Vec<(String, Vec<String>)> = st.rates.keys().cloned().collect();
        for k in keys {
            // JSON escapes at most six bytes per input byte.
            let size = k.0.len() + k.1.iter().map(|p| p.len() * 6 + 3).sum::<usize>() + 96;
            if room == 0 || size > budget {
                break;
            }
            if let Some(e) = st.rates.remove(&k) {
                budget -= size;
                room -= 1;
                usage.rates.push(RateUsage {
                    limiter: k.0,
                    key: k.1,
                    n: e.n,
                    v: e.v,
                    cell: e.cell,
                });
            }
        }
        if usage.is_empty() {
            // A single key larger than a request may be: give it up.
            let n = st.rates.len() + st.tokens.len() + st.risk.len();
            st.rates.clear();
            st.tokens.clear();
            st.risk.clear();
            self.dropped.fetch_add(n as u64, Ordering::Relaxed);
            return None;
        }
        let f = InFlight { seq: seq(), usage };
        st.in_flight = Some(f.clone());
        Some(f)
    }

    /// The request in flight was acknowledged (or given up).
    pub(crate) fn done(&self) {
        self.state().in_flight = None;
    }

    /// Entries waiting, the request in flight included.
    pub(crate) fn len(&self) -> usize {
        let st = self.state();
        st.rates.len()
            + st.tokens.len()
            + st.risk.len()
            + st.in_flight.as_ref().map_or(0, |f| f.usage.len())
    }
}

/// The wire form of `usage`, encoded at `now` (rate times are relative to
/// it, risk ages too). Rate entries that went stale since they were taken
/// are left out.
pub(crate) fn encode(boot: Uuid, seq: u64, usage: &Usage, now: Instant) -> UsageRequest {
    let us = |d: Duration| i64::try_from(d.as_micros()).unwrap_or(i64::MAX);
    let max = us(MAX_RATE_OFFSET);
    UsageRequest {
        v: VERSION,
        boot,
        seq,
        rates: usage
            .rates
            .iter()
            .filter(|r| now.saturating_duration_since(r.v) <= STALE_RATE)
            .map(|r| {
                let v_us = if r.v >= now {
                    us(r.v - now)
                } else {
                    -us(now - r.v)
                };
                WireRate {
                    limiter: r.limiter.clone(),
                    key: r.key.clone(),
                    n: r.n,
                    v_us: v_us.clamp(-max, max),
                    cell_us: u64::try_from(r.cell.as_micros()).unwrap_or(u64::MAX).max(1),
                }
            })
            .collect(),
        tokens: usage
            .tokens
            .iter()
            .map(|t| WireTokens {
                bucket: t.bucket.clone(),
                day: t.day.clone(),
                tokens: t.tokens.min(MAX_TOKENS),
            })
            .collect(),
        risk: usage
            .risk
            .iter()
            .map(|r| WireRisk {
                principal: r.principal.clone(),
                // The receiver refuses larger contributions.
                add: r.add.min(MAX_RISK_ADD),
                age_ms: u64::try_from(now.saturating_duration_since(r.at).as_millis())
                    .unwrap_or(u64::MAX),
                window_ms: u64::try_from(r.window.as_millis())
                    .unwrap_or(u64::MAX)
                    .max(1),
                fp: r.fingerprints.clone(),
            })
            .collect(),
    }
}

/// Reads a request received at `now`; entries that cannot be used are
/// counted in the second value.
pub(crate) fn decode(req: &UsageRequest, now: Instant) -> (Usage, u32) {
    let mut invalid = 0u32;
    let mut usage = Usage::default();
    for r in &req.rates {
        if r.check().is_err() {
            invalid += 1;
            continue;
        }
        let off = Duration::from_micros(r.v_us.unsigned_abs());
        let v = if r.v_us >= 0 {
            now + off
        } else {
            now.checked_sub(off).unwrap_or(now)
        };
        usage.rates.push(RateUsage {
            limiter: r.limiter.clone(),
            key: r.key.clone(),
            n: r.n,
            v,
            cell: Duration::from_micros(r.cell_us),
        });
    }
    for t in &req.tokens {
        if t.check().is_err() {
            invalid += 1;
            continue;
        }
        usage.tokens.push(TokenUsage {
            bucket: t.bucket.clone(),
            day: t.day.clone(),
            tokens: t.tokens,
        });
    }
    for r in &req.risk {
        if r.check().is_err() {
            invalid += 1;
            continue;
        }
        let age = Duration::from_millis(r.age_ms);
        usage.risk.push(RiskUsage {
            principal: r.principal.clone(),
            add: r.add,
            at: now.checked_sub(age).unwrap_or(now),
            window: Duration::from_millis(r.window_ms),
            fingerprints: r.fp.clone(),
        });
    }
    (usage, invalid)
}

/// What the receiver remembers of a peer's usage requests: the latest
/// `(boot, seq)` applied. A request is applied only when it comes from
/// another process of the peer (new `boot`) or carries a higher `seq`, so
/// a retry of an applied request (lost answer) is not counted twice.
#[derive(Default)]
pub(crate) struct Seen {
    last: Mutex<Option<(Uuid, u64)>>,
}

impl Seen {
    /// `true` (and remembered) when the request is new.
    pub(crate) fn fresh(&self, boot: Uuid, seq: u64) -> bool {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        match *last {
            Some((b, s)) if b == boot && seq <= s => false,
            _ => {
                *last = Some((boot, seq));
                true
            }
        }
    }
}

/// Counters of one peer's usage link.
#[derive(Default)]
pub(crate) struct UsageCounters {
    /// Entries the peer acknowledged.
    pub(crate) sent: AtomicU64,
    /// Requests that failed.
    pub(crate) failed: AtomicU64,
    /// Entries received from the peer and applied here.
    pub(crate) received: AtomicU64,
    /// Entries received from the peer and not taken here.
    pub(crate) refused: AtomicU64,
    pub(crate) last_error: Mutex<Option<String>>,
}

/// Every `interval`, hands the usage recorded locally to every peer's
/// backlog. Stops at shutdown after a last hand-over.
pub(crate) async fn run_flusher(
    exchange: Arc<dyn UsageExchange>,
    peers: Vec<Arc<Peer>>,
    interval: Duration,
    mut stop: Stop,
) {
    loop {
        let stopping_now = stopping(&stop);
        let u = exchange.drain();
        if !u.is_empty() {
            for p in &peers {
                p.usage.merge(&u);
            }
        }
        if stopping_now {
            return;
        }
        tokio::select! {
            _ = sleep(interval) => {}
            _ = stop.changed() => {}
        }
    }
}

/// Sends the peer's usage backlog, one request at a time, until shutdown
/// (then until the deadline).
pub(crate) async fn run_usage_sender(link: Arc<Link>, peer: Arc<Peer>, boot: Uuid, stop: Stop) {
    tokio::select! {
        _ = send_loop(&link, &peer, boot, stop.clone()) => {}
        _ = crate::peer::deadline(stop) => {}
    }
}

async fn send_loop(link: &Link, peer: &Peer, boot: Uuid, mut stop: Stop) {
    let mut backoff = link.timing.retry_min;
    loop {
        let f = peer.usage.take(Instant::now(), || {
            peer.usage_seq.fetch_add(1, Ordering::Relaxed) + 1
        });
        let Some(f) = f else {
            if stopping(&stop) {
                return;
            }
            tokio::select! {
                _ = peer.usage.ready.notified() => {}
                _ = stop.changed() => {}
            }
            continue;
        };
        let req = encode(boot, f.seq, &f.usage, Instant::now());
        let entries = f.usage.len() as u64;
        let body = serde_json::to_vec(&req).unwrap_or_default();
        match call(link, peer, USAGE_PATH, body).await {
            Ok(bytes) => {
                peer.usage_counters
                    .sent
                    .fetch_add(entries, Ordering::Relaxed);
                peer.usage.done();
                if let Ok(r) = serde_json::from_slice::<UsageResponse>(&bytes) {
                    if r.invalid > 0 {
                        tracing::warn!(cluster_peer = %peer.name, invalid = r.invalid, "cluster peer could not read some usage entries (version mismatch?)");
                    }
                }
                *peer
                    .usage_counters
                    .last_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                backoff = link.timing.retry_min;
            }
            Err(e) => {
                peer.usage_counters.failed.fetch_add(1, Ordering::Relaxed);
                *peer
                    .usage_counters
                    .last_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(crate::peer::clip(&e.message()));
                if e.permanent() {
                    // The peer refuses this content (or shares no usage):
                    // sending it again cannot help.
                    peer.usage.dropped.fetch_add(entries, Ordering::Relaxed);
                    peer.usage.done();
                    pause(link.timing.retry_max, &mut stop).await;
                } else if matches!(e, CallError::Status(503, _)) {
                    // The peer's proxy is not ready yet: retried soon.
                    pause(link.timing.retry_min, &mut stop).await;
                } else {
                    pause(backoff, &mut stop).await;
                    backoff = (backoff * 2).min(link.timing.retry_max.max(link.timing.retry_min));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate(n: u32, v: Instant, cell: Duration) -> RateUsage {
        RateUsage {
            limiter: "key".into(),
            key: vec!["k".into()],
            n,
            v,
            cell,
        }
    }

    /// GCRA fold of arrival times `ts` from `x` (each request one cell).
    fn fold(x: Instant, ts: &[Instant], cell: Duration) -> Instant {
        ts.iter().fold(x, |tat, t| tat.max(*t) + cell)
    }

    /// Merging two reports gives exactly the fold over all their requests:
    /// `max(x + n * cell, v)` equals the fold from any start `x`.
    #[test]
    fn merged_rate_entries_fold_exactly() {
        let t0 = Instant::now();
        let cell = Duration::from_millis(100);
        let a_ts: Vec<Instant> = [0u64, 10, 500, 520]
            .iter()
            .map(|ms| t0 + Duration::from_millis(*ms))
            .collect();
        let b_ts: Vec<Instant> = [900u64, 2000, 2001, 2002]
            .iter()
            .map(|ms| t0 + Duration::from_millis(*ms))
            .collect();
        let far = t0.checked_sub(Duration::from_secs(3600)).unwrap_or(t0);
        let mut a = RateEntry {
            n: 4,
            v: fold(far, &a_ts, cell),
            cell,
        };
        let b = RateEntry {
            n: 4,
            v: fold(far, &b_ts, cell),
            cell,
        };
        merge_rate(&mut a, b);
        let all: Vec<Instant> = a_ts.iter().chain(&b_ts).copied().collect();
        for x_ms in [0u64, 300, 1000, 2500, 5000] {
            let x = t0 + Duration::from_millis(x_ms);
            let exact = fold(x, &all, cell);
            let merged = (x + cell * a.n).max(a.v);
            assert_eq!(merged, exact, "start {x_ms} ms");
        }
    }

    #[test]
    fn backlog_merges_per_key_and_is_bounded() {
        let b = Backlog::new(2);
        let now = Instant::now();
        let cell = Duration::from_millis(10);
        let mut u = Usage::default();
        for i in 0..5 {
            u.rates.push(RateUsage {
                key: vec![format!("k{i}")],
                ..rate(1, now, cell)
            });
            u.tokens.push(TokenUsage {
                bucket: format!("b{i}"),
                day: "2026-12-18".into(),
                tokens: 10,
            });
        }
        b.merge(&u);
        assert_eq!(b.len(), 4, "two keys of each kind");
        assert_eq!(b.dropped.load(Ordering::Relaxed), 6);
        // The same keys merge (counts add up) without new entries.
        b.merge(&u);
        assert_eq!(b.len(), 4);
        let f = b.take(now, || 1).unwrap();
        let tokens: u64 = f.usage.tokens.iter().map(|t| t.tokens).sum();
        assert_eq!(tokens, 40);
        let n: u32 = f.usage.rates.iter().map(|r| r.n).sum();
        assert_eq!(n, 4);
        // In flight until acknowledged: the same request again.
        b.merge(&u);
        assert_eq!(b.take(now, || 2).unwrap().seq, 1);
        b.done();
        assert_eq!(b.take(now, || 2).unwrap().seq, 2);
    }

    #[test]
    fn stale_rates_and_decayed_risk_are_pruned() {
        let b = Backlog::new(10);
        let now = Instant::now();
        let old = now.checked_sub(Duration::from_secs(120)).unwrap_or(now);
        b.merge(&Usage {
            rates: vec![rate(3, old, Duration::from_millis(10))],
            risk: vec![RiskUsage {
                principal: "ip:192.0.2.1".into(),
                add: 1.0,
                at: old,
                window: Duration::from_secs(1),
                fingerprints: vec![1],
            }],
            ..Default::default()
        });
        assert_eq!(b.len(), 2);
        assert!(b.take(now, || 1).is_none());
        assert_eq!(b.len(), 0);
    }

    #[test]
    fn risk_entries_merge_with_decay_and_unique_fingerprints() {
        let now = Instant::now();
        let w = Duration::from_secs(10);
        let mut a = RiskEntry {
            add: 1.0,
            at: now,
            window: w,
            fingerprints: vec![1, 2],
        };
        merge_risk(
            &mut a,
            RiskEntry {
                add: 0.5,
                at: now + w,
                window: w,
                fingerprints: vec![2, 3],
            },
        );
        let want = 0.5 + (-1.0f64).exp();
        assert!((a.add - want).abs() < 1e-9, "{}", a.add);
        assert_eq!(a.fingerprints, [1, 2, 3]);
        assert_eq!(a.at, now + w);
    }

    #[test]
    fn wire_round_trip_keeps_relative_times() {
        let now = Instant::now();
        let cell = Duration::from_millis(250);
        let u = Usage {
            rates: vec![
                rate(2, now + Duration::from_millis(500), cell),
                rate(1, now - Duration::from_millis(30), cell),
            ],
            tokens: vec![TokenUsage {
                bucket: "k|alice".into(),
                day: "2026-12-18".into(),
                tokens: 77,
            }],
            risk: vec![RiskUsage {
                principal: "user:k:alice".into(),
                add: 0.75,
                at: now - Duration::from_millis(40),
                window: Duration::from_secs(600),
                fingerprints: vec![9],
            }],
        };
        let req = encode(Uuid::from_bytes(rand::random()), 7, &u, now);
        assert_eq!(req.rates[0].v_us, 500_000);
        assert_eq!(req.rates[1].v_us, -30_000);
        assert_eq!(req.risk[0].age_ms, 40);
        let json = serde_json::to_vec(&req).unwrap();
        let back: UsageRequest = serde_json::from_slice(&json).unwrap();
        let (d, invalid) = decode(&back, now);
        assert_eq!(invalid, 0);
        assert_eq!(d, u);
    }

    #[test]
    fn unusable_entries_are_counted_not_applied() {
        let now = Instant::now();
        let req = UsageRequest {
            v: VERSION,
            boot: Uuid::from_bytes(rand::random()),
            seq: 1,
            rates: vec![
                WireRate {
                    limiter: "key".into(),
                    key: vec![],
                    n: 1,
                    v_us: 0,
                    cell_us: 1,
                },
                WireRate {
                    limiter: "key".into(),
                    key: vec!["k".into()],
                    n: 1,
                    v_us: i64::MAX,
                    cell_us: 1,
                },
            ],
            tokens: vec![
                WireTokens {
                    bucket: "k".into(),
                    day: "18-12-2026".into(),
                    tokens: 1,
                },
                WireTokens {
                    bucket: "k".into(),
                    day: "2026-12-18".into(),
                    tokens: MAX_TOKENS + 1,
                },
            ],
            risk: vec![
                WireRisk {
                    principal: "p".into(),
                    add: f64::NAN,
                    age_ms: 0,
                    window_ms: 1,
                    fp: vec![],
                },
                WireRisk {
                    principal: "p".into(),
                    add: 1.0,
                    age_ms: 0,
                    window_ms: 1,
                    fp: vec![0; MAX_FINGERPRINTS + 1],
                },
            ],
        };
        let (u, invalid) = decode(&req, now);
        assert!(u.is_empty());
        assert_eq!(invalid, 6);
    }

    /// Large local sums still reach the peers: an entry is summed only up
    /// to what the receiver accepts.
    #[test]
    fn large_token_sums_are_sent_within_the_limit() {
        let b = Backlog::new(10);
        let now = Instant::now();
        let big = Usage {
            tokens: vec![TokenUsage {
                bucket: "k".into(),
                day: "2026-12-18".into(),
                tokens: MAX_TOKENS - 1,
            }],
            ..Default::default()
        };
        b.merge(&big);
        b.merge(&big);
        let f = b.take(now, || 1).unwrap();
        assert_eq!(f.usage.tokens[0].tokens, MAX_TOKENS);
        let unmerged = Usage {
            tokens: vec![TokenUsage {
                tokens: u64::MAX,
                ..big.tokens[0].clone()
            }],
            ..Default::default()
        };
        let req = encode(Uuid::from_bytes(rand::random()), 1, &unmerged, now);
        assert_eq!(req.tokens[0].tokens, MAX_TOKENS);
        let (u, invalid) = decode(&req, now);
        assert_eq!((u.tokens.len(), invalid), (1, 0));
    }

    /// The same for risk contributions: a large local sum is sent as the
    /// largest contribution the receiver accepts, not refused there.
    #[test]
    fn large_risk_sums_are_sent_within_the_limit() {
        let b = Backlog::new(10);
        let now = Instant::now();
        let risk = |add| Usage {
            risk: vec![RiskUsage {
                principal: "ip:192.0.2.1".into(),
                add,
                at: now,
                window: Duration::from_secs(600),
                fingerprints: vec![1],
            }],
            ..Default::default()
        };
        b.merge(&risk(MAX_RISK_ADD * 5.0));
        let f = b.take(now, || 1).unwrap();
        assert_eq!(f.usage.risk[0].add, MAX_RISK_ADD);
        let req = encode(Uuid::from_bytes(rand::random()), 1, &risk(1e300), now);
        assert_eq!(req.risk[0].add, MAX_RISK_ADD);
        let (u, invalid) = decode(&req, now);
        assert_eq!((u.risk.len(), invalid), (1, 0));
    }

    #[test]
    fn a_retried_request_is_applied_once() {
        let s = Seen::default();
        let (a, b) = (
            Uuid::from_bytes(rand::random()),
            Uuid::from_bytes(rand::random()),
        );
        assert!(s.fresh(a, 1));
        assert!(!s.fresh(a, 1), "retry");
        assert!(s.fresh(a, 3), "later (2 was dropped)");
        assert!(!s.fresh(a, 2), "older");
        assert!(s.fresh(b, 1), "the peer restarted");
        assert!(!s.fresh(b, 1));
    }
}
