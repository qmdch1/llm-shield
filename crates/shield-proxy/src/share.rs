//! Usage shared with the other instances of a cluster (`cluster.share`):
//! what this instance served is recorded here on the request path (one
//! short lock, no waiting for anything else) and taken by the cluster
//! link every `cluster.share.interval_ms` ([`Share::drain`]); what the
//! peers served is applied to this instance's rate-limit buckets, quota
//! counters and risk scores ([`crate::AppState::share_apply`]).
//!
//! Off until [`Share::enable`] (the binary calls it once the cluster link
//! runs): nothing is recorded and peers' usage is not taken. The model
//! (GCRA virtual arrival times, settled tokens per UTC day, risk
//! contributions with content fingerprints) and its overshoot bound are
//! described in the `shield-cluster` crate docs, "Shared usage".
//!
//! Memory is bounded: at most `max_keys` distinct keys of each kind wait
//! here between two hand-overs; usage of further keys is dropped and
//! counted (`dropped`), which can only let the combined usage overshoot,
//! never weaken a local limit.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use shield_core::datetime::Date;

/// Most tokens one peer quota entry can count, whatever the budgets (the
/// cluster protocol refuses larger entries, `shield_cluster::protocol::
/// MAX_TOKENS`, and the binary checks that both are the same).
pub const MAX_PEER_TOKENS: u64 = 1 << 40;
/// Largest risk contribution of one entry, summed only up to it (the
/// cluster protocol refuses larger ones, `shield_cluster::protocol::
/// MAX_RISK_ADD`, so a larger sum would never reach the peers).
pub const MAX_RISK_ADD: f64 = 1000.0;

/// Lock stripes of the pending rate usage (recorded on every request).
const RATE_SHARDS: usize = 16;

/// A rate limiter of [`crate::ratelimit::RateLimits`], or a cap of the
/// autonomy budget (`halt.budget`, tool calls per client).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Limiter {
    /// `per_ip_rpm` (requests without credentials).
    Ip,
    /// `per_ip_authenticated_rpm`.
    IpAuth,
    /// `per_key_rpm`.
    Key,
    /// Per (key, user).
    User,
    /// Per (policy key, JWT user).
    JwtUser,
    /// `jwt_org_rpm`.
    JwtOrg,
    /// `halt.budget.tool_calls_per_minute`. Instances without the budget
    /// do not know the name and drop these entries.
    ToolCallsMinute,
    /// `halt.budget.tool_calls_per_day`.
    ToolCallsDay,
}

impl Limiter {
    pub const ALL: [Limiter; 8] = [
        Limiter::Ip,
        Limiter::IpAuth,
        Limiter::Key,
        Limiter::User,
        Limiter::JwtUser,
        Limiter::JwtOrg,
        Limiter::ToolCallsMinute,
        Limiter::ToolCallsDay,
    ];

    /// Name on the wire.
    pub fn name(self) -> &'static str {
        match self {
            Limiter::Ip => "ip",
            Limiter::IpAuth => "ip_auth",
            Limiter::Key => "key",
            Limiter::User => "user",
            Limiter::JwtUser => "jwt_user",
            Limiter::JwtOrg => "jwt_org",
            Limiter::ToolCallsMinute => "tool_calls_minute",
            Limiter::ToolCallsDay => "tool_calls_day",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.name() == s)
    }
}

/// Requests served from one bucket (see the crate docs of
/// `shield-cluster`: `v` is the GCRA virtual arrival time of these
/// requests alone).
#[derive(Debug, Clone, PartialEq)]
pub struct SharedRate {
    pub limiter: Limiter,
    pub key: Vec<String>,
    pub n: u32,
    pub v: Instant,
    pub cell: Duration,
}

/// Tokens charged to a quota bucket on a UTC day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedTokens {
    pub bucket: String,
    pub day: Date,
    pub tokens: u64,
}

/// A cumulative-risk contribution and the fingerprints of the content it
/// counted.
#[derive(Debug, Clone, PartialEq)]
pub struct SharedRisk {
    pub principal: String,
    pub add: f64,
    pub at: Instant,
    pub window: Duration,
    pub fingerprints: Vec<u64>,
}

/// Usage of one hand-over (local) or one peer request (remote).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SharedUsage {
    pub rates: Vec<SharedRate>,
    pub tokens: Vec<SharedTokens>,
    pub risk: Vec<SharedRisk>,
}

impl SharedUsage {
    pub fn len(&self) -> usize {
        self.rates.len() + self.tokens.len() + self.risk.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Outcome of applying a peer's usage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SharedApplied {
    pub applied: u32,
    /// Not taken: kind not shared here, unknown limiter or unreadable
    /// key, table full (`max_keys`).
    pub dropped: u32,
}

/// Counters for `/admin/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShareStats {
    pub rate_limits: bool,
    pub quotas: bool,
    pub risk: bool,
    /// Keys waiting for the next hand-over.
    pub pending: usize,
    /// Local usage of new keys dropped because `max_keys` keys were
    /// already waiting.
    pub dropped: u64,
    /// Peer usage entries applied / not taken here.
    pub applied: u64,
    pub refused: u64,
}

#[derive(Clone, Copy)]
struct PendingRate {
    n: u32,
    v: Instant,
    cell: Duration,
}

type RateMap = HashMap<(Limiter, Vec<String>), PendingRate>;

/// The exchange point between the request path and the cluster link.
/// Shared by every configuration snapshot.
pub struct Share {
    rates_on: AtomicBool,
    quotas_on: AtomicBool,
    risk_on: AtomicBool,
    max_keys: AtomicUsize,
    /// Instances in the cluster, this one included (bounds the debt a
    /// peer's usage may put on a bucket).
    instances: AtomicUsize,
    hasher: RandomState,
    rates: Vec<Mutex<RateMap>>,
    tokens: Mutex<HashMap<(String, Date), u64>>,
    risk: Mutex<HashMap<String, SharedRisk>>,
    dropped: AtomicU64,
    pub(crate) applied: AtomicU64,
    pub(crate) refused: AtomicU64,
}

impl Default for Share {
    fn default() -> Self {
        Self {
            rates_on: AtomicBool::new(false),
            quotas_on: AtomicBool::new(false),
            risk_on: AtomicBool::new(false),
            max_keys: AtomicUsize::new(1),
            instances: AtomicUsize::new(1),
            hasher: RandomState::new(),
            rates: (0..RATE_SHARDS).map(|_| Mutex::default()).collect(),
            tokens: Mutex::default(),
            risk: Mutex::default(),
            dropped: AtomicU64::new(0),
            applied: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Share {
    /// Starts recording and accepting the kinds `cfg` shares, in a
    /// cluster of `peers` other instances.
    pub fn enable(&self, cfg: &shield_config::ClusterShareConfig, peers: usize) {
        self.max_keys.store(cfg.max_keys.max(1), Ordering::Relaxed);
        self.instances
            .store(peers.saturating_add(1), Ordering::Relaxed);
        self.rates_on.store(cfg.rate_limits, Ordering::Release);
        self.quotas_on.store(cfg.quotas, Ordering::Release);
        self.risk_on.store(cfg.risk, Ordering::Release);
    }

    #[inline]
    pub(crate) fn rates_on(&self) -> bool {
        self.rates_on.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn quotas_on(&self) -> bool {
        self.quotas_on.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn risk_on(&self) -> bool {
        self.risk_on.load(Ordering::Acquire)
    }

    pub(crate) fn max_keys(&self) -> usize {
        self.max_keys.load(Ordering::Relaxed)
    }

    pub(crate) fn instances(&self) -> usize {
        self.instances.load(Ordering::Relaxed)
    }

    fn full(&self, len: usize) -> bool {
        if len >= self.max_keys() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// One request served from a bucket of `limiter` at `now` (the GCRA
    /// fold of this instance's own requests: `v = max(v, now) + cell`).
    pub(crate) fn record_rate(
        &self,
        limiter: Limiter,
        key: impl FnOnce() -> Vec<String>,
        cell: Duration,
        now: Instant,
    ) {
        self.record_rates(limiter, key, 1, cell, now);
    }

    /// `n` cells counted at once (the tool calls of a response).
    pub(crate) fn record_rates(
        &self,
        limiter: Limiter,
        key: impl FnOnce() -> Vec<String>,
        n: u32,
        cell: Duration,
        now: Instant,
    ) {
        if n == 0 {
            return;
        }
        let key = (limiter, key());
        let i = (self.hasher.hash_one(&key) as usize) % self.rates.len();
        let mut m = lock(&self.rates[i]);
        let len = m.len();
        let cells = cell.saturating_mul(n);
        match m.entry(key) {
            Entry::Occupied(mut o) => {
                let p = o.get_mut();
                p.n = p.n.saturating_add(n);
                p.v = p.v.max(now) + cells;
                p.cell = cell;
            }
            Entry::Vacant(v) => {
                // Per stripe: `max_keys` in all.
                if !self.full(len.saturating_mul(self.rates.len())) {
                    v.insert(PendingRate {
                        n,
                        v: now + cells,
                        cell,
                    });
                }
            }
        }
    }

    /// Tokens settled for `bucket` on `day`.
    pub(crate) fn record_tokens(&self, bucket: &str, day: Date, tokens: u64) {
        if tokens == 0 {
            return;
        }
        let mut m = lock(&self.tokens);
        let len = m.len();
        let k = (bucket.to_string(), day);
        match m.get_mut(&k) {
            Some(n) => *n = n.saturating_add(tokens),
            None => {
                if !self.full(len) {
                    m.insert(k, tokens);
                }
            }
        }
    }

    /// A risk contribution counted here.
    pub(crate) fn record_risk(&self, r: SharedRisk) {
        let mut m = lock(&self.risk);
        let len = m.len();
        match m.get_mut(&r.principal) {
            Some(e) => {
                // Expressed at the later time (decay applied once).
                let dt = r.at.saturating_duration_since(e.at).as_secs_f64();
                let w = r.window.as_secs_f64().max(1e-3);
                e.add = (e.add * (-dt / w).exp() + r.add).min(MAX_RISK_ADD);
                e.at = e.at.max(r.at);
                e.window = r.window;
                for fp in r.fingerprints {
                    if e.fingerprints.len() < 64 && !e.fingerprints.contains(&fp) {
                        e.fingerprints.push(fp);
                    }
                }
            }
            None => {
                if !self.full(len) {
                    let add = r.add.min(MAX_RISK_ADD);
                    m.insert(r.principal.clone(), SharedRisk { add, ..r });
                }
            }
        }
    }

    /// Everything recorded since the last call.
    pub fn drain(&self) -> SharedUsage {
        let mut out = SharedUsage::default();
        for shard in &self.rates {
            let m = std::mem::take(&mut *lock(shard));
            out.rates
                .extend(m.into_iter().map(|((limiter, key), p)| SharedRate {
                    limiter,
                    key,
                    n: p.n,
                    v: p.v,
                    cell: p.cell,
                }));
        }
        let tokens = std::mem::take(&mut *lock(&self.tokens));
        out.tokens.extend(
            tokens
                .into_iter()
                .map(|((bucket, day), tokens)| SharedTokens {
                    bucket,
                    day,
                    tokens,
                }),
        );
        let risk = std::mem::take(&mut *lock(&self.risk));
        out.risk.extend(risk.into_values());
        out
    }

    pub fn stats(&self) -> ShareStats {
        let pending = self.rates.iter().map(|s| lock(s).len()).sum::<usize>()
            + lock(&self.tokens).len()
            + lock(&self.risk).len();
        ShareStats {
            rate_limits: self.rates_on(),
            quotas: self.quotas_on(),
            risk: self.risk_on(),
            pending,
            dropped: self.dropped.load(Ordering::Relaxed),
            applied: self.applied.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(max_keys: usize) -> Share {
        let s = Share::default();
        s.enable(
            &shield_config::ClusterShareConfig {
                max_keys,
                ..Default::default()
            },
            1,
        );
        s
    }

    #[test]
    fn rate_usage_is_the_fold_of_the_requests() {
        let s = on(100);
        let t0 = Instant::now();
        let cell = Duration::from_millis(100);
        for ms in [0u64, 10, 20, 1000] {
            s.record_rate(
                Limiter::Key,
                || vec!["k".into()],
                cell,
                t0 + Duration::from_millis(ms),
            );
        }
        let u = s.drain();
        assert_eq!(u.rates.len(), 1);
        let r = &u.rates[0];
        assert_eq!(r.n, 4);
        // 0, 10, 20 -> 300 ms; the request at 1000 ms starts again.
        assert_eq!(r.v, t0 + Duration::from_millis(1100));
        assert!(s.drain().is_empty(), "taken");
    }

    #[test]
    fn pending_keys_are_bounded_and_counted() {
        let s = on(16);
        let now = Instant::now();
        for i in 0..1000 {
            s.record_rate(
                Limiter::Ip,
                || vec![format!("10.0.{}.{}", i / 256, i % 256)],
                Duration::from_millis(1),
                now,
            );
            s.record_tokens(&format!("k{i}"), Date::MIN, 5);
        }
        let st = s.stats();
        assert!(st.pending <= 16 + 16 + RATE_SHARDS, "{st:?}");
        assert!(
            st.dropped >= 1000 - 16 + 1000 - 16 - RATE_SHARDS as u64,
            "{st:?}"
        );
    }

    #[test]
    fn risk_contributions_merge_with_decay() {
        let s = on(10);
        let t0 = Instant::now();
        let w = Duration::from_secs(10);
        let r = |add, at, fp| SharedRisk {
            principal: "ip:192.0.2.1".into(),
            add,
            at,
            window: w,
            fingerprints: vec![fp],
        };
        s.record_risk(r(1.0, t0, 1));
        s.record_risk(r(0.5, t0 + w, 2));
        let u = s.drain();
        assert_eq!(u.risk.len(), 1);
        let want = 0.5 + (-1.0f64).exp();
        assert!((u.risk[0].add - want).abs() < 1e-9);
        assert_eq!(u.risk[0].fingerprints, [1, 2]);
        // Large sums are kept within what a peer accepts.
        s.record_risk(r(MAX_RISK_ADD * 2.0, t0, 3));
        assert_eq!(s.drain().risk[0].add, MAX_RISK_ADD);
        s.record_risk(r(MAX_RISK_ADD - 1.0, t0, 4));
        s.record_risk(r(MAX_RISK_ADD - 1.0, t0, 5));
        assert_eq!(s.drain().risk[0].add, MAX_RISK_ADD);
    }

    #[test]
    fn several_cells_at_once_fold_like_single_ones() {
        let (a, b) = (on(10), on(10));
        let t0 = Instant::now();
        let cell = Duration::from_millis(100);
        a.record_rates(
            Limiter::ToolCallsMinute,
            || vec!["key:k".into()],
            3,
            cell,
            t0,
        );
        for _ in 0..3 {
            b.record_rate(Limiter::ToolCallsMinute, || vec!["key:k".into()], cell, t0);
        }
        let (ua, ub) = (a.drain(), b.drain());
        assert_eq!(ua.rates, ub.rates);
        assert_eq!((ua.rates[0].n, ua.rates[0].v), (3, t0 + 3 * cell));
        a.record_rates(Limiter::ToolCallsDay, || vec!["key:k".into()], 0, cell, t0);
        assert!(a.drain().is_empty(), "nothing counted");
    }

    #[test]
    fn limiter_names_round_trip() {
        for l in Limiter::ALL {
            assert_eq!(Limiter::from_name(l.name()), Some(l));
        }
        assert_eq!(Limiter::from_name("nope"), None);
    }
}
