//! Per-IP, per-key and per-(key, user) token-bucket rate limiting
//! (GCRA), plus per-IP concurrency counters (connections, in-flight
//! requests).
//!
//! Per-IP buckets come in two classes: `per_ip_rpm` for requests without
//! credentials (and for failed authentication), and a much higher ceiling
//! (`per_ip_authenticated_rpm`) for requests that present credentials, so
//! one NAT / proxy address can carry a whole organisation. Valid keys and
//! JWT users are limited by their own buckets: JWT users each get one at
//! the policy key's rate (no shared key ceiling unless `jwt_org_rpm`).
//!
//! IPv6 clients are keyed by a prefix (default /64): one subscriber
//! usually owns a whole /64 and can rotate addresses inside it.
//!
//! With `auth.required: false`, requests without credentials are the
//! normal traffic: the handler checks them against the higher per-IP
//! ceilings (`per_ip_authenticated_rpm`,
//! `max_inflight_per_client_authenticated`); only failed credentials are
//! charged to `per_ip_rpm`.
//!
//! # Buckets
//!
//! Each bucket is a GCRA (generic cell rate algorithm) cell: one
//! theoretical arrival time (TAT) per key. A request is allowed when
//! `max(TAT, now) + cell - now <= burst * cell` (`cell` = 60 s / rpm) and
//! then moves the TAT by one cell; a refused request changes nothing and
//! is told to retry when the TAT has come down far enough. This is the
//! algorithm `governor` implements; Shield keeps its own because a cluster
//! peer's usage (`cluster.share`) must be added to a bucket, which needs
//! the TAT itself: `n` requests a peer served, whose own fold ended at the
//! virtual arrival time `v`, move the TAT to `max(TAT + n * cell, v)`,
//! exactly the TAT the bucket would have had seen them after its own
//! requests (capped at the debt of every instance using its full burst).
//!
//! [`RateLimits`] also carries the request-body memory budget
//! (`inbound.max_buffered_request_mb`, see [`RateLimits::request_budget`]).

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use shield_config::RateLimitConfig;
use tokio::sync::Semaphore;

use crate::share::{Limiter, Share, SharedRate};

/// The key an address is accounted under: IPv4 (and IPv4-mapped IPv6) as
/// is, IPv6 masked to `v6_prefix` bits.
pub fn ip_key(ip: &IpAddr, v6_prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(_) => *ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let bits = u32::from(v6_prefix.min(128));
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(*v6) & mask))
        }
    }
}

/// A bucket key as it travels between instances (`cluster.share`).
pub(crate) trait ShareKey: Sized {
    fn parts(&self) -> Vec<String>;
    fn from_parts(parts: &[String]) -> Option<Self>;
}

impl ShareKey for IpAddr {
    fn parts(&self) -> Vec<String> {
        vec![self.to_string()]
    }
    fn from_parts(parts: &[String]) -> Option<Self> {
        match parts {
            [ip] => ip.parse().ok(),
            _ => None,
        }
    }
}

impl ShareKey for String {
    fn parts(&self) -> Vec<String> {
        vec![self.clone()]
    }
    fn from_parts(parts: &[String]) -> Option<Self> {
        match parts {
            [k] => Some(k.clone()),
            _ => None,
        }
    }
}

impl ShareKey for (String, String) {
    fn parts(&self) -> Vec<String> {
        vec![self.0.clone(), self.1.clone()]
    }
    fn from_parts(parts: &[String]) -> Option<Self> {
        match parts {
            [a, b] => Some((a.clone(), b.clone())),
            _ => None,
        }
    }
}

/// Lock stripes per bucket table.
const SHARDS: usize = 16;

/// Keyed GCRA buckets (see the module docs). Also the buckets of the
/// autonomy budget (`crate::autonomy`), where one cell is one tool call.
pub(crate) struct Gcra<K> {
    /// Emission interval: one request.
    pub(crate) cell: Duration,
    /// `burst * cell`: how far ahead of now the TAT may be after a request.
    pub(crate) tau: Duration,
    hasher: RandomState,
    shards: Vec<Mutex<HashMap<K, Instant>>>,
}

/// Outcome of adding a peer's usage to a bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Charged {
    Applied,
    /// The key is new here and the table already holds `max_keys` keys.
    Full,
}

impl<K: Hash + Eq + Clone> Gcra<K> {
    fn new(rpm: u32, burst: Option<u32>) -> Self {
        let rpm = rpm.max(1);
        let burst = burst.filter(|b| *b > 0).unwrap_or(rpm);
        let cell = Duration::from_secs(60) / rpm;
        Self {
            cell,
            tau: cell.saturating_mul(burst),
            hasher: RandomState::new(),
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
        }
    }

    /// `n` per `period`, up to `n` at once.
    pub(crate) fn per(period: Duration, n: u32) -> Self {
        let n = n.max(1);
        let cell = (period / n).max(Duration::from_nanos(1));
        Self {
            cell,
            tau: cell.saturating_mul(n),
            hasher: RandomState::new(),
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
        }
    }

    fn shard(&self, k: &K) -> MutexGuard<'_, HashMap<K, Instant>> {
        let i = (self.hasher.hash_one(k) as usize) % self.shards.len();
        self.shards[i].lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `Err(wait)` when `k` has no room for one more request at `now`.
    fn check(&self, k: &K, now: Instant) -> Result<(), Duration> {
        let mut m = self.shard(k);
        let tat = m.get(k).map_or(now, |t| (*t).max(now));
        let next = tat + self.cell;
        let ahead = next - now;
        if ahead > self.tau {
            return Err(ahead - self.tau);
        }
        match m.get_mut(k) {
            Some(t) => *t = next,
            None => {
                m.insert(k.clone(), next);
            }
        }
        Ok(())
    }

    /// `Err(wait)` when `k` has no room for `n` more at `now`; changes
    /// nothing either way.
    pub(crate) fn fits(&self, k: &K, n: u32, now: Instant) -> Result<(), Duration> {
        let m = self.shard(k);
        let tat = m.get(k).map_or(now, |t| (*t).max(now));
        let ahead = (tat + self.cell.saturating_mul(n)) - now;
        if ahead > self.tau {
            return Err(ahead - self.tau);
        }
        Ok(())
    }

    /// Counts `n` that happened at `now`, room or not, keeping the TAT at
    /// most `cap` ahead of `now`. Returns how far the bucket is now over
    /// its limit (zero when within).
    pub(crate) fn add(&self, k: &K, n: u32, now: Instant, cap: Duration) -> Duration {
        let mut m = self.shard(k);
        let tat = m.get(k).map_or(now, |t| (*t).max(now));
        let next = (tat + self.cell.saturating_mul(n)).min(now + cap.max(self.tau));
        match m.get_mut(k) {
            Some(t) => *t = next,
            None => {
                m.insert(k.clone(), next);
            }
        }
        (next - now).saturating_sub(self.tau)
    }

    /// Adds `n` requests served elsewhere whose own fold ended at `v`:
    /// `TAT = max(TAT + n * cell, v)`, at most `cap` ahead of `now`. A
    /// key that is not in the table counts as fully refilled.
    pub(crate) fn charge(
        &self,
        k: K,
        n: u32,
        v: Instant,
        now: Instant,
        cap: Duration,
        max_keys: usize,
    ) -> Charged {
        let limit = now + cap;
        let mut m = self.shard(&k);
        let per_shard = max_keys.div_ceil(self.shards.len()).max(1);
        let len = m.len();
        match m.get_mut(&k) {
            Some(t) => {
                let next = (*t + self.cell.saturating_mul(n)).max(v).min(limit);
                if next > *t {
                    *t = next;
                }
            }
            None => {
                let next = v.min(limit);
                if next > now {
                    if len >= per_shard {
                        return Charged::Full;
                    }
                    m.insert(k, next);
                }
            }
        }
        Charged::Applied
    }

    /// Keys with a bucket that is not full.
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    /// Drops keys whose bucket is full again.
    pub(crate) fn retain_recent(&self, now: Instant) {
        for s in &self.shards {
            let mut m = s.lock().unwrap_or_else(|e| e.into_inner());
            m.retain(|_, t| *t > now);
            m.shrink_to_fit();
        }
    }

    #[cfg(test)]
    fn tat(&self, k: &K) -> Option<Instant> {
        self.shard(k).get(k).copied()
    }
}

pub struct RateLimits {
    per_ip: Gcra<IpAddr>,
    /// Ceiling per IP for requests that present credentials.
    per_ip_auth: Gcra<IpAddr>,
    per_key: Gcra<String>,
    /// (key id or `-`, user id).
    per_user: Gcra<(String, String)>,
    /// JWT users: (policy key id, user id), at the key's rate.
    per_jwt_user: Gcra<(String, String)>,
    /// Optional shared ceiling of all JWT users of a policy key.
    jwt_org: Option<Gcra<String>>,
    v6_prefix: u8,
    /// Request-body memory budget in KiB permits, sized on first use from
    /// `inbound.max_buffered_request_mb` (`None`: unlimited). Per state,
    /// not per process: tests run many states in one process.
    request_budget: OnceLock<Option<Arc<Semaphore>>>,
    /// Usage shared with the cluster's peers (`cluster.share`).
    share: Option<Arc<Share>>,
    /// These are the current limiters (a reload's previous set keeps
    /// enforcing during its transition but no longer reports usage, so
    /// nothing is reported twice).
    reporting: AtomicBool,
}

impl RateLimits {
    #[cfg(test)]
    pub fn new(cfg: &RateLimitConfig) -> Self {
        Self::with_share(cfg, None)
    }

    /// Limiters that report their usage to `share` (when it is on).
    pub(crate) fn with_share(cfg: &RateLimitConfig, share: Option<Arc<Share>>) -> Self {
        let auth_ip = cfg.ip_authenticated_rpm();
        let jwt_user = cfg.jwt_user_rpm();
        Self {
            per_ip: Gcra::new(cfg.per_ip_rpm, cfg.burst),
            // The ceiling's burst scales with it (a configured `burst` is
            // sized for `per_ip_rpm`).
            per_ip_auth: Gcra::new(auth_ip, None),
            per_key: Gcra::new(cfg.per_key_rpm, cfg.burst),
            per_user: Gcra::new(cfg.user_rpm(), cfg.burst.map(|b| b.min(cfg.user_rpm()))),
            per_jwt_user: Gcra::new(jwt_user, cfg.burst.map(|b| b.min(jwt_user))),
            jwt_org: cfg.jwt_org_rpm.map(|rpm| Gcra::new(rpm, cfg.burst)),
            v6_prefix: cfg.ipv6_prefix,
            request_budget: OnceLock::new(),
            share,
            reporting: AtomicBool::new(true),
        }
    }

    /// Stops reporting usage (this set became a reload's previous set).
    pub(crate) fn stop_reporting(&self) {
        self.reporting.store(false, Ordering::Relaxed);
    }

    /// The request-body budget (`inbound.max_buffered_request_mb` = `mb`,
    /// KiB permits; `None` when unlimited). Created on the first call; the
    /// configuration does not change at runtime.
    pub fn request_budget(&self, mb: u64) -> Option<Arc<Semaphore>> {
        self.request_budget
            .get_or_init(|| match mb {
                0 => None,
                mb => Some(Arc::new(Semaphore::new(
                    usize::try_from(mb.saturating_mul(1024))
                        .unwrap_or(usize::MAX)
                        .min(Semaphore::MAX_PERMITS),
                ))),
            })
            .clone()
    }

    /// Per-IP bucket of requests without credentials (or with failed
    /// ones). `Err(retry_after_seconds)` when limited.
    pub fn check_ip(&self, ip: &IpAddr) -> Result<(), u64> {
        self.check(Limiter::Ip, &self.per_ip, &ip_key(ip, self.v6_prefix))
    }

    /// Per-IP safety ceiling of requests that present credentials.
    pub fn check_ip_authenticated(&self, ip: &IpAddr) -> Result<(), u64> {
        self.check(
            Limiter::IpAuth,
            &self.per_ip_auth,
            &ip_key(ip, self.v6_prefix),
        )
    }

    pub fn check_key(&self, key: &str) -> Result<(), u64> {
        self.check(Limiter::Key, &self.per_key, &key.to_string())
    }

    /// Bucket of one end user of a key (`key == None`: keyless identity).
    pub fn check_user(&self, key: Option<&str>, user: &str) -> Result<(), u64> {
        let k = (key.unwrap_or("-").to_string(), user.to_string());
        self.check(Limiter::User, &self.per_user, &k)
    }

    /// Bucket of one JWT user of the policy key `key` (the key's rate,
    /// per user).
    pub fn check_jwt_user(&self, key: &str, user: &str) -> Result<(), u64> {
        let k = (key.to_string(), user.to_string());
        self.check(Limiter::JwtUser, &self.per_jwt_user, &k)
    }

    /// Shared ceiling of all JWT users of `key` (`rate_limit.jwt_org_rpm`;
    /// always `Ok` when unset).
    pub fn check_jwt_org(&self, key: &str) -> Result<(), u64> {
        match &self.jwt_org {
            Some(l) => self.check(Limiter::JwtOrg, l, &key.to_string()),
            None => Ok(()),
        }
    }

    fn check<K: Hash + Eq + Clone + ShareKey>(
        &self,
        limiter: Limiter,
        l: &Gcra<K>,
        k: &K,
    ) -> Result<(), u64> {
        let now = Instant::now();
        l.check(k, now)
            .map_err(|wait| wait.as_secs() + u64::from(wait.subsec_nanos() > 0))?;
        if let Some(share) = &self.share {
            if share.rates_on() && self.reporting.load(Ordering::Relaxed) {
                share.record_rate(limiter, || k.parts(), l.cell, now);
            }
        }
        Ok(())
    }

    /// Adds a peer's usage (`cluster.share`) to the bucket it names.
    /// `instances` (the cluster's size) bounds the debt: at most every
    /// instance's full burst ahead of now. `None` when the limiter or key
    /// cannot be used here.
    pub(crate) fn charge(
        &self,
        r: &SharedRate,
        now: Instant,
        instances: usize,
        max_keys: usize,
    ) -> Option<Charged> {
        fn go<K: Hash + Eq + Clone + ShareKey>(
            l: &Gcra<K>,
            r: &SharedRate,
            now: Instant,
            instances: usize,
            max_keys: usize,
        ) -> Option<Charged> {
            let k = K::from_parts(&r.key)?;
            let n = u32::try_from(instances.max(1)).unwrap_or(u32::MAX);
            let cap = l.tau.saturating_mul(n);
            Some(l.charge(k, r.n, r.v, now, cap, max_keys))
        }
        match r.limiter {
            Limiter::Ip => go(&self.per_ip, r, now, instances, max_keys),
            Limiter::IpAuth => go(&self.per_ip_auth, r, now, instances, max_keys),
            Limiter::Key => go(&self.per_key, r, now, instances, max_keys),
            Limiter::User => go(&self.per_user, r, now, instances, max_keys),
            Limiter::JwtUser => go(&self.per_jwt_user, r, now, instances, max_keys),
            Limiter::JwtOrg => go(self.jwt_org.as_ref()?, r, now, instances, max_keys),
            // The autonomy budget's buckets (`crate::autonomy`).
            Limiter::ToolCallsMinute | Limiter::ToolCallsDay => None,
        }
    }

    /// Drops state for keys that are back to a full bucket.
    pub fn housekeeping(&self) {
        let now = Instant::now();
        self.per_ip.retain_recent(now);
        self.per_ip_auth.retain_recent(now);
        self.per_key.retain_recent(now);
        self.per_user.retain_recent(now);
        self.per_jwt_user.retain_recent(now);
        if let Some(l) = &self.jwt_org {
            l.retain_recent(now);
        }
    }
}

/// Counts concurrent holders per address key, up to `max` each. Holders
/// of the credentialed class ([`Counter::try_acquire_credentialed`]) are
/// counted apart, against their own cap.
pub struct Counter {
    max: usize,
    v6_prefix: u8,
    map: Mutex<HashMap<(IpAddr, bool), usize>>,
}

/// Releases one slot on drop.
pub struct CounterGuard {
    counter: Arc<Counter>,
    key: (IpAddr, bool),
}

impl Counter {
    pub fn new(max: usize, v6_prefix: u8) -> Arc<Self> {
        Arc::new(Self {
            max,
            v6_prefix,
            map: Mutex::new(HashMap::new()),
        })
    }

    /// `None` when `ip` already holds `max` slots.
    pub fn try_acquire(self: &Arc<Self>, ip: &IpAddr) -> Option<CounterGuard> {
        self.acquire((ip_key(ip, self.v6_prefix), false), self.max)
    }

    /// A slot of the credentialed class (requests that present an API key
    /// or JWT), counted apart from [`Counter::try_acquire`], up to `max`.
    pub fn try_acquire_credentialed(
        self: &Arc<Self>,
        ip: &IpAddr,
        max: usize,
    ) -> Option<CounterGuard> {
        self.acquire((ip_key(ip, self.v6_prefix), true), max)
    }

    fn acquire(self: &Arc<Self>, key: (IpAddr, bool), max: usize) -> Option<CounterGuard> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(key).or_insert(0);
        if *n >= max {
            if *n == 0 {
                map.remove(&key);
            }
            return None;
        }
        *n += 1;
        Some(CounterGuard {
            counter: self.clone(),
            key,
        })
    }

    #[cfg(test)]
    fn current(&self, ip: &IpAddr) -> usize {
        let map = self.map.lock().unwrap();
        map.get(&(ip_key(ip, self.v6_prefix), false))
            .copied()
            .unwrap_or(0)
    }
}

impl Drop for CounterGuard {
    fn drop(&mut self) {
        let mut map = self.counter.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_prefix_keying() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_key(&a, 64), ip_key(&b, 64));
        assert_ne!(ip_key(&a, 64), ip_key(&c, 64));
        assert_ne!(ip_key(&a, 128), ip_key(&b, 128));
        let mapped: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
        assert_eq!(ip_key(&mapped, 64).to_string(), "1.2.3.4");
    }

    #[test]
    fn ipv6_rotation_shares_bucket() {
        let rl = RateLimits::new(&RateLimitConfig {
            per_ip_rpm: 2,
            ..Default::default()
        });
        assert!(rl.check_ip(&"2001:db8::1".parse().unwrap()).is_ok());
        assert!(rl.check_ip(&"2001:db8::2".parse().unwrap()).is_ok());
        assert!(rl.check_ip(&"2001:db8::3".parse().unwrap()).is_err());
        assert!(rl.check_ip(&"2001:db8:0:1::3".parse().unwrap()).is_ok());
    }

    #[test]
    fn per_user_buckets_under_key_ceiling() {
        let rl = RateLimits::new(&RateLimitConfig {
            per_key_rpm: 4,
            ..Default::default()
        });
        // Default per-user rate: half the key's.
        assert!(rl.check_user(Some("k"), "alice").is_ok());
        assert!(rl.check_user(Some("k"), "alice").is_ok());
        assert!(rl.check_user(Some("k"), "alice").is_err(), "alice limited");
        assert!(rl.check_user(Some("k"), "bob").is_ok(), "bob unaffected");
        assert!(rl.check_user(Some("other"), "alice").is_ok(), "per key");
        assert!(rl.check_user(None, "alice").is_ok(), "keyless identity");
        let rl = RateLimits::new(&RateLimitConfig {
            per_key_rpm: 2,
            per_user_rpm: Some(10),
            ..Default::default()
        });
        assert!(rl.check_user(Some("k"), "a").is_ok());
        assert!(rl.check_key("k").is_ok());
        assert!(rl.check_user(Some("k"), "b").is_ok());
        assert!(rl.check_key("k").is_ok());
        assert!(rl.check_user(Some("k"), "c").is_ok());
        assert!(rl.check_key("k").is_err(), "key ceiling still applies");
    }

    #[test]
    fn counter_caps_and_releases() {
        let c = Counter::new(2, 64);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let g1 = c.try_acquire(&ip).unwrap();
        let _g2 = c.try_acquire(&ip).unwrap();
        assert!(c.try_acquire(&ip).is_none());
        assert!(c.try_acquire(&"10.0.0.2".parse().unwrap()).is_some());
        drop(g1);
        assert_eq!(c.current(&ip), 1);
        assert!(c.try_acquire(&ip).is_some());
    }
}

/// Shared IPs, shared keys and SSO organisations (production defaults).
#[cfg(test)]
mod org_tests {
    use super::*;

    #[test]
    fn credentialed_ip_ceiling_is_separate_and_higher() {
        let cfg = RateLimitConfig {
            per_ip_rpm: 2,
            ..Default::default()
        };
        assert_eq!(cfg.ip_authenticated_rpm(), 20);
        let rl = RateLimits::new(&cfg);
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        assert!(rl.check_ip(&ip).is_ok());
        assert!(rl.check_ip(&ip).is_ok());
        assert!(rl.check_ip(&ip).is_err(), "anonymous bucket spent");
        for i in 0..20 {
            assert!(rl.check_ip_authenticated(&ip).is_ok(), "{i}");
        }
        assert!(
            rl.check_ip_authenticated(&ip).is_err(),
            "ceiling still applies"
        );
        let explicit = RateLimitConfig {
            per_ip_rpm: 2,
            per_ip_authenticated_rpm: Some(3),
            ..Default::default()
        };
        assert_eq!(explicit.ip_authenticated_rpm(), 3);
    }

    #[test]
    fn jwt_users_get_own_buckets_at_the_key_rate() {
        let cfg = RateLimitConfig {
            per_key_rpm: 3,
            ..Default::default()
        };
        assert_eq!(cfg.jwt_user_rpm(), 3, "the key's rate, per user");
        let rl = RateLimits::new(&cfg);
        for user in ["alice", "bob", "carol", "dave"] {
            for _ in 0..3 {
                assert!(rl.check_jwt_user("sso", user).is_ok(), "{user}");
                assert!(rl.check_jwt_org("sso").is_ok(), "no org ceiling by default");
            }
            assert!(rl.check_jwt_user("sso", user).is_err(), "{user} limited");
        }
        let org = RateLimits::new(&RateLimitConfig {
            per_key_rpm: 3,
            jwt_org_rpm: Some(4),
            ..Default::default()
        });
        for _ in 0..4 {
            assert!(org.check_jwt_org("sso").is_ok());
        }
        assert!(org.check_jwt_org("sso").is_err(), "explicit org ceiling");
        assert_eq!(
            RateLimitConfig {
                per_user_rpm: Some(7),
                ..Default::default()
            }
            .jwt_user_rpm(),
            7
        );
    }

    #[test]
    fn credentialed_inflight_counted_apart() {
        let c = Counter::new(1, 64);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let _anon = c.try_acquire(&ip).unwrap();
        assert!(c.try_acquire(&ip).is_none());
        let a = c.try_acquire_credentialed(&ip, 2).unwrap();
        let _b = c.try_acquire_credentialed(&ip, 2).unwrap();
        assert!(c.try_acquire_credentialed(&ip, 2).is_none());
        drop(a);
        assert!(c.try_acquire_credentialed(&ip, 2).is_some());
        assert_eq!(c.current(&ip), 1, "anonymous count unaffected");
    }

    #[test]
    fn defaults() {
        let cfg = RateLimitConfig::default();
        assert_eq!(cfg.per_key_rpm, 600);
        assert_eq!(cfg.per_ip_rpm, 120);
        assert_eq!(cfg.ip_authenticated_rpm(), 1200);
        assert_eq!(cfg.user_rpm(), 300);
        assert_eq!(cfg.jwt_user_rpm(), 600);
        assert!(cfg.jwt_org_rpm.is_none());
        let http = shield_config::HttpLimitsConfig::default();
        assert_eq!(http.max_inflight_per_client, 64);
        assert_eq!(http.inflight_authenticated(), 640);
    }
}

/// Buckets shared between instances (`cluster.share`).
#[cfg(test)]
mod share_tests {
    use super::*;
    use crate::share::SharedUsage;

    fn sharing(cfg: &RateLimitConfig, peers: usize) -> (RateLimits, Arc<Share>) {
        let share = Arc::new(Share::default());
        share.enable(&shield_config::ClusterShareConfig::default(), peers);
        (RateLimits::with_share(cfg, Some(share.clone())), share)
    }

    fn apply(to: &RateLimits, u: &SharedUsage, peers: usize) {
        let now = Instant::now();
        for r in &u.rates {
            assert_eq!(
                to.charge(r, now, peers + 1, 1000),
                Some(Charged::Applied),
                "{r:?}"
            );
        }
    }

    /// The same GCRA as before: `burst` requests at once, then one per
    /// cell; the wait names when the next one fits.
    #[test]
    fn gcra_allows_the_burst_then_the_rate() {
        let g: Gcra<String> = Gcra::new(60, Some(3));
        let t0 = Instant::now();
        let k = "k".to_string();
        for _ in 0..3 {
            assert!(g.check(&k, t0).is_ok());
        }
        assert_eq!(g.check(&k, t0), Err(Duration::from_secs(1)));
        assert!(g.check(&k, t0 + Duration::from_secs(1)).is_ok());
        assert!(g.check(&k, t0 + Duration::from_secs(1)).is_err());
        // Refusals change nothing.
        assert_eq!(g.tat(&k), Some(t0 + Duration::from_secs(4)));
    }

    /// A peer's requests move the bucket exactly as if they had been
    /// served here after this instance's own: `max(TAT + n * cell, v)`.
    #[test]
    fn charged_usage_is_the_fold_of_the_peers_requests() {
        let g: Gcra<String> = Gcra::new(60, Some(10));
        let t0 = Instant::now();
        let k = "k".to_string();
        let cap = Duration::from_secs(3600);
        // Unknown key: the peer's own fold.
        g.charge(k.clone(), 3, t0 + Duration::from_secs(3), t0, cap, 10);
        assert_eq!(g.tat(&k), Some(t0 + Duration::from_secs(3)));
        // Known key: n cells after the local TAT ...
        g.charge(k.clone(), 2, t0 + Duration::from_secs(1), t0, cap, 10);
        assert_eq!(g.tat(&k), Some(t0 + Duration::from_secs(5)));
        // ... or the peer's fold when that is later.
        g.charge(k.clone(), 1, t0 + Duration::from_secs(9), t0, cap, 10);
        assert_eq!(g.tat(&k), Some(t0 + Duration::from_secs(9)));
        // Usage that ended long ago adds nothing to an unknown key.
        let old = t0.checked_sub(Duration::from_secs(60)).unwrap_or(t0);
        g.charge("idle".to_string(), 5, old, t0, cap, 10);
        assert_eq!(g.tat(&"idle".to_string()), None);
        // The debt is capped.
        g.charge(k.clone(), 1000, t0, t0, Duration::from_secs(20), 10);
        assert_eq!(g.tat(&k), Some(t0 + Duration::from_secs(20)));
    }

    /// Two instances, one client alternating between them: once each has
    /// the other's usage the combined count is limited like one instance
    /// (here: the burst of 10, not 20).
    #[test]
    fn two_instances_limit_the_combined_requests() {
        let cfg = RateLimitConfig {
            per_key_rpm: 10,
            ..Default::default()
        };
        let (a, sa) = sharing(&cfg, 1);
        let (b, sb) = sharing(&cfg, 1);
        let mut served = 0;
        for i in 0..40 {
            let (me, my_share, other) = if i % 2 == 0 {
                (&a, &sa, &b)
            } else {
                (&b, &sb, &a)
            };
            if me.check_key("k").is_ok() {
                served += 1;
            }
            // Hand-over after every request (the interval is shorter than
            // the client's pace).
            apply(other, &my_share.drain(), 1);
        }
        assert_eq!(served, 10, "the burst of one bucket, not two");
        // Without the hand-over each instance serves its own burst.
        let (c, _) = sharing(&cfg, 1);
        let (d, _) = sharing(&cfg, 1);
        let alone = (0..40)
            .filter(|i| {
                if i % 2 == 0 {
                    c.check_key("k")
                } else {
                    d.check_key("k")
                }
                .is_ok()
            })
            .count();
        assert_eq!(alone, 20);
    }

    /// Usage reported late (the overshoot of one hand-over interval) is
    /// still charged: the next requests wait for it.
    #[test]
    fn late_usage_is_charged_as_debt() {
        let cfg = RateLimitConfig {
            per_key_rpm: 6,
            burst: Some(6),
            ..Default::default()
        };
        let (a, sa) = sharing(&cfg, 1);
        let (b, _) = sharing(&cfg, 1);
        for _ in 0..6 {
            assert!(a.check_key("k").is_ok());
            assert!(b.check_key("k").is_ok(), "b has not heard of a yet");
        }
        apply(&b, &sa.drain(), 1);
        // b now carries all 12 requests: the 13th fits once 7 cells (10 s
        // each) beyond the burst of 6 have passed, as on one instance.
        let wait = b.check_key("k").unwrap_err();
        assert!((69..=71).contains(&wait), "{wait}");
    }

    /// Every limiter reports and takes usage; keys survive the trip; a
    /// reload's previous limiters stop reporting; unknown keys of a full
    /// table are refused, never the local limit.
    #[test]
    fn every_limiter_shares_and_tables_are_bounded() {
        let cfg = RateLimitConfig {
            per_ip_rpm: 5,
            per_key_rpm: 5,
            jwt_org_rpm: Some(5),
            ..Default::default()
        };
        let (a, sa) = sharing(&cfg, 1);
        let ip: IpAddr = "2001:db8:1:2::7".parse().unwrap();
        a.check_ip(&ip).unwrap();
        a.check_ip_authenticated(&ip).unwrap();
        a.check_key("k").unwrap();
        a.check_user(Some("k"), "alice").unwrap();
        a.check_jwt_user("sso", "bob").unwrap();
        a.check_jwt_org("sso").unwrap();
        let u = sa.drain();
        let mut names: Vec<&str> = u.rates.iter().map(|r| r.limiter.name()).collect();
        names.sort();
        assert_eq!(
            names,
            ["ip", "ip_auth", "jwt_org", "jwt_user", "key", "user"]
        );
        let ip_rate = u.rates.iter().find(|r| r.limiter == Limiter::Ip).unwrap();
        assert_eq!(ip_rate.key, ["2001:db8:1:2::"], "the /64 bucket");
        let (b, _) = sharing(&cfg, 1);
        apply(&b, &u, 1);
        assert!(b.per_ip.tat(&ip_key(&ip, 64)).is_some());
        assert!(b.per_user.tat(&("k".into(), "alice".into())).is_some());
        // A key that cannot be read is not applied.
        let mut bad = u.rates[0].clone();
        bad.key = vec!["a".into(), "b".into(), "c".into()];
        assert_eq!(b.charge(&bad, Instant::now(), 2, 1000), None);
        // A previous set enforces but does not report.
        a.stop_reporting();
        a.check_key("other").unwrap();
        assert!(sa.drain().is_empty());
        // Full table: new keys from a peer are refused.
        let (c, _) = sharing(&cfg, 1);
        let now = Instant::now();
        let mut full = 0;
        for i in 0..200 {
            let mut r = u
                .rates
                .iter()
                .find(|r| r.limiter == Limiter::Key)
                .unwrap()
                .clone();
            r.key = vec![format!("k{i}")];
            r.v = now + Duration::from_secs(10);
            if c.charge(&r, now, 2, 32) == Some(Charged::Full) {
                full += 1;
            }
        }
        assert!(full >= 200 - 32 - SHARDS, "{full}");
        assert!(c.check_key("fresh").is_ok(), "local requests still served");
    }
}
