//! Per-IP, per-key and per-(key, user) token-bucket rate limiting
//! (governor), plus per-IP
//! concurrency counters (connections, in-flight requests).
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
//! [`RateLimits`] also carries the request-body memory budget
//! (`inbound.max_buffered_request_mb`, see [`RateLimits::request_budget`]).

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, OnceLock};

use governor::clock::{Clock, DefaultClock};
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use shield_config::RateLimitConfig;
use tokio::sync::Semaphore;

type Keyed<K> = RateLimiter<K, DefaultKeyedStateStore<K>, DefaultClock>;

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

pub struct RateLimits {
    per_ip: Keyed<IpAddr>,
    /// Ceiling per IP for requests that present credentials.
    per_ip_auth: Keyed<IpAddr>,
    per_key: Keyed<String>,
    /// (key id or `-`, user id).
    per_user: Keyed<(String, String)>,
    /// JWT users: (policy key id, user id), at the key's rate.
    per_jwt_user: Keyed<(String, String)>,
    /// Optional shared ceiling of all JWT users of a policy key.
    jwt_org: Option<Keyed<String>>,
    clock: DefaultClock,
    v6_prefix: u8,
    /// Request-body memory budget in KiB permits, sized on first use from
    /// `inbound.max_buffered_request_mb` (`None`: unlimited). Per state,
    /// not per process: tests run many states in one process.
    request_budget: OnceLock<Option<Arc<Semaphore>>>,
}

fn quota(rpm: u32, burst: Option<u32>) -> Quota {
    let rpm = NonZeroU32::new(rpm).unwrap_or(NonZeroU32::MIN);
    let burst = burst.and_then(NonZeroU32::new).unwrap_or(rpm);
    Quota::per_minute(rpm).allow_burst(burst)
}

impl RateLimits {
    pub fn new(cfg: &RateLimitConfig) -> Self {
        let auth_ip = cfg.ip_authenticated_rpm();
        let jwt_user = cfg.jwt_user_rpm();
        Self {
            per_ip: RateLimiter::keyed(quota(cfg.per_ip_rpm, cfg.burst)),
            // The ceiling's burst scales with it (a configured `burst` is
            // sized for `per_ip_rpm`).
            per_ip_auth: RateLimiter::keyed(quota(auth_ip, None)),
            per_key: RateLimiter::keyed(quota(cfg.per_key_rpm, cfg.burst)),
            per_user: RateLimiter::keyed(quota(
                cfg.user_rpm(),
                cfg.burst.map(|b| b.min(cfg.user_rpm())),
            )),
            per_jwt_user: RateLimiter::keyed(quota(jwt_user, cfg.burst.map(|b| b.min(jwt_user)))),
            jwt_org: cfg
                .jwt_org_rpm
                .map(|rpm| RateLimiter::keyed(quota(rpm, cfg.burst))),
            clock: DefaultClock::default(),
            v6_prefix: cfg.ipv6_prefix,
            request_budget: OnceLock::new(),
        }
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
        self.check(&self.per_ip, &ip_key(ip, self.v6_prefix))
    }

    /// Per-IP safety ceiling of requests that present credentials.
    pub fn check_ip_authenticated(&self, ip: &IpAddr) -> Result<(), u64> {
        self.check(&self.per_ip_auth, &ip_key(ip, self.v6_prefix))
    }

    pub fn check_key(&self, key: &str) -> Result<(), u64> {
        self.check(&self.per_key, &key.to_string())
    }

    /// Bucket of one end user of a key (`key == None`: keyless identity).
    pub fn check_user(&self, key: Option<&str>, user: &str) -> Result<(), u64> {
        let k = (key.unwrap_or("-").to_string(), user.to_string());
        self.check(&self.per_user, &k)
    }

    /// Bucket of one JWT user of the policy key `key` (the key's rate,
    /// per user).
    pub fn check_jwt_user(&self, key: &str, user: &str) -> Result<(), u64> {
        let k = (key.to_string(), user.to_string());
        self.check(&self.per_jwt_user, &k)
    }

    /// Shared ceiling of all JWT users of `key` (`rate_limit.jwt_org_rpm`;
    /// always `Ok` when unset).
    pub fn check_jwt_org(&self, key: &str) -> Result<(), u64> {
        match &self.jwt_org {
            Some(l) => self.check(l, &key.to_string()),
            None => Ok(()),
        }
    }

    fn check<K: Hash + Eq + Clone>(&self, l: &Keyed<K>, k: &K) -> Result<(), u64> {
        l.check_key(k).map_err(|nu| {
            let wait = nu.wait_time_from(self.clock.now());
            wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
        })
    }

    /// Drops state for keys that are back to a full bucket.
    pub fn housekeeping(&self) {
        self.per_ip.retain_recent();
        self.per_ip_auth.retain_recent();
        self.per_key.retain_recent();
        self.per_user.retain_recent();
        self.per_jwt_user.retain_recent();
        self.per_ip.shrink_to_fit();
        self.per_ip_auth.shrink_to_fit();
        self.per_key.shrink_to_fit();
        self.per_user.shrink_to_fit();
        self.per_jwt_user.shrink_to_fit();
        if let Some(l) = &self.jwt_org {
            l.retain_recent();
            l.shrink_to_fit();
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
