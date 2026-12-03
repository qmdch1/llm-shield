//! Per-IP, per-key and per-(key, user) token-bucket rate limiting
//! (governor), plus per-IP
//! concurrency counters (connections, in-flight requests).
//!
//! IPv6 clients are keyed by a prefix (default /64): one subscriber
//! usually owns a whole /64 and can rotate addresses inside it.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

use governor::clock::{Clock, DefaultClock};
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use shield_config::RateLimitConfig;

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
    per_key: Keyed<String>,
    /// (key id or `-`, user id).
    per_user: Keyed<(String, String)>,
    clock: DefaultClock,
    v6_prefix: u8,
}

fn quota(rpm: u32, burst: Option<u32>) -> Quota {
    let rpm = NonZeroU32::new(rpm).unwrap_or(NonZeroU32::MIN);
    let burst = burst.and_then(NonZeroU32::new).unwrap_or(rpm);
    Quota::per_minute(rpm).allow_burst(burst)
}

impl RateLimits {
    pub fn new(cfg: &RateLimitConfig) -> Self {
        Self {
            per_ip: RateLimiter::keyed(quota(cfg.per_ip_rpm, cfg.burst)),
            per_key: RateLimiter::keyed(quota(cfg.per_key_rpm, cfg.burst)),
            per_user: RateLimiter::keyed(quota(
                cfg.user_rpm(),
                cfg.burst.map(|b| b.min(cfg.user_rpm())),
            )),
            clock: DefaultClock::default(),
            v6_prefix: cfg.ipv6_prefix,
        }
    }

    /// `Err(retry_after_seconds)` when limited.
    pub fn check_ip(&self, ip: &IpAddr) -> Result<(), u64> {
        self.check(&self.per_ip, &ip_key(ip, self.v6_prefix))
    }

    pub fn check_key(&self, key: &str) -> Result<(), u64> {
        self.check(&self.per_key, &key.to_string())
    }

    /// Bucket of one end user of a key (`key == None`: keyless identity).
    pub fn check_user(&self, key: Option<&str>, user: &str) -> Result<(), u64> {
        let k = (key.unwrap_or("-").to_string(), user.to_string());
        self.check(&self.per_user, &k)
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
        self.per_key.retain_recent();
        self.per_user.retain_recent();
        self.per_ip.shrink_to_fit();
        self.per_key.shrink_to_fit();
        self.per_user.shrink_to_fit();
    }
}

/// Counts concurrent holders per address key, up to `max` each.
pub struct Counter {
    max: usize,
    v6_prefix: u8,
    map: Mutex<HashMap<IpAddr, usize>>,
}

/// Releases one slot on drop.
pub struct CounterGuard {
    counter: Arc<Counter>,
    key: IpAddr,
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
        let key = ip_key(ip, self.v6_prefix);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(key).or_insert(0);
        if *n >= self.max {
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
        map.get(&ip_key(ip, self.v6_prefix)).copied().unwrap_or(0)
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
