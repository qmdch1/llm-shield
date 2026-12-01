//! Per-key and per-IP token-bucket rate limiting (governor).

use std::hash::Hash;
use std::net::IpAddr;
use std::num::NonZeroU32;

use governor::clock::{Clock, DefaultClock};
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use shield_config::RateLimitConfig;

type Keyed<K> = RateLimiter<K, DefaultKeyedStateStore<K>, DefaultClock>;

pub struct RateLimits {
    per_ip: Keyed<IpAddr>,
    per_key: Keyed<String>,
    clock: DefaultClock,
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
            clock: DefaultClock::default(),
        }
    }

    /// `Err(retry_after_seconds)` when limited.
    pub fn check_ip(&self, ip: &IpAddr) -> Result<(), u64> {
        self.check(&self.per_ip, ip)
    }

    pub fn check_key(&self, key: &str) -> Result<(), u64> {
        self.check(&self.per_key, &key.to_string())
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
        self.per_ip.shrink_to_fit();
        self.per_key.shrink_to_fit();
    }
}
