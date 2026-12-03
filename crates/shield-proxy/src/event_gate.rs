//! Aggregation of low-value transport events (OPS-1).
//!
//! Unauthenticated traffic can produce a rejection per request (404,
//! admin-path probe, 401, 429, IP deny). Publishing each one lets a flood
//! fill the event pipeline and crowd out real alerts. The gate admits one
//! event per (client address, rule) per window and counts the rest; the
//! next admitted event carries the number suppressed in the meantime.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default aggregation window.
pub(crate) const WINDOW: Duration = Duration::from_secs(60);
/// Most tracked (address, rule) pairs. Beyond this, new pairs are
/// suppressed until housekeeping frees expired entries.
const MAX_ENTRIES: usize = 100_000;

struct Slot {
    start: Instant,
    suppressed: u64,
}

pub(crate) struct EventGate {
    window: Duration,
    max_entries: usize,
    map: Mutex<HashMap<(IpAddr, &'static str), Slot>>,
}

impl EventGate {
    pub(crate) fn new() -> Self {
        Self::with_limits(WINDOW, MAX_ENTRIES)
    }

    fn with_limits(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// `Some(n)` when an event for (`addr`, `rule`) may be published now;
    /// `n` repeats were suppressed since the previous one. `None` when the
    /// event is suppressed (counted).
    pub(crate) fn admit(&self, addr: IpAddr, rule: &'static str) -> Option<u64> {
        self.admit_at(addr, rule, Instant::now())
    }

    fn admit_at(&self, addr: IpAddr, rule: &'static str, now: Instant) -> Option<u64> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = map.get_mut(&(addr, rule)) {
            if now.duration_since(slot.start) < self.window {
                slot.suppressed = slot.suppressed.saturating_add(1);
                return None;
            }
            let n = slot.suppressed;
            *slot = Slot {
                start: now,
                suppressed: 0,
            };
            return Some(n);
        }
        if map.len() >= self.max_entries {
            let window = self.window;
            map.retain(|_, s| now.duration_since(s.start) < window);
            if map.len() >= self.max_entries {
                return None;
            }
        }
        map.insert(
            (addr, rule),
            Slot {
                start: now,
                suppressed: 0,
            },
        );
        Some(0)
    }

    /// Drops expired entries (their suppressed counts are lost; a summary
    /// is only ever attached to a later event of the same pair).
    pub(crate) fn housekeeping(&self) {
        let now = Instant::now();
        let window = self.window;
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, s| now.duration_since(s.start) < window.saturating_mul(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_event_per_window_with_count() {
        let g = EventGate::with_limits(Duration::from_secs(60), 10);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let t0 = Instant::now();
        assert_eq!(g.admit_at(ip, "r", t0), Some(0));
        for i in 1..=5 {
            assert_eq!(g.admit_at(ip, "r", t0 + Duration::from_secs(i)), None);
        }
        assert_eq!(g.admit_at(ip, "other", t0), Some(0));
        assert_eq!(g.admit_at(ip, "r", t0 + Duration::from_secs(61)), Some(5));
        assert_eq!(g.admit_at(ip, "r", t0 + Duration::from_secs(62)), None);
    }

    #[test]
    fn bounded() {
        let g = EventGate::with_limits(Duration::from_secs(60), 2);
        let t0 = Instant::now();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let c: IpAddr = "192.0.2.3".parse().unwrap();
        assert!(g.admit_at(a, "r", t0).is_some());
        assert!(g.admit_at(b, "r", t0).is_some());
        assert!(g.admit_at(c, "r", t0).is_none(), "table full");
        assert!(g.admit_at(c, "r", t0 + Duration::from_secs(61)).is_some());
    }
}
