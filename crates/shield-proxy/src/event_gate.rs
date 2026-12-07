//! Aggregation of low-value transport events (OPS-1).
//!
//! Unauthenticated traffic can produce a rejection per request (404,
//! admin-path probe, 401, 429, IP deny). Publishing each one lets a flood
//! fill the event pipeline and crowd out real alerts. The gate admits one
//! event per (client address, rule) per window and counts the rest; the
//! next admitted event carries the number suppressed in the meantime.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default aggregation window.
pub(crate) const WINDOW: Duration = Duration::from_secs(60);
/// Most tracked (address, rule) pairs. Beyond this, new pairs are
/// suppressed until older entries expire.
const MAX_ENTRIES: usize = 100_000;

type Key = (IpAddr, &'static str);

struct Slot {
    start: Instant,
    suppressed: u64,
}

/// The slots plus their admission times in order (oldest first). Every
/// admission pushes `(start, key)`; an entry whose time no longer equals
/// its slot's `start` is stale (the slot was re-admitted later) and is
/// skipped when popped. Eviction only ever pops from the front, so each
/// admission is popped at most once: amortised O(1) per call, never a
/// scan of the whole map under the lock (the accept loop calls this too).
#[derive(Default)]
struct Table {
    map: HashMap<Key, Slot>,
    order: VecDeque<(Instant, Key)>,
}

impl Table {
    /// Drops slots admitted at or before `cutoff` (oldest first).
    fn evict_until(&mut self, cutoff: Instant) {
        while let Some(&(t, key)) = self.order.front() {
            if t > cutoff {
                break;
            }
            self.order.pop_front();
            if self.map.get(&key).is_some_and(|s| s.start == t) {
                self.map.remove(&key);
            }
        }
    }
}

pub(crate) struct EventGate {
    window: Duration,
    max_entries: usize,
    table: Mutex<Table>,
}

impl EventGate {
    pub(crate) fn new() -> Self {
        Self::with_limits(WINDOW, MAX_ENTRIES)
    }

    fn with_limits(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries,
            table: Mutex::new(Table::default()),
        }
    }

    /// `Some(n)` when an event for (`addr`, `rule`) may be published now;
    /// `n` repeats were suppressed since the previous one. `None` when the
    /// event is suppressed (counted).
    pub(crate) fn admit(&self, addr: IpAddr, rule: &'static str) -> Option<u64> {
        self.admit_at(addr, rule, Instant::now())
    }

    fn admit_at(&self, addr: IpAddr, rule: &'static str, now: Instant) -> Option<u64> {
        let key = (addr, rule);
        let mut t = self.table.lock().unwrap_or_else(|e| e.into_inner());
        // Slots two windows old carry no pending count worth keeping
        // (housekeeping's horizon).
        if let Some(cutoff) = now.checked_sub(self.window.saturating_mul(2)) {
            t.evict_until(cutoff);
        }
        if let Some(slot) = t.map.get_mut(&key) {
            if now.duration_since(slot.start) < self.window {
                slot.suppressed = slot.suppressed.saturating_add(1);
                return None;
            }
            let n = slot.suppressed;
            *slot = Slot {
                start: now,
                suppressed: 0,
            };
            t.order.push_back((now, key));
            return Some(n);
        }
        if t.map.len() >= self.max_entries {
            // Make room from the oldest expired slots only.
            if let Some(cutoff) = now.checked_sub(self.window) {
                t.evict_until(cutoff);
            }
            if t.map.len() >= self.max_entries {
                return None;
            }
        }
        t.map.insert(
            key,
            Slot {
                start: now,
                suppressed: 0,
            },
        );
        t.order.push_back((now, key));
        Some(0)
    }

    /// Drops expired entries (their suppressed counts are lost; a summary
    /// is only ever attached to a later event of the same pair).
    pub(crate) fn housekeeping(&self) {
        let now = Instant::now();
        let mut t = self.table.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cutoff) = now.checked_sub(self.window.saturating_mul(2)) {
            t.evict_until(cutoff);
        }
        t.order.shrink_to_fit();
        t.map.shrink_to_fit();
    }

    #[cfg(test)]
    fn sizes(&self) -> (usize, usize) {
        let t = self.table.lock().unwrap();
        (t.map.len(), t.order.len())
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

#[cfg(test)]
mod eviction_tests {
    use super::*;

    fn v6(i: u32) -> IpAddr {
        IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001,
            0xdb8,
            (i >> 16) as u16,
            i as u16,
            0,
            0,
            0,
            1,
        ))
    }

    /// A full table of unexpired pairs (IPv6 /64 rotation inside one
    /// window) answers new pairs at once, without scanning or growing.
    #[test]
    fn full_table_rejects_new_pairs_without_growing() {
        let g = EventGate::with_limits(Duration::from_secs(60), 1000);
        let t0 = Instant::now();
        for i in 0..1000 {
            assert_eq!(g.admit_at(v6(i), "r", t0), Some(0));
        }
        let started = Instant::now();
        for i in 1000..200_000 {
            assert_eq!(g.admit_at(v6(i), "r", t0 + Duration::from_secs(1)), None);
        }
        // 199k rejections against a full table: linear scans would take
        // seconds; O(1) rejections take milliseconds even in debug builds.
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(g.sizes(), (1000, 1000));
        // Known pairs keep counting while the table is full.
        assert_eq!(g.admit_at(v6(5), "r", t0 + Duration::from_secs(2)), None);
        assert_eq!(
            g.admit_at(v6(5), "r", t0 + Duration::from_secs(61)),
            Some(1)
        );
    }

    #[test]
    fn expired_slots_make_room_oldest_first() {
        let g = EventGate::with_limits(Duration::from_secs(60), 3);
        let t0 = Instant::now();
        let (a, b, c, d) = (v6(1), v6(2), v6(3), v6(4));
        assert!(g.admit_at(a, "r", t0).is_some());
        assert!(g.admit_at(b, "r", t0 + Duration::from_secs(10)).is_some());
        assert!(g.admit_at(c, "r", t0 + Duration::from_secs(20)).is_some());
        assert!(g.admit_at(d, "r", t0 + Duration::from_secs(30)).is_none());
        // `a` expired: it makes room for `d`; `b` and `c` stay.
        assert_eq!(g.admit_at(d, "r", t0 + Duration::from_secs(61)), Some(0));
        assert_eq!(g.admit_at(b, "r", t0 + Duration::from_secs(62)), None);
        assert_eq!(g.sizes().0, 3);
    }

    /// Re-admitted slots leave stale order entries behind; they are
    /// skipped (never evict the live slot) and do not accumulate.
    #[test]
    fn readmission_keeps_slot_and_bounded_order() {
        let g = EventGate::with_limits(Duration::from_secs(60), 10);
        let t0 = Instant::now();
        let a = v6(1);
        for w in 0..50u64 {
            let at = t0 + Duration::from_secs(61 * w);
            assert!(g.admit_at(a, "r", at).is_some());
            assert_eq!(g.admit_at(a, "r", at + Duration::from_secs(1)), None);
        }
        let (map, order) = g.sizes();
        assert_eq!(map, 1);
        assert!(order <= 3, "stale entries are popped: {order}");
        // The pending count survives into the next window.
        let last = t0 + Duration::from_secs(61 * 49);
        assert_eq!(g.admit_at(a, "r", last + Duration::from_secs(61)), Some(1));
    }
}
