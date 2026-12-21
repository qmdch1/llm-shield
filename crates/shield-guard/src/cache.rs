//! Small LRU verdict cache with TTL (guard verdicts, classifier scores).
//!
//! Least recently used entries are evicted first; an entry older than the
//! TTL (counted from when it was stored) is never returned. Lookups,
//! inserts and evictions take constant time: each shard keeps its entries
//! in a slab linked in recency order (indices, no `unsafe`), so a full
//! cache evicts its oldest entry without scanning. Caches of at least
//! [`SHARDED_FROM`] entries are split into [`SHARDS`] shards by key, each
//! with its own lock and an equal part of the capacity, so threads that
//! look up and store at the same time rarely wait for each other.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::Verdict;

pub type Key = [u8; 32];

/// Hash of the parts, length-prefixed so boundaries are unambiguous.
pub fn key(parts: &[&str]) -> Key {
    let bytes: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
    key_bytes(&bytes)
}

/// [`key`] of byte strings.
pub fn key_bytes(parts: &[&[u8]]) -> Key {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// Shards of a cache of at least [`SHARDED_FROM`] entries (a power of
/// two: the shard is picked by the low bits of the key's first byte).
const SHARDS: usize = 16;
/// Smaller caches are one shard: their LRU order is exact.
const SHARDED_FROM: usize = 4096;

/// No entry (end of the recency list).
const NIL: u32 = u32::MAX;

pub struct VerdictCache<V = Verdict> {
    ttl: Duration,
    shards: Box<[Mutex<Shard<V>>]>,
}

/// One shard: entries in a slab, linked from the most to the least
/// recently used.
struct Shard<V> {
    cap: usize,
    index: HashMap<Key, u32>,
    slots: Vec<Slot<V>>,
    /// Slab indices of removed entries, reused before the slab grows.
    free: Vec<u32>,
    /// Most recently used entry.
    head: u32,
    /// Least recently used entry (evicted first).
    tail: u32,
}

struct Slot<V> {
    key: Key,
    /// `None` while the slot is on the free list.
    value: Option<V>,
    stored: Instant,
    prev: u32,
    next: u32,
}

impl<V: Clone> VerdictCache<V> {
    /// A cache of at most `cap` entries (0: nothing is kept) that live at
    /// most `ttl`.
    pub fn new(cap: usize, ttl: Duration) -> Self {
        let shards = if cap >= SHARDED_FROM { SHARDS } else { 1 };
        let shards = (0..shards)
            .map(|i| {
                // Equal parts; the first `cap % shards` take one more.
                let part = cap / shards + usize::from(i < cap % shards);
                Mutex::new(Shard::new(part))
            })
            .collect();
        Self { ttl, shards }
    }

    fn shard(&self, k: &Key) -> MutexGuard<'_, Shard<V>> {
        let i = usize::from(k[0]) & (self.shards.len() - 1);
        self.shards[i].lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The value stored for `k`, if it is younger than the TTL (it becomes
    /// the most recently used entry). An expired entry is removed.
    pub fn get(&self, k: &Key) -> Option<V> {
        let mut s = self.shard(k);
        let i = *s.index.get(k)?;
        if s.slots[i as usize].stored.elapsed() >= self.ttl {
            s.remove(i);
            return None;
        }
        s.unlink(i);
        s.push_front(i);
        s.slots[i as usize].value.clone()
    }

    /// Stores `v` for `k` (replacing an earlier value, whose TTL starts
    /// again) as the most recently used entry; a full shard first evicts
    /// its least recently used entry.
    pub fn put(&self, k: Key, v: V) {
        let mut s = self.shard(&k);
        if s.cap == 0 {
            return;
        }
        let now = Instant::now();
        if let Some(&i) = s.index.get(&k) {
            let slot = &mut s.slots[i as usize];
            slot.value = Some(v);
            slot.stored = now;
            s.unlink(i);
            s.push_front(i);
            return;
        }
        if s.index.len() >= s.cap {
            let lru = s.tail;
            s.remove(lru);
        }
        let slot = Slot {
            key: k,
            value: Some(v),
            stored: now,
            prev: NIL,
            next: NIL,
        };
        let i = match s.free.pop() {
            Some(i) => {
                s.slots[i as usize] = slot;
                i
            }
            None => {
                s.slots.push(slot);
                (s.slots.len() - 1) as u32
            }
        };
        s.push_front(i);
        s.index.insert(k, i);
    }

    /// Entries held now, expired ones that were not looked up since
    /// included.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).index.len())
            .sum()
    }
}

impl<V> Shard<V> {
    fn new(cap: usize) -> Self {
        // Slab indices are `u32` (a shard never holds that many entries).
        let cap = cap.min(NIL as usize - 1);
        Self {
            cap,
            index: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            head: NIL,
            tail: NIL,
        }
    }

    /// Takes entry `i` out of the recency list (it stays in the slab).
    fn unlink(&mut self, i: u32) {
        let (prev, next) = {
            let s = &self.slots[i as usize];
            (s.prev, s.next)
        };
        match prev {
            NIL => self.head = next,
            p => self.slots[p as usize].next = next,
        }
        match next {
            NIL => self.tail = prev,
            n => self.slots[n as usize].prev = prev,
        }
    }

    /// Links entry `i` in as the most recently used.
    fn push_front(&mut self, i: u32) {
        let head = self.head;
        {
            let s = &mut self.slots[i as usize];
            s.prev = NIL;
            s.next = head;
        }
        match head {
            NIL => self.tail = i,
            h => self.slots[h as usize].prev = i,
        }
        self.head = i;
    }

    /// Removes entry `i` from the list, the index and the slab.
    fn remove(&mut self, i: u32) {
        if i == NIL {
            return;
        }
        self.unlink(i);
        let slot = &mut self.slots[i as usize];
        slot.value = None;
        let key = slot.key;
        self.index.remove(&key);
        self.free.push(i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v() -> Verdict {
        Verdict::default()
    }

    #[test]
    fn lru_evicts_oldest() {
        let c = VerdictCache::new(2, Duration::from_secs(60));
        c.put(key(&["a"]), v());
        c.put(key(&["b"]), v());
        assert!(c.get(&key(&["a"])).is_some());
        c.put(key(&["c"]), v());
        assert!(c.get(&key(&["b"])).is_none());
        assert!(c.get(&key(&["a"])).is_some());
    }

    #[test]
    fn ttl_expires() {
        let c = VerdictCache::new(2, Duration::from_millis(10));
        c.put(key(&["a"]), v());
        std::thread::sleep(Duration::from_millis(30));
        assert!(c.get(&key(&["a"])).is_none());
        // The expired entry was removed when it was looked up.
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn keys_unambiguous() {
        assert_ne!(key(&["ab", "c"]), key(&["a", "bc"]));
        assert_eq!(key(&["ab", "c"]), key_bytes(&[b"ab", b"c"]));
    }

    fn nth(i: u64) -> Key {
        key_bytes(&[&i.to_le_bytes()])
    }

    /// Storing a key again replaces its value, makes it the most recently
    /// used and starts its TTL again.
    #[test]
    fn put_again_replaces_and_refreshes() {
        let c = VerdictCache::new(2, Duration::from_millis(200));
        c.put(nth(1), 1u32);
        c.put(nth(2), 2);
        std::thread::sleep(Duration::from_millis(120));
        c.put(nth(1), 10);
        assert_eq!(c.len(), 2);
        c.put(nth(3), 3);
        // 2 was the least recently used.
        assert_eq!((c.get(&nth(1)), c.get(&nth(2))), (Some(10), None));
        std::thread::sleep(Duration::from_millis(120));
        // 1 was stored again 240 ms ago at most: its TTL restarted then.
        assert_eq!(c.get(&nth(1)), Some(10));
    }

    #[test]
    fn zero_capacity_keeps_nothing() {
        let c = VerdictCache::new(0, Duration::from_secs(60));
        c.put(nth(1), 1u8);
        assert_eq!(c.get(&nth(1)), None);
        assert_eq!(c.len(), 0);
    }

    /// Against a model of the old cache (a map with use ticks, the least
    /// recently used evicted when full): the same values come back after
    /// any mix of lookups and stores.
    #[test]
    fn evicts_like_an_exact_lru() {
        for cap in [1usize, 2, 3, 7, 64] {
            let c = VerdictCache::new(cap, Duration::from_secs(60));
            let mut model: Vec<(u64, u64)> = Vec::new(); // (key, value), most recent last
            let mut x = 0x9E37_79B9_7F4A_7C15u64;
            for step in 0..5_000u64 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let k = x % (cap as u64 * 3);
                if x & 1 == 0 {
                    let want = model.iter().position(|e| e.0 == k).map(|p| {
                        let e = model.remove(p);
                        model.push(e);
                        e.1
                    });
                    assert_eq!(c.get(&nth(k)), want, "cap {cap} step {step}");
                } else {
                    if let Some(p) = model.iter().position(|e| e.0 == k) {
                        model.remove(p);
                    } else if model.len() == cap {
                        model.remove(0);
                    }
                    model.push((k, step));
                    c.put(nth(k), step);
                }
                assert_eq!(c.len(), model.len());
            }
        }
    }

    /// A sharded cache never holds more than its capacity, and keeps it
    /// all in use once full (each shard evicts its own oldest entry).
    #[test]
    fn sharded_capacity_is_exact() {
        let cap = SHARDED_FROM + 5;
        let c = VerdictCache::new(cap, Duration::from_secs(60));
        assert_eq!(c.shards.len(), SHARDS);
        for i in 0..(cap as u64 * 4) {
            c.put(nth(i), i);
            assert!(c.len() <= cap);
        }
        assert_eq!(c.len(), cap);
        // The most recent entries are still there.
        for i in (cap as u64 * 4 - 100)..(cap as u64 * 4) {
            assert_eq!(c.get(&nth(i)), Some(i));
        }
    }

    /// Insert cost into a full cache of the classifier's size, and texts
    /// per second of 8 threads that each look up and store two entries
    /// around 12 ms of (simulated) inference, with the longest single
    /// call. Run in release:
    /// `cargo test --release -p shield-guard --lib cache -- --ignored --nocapture`
    #[test]
    #[ignore = "measurement"]
    fn measure_full_cache() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        use std::time::Instant;
        const CAP: usize = 65_536;
        let c: Arc<VerdictCache<f32>> =
            Arc::new(VerdictCache::new(CAP, Duration::from_secs(86_400)));
        for i in 0..CAP as u64 {
            c.put(nth(i), 0.5);
        }
        let n = 2_000u64;
        let t = Instant::now();
        for i in 0..n {
            c.put(nth(1_000_000 + i), 0.5);
        }
        let per_insert = t.elapsed() / n as u32;
        eprintln!("full cache: {per_insert:?} per insert");

        // The same loop without the cache first: what the sleeps allow.
        for with_cache in [false, true] {
            let next = Arc::new(AtomicU64::new(10_000_000));
            let texts = Arc::new(AtomicU64::new(0));
            let worst = Arc::new(AtomicU64::new(0));
            let run = Duration::from_secs(3);
            let started = Instant::now();
            std::thread::scope(|s| {
                for _ in 0..8 {
                    let (c, next, texts, worst) =
                        (c.clone(), next.clone(), texts.clone(), worst.clone());
                    s.spawn(move || {
                        let timed = |f: &dyn Fn()| {
                            if !with_cache {
                                return;
                            }
                            let t = Instant::now();
                            f();
                            let us = t.elapsed().as_micros() as u64;
                            worst.fetch_max(us, Ordering::Relaxed);
                        };
                        while started.elapsed() < run {
                            let i = next.fetch_add(2, Ordering::Relaxed);
                            timed(&|| assert!(c.get(&nth(i)).is_none()));
                            timed(&|| assert!(c.get(&nth(i + 1)).is_none()));
                            std::thread::sleep(Duration::from_millis(12));
                            timed(&|| c.put(nth(i + 1), 0.5));
                            timed(&|| c.put(nth(i), 0.5));
                            texts.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                }
            });
            let rate = texts.load(Ordering::Relaxed) as f64 / started.elapsed().as_secs_f64();
            eprintln!(
                "8 threads, {}: {rate:.0} texts/s (ideal {:.0}), longest call {} us",
                if with_cache { "full cache" } else { "no cache" },
                8.0 / 0.012,
                worst.load(Ordering::Relaxed)
            );
        }
    }
}
