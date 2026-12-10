//! Inbound inspection result cache (`inbound.inspect_cache_mb`).
//!
//! Chat UIs and coding agents re-send the whole conversation on every
//! turn, so most of the text of a request was already inspected on an
//! earlier turn. The per-segment work of the inbound pipeline (normalize
//! the text, run the cheap detectors on every normalized text) is a pure
//! function of the segment text and a few inspection-context fields, so
//! its result can be remembered and reused.
//!
//! This module is the store: a bounded, sharded map from a 32-byte key to
//! an [`CachedInspection`]. What goes into the key, when an entry may be
//! stored and how it is used is decided by the pipeline
//! (`shield-proxy/src/inspect_cache.rs`); the rules it follows:
//!
//! * The key is a collision-resistant digest (SHA-256) of everything the
//!   result depends on: the text, the stage, the role, the kind of job,
//!   and the client identity (so a client cannot learn from response
//!   timing whether another client sent the same text).
//! * Only complete results are stored: never the result of an inspection
//!   that failed, timed out or ran out of detection budget.
//! * Only the normalizer and the detectors named in the cache's scope
//!   ([`InspectCache::new`]) are cached: the ones whose output depends on
//!   nothing but the key. Every other detector runs on every request.
//!
//! The cache belongs to one registry build: a configuration reload builds
//! a new [`Registry`](crate::Registry) with a new (empty) cache, so new
//! rules never see verdicts of the old ones.
//!
//! Memory: the bytes of each entry (key, stored texts, findings, a fixed
//! per-entry overhead) are counted against the capacity; entries are
//! evicted with the CLOCK algorithm (an approximation of LRU, O(1) per
//! operation), per shard, each shard behind its own lock.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::detector::Detector;
use crate::normalize::Normalizer;
use crate::types::Finding;

/// Key of an entry: a SHA-256 digest computed by the caller.
pub type CacheKey = [u8; 32];

/// Number of independently locked shards.
const SHARDS: usize = 8;
/// Bytes counted for an entry besides its key, texts and findings (map
/// slot, slot array entry, `Arc` and `Vec` headers).
const ENTRY_OVERHEAD: usize = 160;
/// Bytes counted per stored finding besides its strings.
const FINDING_OVERHEAD: usize = std::mem::size_of::<Finding>();

/// The remembered result of one inspection job (a segment or a joined
/// text): what the normalizer produced and what every cacheable detector
/// found in it.
#[derive(Debug, Clone, PartialEq)]
pub struct CachedInspection {
    /// Normalizer findings (stage already applied).
    pub normalizer_findings: Vec<Finding>,
    /// The texts the detectors scan: the primary text, then every distinct
    /// variant, in order.
    pub texts: Arc<[String]>,
    /// Findings per cacheable detector (index as in
    /// [`InspectCache::detector_slot`]) and per text (index into `texts`);
    /// `None` for a detector that does not inspect the job's stage.
    pub detections: Vec<Option<Vec<Vec<Finding>>>>,
}

impl CachedInspection {
    /// Bytes counted against the capacity for this entry (with its key).
    pub fn cost(&self) -> usize {
        fn finding(f: &Finding) -> usize {
            FINDING_OVERHEAD + f.detector.len() + f.rule_id.len() + f.evidence.len()
        }
        let texts: usize = self
            .texts
            .iter()
            .map(|t| t.len() + std::mem::size_of::<String>())
            .sum();
        let detections: usize = self
            .detections
            .iter()
            .flatten()
            .flatten()
            .map(|fs| std::mem::size_of::<Vec<Finding>>() + fs.iter().map(finding).sum::<usize>())
            .sum();
        ENTRY_OVERHEAD
            + std::mem::size_of::<CacheKey>()
            + texts
            + detections
            + self.normalizer_findings.iter().map(finding).sum::<usize>()
    }
}

/// Counters of an [`InspectCache`] (monotonic except `bytes` / `entries`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InspectCacheStats {
    pub hits: u64,
    pub misses: u64,
    /// Entries stored.
    pub inserts: u64,
    /// Entries evicted to make room.
    pub evictions: u64,
    /// Bytes currently counted (see [`CachedInspection::cost`]).
    pub bytes: u64,
    pub entries: u64,
    pub capacity_bytes: u64,
}

/// The key is already a uniform digest: hash its first eight bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key(CacheKey);

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.0[..8]);
        state.write_u64(u64::from_le_bytes(b));
    }
}

#[derive(Default)]
struct KeyHasher(u64);

impl Hasher for KeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 << 8) | u64::from(b);
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

struct Slot {
    key: Key,
    value: Arc<CachedInspection>,
    bytes: usize,
    /// CLOCK reference bit: set on every hit, cleared when the hand passes.
    referenced: bool,
}

#[derive(Default)]
struct Shard {
    map: HashMap<Key, usize, BuildHasherDefault<KeyHasher>>,
    /// `None`: a free slot (listed in `free`).
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
    hand: usize,
    bytes: usize,
}

impl Shard {
    /// Evicts one entry (CLOCK); `false` when the shard is empty.
    fn evict_one(&mut self) -> bool {
        if self.map.is_empty() {
            return false;
        }
        loop {
            if self.hand >= self.slots.len() {
                self.hand = 0;
            }
            let i = self.hand;
            self.hand += 1;
            let Some(slot) = self.slots[i].as_mut() else {
                continue;
            };
            if slot.referenced {
                slot.referenced = false;
                continue;
            }
            if let Some(slot) = self.slots[i].take() {
                self.map.remove(&slot.key);
                self.bytes -= slot.bytes;
                self.free.push(i);
            }
            return true;
        }
    }
}

/// Bounded inspection result cache (see the module docs).
pub struct InspectCache {
    shards: Box<[Mutex<Shard>]>,
    shard_capacity: usize,
    capacity: usize,
    normalizer: Arc<dyn Normalizer>,
    detectors: Vec<Arc<dyn Detector>>,
    hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
    evictions: AtomicU64,
}

impl std::fmt::Debug for InspectCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectCache")
            .field("capacity", &self.capacity)
            .field("detectors", &self.detectors.len())
            .finish_non_exhaustive()
    }
}

impl InspectCache {
    /// A cache of at most `capacity_bytes`, covering the results of
    /// `normalizer` and `detectors` (the pipeline uses it only while the
    /// registry's normalizer is this one, and stores / reuses only these
    /// detectors' findings).
    pub fn new(
        capacity_bytes: usize,
        normalizer: Arc<dyn Normalizer>,
        detectors: Vec<Arc<dyn Detector>>,
    ) -> Self {
        let shards = (0..SHARDS).map(|_| Mutex::default()).collect();
        Self {
            shards,
            shard_capacity: capacity_bytes / SHARDS,
            capacity: capacity_bytes,
            normalizer,
            detectors,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    /// `inbound.inspect_cache_mb` → a cache, `None` for 0 (off).
    pub fn from_megabytes(
        mb: u64,
        normalizer: Arc<dyn Normalizer>,
        detectors: Vec<Arc<dyn Detector>>,
    ) -> Option<Self> {
        let bytes = usize::try_from(mb.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX);
        (bytes > 0).then(|| Self::new(bytes, normalizer, detectors))
    }

    /// Whether results of `normalizer` may come from this cache.
    pub fn covers_normalizer(&self, normalizer: &Arc<dyn Normalizer>) -> bool {
        Arc::ptr_eq(&self.normalizer, normalizer)
    }

    /// Index of `detector` in the cache's scope (`None`: not cacheable,
    /// it runs on every request).
    pub fn detector_slot(&self, detector: &Arc<dyn Detector>) -> Option<usize> {
        self.detectors.iter().position(|d| Arc::ptr_eq(d, detector))
    }

    /// Number of detectors in the cache's scope.
    pub fn detector_count(&self) -> usize {
        self.detectors.len()
    }

    pub fn capacity_bytes(&self) -> usize {
        self.capacity
    }

    fn shard(&self, key: &CacheKey) -> &Mutex<Shard> {
        // Byte 8 is independent of the bytes the map hashes.
        &self.shards[usize::from(key[8]) % self.shards.len()]
    }

    fn lock<'a>(m: &'a Mutex<Shard>) -> std::sync::MutexGuard<'a, Shard> {
        // A panic while holding the lock cannot leave a shard inconsistent
        // in a way that matters (worst case: a slot is lost until evicted).
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The entry stored under `key`, counted as a hit or a miss.
    pub fn get(&self, key: &CacheKey) -> Option<Arc<CachedInspection>> {
        let found = {
            let mut shard = Self::lock(self.shard(key));
            let shard = &mut *shard;
            match shard.map.get(&Key(*key)) {
                Some(&i) => shard.slots[i].as_mut().map(|slot| {
                    slot.referenced = true;
                    slot.value.clone()
                }),
                None => None,
            }
        };
        let counter = if found.is_some() {
            &self.hits
        } else {
            &self.misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        found
    }

    /// Stores `value` under `key`, evicting older entries as needed. An
    /// entry larger than a quarter of a shard is not stored (it would push
    /// out most of the others). Returns whether it was stored.
    pub fn insert(&self, key: CacheKey, value: CachedInspection) -> bool {
        let bytes = value.cost();
        if bytes > self.shard_capacity / 4 {
            return false;
        }
        let value = Arc::new(value);
        let mut evicted = 0u64;
        let stored = {
            let mut shard = Self::lock(self.shard(&key));
            let shard = &mut *shard;
            if shard.map.contains_key(&Key(key)) {
                // Another request stored the same result meanwhile.
                false
            } else {
                while shard.bytes + bytes > self.shard_capacity {
                    if !shard.evict_one() {
                        break;
                    }
                    evicted += 1;
                }
                let slot = Slot {
                    key: Key(key),
                    value,
                    bytes,
                    referenced: false,
                };
                let i = match shard.free.pop() {
                    Some(i) => {
                        shard.slots[i] = Some(slot);
                        i
                    }
                    None => {
                        shard.slots.push(Some(slot));
                        shard.slots.len() - 1
                    }
                };
                shard.map.insert(Key(key), i);
                shard.bytes += bytes;
                true
            }
        };
        if evicted > 0 {
            self.evictions.fetch_add(evicted, Ordering::Relaxed);
        }
        if stored {
            self.inserts.fetch_add(1, Ordering::Relaxed);
        }
        stored
    }

    /// Current counters (for metrics).
    pub fn stats(&self) -> InspectCacheStats {
        let (mut bytes, mut entries) = (0u64, 0u64);
        for s in self.shards.iter() {
            let s = Self::lock(s);
            bytes += s.bytes as u64;
            entries += s.map.len() as u64;
        }
        InspectCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            bytes,
            entries,
            capacity_bytes: self.capacity as u64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::IdentityNormalizer;
    use crate::types::{Category, Method};

    fn cache(bytes: usize) -> InspectCache {
        InspectCache::new(bytes, Arc::new(IdentityNormalizer), Vec::new())
    }

    fn key(i: u32) -> CacheKey {
        let mut k = [0u8; 32];
        // Spread over the shards and the map hash like a digest would.
        let x = u64::from(i).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        k[..8].copy_from_slice(&x.to_le_bytes());
        k[8..16].copy_from_slice(&x.rotate_left(17).to_le_bytes());
        k[16..20].copy_from_slice(&i.to_le_bytes());
        k
    }

    fn entry(text: &str) -> CachedInspection {
        CachedInspection {
            normalizer_findings: vec![Finding::new(
                "normalizer",
                "r",
                Category::Obfuscation,
                Method::Deterministic,
                0.5,
            )],
            texts: vec![text.to_string()].into(),
            detections: vec![Some(vec![Vec::new()])],
        }
    }

    #[test]
    fn get_after_insert_and_counters() {
        let c = cache(1 << 20);
        assert!(c.get(&key(1)).is_none());
        assert!(c.insert(key(1), entry("hello")));
        assert!(!c.insert(key(1), entry("hello")), "stored once");
        assert_eq!(*c.get(&key(1)).unwrap(), entry("hello"));
        let s = c.stats();
        assert_eq!((s.hits, s.misses, s.inserts, s.entries), (1, 1, 1, 1));
        assert_eq!(s.bytes, entry("hello").cost() as u64);
    }

    #[test]
    fn bytes_stay_within_capacity_and_old_entries_are_evicted() {
        let cap = 256 * 1024;
        let c = cache(cap);
        let text = "x".repeat(500);
        for i in 0..5000 {
            c.insert(key(i), entry(&text));
            assert!(c.stats().bytes <= cap as u64);
        }
        let s = c.stats();
        assert!(s.evictions > 0);
        assert!(s.bytes > (cap as u64) / 2, "{s:?}");
        assert!(c.get(&key(0)).is_none(), "oldest entry evicted");
        assert!(c.get(&key(4999)).is_some(), "newest entry kept");
    }

    #[test]
    fn recently_used_entries_survive_eviction() {
        let c = cache(64 * 1024);
        let text = "y".repeat(300);
        for i in 0..20 {
            c.insert(key(i), entry(&text));
        }
        // Keep touching key 3 while filling the cache many times over.
        for i in 20..3000 {
            assert!(c.get(&key(3)).is_some(), "lost at {i}");
            c.insert(key(i), entry(&text));
        }
    }

    #[test]
    fn oversized_entry_is_not_stored() {
        let c = cache(64 * 1024);
        assert!(!c.insert(key(1), entry(&"z".repeat(64 * 1024))));
        assert_eq!(c.stats().entries, 0);
    }

    #[test]
    fn off_and_scope() {
        let n: Arc<dyn Normalizer> = Arc::new(IdentityNormalizer);
        assert!(InspectCache::from_megabytes(0, n.clone(), Vec::new()).is_none());
        let c = InspectCache::from_megabytes(1, n.clone(), Vec::new()).unwrap();
        assert_eq!(c.capacity_bytes(), 1 << 20);
        assert!(c.covers_normalizer(&n));
        let other: Arc<dyn Normalizer> = Arc::new(IdentityNormalizer);
        assert!(!c.covers_normalizer(&other));
    }

    #[test]
    fn concurrent_use() {
        let c = Arc::new(cache(512 * 1024));
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let c = c.clone();
                std::thread::spawn(move || {
                    for i in 0..2000u32 {
                        let k = key(i % 300 + if i % 2 == 0 { 0 } else { t * 1000 });
                        if c.get(&k).is_none() {
                            c.insert(k, entry(&format!("text {i}")));
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let s = c.stats();
        assert!(s.bytes <= 512 * 1024);
        assert_eq!(s.hits + s.misses, 8 * 2000);
    }
}
