//! Small LRU verdict cache with TTL.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::Verdict;

pub type Key = [u8; 32];

/// Hash of the parts, length-prefixed so boundaries are unambiguous.
pub fn key(parts: &[&str]) -> Key {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    h.finalize().into()
}

pub struct VerdictCache {
    cap: usize,
    ttl: Duration,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    tick: u64,
    map: HashMap<Key, (Verdict, Instant, u64)>,
}

impl VerdictCache {
    pub fn new(cap: usize, ttl: Duration) -> Self {
        Self {
            cap,
            ttl,
            inner: Mutex::new(Inner::default()),
        }
    }

    pub fn get(&self, k: &Key) -> Option<Verdict> {
        if self.cap == 0 {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.tick += 1;
        let tick = g.tick;
        match g.map.get_mut(k) {
            Some((v, at, last)) if at.elapsed() < self.ttl => {
                *last = tick;
                Some(v.clone())
            }
            Some(_) => {
                g.map.remove(k);
                None
            }
            None => None,
        }
    }

    pub fn put(&self, k: Key, v: Verdict) {
        if self.cap == 0 {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.tick += 1;
        let tick = g.tick;
        if g.map.len() >= self.cap && !g.map.contains_key(&k) {
            let ttl = self.ttl;
            g.map.retain(|_, (_, at, _)| at.elapsed() < ttl);
            if g.map.len() >= self.cap {
                if let Some(old) = g
                    .map
                    .iter()
                    .min_by_key(|(_, (_, _, t))| *t)
                    .map(|(k, _)| *k)
                {
                    g.map.remove(&old);
                }
            }
        }
        g.map.insert(k, (v, Instant::now(), tick));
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
    }

    #[test]
    fn keys_unambiguous() {
        assert_ne!(key(&["ab", "c"]), key(&["a", "bc"]));
    }
}
