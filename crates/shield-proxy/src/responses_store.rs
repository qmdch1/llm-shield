//! Stored-response bindings of the Responses API (cross-tenant isolation).
//!
//! The model server stores responses globally: anybody who knows (or
//! guesses) an id could read, delete or continue another tenant's
//! conversation through it. Shield therefore never shows upstream ids.
//! Each response it creates gets a Shield id (`resp_<request id>`), and a
//! binding Shield id -> (owner principal, upstream id) is kept here while
//! the response is stored upstream. Retrieval, deletion, input items and
//! `previous_response_id` resolve a Shield id only for the principal that
//! created it ([`crate::tenant::principal`]: signed / JWT user, else API
//! key, else client IP); any other id is unknown (404), so a foreign id
//! and a made-up one look the same.
//!
//! Bounded ([`ResponsesApiConfig::max_stored_responses`], oldest dropped
//! first) and aged out after `stored_ttl_h`. With `persist` and a
//! file-backed history database the bindings are written to
//! [`STATE_FILE`] next to it (atomic 0600 writes, stale temp file cleanup
//! and write back-off of [`crate::state_file`], like the risk and quota
//! state) and loaded on start; otherwise they live in memory and a restart
//! makes earlier ids unknown (the client then resends its history).

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use shield_config::ResponsesApiConfig;

use crate::state_file::{sweep_stale_tmp, write_atomic, FailureLog, SaveBackoff};

/// Name of the persisted state file (next to the history database).
pub(crate) const STATE_FILE: &str = "responses-state.json";
/// Largest state file read (a larger one is ignored).
const MAX_STATE_READ: u64 = 64 * 1024 * 1024;
const STATE_VERSION: u32 = 1;

/// One stored response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Binding {
    /// Principal that created the response.
    pub owner: String,
    /// The model server's id (validated, path-safe).
    pub upstream: String,
    /// Creation time, Unix seconds.
    pub created: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Shield id of the response this one continued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    /// Name of the decoy tool injected into the request (D56), so a call
    /// to it is still blocked when the response is retrieved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy: Option<String>,
}

/// Outcome of a lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lookup {
    Owned(Binding),
    /// Unknown, expired, or created by another principal.
    NotFound {
        /// The id exists but belongs to someone else (for the event only;
        /// the client gets the same answer either way).
        foreign: bool,
    },
}

/// Cheap to clone.
#[derive(Clone)]
pub(crate) struct Store {
    inner: Arc<Inner>,
}

struct Inner {
    map: Mutex<Map>,
    max: usize,
    ttl_s: u64,
    state_path: Option<PathBuf>,
    dirty: AtomicBool,
    save_backoff: SaveBackoff,
    save_lock: Mutex<()>,
}

#[derive(Default)]
struct Map {
    entries: HashMap<String, Binding>,
    /// Insertion order for eviction (may hold ids already removed).
    order: VecDeque<String>,
}

fn now_s() -> u64 {
    shield_core::datetime::UtcDateTime::now()
        .unix_timestamp()
        .max(0)
        .unsigned_abs()
}

/// A Shield or upstream response id: `[A-Za-z0-9_-]{1,128}` (path-safe).
pub(crate) fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl Store {
    /// A store for `cfg`; `state_path` when bindings are persisted.
    pub(crate) fn new(cfg: &ResponsesApiConfig, state_path: Option<PathBuf>) -> Self {
        let state_path = state_path.filter(|_| cfg.persist);
        if let Some(path) = &state_path {
            let removed = sweep_stale_tmp(path);
            if removed > 0 {
                tracing::info!(target: "shield::responses", removed, path = %path.display(), "removed stale responses state temp files");
            }
        }
        let inner = Inner {
            map: Mutex::new(Map::default()),
            max: cfg.max_stored_responses.max(1),
            ttl_s: cfg.stored_ttl_h.saturating_mul(3600),
            state_path,
            dirty: AtomicBool::new(false),
            save_backoff: SaveBackoff::default(),
            save_lock: Mutex::new(()),
        };
        if let Some(file) = inner.state_path.as_deref().and_then(read_state) {
            let now = now_s();
            let mut entries = file.entries;
            entries.sort_by_key(|e| e.binding.created);
            let mut map = inner.map.lock().unwrap_or_else(|e| e.into_inner());
            for e in entries {
                if inner.expired(&e.binding, now)
                    || !valid_id(&e.id)
                    || !valid_id(&e.binding.upstream)
                {
                    continue;
                }
                map.order.push_back(e.id.clone());
                map.entries.insert(e.id, e.binding);
            }
            inner.evict(&mut map);
        }
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Records a stored response (replaces an earlier binding of the id).
    pub(crate) fn bind(&self, id: &str, binding: Binding) {
        if !valid_id(id) || !valid_id(&binding.upstream) {
            return;
        }
        let mut map = self.inner.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.entries.insert(id.to_string(), binding).is_none() {
            map.order.push_back(id.to_string());
        }
        self.inner.evict(&mut map);
        self.inner.dirty.store(true, Ordering::Release);
    }

    /// The binding of `id` if `owner` created it (and it has not expired).
    pub(crate) fn lookup(&self, id: &str, owner: &str) -> Lookup {
        let map = self.inner.map.lock().unwrap_or_else(|e| e.into_inner());
        match map.entries.get(id) {
            Some(b) if self.inner.expired(b, now_s()) => Lookup::NotFound { foreign: false },
            Some(b) if b.owner == owner => Lookup::Owned(b.clone()),
            Some(_) => Lookup::NotFound { foreign: true },
            None => Lookup::NotFound { foreign: false },
        }
    }

    /// Forgets `id` (deleted, or gone upstream).
    pub(crate) fn remove(&self, id: &str) {
        let mut map = self.inner.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.entries.remove(id).is_some() {
            self.inner.dirty.store(true, Ordering::Release);
        }
    }

    /// Number of live bindings.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner
            .map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Drops expired bindings and compacts the eviction queue; writes the
    /// state file off the async workers when it changed.
    pub(crate) fn housekeeping(&self) {
        {
            let now = now_s();
            let mut map = self.inner.map.lock().unwrap_or_else(|e| e.into_inner());
            let before = map.entries.len();
            let inner = &self.inner;
            map.entries.retain(|_, b| !inner.expired(b, now));
            if map.entries.len() != before {
                self.inner.dirty.store(true, Ordering::Release);
            }
            let Map { entries, order } = &mut *map;
            if order.len() > 2 * entries.len() + 64 {
                order.retain(|id| entries.contains_key(id));
            }
        }
        if self.needs_save() {
            let inner = self.inner.clone();
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => {
                    rt.spawn_blocking(move || inner.persist(false));
                }
                Err(_) => inner.persist(false),
            }
        }
    }

    fn needs_save(&self) -> bool {
        self.inner.state_path.is_some() && self.inner.dirty.load(Ordering::Acquire)
    }

    /// Writes the state file if it changed (`wait`: also when another
    /// write is running or writes are backing off; shutdown).
    pub(crate) fn persist(&self, wait: bool) {
        self.inner.persist(wait);
    }
}

impl Inner {
    fn expired(&self, b: &Binding, now: u64) -> bool {
        self.ttl_s > 0 && now.saturating_sub(b.created) > self.ttl_s
    }

    fn evict(&self, map: &mut Map) {
        while map.entries.len() > self.max {
            let Some(id) = map.order.pop_front() else {
                break;
            };
            map.entries.remove(&id);
        }
    }

    fn persist(&self, wait: bool) {
        let now = Instant::now();
        if !wait && self.save_backoff.skip(now) {
            return;
        }
        match self.save(wait) {
            Ok(()) => {
                if self.save_backoff.succeeded() {
                    tracing::info!(target: "shield::responses", "responses state written again");
                }
            }
            Err(e) => {
                let path = self.state_path.as_deref().unwrap_or(Path::new(STATE_FILE));
                match self.save_backoff.failed(now) {
                    (n, FailureLog::BackingOff) => {
                        tracing::warn!(target: "shield::responses", path = %path.display(), error = %e, failures = n, "responses state writes keep failing; retrying less often (up to every 30m)");
                    }
                    (n, FailureLog::Repeat) => {
                        tracing::debug!(target: "shield::responses", path = %path.display(), error = %e, failures = n, "cannot write responses state");
                    }
                    (_, FailureLog::First) => {
                        tracing::warn!(target: "shield::responses", path = %path.display(), error = %e, "cannot write responses state (will retry)");
                    }
                }
            }
        }
    }

    fn save(&self, wait: bool) -> std::io::Result<()> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let _guard = if wait {
            self.save_lock.lock().unwrap_or_else(|e| e.into_inner())
        } else {
            match self.save_lock.try_lock() {
                Ok(g) => g,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => return Ok(()),
            }
        };
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let entries: Vec<StateEntry> = {
            let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            map.entries
                .iter()
                .map(|(id, b)| StateEntry {
                    id: id.clone(),
                    binding: b.clone(),
                })
                .collect()
        };
        let result = serde_json::to_vec(&StateFile {
            version: STATE_VERSION,
            entries,
        })
        .map_err(std::io::Error::other)
        .and_then(|data| write_atomic(path, &data));
        if result.is_err() {
            self.dirty.store(true, Ordering::Release);
        }
        result
    }
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    version: u32,
    entries: Vec<StateEntry>,
}

#[derive(Serialize, Deserialize)]
struct StateEntry {
    id: String,
    #[serde(flatten)]
    binding: Binding,
}

/// Reads the state file; `None` (with a warning unless it does not exist)
/// when missing, not a regular file, too big, unreadable, corrupt or of
/// another version.
fn read_state(path: &Path) -> Option<StateFile> {
    let warn = |what: &str| {
        tracing::warn!(target: "shield::responses", path = %path.display(), "{what}; starting without stored-response bindings");
        None
    };
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => return warn(&format!("cannot read responses state file ({e})")),
    };
    if !meta.file_type().is_file() {
        return warn("responses state file is not a regular file");
    }
    if meta.len() > MAX_STATE_READ {
        return warn("responses state file is too large");
    }
    let mut data = Vec::new();
    let read =
        std::fs::File::open(path).and_then(|f| f.take(MAX_STATE_READ + 1).read_to_end(&mut data));
    if let Err(e) = read {
        return warn(&format!("cannot read responses state file ({e})"));
    }
    match serde_json::from_slice::<StateFile>(&data) {
        Ok(s) if s.version == STATE_VERSION => Some(s),
        Ok(_) => warn("responses state file has an unsupported version"),
        Err(e) => warn(&format!("responses state file is corrupt ({e})")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(max: usize, ttl_h: u64) -> ResponsesApiConfig {
        ResponsesApiConfig {
            max_stored_responses: max,
            stored_ttl_h: ttl_h,
            ..Default::default()
        }
    }

    fn b(owner: &str, up: &str) -> Binding {
        Binding {
            owner: owner.into(),
            upstream: up.into(),
            created: now_s(),
            model: Some("m".into()),
            previous: None,
            decoy: None,
        }
    }

    #[test]
    fn owner_only_and_bounded() {
        let s = Store::new(&cfg(2, 1), None);
        s.bind("resp_a", b("key:a", "up_1"));
        assert_eq!(
            s.lookup("resp_a", "key:a"),
            Lookup::Owned(b("key:a", "up_1"))
        );
        assert_eq!(
            s.lookup("resp_a", "key:b"),
            Lookup::NotFound { foreign: true }
        );
        assert_eq!(
            s.lookup("resp_x", "key:a"),
            Lookup::NotFound { foreign: false }
        );
        s.bind("resp_b", b("key:a", "up_2"));
        s.bind("resp_c", b("key:a", "up_3"));
        assert_eq!(s.len(), 2);
        assert!(matches!(
            s.lookup("resp_a", "key:a"),
            Lookup::NotFound { .. }
        ));
        s.remove("resp_b");
        assert!(matches!(
            s.lookup("resp_b", "key:a"),
            Lookup::NotFound { .. }
        ));
        // Unsafe upstream ids are never stored.
        s.bind("resp_d", b("key:a", "../admin"));
        assert!(matches!(
            s.lookup("resp_d", "key:a"),
            Lookup::NotFound { .. }
        ));
    }

    #[test]
    fn expired_bindings_are_unknown() {
        let s = Store::new(&cfg(10, 1), None);
        let mut old = b("key:a", "up_1");
        old.created = now_s() - 7200;
        s.bind("resp_a", old);
        assert!(matches!(
            s.lookup("resp_a", "key:a"),
            Lookup::NotFound { .. }
        ));
        s.housekeeping();
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn persisted_and_reloaded() {
        let dir = std::env::temp_dir().join(format!("shield-resp-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(STATE_FILE);
        let s = Store::new(&cfg(10, 1), Some(path.clone()));
        s.bind("resp_a", b("user:k:u", "up_1"));
        s.persist(true);
        let s2 = Store::new(&cfg(10, 1), Some(path.clone()));
        assert!(matches!(s2.lookup("resp_a", "user:k:u"), Lookup::Owned(_)));
        // `persist: false` neither reads nor writes.
        let off = ResponsesApiConfig {
            persist: false,
            ..cfg(10, 1)
        };
        let s3 = Store::new(&off, Some(path.clone()));
        assert!(matches!(
            s3.lookup("resp_a", "user:k:u"),
            Lookup::NotFound { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
