//! Stored-response bindings of the Responses API (cross-tenant isolation)
//! and the inspected history of their conversations.
//!
//! The model server stores responses globally: anybody who knows (or
//! guesses) an id could read, delete or continue another tenant's
//! conversation through it. Shield therefore never shows upstream ids.
//! Each response it creates gets a Shield id (`resp_<request id>`), and a
//! binding Shield id -> (owner principal, upstream id) is kept here while
//! the response is stored upstream. Retrieval, deletion, cancellation,
//! input items and `previous_response_id` resolve a Shield id only for the
//! principal that created it ([`crate::tenant::principal`]: signed / JWT
//! user, else API key, else client IP); any other id is unknown (404), so
//! a foreign id and a made-up one look the same.
//!
//! # Conversation history
//!
//! With chat completions the client resends the whole conversation every
//! turn, so the detectors see all turns together and catch a payload split
//! across them. With `previous_response_id` the model server holds the
//! earlier turns and Shield only gets the new input. Each binding therefore
//! keeps the inspected text of its conversation ([`Binding::history`]): the
//! history of the response it continued, the messages of its own input (as
//! they were inspected, by role; never the `instructions`, which the model
//! server does not carry over) and its output text as released to the
//! client (after the response DLP: masked secrets are never kept). A
//! continuation is inspected with this history in front of its own input,
//! as chat history (`crate::responses_api`).
//!
//! Bounds (all text measured as its JSON-escaped size, so memory and the
//! state file stay bounded whatever the characters are):
//!
//! * one entry (message) keeps at most [`MAX_ENTRY_BYTES`]: its first and
//!   last [`ENTRY_EDGE_BYTES`] (a payload split across turns sits at the
//!   edges of the messages; the middle was inspected whole when it was
//!   sent), joined by a sentence break so the two edges do not fuse;
//! * one chain keeps its first [`HEAD_BYTES`] / [`HEAD_ENTRIES`] (the first
//!   turn, where a planted instruction sits, is never trimmed away) and its
//!   most recent [`TAIL_BYTES`] / [`TAIL_ENTRIES`] (the turns next to the
//!   new input, where the other parts of a split payload sit); the turns
//!   in between are dropped from the window and a gap marker takes their
//!   place (it keeps the head fixed, and is inspected as a sentence break
//!   so the head and the tail do not fuse into one instruction);
//! * all bindings together hold at most [`HISTORY_BUDGET_BYTES`] of
//!   history. Bindings of one chain share their common entries (counted
//!   once while any binding holds them, plus [`REF_COST`] per reference).
//!   Past the budget the oldest bindings are dropped, like past
//!   `max_stored_responses`: a continuation of a dropped binding is 404 and
//!   the client resends its history, which is then inspected in full.
//!
//! Bounded ([`ResponsesApiConfig::max_stored_responses`], oldest dropped
//! first) and aged out after `stored_ttl_h`. With `persist` and a
//! file-backed history database the bindings and their history are
//! written to [`STATE_FILE`] next to it (atomic 0600 writes, stale temp
//! file cleanup and write back-off of [`crate::state_file`], like the risk
//! and quota state; a file writable by group or others is not loaded) and
//! loaded on start; otherwise they live in memory and a restart makes
//! earlier ids unknown (the client then resends its history). Version 1
//! files (bindings without history) load with an empty history.
//!
//! The history text in the file is sealed (AES-256-GCM, each entry once,
//! its role as associated data) with a key derived from
//! `history.raw_encryption_key_file` when configured, else from
//! [`KEY_FILE`] next to the state file (32 random bytes, created 0600 by
//! the first save, mode and owner checked like the history key files). Without
//! a usable key nothing is persisted (bindings stay in memory). A file
//! that does not decrypt with the current key (a lost or replaced key, an
//! edited file) is ignored as a whole: Shield starts without bindings, so
//! clients get 404 and resend their history rather than continue without
//! its inspection.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, TryLockError};
use std::time::Instant;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use shield_config::ResponsesApiConfig;
use shield_core::Stage;
use shield_history::Cipher;

use crate::state_file::{sweep_stale_tmp, write_atomic_with, FailureLog, SaveBackoff};

/// Name of the persisted state file (next to the history database).
pub(crate) const STATE_FILE: &str = "responses-state.json";
/// Largest state file read (a larger one is ignored). A full store at the
/// defaults writes well under half of it (history budget plus bindings).
const MAX_STATE_READ: u64 = 256 * 1024 * 1024;
/// Version written; version 1 (no history) is still read.
const STATE_VERSION: u32 = 2;
/// Key of the history text in the state file (next to it, 0600, created on
/// first use) when no `history.raw_encryption_key_file` is configured.
pub(crate) const KEY_FILE: &str = "responses-state.key";
/// Domain separation of the state-file key (the raw-body key it may be
/// derived from also encrypts stored prompts).
const KEY_DOMAIN: &[u8] = b"shield.responses-state.v2";

/// Longest entry kept (JSON-escaped bytes): its two edges.
pub(crate) const MAX_ENTRY_BYTES: usize = 2 * ENTRY_EDGE_BYTES;
/// Each edge of a longer entry (as the pipeline's elided joins).
pub(crate) const ENTRY_EDGE_BYTES: usize = 4 * 1024;
/// Earliest part of a chain kept.
pub(crate) const HEAD_BYTES: usize = 16 * 1024;
pub(crate) const HEAD_ENTRIES: usize = 32;
/// Most recent part of a chain kept.
pub(crate) const TAIL_BYTES: usize = 48 * 1024;
pub(crate) const TAIL_ENTRIES: usize = 96;
/// History held by all bindings together.
pub(crate) const HISTORY_BUDGET_BYTES: usize = 64 * 1024 * 1024;
/// Accounted per entry on top of its text (allocation and file overhead).
pub(crate) const ENTRY_OVERHEAD: usize = 64;
/// Accounted per reference of a binding to an entry.
pub(crate) const REF_COST: usize = 16;
/// Joins the two edges of a clipped entry (a sentence break, like the
/// pipeline's elided joins).
const ELISION: &str = " [...]. ";

/// Chat role a history entry is inspected as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Role {
    System,
    Developer,
    User,
    Assistant,
    Tool,
    /// Marks where turns were dropped from a chain window (after its
    /// head); inspected as a sentence break so head and tail do not fuse.
    Gap,
}

impl Role {
    /// The role of a chat segment (`None`: not a message, such as tool
    /// definitions or request parameters).
    pub(crate) fn of_chat(role: &str) -> Option<Self> {
        Some(match role {
            "system" => Role::System,
            "developer" => Role::Developer,
            "user" => Role::User,
            "assistant" => Role::Assistant,
            "tool" | "function" => Role::Tool,
            _ => return None,
        })
    }

    /// The chat role of its segment (a gap is model-side text, like an
    /// assistant turn: never fresh, never the latest user text).
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Role::System => "system",
            Role::Developer => "developer",
            Role::User => "user",
            Role::Assistant | Role::Gap => "assistant",
            Role::Tool => "tool",
        }
    }

    /// The stage its text is inspected in (as on the chat route).
    pub(crate) fn stage(self) -> Stage {
        match self {
            Role::Tool => Stage::ToolResult,
            _ => Stage::RequestPrompt,
        }
    }
}

/// One inspected message of an earlier turn.
#[derive(Debug)]
pub(crate) struct Entry {
    pub role: Role,
    pub text: String,
    /// `text` sealed for the state file: encrypted once, on its first
    /// save (or kept from the file it was loaded from).
    sealed: OnceLock<String>,
}

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.role == other.role && self.text == other.text
    }
}

impl Eq for Entry {}

/// The inspected conversation of a chain, oldest first.
pub(crate) type History = Vec<Arc<Entry>>;

/// Text of the gap marker.
const GAP_TEXT: &str = "[...].";

/// The gap marker (one shared entry).
fn gap() -> Arc<Entry> {
    static GAP: std::sync::LazyLock<Arc<Entry>> = std::sync::LazyLock::new(|| {
        Arc::new(Entry {
            role: Role::Gap,
            text: GAP_TEXT.to_string(),
            sealed: OnceLock::new(),
        })
    });
    GAP.clone()
}

impl Entry {
    /// An entry with `text` clipped to [`MAX_ENTRY_BYTES`] (the shared
    /// marker for [`Role::Gap`]).
    pub(crate) fn new(role: Role, text: &str) -> Arc<Self> {
        if role == Role::Gap {
            return gap();
        }
        Arc::new(Self {
            role,
            text: clip(text),
            sealed: OnceLock::new(),
        })
    }

    /// `text` sealed with `cipher` (bound to the role).
    fn sealed(&self, cipher: &Cipher) -> std::io::Result<&str> {
        if let Some(s) = self.sealed.get() {
            return Ok(s);
        }
        let s = cipher
            .seal_str(&self.text, &aad(self.role))
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(self.sealed.get_or_init(|| s))
    }

    fn is_gap(&self) -> bool {
        self.role == Role::Gap
    }

    /// Accounted size.
    fn cost(&self) -> usize {
        json_len(&self.text).saturating_add(ENTRY_OVERHEAD)
    }
}

/// JSON-escaped size of one byte of UTF-8 text (as `serde_json` writes it).
fn json_byte_len(b: u8) -> usize {
    match b {
        b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
        0..=0x1f => 6,
        _ => 1,
    }
}

/// JSON-escaped size of `s` (without the quotes).
pub(crate) fn json_len(s: &str) -> usize {
    s.bytes().map(json_byte_len).sum()
}

fn char_json_len(c: char) -> usize {
    let mut buf = [0u8; 4];
    c.encode_utf8(&mut buf).bytes().map(json_byte_len).sum()
}

/// `text`, or its first and last [`ENTRY_EDGE_BYTES`] when longer than
/// [`MAX_ENTRY_BYTES`].
fn clip(text: &str) -> String {
    if json_len(text) <= MAX_ENTRY_BYTES {
        return text.to_string();
    }
    let mut head = 0;
    let mut used = 0;
    for (i, c) in text.char_indices() {
        let n = char_json_len(c);
        if used + n > ENTRY_EDGE_BYTES {
            break;
        }
        used += n;
        head = i + c.len_utf8();
    }
    let mut tail = text.len();
    used = 0;
    for (i, c) in text.char_indices().rev() {
        if i < head {
            break;
        }
        let n = char_json_len(c);
        if used + n > ENTRY_EDGE_BYTES {
            break;
        }
        used += n;
        tail = i;
    }
    let mut out = String::with_capacity(head + ELISION.len() + (text.len() - tail));
    out.push_str(&text[..head]);
    out.push_str(ELISION);
    out.push_str(&text[tail..]);
    out
}

/// The window of a chain kept in a binding: its head (the first
/// [`HEAD_BYTES`] / [`HEAD_ENTRIES`] of the chain), a gap marker where
/// turns were dropped, and its tail (the last [`TAIL_BYTES`] /
/// [`TAIL_ENTRIES`]). The head ends at the first entry that does not fit
/// or at the gap marker, so applied to an earlier window plus new entries
/// it keeps the same head: the first turn stays in every continuation, and
/// the turns dropped later never move into the head.
pub(crate) fn trim(history: History) -> History {
    let n = history.len();
    let mut head = 0;
    let mut bytes = 0usize;
    while head < n && head < HEAD_ENTRIES && !history[head].is_gap() {
        let c = history[head].cost();
        if bytes + c > HEAD_BYTES {
            break;
        }
        bytes += c;
        head += 1;
    }
    let mut tail = n;
    bytes = 0;
    while tail > head && n - tail < TAIL_ENTRIES && !history[tail - 1].is_gap() {
        let c = history[tail - 1].cost();
        if bytes + c > TAIL_BYTES {
            break;
        }
        bytes += c;
        tail -= 1;
    }
    // Everything fits, or only the marker separates head and tail.
    if tail == head || (tail == head + 1 && history[head].is_gap()) {
        return history;
    }
    let mut out = Vec::with_capacity(head + 1 + (n - tail));
    out.extend_from_slice(&history[..head]);
    out.push(gap());
    out.extend_from_slice(&history[tail..]);
    out
}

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
    /// Inspected conversation up to and including this response (see the
    /// module docs; persisted separately, entries shared within a chain).
    #[serde(skip)]
    pub history: History,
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
    /// [`HISTORY_BUDGET_BYTES`] (smaller in tests).
    budget: usize,
    ttl_s: u64,
    state_path: Option<PathBuf>,
    /// Encrypts the history text of the state file: set at start from an
    /// existing key, or at the first save that creates [`KEY_FILE`].
    cipher: OnceLock<Cipher>,
    /// [`KEY_FILE`] to create at the first save (no key existed at start).
    key_file: Option<PathBuf>,
    dirty: AtomicBool,
    save_backoff: SaveBackoff,
    save_lock: Mutex<()>,
}

#[derive(Default)]
struct Map {
    entries: HashMap<String, Binding>,
    /// Insertion order for eviction (may hold ids already removed).
    order: VecDeque<String>,
    /// How many references the bindings hold to each history entry, keyed
    /// by its address (unique while a binding holds it).
    refs: HashMap<usize, u32>,
    /// Accounted history held: each referenced entry once, plus
    /// [`REF_COST`] per reference.
    history_bytes: usize,
}

impl Map {
    fn hold(&mut self, h: &History) {
        for e in h {
            let r = self.refs.entry(Arc::as_ptr(e) as usize).or_insert(0);
            if *r == 0 {
                self.history_bytes = self.history_bytes.saturating_add(e.cost());
            }
            *r += 1;
        }
        self.history_bytes = self
            .history_bytes
            .saturating_add(h.len().saturating_mul(REF_COST));
    }

    fn release(&mut self, h: &History) {
        for e in h {
            let key = Arc::as_ptr(e) as usize;
            if let Some(r) = self.refs.get_mut(&key) {
                *r -= 1;
                if *r == 0 {
                    self.refs.remove(&key);
                    self.history_bytes = self.history_bytes.saturating_sub(e.cost());
                }
            }
        }
        self.history_bytes = self
            .history_bytes
            .saturating_sub(h.len().saturating_mul(REF_COST));
    }

    /// Inserts (or replaces) a binding; true when the id is new.
    fn insert(&mut self, id: String, b: Binding) -> bool {
        self.hold(&b.history);
        match self.entries.insert(id, b) {
            Some(old) => {
                self.release(&old.history);
                false
            }
            None => true,
        }
    }

    fn remove(&mut self, id: &str) -> Option<Binding> {
        let b = self.entries.remove(id)?;
        self.release(&b.history);
        Some(b)
    }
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
    /// A store for `cfg`; `state_path` when bindings are persisted, with
    /// the history text encrypted by a key derived from `raw_key_file`
    /// (`history.raw_encryption_key_file`) or from [`KEY_FILE`] next to
    /// the state file. Without a usable key nothing is persisted.
    pub(crate) fn new(
        cfg: &ResponsesApiConfig,
        state_path: Option<PathBuf>,
        raw_key_file: Option<&Path>,
    ) -> Self {
        Self::with_budget(cfg, state_path, raw_key_file, HISTORY_BUDGET_BYTES)
    }

    fn with_budget(
        cfg: &ResponsesApiConfig,
        state_path: Option<PathBuf>,
        raw_key_file: Option<&Path>,
        budget: usize,
    ) -> Self {
        let mut state_path = state_path.filter(|_| cfg.persist);
        let cipher = OnceLock::new();
        let mut key_file = None;
        if let Some(path) = &state_path {
            // A key that exists is loaded (and checked) now; a missing key
            // file is created only when there is something to save.
            let own = path.with_file_name(KEY_FILE);
            let key = match raw_key_file {
                Some(raw) => Some(shield_history::crypto::load_key_file(raw)),
                None if std::fs::symlink_metadata(&own).is_ok() => {
                    Some(shield_history::crypto::load_key_file(&own))
                }
                None => {
                    key_file = Some(own);
                    None
                }
            };
            match key.map(|k| k.map_err(|e| e.to_string()).and_then(derive_cipher)) {
                None => {}
                Some(Ok(c)) => {
                    let _ = cipher.set(c);
                }
                Some(Err(e)) => {
                    // Fail closed: no conversation text on disk unencrypted.
                    // Bindings live in memory; after a restart clients get
                    // 404 and resend their history (inspected in full).
                    tracing::error!(target: "shield::responses", path = %path.display(), error = %e, "no key for the responses state file; stored-response bindings are kept in memory only");
                    state_path = None;
                }
            }
        }
        if let Some(path) = &state_path {
            let removed = sweep_stale_tmp(path);
            if removed > 0 {
                tracing::info!(target: "shield::responses", removed, path = %path.display(), "removed stale responses state temp files");
            }
        }
        let inner = Inner {
            map: Mutex::new(Map::default()),
            max: cfg.max_stored_responses.max(1),
            budget,
            ttl_s: cfg.stored_ttl_h.saturating_mul(3600),
            state_path,
            cipher,
            key_file,
            dirty: AtomicBool::new(false),
            save_backoff: SaveBackoff::default(),
            save_lock: Mutex::new(()),
        };
        if let Some(file) = inner.state_path.as_deref().and_then(read_state) {
            inner.load(file);
        }
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Records a stored response (replaces an earlier binding of the id).
    /// Its history is trimmed to the chain window.
    pub(crate) fn bind(&self, id: &str, mut binding: Binding) {
        if !valid_id(id) || !valid_id(&binding.upstream) {
            return;
        }
        binding.history = trim(binding.history);
        let mut map = self.inner.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.insert(id.to_string(), binding) {
            map.order.push_back(id.to_string());
        }
        self.inner.evict(&mut map);
        self.inner.dirty.store(true, Ordering::Release);
    }

    /// Appends the output text the client got to the history of `id` (if
    /// it is still the binding of `upstream`).
    pub(crate) fn set_output(&self, id: &str, upstream: &str, text: &str) {
        let entry = Entry::new(Role::Assistant, text);
        let mut map = self.inner.map.lock().unwrap_or_else(|e| e.into_inner());
        let Some(b) = map.entries.get(id).filter(|b| b.upstream == upstream) else {
            return;
        };
        let mut b = b.clone();
        b.history.push(entry);
        b.history = trim(std::mem::take(&mut b.history));
        map.insert(id.to_string(), b);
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
        if map.remove(id).is_some() {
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

    /// Accounted history held.
    #[cfg(test)]
    pub(crate) fn history_bytes(&self) -> usize {
        self.inner
            .map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .history_bytes
    }

    /// Drops expired bindings and compacts the eviction queue; writes the
    /// state file off the async workers when it changed.
    pub(crate) fn housekeeping(&self) {
        {
            let now = now_s();
            let mut map = self.inner.map.lock().unwrap_or_else(|e| e.into_inner());
            let expired: Vec<String> = map
                .entries
                .iter()
                .filter(|(_, b)| self.inner.expired(b, now))
                .map(|(id, _)| id.clone())
                .collect();
            for id in &expired {
                map.remove(id);
            }
            if !expired.is_empty() {
                self.inner.dirty.store(true, Ordering::Release);
            }
            let Map { entries, order, .. } = &mut *map;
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
        while map.entries.len() > self.max || map.history_bytes > self.budget {
            let Some(id) = map.order.pop_front() else {
                break;
            };
            map.remove(&id);
        }
    }

    /// Loads a state file read at start (oldest first, so eviction keeps
    /// the newest).
    fn load(&self, file: StateIn) {
        let now = now_s();
        let mut pool: Vec<Arc<Entry>> = Vec::with_capacity(file.texts.len());
        for e in file.texts {
            let opened = self
                .cipher
                .get()
                .map(|c| c.open_str(&e.sealed, &aad(e.role)));
            let Some(Ok(text)) = opened else {
                // Another key (lost or replaced key file) or an edited file.
                let path = self.state_path.as_deref().unwrap_or(Path::new(STATE_FILE));
                tracing::warn!(target: "shield::responses", path = %path.display(), "responses state file does not decrypt with the current key; starting without stored-response bindings");
                return;
            };
            // Clipped again: the file may have been edited.
            let entry = Entry::new(e.role, &text);
            if entry.text == text && !entry.is_gap() {
                let _ = entry.sealed.set(e.sealed);
            }
            pool.push(entry);
        }
        let mut entries = file.entries;
        entries.sort_by_key(|e| e.binding.created);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        for e in entries {
            if self.expired(&e.binding, now) || !valid_id(&e.id) || !valid_id(&e.binding.upstream) {
                continue;
            }
            let mut binding = e.binding;
            binding.history = trim(
                e.history
                    .iter()
                    .filter_map(|i| usize::try_from(*i).ok().and_then(|i| pool.get(i)))
                    .cloned()
                    .collect(),
            );
            if map.insert(e.id.clone(), binding) {
                map.order.push_back(e.id);
            }
        }
        self.evict(&mut map);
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
        // Cheap clones (history entries are shared); serialized outside
        // the lock.
        let snapshot: Vec<(String, Binding)> = {
            let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            map.entries
                .iter()
                .map(|(id, b)| (id.clone(), b.clone()))
                .collect()
        };
        let cipher = match self.cipher.get() {
            Some(c) => c,
            None => {
                // First save without a key: create it (0600) now.
                let Some(kf) = &self.key_file else {
                    return Ok(());
                };
                let created = shield_history::crypto::load_or_create_key_file(kf)
                    .map_err(|e| e.to_string())
                    .and_then(derive_cipher);
                match created {
                    Ok(c) => self.cipher.get_or_init(|| c),
                    Err(e) => {
                        self.dirty.store(true, Ordering::Release);
                        return Err(std::io::Error::other(e));
                    }
                }
            }
        };
        // Sealed before the file is opened: an encryption failure writes
        // nothing (never plain text).
        let state = match StateOut::of(&snapshot, cipher) {
            Ok(s) => s,
            Err(e) => {
                self.dirty.store(true, Ordering::Release);
                return Err(e);
            }
        };
        let result = write_atomic_with(path, &[], |f, _| {
            let mut w = std::io::BufWriter::new(f);
            serde_json::to_writer(&mut w, &state).map_err(std::io::Error::other)?;
            w.flush()
        });
        if result.is_err() {
            self.dirty.store(true, Ordering::Release);
        }
        result
    }
}

/// The state file as written: every history entry once (`texts`, its
/// text sealed with AES-256-GCM, the role as associated data), each
/// binding listing its window by index.
#[derive(Serialize)]
struct StateOut<'a> {
    version: u32,
    texts: Vec<SealedOut<'a>>,
    entries: Vec<StateEntryOut<'a>>,
}

#[derive(Serialize)]
struct SealedOut<'a> {
    role: Role,
    sealed: &'a str,
}

#[derive(Deserialize)]
struct SealedIn {
    role: Role,
    sealed: String,
}

/// Associated data of a sealed entry: binds its role.
fn aad(role: Role) -> Vec<u8> {
    let name = serde_json::to_string(&role).unwrap_or_default();
    [KEY_DOMAIN, b":", name.as_bytes()].concat()
}

/// The state-file cipher derived from a 256-bit key (the raw-body key or
/// [`KEY_FILE`]; both read with the mode and owner checks of the history
/// key files).
fn derive_cipher(base: [u8; 32]) -> Result<Cipher, String> {
    let mut m = Hmac::<Sha256>::new_from_slice(&base).map_err(|e| e.to_string())?;
    m.update(KEY_DOMAIN);
    let key: [u8; 32] = m.finalize().into_bytes().into();
    Ok(Cipher::new(&key))
}

#[derive(Serialize)]
struct StateEntryOut<'a> {
    id: &'a str,
    #[serde(flatten)]
    binding: &'a Binding,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    history: Vec<u32>,
}

impl<'a> StateOut<'a> {
    fn of(snapshot: &'a [(String, Binding)], cipher: &Cipher) -> std::io::Result<Self> {
        let mut index: HashMap<usize, u32> = HashMap::new();
        let mut texts: Vec<&'a Entry> = Vec::new();
        let entries = snapshot
            .iter()
            .map(|(id, b)| StateEntryOut {
                id,
                binding: b,
                history: b
                    .history
                    .iter()
                    .map(|e| {
                        *index.entry(Arc::as_ptr(e) as usize).or_insert_with(|| {
                            texts.push(e);
                            u32::try_from(texts.len() - 1).unwrap_or(u32::MAX)
                        })
                    })
                    .collect(),
            })
            .collect();
        let texts = texts
            .into_iter()
            .map(|e| {
                Ok(SealedOut {
                    role: e.role,
                    sealed: e.sealed(cipher)?,
                })
            })
            .collect::<std::io::Result<_>>()?;
        Ok(Self {
            version: STATE_VERSION,
            texts,
            entries,
        })
    }
}

/// The state file as read (version 1 has no `texts` and no `history`).
#[derive(Deserialize)]
struct StateIn {
    version: u32,
    #[serde(default)]
    texts: Vec<SealedIn>,
    #[serde(default)]
    entries: Vec<StateEntryIn>,
}

#[derive(Deserialize)]
struct StateEntryIn {
    id: String,
    #[serde(default)]
    history: Vec<u32>,
    #[serde(flatten)]
    binding: Binding,
}

/// Reads the state file; `None` (with a warning unless it does not exist)
/// when missing, not a regular file, writable by group or others, too big,
/// unreadable, corrupt or of another version. Version 1 loads with empty
/// histories.
fn read_state(path: &Path) -> Option<StateIn> {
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // It holds conversation text and decides who owns which response.
        if meta.permissions().mode() & 0o022 != 0 {
            return warn("responses state file is writable by group or others");
        }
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
    match serde_json::from_slice::<StateIn>(&data) {
        Ok(mut s) if s.version == 1 => {
            s.texts.clear();
            s.entries.iter_mut().for_each(|e| e.history.clear());
            Some(s)
        }
        Ok(s) if s.version == STATE_VERSION => Some(s),
        Ok(_) => warn("responses state file has an unsupported version"),
        Err(e) => warn(&format!("responses state file is corrupt ({e})")),
    }
}

/// Groups chat segments of one turn into history entries: one per message
/// index (media text joins its message), in order.
pub(crate) fn entries_of<'a>(
    segments: impl Iterator<Item = (usize, Role, &'a str)>,
) -> Vec<Arc<Entry>> {
    let mut by_index: BTreeMap<usize, (Role, String)> = BTreeMap::new();
    for (index, role, text) in segments {
        let (_, t) = by_index
            .entry(index)
            .or_insert_with(|| (role, String::new()));
        if !t.is_empty() && !text.is_empty() {
            t.push('\n');
        }
        t.push_str(text);
    }
    by_index
        .into_values()
        .map(|(role, text)| Entry::new(role, &text))
        .collect()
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
            history: Vec::new(),
        }
    }

    fn with_history(owner: &str, up: &str, history: History) -> Binding {
        Binding {
            history,
            ..b(owner, up)
        }
    }

    fn texts(h: &History) -> Vec<String> {
        h.iter().map(|e| e.text.clone()).collect()
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("shield-resp-{}", uuid::Uuid::now_v7()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn owner_only_and_bounded() {
        let s = Store::new(&cfg(2, 1), None, None);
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
        let s = Store::new(&cfg(10, 1), None, None);
        let mut old = with_history("key:a", "up_1", vec![Entry::new(Role::User, "x")]);
        old.created = now_s() - 7200;
        s.bind("resp_a", old);
        assert!(matches!(
            s.lookup("resp_a", "key:a"),
            Lookup::NotFound { .. }
        ));
        s.housekeeping();
        assert_eq!(s.len(), 0);
        assert_eq!(s.history_bytes(), 0, "history released with the binding");
    }

    #[test]
    fn long_entries_keep_their_edges() {
        let text = format!("{}MIDDLE{}", "a".repeat(10_000), "z".repeat(10_000));
        let e = Entry::new(Role::User, &text);
        assert!(json_len(&e.text) <= MAX_ENTRY_BYTES + ELISION.len());
        assert!(e.text.starts_with("aaaa") && e.text.ends_with("zzzz"));
        assert!(!e.text.contains("MIDDLE"));
        assert!(e.text.contains(ELISION));
        // Measured escaped: control characters cost 6 bytes each.
        let ctl = "\u{1}".repeat(5000);
        let e = Entry::new(Role::User, &ctl);
        assert!(json_len(&e.text) <= MAX_ENTRY_BYTES + ELISION.len());
        // Multi-byte characters are never split.
        let e = Entry::new(Role::User, &"é".repeat(9000));
        assert!(e.text.starts_with('é') && e.text.ends_with('é'));
        // Short text is unchanged.
        assert_eq!(Entry::new(Role::Tool, "short").text, "short");
    }

    #[test]
    fn chain_window_keeps_the_first_and_the_latest_turns() {
        let s = Store::new(&cfg(1000, 1), None, None);
        let first = Entry::new(Role::User, "FIRST-TURN planted instruction");
        let mut history: History = vec![first.clone()];
        let mut prev = String::from("resp_0");
        s.bind(&prev, with_history("key:a", "up_0", history.clone()));
        // 200 turns of ~2 KiB each: far past the window.
        for n in 1..=200 {
            let Lookup::Owned(p) = s.lookup(&prev, "key:a") else {
                panic!("binding {prev} lost")
            };
            history = p.history;
            history.push(Entry::new(
                Role::User,
                &format!("turn {n} {}", "u".repeat(1000)),
            ));
            history.push(Entry::new(
                Role::Assistant,
                &format!("answer {n} {}", "a".repeat(1000)),
            ));
            let id = format!("resp_{n}");
            s.bind(
                &id,
                with_history("key:a", &format!("up_{n}"), history.clone()),
            );
            prev = id;
        }
        let Lookup::Owned(last) = s.lookup(&prev, "key:a") else {
            panic!()
        };
        let h = &last.history;
        assert!(Arc::ptr_eq(&h[0], &first), "the first turn is kept");
        assert!(h.last().unwrap().text.starts_with("answer 200 "));
        assert!(h.iter().rev().nth(1).unwrap().text.starts_with("turn 200 "));
        let bytes: usize = h.iter().map(|e| e.cost()).sum();
        assert!(bytes <= HEAD_BYTES + TAIL_BYTES + gap().cost(), "{bytes}");
        assert!(h.len() <= HEAD_ENTRIES + 1 + TAIL_ENTRIES);
        // The middle of the chain is gone from the window, marked once.
        assert!(!texts(h).iter().any(|t| t.starts_with("turn 100 ")));
        assert_eq!(h.iter().filter(|e| e.is_gap()).count(), 1);
        // Entry count bound with tiny entries.
        let tiny: History = (0..1000)
            .map(|i| Entry::new(Role::User, &i.to_string()))
            .collect();
        let t = trim(tiny);
        assert_eq!(t.len(), HEAD_ENTRIES + 1 + TAIL_ENTRIES);
        assert_eq!(t[0].text, "0");
        assert!(t[HEAD_ENTRIES].is_gap());
        assert_eq!(t.last().unwrap().text, "999");
        // Trimming a window again changes nothing.
        assert_eq!(trim(t.clone()), t);
    }

    #[test]
    fn dropped_turns_never_move_into_the_head() {
        // A big first turn fills most of the head; small entries that
        // followed dropped big ones must not be pulled into it.
        let big = |n: usize| Entry::new(Role::User, &format!("{n} {}", "x".repeat(8100)));
        let small = |t: &str| Entry::new(Role::Assistant, t);
        let mut h: History = vec![
            big(0),
            small("ok"),
            big(1),
            small("ok"),
            Entry::new(Role::User, "MID-CHAIN"),
            small("ok"),
        ];
        for n in 2..40 {
            h.push(big(n));
            h = trim(h);
            h.push(small("ok"));
            h = trim(h);
        }
        assert!(h[0].text.starts_with("0 "));
        assert_eq!(h[1].text, "ok");
        assert!(h[2].is_gap(), "{:?}", texts(&h));
        assert!(!texts(&h).iter().any(|t| t == "MID-CHAIN"));
        assert!(h.last().unwrap().text == "ok");
        assert!(h.iter().rev().nth(1).unwrap().text.starts_with("39 "));
    }

    #[test]
    fn shared_entries_are_counted_once_and_released() {
        let s = Store::new(&cfg(100, 1), None, None);
        let e1 = Entry::new(Role::User, &"x".repeat(1000));
        let e2 = Entry::new(Role::Assistant, &"y".repeat(1000));
        s.bind("resp_a", with_history("key:a", "up_a", vec![e1.clone()]));
        let one = s.history_bytes();
        assert_eq!(one, e1.cost() + REF_COST);
        // A continuation shares the first entry.
        s.bind(
            "resp_b",
            with_history("key:a", "up_b", vec![e1.clone(), e2.clone()]),
        );
        assert_eq!(s.history_bytes(), e1.cost() + e2.cost() + 3 * REF_COST);
        // Replacing a binding releases its old history.
        s.bind("resp_b", with_history("key:a", "up_b", vec![e1.clone()]));
        assert_eq!(s.history_bytes(), e1.cost() + 2 * REF_COST);
        s.set_output("resp_b", "up_b", "OUT");
        let Lookup::Owned(got) = s.lookup("resp_b", "key:a") else {
            panic!()
        };
        assert_eq!(texts(&got.history), vec!["x".repeat(1000), "OUT".into()]);
        // Another upstream id (rebound meanwhile): no change.
        s.set_output("resp_b", "up_other", "NOPE");
        let Lookup::Owned(got) = s.lookup("resp_b", "key:a") else {
            panic!()
        };
        assert_eq!(got.history.len(), 2);
        s.remove("resp_a");
        s.remove("resp_b");
        assert_eq!(s.history_bytes(), 0);
    }

    #[test]
    fn total_budget_drops_the_oldest_bindings() {
        let budget = 100 * 1024;
        let s = Store::with_budget(&cfg(1000, 1), None, None, budget);
        let big = |n: usize| -> History {
            (0..4)
                .map(|k| Entry::new(Role::User, &format!("{n}-{k} {}", "b".repeat(7000))))
                .collect()
        };
        for n in 0..10 {
            s.bind(&format!("resp_{n}"), with_history("key:a", "up", big(n)));
            assert!(s.history_bytes() <= budget, "{}", s.history_bytes());
        }
        // ~28 KiB per binding: three fit.
        assert_eq!(s.len(), 3);
        for n in 0..7 {
            assert!(matches!(
                s.lookup(&format!("resp_{n}"), "key:a"),
                Lookup::NotFound { .. }
            ));
        }
        assert!(matches!(s.lookup("resp_9", "key:a"), Lookup::Owned(_)));
        // Bindings without history are not affected by the budget.
        let s = Store::with_budget(&cfg(1000, 1), None, None, 1);
        for n in 0..50 {
            s.bind(&format!("resp_{n}"), b("key:a", "up"));
        }
        assert_eq!(s.len(), 50);
    }

    #[test]
    fn persisted_and_reloaded() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        s.bind("resp_a", b("user:k:u", "up_1"));
        s.persist(true);
        let s2 = Store::new(&cfg(10, 1), Some(path.clone()), None);
        assert!(matches!(s2.lookup("resp_a", "user:k:u"), Lookup::Owned(_)));
        // `persist: false` neither reads nor writes.
        let off = ResponsesApiConfig {
            persist: false,
            ..cfg(10, 1)
        };
        let s3 = Store::new(&off, Some(path.clone()), None);
        assert!(matches!(
            s3.lookup("resp_a", "user:k:u"),
            Lookup::NotFound { .. }
        ));
    }

    #[test]
    fn history_is_persisted_once_per_entry() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let first = Entry::new(Role::User, "SHARED-FIRST \"quoted\"\n");
        let tool = Entry::new(Role::Tool, "tool result");
        s.bind(
            "resp_a",
            with_history("key:a", "up_a", vec![first.clone(), tool.clone()]),
        );
        s.set_output("resp_a", "up_a", "answer one");
        let Lookup::Owned(a) = s.lookup("resp_a", "key:a") else {
            panic!()
        };
        let mut h = a.history.clone();
        h.push(Entry::new(Role::User, "second"));
        s.bind("resp_b", with_history("key:a", "up_b", h));
        s.persist(true);
        let text = std::fs::read_to_string(&path).unwrap();
        // Each entry once, and sealed: no conversation text in the file.
        assert!(!text.contains("SHARED-FIRST"), "{text}");
        assert!(!text.contains("answer one"), "{text}");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["version"], 2);
        assert_eq!(v["texts"].as_array().unwrap().len(), 4, "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let s2 = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let Lookup::Owned(b2) = s2.lookup("resp_b", "key:a") else {
            panic!()
        };
        assert_eq!(
            texts(&b2.history),
            [
                "SHARED-FIRST \"quoted\"\n",
                "tool result",
                "answer one",
                "second"
            ]
        );
        assert_eq!(b2.history[1].role, Role::Tool);
        let Lookup::Owned(a2) = s2.lookup("resp_a", "key:a") else {
            panic!()
        };
        // Still shared after the reload.
        assert!(Arc::ptr_eq(&a2.history[0], &b2.history[0]));
        assert_eq!(s2.history_bytes(), s.history_bytes());
    }

    #[test]
    fn version_1_files_load_with_empty_history() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let now = now_s();
        let v1 = serde_json::json!({"version": 1, "entries": [
            {"id": "resp_old", "owner": "key:a", "upstream": "up_old", "created": now, "model": "m"},
            {"id": "resp_bad", "owner": "key:a", "upstream": "../x", "created": now}
        ]});
        write_atomic_with(&path, v1.to_string().as_bytes(), |f, d| f.write_all(d)).unwrap();
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let Lookup::Owned(old) = s.lookup("resp_old", "key:a") else {
            panic!()
        };
        assert_eq!(old.upstream, "up_old");
        assert!(old.history.is_empty());
        assert_eq!(s.len(), 1);
        // A continuation of it gets a history; the next write is version 2.
        s.bind(
            "resp_new",
            with_history("key:a", "up_new", vec![Entry::new(Role::User, "hi")]),
        );
        s.persist(true);
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["version"], 2);
        // Unknown versions and corrupt files are ignored.
        for bad in [r#"{"version": 3, "entries": []}"#, "{not json"] {
            std::fs::write(&path, bad).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn group_writable_state_file_is_not_loaded() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        s.bind("resp_a", b("key:a", "up_1"));
        s.persist(true);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 0);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 1);
    }

    #[test]
    fn edited_state_files_stay_bounded() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let now = now_s();
        let huge = "h".repeat(100_000);
        let key = shield_history::crypto::load_or_create_key_file(&dir.0.join(KEY_FILE)).unwrap();
        let cipher = derive_cipher(key).unwrap();
        let sealed = cipher.seal_str(&huge, &aad(Role::User)).unwrap();
        let v2 = serde_json::json!({"version": 2,
            "texts": [{"role": "user", "sealed": sealed}],
            "entries": [{"id": "resp_a", "owner": "key:a", "upstream": "up", "created": now,
                         "history": [0, 0, 7, 0]}]});
        write_atomic_with(&path, v2.to_string().as_bytes(), |f, d| f.write_all(d)).unwrap();
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let Lookup::Owned(a) = s.lookup("resp_a", "key:a") else {
            panic!()
        };
        // Out-of-range index skipped; each entry clipped.
        assert_eq!(a.history.len(), 3);
        assert!(json_len(&a.history[0].text) <= MAX_ENTRY_BYTES + ELISION.len());
        // An unknown role makes the file corrupt (ignored as a whole).
        let bad = serde_json::json!({"version": 2, "texts": [{"role": "root", "sealed": "x"}],
            "entries": []});
        write_atomic_with(&path, bad.to_string().as_bytes(), |f, d| f.write_all(d)).unwrap();
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 0);
    }

    /// The history text is sealed with a key file created 0600 next to the
    /// state file; another key (a replaced key file, or the raw-body key
    /// configured later) or a changed role cannot read it, and Shield
    /// starts without bindings rather than with history-less ones.
    #[test]
    fn history_is_sealed_and_needs_its_key() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        s.bind(
            "resp_a",
            with_history(
                "key:a",
                "up_a",
                vec![Entry::new(Role::User, "PLANTED-SECRET")],
            ),
        );
        s.persist(true);
        let key = dir.0.join(KEY_FILE);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let file = std::fs::read_to_string(&path).unwrap();
        assert!(!file.contains("PLANTED-SECRET"), "{file}");
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 1);

        // The role is bound: a sealed user entry relabelled as a tool
        // result does not open.
        let swapped = file.replacen("\"role\":\"user\"", "\"role\":\"tool\"", 1);
        assert_ne!(swapped, file);
        write_atomic_with(&path, swapped.as_bytes(), |f, d| f.write_all(d)).unwrap();
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 0);
        write_atomic_with(&path, file.as_bytes(), |f, d| f.write_all(d)).unwrap();

        // A configured raw-body key derives another key.
        let raw = dir.0.join("raw.key");
        write_atomic_with(&raw, &[7u8; 32], |f, d| f.write_all(d)).unwrap();
        assert_eq!(
            Store::new(&cfg(10, 1), Some(path.clone()), Some(&raw)).len(),
            0
        );

        // A replaced key file: the old file cannot be read.
        std::fs::remove_file(&key).unwrap();
        write_atomic_with(&path, file.as_bytes(), |f, d| f.write_all(d)).unwrap();
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 0);
    }

    /// The key file is created by the first save, not by merely starting
    /// (a store that never saves leaves no key behind).
    #[test]
    fn key_file_is_created_by_the_first_save() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let key = dir.0.join(KEY_FILE);
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        s.persist(true);
        assert!(!key.exists() && !path.exists());
        s.bind("resp_a", b("key:a", "up_1"));
        s.persist(true);
        assert!(key.exists() && path.exists());
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 1);
    }

    /// With `history.raw_encryption_key_file` the key comes from it (no key
    /// file next to the state); an unusable key persists nothing.
    #[test]
    fn raw_key_file_is_used_and_a_missing_key_persists_nothing() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let raw = dir.0.join("raw.key");
        write_atomic_with(&raw, &[9u8; 32], |f, d| f.write_all(d)).unwrap();
        let s = Store::new(&cfg(10, 1), Some(path.clone()), Some(&raw));
        s.bind("resp_a", b("key:a", "up_1"));
        s.persist(true);
        assert!(path.exists());
        assert!(!dir.0.join(KEY_FILE).exists());
        assert_eq!(
            Store::new(&cfg(10, 1), Some(path.clone()), Some(&raw)).len(),
            1
        );

        let other = Dir::new();
        let path = other.0.join(STATE_FILE);
        let missing = other.0.join("no-such.key");
        let s = Store::new(&cfg(10, 1), Some(path.clone()), Some(&missing));
        s.bind("resp_a", b("key:a", "up_1"));
        s.persist(true);
        assert!(!path.exists());
        assert!(matches!(s.lookup("resp_a", "key:a"), Lookup::Owned(_)));
    }

    #[test]
    fn segments_group_into_entries() {
        let segs = [
            (3, Role::User, "q"),
            (4, Role::Assistant, "a"),
            (3, Role::User, "ocr text"),
            (5, Role::Tool, "result"),
        ];
        let e = entries_of(segs.into_iter());
        assert_eq!(
            e.iter()
                .map(|e| (e.role, e.text.as_str()))
                .collect::<Vec<_>>(),
            [
                (Role::User, "q\nocr text"),
                (Role::Assistant, "a"),
                (Role::Tool, "result")
            ]
        );
    }

    /// Memory and file size of a full store at the defaults (run with
    /// `--ignored --nocapture`; prints the figures).
    #[test]
    #[ignore]
    fn measure_full_store() {
        fn rss_kib() -> u64 {
            std::process::Command::new("ps")
                .args(["-o", "rss=", "-p", &std::process::id().to_string()])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0)
        }
        let max = ResponsesApiConfig::default().max_stored_responses;
        let report = |name: &str, s: &Store, path: &Path, before: u64| {
            let after = rss_kib();
            s.persist(true);
            let file = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            let t = Instant::now();
            let reloaded = Store::new(&cfg(max, 0), Some(path.to_path_buf()), None);
            let load_ms = t.elapsed().as_millis();
            println!(
                "{name}: bindings {} of {max}, accounted history {:.1} MiB, RSS +{:.1} MiB, \
                 state file {:.1} MiB, reload {load_ms} ms ({} bindings)",
                s.len(),
                s.history_bytes() as f64 / 1048576.0,
                after.saturating_sub(before) as f64 / 1024.0,
                file as f64 / 1048576.0,
                reloaded.len(),
            );
        };
        // A: every response its own full chain (64 KiB of unique text).
        {
            let dir = Dir::new();
            let path = dir.0.join(STATE_FILE);
            let before = rss_kib();
            let s = Store::new(&cfg(max, 0), Some(path.clone()), None);
            for n in 0..max {
                let h: History = (0..40)
                    .map(|k| Entry::new(Role::User, &format!("{n}/{k} {}", "w".repeat(1600))))
                    .collect();
                s.bind(&format!("resp_{n}"), with_history("key:a", "up", h));
            }
            report("A independent full chains", &s, &path, before);
        }
        // B: 500 conversations x 100 turns (1 KiB in, 1 KiB out per turn).
        {
            let dir = Dir::new();
            let path = dir.0.join(STATE_FILE);
            let before = rss_kib();
            let s = Store::new(&cfg(max, 0), Some(path.clone()), None);
            let mut heads: Vec<History> = vec![Vec::new(); 500];
            for turn in 0..100 {
                for (c, h) in heads.iter_mut().enumerate() {
                    let mut next = h.clone();
                    next.push(Entry::new(
                        Role::User,
                        &format!("{c}/{turn} {}", "q".repeat(1000)),
                    ));
                    next.push(Entry::new(
                        Role::Assistant,
                        &format!("{c}/{turn} {}", "a".repeat(1000)),
                    ));
                    let id = format!("resp_{c}_{turn}");
                    s.bind(&id, with_history("key:a", "up", next));
                    *h = match s.lookup(&id, "key:a") {
                        Lookup::Owned(b) => b.history,
                        Lookup::NotFound { .. } => Vec::new(),
                    };
                }
            }
            report("B 500 conversations x 100 turns", &s, &path, before);
        }
        // C: no history (version-1-like bindings).
        {
            let dir = Dir::new();
            let path = dir.0.join(STATE_FILE);
            let before = rss_kib();
            let s = Store::new(&cfg(max, 0), Some(path.clone()), None);
            for n in 0..max {
                s.bind(&format!("resp_{n}"), b("key:a", "up"));
            }
            report("C bindings without history", &s, &path, before);
        }
    }
}
