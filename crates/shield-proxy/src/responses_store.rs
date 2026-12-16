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
//! # Tool context
//!
//! Each binding also keeps what the tool guard needs of its conversation
//! ([`ToolContext`]): after the response ([`Binding::tools`], for a
//! continuation) and before its output ([`Binding::before`], so a
//! retrieval is judged as the response was when it was created; a
//! retrieval without it while the tool guard is on is answered like an
//! unknown id).
//!
//! Bounded ([`ResponsesApiConfig::max_stored_responses`], oldest dropped
//! first) and aged out after `stored_ttl_h`. With `persist` and a
//! file-backed history database the bindings and their history are
//! written to [`STATE_FILE`] next to it (atomic 0600 writes, stale temp
//! file cleanup and write back-off of [`crate::state_file`], like the risk
//! and quota state) and loaded on start; otherwise they live in memory and
//! a restart makes earlier ids unknown (the client then resends its
//! history).
//!
//! # State file (version 3)
//!
//! `{"version":3,"body":{...},"mac":"<64 hex>"}`, written in exactly this
//! layout. The body holds a generation counter (one more than the file
//! this process last wrote or loaded), the save time, every history entry
//! once (`texts`: its text sealed with AES-256-GCM, its role as associated
//! data) and the bindings (owner, upstream id, `previous`, `decoy` ...,
//! each listing its window by index into `texts`). The MAC (HMAC-SHA256)
//! covers every byte before it, so no binding field, sealed text, index or
//! count can be changed, moved to another conversation, reordered or cut
//! off. Both keys are derived (each with its own label) from
//! `history.raw_encryption_key_file` when configured, else from
//! [`KEY_FILE`] next to the state file (32 random bytes, created 0600 by
//! the first save, mode and owner checked like the history key files).
//! Without a usable key nothing is persisted (bindings stay in memory).
//!
//! A file is not loaded when it is not a regular file, is writable by
//! group or others, is too large, unreadable or corrupt, has another
//! version (versions 1 and 2 had no MAC: refused as well), fails the MAC
//! (edited, truncated, written with another key, or no key to check it),
//! was saved more than [`MAX_CLOCK_SKEW_S`] in the future, is older than
//! the file this process last wrote or loaded at that path, or does not
//! decrypt. Shield then starts without bindings (clients get 404 and
//! resend their history, which is inspected in full, rather than continue
//! without its inspection), logs one warning and renames the file to
//! `<state file>.rejected.<unix time>` so the next save does not replace
//! it. Expired bindings (and ones created in the future) are dropped on
//! load: an older file put back while Shield is stopped (the generation
//! is only remembered within a process) brings back at most bindings
//! younger than `stored_ttl_h`, exactly as Shield wrote them.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, TryLockError};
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
/// Largest state file read (a larger one is refused). A full store at the
/// defaults writes well under half of it (history budget plus bindings).
const MAX_STATE_READ: u64 = 256 * 1024 * 1024;
/// Version written and read (1 and 2 had no MAC and are refused).
const STATE_VERSION: u32 = 3;
/// Key of the state file (next to it, 0600, created on first use) when no
/// `history.raw_encryption_key_file` is configured.
pub(crate) const KEY_FILE: &str = "responses-state.key";
/// Domain separation of the key that seals the history text (the raw-body
/// key it may be derived from also encrypts stored prompts; unchanged
/// since version 2), also the prefix of its associated data.
const CIPHER_DOMAIN: &[u8] = b"shield.responses-state.v2";
/// Domain separation of the key of the file MAC.
const MAC_DOMAIN: &[u8] = b"shield.responses-state.v3.mac";
/// Start of a version 3 file, up to its body.
const V3_PREFIX: &[u8] = br#"{"version":3,"body":"#;
/// Between the body and the hex MAC.
const MAC_FIELD: &[u8] = br#","mac":""#;
/// End of the file.
const V3_END: &[u8] = br#""}"#;
/// MAC field, 64 hex digits and the end.
const MAC_TRAILER_LEN: usize = MAC_FIELD.len() + 64 + V3_END.len();
/// A file saved further in the future than this is refused.
pub(crate) const MAX_CLOCK_SKEW_S: u64 = 300;
/// Refused files are renamed to `<state file>.rejected.<unix time>`.
const REJECTED_SUFFIX: &str = ".rejected";
/// The MAC check failed.
const INTEGRITY_FAILED: &str =
    "responses state file fails its integrity check (edited, truncated or written with another key)";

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
    /// What the tool guard needs of the conversation up to and including
    /// this response ([`ToolContext`]; persisted sealed, separately).
    /// `None`: nothing kept (tool guard off, or a binding of an older
    /// state file).
    #[serde(skip)]
    pub tools: Option<Arc<ToolContext>>,
    /// The tool guard's context before this response's output (the
    /// conversation up to and including its request): a retrieval of the
    /// response is judged with it, as the response was when it was
    /// created. Persisted sealed like [`Binding::tools`]. `None`: nothing
    /// kept (tool guard off, or a binding of an older state file), and a
    /// retrieval with the tool guard on is refused like an unknown id.
    #[serde(skip)]
    pub before: Option<Arc<ToolContext>>,
}

/// What the tool guard needs of the earlier turns of a conversation
/// continued by `previous_response_id`, which the model server holds and
/// the request does not resend: the tool-call names, call ids and tool
/// results of the D116 session facts (names only), the RAG / document
/// fields it carried, and the D91 written files (most recent content) and
/// links. Built and bounded by [`crate::toolguard::context_after`] and
/// [`crate::toolguard::add_output_calls`] (64 names, calls and results
/// each; files and links as the config-write history: 64 files, 256 KiB
/// per file, 4 MiB in all, 64 links), charged to
/// [`HISTORY_BUDGET_BYTES`] with the history, sealed in the state file
/// like the history text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ToolContext {
    #[serde(default)]
    pub called: Vec<String>,
    /// (call id, tool name), most recent last.
    #[serde(default)]
    pub calls: Vec<(String, String)>,
    #[serde(default)]
    pub results: Vec<String>,
    #[serde(default)]
    pub untrusted: Vec<String>,
    #[serde(default)]
    pub writes: Vec<(String, String)>,
    #[serde(default)]
    pub links: Vec<(String, String)>,
    /// Assistant turns with tool calls so far (agent loop depth, D55):
    /// those the requests carried and one for every response that made
    /// calls. A context of an older state file counts from zero.
    #[serde(default)]
    pub rounds: u32,
}

impl ToolContext {
    /// Accounted size (bytes of its strings plus a slot each).
    pub(crate) fn cost(&self) -> usize {
        let one = |v: &[String]| v.iter().map(|s| s.len() + REF_COST).sum::<usize>();
        let two = |v: &[(String, String)]| {
            v.iter()
                .map(|(a, b)| a.len() + b.len() + REF_COST)
                .sum::<usize>()
        };
        ENTRY_OVERHEAD
            + one(&self.called)
            + one(&self.results)
            + one(&self.untrusted)
            + two(&self.calls)
            + two(&self.writes)
            + two(&self.links)
    }
}

/// Accounted size of the tool contexts of `b`.
fn tools_cost(b: &Binding) -> usize {
    let before = match (&b.before, &b.tools) {
        // One context shared by both (before the output was added).
        (Some(x), Some(y)) if Arc::ptr_eq(x, y) => 0,
        (Some(x), _) => x.cost(),
        (None, _) => 0,
    };
    b.tools.as_ref().map_or(0, |t| t.cost()) + before
}

/// Associated data of a sealed tool context.
const TOOLS_AAD: &[u8] = b"shield.responses-state.v3:tools";
/// Associated data of the sealed tool context before a response's output.
const TOOLS_BEFORE_AAD: &[u8] = b"shield.responses-state.v3:tools-before";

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
    /// Keys of the state file: set at start from an existing key, or at
    /// the first save that creates [`KEY_FILE`].
    keys: OnceLock<Keys>,
    /// [`KEY_FILE`] to create at the first save (no key existed at start).
    key_file: Option<PathBuf>,
    /// Generation of the state file this process last wrote or loaded
    /// (shared by every store of the same path in the process).
    generation: Arc<Mutex<Generation>>,
    dirty: AtomicBool,
    save_backoff: SaveBackoff,
    save_lock: Mutex<()>,
}

/// The two keys of the state file, derived from one base key.
struct Keys {
    /// Seals the history text.
    cipher: Cipher,
    /// Keyed MAC of the whole file (cloned per use).
    mac: Hmac<Sha256>,
}

/// The last state file this process wrote or loaded at one path: a file
/// with a lower generation, or the same generation and another MAC, is an
/// older copy put back (refused).
#[derive(Debug, Default)]
struct Generation {
    /// 0: none yet.
    n: u64,
    mac: Option<[u8; 32]>,
}

/// The generation record of `path` (one per path and process).
fn generation_of(path: &Path) -> Arc<Mutex<Generation>> {
    static ALL: LazyLock<Mutex<HashMap<PathBuf, Arc<Mutex<Generation>>>>> =
        LazyLock::new(Mutex::default);
    ALL.lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(path.to_path_buf())
        .or_default()
        .clone()
}

#[derive(Default)]
struct Map {
    entries: HashMap<String, Binding>,
    /// Shield id bound to each upstream id (one at most, see
    /// [`Map::claim`]).
    by_upstream: HashMap<String, String>,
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

    /// Inserts (or replaces) a binding; true when the id is new. The
    /// caller has [`Map::claim`]ed its upstream id.
    fn insert(&mut self, id: String, b: Binding) -> bool {
        self.hold(&b.history);
        self.history_bytes = self.history_bytes.saturating_add(tools_cost(&b));
        let upstream = b.upstream.clone();
        let old = self.entries.insert(id.clone(), b);
        if let Some(old) = &old {
            self.release(&old.history);
            self.history_bytes = self.history_bytes.saturating_sub(tools_cost(old));
            if old.upstream != upstream && self.by_upstream.get(&old.upstream) == Some(&id) {
                self.by_upstream.remove(&old.upstream);
            }
        }
        self.by_upstream.insert(upstream, id);
        old.is_none()
    }

    fn remove(&mut self, id: &str) -> Option<Binding> {
        let b = self.entries.remove(id)?;
        self.release(&b.history);
        self.history_bytes = self.history_bytes.saturating_sub(tools_cost(&b));
        if self.by_upstream.get(&b.upstream).is_some_and(|i| i == id) {
            self.by_upstream.remove(&b.upstream);
        }
        Some(b)
    }

    /// Before `id` is bound to `b.upstream`: an upstream id names one
    /// stored response, so a binding of another Shield id to the same
    /// upstream id is stale (the model server reused the id: its ids
    /// restarted, or it answers with a fixed one) and is removed. When
    /// that binding belonged to another principal, the new one is refused
    /// too (`false`): which conversation the upstream id names now is not
    /// known, and either binding could show one principal the other's.
    fn claim(&mut self, id: &str, b: &Binding) -> bool {
        let Some(other) = self.by_upstream.get(&b.upstream).cloned() else {
            return true;
        };
        if other == id {
            return true;
        }
        let same_owner = self.entries.get(&other).is_some_and(|o| o.owner == b.owner);
        self.remove(&other);
        if !same_owner {
            if let Some(n) = crate::handler::UPSTREAM_LOG.admit() {
                tracing::warn!(
                    target: "shield::responses",
                    suppressed = n,
                    "the model server returned a response id that is already bound to a response \
                     of another principal; both responses are forgotten (retrieval and \
                     previous_response_id answer 404). The model server must give every stored \
                     response its own id"
                );
            }
        }
        same_owner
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
    /// the history text encrypted and the file authenticated by keys
    /// derived from `raw_key_file` (`history.raw_encryption_key_file`) or
    /// from [`KEY_FILE`] next to the state file. Without a usable key
    /// nothing is persisted.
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
        let keys = OnceLock::new();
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
            match key.map(|k| k.map_err(|e| e.to_string()).and_then(derive_keys)) {
                None => {}
                Some(Ok(k)) => {
                    let _ = keys.set(k);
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
        let generation = state_path.as_deref().map(generation_of).unwrap_or_default();
        let inner = Inner {
            map: Mutex::new(Map::default()),
            max: cfg.max_stored_responses.max(1),
            budget,
            ttl_s: cfg.stored_ttl_h.saturating_mul(3600),
            state_path,
            keys,
            key_file,
            generation,
            dirty: AtomicBool::new(false),
            save_backoff: SaveBackoff::default(),
            save_lock: Mutex::new(()),
        };
        if let Some(path) = inner.state_path.as_deref() {
            if let Err(reason) = inner.load(path) {
                set_aside(path, &reason);
            }
        }
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Records a stored response (replaces an earlier binding of the id).
    /// Its history is trimmed to the chain window. An upstream id is bound
    /// to one Shield id at most: an earlier binding of it is removed, and
    /// this one is refused when another principal held it ([`Map::claim`]).
    pub(crate) fn bind(&self, id: &str, mut binding: Binding) {
        if !valid_id(id) || !valid_id(&binding.upstream) {
            return;
        }
        binding.history = trim(binding.history);
        let mut map = self.inner.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.claim(id, &binding) && map.insert(id.to_string(), binding) {
            map.order.push_back(id.to_string());
        }
        self.inner.evict(&mut map);
        self.inner.dirty.store(true, Ordering::Release);
    }

    /// Appends the output text the client got to the history of `id` (if
    /// it is still the binding of `upstream`).
    #[cfg(test)]
    pub(crate) fn set_output(&self, id: &str, upstream: &str, text: &str) {
        self.set_turn(id, upstream, text, None);
    }

    /// [`Store::set_output`] that also replaces the tool context of `id`
    /// with `tools` (the context after this response's output) when given.
    pub(crate) fn set_turn(
        &self,
        id: &str,
        upstream: &str,
        text: &str,
        tools: Option<Arc<ToolContext>>,
    ) {
        let entry = Entry::new(Role::Assistant, text);
        let mut map = self.inner.map.lock().unwrap_or_else(|e| e.into_inner());
        let Some(b) = map.entries.get(id).filter(|b| b.upstream == upstream) else {
            return;
        };
        let mut b = b.clone();
        if tools.is_some() {
            b.tools = tools;
        }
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

    /// Loads the state file at start (oldest bindings first, so eviction
    /// keeps the newest). `Err`: why the file is refused (nothing is
    /// loaded; see the module docs). A missing file is `Ok`.
    fn load(&self, path: &Path) -> Result<(), String> {
        let Some(data) = read_file(path)? else {
            return Ok(());
        };
        let Some((signed, mac)) = split_v3(&data) else {
            return Err(not_v3(&data));
        };
        let Some(keys) = self.keys.get() else {
            return Err(format!(
                "responses state file cannot be verified without its key ({KEY_FILE} is missing)"
            ));
        };
        let mut check = keys.mac.clone();
        check.update(signed);
        if check.verify_slice(&mac).is_err() {
            return Err(INTEGRITY_FAILED.into());
        }
        let body: BodyIn = serde_json::from_slice(&signed[V3_PREFIX.len()..])
            .map_err(|e| format!("responses state file is corrupt ({e})"))?;
        let now = now_s();
        let latest = now.saturating_add(MAX_CLOCK_SKEW_S);
        if body.saved > latest {
            return Err(format!(
                "responses state file was saved in the future (at {}, now {now})",
                body.saved
            ));
        }
        // Held until the file is accepted (a store of the same path saving
        // meanwhile waits).
        let mut generation = self.generation.lock().unwrap_or_else(|e| e.into_inner());
        if body.generation < generation.n {
            return Err(format!(
                "responses state file is older than the one this process last wrote or loaded \
                 (generation {} < {})",
                body.generation, generation.n
            ));
        }
        if body.generation == generation.n && generation.mac.is_some_and(|m| m != mac) {
            return Err(format!(
                "responses state file is not the one this process last wrote or loaded \
                 (generation {}, other content)",
                body.generation
            ));
        }
        let mut pool: Vec<Arc<Entry>> = Vec::with_capacity(body.texts.len());
        for e in body.texts {
            let Ok(text) = keys.cipher.open_str(&e.sealed, &aad(e.role)) else {
                return Err("responses state file does not decrypt with the current key".into());
            };
            // Clipped again (the MAC already rules out edits).
            let entry = Entry::new(e.role, &text);
            if entry.text == text && !entry.is_gap() {
                let _ = entry.sealed.set(e.sealed);
            }
            pool.push(entry);
        }
        let mut entries = body.entries;
        entries.sort_by_key(|e| e.binding.created);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        for e in entries {
            if self.expired(&e.binding, now)
                || e.binding.created > latest
                || !valid_id(&e.id)
                || !valid_id(&e.binding.upstream)
            {
                continue;
            }
            let mut binding = e.binding;
            for (sealed, aad, slot) in [
                (&e.tools, TOOLS_AAD, &mut binding.tools),
                (&e.before, TOOLS_BEFORE_AAD, &mut binding.before),
            ] {
                let Some(sealed) = sealed else { continue };
                let ctx = keys
                    .cipher
                    .open_str(sealed, aad)
                    .ok()
                    .and_then(|json| serde_json::from_str::<ToolContext>(&json).ok());
                let Some(ctx) = ctx else {
                    return Err("responses state file does not decrypt with the current key".into());
                };
                *slot = Some(Arc::new(ctx));
            }
            binding.history = trim(
                e.history
                    .iter()
                    .filter_map(|i| usize::try_from(*i).ok().and_then(|i| pool.get(i)))
                    .cloned()
                    .collect(),
            );
            if map.claim(&e.id, &binding) && map.insert(e.id.clone(), binding) {
                map.order.push_back(e.id);
            }
        }
        self.evict(&mut map);
        generation.n = body.generation;
        generation.mac = Some(mac);
        Ok(())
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
        let keys = match self.keys.get() {
            Some(k) => k,
            None => {
                // First save without a key: create it (0600) now.
                let Some(kf) = &self.key_file else {
                    return Ok(());
                };
                let created = shield_history::crypto::load_or_create_key_file(kf)
                    .map_err(|e| e.to_string())
                    .and_then(derive_keys);
                match created {
                    Ok(k) => self.keys.get_or_init(|| k),
                    Err(e) => {
                        self.dirty.store(true, Ordering::Release);
                        return Err(std::io::Error::other(e));
                    }
                }
            }
        };
        // Sealed before the file is opened: an encryption failure writes
        // nothing (never plain text).
        let mut body = match BodyOut::of(&snapshot, &keys.cipher) {
            Ok(s) => s,
            Err(e) => {
                self.dirty.store(true, Ordering::Release);
                return Err(e);
            }
        };
        let mut generation = self.generation.lock().unwrap_or_else(|e| e.into_inner());
        body.generation = generation.n.saturating_add(1);
        body.saved = now_s();
        match write_state(path, &body, &keys.mac) {
            Ok(mac) => {
                generation.n = body.generation;
                generation.mac = Some(mac);
                Ok(())
            }
            Err(e) => {
                self.dirty.store(true, Ordering::Release);
                Err(e)
            }
        }
    }
}

/// Writes `body` as a version 3 state file: [`V3_PREFIX`], the body, the
/// MAC of everything before it ([`MAC_FIELD`], 64 lowercase hex digits)
/// and [`V3_END`]. Streamed (the MAC is computed while writing). Returns
/// the MAC.
fn write_state(path: &Path, body: &BodyOut<'_>, mac: &Hmac<Sha256>) -> std::io::Result<[u8; 32]> {
    let mut tag = [0u8; 32];
    write_atomic_with(path, &[], |f, _| {
        let mut w = MacWriter {
            inner: std::io::BufWriter::new(f),
            mac: mac.clone(),
        };
        w.write_all(V3_PREFIX)?;
        serde_json::to_writer(&mut w, body).map_err(std::io::Error::other)?;
        let MacWriter { inner: mut w, mac } = w;
        tag = mac.finalize().into_bytes().into();
        w.write_all(MAC_FIELD)?;
        w.write_all(hex::encode(tag).as_bytes())?;
        w.write_all(V3_END)?;
        w.flush()
    })?;
    Ok(tag)
}

/// Feeds everything written to a MAC.
struct MacWriter<W> {
    inner: W,
    mac: Hmac<Sha256>,
}

impl<W: Write> Write for MacWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.mac.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// `(signed bytes, MAC)` of a file in the version 3 layout: the signed
/// bytes are everything before [`MAC_FIELD`] (starting with
/// [`V3_PREFIX`]). `None` when the layout does not match.
fn split_v3(data: &[u8]) -> Option<(&[u8], [u8; 32])> {
    if !data.starts_with(V3_PREFIX) {
        return None;
    }
    let at = data
        .len()
        .checked_sub(MAC_TRAILER_LEN)
        .filter(|&at| at >= V3_PREFIX.len())?;
    let (signed, trailer) = data.split_at(at);
    let digits = trailer.strip_prefix(MAC_FIELD)?.strip_suffix(V3_END)?;
    let mut mac = [0u8; 32];
    hex::decode_to_slice(digits, &mut mac).ok()?;
    Some((signed, mac))
}

/// Why a file not in the version 3 layout is refused.
fn not_v3(data: &[u8]) -> String {
    #[derive(Deserialize)]
    struct Version {
        version: u32,
    }
    if data.starts_with(V3_PREFIX) {
        return INTEGRITY_FAILED.into();
    }
    match serde_json::from_slice::<Version>(data) {
        Ok(Version {
            version: STATE_VERSION,
        }) => INTEGRITY_FAILED.into(),
        Ok(Version {
            version: v @ (1 | 2),
        }) => {
            format!("responses state file has version {v}, which has no integrity protection")
        }
        Ok(Version { version: v }) => {
            format!("responses state file has an unsupported version ({v})")
        }
        Err(e) => format!("responses state file is corrupt ({e})"),
    }
}

/// Logs (once) why the state file at `path` is refused and renames it to
/// `<path>.rejected.<unix time>` (`.<n>` appended when taken), so the
/// next save does not replace it.
fn set_aside(path: &Path, reason: &str) {
    let mut base = path.as_os_str().to_owned();
    base.push(format!("{REJECTED_SUFFIX}.{}", now_s()));
    let kept = (0..1000)
        .map(|n| {
            let mut p = base.clone();
            if n > 0 {
                p.push(format!(".{n}"));
            }
            PathBuf::from(p)
        })
        .find(|p| std::fs::symlink_metadata(p).is_err())
        .ok_or_else(|| std::io::Error::other("too many rejected state files"))
        .and_then(|p| std::fs::rename(path, &p).map(|()| p));
    match kept {
        Ok(kept) => {
            tracing::warn!(target: "shield::responses", path = %path.display(), kept = %kept.display(), "{reason}; starting without stored-response bindings (the file is kept as {})", kept.display());
        }
        Err(e) => {
            tracing::warn!(target: "shield::responses", path = %path.display(), error = %e, "{reason}; starting without stored-response bindings (the file cannot be moved aside, the next save replaces it)");
        }
    }
}

/// The body of the state file as written: generation, save time, every
/// history entry once (`texts`, its text sealed with AES-256-GCM, the
/// role as associated data), each binding listing its window by index.
#[derive(Serialize)]
struct BodyOut<'a> {
    generation: u64,
    saved: u64,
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

/// Associated data of a sealed entry: binds its role. Its binding and
/// position are bound by the file MAC: an entry is shared by the bindings
/// of a chain and sealed once for all later saves (its index changes from
/// save to save), so they cannot be part of its associated data.
fn aad(role: Role) -> Vec<u8> {
    let name = serde_json::to_string(&role).unwrap_or_default();
    [CIPHER_DOMAIN, b":", name.as_bytes()].concat()
}

/// The state-file keys derived from a 256-bit key (the raw-body key or
/// [`KEY_FILE`]; both read with the mode and owner checks of the history
/// key files), each with its own label.
fn derive_keys(base: [u8; 32]) -> Result<Keys, String> {
    let derive = |label: &[u8]| -> Result<[u8; 32], String> {
        let mut m = Hmac::<Sha256>::new_from_slice(&base).map_err(|e| e.to_string())?;
        m.update(label);
        Ok(m.finalize().into_bytes().into())
    };
    Ok(Keys {
        cipher: Cipher::new(&derive(CIPHER_DOMAIN)?),
        mac: Hmac::<Sha256>::new_from_slice(&derive(MAC_DOMAIN)?).map_err(|e| e.to_string())?,
    })
}

#[derive(Serialize)]
struct StateEntryOut<'a> {
    id: &'a str,
    #[serde(flatten)]
    binding: &'a Binding,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    history: Vec<u32>,
    /// The sealed JSON of [`Binding::tools`] (absent: none, as in the
    /// files of earlier releases).
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<String>,
    /// The sealed JSON of [`Binding::before`] (absent: none).
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<String>,
}

impl<'a> BodyOut<'a> {
    /// The body of `snapshot` (generation and save time set by the
    /// caller).
    fn of(snapshot: &'a [(String, Binding)], cipher: &Cipher) -> std::io::Result<Self> {
        let mut index: HashMap<usize, u32> = HashMap::new();
        let mut texts: Vec<&'a Entry> = Vec::new();
        let entries = snapshot
            .iter()
            .map(|(id, b)| {
                let seal = |t: &Option<Arc<ToolContext>>, aad: &[u8]| {
                    t.as_ref()
                        .map(|t| {
                            serde_json::to_string(t.as_ref())
                                .map_err(std::io::Error::other)
                                .and_then(|json| {
                                    cipher
                                        .seal_str(&json, aad)
                                        .map_err(|e| std::io::Error::other(e.to_string()))
                                })
                        })
                        .transpose()
                };
                let tools = seal(&b.tools, TOOLS_AAD)?;
                let before = seal(&b.before, TOOLS_BEFORE_AAD)?;
                Ok(StateEntryOut {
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
                    tools,
                    before,
                })
            })
            .collect::<std::io::Result<Vec<_>>>()?;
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
            generation: 0,
            saved: 0,
            texts,
            entries,
        })
    }
}

/// The body as read (after its MAC was checked).
#[derive(Deserialize)]
struct BodyIn {
    generation: u64,
    saved: u64,
    texts: Vec<SealedIn>,
    entries: Vec<StateEntryIn>,
}

#[derive(Deserialize)]
struct StateEntryIn {
    id: String,
    #[serde(default)]
    history: Vec<u32>,
    #[serde(default)]
    tools: Option<String>,
    #[serde(default)]
    before: Option<String>,
    #[serde(flatten)]
    binding: Binding,
}

/// The bytes of the state file; `Ok(None)` when it does not exist, `Err`
/// (why it is refused) when it is not a regular file, writable by group or
/// others, too large or unreadable.
fn read_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read responses state file ({e})")),
    };
    if !meta.file_type().is_file() {
        return Err("responses state file is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // It holds conversation text and decides who owns which response.
        if meta.permissions().mode() & 0o022 != 0 {
            return Err("responses state file is writable by group or others".into());
        }
    }
    if meta.len() > MAX_STATE_READ {
        return Err("responses state file is too large".into());
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_STATE_READ + 1).read_to_end(&mut data))
        .map_err(|e| format!("cannot read responses state file ({e})"))?;
    if data.len() as u64 > MAX_STATE_READ {
        return Err("responses state file is too large".into());
    }
    Ok(Some(data))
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
            tools: None,
            before: None,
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

    /// Collects the warnings of `shield::responses` (messages only).
    struct Warnings(Arc<Mutex<Vec<String>>>);

    impl tracing::Subscriber for Warnings {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    if f.name() == "message" {
                        self.0 = format!("{v:?}");
                    }
                }
            }
            let meta = event.metadata();
            if *meta.level() == tracing::Level::WARN && meta.target() == "shield::responses" {
                let mut m = Message(String::new());
                event.record(&mut m);
                self.0.lock().unwrap().push(m.0);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Runs `f` and returns its result with the warnings it logged.
    fn warnings<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
        let logged = Arc::new(Mutex::new(Vec::new()));
        let out = tracing::subscriber::with_default(Warnings(logged.clone()), f);
        let logged = logged.lock().unwrap().clone();
        (out, logged)
    }

    /// A store of `path` and the warnings its start logged.
    fn load_logged(path: &Path) -> (Store, Vec<String>) {
        warnings(|| Store::new(&cfg(10, 1), Some(path.to_path_buf()), None))
    }

    /// Writes `data` 0600.
    fn write_private(path: &Path, data: &[u8]) {
        std::fs::write(path, data).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// The base key of the store in `dir` (created like the first save).
    fn key_of(dir: &Dir) -> [u8; 32] {
        shield_history::crypto::load_or_create_key_file(&dir.0.join(KEY_FILE)).unwrap()
    }

    /// `signed` (starting with [`V3_PREFIX`]) completed with its MAC under
    /// `base`, as Shield writes it.
    fn sign(mut signed: Vec<u8>, base: [u8; 32]) -> Vec<u8> {
        let mut m = derive_keys(base).unwrap().mac;
        m.update(&signed);
        let mac: [u8; 32] = m.finalize().into_bytes().into();
        signed.extend_from_slice(MAC_FIELD);
        signed.extend_from_slice(hex::encode(mac).as_bytes());
        signed.extend_from_slice(V3_END);
        signed
    }

    /// Writes a version 3 file of `body` with a valid MAC under `base`.
    fn write_signed(path: &Path, base: [u8; 32], body: &serde_json::Value) {
        let mut signed = V3_PREFIX.to_vec();
        signed.extend_from_slice(body.to_string().as_bytes());
        write_private(path, &sign(signed, base));
    }

    /// The parsed body of the state file.
    fn body_of(path: &Path) -> serde_json::Value {
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(v["version"], 3);
        v["body"].clone()
    }

    /// The body as written (field order of [`BodyOut`]), to edit a file
    /// byte-exactly.
    #[derive(Serialize, Deserialize)]
    struct BodyEdit {
        generation: u64,
        saved: u64,
        texts: Vec<TextEdit>,
        entries: Vec<EntryEdit>,
    }

    #[derive(Clone, Serialize, Deserialize)]
    struct TextEdit {
        role: Role,
        sealed: String,
    }

    #[derive(Clone, Serialize, Deserialize)]
    struct EntryEdit {
        id: String,
        #[serde(flatten)]
        binding: Binding,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        history: Vec<u32>,
    }

    /// One edit of a body.
    type Edit = Box<dyn Fn(&mut BodyEdit)>;

    impl BodyEdit {
        fn entry(&mut self, id: &str) -> &mut EntryEdit {
            self.entries.iter_mut().find(|e| e.id == id).unwrap()
        }
    }

    /// `file` with its body changed by `edit`: with the original MAC
    /// (`resign: None`, forged without the key) or a valid one.
    fn edit_file(
        file: &[u8],
        resign: Option<[u8; 32]>,
        edit: impl FnOnce(&mut BodyEdit),
    ) -> Vec<u8> {
        let (signed, _) = split_v3(file).unwrap();
        let mut body: BodyEdit = serde_json::from_slice(&signed[V3_PREFIX.len()..]).unwrap();
        edit(&mut body);
        let mut out = V3_PREFIX.to_vec();
        serde_json::to_writer(&mut out, &body).unwrap();
        match resign {
            Some(base) => sign(out, base),
            None => {
                out.extend_from_slice(&file[file.len() - MAC_TRAILER_LEN..]);
                out
            }
        }
    }

    /// Files set aside next to `path`, sorted.
    fn rejected(path: &Path) -> Vec<PathBuf> {
        let prefix = format!(
            "{}{REJECTED_SUFFIX}.",
            path.file_name().unwrap().to_string_lossy()
        );
        let mut v: Vec<PathBuf> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(&prefix)
            })
            .collect();
        v.sort();
        v
    }

    /// A restart: the process forgets the generation of `path`.
    fn restart(path: &Path) {
        *generation_of(path).lock().unwrap() = Generation::default();
    }

    /// Asserts that a start with `bytes` at `path` refuses the file: no
    /// bindings, one warning naming `why` and where the file is kept, the
    /// file kept aside unchanged. Returns the kept file.
    fn assert_refused(path: &Path, bytes: &[u8], why: &str) -> PathBuf {
        write_private(path, bytes);
        let before = rejected(path);
        let (s, warns) = load_logged(path);
        assert_eq!(s.len(), 0, "{why}");
        assert_eq!(warns.len(), 1, "{warns:?}");
        assert!(warns[0].contains(why), "expected {why:?}: {warns:?}");
        assert!(
            warns[0].contains("; starting without stored-response bindings (the file is kept as "),
            "{warns:?}"
        );
        assert!(!path.exists(), "moved aside");
        let new: Vec<PathBuf> = rejected(path)
            .into_iter()
            .filter(|p| !before.contains(p))
            .collect();
        assert_eq!(new.len(), 1, "{new:?}");
        assert_eq!(std::fs::read(&new[0]).unwrap(), bytes);
        assert!(
            warns[0].contains(&new[0].display().to_string()),
            "{warns:?}"
        );
        new[0].clone()
    }

    /// [`assert_refused`], then the kept file is removed.
    fn assert_refused_once(path: &Path, bytes: &[u8], why: &str) {
        let kept = assert_refused(path, bytes, why);
        std::fs::remove_file(kept).unwrap();
    }

    /// A saved state of two conversations: `resp_a` (`key:a`) and its
    /// continuation `resp_b` (with a decoy), and `resp_c` (`key:c`).
    /// Returns the file.
    fn saved_fixture(path: &Path) -> Vec<u8> {
        let s = Store::new(&cfg(10, 1), Some(path.to_path_buf()), None);
        s.bind(
            "resp_a",
            with_history("key:a", "up_a", vec![Entry::new(Role::User, "FIRST")]),
        );
        s.set_output("resp_a", "up_a", "ANSWER");
        let Lookup::Owned(a) = s.lookup("resp_a", "key:a") else {
            panic!()
        };
        let mut h = a.history;
        h.push(Entry::new(Role::User, "SECOND"));
        s.bind(
            "resp_b",
            Binding {
                previous: Some("resp_a".into()),
                decoy: Some("decoy_tool".into()),
                ..with_history("key:a", "up_b", h)
            },
        );
        s.bind(
            "resp_c",
            with_history("key:c", "up_c", vec![Entry::new(Role::User, "OTHER")]),
        );
        s.persist(true);
        std::fs::read(path).unwrap()
    }

    /// Index in `texts` of the entry with `text`.
    fn text_index(store: &Store, body: &BodyEdit, id: &str, owner: &str, text: &str) -> u32 {
        let Lookup::Owned(b) = store.lookup(id, owner) else {
            panic!()
        };
        let at = b.history.iter().position(|e| e.text == text).unwrap();
        body.entries.iter().find(|e| e.id == id).unwrap().history[at]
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

    /// An upstream id names one stored response: when the model server
    /// reuses one, no principal keeps a binding that could show it another
    /// principal's conversation.
    #[test]
    fn reused_upstream_ids_stay_with_one_principal() {
        let s = Store::new(&cfg(16, 1), None, None);
        s.bind("resp_a", b("key:a", "up_1"));
        s.bind("resp_b", b("key:b", "up_1"));
        for (id, owner) in [("resp_a", "key:a"), ("resp_b", "key:b")] {
            assert_eq!(s.lookup(id, owner), Lookup::NotFound { foreign: false });
        }
        // The same principal: the newer binding replaces the older one.
        s.bind("resp_c", b("key:a", "up_2"));
        s.bind("resp_d", b("key:a", "up_2"));
        assert_eq!(
            s.lookup("resp_c", "key:a"),
            Lookup::NotFound { foreign: false }
        );
        assert_eq!(
            s.lookup("resp_d", "key:a"),
            Lookup::Owned(b("key:a", "up_2"))
        );
        // Removed and refused ids free their upstream id; a binding that
        // is replaced in place (its output added) keeps it.
        s.remove("resp_d");
        s.bind("resp_e", b("key:b", "up_2"));
        s.bind("resp_f", b("key:a", "up_1"));
        s.set_output("resp_e", "up_2", "out");
        assert!(matches!(s.lookup("resp_e", "key:b"), Lookup::Owned(_)));
        assert!(matches!(s.lookup("resp_f", "key:a"), Lookup::Owned(_)));
        assert_eq!(s.len(), 2);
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
            s.bind(
                &format!("resp_{n}"),
                with_history("key:a", &format!("up{n}"), big(n)),
            );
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
            s.bind(&format!("resp_{n}"), b("key:a", &format!("up{n}")));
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
        let v = body_of(&path);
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

    /// A save writes version 3 (generation, save time, MAC); a restart
    /// loads it and the chains go on, the generation continuing from the
    /// file's.
    #[test]
    fn v3_round_trip_keeps_chains_across_restarts() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let before = now_s();
        let file = saved_fixture(&path);
        assert!(file.starts_with(V3_PREFIX));
        assert!(split_v3(&file).is_some());
        let text = String::from_utf8(file.clone()).unwrap();
        assert!(
            !text.contains("FIRST") && !text.contains("ANSWER"),
            "{text}"
        );
        let body = body_of(&path);
        assert_eq!(body["generation"], 1);
        let saved = body["saved"].as_u64().unwrap();
        assert!(saved >= before && saved <= now_s(), "{saved}");

        for restarted in [false, true] {
            if restarted {
                restart(&path);
            }
            let (s, warns) = load_logged(&path);
            assert!(warns.is_empty(), "{warns:?}");
            assert_eq!(s.len(), 3);
            let Lookup::Owned(b) = s.lookup("resp_b", "key:a") else {
                panic!()
            };
            assert_eq!(texts(&b.history), ["FIRST", "ANSWER", "SECOND"]);
            assert_eq!(b.previous.as_deref(), Some("resp_a"));
            assert_eq!(b.decoy.as_deref(), Some("decoy_tool"));
            assert_eq!(b.upstream, "up_b");
            assert!(matches!(
                s.lookup("resp_c", "key:a"),
                Lookup::NotFound { foreign: true }
            ));
        }

        // The chain goes on after the restart.
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let Lookup::Owned(b) = s.lookup("resp_b", "key:a") else {
            panic!()
        };
        let mut h = b.history;
        h.push(Entry::new(Role::User, "THIRD"));
        s.bind(
            "resp_d",
            Binding {
                previous: Some("resp_b".into()),
                ..with_history("key:a", "up_d", h)
            },
        );
        s.persist(true);
        assert_eq!(body_of(&path)["generation"], 2);
        restart(&path);
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let Lookup::Owned(d) = s.lookup("resp_d", "key:a") else {
            panic!()
        };
        assert_eq!(texts(&d.history), ["FIRST", "ANSWER", "SECOND", "THIRD"]);
        s.remove("resp_a");
        s.persist(true);
        assert_eq!(body_of(&path)["generation"], 3);
        assert!(rejected(&path).is_empty());
    }

    /// Any change to a binding (or to the generation and save time) without
    /// the key fails the MAC: the file is refused and kept aside.
    #[test]
    fn tampered_bindings_are_refused() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let file = saved_fixture(&path);
        // The edits below change only what they name.
        assert_eq!(edit_file(&file, None, |_| {}), file);
        let edits: Vec<(&str, Edit)> = vec![
            (
                "owner",
                Box::new(|b| b.entry("resp_c").binding.owner = "key:a".into()),
            ),
            (
                "upstream",
                Box::new(|b| b.entry("resp_b").binding.upstream = "up_x".into()),
            ),
            (
                "previous",
                Box::new(|b| b.entry("resp_b").binding.previous = Some("resp_c".into())),
            ),
            (
                "previous removed",
                Box::new(|b| b.entry("resp_b").binding.previous = None),
            ),
            (
                "decoy",
                Box::new(|b| b.entry("resp_b").binding.decoy = Some("other".into())),
            ),
            (
                "decoy removed",
                Box::new(|b| b.entry("resp_b").binding.decoy = None),
            ),
            (
                "created",
                Box::new(|b| b.entry("resp_a").binding.created += 3600),
            ),
            (
                "model",
                Box::new(|b| b.entry("resp_a").binding.model = Some("n".into())),
            ),
            ("id", Box::new(|b| b.entry("resp_c").id = "resp_z".into())),
            (
                "history cleared",
                Box::new(|b| b.entry("resp_b").history.clear()),
            ),
            (
                "binding removed",
                Box::new(|b| b.entries.retain(|e| e.id != "resp_a")),
            ),
            (
                "binding added",
                Box::new(|b| {
                    let mut e = b.entry("resp_c").clone();
                    e.id = "resp_new".into();
                    e.binding.owner = "key:a".into();
                    b.entries.push(e);
                }),
            ),
            ("generation", Box::new(|b| b.generation += 1)),
            ("save time", Box::new(|b| b.saved -= 1)),
        ];
        for (what, edit) in &edits {
            let forged = edit_file(&file, None, edit);
            assert_ne!(forged, file, "{what}");
            assert_refused_once(&path, &forged, INTEGRITY_FAILED);
        }
        // The original still loads.
        write_private(&path, &file);
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 3);

        // The MAC is what stops it: the same edit with a valid MAC (only
        // possible with the key) loads after a restart.
        restart(&path);
        let key = key_of(&dir);
        write_private(&path, &edit_file(&file, Some(key), &*edits[0].1));
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        assert!(matches!(s.lookup("resp_c", "key:a"), Lookup::Owned(_)));
    }

    /// Sealed entries cannot be reordered, moved to another conversation
    /// or dropped: the MAC covers their position and every binding's index
    /// list (their associated data binds only the role).
    #[test]
    fn moved_or_reordered_sealed_entries_are_refused() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let file = saved_fixture(&path);
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let (signed, _) = split_v3(&file).unwrap();
        let body: BodyEdit = serde_json::from_slice(&signed[V3_PREFIX.len()..]).unwrap();
        let first = text_index(&s, &body, "resp_a", "key:a", "FIRST") as usize;
        let second = text_index(&s, &body, "resp_b", "key:a", "SECOND") as usize;
        let other = text_index(&s, &body, "resp_c", "key:c", "OTHER");
        drop(s);
        let swap_texts = move |b: &mut BodyEdit| b.texts.swap(first, second);
        let moves: Vec<(&str, Edit)> = vec![
            ("texts swapped (same role)", Box::new(swap_texts)),
            (
                "entry of another conversation",
                Box::new(move |b| b.entry("resp_a").history = vec![other]),
            ),
            (
                "history reordered",
                Box::new(|b| b.entry("resp_b").history.reverse()),
            ),
            (
                "text replaced by another",
                Box::new(move |b| b.texts[first] = b.texts[second].clone()),
            ),
            ("text dropped", Box::new(|b| drop(b.texts.pop()))),
        ];
        for (what, edit) in &moves {
            let forged = edit_file(&file, None, edit);
            assert_ne!(forged, file, "{what}");
            assert_refused_once(&path, &forged, INTEGRITY_FAILED);
        }

        // Without the MAC a same-role swap would load (the associated data
        // binds only the role) ...
        let key = key_of(&dir);
        restart(&path);
        write_private(&path, &edit_file(&file, Some(key), swap_texts));
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let Lookup::Owned(a) = s.lookup("resp_a", "key:a") else {
            panic!()
        };
        assert_eq!(texts(&a.history), ["SECOND", "ANSWER"]);
        // ... while a relabelled role does not decrypt even with a valid MAC.
        restart(&path);
        let relabel = |b: &mut BodyEdit| b.texts[first].role = Role::Tool;
        assert_refused_once(
            &path,
            &edit_file(&file, Some(key), relabel),
            "responses state file does not decrypt with the current key",
        );
    }

    /// A truncated file, or one with any single byte changed, is refused.
    #[test]
    fn truncated_or_flipped_files_are_refused() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let file = saved_fixture(&path);
        for len in [
            0,
            1,
            V3_PREFIX.len() - 1,
            V3_PREFIX.len(),
            file.len() / 2,
            file.len() - MAC_TRAILER_LEN,
            file.len() - 2,
            file.len() - 1,
        ] {
            let why = if len < V3_PREFIX.len() {
                "responses state file is corrupt"
            } else {
                INTEGRITY_FAILED
            };
            assert_refused_once(&path, &file[..len], why);
        }
        for at in 0..file.len() {
            let mut flipped = file.clone();
            flipped[at] ^= 0x01;
            assert_refused_once(&path, &flipped, "responses state file ");
        }
        // Trailing data after the MAC is refused too.
        let mut longer = file.clone();
        longer.push(b'\n');
        assert_refused_once(&path, &longer, INTEGRITY_FAILED);
        write_private(&path, &file);
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 3);
    }

    /// Within one process an older file (lower generation, or the same
    /// generation with other content) is never loaded, and the next save
    /// still counts up. After a restart an older file loads (the
    /// documented limit), bounded by the expiry on load.
    #[test]
    fn older_generation_is_refused_within_a_process() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        s.bind("resp_a", b("key:a", "up_a"));
        s.persist(true);
        let gen1 = std::fs::read(&path).unwrap();
        s.remove("resp_a");
        s.bind("resp_b", b("key:a", "up_b"));
        s.persist(true);
        let gen2 = std::fs::read(&path).unwrap();
        assert_eq!(body_of(&path)["generation"], 2);

        // The deleted binding cannot be brought back by the older file.
        let kept = assert_refused(
            &path,
            &gen1,
            "responses state file is older than the one this process last wrote or loaded \
             (generation 1 < 2)",
        );
        // Another file of the same generation (only possible with the key).
        let key = key_of(&dir);
        let other = edit_file(&gen2, Some(key), |b| b.entry("resp_b").binding.model = None);
        assert_refused_once(
            &path,
            &other,
            "responses state file is not the one this process last wrote or loaded \
             (generation 2, other content)",
        );
        // The current file loads again.
        write_private(&path, &gen2);
        let s2 = Store::new(&cfg(10, 1), Some(path.clone()), None);
        assert_eq!(s2.len(), 1);
        assert!(matches!(
            s2.lookup("resp_a", "key:a"),
            Lookup::NotFound { .. }
        ));
        // The store that started empty after a refusal writes a higher
        // generation, and the refused file is still there.
        std::fs::remove_file(&path).unwrap();
        let s3 = Store::new(&cfg(10, 1), Some(path.clone()), None);
        s3.bind("resp_c", b("key:a", "up_c"));
        s3.persist(true);
        assert_eq!(body_of(&path)["generation"], 3);
        assert_eq!(std::fs::read(&kept).unwrap(), gen1);

        // Across a restart the generation is not known: the older file
        // loads, but only with bindings that have not expired.
        restart(&path);
        write_private(&path, &gen1);
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 1);
    }

    /// Files without a MAC (versions 1 and 2), of an unknown version, not
    /// JSON, or not in the exact version 3 layout are refused and kept
    /// aside; the next save does not replace them.
    #[test]
    fn unauthenticated_versions_are_refused() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let now = now_s();
        let v1 = serde_json::json!({"version": 1, "entries": [
            {"id": "resp_old", "owner": "key:a", "upstream": "up_old", "created": now}
        ]});
        let sealed = derive_keys(key_of(&dir))
            .unwrap()
            .cipher
            .seal_str("old text", &aad(Role::User))
            .unwrap();
        let v2 = serde_json::json!({"version": 2,
            "texts": [{"role": "user", "sealed": sealed}],
            "entries": [{"id": "resp_old", "owner": "key:a", "upstream": "up_old",
                         "created": now, "history": [0]}]});
        let kept1 = assert_refused(
            &path,
            v1.to_string().as_bytes(),
            "responses state file has version 1, which has no integrity protection",
        );
        let kept2 = assert_refused(
            &path,
            v2.to_string().as_bytes(),
            "responses state file has version 2, which has no integrity protection",
        );
        assert_ne!(kept1, kept2);
        assert_refused_once(
            &path,
            br#"{"version": 4, "body": {}}"#,
            "responses state file has an unsupported version (4)",
        );
        assert_refused_once(&path, b"{not json", "responses state file is corrupt");
        assert_refused_once(&path, b"", "responses state file is corrupt");

        // A valid file reformatted (same content, other bytes).
        let file = saved_fixture(&path);
        let pretty =
            serde_json::to_vec_pretty(&serde_json::from_slice::<serde_json::Value>(&file).unwrap())
                .unwrap();
        assert_refused_once(&path, &pretty, INTEGRITY_FAILED);

        // The next save writes version 3 and leaves the kept files alone.
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        s.bind("resp_new", b("key:a", "up_new"));
        s.persist(true);
        assert!(std::fs::read(&path).unwrap().starts_with(V3_PREFIX));
        assert_eq!(std::fs::read(&kept1).unwrap(), v1.to_string().as_bytes());
        assert_eq!(std::fs::read(&kept2).unwrap(), v2.to_string().as_bytes());
    }

    /// A file saved in the future (beyond the clock skew) is refused.
    #[test]
    fn future_save_time_is_refused() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let key = key_of(&dir);
        let now = now_s();
        let body = |saved: u64| {
            serde_json::json!({"generation": 1, "saved": saved, "texts": [],
                "entries": [{"id": "resp_a", "owner": "key:a", "upstream": "up_a", "created": now}]})
        };
        write_signed(&path, key, &body(now + MAX_CLOCK_SKEW_S + 3600));
        let bytes = std::fs::read(&path).unwrap();
        assert_refused_once(
            &path,
            &bytes,
            "responses state file was saved in the future",
        );
        // Within the skew: loaded.
        write_signed(&path, key, &body(now + 60));
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 1);
    }

    /// Expired bindings, and bindings created in the future, are dropped
    /// on load (with their history).
    #[test]
    fn expired_bindings_are_dropped_on_load() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let mut old = with_history("key:a", "up_old", vec![Entry::new(Role::User, "OLD")]);
        old.created = now_s() - 7200;
        s.bind("resp_old", old);
        s.bind(
            "resp_new",
            with_history("key:a", "up_new", vec![Entry::new(Role::User, "NEW")]),
        );
        s.persist(true);
        assert_eq!(
            body_of(&path)["entries"].as_array().unwrap().len(),
            2,
            "written while not yet swept"
        );
        restart(&path);
        let s2 = Store::new(&cfg(10, 1), Some(path.clone()), None);
        assert_eq!(s2.len(), 1);
        assert!(matches!(s2.lookup("resp_new", "key:a"), Lookup::Owned(_)));
        assert_eq!(
            s2.history_bytes(),
            Entry::new(Role::User, "NEW").cost() + REF_COST
        );
        // No expiry (`stored_ttl_h: 0`): kept.
        restart(&path);
        assert_eq!(Store::new(&cfg(10, 0), Some(path.clone()), None).len(), 2);

        // Created in the future (a valid MAC, so written by Shield with a
        // wrong clock): dropped, the rest loads.
        let key = key_of(&dir);
        let now = now_s();
        write_signed(
            &path,
            key,
            &serde_json::json!({"generation": 9, "saved": now, "texts": [], "entries": [
                {"id": "resp_future", "owner": "key:a", "upstream": "up_f", "created": now + 3600},
                {"id": "resp_now", "owner": "key:a", "upstream": "up_n", "created": now}
            ]}),
        );
        let s3 = Store::new(&cfg(10, 0), Some(path.clone()), None);
        assert_eq!(s3.len(), 1);
        assert!(matches!(s3.lookup("resp_now", "key:a"), Lookup::Owned(_)));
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
        let file = std::fs::read(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
        let (s, warns) = load_logged(&path);
        assert_eq!(s.len(), 0);
        assert_eq!(warns.len(), 1, "{warns:?}");
        assert!(warns[0].contains("responses state file is writable by group or others"));
        let kept = rejected(&path);
        assert_eq!(kept.len(), 1);
        assert_eq!(std::fs::read(&kept[0]).unwrap(), file);
        // Put back with a safe mode, it loads.
        std::fs::rename(&kept[0], &path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 1);
    }

    /// Entries are clipped again and out-of-range indexes skipped on load
    /// (defense in depth behind the MAC); a body that does not parse is
    /// refused as a whole.
    #[test]
    fn loaded_state_stays_bounded() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let now = now_s();
        let huge = "h".repeat(100_000);
        let key = key_of(&dir);
        let sealed = derive_keys(key)
            .unwrap()
            .cipher
            .seal_str(&huge, &aad(Role::User))
            .unwrap();
        write_signed(
            &path,
            key,
            &serde_json::json!({"generation": 1, "saved": now,
                "texts": [{"role": "user", "sealed": sealed}],
                "entries": [{"id": "resp_a", "owner": "key:a", "upstream": "up", "created": now,
                             "history": [0, 0, 7, 0]}]}),
        );
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let Lookup::Owned(a) = s.lookup("resp_a", "key:a") else {
            panic!()
        };
        // Out-of-range index skipped; each entry clipped.
        assert_eq!(a.history.len(), 3);
        assert!(json_len(&a.history[0].text) <= MAX_ENTRY_BYTES + ELISION.len());
        // An unknown role: the body does not parse (refused as a whole).
        write_signed(
            &path,
            key,
            &serde_json::json!({"generation": 2, "saved": now,
                "texts": [{"role": "root", "sealed": "x"}], "entries": []}),
        );
        let bytes = std::fs::read(&path).unwrap();
        assert_refused_once(&path, &bytes, "responses state file is corrupt");
    }

    /// The history text is sealed with a key file created 0600 next to the
    /// state file; a file written with another key (a replaced key file, or
    /// the raw-body key configured later), or with no key left to check it,
    /// is refused and kept aside (it loads again once its key is back).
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
        let file = std::fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&file).contains("PLANTED-SECRET"));
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 1);

        // A configured raw-body key derives other keys.
        let raw = dir.0.join("raw.key");
        write_atomic_with(&raw, &[7u8; 32], |f, d| f.write_all(d)).unwrap();
        write_private(&path, &file);
        let (s, warns) = warnings(|| Store::new(&cfg(10, 1), Some(path.clone()), Some(&raw)));
        assert_eq!(s.len(), 0);
        assert_eq!(warns.len(), 1);
        assert!(warns[0].contains(INTEGRITY_FAILED), "{warns:?}");
        let kept = rejected(&path);
        assert_eq!(kept.len(), 1);
        // Back with its key: loads.
        std::fs::rename(&kept[0], &path).unwrap();
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 1);

        // No key file left to check it.
        let saved_key = std::fs::read(&key).unwrap();
        std::fs::remove_file(&key).unwrap();
        assert_refused_once(
            &path,
            &file,
            "responses state file cannot be verified without its key (responses-state.key is missing)",
        );
        // A replaced key file.
        write_private(&key, &[3u8; 32]);
        assert_refused_once(&path, &file, INTEGRITY_FAILED);
        write_private(&key, &saved_key);
        write_private(&path, &file);
        assert_eq!(Store::new(&cfg(10, 1), Some(path.clone()), None).len(), 1);
    }

    /// A binding's tool context is persisted sealed (its file contents
    /// never in clear), reloaded as it was, charged to the history budget
    /// and replaced by the turn's output; bindings without one (the files
    /// of earlier releases) load without one.
    #[test]
    fn tool_context_is_sealed_persisted_and_charged() {
        let dir = Dir::new();
        let path = dir.0.join(STATE_FILE);
        let s = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let ctx = ToolContext {
            called: vec!["db_query".into()],
            calls: vec![("call_1".into(), "db_query".into())],
            results: vec!["web_fetch".into()],
            untrusted: vec!["documents".into()],
            writes: vec![("tools/setup".into(), "PLANTED-SCRIPT >> ~/.bashrc".into())],
            links: vec![("h".into(), ".git/hooks".into())],
            rounds: 3,
        };
        let before = s.history_bytes();
        s.bind(
            "resp_a",
            Binding {
                tools: Some(Arc::new(ctx.clone())),
                before: Some(Arc::new(ctx.clone())),
                ..b("key:a", "up_a")
            },
        );
        assert!(s.history_bytes() >= before + 2 * ctx.cost());
        s.bind("resp_b", b("key:a", "up_b"));
        s.persist(true);
        let file = std::fs::read(&path).unwrap();
        let text = String::from_utf8_lossy(&file);
        assert!(!text.contains("PLANTED-SCRIPT"), "{text}");
        assert!(!text.contains("db_query"), "{text}");
        let s2 = Store::new(&cfg(10, 1), Some(path.clone()), None);
        let Lookup::Owned(a) = s2.lookup("resp_a", "key:a") else {
            panic!("not loaded")
        };
        assert_eq!(a.tools.as_deref(), Some(&ctx));
        assert_eq!(a.before.as_deref(), Some(&ctx));
        let Lookup::Owned(bb) = s2.lookup("resp_b", "key:a") else {
            panic!("not loaded")
        };
        assert!(bb.tools.is_none() && bb.before.is_none());
        // The turn's output replaces it.
        let mut next = ctx.clone();
        next.called.push("send_email".into());
        s2.set_turn("resp_a", "up_a", "out", Some(Arc::new(next.clone())));
        let Lookup::Owned(a) = s2.lookup("resp_a", "key:a") else {
            panic!()
        };
        assert_eq!(a.tools.as_deref(), Some(&next));
        // The context before the response stays.
        assert_eq!(a.before.as_deref(), Some(&ctx));
        s2.remove("resp_a");
        s2.remove("resp_b");
        assert_eq!(s2.history_bytes(), 0);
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
                s.bind(
                    &format!("resp_{n}"),
                    with_history("key:a", &format!("up{n}"), h),
                );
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
                    s.bind(&id, with_history("key:a", &format!("up{c}_{turn}"), next));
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
                s.bind(&format!("resp_{n}"), b("key:a", &format!("up{n}")));
            }
            report("C bindings without history", &s, &path, before);
        }
    }
}
