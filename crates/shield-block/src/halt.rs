//! Kill switch state: the halts of the service and of principals.
//!
//! A halt stops the whole service (`global`) or one principal (`key:`,
//! `user:`, `ip:`), in one of two scopes ([`HaltScope`]): `all` refuses
//! every API request, `agents` only agent traffic. [`HaltBoard`] holds
//! them and answers [`HaltSwitch::check`] for the proxy and the egress
//! guard.
//!
//! # Why a halt is not a block
//!
//! A principal halt with scope `all` refuses what a manual block refuses,
//! but it is kept apart from the block list on purpose:
//!
//! - it is enforced in every mode: the block list answers nothing in
//!   `auto_block.mode: shadow`, a kill switch must still stop traffic;
//! - releasing it changes nothing else: releasing a block also forgives
//!   strikes, escalation and the risk score (release hooks), a resume must
//!   not wipe that evidence;
//! - one record per target moves between `agents` and `all` in one change;
//! - it fails closed: the block list lives in the history database, which
//!   degrades to memory when the database is unusable, while an
//!   unreadable halt record keeps the service halted ([`HaltBoard::restore`]);
//! - the client is told it is halted, not that it attacked.
//!
//! What it shares with blocks: target names and their parsing, IPv6
//! addresses aggregated to the same prefix ([`crate::aggregate_ip`]), the
//! cluster link, and the admin API, audit and event conventions.
//!
//! # Reading
//!
//! [`HaltBoard::check`] is lock-free: one atomic load when nothing is
//! halted, else one `ArcSwap` load and at most three hash lookups in a
//! view rebuilt on every change (plus the `halt.agent_principals` list,
//! [`HaltBoard::with_agent_principals`], when it is set). Expired halts stop applying at their
//! expiry; [`HaltBoard::expire`] (called every second by the binary)
//! removes them and reports the release.
//!
//! # Persistence
//!
//! With [`HaltBoard::with_store`] every change is written to a sealed file
//! ([`shield_history::sealed`]) next to the history database, before the
//! change is reported. With [`HaltBoard::with_database_store`] (a
//! PostgreSQL history, which has no state files' directory) the sealed
//! record is kept in the history database only: the board seals it, the
//! binary writes it there ([`HaltBoard::sealed_copy`]) and hands it back at
//! startup ([`Anchor`]); a database that cannot be read at startup is a
//! record that cannot be read. [`HaltBoard::restore`] reads it at startup. A file
//! that cannot be read or verified engages a fail-safe halt (`global`,
//! `all`, origin `failsafe`) on this instance; the file is kept as
//! `<file>.rejected.<time>` and replaced by one that records the
//! fail-safe, so a restart stays halted. Only a release of `global` lifts
//! it. A record that the configured key does not verify but an earlier
//! key does ([`HaltBoard::with_previous_key`], the key used before
//! `history.raw_encryption_key_file` was set) is restored and sealed again
//! with the configured key.
//!
//! # Rollback of the record
//!
//! The record carries a generation, one more with every change of the
//! halts. The binary keeps the latest sealed record and the generation
//! of every change outside the file, in the history database
//! ([`shield_history::halt_anchor`]), and hands them to
//! [`HaltBoard::restore_anchored`] at startup ([`Anchor`]). A record that
//! is missing or older than that copy is not trusted: the halts are
//! restored from the copy ([`RestoreOutcome::Recovered`]). When the copy
//! cannot be used either (it does not verify, or the audit trail names a
//! newer generation than any record at hand), the fail-safe halt is
//! engaged on top of what the newest record holds. Without the database
//! (history in memory or unavailable at the start) nothing is compared.
//!
//! The binary also writes a checkpoint row to the audit trail at every
//! start and every few hours, naming the generation of the copy and its
//! digest ([`shield_history::halt_anchor::record_digest`]): the newest
//! halt row always names the latest generation, so an older copy put back
//! is refused also after the rows of the changes are past retention, and
//! a copy replaced at the generation a checkpoint names does not verify.
//!
//! An operator's change (an engage of origin [`HaltOrigin::Manual`] or a
//! release) waits, at most [`COPY_WAIT`], until the binary confirms the
//! copy of its generation is written ([`HaltBoard::attach_copy_writer`]):
//! a rollback of the file to a generation before it is then detected
//! even after a crash. When the copy is not confirmed in time (or its
//! writes fail) the change is in effect and its result says so
//! ([`Persistence::CopyPending`]). Automatic changes do not wait; the
//! binary writes the copy on a graceful shutdown.
//!
//! The record also keeps the audit records of halt changes that could not
//! be written to the audit trail yet ([`HaltBoard::set_pending_audit`]),
//! so they survive a restart until the trail takes them.
//!
//! # Replication
//!
//! Halts and releases are versioned like blocks: a halt carries the time
//! it was engaged (`since_ms`), made newer than every release of its
//! target known when it was engaged, and a release leaves a tombstone
//! (target, time) for [`TOMBSTONE_RETENTION`]. [`HaltBoard::merge_remote`]
//! takes a peer's halts and tombstones: per target the newest version
//! wins, so every instance converges whatever the order. The fail-safe
//! halt is local and never replicated.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use shield_config::AgentPrincipal;
use shield_core::datetime::{self, UtcDateTime};
use shield_core::{
    AutoHalt, HaltHit, HaltObserver, HaltScope, HaltSubject, HaltSwitch, HaltTarget, Principal,
    Source,
};
use shield_history::sealed::{self, SealKey};

use crate::{aggregate_ip, AutoBlock, DEFAULT_IPV6_PREFIX};

/// File name of the halt record, next to the history database.
pub const HALT_FILE: &str = "halt-state.json";
/// Label the halt record's key is derived under.
const SEAL_LABEL: &str = "halt-state";
/// Principal halts kept at most (the global halt always fits). When that
/// many are in effect, an operator's halt (here or from a peer) releases
/// the oldest automatic one to make room; an automatic halt is refused
/// (here) or not taken (from a peer), counted and logged.
pub const MAX_HALTS: usize = 10_000;
/// Who releases an automatic halt to make room for an operator's.
pub const EVICTION_ACTOR: &str = "shield";
/// Between two warnings about a full halt table.
const FULL_WARNING_INTERVAL_MS: u64 = 60_000;
/// Release tombstones kept at most.
const MAX_TOMBSTONES: usize = 20_000;
/// Longest id of a `key:` or `user:` target, in characters (the proxy
/// names no client with a longer one); control characters are refused.
pub const MAX_TARGET_CHARS: usize = 128;
/// Largest halt in the record (its JSON form, bytes): a longer note,
/// actor or node name is refused.
const MAX_RECORD_BYTES: usize = 4096;
/// Largest release tombstone in the record (JSON, bytes): a target of
/// [`MAX_TARGET_CHARS`] characters of four bytes and the time.
const MAX_TOMBSTONE_BYTES: usize = 640;
/// Largest halt record read: every halt and tombstone at its largest, so
/// a record the board wrote is never too large to read back. A write
/// that would exceed it is refused (and retried) instead.
const MAX_FILE_BYTES: u64 = ((MAX_HALTS + 2) * (MAX_RECORD_BYTES + 1)
    + MAX_TOMBSTONES * (MAX_TOMBSTONE_BYTES + 1)
    + MAX_PENDING_AUDIT * (MAX_AUDIT_BYTES + 1)
    + 64 * 1024) as u64;
/// Bytes of a halt's JSON besides its strings (keys, scope, times, origin).
const RECORD_FIXED_BYTES: usize = 160;
/// How long releases are remembered against older versions from peers.
pub const TOMBSTONE_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);
/// Longest note kept with a halt (characters).
pub const MAX_NOTE_CHARS: usize = 500;
/// Audit records of halt changes kept in the record at most while the
/// audit trail cannot be written ([`HaltBoard::set_pending_audit`]).
pub const MAX_PENDING_AUDIT: usize = 1000;
/// Largest audit record kept in the record (its JSON form, bytes); a
/// larger one stays in memory only.
const MAX_AUDIT_BYTES: usize = 8192;
/// After a failed write, how long until the binary's periodic call
/// ([`HaltBoard::expire`]) tries again.
const PERSIST_RETRY: Duration = Duration::from_secs(30);
/// Longest wait of an operator's change for the copy of the record in the
/// history database ([`HaltBoard::attach_copy_writer`]).
pub const COPY_WAIT: Duration = Duration::from_secs(5);

/// Who engaged a halt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaltOrigin {
    /// An operator (CLI, admin API, console).
    Manual,
    /// The circuit breaker (`halt.auto`).
    Auto,
    /// The halt record could not be read or verified at startup: this
    /// instance stays halted until an operator releases `global`.
    Failsafe,
}

impl HaltOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
            Self::Failsafe => "failsafe",
        }
    }
}

/// One halt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltRecord {
    pub target: HaltTarget,
    pub scope: HaltScope,
    /// Version: when it was engaged (Unix milliseconds), newer than every
    /// release of the target known then.
    pub since_ms: i64,
    /// When it ends by itself (Unix milliseconds); none = until released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<i64>,
    pub origin: HaltOrigin,
    /// The admin id, `auto` (circuit breaker) or `shield` (fail-safe).
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The instance it was engaged on (`cluster.node`), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

impl HaltRecord {
    fn live(&self, now_ms: i64) -> bool {
        self.until_ms.is_none_or(|u| u > now_ms)
    }

    /// Engaged time as a date.
    pub fn since(&self) -> Option<UtcDateTime> {
        datetime::from_unix_millis(self.since_ms)
    }

    /// Expiry as a date.
    pub fn until(&self) -> Option<UtcDateTime> {
        self.until_ms.and_then(datetime::from_unix_millis)
    }

    /// Deterministic order of two versions of one target (equal times on
    /// two instances): the stricter, then the longer, then by actor.
    fn wins_over(&self, other: &HaltRecord) -> bool {
        let key = |r: &HaltRecord| {
            (
                r.since_ms,
                r.scope,
                r.until_ms.is_none(),
                r.until_ms.unwrap_or(i64::MAX),
                r.actor.clone(),
            )
        };
        key(self) > key(other)
    }
}

/// A release remembered against older versions from peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltTombstone {
    pub target: HaltTarget,
    pub at_ms: i64,
}

/// What instances exchange: every halt (but the fail-safe one) and every
/// tombstone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltSnapshot {
    #[serde(default)]
    pub halts: Vec<HaltRecord>,
    #[serde(default)]
    pub tombstones: Vec<HaltTombstone>,
}

/// The persisted record.
#[derive(Debug, Default, Serialize, Deserialize)]
struct FileBody {
    /// One more with every change of the halts (0: written by a release
    /// without it).
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    halts: Vec<HaltRecord>,
    #[serde(default)]
    tombstones: Vec<HaltTombstone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failsafe: Option<HaltRecord>,
    /// Audit records not written to the audit trail yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_audit: Vec<HaltAudit>,
}

/// The audit record of one halt change, kept until the audit trail takes
/// it ([`HaltBoard::set_pending_audit`]). Its content is the binary's;
/// the board only keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltAudit {
    /// Unique: the audit row's id, so a record written twice (a crash
    /// after it was written, before it was forgotten) is stored once.
    pub id: String,
    /// When the change was made (Unix milliseconds).
    pub ts_ms: i64,
    /// Who made it.
    pub actor: String,
    pub endpoint: String,
    pub detail: String,
}

impl HaltAudit {
    /// A new record with a fresh id.
    pub fn new(ts_ms: i64, actor: String, endpoint: String, detail: String) -> Self {
        Self {
            id: uuid::Uuid::now_v7().to_string(),
            ts_ms,
            actor,
            endpoint,
            detail,
        }
    }

    /// The most bytes it takes in the record.
    fn len(&self) -> usize {
        RECORD_FIXED_BYTES
            + json_len(&self.id)
            + json_len(&self.actor)
            + json_len(&self.endpoint)
            + json_len(&self.detail)
    }
}

/// What the history database holds of the record, compared with it at
/// startup ([`HaltBoard::restore_anchored`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Anchor {
    /// Nothing to compare with (the history database is in memory, or
    /// could not be opened): a record that was deleted or replaced by an
    /// older copy cannot be told from a first start.
    #[default]
    Unavailable,
    /// The database is open.
    Known {
        /// The latest sealed record stored there (the file's bytes).
        record: Option<Vec<u8>>,
        /// The highest record generation its audit trail names (0: none).
        audit_generation: u64,
        /// The digest of the copy a checkpoint row names for that
        /// generation ([`shield_history::halt_anchor::record_digest`]),
        /// when the newest such row is a checkpoint: a copy of that
        /// generation with another digest is refused.
        audit_digest: Option<String>,
    },
}

/// A request to engage a halt.
#[derive(Debug, Clone)]
pub struct Engage {
    pub target: HaltTarget,
    pub scope: HaltScope,
    /// None: until released.
    pub until: Option<UtcDateTime>,
    pub origin: HaltOrigin,
    pub actor: String,
    pub note: Option<String>,
}

/// Why a halt was not engaged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaltError {
    InPast,
    TooMany,
    NoteTooLong,
    /// The id of a `key:` or `user:` target is longer than
    /// [`MAX_TARGET_CHARS`] characters or holds control characters.
    InvalidTarget,
    /// The halt is larger than a halt record keeps (its note, actor and
    /// target together).
    TooLarge,
    Failsafe,
    /// [`HaltBoard::engage_unless_weaker`]: the halt would cover less than
    /// the one in effect (a narrower scope or an earlier end).
    Weaker,
}

impl std::fmt::Display for HaltError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InPast => f.write_str("the halt would end in the past"),
            Self::TooMany => write!(
                f,
                "too many halts (at most {MAX_HALTS} principals): release halts that are no \
                 longer needed"
            ),
            Self::NoteTooLong => write!(f, "the note is longer than {MAX_NOTE_CHARS} characters"),
            Self::InvalidTarget => write!(
                f,
                "the target's id is longer than {MAX_TARGET_CHARS} characters or holds control \
                 characters"
            ),
            Self::TooLarge => write!(
                f,
                "the halt is larger than {MAX_RECORD_BYTES} bytes (note, actor and target together)"
            ),
            Self::Failsafe => f.write_str("a fail-safe halt is engaged only by Shield itself"),
            Self::Weaker => f.write_str(
                "the halt would cover less than the one in effect (a narrower scope or an \
                 earlier end)",
            ),
        }
    }
}

/// Whether `t` can be kept: the id of a `key:` or `user:` target has at
/// most [`MAX_TARGET_CHARS`] characters and no control characters.
fn target_ok(t: &HaltTarget) -> bool {
    match t {
        HaltTarget::Principal(Principal::Key(id) | Principal::User(id)) => {
            id.chars().count() <= MAX_TARGET_CHARS && !id.chars().any(char::is_control)
        }
        _ => true,
    }
}

/// The most bytes `s` takes as a JSON string (quotes and escapes).
fn json_len(s: &str) -> usize {
    2 + s
        .chars()
        .map(|c| match c {
            '"' | '\\' => 2,
            c if u32::from(c) < 0x20 => 6,
            c => c.len_utf8(),
        })
        .sum::<usize>()
}

/// The most bytes `r` takes in the record.
fn record_len(r: &HaltRecord) -> usize {
    RECORD_FIXED_BYTES
        + json_len(&r.target.to_string())
        + json_len(&r.actor)
        + r.note.as_deref().map_or(0, json_len)
        + r.node.as_deref().map_or(0, json_len)
}

/// Whether a halt can be kept in the record (see [`MAX_RECORD_BYTES`]).
fn record_ok(r: &HaltRecord) -> bool {
    target_ok(&r.target)
        && r.note
            .as_ref()
            .is_none_or(|n| n.chars().count() <= MAX_NOTE_CHARS)
        && record_len(r) <= MAX_RECORD_BYTES
}

/// Whether a halt of `scope` ending at `until_ms` (none: until released)
/// covers at least what `cur` covers: a scope at least as wide and an end
/// no earlier.
fn at_least_as_strict(scope: HaltScope, until_ms: Option<i64>, cur: &HaltRecord) -> bool {
    let ends_no_earlier = match (cur.until_ms, until_ms) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(a), Some(b)) => b >= a,
    };
    scope >= cur.scope && ends_no_earlier
}

impl std::error::Error for HaltError {}

/// Whether a change reached the disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Persistence {
    /// Written to the halt record.
    Saved,
    /// The write failed (with the record in the history database: or was
    /// not confirmed within [`COPY_WAIT`]): in effect now, retried, lost
    /// on a restart until it succeeds.
    Failed,
    /// Written to the halt record file, but its copy in the history
    /// database (what a restart compares the file with) was not confirmed
    /// within [`COPY_WAIT`]: in effect now and kept across a restart; the
    /// copy is written once the database can be written, and until then a
    /// rollback of the file to an earlier generation is not detected.
    CopyPending,
    /// No data directory (in-memory history): in effect until a restart.
    #[default]
    MemoryOnly,
}

/// The result of [`HaltBoard::engage`].
#[derive(Debug, Clone)]
pub struct Engaged {
    /// The halt now in effect for the target.
    pub record: HaltRecord,
    /// The halt it replaced.
    pub replaced: Option<HaltRecord>,
    /// False when an automatic halt left one alone that covers at least
    /// as much (scope as wide, ending no earlier).
    pub changed: bool,
    pub persistence: Persistence,
}

/// The result of [`HaltBoard::release`].
#[derive(Debug, Clone)]
pub struct Released {
    /// What was released (the fail-safe halt too, for `global`).
    pub records: Vec<HaltRecord>,
    pub persistence: Persistence,
}

/// What a change did, for the hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HaltChangeKind {
    Engaged,
    Released,
    Expired,
}

/// One change, reported to the hooks ([`HaltBoard::add_hook`]).
#[derive(Debug, Clone)]
pub struct HaltChange {
    pub kind: HaltChangeKind,
    /// The halt engaged, released or expired.
    pub record: HaltRecord,
    /// The previous halt of the target (engaged over it).
    pub replaced: Option<HaltRecord>,
    /// Who released it (`expiry` for an expiry); the engaging actor is in
    /// the record.
    pub actor: String,
    pub note: Option<String>,
    /// The peer it was taken from (`merge_remote`); none when made here.
    pub remote: Option<String>,
    /// The record generation the change led to.
    pub generation: u64,
}

/// Called after every change, outside the board's locks; must not block.
pub type HaltHook = Arc<dyn Fn(&HaltChange) + Send + Sync>;

/// How the restored record was found ([`HaltBoard::restore`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// No persistence configured.
    NoStore,
    /// No record on disk (first start, or nothing was ever halted).
    Empty,
    /// The record was read: halts restored (expired ones dropped).
    Restored { halts: usize, failsafe: bool },
    /// The record was sealed with an earlier key
    /// ([`HaltBoard::with_previous_key`]): halts restored as with
    /// `Restored`, and the record sealed again with the configured key.
    Rekeyed { halts: usize, failsafe: bool },
    /// The record was missing or older than the copy in the history
    /// database ([`Anchor`]): the halts were restored from that copy and
    /// the record written again. `failsafe`: the fail-safe halt is in
    /// effect too (it was in the copy, or the audit trail names a newer
    /// generation than the copy).
    Recovered {
        halts: usize,
        failsafe: bool,
        /// What was found, for the operator.
        reason: String,
    },
    /// The record was refused, or the halts in effect could not be
    /// established: the fail-safe halt is engaged (with the halts of the
    /// newest record at hand).
    Failsafe {
        reason: String,
        /// Where the refused file is kept, when it could be kept.
        kept: Option<PathBuf>,
    },
}

/// The read view, rebuilt on every change.
#[derive(Debug, Default)]
struct View {
    global: Option<Slot>,
    keys: HashMap<String, Slot>,
    users: HashMap<String, Slot>,
    ips: HashMap<IpAddr, Slot>,
    /// Some halt has an expiry (the clock is read only then).
    expiring: bool,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    scope: HaltScope,
    until_ms: Option<i64>,
    /// An operator engaged it (here or on a peer).
    operator: bool,
}

impl Slot {
    fn of(r: &HaltRecord) -> Self {
        Self {
            scope: r.scope,
            until_ms: r.until_ms,
            operator: r.origin == HaltOrigin::Manual,
        }
    }

    fn live(&self, now_ms: i64) -> bool {
        self.until_ms.is_none_or(|u| u > now_ms)
    }
}

/// Writers' state.
#[derive(Debug, Default)]
struct Entries {
    global: Option<HaltRecord>,
    failsafe: Option<HaltRecord>,
    principals: HashMap<Principal, HaltRecord>,
    tombstones: HashMap<HaltTarget, i64>,
}

/// Where the record is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Location {
    /// A sealed file (next to a SQLite history database).
    File(PathBuf),
    /// The history database itself (`meta`, written by the binary).
    Database,
}

impl std::fmt::Display for Location {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(p) => write!(f, "{}", p.display()),
            Self::Database => f.write_str("in the history database"),
        }
    }
}

/// How far the copy in the history database is written (see
/// [`HaltBoard::attach_copy_writer`]).
#[derive(Debug, Default)]
struct CopyProgress {
    /// The binary writes the copy and reports it.
    attached: bool,
    /// The highest generation written there (at startup: the copy read).
    written: u64,
    /// The last write failed.
    failing: bool,
}

/// Where and how the record is persisted.
#[derive(Debug)]
struct Store {
    location: Location,
    /// Base key file and whether it may be created (a configured
    /// `history.raw_encryption_key_file` is never created).
    key_file: PathBuf,
    create_key: bool,
    /// Base key files the record may still be sealed with (tried at
    /// startup when `key_file` does not verify it).
    previous_keys: Vec<PathBuf>,
}

/// Opens `data` with a key derived from one of `files` (those that exist
/// and can be read), in order.
fn open_with_any(data: &[u8], files: &[PathBuf]) -> Option<FileBody> {
    files.iter().find_map(|f| {
        let base = shield_history::crypto::load_key_file(f).ok()?;
        sealed::open::<FileBody>(data, &SealKey::derive(&base, SEAL_LABEL)).ok()
    })
}

/// Refusals counted for the metrics, by (target kind, scope).
#[derive(Debug, Default)]
struct Refusals {
    global_all: AtomicU64,
    global_agents: AtomicU64,
    principal_all: AtomicU64,
    principal_agents: AtomicU64,
}

/// What a halt record holds ([`read_record`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordSummary {
    /// The halts in effect (expired ones left out).
    pub halts: Vec<HaltRecord>,
    /// The fail-safe halt, when an earlier start found the record damaged.
    pub failsafe: Option<HaltRecord>,
    /// The record's generation (0: written by a release without it).
    pub generation: u64,
    /// Audit records kept until the audit trail takes them.
    pub pending_audit: usize,
}

/// Reads the record at `path` without changing anything (for `shield
/// doctor`): `Ok(None)` when there is none, `Err(reason)` when the next
/// start would refuse it and halt everything (fail-safe). `key_file` and
/// `create_key` as in [`HaltBoard::with_store`]; `now_ms` decides what
/// has expired.
pub fn read_record(
    path: &std::path::Path,
    key_file: &std::path::Path,
    create_key: bool,
    now_ms: i64,
) -> Result<Option<RecordSummary>, String> {
    read_record_with(path, key_file, create_key, &[], now_ms)
}

/// As [`read_record`], also trying `previous_keys` like
/// [`HaltBoard::restore`] (a record they verify is read; the next start
/// seals it again with `key_file`).
pub fn read_record_with(
    path: &std::path::Path,
    key_file: &std::path::Path,
    create_key: bool,
    previous_keys: &[PathBuf],
    now_ms: i64,
) -> Result<Option<RecordSummary>, String> {
    let data = sealed::read(path, MAX_FILE_BYTES)?;
    read_record_data(data.as_deref(), key_file, create_key, previous_keys, now_ms)
}

/// As [`read_record_with`], for the sealed record `data` (the record kept
/// in the history database, [`HaltBoard::with_database_store`]); `None`:
/// there is none.
pub fn read_record_data(
    data: Option<&[u8]>,
    key_file: &std::path::Path,
    create_key: bool,
    previous_keys: &[PathBuf],
    now_ms: i64,
) -> Result<Option<RecordSummary>, String> {
    let key = load_key(key_file, create_key)?;
    let Some(data) = data else {
        return Ok(None);
    };
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("is larger than {MAX_FILE_BYTES} bytes"));
    }
    let body = match key.as_ref() {
        Some(k) => sealed::open::<FileBody>(data, k),
        None => Err("cannot be verified: its key file is missing".into()),
    };
    let body = match body {
        Ok(b) => b,
        Err(reason) => open_with_any(data, previous_keys).ok_or(reason)?,
    };
    Ok(Some(summary(body, now_ms)))
}

/// Why the sealed copy `data` of generation `generation` is not the one a
/// checkpoint row of the audit trail names (`audit_generation`,
/// `audit_digest`); `None` when it is, or when no checkpoint names its
/// generation.
fn digest_problem(
    data: &[u8],
    generation: u64,
    audit_generation: u64,
    audit_digest: Option<&str>,
) -> Option<String> {
    let named = audit_digest.filter(|_| generation == audit_generation)?;
    (shield_history::halt_anchor::record_digest(data) != named).then(|| {
        format!(
            "is not the record its audit trail names for generation {generation} (another \
             record was put in its place)"
        )
    })
}

fn summary(body: FileBody, now_ms: i64) -> RecordSummary {
    RecordSummary {
        halts: body
            .halts
            .into_iter()
            .filter(|r| r.live(now_ms) && r.origin != HaltOrigin::Failsafe)
            .collect(),
        failsafe: body.failsafe,
        generation: body.generation,
        pending_audit: body.pending_audit.len(),
    }
}

/// How a halt record compares with the copy in the history database
/// ([`check_anchor`]), for `shield doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorCheck {
    /// The record is at least as new as everything the database names.
    Consistent,
    /// Neither the record nor the database holds anything.
    Empty,
    /// The record is missing or older than the copy: the next start
    /// restores the halts of the copy (`halts` in effect there) and
    /// raises a critical event.
    Behind {
        record: Option<u64>,
        copy: u64,
        halts: usize,
    },
    /// The halts in effect cannot be established (the copy does not
    /// verify, or the audit trail names a newer generation than any
    /// record): the next start engages the fail-safe halt.
    Unrecoverable(String),
}

/// Compares the record at `path` (as [`read_record_with`]) with the
/// copy in the history database. `Err`: the record itself would be
/// refused (see [`read_record_with`]).
#[allow(clippy::too_many_arguments)]
pub fn check_anchor(
    path: &std::path::Path,
    key_file: &std::path::Path,
    create_key: bool,
    previous_keys: &[PathBuf],
    copy: Option<&[u8]>,
    audit_generation: u64,
    audit_digest: Option<&str>,
    now_ms: i64,
) -> Result<AnchorCheck, String> {
    let file = read_record_with(path, key_file, create_key, previous_keys, now_ms)?;
    let copy = match copy {
        None => None,
        Some(data) => {
            let opened = load_key(key_file, create_key)
                .and_then(|k| k.ok_or_else(|| "its key file is missing".to_string()))
                .and_then(|k| sealed::open::<FileBody>(data, &k));
            let opened = match opened {
                Ok(b) => Ok(b),
                Err(reason) => open_with_any(data, previous_keys).ok_or(reason),
            };
            Some(opened.and_then(|b| {
                match digest_problem(data, b.generation, audit_generation, audit_digest) {
                    Some(p) => Err(p),
                    None => Ok(b),
                }
            }))
        }
    };
    let file_gen = file.as_ref().map(|s| s.generation);
    let copy_gen = copy
        .as_ref()
        .and_then(|c| c.as_ref().ok())
        .map_or(0, |b| b.generation);
    let newest = file_gen.unwrap_or(0).max(copy_gen);
    if let Some(Err(reason)) = &copy {
        if file.is_none() || audit_generation > newest {
            return Ok(AnchorCheck::Unrecoverable(format!(
                "the copy of the halt record in the history database {reason}"
            )));
        }
    }
    if audit_generation > newest {
        return Ok(AnchorCheck::Unrecoverable(format!(
            "the audit trail names halt record generation {audit_generation}, newer than any \
             record at hand ({newest})"
        )));
    }
    match copy {
        Some(Ok(b)) if file_gen.is_none_or(|g| b.generation > g) => Ok(AnchorCheck::Behind {
            record: file_gen,
            copy: b.generation,
            halts: summary(b, now_ms).halts.len(),
        }),
        _ if file.is_none() && audit_generation == 0 => Ok(AnchorCheck::Empty),
        _ => Ok(AnchorCheck::Consistent),
    }
}

/// As [`check_anchor`], for a record kept in the history database
/// ([`HaltBoard::with_database_store`]): `record` (none: missing) compared
/// with what its audit trail names. `Err`: the record would be refused
/// (the next start engages the fail-safe halt).
pub fn check_database_record(
    record: Option<&[u8]>,
    key_file: &std::path::Path,
    create_key: bool,
    previous_keys: &[PathBuf],
    audit_generation: u64,
    audit_digest: Option<&str>,
    now_ms: i64,
) -> Result<AnchorCheck, String> {
    let summary = read_record_data(record, key_file, create_key, previous_keys, now_ms)?;
    match (summary, record) {
        (None, _) if audit_generation == 0 => Ok(AnchorCheck::Empty),
        (None, _) => Ok(AnchorCheck::Unrecoverable(format!(
            "the halt record is missing from the history database although its audit trail \
             names generation {audit_generation}"
        ))),
        (Some(s), Some(data)) => {
            if audit_generation > s.generation {
                return Ok(AnchorCheck::Unrecoverable(format!(
                    "the halt record in the history database (generation {}) is older than its \
                     audit trail (generation {audit_generation})",
                    s.generation
                )));
            }
            match digest_problem(data, s.generation, audit_generation, audit_digest) {
                Some(p) => Err(p),
                None => Ok(AnchorCheck::Consistent),
            }
        }
        (Some(_), None) => Ok(AnchorCheck::Consistent),
    }
}

/// The record's key derived from `key_file` (`None`: it may be created
/// and does not exist yet).
fn load_key(key_file: &std::path::Path, create_key: bool) -> Result<Option<SealKey>, String> {
    if create_key && std::fs::symlink_metadata(key_file).is_err() {
        return Ok(None);
    }
    let base = shield_history::crypto::load_key_file(key_file)
        .map_err(|e| format!("its key file cannot be used ({e})"))?;
    Ok(Some(SealKey::derive(&base, SEAL_LABEL)))
}

/// Counts for `/admin/status`, the metrics and `shield doctor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct HaltStats {
    /// A global halt (or the fail-safe one) is in effect, and its scope.
    pub global: Option<HaltScope>,
    pub failsafe: bool,
    /// Principal halts in effect, by scope.
    pub principals_all: usize,
    pub principals_agents: usize,
    /// Requests and connections refused or ended, by target and scope.
    pub refused_global_all: u64,
    pub refused_global_agents: u64,
    pub refused_principal_all: u64,
    pub refused_principal_agents: u64,
    /// Where the record is kept: `saved`, `failed` (last write failed) or
    /// `memory_only`.
    pub persistence: Persistence,
    /// Halts not kept because [`MAX_HALTS`] principals were halted
    /// (automatic ones refused here, a peer's not taken).
    pub not_kept_full: u64,
    /// A peer's halts and releases not taken because this board would not
    /// keep them (target, note or halt too large).
    pub not_kept_invalid: u64,
    /// A peer's halts and releases the cluster could not read, or that
    /// were stamped too far ahead of this clock ([`HaltBoard::note_unreadable`]).
    pub not_kept_unreadable: u64,
    /// Automatic halts released to make room for an operator's.
    pub evicted: u64,
    /// Writes of the record since the start, and how many failed.
    pub writes: u64,
    pub write_failures: u64,
}

/// The kill switch (see the module docs).
pub struct HaltBoard {
    view: ArcSwap<View>,
    /// Anything halted (fast path of [`HaltSwitch::check`]).
    engaged: AtomicBool,
    generation: AtomicU64,
    entries: Mutex<Entries>,
    /// Serialises writes of the record, so the last one holds the latest
    /// state.
    persist_lock: Mutex<()>,
    /// Changes published so far, and how many of them the record written
    /// last holds: a write that waited for another one is skipped when
    /// that one already held its change (writes coalesce).
    changes: AtomicU64,
    written: AtomicU64,
    writes: AtomicU64,
    write_failures: AtomicU64,
    /// The last write failed (retried by [`HaltBoard::expire`]).
    dirty: AtomicBool,
    last_retry_ms: AtomicU64,
    store: Option<Store>,
    observers: Mutex<Vec<HaltObserver>>,
    hooks: Mutex<Vec<HaltHook>>,
    refusals: Refusals,
    ipv6_prefix: u8,
    node: Option<String>,
    /// `halt.egress_without_token: refuse` ([`HaltSwitch::egress_without_token`]).
    refuse_tokenless_egress: bool,
    /// `halt.egress_without_token_halts: operator`: only operators' halts
    /// count for [`Self::refuse_tokenless_egress`].
    tokenless_egress_operator_only: bool,
    /// Said with every principal halt the admin API engages, when principal
    /// halts do not reach every egress connection ([`Self::with_egress_warning`]).
    egress_warning: Option<String>,
    /// `halt.agent_principals` ([`Self::with_agent_principals`]).
    agent_principals: Vec<AgentPrincipal>,
    /// Names the targets of automatic halts ([`Self::name_automatic_halts`]).
    automatic_names: OnceLock<Weak<AutoBlock>>,
    /// See [`HaltStats::not_kept_full`], [`HaltStats::not_kept_invalid`]
    /// and [`HaltStats::evicted`].
    not_kept_full: AtomicU64,
    not_kept_invalid: AtomicU64,
    not_kept_unreadable: AtomicU64,
    evicted: AtomicU64,
    /// When the last "halt table full" warning was logged (Unix ms).
    full_warned_ms: AtomicU64,
    /// Unix milliseconds now (tests set a manual clock).
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// The record's generation: one more with every change of the halts
    /// (continued from the restored record).
    record_gen: AtomicU64,
    /// The latest record sealed (its generation and bytes), also when its
    /// write failed: the copy the binary keeps in the history database.
    sealed_copy: Mutex<Option<(u64, Arc<Vec<u8>>)>>,
    /// Audit records not written to the audit trail yet (kept in the
    /// record).
    pending_audit: Mutex<Vec<HaltAudit>>,
    /// How far the copy in the history database is written, and its
    /// waiters ([`Self::attach_copy_writer`]).
    copy: Mutex<CopyProgress>,
    copy_cv: Condvar,
    /// How long an operator's change waits for its copy (milliseconds).
    copy_wait_ms: AtomicU64,
    /// A record in the history database refused at startup, for the
    /// binary to keep aside before it is replaced
    /// ([`Self::take_rejected_record`]).
    rejected: Mutex<Option<Vec<u8>>>,
}

impl std::fmt::Debug for HaltBoard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaltBoard")
            .field("engaged", &self.engaged.load(Ordering::Relaxed))
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl Default for HaltBoard {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn system_now_ms() -> i64 {
    datetime::unix_millis(UtcDateTime::now())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl HaltBoard {
    /// An empty board, in memory only.
    pub fn new() -> Self {
        Self {
            view: ArcSwap::from_pointee(View::default()),
            engaged: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            entries: Mutex::new(Entries::default()),
            persist_lock: Mutex::new(()),
            changes: AtomicU64::new(0),
            written: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            write_failures: AtomicU64::new(0),
            dirty: AtomicBool::new(false),
            last_retry_ms: AtomicU64::new(0),
            store: None,
            observers: Mutex::new(Vec::new()),
            hooks: Mutex::new(Vec::new()),
            refusals: Refusals::default(),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            node: None,
            refuse_tokenless_egress: false,
            tokenless_egress_operator_only: false,
            egress_warning: None,
            agent_principals: Vec::new(),
            automatic_names: OnceLock::new(),
            not_kept_full: AtomicU64::new(0),
            not_kept_invalid: AtomicU64::new(0),
            not_kept_unreadable: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            full_warned_ms: AtomicU64::new(0),
            clock: Arc::new(system_now_ms),
            record_gen: AtomicU64::new(0),
            sealed_copy: Mutex::new(None),
            pending_audit: Mutex::new(Vec::new()),
            copy: Mutex::new(CopyProgress::default()),
            copy_cv: Condvar::new(),
            copy_wait_ms: AtomicU64::new(COPY_WAIT.as_millis() as u64),
            rejected: Mutex::new(None),
        }
    }

    /// Automatic halts of clients ([`HaltSwitch::auto_target`]) are named
    /// by `blocks` like automatic blocks, with their exemptions. Set once;
    /// without it no client is halted automatically by name.
    pub fn name_automatic_halts(&self, blocks: &Arc<AutoBlock>) {
        let _ = self.automatic_names.set(Arc::downgrade(blocks));
    }

    /// `halt.agent_principals`: every request of these clients is agent
    /// traffic for halts of scope `agents`, whatever its body looks like.
    pub fn with_agent_principals(mut self, list: &[AgentPrincipal]) -> Self {
        self.agent_principals = list.to_vec();
        self
    }

    /// Whether `who` is listed in `halt.agent_principals`.
    fn listed_agent(&self, who: &HaltSubject<'_>) -> bool {
        self.agent_principals
            .iter()
            .any(|p| p.matches(who.ip, who.key_id, who.user_id))
    }

    /// `halt.egress_without_token: refuse`: while any principal halt is in
    /// effect, egress connections that present no egress token are stopped
    /// ([`HaltSwitch::egress_without_token`]).
    pub fn refuse_tokenless_egress(mut self, refuse: bool) -> Self {
        self.refuse_tokenless_egress = refuse;
        self
    }

    /// `halt.egress_without_token_halts: operator`: with
    /// [`Self::refuse_tokenless_egress`], only a principal halt an operator
    /// engaged (here or on a peer) refuses egress connections without a
    /// token; automatic halts (circuit breaker, autonomy budget) do not.
    pub fn tokenless_egress_operator_only(mut self, operator_only: bool) -> Self {
        self.tokenless_egress_operator_only = operator_only;
        self
    }

    /// A note for the operator who engages a principal halt (the admin API
    /// returns it as a warning): the binary sets one when such a halt does
    /// not reach every egress connection of its principal.
    pub fn with_egress_warning(mut self, warning: Option<String>) -> Self {
        self.egress_warning = warning;
        self
    }

    /// See [`Self::with_egress_warning`].
    pub fn egress_warning(&self) -> Option<&str> {
        self.egress_warning.as_deref()
    }

    /// Persists the record at `path`, sealed with a key derived from
    /// `key_file` (`create_key`: the file may be created on the first
    /// write). Call [`Self::restore`] next.
    pub fn with_store(mut self, path: PathBuf, key_file: PathBuf, create_key: bool) -> Self {
        self.store = Some(Store {
            location: Location::File(path),
            key_file,
            create_key,
            previous_keys: Vec::new(),
        });
        self
    }

    /// Keeps the record in the history database only (a PostgreSQL
    /// history: no state files' directory), sealed with a key derived from
    /// `key_file` as [`Self::with_store`]. The binary writes
    /// [`Self::sealed_copy`] there and hands the stored record to
    /// [`Self::restore_anchored`]; a database that cannot be read then
    /// engages the fail-safe halt.
    pub fn with_database_store(mut self, key_file: PathBuf, create_key: bool) -> Self {
        self.store = Some(Store {
            location: Location::Database,
            key_file,
            create_key,
            previous_keys: Vec::new(),
        });
        self
    }

    /// A base key file the record may still be sealed with (the key used
    /// before the configured one): at startup a record it verifies is
    /// restored and sealed again with the configured key. Call after
    /// [`Self::with_store`].
    pub fn with_previous_key(mut self, key_file: PathBuf) -> Self {
        if let Some(store) = &mut self.store {
            if store.key_file != key_file {
                store.previous_keys.push(key_file);
            }
        }
        self
    }

    /// The instance name recorded in the halts engaged here.
    pub fn with_node(mut self, node: Option<String>) -> Self {
        self.node = node.filter(|n| !n.is_empty());
        self
    }

    /// IPv6 addresses are halted per prefix (default
    /// [`DEFAULT_IPV6_PREFIX`], like blocks).
    pub fn with_ipv6_prefix(mut self, prefix: u8) -> Self {
        self.ipv6_prefix = prefix.clamp(1, 128);
        self
    }

    /// Replaces the clock (Unix milliseconds); for tests.
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    fn now_ms(&self) -> i64 {
        (self.clock)()
    }

    /// The path of the record, when persisted in a file.
    pub fn store_path(&self) -> Option<&std::path::Path> {
        match &self.store.as_ref()?.location {
            Location::File(p) => Some(p.as_path()),
            Location::Database => None,
        }
    }

    /// Whether the record is persisted (in a file or in the history
    /// database).
    pub fn is_persisted(&self) -> bool {
        self.store.is_some()
    }

    /// Whether the record is kept in the history database only
    /// ([`Self::with_database_store`]).
    pub fn record_in_database(&self) -> bool {
        self.store
            .as_ref()
            .is_some_and(|s| s.location == Location::Database)
    }

    /// Where the record is kept: `file`, `database` or `memory`.
    pub fn store_kind(&self) -> &'static str {
        match self.store.as_ref().map(|s| &s.location) {
            Some(Location::File(_)) => "file",
            Some(Location::Database) => "database",
            None => "memory",
        }
    }

    /// Canonical form of a target (IPv6 aggregated, IPv4-mapped folded).
    pub fn canonical(&self, t: &HaltTarget) -> HaltTarget {
        match t {
            HaltTarget::Principal(Principal::Ip(ip)) => {
                HaltTarget::Principal(Principal::Ip(aggregate_ip(*ip, self.ipv6_prefix)))
            }
            other => other.clone(),
        }
    }

    // ------------------------------------------------------------ hooks

    /// Registers a hook called with every change (see [`HaltHook`]).
    pub fn add_hook(&self, hook: HaltHook) {
        lock(&self.hooks).push(hook);
    }

    /// Reports `changes`, which led to record generation `generation`.
    fn report(&self, mut changes: Vec<HaltChange>, generation: u64) {
        if changes.is_empty() {
            return;
        }
        for c in &mut changes {
            c.generation = generation;
        }
        let hooks: Vec<HaltHook> = lock(&self.hooks).clone();
        for c in &changes {
            for h in &hooks {
                h(c);
            }
        }
    }

    /// Wakes the work in flight: they check their halt and block again.
    /// Called after every change, and by the binary after a block was
    /// applied (a manual block then ends the principal's responses in
    /// flight too).
    pub fn kick(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let observers: Vec<HaltObserver> = lock(&self.observers).clone();
        let gone: Vec<HaltObserver> = observers.into_iter().filter(|o| !o()).collect();
        if !gone.is_empty() {
            lock(&self.observers).retain(|o| !gone.iter().any(|g| Arc::ptr_eq(g, o)));
        }
    }

    // ------------------------------------------------------------ view

    /// Rebuilds the read view from `e` and publishes it (`e` locked: a
    /// change). Returns the record generation it leads to.
    fn publish(&self, e: &Entries) -> u64 {
        self.changes.fetch_add(1, Ordering::AcqRel);
        let generation = self.record_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let mut v = View::default();
        let strictest = |a: Option<Slot>, b: &HaltRecord| -> Option<Slot> {
            let s = Slot::of(b);
            Some(match a {
                None => s,
                Some(a) if a.scope > s.scope => a,
                Some(a) if a.scope == s.scope && a.until_ms.is_none() => a,
                Some(_) => s,
            })
        };
        let mut g = None;
        if let Some(r) = &e.failsafe {
            g = strictest(g, r);
        }
        if let Some(r) = &e.global {
            g = strictest(g, r);
        }
        v.global = g;
        for (p, r) in &e.principals {
            let s = Slot::of(r);
            match p {
                Principal::Key(k) => {
                    v.keys.insert(k.clone(), s);
                }
                Principal::User(u) => {
                    v.users.insert(u.clone(), s);
                }
                Principal::Ip(ip) => {
                    v.ips.insert(*ip, s);
                }
            }
        }
        v.expiring = e
            .global
            .iter()
            .chain(e.principals.values())
            .any(|r| r.until_ms.is_some());
        let any =
            v.global.is_some() || !v.keys.is_empty() || !v.users.is_empty() || !v.ips.is_empty();
        self.view.store(Arc::new(v));
        self.engaged.store(any, Ordering::Release);
        generation
    }

    // ------------------------------------------------------------ read

    /// Every halt in effect (the fail-safe one first, then global, then by
    /// target).
    pub fn list(&self) -> Vec<HaltRecord> {
        let now = self.now_ms();
        let e = lock(&self.entries);
        let mut out: Vec<HaltRecord> = e
            .failsafe
            .iter()
            .chain(e.global.iter())
            .filter(|r| r.live(now))
            .cloned()
            .collect();
        let mut rest: Vec<HaltRecord> = e
            .principals
            .values()
            .filter(|r| r.live(now))
            .cloned()
            .collect();
        rest.sort_by_key(|r| r.target.to_string());
        out.extend(rest);
        out
    }

    /// The halt of one target in effect (`global`: the global one, else
    /// the fail-safe one).
    pub fn get(&self, target: &HaltTarget) -> Option<HaltRecord> {
        let now = self.now_ms();
        let target = self.canonical(target);
        let e = lock(&self.entries);
        match &target {
            HaltTarget::Global => e.global.clone().or_else(|| e.failsafe.clone()),
            HaltTarget::Principal(p) => e.principals.get(p).cloned(),
        }
        .filter(|r| r.live(now))
    }

    pub fn stats(&self) -> HaltStats {
        let now = self.now_ms();
        let e = lock(&self.entries);
        let global = e
            .failsafe
            .iter()
            .chain(e.global.iter())
            .filter(|r| r.live(now))
            .map(|r| r.scope)
            .max();
        let live = || e.principals.values().filter(|r| r.live(now));
        let persistence = match &self.store {
            None => Persistence::MemoryOnly,
            Some(_) if self.dirty.load(Ordering::Acquire) => Persistence::Failed,
            Some(_) => Persistence::Saved,
        };
        HaltStats {
            global,
            failsafe: e.failsafe.is_some(),
            principals_all: live().filter(|r| r.scope == HaltScope::All).count(),
            principals_agents: live().filter(|r| r.scope == HaltScope::Agents).count(),
            refused_global_all: self.refusals.global_all.load(Ordering::Relaxed),
            refused_global_agents: self.refusals.global_agents.load(Ordering::Relaxed),
            refused_principal_all: self.refusals.principal_all.load(Ordering::Relaxed),
            refused_principal_agents: self.refusals.principal_agents.load(Ordering::Relaxed),
            persistence,
            not_kept_full: self.not_kept_full.load(Ordering::Relaxed),
            not_kept_invalid: self.not_kept_invalid.load(Ordering::Relaxed),
            not_kept_unreadable: self.not_kept_unreadable.load(Ordering::Relaxed),
            evicted: self.evicted.load(Ordering::Relaxed),
            writes: self.writes.load(Ordering::Relaxed),
            write_failures: self.write_failures.load(Ordering::Relaxed),
        }
    }

    /// Counts `n` halts and releases from a peer that the cluster could not
    /// read or that were stamped too far ahead of this clock (the cluster
    /// logs them).
    pub fn note_unreadable(&self, n: usize) {
        self.not_kept_unreadable
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Counts a halt not kept because the table is full (an automatic one
    /// here, or a peer's with no automatic halt to release), with a warning
    /// at most once a minute.
    fn full(&self, target: &HaltTarget, from: Option<&str>) {
        self.not_kept_full.fetch_add(1, Ordering::Relaxed);
        let now = u64::try_from(self.now_ms()).unwrap_or(0);
        let last = self.full_warned_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= FULL_WARNING_INTERVAL_MS
            && self
                .full_warned_ms
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                target: "shield::halt",
                halted = %target,
                peer = from.unwrap_or(""),
                max = MAX_HALTS,
                "halt table full: a halt is not kept (release halts that are no longer needed)"
            );
        }
    }

    /// Releases the automatic principal halt engaged first, to make room
    /// for an operator's (a release like any other: a tombstone that peers
    /// take too). `None` when every halt is an operator's.
    fn evict_automatic(&self, e: &mut Entries, now: i64) -> Option<HaltChange> {
        let p = e
            .principals
            .iter()
            .filter(|(_, r)| r.origin == HaltOrigin::Auto)
            .min_by_key(|(_, r)| r.since_ms)
            .map(|(p, _)| p.clone())?;
        let r = e.principals.remove(&p)?;
        let target = HaltTarget::Principal(p);
        let at = e
            .tombstones
            .get(&target)
            .map(|t| t + 1)
            .into_iter()
            .fold(now.max(r.since_ms), i64::max);
        Self::remember_tombstone(e, target, at, now);
        self.evicted.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            target: "shield::halt",
            released = %r.target,
            max = MAX_HALTS,
            "halt table full: the oldest automatic halt is released to make room for an \
             operator's"
        );
        Some(HaltChange {
            kind: HaltChangeKind::Released,
            record: r,
            replaced: None,
            actor: EVICTION_ACTOR.into(),
            note: Some(format!(
                "released to make room for an operator's halt (at most {MAX_HALTS} principal \
                 halts)"
            )),
            remote: None,
            generation: 0,
        })
    }

    // ------------------------------------------------------------ write

    /// Engages a halt. An operator's halt replaces the target's halt in
    /// effect (also to lower its scope). An automatic one never cuts the
    /// halt in effect short: over a halt covering at least as much (scope
    /// as wide, ending no earlier) it changes nothing (`changed: false`),
    /// else the halt engaged has the wider scope of the two until the
    /// later end (an hour's `all` halt and a day's automatic `agents` one
    /// make a day's `all` halt).
    pub fn engage(&self, req: Engage) -> Result<Engaged, HaltError> {
        self.engage_with(req, false)
    }

    /// As [`Self::engage`], but refused ([`HaltError::Weaker`]) when the
    /// halt would cover less than the target's halt in effect: a narrower
    /// scope or an earlier end. Checked under the board's lock, so no
    /// change in between can make it a release. For the admin API while
    /// its audit log cannot be written: an emergency stop still works,
    /// lifting or shortening a halt does not.
    pub fn engage_unless_weaker(&self, req: Engage) -> Result<Engaged, HaltError> {
        self.engage_with(req, true)
    }

    fn engage_with(&self, req: Engage, no_weaker: bool) -> Result<Engaged, HaltError> {
        if req.origin == HaltOrigin::Failsafe {
            return Err(HaltError::Failsafe);
        }
        if req
            .note
            .as_ref()
            .is_some_and(|n| n.chars().count() > MAX_NOTE_CHARS)
        {
            return Err(HaltError::NoteTooLong);
        }
        let now = self.now_ms();
        let until_ms = req.until.map(datetime::unix_millis);
        if until_ms.is_some_and(|u| u <= now) {
            return Err(HaltError::InPast);
        }
        let target = self.canonical(&req.target);
        if !target_ok(&target) {
            return Err(HaltError::InvalidTarget);
        }
        let manual = req.origin == HaltOrigin::Manual;
        let (record, replaced, evicted, generation) = {
            let mut e = lock(&self.entries);
            let current = match &target {
                HaltTarget::Global => e.global.clone(),
                HaltTarget::Principal(p) => e.principals.get(p).cloned(),
            }
            .filter(|r| r.live(now));
            if no_weaker
                && current
                    .as_ref()
                    .is_some_and(|cur| !at_least_as_strict(req.scope, until_ms, cur))
            {
                return Err(HaltError::Weaker);
            }
            let (mut scope, mut until_ms) = (req.scope, until_ms);
            if req.origin == HaltOrigin::Auto {
                if let Some(cur) = &current {
                    let ends_later = match (cur.until_ms, until_ms) {
                        (None, _) => true,
                        (Some(_), None) => false,
                        (Some(a), Some(b)) => a >= b,
                    };
                    if cur.scope >= req.scope && ends_later {
                        return Ok(Engaged {
                            record: cur.clone(),
                            replaced: None,
                            changed: false,
                            persistence: self.persistence_now(),
                        });
                    }
                    // Neither halt is cut short: one halt with the wider
                    // scope until the later end.
                    scope = scope.max(cur.scope);
                    if ends_later {
                        until_ms = cur.until_ms;
                    }
                }
            }
            let mut since = now;
            if let Some(t) = e.tombstones.get(&target) {
                since = since.max(t + 1);
            }
            if let Some(cur) = match &target {
                HaltTarget::Global => e.global.as_ref(),
                HaltTarget::Principal(p) => e.principals.get(p),
            } {
                since = since.max(cur.since_ms + 1);
            }
            let record = HaltRecord {
                target: target.clone(),
                scope,
                since_ms: since,
                until_ms,
                origin: req.origin,
                actor: req.actor,
                note: req.note,
                node: self.node.clone(),
            };
            if record_len(&record) > MAX_RECORD_BYTES {
                return Err(HaltError::TooLarge);
            }
            let mut evicted = None;
            if let HaltTarget::Principal(p) = &target {
                if !e.principals.contains_key(p) {
                    Self::prune_expired(&mut e, now);
                    if e.principals.len() >= MAX_HALTS {
                        if req.origin == HaltOrigin::Auto {
                            drop(e);
                            self.full(&target, None);
                            return Err(HaltError::TooMany);
                        }
                        // An operator's halt releases the oldest automatic one.
                        evicted = Some(
                            self.evict_automatic(&mut e, now)
                                .ok_or(HaltError::TooMany)?,
                        );
                    }
                }
            }
            match &target {
                HaltTarget::Global => e.global = Some(record.clone()),
                HaltTarget::Principal(p) => {
                    e.principals.insert(p.clone(), record.clone());
                }
            }
            let generation = self.publish(&e);
            (record, current, evicted, generation)
        };
        self.kick();
        let persistence = self.persist();
        let engaged = HaltChange {
            kind: HaltChangeKind::Engaged,
            record: record.clone(),
            replaced: replaced.clone(),
            actor: record.actor.clone(),
            note: record.note.clone(),
            remote: None,
            generation: 0,
        };
        self.report(evicted.into_iter().chain([engaged]).collect(), generation);
        let persistence = if manual {
            self.confirm_copy(persistence, generation)
        } else {
            persistence
        };
        Ok(Engaged {
            record,
            replaced,
            changed: true,
            persistence,
        })
    }

    /// Releases the halt of `target`. `None` when nothing was halted.
    ///
    /// On an instance halted fail-safe, `global` releases the fail-safe
    /// halt only: it is this instance's own (no peer hears of its
    /// release), while a global halt an operator engaged, here or on a
    /// peer, is the cluster's and stays in effect until released by name
    /// again.
    pub fn release(
        &self,
        target: &HaltTarget,
        actor: &str,
        note: Option<String>,
    ) -> Option<Released> {
        let now = self.now_ms();
        let target = self.canonical(target);
        let (records, generation) = {
            let mut e = lock(&self.entries);
            let mut records = Vec::new();
            match &target {
                HaltTarget::Global => match e.failsafe.take() {
                    Some(f) => records.push(f),
                    None => records.extend(e.global.take()),
                },
                HaltTarget::Principal(p) => records.extend(e.principals.remove(p)),
            }
            // An expired halt is released by its expiry, not by this call.
            let live: Vec<HaltRecord> = records.iter().filter(|r| r.live(now)).cloned().collect();
            if records.is_empty() {
                return None;
            }
            let at = records
                .iter()
                .map(|r| r.since_ms)
                .chain(e.tombstones.get(&target).map(|t| t + 1))
                .fold(now, i64::max);
            if records.iter().any(|r| r.origin != HaltOrigin::Failsafe) {
                Self::remember_tombstone(&mut e, target.clone(), at, now);
            }
            let generation = self.publish(&e);
            if live.is_empty() {
                drop(e);
                self.persist();
                return None;
            }
            (live, generation)
        };
        self.kick();
        let persistence = self.persist();
        let changes: Vec<HaltChange> = records
            .iter()
            .map(|r| HaltChange {
                kind: HaltChangeKind::Released,
                record: r.clone(),
                replaced: None,
                actor: actor.to_string(),
                note: note.clone(),
                remote: None,
                generation: 0,
            })
            .collect();
        self.report(changes, generation);
        // A release is an operator's.
        let persistence = self.confirm_copy(persistence, generation);
        Some(Released {
            records,
            persistence,
        })
    }

    /// Removes expired halts and reports them, and retries a failed write
    /// of the record. Called every second by the binary. Returns the
    /// number of halts that expired.
    pub fn expire(&self) -> usize {
        let now = self.now_ms();
        let (expired, generation) = {
            let mut e = lock(&self.entries);
            let mut expired = Vec::new();
            if e.global.as_ref().is_some_and(|r| !r.live(now)) {
                expired.extend(e.global.take());
            }
            let gone: Vec<Principal> = e
                .principals
                .iter()
                .filter(|(_, r)| !r.live(now))
                .map(|(p, _)| p.clone())
                .collect();
            for p in gone {
                expired.extend(e.principals.remove(&p));
            }
            let horizon = now.saturating_sub(TOMBSTONE_RETENTION.as_millis() as i64);
            e.tombstones.retain(|_, t| *t >= horizon);
            let generation = if expired.is_empty() {
                0
            } else {
                self.publish(&e)
            };
            (expired, generation)
        };
        if !expired.is_empty() {
            self.kick();
            self.persist();
            let changes: Vec<HaltChange> = expired
                .iter()
                .map(|r| HaltChange {
                    kind: HaltChangeKind::Expired,
                    record: r.clone(),
                    replaced: None,
                    actor: "expiry".into(),
                    note: None,
                    remote: None,
                    generation: 0,
                })
                .collect();
            self.report(changes, generation);
        } else if self.dirty.load(Ordering::Acquire) {
            let last = self.last_retry_ms.load(Ordering::Relaxed) as i64;
            if now.saturating_sub(last) >= PERSIST_RETRY.as_millis() as i64 {
                self.last_retry_ms
                    .store(now.max(0) as u64, Ordering::Relaxed);
                self.persist();
            }
        }
        expired.len()
    }

    fn prune_expired(e: &mut Entries, now: i64) {
        e.principals.retain(|_, r| r.live(now));
    }

    fn remember_tombstone(e: &mut Entries, target: HaltTarget, at: i64, now: i64) {
        let t = e.tombstones.entry(target).or_insert(at);
        *t = (*t).max(at);
        if e.tombstones.len() > MAX_TOMBSTONES {
            let horizon = now.saturating_sub(TOMBSTONE_RETENTION.as_millis() as i64);
            e.tombstones.retain(|_, t| *t >= horizon);
            if e.tombstones.len() > MAX_TOMBSTONES {
                let mut by_age: Vec<(i64, HaltTarget)> =
                    e.tombstones.iter().map(|(k, t)| (*t, k.clone())).collect();
                by_age.sort_by_key(|(t, _)| *t);
                let excess = e.tombstones.len() - MAX_TOMBSTONES * 9 / 10;
                for (_, k) in by_age.into_iter().take(excess) {
                    e.tombstones.remove(&k);
                }
            }
        }
    }

    // ------------------------------------------------------------ replication

    /// Every halt but the fail-safe one, and every tombstone.
    pub fn replication_snapshot(&self) -> HaltSnapshot {
        let now = self.now_ms();
        let e = lock(&self.entries);
        let mut halts: Vec<HaltRecord> = e
            .global
            .iter()
            .chain(e.principals.values())
            .filter(|r| r.live(now))
            .cloned()
            .collect();
        halts.sort_by_key(|r| r.target.to_string());
        let mut tombstones: Vec<HaltTombstone> = e
            .tombstones
            .iter()
            .map(|(t, at)| HaltTombstone {
                target: t.clone(),
                at_ms: *at,
            })
            .collect();
        tombstones.sort_by_key(|t| t.target.to_string());
        HaltSnapshot { halts, tombstones }
    }

    /// Takes the halts and tombstones of the peer `from` (see the module
    /// docs). Returns the number of changes applied here. The caller
    /// checks what it received first (the cluster protocol refuses
    /// entries stamped too far ahead and oversized fields); fail-safe
    /// halts, expired halts, and halts or releases this board would not
    /// keep (a target over [`MAX_TARGET_CHARS`], a note over
    /// [`MAX_NOTE_CHARS`], a halt over [`MAX_RECORD_BYTES`]) are skipped
    /// here too.
    pub fn merge_remote(&self, snap: &HaltSnapshot, from: &str) -> usize {
        let now = self.now_ms();
        let mut changes = Vec::new();
        let mut skipped = 0usize;
        let mut full = Vec::new();
        let mut generation = 0;
        {
            let mut e = lock(&self.entries);
            for t in &snap.tombstones {
                let target = self.canonical(&t.target);
                if !target_ok(&target) {
                    skipped += 1;
                    continue;
                }
                let known = e.tombstones.get(&target).copied();
                if known.is_some_and(|k| k >= t.at_ms) {
                    continue;
                }
                Self::remember_tombstone(&mut e, target.clone(), t.at_ms, now);
                let current = match &target {
                    HaltTarget::Global => e.global.as_ref(),
                    HaltTarget::Principal(p) => e.principals.get(p),
                };
                if current.is_some_and(|r| r.since_ms <= t.at_ms) {
                    let removed = match &target {
                        HaltTarget::Global => e.global.take(),
                        HaltTarget::Principal(p) => e.principals.remove(p),
                    };
                    if let Some(r) = removed.filter(|r| r.live(now)) {
                        changes.push(HaltChange {
                            kind: HaltChangeKind::Released,
                            record: r,
                            replaced: None,
                            actor: format!("peer:{from}"),
                            note: None,
                            remote: Some(from.to_string()),
                            generation: 0,
                        });
                    }
                }
            }
            for r in &snap.halts {
                if r.origin == HaltOrigin::Failsafe || !r.live(now) {
                    continue;
                }
                if !record_ok(r) {
                    skipped += 1;
                    continue;
                }
                let target = self.canonical(&r.target);
                if e.tombstones.get(&target).is_some_and(|t| *t >= r.since_ms) {
                    continue;
                }
                let current = match &target {
                    HaltTarget::Global => e.global.clone(),
                    HaltTarget::Principal(p) => e.principals.get(p).cloned(),
                };
                if current.as_ref().is_some_and(|c| !r.wins_over(c)) {
                    continue;
                }
                if !target.is_global() && current.is_none() && e.principals.len() >= MAX_HALTS {
                    Self::prune_expired(&mut e, now);
                    if e.principals.len() >= MAX_HALTS {
                        let room = match r.origin {
                            HaltOrigin::Manual => self.evict_automatic(&mut e, now),
                            _ => None,
                        };
                        let Some(ev) = room else {
                            full.push(target.clone());
                            continue;
                        };
                        changes.push(ev);
                    }
                }
                let mut rec = r.clone();
                rec.target = target.clone();
                match &target {
                    HaltTarget::Global => e.global = Some(rec.clone()),
                    HaltTarget::Principal(p) => {
                        e.principals.insert(p.clone(), rec.clone());
                    }
                }
                changes.push(HaltChange {
                    kind: HaltChangeKind::Engaged,
                    record: rec.clone(),
                    replaced: current.filter(|c| c.live(now)),
                    actor: rec.actor.clone(),
                    note: rec.note.clone(),
                    remote: Some(from.to_string()),
                    generation: 0,
                });
            }
            if !changes.is_empty() {
                generation = self.publish(&e);
            }
        }
        if skipped > 0 {
            self.not_kept_invalid
                .fetch_add(skipped as u64, Ordering::Relaxed);
            tracing::warn!(
                target: "shield::halt",
                peer = %from,
                skipped,
                "halts or releases from a peer not taken: a target, note or halt too large to keep"
            );
        }
        for t in &full {
            self.full(t, Some(from));
        }
        let n = changes.len();
        if n > 0 {
            self.kick();
            self.persist();
            self.report(changes, generation);
        }
        n
    }

    // ------------------------------------------------------------ persistence

    fn persistence_now(&self) -> Persistence {
        match &self.store {
            None => Persistence::MemoryOnly,
            Some(_) if self.dirty.load(Ordering::Acquire) => Persistence::Failed,
            Some(_) => Persistence::Saved,
        }
    }

    fn key(&self, store: &Store, create: bool) -> Result<Option<SealKey>, String> {
        let exists = std::fs::symlink_metadata(&store.key_file).is_ok();
        let base = if create && store.create_key {
            shield_history::crypto::load_or_create_key_file(&store.key_file)
        } else if !exists && store.create_key {
            return Ok(None);
        } else {
            shield_history::crypto::load_key_file(&store.key_file)
        };
        base.map(|b| Some(SealKey::derive(&b, SEAL_LABEL)))
            .map_err(|e| e.to_string())
    }

    /// What to write, and the changes it holds.
    fn body(&self) -> (FileBody, u64) {
        let e = lock(&self.entries);
        let changes = self.changes.load(Ordering::Acquire);
        let mut halts: Vec<HaltRecord> = e
            .global
            .iter()
            .chain(e.principals.values())
            .cloned()
            .collect();
        halts.sort_by_key(|r| r.target.to_string());
        let mut tombstones: Vec<HaltTombstone> = e
            .tombstones
            .iter()
            .map(|(t, at)| HaltTombstone {
                target: t.clone(),
                at_ms: *at,
            })
            .collect();
        tombstones.sort_by_key(|t| t.target.to_string());
        let pending_audit: Vec<HaltAudit> = lock(&self.pending_audit)
            .iter()
            .filter(|a| a.len() <= MAX_AUDIT_BYTES)
            .take(MAX_PENDING_AUDIT)
            .cloned()
            .collect();
        (
            FileBody {
                generation: self.record_gen.load(Ordering::Acquire),
                halts,
                tombstones,
                failsafe: e.failsafe.clone(),
                pending_audit,
            },
            changes,
        )
    }

    /// Writes the current state (see the module docs). Called after a
    /// change, off the async workers (it writes and syncs the whole
    /// record); calls that arrive while a write is in progress are served
    /// by one write after it.
    fn persist(&self) -> Persistence {
        let Some(store) = &self.store else {
            return Persistence::MemoryOnly;
        };
        let in_db = store.location == Location::Database;
        let wanted = self.changes.load(Ordering::Acquire);
        let _g = lock(&self.persist_lock);
        if self.written.load(Ordering::Acquire) >= wanted && !self.dirty.load(Ordering::Acquire) {
            return Persistence::Saved;
        }
        let (body, holds) = self.body();
        let result = self
            .key(store, true)
            .and_then(|k| k.ok_or_else(|| "no key".to_string()))
            .and_then(|k| sealed::seal(&body, &k))
            .and_then(|data| {
                // Never write what the next start could not read back.
                if data.len() as u64 > MAX_FILE_BYTES {
                    return Err(format!(
                        "the record would be larger than {MAX_FILE_BYTES} bytes"
                    ));
                }
                // The copy for the history database, also when the file
                // cannot be written.
                let data = Arc::new(data);
                self.keep_copy(body.generation, data.clone());
                match &store.location {
                    Location::File(path) => {
                        sealed::write_atomic(path, &data).map_err(|e| e.to_string())
                    }
                    // The binary writes it ([`Self::copy_written`]).
                    Location::Database => Ok(()),
                }
            });
        if in_db && result.is_ok() {
            self.written.fetch_max(holds, Ordering::AcqRel);
            return self.persistence_now();
        }
        self.writes.fetch_add(1, Ordering::Relaxed);
        let path = &store.location;
        match result {
            Ok(()) => {
                self.written.fetch_max(holds, Ordering::AcqRel);
                if self.dirty.swap(false, Ordering::AcqRel) {
                    tracing::info!(target: "shield::halt", path = %path, "halt record written again");
                }
                Persistence::Saved
            }
            Err(err) => {
                self.write_failures.fetch_add(1, Ordering::Relaxed);
                if !self.dirty.swap(true, Ordering::AcqRel) {
                    tracing::error!(target: "shield::halt", path = %path, error = %err, "cannot write the halt record; halts are in effect but are lost on a restart until a write succeeds");
                }
                Persistence::Failed
            }
        }
    }

    // ------------------------------------------------------------ the copy

    /// The binary writes the copy of the record to the history database and
    /// reports it ([`Self::copy_written`], [`Self::copy_failed`]): from now
    /// on an operator's change waits for the copy of its generation (at
    /// most [`COPY_WAIT`]) before it is reported done.
    pub fn attach_copy_writer(&self) {
        lock(&self.copy).attached = true;
    }

    /// The copy of generation `generation` is written to the history
    /// database (with the record kept there: the record is).
    pub fn copy_written(&self, generation: u64) {
        {
            let mut c = lock(&self.copy);
            c.written = c.written.max(generation);
            c.failing = false;
        }
        self.copy_cv.notify_all();
        if self.record_in_database() {
            self.writes.fetch_add(1, Ordering::Relaxed);
            let latest = lock(&self.sealed_copy).as_ref().map_or(0, |(g, _)| *g);
            if generation >= latest && self.dirty.swap(false, Ordering::AcqRel) {
                tracing::info!(target: "shield::halt", "halt record written to the history database again");
            }
        }
    }

    /// A write of the copy to the history database failed (with the record
    /// kept there: of the record).
    pub fn copy_failed(&self) {
        lock(&self.copy).failing = true;
        self.copy_cv.notify_all();
        if self.record_in_database() {
            self.writes.fetch_add(1, Ordering::Relaxed);
            self.write_failures.fetch_add(1, Ordering::Relaxed);
            self.dirty.store(true, Ordering::Release);
        }
    }

    /// How long an operator's change waits for its copy (default
    /// [`COPY_WAIT`]).
    pub fn set_copy_wait(&self, wait: Duration) {
        self.copy_wait_ms.store(
            u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// Whether a writer of the copy is attached ([`Self::attach_copy_writer`]).
    pub fn copy_writer_attached(&self) -> bool {
        lock(&self.copy).attached
    }

    /// The highest generation of the copy written to the history database
    /// (at startup: of the copy read there, when it verified).
    pub fn copy_generation(&self) -> u64 {
        lock(&self.copy).written
    }

    /// Waits, at most `wait` (blocking), until the copy of `generation` is
    /// written. False when it is not then, when its writes fail, or when
    /// no writer is attached.
    pub fn wait_for_copy(&self, generation: u64, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        let mut c = lock(&self.copy);
        loop {
            if !c.attached {
                return false;
            }
            if c.written >= generation {
                return true;
            }
            if c.failing {
                return false;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            c = self
                .copy_cv
                .wait_timeout(c, left)
                .map(|(g, _)| g)
                .unwrap_or_else(|e| e.into_inner().0);
        }
    }

    /// The persistence of an operator's change that led to `generation`,
    /// once its copy is written or [`COPY_WAIT`] has passed.
    fn confirm_copy(&self, persistence: Persistence, generation: u64) -> Persistence {
        let Some(store) = &self.store else {
            return persistence;
        };
        if !lock(&self.copy).attached {
            return persistence;
        }
        let wait = Duration::from_millis(self.copy_wait_ms.load(Ordering::Relaxed));
        let written = self.wait_for_copy(generation, wait);
        match (&store.location, written) {
            (Location::Database, true) => Persistence::Saved,
            (Location::Database, false) => Persistence::Failed,
            (Location::File(_), false) if persistence == Persistence::Saved => {
                Persistence::CopyPending
            }
            (Location::File(_), _) => persistence,
        }
    }

    /// The record in the history database refused at startup, once: the
    /// binary keeps it aside before the record of the fail-safe halt
    /// replaces it.
    pub fn take_rejected_record(&self) -> Option<Vec<u8>> {
        lock(&self.rejected).take()
    }

    /// Keeps `data`, the record sealed at `generation`, as the copy for
    /// the history database, unless a newer one is kept.
    fn keep_copy(&self, generation: u64, data: Arc<Vec<u8>>) {
        let mut c = lock(&self.sealed_copy);
        if c.as_ref().is_none_or(|(g, _)| *g <= generation) {
            *c = Some((generation, data));
        }
    }

    /// The latest record sealed and its generation (also when its write
    /// failed; at startup, the record read): the copy the binary keeps in
    /// the history database ([`Anchor`]). `None` before anything was read
    /// or written, or without persistence.
    pub fn sealed_copy(&self) -> Option<(u64, Arc<Vec<u8>>)> {
        lock(&self.sealed_copy).clone()
    }

    /// The record's generation now (one more with every change).
    pub fn record_generation(&self) -> u64 {
        self.record_gen.load(Ordering::Acquire)
    }

    /// Replaces the audit records of halt changes kept in the record until
    /// the audit trail takes them, and writes the record (the first
    /// [`MAX_PENDING_AUDIT`] are kept there; one larger than a record
    /// keeps stays in memory only). Called by the binary while its audit
    /// trail cannot be written, and with what is left once it can.
    pub fn set_pending_audit(&self, pending: Vec<HaltAudit>) -> Persistence {
        {
            let mut p = lock(&self.pending_audit);
            if *p == pending {
                return self.persistence_now();
            }
            *p = pending;
        }
        if self.store.is_none() {
            return Persistence::MemoryOnly;
        }
        self.changes.fetch_add(1, Ordering::AcqRel);
        self.persist()
    }

    /// The audit records kept in the record: restored with it at startup
    /// (for the binary to write to the audit trail), or set since.
    pub fn pending_audit(&self) -> Vec<HaltAudit> {
        lock(&self.pending_audit).clone()
    }

    /// Opens sealed record bytes with the configured key, else with an
    /// earlier one (`true`: to be sealed again).
    fn open_body(&self, store: &Store, data: &[u8]) -> Result<(FileBody, bool), String> {
        let opened = self
            .key(store, false)
            .map_err(|e| format!("its key file cannot be used ({e})"))
            .and_then(|k| match k {
                Some(k) => sealed::open::<FileBody>(data, &k),
                None => Err("cannot be verified: its key file is missing".into()),
            });
        match opened {
            Ok(body) => Ok((body, false)),
            Err(reason) => open_with_any(data, &store.previous_keys)
                .map(|b| (b, true))
                .ok_or(reason),
        }
    }

    /// Takes the halts, tombstones and fail-safe halt of `body` (expired
    /// halts left out) into `e`. Returns the number of halts taken.
    fn take_body(&self, e: &mut Entries, body: FileBody, now: i64) -> usize {
        let mut halts = 0;
        for r in body.halts {
            if !r.live(now) || r.origin == HaltOrigin::Failsafe {
                continue;
            }
            let target = self.canonical(&r.target);
            match &target {
                HaltTarget::Global => e.global = Some(r),
                HaltTarget::Principal(p) => {
                    if e.principals.len() >= MAX_HALTS {
                        continue;
                    }
                    e.principals.insert(p.clone(), r);
                }
            }
            halts += 1;
        }
        for t in body.tombstones {
            Self::remember_tombstone(e, self.canonical(&t.target), t.at_ms, now);
        }
        e.failsafe = body.failsafe;
        halts
    }

    /// The fail-safe halt engaged now for `reason`.
    fn failsafe_record(&self, reason: &str, now: i64) -> HaltRecord {
        HaltRecord {
            target: HaltTarget::Global,
            scope: HaltScope::All,
            since_ms: now,
            until_ms: None,
            origin: HaltOrigin::Failsafe,
            actor: "shield".into(),
            note: Some(truncate(reason, MAX_NOTE_CHARS)),
            node: self.node.clone(),
        }
    }

    /// Engages the fail-safe halt for `reason` at startup, over the halts
    /// of `base` (the newest record at hand, if any), keeps `pending` and
    /// writes the record, so a restart stays halted.
    fn engage_failsafe(
        &self,
        reason: &str,
        base: Option<FileBody>,
        pending: Vec<HaltAudit>,
        now: i64,
    ) -> usize {
        let record = self.failsafe_record(reason, now);
        let halts = {
            let mut e = lock(&self.entries);
            let halts = base.map_or(0, |b| self.take_body(&mut e, b, now));
            e.failsafe = Some(record);
            self.publish(&e);
            halts
        };
        *lock(&self.pending_audit) = pending;
        self.kick();
        self.persist();
        halts
    }

    /// Reads the record at startup (see the module docs), without
    /// comparing it with anything ([`Anchor::Unavailable`]). Call once,
    /// before traffic is served.
    pub fn restore(&self) -> RestoreOutcome {
        self.restore_anchored(&Anchor::Unavailable)
    }

    /// Reads the record at startup and compares it with what the history
    /// database holds of it (see the module docs). Call once, before
    /// traffic is served.
    pub fn restore_anchored(&self, anchor: &Anchor) -> RestoreOutcome {
        let Some(store) = &self.store else {
            return RestoreOutcome::NoStore;
        };
        let file = match &store.location {
            Location::File(path) => path,
            Location::Database => return self.restore_from_database(store, anchor),
        };
        let swept = sealed::sweep_stale_tmp(file);
        if swept > 0 {
            tracing::info!(target: "shield::halt", removed = swept, "removed stale halt record temp files");
        }
        let loaded = sealed::read(file, MAX_FILE_BYTES).and_then(|data| match data {
            None => Ok(None),
            Some(data) => self
                .open_body(store, &data)
                .map(|(body, rekeyed)| Some((body, rekeyed, data))),
        });
        let (checked, mut copy, audit_generation, copy_problem) = match anchor {
            Anchor::Unavailable => (false, None, 0, None),
            Anchor::Known {
                record,
                audit_generation,
                audit_digest,
            } => match record
                .as_deref()
                .map(|d| self.open_copy(store, d, *audit_generation, audit_digest.as_deref()))
            {
                None => (true, None, *audit_generation, None),
                Some(Ok(b)) => (true, Some(b), *audit_generation, None),
                Some(Err(reason)) => (true, None, *audit_generation, Some(reason)),
            },
        };
        // The history database holds that generation already.
        if let Some(c) = &copy {
            lock(&self.copy).written = c.generation;
        }
        let now = self.now_ms();
        // The generation continues from the newest one known.
        let file_gen = loaded
            .as_ref()
            .ok()
            .and_then(|l| l.as_ref())
            .map(|(b, _, _)| b.generation);
        let known = [
            file_gen,
            copy.as_ref().map(|b| b.generation),
            Some(audit_generation),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(0);
        self.record_gen.fetch_max(known, Ordering::AcqRel);
        let path = file.display();
        match loaded {
            Err(reason) => {
                let reason = format!("the halt record {reason}");
                // Keep a copy for inspection, then replace the file by one
                // that records the fail-safe halt (and the halts of the
                // copy in the history database, when there is one), so a
                // restart stays halted. When the new file cannot be
                // written the refused one stays in place, with the same
                // effect.
                let kept = sealed::copy_aside(file).ok();
                let pending = copy
                    .as_mut()
                    .map(|c| std::mem::take(&mut c.pending_audit))
                    .unwrap_or_default();
                self.engage_failsafe(&reason, copy, pending, now);
                tracing::error!(target: "shield::halt", path = %path, reason = %reason, "halt record refused: the service is halted (fail-safe) until an operator releases the global halt");
                RestoreOutcome::Failsafe { reason, kept }
            }
            Ok(None) if copy.is_none() && copy_problem.is_none() && audit_generation == 0 => {
                RestoreOutcome::Empty
            }
            Ok(None) => match copy {
                Some(c) => self.recover(store, None, c, audit_generation, Vec::new(), now),
                None => {
                    let reason = match copy_problem {
                        Some(p) => format!(
                            "the halt record {path} is missing and its copy in the history \
                             database {p}"
                        ),
                        None => format!(
                            "the halt record {path} is missing although the audit trail names \
                             its generation {audit_generation}"
                        ),
                    };
                    self.engage_failsafe(&reason, None, Vec::new(), now);
                    tracing::error!(target: "shield::halt", path = %path, reason = %reason, "halt record missing: the service is halted (fail-safe) until an operator releases the global halt");
                    RestoreOutcome::Failsafe { reason, kept: None }
                }
            },
            Ok(Some((mut body, rekeyed, data))) => {
                let g = body.generation;
                let pending = std::mem::take(&mut body.pending_audit);
                if let Some(c) = copy.take().filter(|c| c.generation > g) {
                    return self.recover(store, Some(g), c, audit_generation, pending, now);
                }
                if checked && audit_generation > g {
                    let mut reason = format!(
                        "the halt record {path} (generation {g}) is older than its audit trail \
                         (generation {audit_generation})"
                    );
                    if let Some(p) = &copy_problem {
                        reason.push_str(&format!(" and its copy in the history database {p}"));
                    }
                    let kept = sealed::copy_aside(file).ok();
                    self.engage_failsafe(&reason, Some(body), pending, now);
                    tracing::error!(target: "shield::halt", path = %path, reason = %reason, "halt record older than its audit trail: the service is halted (fail-safe) until an operator releases the global halt");
                    return RestoreOutcome::Failsafe { reason, kept };
                }
                if let Some(p) = &copy_problem {
                    tracing::warn!(
                        target: "shield::halt",
                        path = %path,
                        problem = %p,
                        "the copy of the halt record in the history database cannot be used; \
                         it is replaced by the record"
                    );
                }
                let (halts, failsafe) = {
                    let mut e = lock(&self.entries);
                    let halts = self.take_body(&mut e, body, now);
                    let failsafe = e.failsafe.is_some();
                    self.publish(&e);
                    (halts, failsafe)
                };
                *lock(&self.pending_audit) = pending;
                self.kick();
                if rekeyed {
                    let persistence = self.persist();
                    tracing::warn!(
                        target: "shield::halt",
                        path = %path,
                        ?persistence,
                        "the halt record was sealed with the previous key; restored and sealed \
                         again with the configured key"
                    );
                    return RestoreOutcome::Rekeyed { halts, failsafe };
                }
                self.keep_copy(g, Arc::new(data));
                RestoreOutcome::Restored { halts, failsafe }
            }
        }
    }

    /// Opens the copy `data` of the record in the history database and
    /// checks it against the checkpoint of the audit trail.
    fn open_copy(
        &self,
        store: &Store,
        data: &[u8],
        audit_generation: u64,
        audit_digest: Option<&str>,
    ) -> Result<FileBody, String> {
        let (body, _) = self.open_body(store, data)?;
        match digest_problem(data, body.generation, audit_generation, audit_digest) {
            Some(p) => Err(p),
            None => Ok(body),
        }
    }

    /// [`Self::restore_anchored`] of a record kept in the history database
    /// (the record is what `anchor` holds).
    fn restore_from_database(&self, store: &Store, anchor: &Anchor) -> RestoreOutcome {
        let now = self.now_ms();
        let Anchor::Known {
            record,
            audit_generation,
            audit_digest,
        } = anchor
        else {
            let reason = "the halt record is kept in the history database, which could not be \
                          read at this start"
                .to_string();
            // Nothing is written until a start with the database.
            self.dirty.store(true, Ordering::Release);
            self.engage_failsafe(&reason, None, Vec::new(), now);
            tracing::error!(target: "shield::halt", reason = %reason, "halt record unreadable: the service is halted (fail-safe) until an operator releases the global halt");
            return RestoreOutcome::Failsafe { reason, kept: None };
        };
        let audit_generation = *audit_generation;
        let opened = record.as_deref().map(|d| {
            self.open_body(store, d).and_then(|(body, rekeyed)| {
                match digest_problem(
                    d,
                    body.generation,
                    audit_generation,
                    audit_digest.as_deref(),
                ) {
                    Some(p) => Err(p),
                    None => Ok((body, rekeyed)),
                }
            })
        });
        let record_gen = match &opened {
            Some(Ok((b, _))) => b.generation,
            _ => 0,
        };
        self.record_gen
            .fetch_max(record_gen.max(audit_generation), Ordering::AcqRel);
        let refused = matches!(opened, Some(Err(_)));
        let failsafe = |reason: String, base: Option<FileBody>, pending: Vec<HaltAudit>| {
            if refused {
                *lock(&self.rejected) = record.clone();
            }
            self.engage_failsafe(&reason, base, pending, now);
            tracing::error!(target: "shield::halt", reason = %reason, "halt record refused: the service is halted (fail-safe) until an operator releases the global halt");
            RestoreOutcome::Failsafe { reason, kept: None }
        };
        match opened {
            None if audit_generation == 0 => RestoreOutcome::Empty,
            None => failsafe(
                format!(
                    "the halt record is missing from the history database although its audit \
                     trail names its generation {audit_generation}"
                ),
                None,
                Vec::new(),
            ),
            Some(Err(reason)) => failsafe(
                format!("the halt record in the history database {reason}"),
                None,
                Vec::new(),
            ),
            Some(Ok((mut body, rekeyed))) => {
                let g = body.generation;
                let pending = std::mem::take(&mut body.pending_audit);
                if audit_generation > g {
                    return failsafe(
                        format!(
                            "the halt record in the history database (generation {g}) is older \
                             than its audit trail (generation {audit_generation})"
                        ),
                        Some(body),
                        pending,
                    );
                }
                let (halts, failsafe) = {
                    let mut e = lock(&self.entries);
                    let halts = self.take_body(&mut e, body, now);
                    let failsafe = e.failsafe.is_some();
                    self.publish(&e);
                    (halts, failsafe)
                };
                *lock(&self.pending_audit) = pending;
                self.kick();
                if rekeyed {
                    self.persist();
                    tracing::warn!(target: "shield::halt", "the halt record was sealed with the previous key; restored and sealed again with the configured key");
                    return RestoreOutcome::Rekeyed { halts, failsafe };
                }
                if let Some(d) = record {
                    lock(&self.copy).written = g;
                    self.keep_copy(g, Arc::new(d.clone()));
                }
                RestoreOutcome::Restored { halts, failsafe }
            }
        }
    }

    /// Restores the halts of `copy` (the record in the history database),
    /// newer than the record file (generation `file_gen`, `None`: missing),
    /// and writes the record again.
    fn recover(
        &self,
        store: &Store,
        file_gen: Option<u64>,
        mut copy: FileBody,
        audit_generation: u64,
        mut pending: Vec<HaltAudit>,
        now: i64,
    ) -> RestoreOutcome {
        let path = &store.location;
        let copy_gen = copy.generation;
        let mut reason = match file_gen {
            None => format!(
                "the halt record {path} is missing, but the history database holds its copy \
                 (generation {copy_gen})"
            ),
            Some(g) => format!(
                "the halt record {path} (generation {g}) is older than its copy in the history \
                 database (generation {copy_gen})"
            ),
        };
        reason.push_str(
            ": it was deleted or replaced by an older copy, unless a write of it failed; the \
             halts in effect were restored from the copy",
        );
        let behind = audit_generation > copy_gen;
        if behind {
            reason.push_str(&format!(
                "; the audit trail names a newer generation still ({audit_generation}): every \
                 request is refused until an operator releases the halt of global"
            ));
        }
        for a in std::mem::take(&mut copy.pending_audit) {
            if !pending.iter().any(|p| p.id == a.id) {
                pending.push(a);
            }
        }
        let (halts, failsafe) = {
            let mut e = lock(&self.entries);
            let halts = self.take_body(&mut e, copy, now);
            if behind {
                e.failsafe = Some(self.failsafe_record(&reason, now));
            }
            let failsafe = e.failsafe.is_some();
            self.publish(&e);
            (halts, failsafe)
        };
        *lock(&self.pending_audit) = pending;
        self.kick();
        let persistence = self.persist();
        tracing::error!(
            target: "shield::halt",
            path = %path,
            halts,
            failsafe,
            ?persistence,
            "{reason}"
        );
        RestoreOutcome::Recovered {
            halts,
            failsafe,
            reason,
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

impl HaltSwitch for HaltBoard {
    fn check(&self, who: &HaltSubject<'_>, agentic: bool) -> Option<HaltHit> {
        if !self.engaged.load(Ordering::Acquire) {
            return None;
        }
        let agentic = agentic || (!self.agent_principals.is_empty() && self.listed_agent(who));
        let v = self.view.load();
        let now = if v.expiring { self.now_ms() } else { 0 };
        let mut hit: Option<HaltHit> = None;
        consider(&mut hit, v.global.as_ref(), now, agentic, || {
            HaltTarget::Global
        });
        if hit.as_ref().is_some_and(|h| h.scope == HaltScope::All) {
            return hit;
        }
        if let Some(u) = who.user_id {
            consider(&mut hit, v.users.get(u), now, agentic, || {
                HaltTarget::Principal(Principal::User(u.to_string()))
            });
        }
        if let Some(k) = who.key_id {
            consider(&mut hit, v.keys.get(k), now, agentic, || {
                HaltTarget::Principal(Principal::Key(k.to_string()))
            });
        }
        if let Some(ip) = who.ip.filter(|_| !v.ips.is_empty()) {
            let ip = aggregate_ip(ip, self.ipv6_prefix);
            consider(&mut hit, v.ips.get(&ip), now, agentic, || {
                HaltTarget::Principal(Principal::Ip(ip))
            });
        }
        hit
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn egress_without_token(&self) -> Option<HaltHit> {
        if !self.refuse_tokenless_egress || !self.engaged.load(Ordering::Acquire) {
            return None;
        }
        // The strictest principal halt in effect (every egress connection
        // is agent traffic). Only for connections without a token, with
        // this option on: a walk over the halts is fine.
        let v = self.view.load();
        let now = if v.expiring { self.now_ms() } else { 0 };
        // `halt.egress_without_token_halts: operator`: automatic halts do
        // not count.
        let counts = |s: &&Slot| s.operator || !self.tokenless_egress_operator_only;
        let mut hit: Option<HaltHit> = None;
        for (k, s) in &v.keys {
            consider(&mut hit, Some(s).filter(counts), now, true, || {
                HaltTarget::Principal(Principal::Key(k.clone()))
            });
        }
        for (u, s) in &v.users {
            consider(&mut hit, Some(s).filter(counts), now, true, || {
                HaltTarget::Principal(Principal::User(u.clone()))
            });
        }
        for (ip, s) in &v.ips {
            consider(&mut hit, Some(s).filter(counts), now, true, || {
                HaltTarget::Principal(Principal::Ip(*ip))
            });
        }
        hit
    }

    fn observe(&self, observer: HaltObserver) {
        lock(&self.observers).push(observer);
    }

    fn refused(&self, hit: &HaltHit) {
        let c = match (hit.target.is_global(), hit.scope) {
            (true, HaltScope::All) => &self.refusals.global_all,
            (true, HaltScope::Agents) => &self.refusals.global_agents,
            (false, HaltScope::All) => &self.refusals.principal_all,
            (false, HaltScope::Agents) => &self.refusals.principal_agents,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }

    fn auto_target(&self, source: &Source) -> Option<Principal> {
        let blocks = self.automatic_names.get()?.upgrade()?;
        let target = blocks.resolve_target(source)?;
        (!blocks.never_automatic(source, &target)).then_some(target)
    }

    fn engage_auto(&self, req: AutoHalt) -> bool {
        let until = req.duration.filter(|d| !d.is_zero()).and_then(|d| {
            let ms = i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
            datetime::from_unix_millis(self.now_ms().saturating_add(ms))
        });
        let target = HaltTarget::Principal(req.principal);
        let shown = target.to_string();
        let note: String = req.note.chars().take(MAX_NOTE_CHARS).collect();
        match self.engage(Engage {
            target,
            scope: req.scope,
            until,
            origin: HaltOrigin::Auto,
            actor: req.actor.clone(),
            note: (!note.is_empty()).then_some(note),
        }) {
            Ok(e) => e.changed,
            Err(err) => {
                tracing::error!(
                    target: "shield::halt",
                    halted = %shown,
                    actor = %req.actor,
                    error = %err,
                    "automatic halt could not be engaged"
                );
                false
            }
        }
    }
}

/// Keeps in `hit` the stricter of it and the halt in `slot`, when that
/// one is in effect and stops the request.
fn consider(
    hit: &mut Option<HaltHit>,
    slot: Option<&Slot>,
    now: i64,
    agentic: bool,
    target: impl FnOnce() -> HaltTarget,
) {
    let Some(s) = slot else { return };
    if !s.live(now) || !s.scope.stops(agentic) {
        return;
    }
    if hit.as_ref().is_none_or(|h| s.scope > h.scope) {
        *hit = Some(HaltHit {
            target: target(),
            scope: s.scope,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Changes made while a write is in progress are written together,
    /// by the first call that gets to write after it.
    #[test]
    fn writes_waiting_for_one_in_progress_are_coalesced() {
        let dir = tempfile::tempdir().unwrap();
        let b = Arc::new(HaltBoard::new().with_store(
            dir.path().join(HALT_FILE),
            dir.path().join("responses-state.key"),
            true,
        ));
        assert_eq!(b.restore(), RestoreOutcome::Empty);
        let in_progress = lock(&b.persist_lock);
        let threads: Vec<_> = (0..4)
            .map(|i| {
                let b = b.clone();
                std::thread::spawn(move || {
                    b.engage(Engage {
                        target: format!("key:k{i}").parse().unwrap(),
                        scope: HaltScope::All,
                        until: None,
                        origin: HaltOrigin::Manual,
                        actor: "ops".into(),
                        note: None,
                    })
                    .unwrap()
                    .persistence
                })
            })
            .collect();
        while b.list().len() < 4 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        drop(in_progress);
        for t in threads {
            assert_eq!(t.join().unwrap(), Persistence::Saved);
        }
        assert_eq!(b.stats().writes, 1, "one write for the four changes");
        let again = HaltBoard::new().with_store(
            dir.path().join(HALT_FILE),
            dir.path().join("responses-state.key"),
            true,
        );
        assert_eq!(
            again.restore(),
            RestoreOutcome::Restored {
                halts: 4,
                failsafe: false
            }
        );
    }
}
