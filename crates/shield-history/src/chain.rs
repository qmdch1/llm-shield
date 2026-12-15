//! Keyed tamper-evident chains (audit M14).
//!
//! Four chains are kept, all HMAC-SHA256 with the chain key
//! ([`crate::crypto::ChainKey`], loaded from a 0600 key file):
//!
//! - `events` (with findings), see [`crate::record::chain_hash`];
//! - `block_history` and `admin_access_log`, see
//!   [`crate::record::aux_chain_hash`]. `block_history.event_id` is a
//!   back-link filled in after the row is written and is not covered;
//! - `request_log` (the access records: who, when, from where, what, with
//!   which result), also [`crate::record::aux_chain_hash`] over every
//!   stored column (see [`RequestLogContent`]). The request-log writer
//!   task hashes a batch and commits it together with the rows; the
//!   previous row's hash is not stored again (verification walks the rows
//!   in `seq` order). Rows written before schema v5 stay unchained and are
//!   reported as `legacy_unchained`; their number and newest timestamp at
//!   the upgrade are sealed with the key (`request_log_legacy[_seal]`), so
//!   an unchained row inserted later is reported, not counted as legacy.
//!   Its retention cuts a prefix in chain order (rows are written when the
//!   response is done, so `ts` is not chain order): a row older than the
//!   cut is kept until every row before it in the chain is older too.
//!
//! Retention deletes a contiguous prefix of each chain and stores a signed
//! anchor (`seq:hash:mac`), so a deleted prefix cannot be replaced by a
//! forged genesis. Verification reads each chain in pages, as separate
//! statements, while retention keeps running (writers are never held up by
//! a walk): rows that retention removed ahead of a walk are skipped up to
//! the new signed anchor, as a walk started afterwards would; a gap or a
//! changed row that no signed anchor covers is still reported. Truncation of the newest rows is caught by comparing
//! against chain heads the attacker cannot forge:
//!
//! - the live heads held in memory by the running process;
//! - signed [`Checkpoint`]s, emitted periodically to the logs
//!   (`target: shield::audit`), to the notify outbox as a
//!   `system.checkpoint` event and to the `meta` table; an operator can
//!   also pass a checkpoint taken from the logs / webhook receiver to
//!   [`crate::HistoryStore::verify_chain_against`].
//!
//! The latest checkpoint is also kept in a file next to the chain key
//! (`<chain key file>.checkpoint`, mode 0600, written atomically). Start-up
//! and every verification compare the DB against it, so deleting the chain
//! tail together with the `meta` row is detected; a missing file next to a
//! DB with chained rows and no stored checkpoint fails verification too.
//! No new checkpoint is written while verification fails, so a truncated
//! chain is never re-anchored.
//!
//! Someone with write access to both the DB and the key/checkpoint files
//! can still roll everything back; only an externally kept checkpoint
//! (webhook receiver, log archive) detects that.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::any::AnyRow;
use sqlx::Row;

use crate::crypto::ChainKey;
use crate::record::{
    aux_chain_hash, canonical_json, chain_hash, legacy_chain_hash, EVENTS_CHAIN, GENESIS_HASH,
};
use crate::store::{event_from_row, HistoryStore, EVENT_COLS};
use crate::HistoryError;

/// Chain name of `block_history`.
pub const BLOCK_HISTORY_CHAIN: &str = "block_history";
/// Chain name of `admin_access_log`.
pub const ADMIN_ACCESS_CHAIN: &str = "admin_access_log";
/// Auxiliary chained tables kept (and pruned) together with the events.
pub const AUX_CHAINS: [&str; 2] = [BLOCK_HISTORY_CHAIN, ADMIN_ACCESS_CHAIN];
/// Chain name of `request_log` (the access records).
pub const REQUEST_LOG_CHAIN: &str = "request_log";
/// Every chain reported in [`crate::VerifyReport::tables`], in report
/// order. Their live heads are kept in memory by the store.
pub const TABLE_CHAINS: [&str; 3] = [BLOCK_HISTORY_CHAIN, ADMIN_ACCESS_CHAIN, REQUEST_LOG_CHAIN];

pub(crate) const META_CHECKPOINT: &str = "chain_checkpoint";
pub(crate) const META_LEGACY_SEQ: &str = "legacy_chain_seq";
pub(crate) const META_LEGACY_SEAL: &str = "legacy_chain_seal";
/// `<rows>:<max ts>` of the unchained access records found by migration
/// 0005 (absent when there were none).
pub(crate) const META_REQUEST_LOG_LEGACY: &str = "request_log_legacy";
/// HMAC of [`META_REQUEST_LOG_LEGACY`], written on the first start.
pub(crate) const META_REQUEST_LOG_LEGACY_SEAL: &str = "request_log_legacy_seal";

/// Meta key of a chain's retention anchor.
pub(crate) fn anchor_key(chain: &str) -> String {
    if chain == EVENTS_CHAIN {
        "chain_anchor".into()
    } else {
        format!("chain_anchor:{chain}")
    }
}

/// `seq:hash:mac` with `mac = HMAC(key, "anchor" | chain | seq | hash)`.
pub(crate) fn sign_anchor(key: &ChainKey, chain: &str, seq: i64, hash: &str) -> String {
    let s = seq.to_string();
    let mac = key.sign(&[b"anchor", chain.as_bytes(), s.as_bytes(), hash.as_bytes()]);
    format!("{seq}:{hash}:{mac}")
}

/// A parsed anchor. `signed` is `Some(valid)` for the 3-part form and
/// `None` for the unsigned pre-HMAC form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Anchor {
    pub seq: i64,
    pub hash: String,
    pub signed: Option<bool>,
}

pub(crate) fn parse_anchor(key: &ChainKey, chain: &str, v: &str) -> Option<Anchor> {
    let mut parts = v.splitn(3, ':');
    let seq: i64 = parts.next()?.parse().ok()?;
    let hash = parts.next()?.to_string();
    let signed = parts.next().map(|mac| {
        let s = seq.to_string();
        key.verify(
            &[b"anchor", chain.as_bytes(), s.as_bytes(), hash.as_bytes()],
            mac,
        )
    });
    Some(Anchor { seq, hash, signed })
}

pub(crate) fn legacy_seal(key: &ChainKey, seq: i64, hash: &str) -> String {
    let s = seq.to_string();
    key.sign(&[
        b"legacy",
        EVENTS_CHAIN.as_bytes(),
        s.as_bytes(),
        hash.as_bytes(),
    ])
}

fn legacy_seal_ok(key: &ChainKey, seq: i64, hash: &str, seal: &str) -> bool {
    let s = seq.to_string();
    key.verify(
        &[
            b"legacy",
            EVENTS_CHAIN.as_bytes(),
            s.as_bytes(),
            hash.as_bytes(),
        ],
        seal,
    )
}

/// The unchained access records found by migration 0005.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RequestLogLegacy {
    pub rows: i64,
    /// Newest `ts` (unix ms) among them.
    pub max_ts: i64,
}

pub(crate) fn parse_request_log_legacy(v: &str) -> Option<RequestLogLegacy> {
    let (rows, max_ts) = v.split_once(':')?;
    Some(RequestLogLegacy {
        rows: rows.parse().ok()?,
        max_ts: max_ts.parse().ok()?,
    })
}

/// `HMAC(key, "legacy" | "request_log" | "<rows>:<max ts>")`.
pub(crate) fn request_log_legacy_seal(key: &ChainKey, value: &str) -> String {
    key.sign(&[b"legacy", REQUEST_LOG_CHAIN.as_bytes(), value.as_bytes()])
}

fn request_log_legacy_seal_ok(key: &ChainKey, value: &str, seal: &str) -> bool {
    key.verify(
        &[b"legacy", REQUEST_LOG_CHAIN.as_bytes(), value.as_bytes()],
        seal,
    )
}

/// Head of one chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainHead {
    pub chain: String,
    pub seq: i64,
    pub head: String,
}

/// Signed snapshot of every chain head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub version: u32,
    pub node: String,
    /// RFC 3339 time of the checkpoint.
    pub ts: String,
    pub heads: Vec<ChainHead>,
    /// `hex(HMAC-SHA256(key, "checkpoint" | canonical_json({version, node, ts, heads})))`.
    pub mac: String,
}

impl Checkpoint {
    fn content(version: u32, node: &str, ts: &str, heads: &[ChainHead]) -> String {
        canonical_json(&json!({
            "version": version,
            "node": node,
            "ts": ts,
            "heads": heads,
        }))
    }

    pub fn sign(key: &ChainKey, node: &str, ts: &str, heads: Vec<ChainHead>) -> Self {
        let mac = key.sign(&[b"checkpoint", Self::content(1, node, ts, &heads).as_bytes()]);
        Self {
            version: 1,
            node: node.to_string(),
            ts: ts.to_string(),
            heads,
            mac,
        }
    }

    pub fn verify_mac(&self, key: &ChainKey) -> bool {
        key.verify(
            &[
                b"checkpoint",
                Self::content(self.version, &self.node, &self.ts, &self.heads).as_bytes(),
            ],
            &self.mac,
        )
    }

    pub fn head(&self, chain: &str) -> Option<&ChainHead> {
        self.heads.iter().find(|h| h.chain == chain)
    }
}

/// Verification result of one auxiliary chain.
#[derive(Debug, Clone, Serialize)]
pub struct TableReport {
    pub chain: String,
    pub ok: bool,
    pub checked: u64,
    pub first_seq: Option<i64>,
    pub last_seq: Option<i64>,
    pub broken_id: Option<String>,
    pub broken_seq: Option<i64>,
    pub reason: Option<String>,
    /// Rows written before the chain existed (migration 0002 for
    /// `block_history` / `admin_access_log`, 0005 for `request_log`); not
    /// covered by the chain.
    pub legacy_unchained: i64,
    /// Incremental runs: seq of the checkpoint head the walk started after.
    pub verified_from_seq: Option<i64>,
}

/// A head the chain must contain (live head or checkpoint).
#[derive(Debug, Clone)]
pub(crate) struct Expected {
    pub source: String,
    pub seq: i64,
    pub head: String,
}

// ------------------------------------------------------------------ aux rows

/// Canonical content of a `block_history` row (everything but `event_id`
/// and the chain columns).
#[allow(clippy::too_many_arguments)]
pub(crate) fn block_history_content(
    id: &str,
    target: &str,
    request_id: Option<&str>,
    action: &str,
    level: Option<i64>,
    until: Option<&str>,
    actor: &str,
    note: Option<&str>,
    ts: i64,
    seq: i64,
) -> Value {
    json!({
        "id": id, "target": target, "request_id": request_id, "action": action,
        "level": level, "until": until, "actor": actor, "note": note, "ts": ts, "seq": seq,
    })
}

/// Hashed content of an `admin_access_log` row. `client_ip` is part of it
/// only when the row has one: rows written before schema v4 (no address)
/// keep the content, and the hash, they were chained with.
#[allow(clippy::too_many_arguments)]
pub(crate) fn admin_access_content(
    id: &str,
    ts: i64,
    admin_id: &str,
    endpoint: &str,
    query: Option<&str>,
    status: Option<i64>,
    seq: i64,
    client_ip: Option<&str>,
) -> Value {
    let mut content = json!({
        "id": id, "ts": ts, "admin_id": admin_id, "endpoint": endpoint,
        "query": query, "status": status, "seq": seq,
    });
    if let Some(ip) = client_ip {
        content["client_ip"] = json!(ip);
    }
    content
}

/// Hashed content of a `request_log` row: every stored column but the
/// chain's own `hash`. Its canonical JSON is the one of [`Self::value`]
/// (sorted keys, no whitespace), written directly without building a
/// [`Value`] because the request-log writer hashes every access record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestLogContent<'a> {
    pub request_id: &'a str,
    /// When the request arrived (unix ms).
    pub ts: i64,
    pub key_id: Option<&'a str>,
    pub user_id: Option<&'a str>,
    pub client_ip: Option<&'a str>,
    pub model: Option<&'a str>,
    pub path: Option<&'a str>,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub latency_ms: Option<i64>,
    pub status: Option<i64>,
    pub verdict: &'a str,
    pub seq: i64,
}

/// A JSON value of [`RequestLogContent`].
enum Field<'a> {
    Str(Option<&'a str>),
    Int(Option<i64>),
}

impl<'a> RequestLogContent<'a> {
    /// Fields in canonical (sorted) key order.
    fn fields(&self) -> [(&'static str, Field<'a>); 13] {
        [
            ("client_ip", Field::Str(self.client_ip)),
            ("completion_tokens", Field::Int(self.completion_tokens)),
            ("key_id", Field::Str(self.key_id)),
            ("latency_ms", Field::Int(self.latency_ms)),
            ("model", Field::Str(self.model)),
            ("path", Field::Str(self.path)),
            ("prompt_tokens", Field::Int(self.prompt_tokens)),
            ("request_id", Field::Str(Some(self.request_id))),
            ("seq", Field::Int(Some(self.seq))),
            ("status", Field::Int(self.status)),
            ("ts", Field::Int(Some(self.ts))),
            ("user_id", Field::Str(self.user_id)),
            ("verdict", Field::Str(Some(self.verdict))),
        ]
    }

    /// The content as a JSON object.
    pub fn value(&self) -> Value {
        let mut m = serde_json::Map::new();
        for (k, f) in self.fields() {
            let v = match f {
                Field::Str(s) => json!(s),
                Field::Int(i) => json!(i),
            };
            m.insert(k.to_string(), v);
        }
        Value::Object(m)
    }

    /// `canonical_json(&self.value())`, byte for byte.
    pub fn canonical(&self) -> Vec<u8> {
        use std::io::Write;
        let mut out = Vec::with_capacity(320);
        out.push(b'{');
        for (i, (k, f)) in self.fields().into_iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.push(b'"');
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b"\":");
            match f {
                Field::Str(None) | Field::Int(None) => out.extend_from_slice(b"null"),
                // Same escaping as `canonical_json` (serde_json strings).
                Field::Str(Some(s)) => {
                    let _ = serde_json::to_writer(&mut out, s);
                }
                Field::Int(Some(n)) => {
                    let _ = write!(out, "{n}");
                }
            }
        }
        out.push(b'}');
        out
    }

    /// Chain hash of the row after `prev_hash`; equal to
    /// `aux_chain_hash(key, "request_log", prev_hash, &self.value())`.
    pub fn chain_hash(&self, key: &ChainKey, prev_hash: &str) -> String {
        key.sign(&[
            REQUEST_LOG_CHAIN.as_bytes(),
            prev_hash.as_bytes(),
            &self.canonical(),
        ])
    }
}

/// Columns of `request_log` in the order the writer inserts them.
pub(crate) const REQUEST_LOG_COLS: &str = "request_id, ts, key_id, user_id, client_ip, model, \
    path, prompt_tokens, completion_tokens, latency_ms, status, verdict, seq, hash";

/// Hashed content of a stored row.
enum Content {
    Json(Value),
    /// Canonical JSON already written (`request_log`).
    Canonical(Vec<u8>),
}

struct AuxRow {
    id: String,
    seq: i64,
    /// `None` for chains that do not store it (`request_log`).
    prev_hash: Option<String>,
    hash: String,
    content: Content,
}

impl AuxRow {
    fn expected_hash(&self, key: &ChainKey, chain: &str, prev_hash: &str) -> String {
        match &self.content {
            Content::Json(v) => aux_chain_hash(key, chain, prev_hash, v),
            Content::Canonical(c) => key.sign(&[chain.as_bytes(), prev_hash.as_bytes(), c]),
        }
    }
}

fn request_log_row(r: &AnyRow) -> Result<AuxRow, sqlx::Error> {
    let id: String = r.try_get("request_id")?;
    let seq: i64 = r.try_get("seq")?;
    let key_id: Option<String> = r.try_get("key_id")?;
    let user_id: Option<String> = r.try_get("user_id")?;
    let client_ip: Option<String> = r.try_get("client_ip")?;
    let model: Option<String> = r.try_get("model")?;
    let path: Option<String> = r.try_get("path")?;
    let verdict: String = r.try_get("verdict")?;
    let canonical = RequestLogContent {
        request_id: &id,
        ts: r.try_get("ts")?,
        key_id: key_id.as_deref(),
        user_id: user_id.as_deref(),
        client_ip: client_ip.as_deref(),
        model: model.as_deref(),
        path: path.as_deref(),
        prompt_tokens: r.try_get("prompt_tokens")?,
        completion_tokens: r.try_get("completion_tokens")?,
        latency_ms: r.try_get("latency_ms")?,
        status: r.try_get("status")?,
        verdict: &verdict,
        seq,
    }
    .canonical();
    Ok(AuxRow {
        seq,
        prev_hash: None,
        hash: r.try_get::<Option<String>, _>("hash")?.unwrap_or_default(),
        content: Content::Canonical(canonical),
        id,
    })
}

fn aux_row(chain: &str, r: &AnyRow) -> Result<AuxRow, sqlx::Error> {
    if chain == REQUEST_LOG_CHAIN {
        return request_log_row(r);
    }
    let seq: i64 = r.try_get("seq")?;
    let id: String = r.try_get("id")?;
    let content = if chain == BLOCK_HISTORY_CHAIN {
        block_history_content(
            &id,
            &r.try_get::<String, _>("target")?,
            r.try_get::<Option<String>, _>("request_id")?.as_deref(),
            &r.try_get::<String, _>("action")?,
            r.try_get::<Option<i64>, _>("level")?,
            r.try_get::<Option<String>, _>("until")?.as_deref(),
            &r.try_get::<String, _>("actor")?,
            r.try_get::<Option<String>, _>("note")?.as_deref(),
            r.try_get::<i64, _>("ts")?,
            seq,
        )
    } else {
        admin_access_content(
            &id,
            r.try_get::<i64, _>("ts")?,
            &r.try_get::<String, _>("admin_id")?,
            &r.try_get::<String, _>("endpoint")?,
            r.try_get::<Option<String>, _>("query")?.as_deref(),
            r.try_get::<Option<i64>, _>("status")?,
            seq,
            r.try_get::<Option<String>, _>("client_ip")?.as_deref(),
        )
    };
    Ok(AuxRow {
        id,
        seq,
        prev_hash: Some(
            r.try_get::<Option<String>, _>("prev_hash")?
                .unwrap_or_default(),
        ),
        hash: r.try_get::<Option<String>, _>("hash")?.unwrap_or_default(),
        content: Content::Json(content),
    })
}

fn aux_cols(chain: &str) -> &'static str {
    if chain == BLOCK_HISTORY_CHAIN {
        "id, target, request_id, action, level, until, actor, note, ts, seq, prev_hash, hash"
    } else if chain == REQUEST_LOG_CHAIN {
        REQUEST_LOG_COLS
    } else {
        "id, ts, admin_id, endpoint, query, status, seq, prev_hash, hash, client_ip"
    }
}

/// Rows per page of a verification walk.
fn page_rows(chain: &str) -> i64 {
    if chain == REQUEST_LOG_CHAIN {
        2000
    } else {
        500
    }
}

/// Debug builds only: makes the verification walk of one chain read pages
/// of `page_rows` rows and stop once after its first page until the test
/// resumes it (verification against concurrent retention).
#[cfg(debug_assertions)]
pub(crate) struct WalkHook {
    chain: String,
    page_rows: i64,
    /// Stop after reading the first page of events, before their findings
    /// (instead of between two pages).
    before_findings: bool,
    #[allow(clippy::type_complexity)]
    pause: std::sync::Mutex<
        Option<(
            tokio::sync::oneshot::Sender<i64>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
}

/// Debug builds only: a verification walk stopped between two pages by
/// [`HistoryStore::pause_walk_for_tests`].
#[doc(hidden)]
#[cfg(debug_assertions)]
pub struct WalkPause {
    reached: tokio::sync::oneshot::Receiver<i64>,
    resume: tokio::sync::oneshot::Sender<()>,
}

#[cfg(debug_assertions)]
impl WalkPause {
    /// Waits until the walk stopped after its first page; returns the seq
    /// of the last row it verified.
    pub async fn paused(&mut self) -> i64 {
        (&mut self.reached)
            .await
            .expect("the verification walk ended before its first page")
    }

    /// Lets the walk read its next page.
    pub fn resume(self) {
        let _ = self.resume.send(());
    }
}

// ------------------------------------------------------------------ store side

/// State of the checkpoint file kept outside the database.
pub(crate) enum CheckpointFile {
    /// No file configured (in-memory DB, no key file).
    Disabled,
    Missing,
    Present(Checkpoint),
    Invalid(String),
}

impl HistoryStore {
    /// Debug builds only: the next verification walk of `chain` reads pages
    /// of `page_rows` rows and stops after its first page until
    /// [`WalkPause::resume`].
    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn pause_walk_for_tests(&self, chain: &str, page_rows: i64) -> WalkPause {
        self.set_walk_hook(chain, page_rows, false)
    }

    /// Debug builds only: the next walk of the events chain reads pages of
    /// `page_rows` rows and stops after reading its first page, before the
    /// findings of those events, until [`WalkPause::resume`].
    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn pause_walk_before_findings_for_tests(&self, page_rows: i64) -> WalkPause {
        self.set_walk_hook(EVENTS_CHAIN, page_rows, true)
    }

    #[cfg(debug_assertions)]
    fn set_walk_hook(&self, chain: &str, page_rows: i64, before_findings: bool) -> WalkPause {
        let (reached_tx, reached) = tokio::sync::oneshot::channel();
        let (resume, resume_rx) = tokio::sync::oneshot::channel();
        *self
            .inner
            .walk_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(std::sync::Arc::new(WalkHook {
            chain: chain.to_string(),
            page_rows: page_rows.max(1),
            before_findings,
            pause: std::sync::Mutex::new(Some((reached_tx, resume_rx))),
        }));
        WalkPause { reached, resume }
    }

    #[cfg(debug_assertions)]
    fn walk_hook(&self, chain: &str) -> Option<std::sync::Arc<WalkHook>> {
        self.inner
            .walk_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|h| h.chain == chain)
    }

    /// Rows per page of a walk of `chain`.
    fn walk_page_rows(&self, chain: &str) -> i64 {
        #[cfg(debug_assertions)]
        if let Some(h) = self.walk_hook(chain) {
            return h.page_rows;
        }
        page_rows(chain)
    }

    /// Called by a walk between two pages (`findings`: after reading a page
    /// of events, before their findings), with no connection held.
    async fn walk_pause_point(&self, chain: &str, findings: bool, last_seq: i64) {
        #[cfg(debug_assertions)]
        {
            let hook = self
                .walk_hook(chain)
                .filter(|h| h.before_findings == findings);
            let pause = hook.and_then(|h| h.pause.lock().unwrap_or_else(|e| e.into_inner()).take());
            if let Some((reached, resume)) = pause {
                let _ = reached.send(last_seq);
                let _ = resume.await;
            }
        }
        #[cfg(not(debug_assertions))]
        let _ = (chain, findings, last_seq);
    }

    pub(crate) fn checkpoint_file_enabled(&self) -> bool {
        self.inner.checkpoint_file.is_some()
    }

    pub(crate) fn read_checkpoint_file(&self) -> CheckpointFile {
        let Some(path) = &self.inner.checkpoint_file else {
            return CheckpointFile::Disabled;
        };
        match std::fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str::<Checkpoint>(&text) {
                Ok(cp) => CheckpointFile::Present(cp),
                Err(e) => CheckpointFile::Invalid(format!(
                    "checkpoint file {} is malformed: {e}",
                    path.display()
                )),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => CheckpointFile::Missing,
            Err(e) => CheckpointFile::Invalid(format!(
                "cannot read checkpoint file {}: {e}",
                path.display()
            )),
        }
    }

    /// Atomically replaces the checkpoint file (temp file, mode 0600,
    /// fsync, rename, directory fsync).
    pub(crate) fn write_checkpoint_file(&self, cp: &Checkpoint) -> Result<(), HistoryError> {
        let Some(path) = &self.inner.checkpoint_file else {
            return Ok(());
        };
        let json = serde_json::to_string(cp)
            .map_err(|e| HistoryError::Internal(format!("checkpoint encode: {e}")))?;
        crate::fsutil::write_atomic(path, json.as_bytes(), true)
            .map_err(|e| HistoryError::Internal(format!("checkpoint file {}: {e}", path.display())))
    }

    /// Moves the checkpoint file aside (`<file>.ahead-<unix ms>`), keeping it
    /// as evidence. Returns the new path.
    pub(crate) fn move_checkpoint_file_aside(&self) -> Result<std::path::PathBuf, HistoryError> {
        let Some(path) = &self.inner.checkpoint_file else {
            return Err(HistoryError::Internal("no checkpoint file".into()));
        };
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".ahead-{}", crate::clock::to_ms(self.now())));
        let aside = std::path::PathBuf::from(name);
        std::fs::rename(path, &aside).map_err(|e| {
            HistoryError::Internal(format!("cannot move {} aside: {e}", path.display()))
        })?;
        if let Some(dir) = path.parent() {
            crate::fsutil::sync_dir(dir);
        }
        Ok(aside)
    }

    /// Start-up check: chained rows without any checkpoint outside the
    /// chain itself (no stored checkpoint, no checkpoint file) mean the
    /// tail and its checkpoints may have been deleted. Sets a flag that
    /// makes [`Self::verify_chain_against`] fail until a baseline exists.
    pub(crate) async fn check_baseline(&self) -> Result<(), HistoryError> {
        let missing = matches!(self.read_checkpoint_file(), CheckpointFile::Missing)
            && self.latest_checkpoint().await?.is_none()
            && self.has_chained_rows().await?;
        self.inner
            .baseline_missing
            .store(missing, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// True when any chain has rows (or a retention anchor) in the DB.
    async fn has_chained_rows(&self) -> Result<bool, HistoryError> {
        if self.chain_head().await?.0 > 0 {
            return Ok(true);
        }
        Ok(self.inner.aux_heads.lock().await.values().any(|h| h.0 > 0))
    }

    async fn meta(&self, key: &str) -> Result<Option<String>, HistoryError> {
        Ok(sqlx::query("SELECT value FROM meta WHERE key = $1")
            .bind(key.to_string())
            .fetch_optional(self.pool())
            .await?
            .map(|r| r.try_get::<String, _>("value"))
            .transpose()?)
    }

    pub(crate) async fn set_meta<'c, E>(
        executor: E,
        key: &str,
        value: &str,
    ) -> Result<(), sqlx::Error>
    where
        E: sqlx::Executor<'c, Database = sqlx::Any>,
    {
        sqlx::query(
            "INSERT INTO meta (key, value) VALUES ($1, $2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        )
        .bind(key.to_string())
        .bind(value.to_string())
        .execute(executor)
        .await?;
        Ok(())
    }

    /// Latest checkpoint stored in the DB (signature not checked here).
    pub async fn latest_checkpoint(&self) -> Result<Option<Checkpoint>, HistoryError> {
        Ok(self
            .meta(META_CHECKPOINT)
            .await?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// `(seq, hash)` head of an auxiliary chain as stored in the DB.
    pub(crate) async fn load_aux_head(&self, chain: &str) -> Result<(i64, String), HistoryError> {
        let row = sqlx::query(safe_sql!(
            "SELECT seq, hash FROM {chain} WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1"
        ))
        .fetch_optional(self.pool())
        .await?;
        if let Some(r) = row {
            return Ok((r.try_get("seq")?, r.try_get("hash")?));
        }
        let key = self.chain_key()?;
        Ok(self
            .meta(&anchor_key(chain))
            .await?
            .and_then(|v| parse_anchor(key, chain, &v))
            .map(|a| (a.seq, a.hash))
            .unwrap_or((0, GENESIS_HASH.to_string())))
    }

    /// Loads the auxiliary chain heads into memory (start-up).
    pub(crate) async fn init_aux_heads(&self) -> Result<(), HistoryError> {
        let mut heads = self.inner.aux_heads.lock().await;
        for c in TABLE_CHAINS {
            if !heads.contains_key(c) {
                let h = self.load_aux_head(c).await?;
                heads.insert(c.to_string(), h);
            }
        }
        Ok(())
    }

    /// Seals rows chained before the keyed chain existed (migration 0002):
    /// signs the legacy head and re-signs an unsigned retention anchor.
    /// Trust-on-first-use: whatever is in the DB at this moment is sealed,
    /// but only while the database has never been keyed (see
    /// [`Self::keyed_already`]). Afterwards a missing seal or an unsigned
    /// anchor is left as it is and verification reports it: nothing the
    /// keyed chain already covers is ever signed by trust on first use.
    pub(crate) async fn seal_legacy(&self) -> Result<(), HistoryError> {
        let key = self.chain_key()?.clone();
        let Some(legacy_seq) = self
            .meta(META_LEGACY_SEQ)
            .await?
            .and_then(|v| v.parse::<i64>().ok())
        else {
            return Ok(());
        };
        let seal_missing = self.meta(META_LEGACY_SEAL).await?.is_none();
        let unsigned_anchor = match self.meta(&anchor_key(EVENTS_CHAIN)).await? {
            Some(v) => parse_anchor(&key, EVENTS_CHAIN, &v)
                .filter(|a| a.signed.is_none() && a.seq <= legacy_seq),
            None => None,
        };
        if !seal_missing && unsigned_anchor.is_none() {
            return Ok(());
        }
        if let Some(why) = self.keyed_already(legacy_seq).await? {
            tracing::error!(
                target: "shield::audit",
                legacy_seq,
                seal_missing,
                unsigned_anchor = unsigned_anchor.is_some(),
                why,
                "the audit database holds an unsealed legacy marker or an unsigned retention \
                 anchor although its chains are already keyed; it is not signed (audit \
                 verification reports it)"
            );
            return Ok(());
        }
        if seal_missing {
            let hash: Option<String> = sqlx::query("SELECT hash FROM events WHERE seq = $1")
                .bind(legacy_seq)
                .fetch_optional(self.pool())
                .await?
                .map(|r| r.try_get::<String, _>("hash"))
                .transpose()?;
            let hash = match hash {
                Some(h) => h,
                None => self
                    .meta(&anchor_key(EVENTS_CHAIN))
                    .await?
                    .and_then(|v| parse_anchor(&key, EVENTS_CHAIN, &v))
                    .filter(|a| a.seq == legacy_seq)
                    .map(|a| a.hash)
                    .unwrap_or_default(),
            };
            Self::set_meta(
                self.pool(),
                META_LEGACY_SEAL,
                &legacy_seal(&key, legacy_seq, &hash),
            )
            .await?;
            tracing::warn!(
                legacy_seq,
                "history rows written before the keyed audit chain were sealed with the chain key \
                 (trust on first use); they are verified with unkeyed SHA-256 up to this seq"
            );
        }
        if let Some(a) = unsigned_anchor {
            Self::set_meta(
                self.pool(),
                &anchor_key(EVENTS_CHAIN),
                &sign_anchor(&key, EVENTS_CHAIN, a.seq, &a.hash),
            )
            .await?;
        }
        Ok(())
    }

    /// Why the chains are known to be keyed already (trust on first use of
    /// [`Self::seal_legacy`] no longer applies), if they are: a checkpoint
    /// file beside the key or a stored checkpoint (checkpoints came with
    /// the keyed chains, after the first seal), a signed retention anchor,
    /// a chained row of a table chain, or an event after the legacy head.
    async fn keyed_already(&self, legacy_seq: i64) -> Result<Option<&'static str>, HistoryError> {
        if matches!(
            self.read_checkpoint_file(),
            CheckpointFile::Present(_) | CheckpointFile::Invalid(_)
        ) {
            return Ok(Some("a checkpoint file exists"));
        }
        if self.meta(META_CHECKPOINT).await?.is_some() {
            return Ok(Some("a checkpoint is stored"));
        }
        let key = self.chain_key()?.clone();
        for chain in [EVENTS_CHAIN].into_iter().chain(TABLE_CHAINS) {
            let signed = self
                .meta(&anchor_key(chain))
                .await?
                .and_then(|v| parse_anchor(&key, chain, &v))
                .is_some_and(|a| a.signed.is_some());
            if signed {
                return Ok(Some("a signed retention anchor exists"));
            }
        }
        for chain in TABLE_CHAINS {
            let chained = sqlx::query(safe_sql!(
                "SELECT 1 AS x FROM {chain} WHERE seq IS NOT NULL LIMIT 1"
            ))
            .fetch_optional(self.pool())
            .await?
            .is_some();
            if chained {
                return Ok(Some("a table chain has chained rows"));
            }
        }
        let newest: Option<i64> = sqlx::query("SELECT MAX(seq) AS m FROM events")
            .fetch_one(self.pool())
            .await?
            .try_get("m")?;
        if newest.is_some_and(|m| m > legacy_seq) {
            return Ok(Some("events were written after the legacy head"));
        }
        Ok(None)
    }

    /// Seals the record of the access records written before the
    /// `request_log` chain existed (migration 0005): their number and
    /// newest timestamp, signed with the key (trust on first use). Only
    /// before the first chained access record: a missing seal next to a
    /// chain that already grew is left missing, and verification reports it.
    pub(crate) async fn seal_request_log_legacy(&self) -> Result<(), HistoryError> {
        let Some(value) = self.meta(META_REQUEST_LOG_LEGACY).await? else {
            return Ok(());
        };
        if self.meta(META_REQUEST_LOG_LEGACY_SEAL).await?.is_some() {
            return Ok(());
        }
        let chained = sqlx::query("SELECT 1 AS x FROM request_log WHERE seq IS NOT NULL LIMIT 1")
            .fetch_optional(self.pool())
            .await?
            .is_some()
            || self.meta(&anchor_key(REQUEST_LOG_CHAIN)).await?.is_some();
        if chained {
            return Ok(());
        }
        let key = self.chain_key()?;
        Self::set_meta(
            self.pool(),
            META_REQUEST_LOG_LEGACY_SEAL,
            &request_log_legacy_seal(key, &value),
        )
        .await?;
        let legacy = parse_request_log_legacy(&value);
        tracing::warn!(
            legacy_rows = legacy.map(|l| l.rows),
            legacy_until = legacy.map(|l| crate::clock::fmt_ms(l.max_ts)),
            "access records (request_log) written before this upgrade are not covered by the \
             new keyed access-record chain: they are kept, listed and pruned as before and \
             reported as legacy_unchained by audit verification; every access record written \
             from now on is chained"
        );
        Ok(())
    }

    /// Full verification: re-computes every row of the events chain and
    /// the auxiliary chains from the anchor / genesis and checks them
    /// against the live heads, the stored checkpoint, the checkpoint file
    /// and (optionally) an externally kept checkpoint. O(total rows): use
    /// it on demand (admin API), never on the request or writer path.
    pub async fn verify_chain_against(
        &self,
        external: Option<&Checkpoint>,
    ) -> Result<crate::VerifyReport, HistoryError> {
        self.verify_with(external, VerifyMode::default()).await
    }

    /// Incremental verification: like [`Self::verify_chain_against`], but
    /// each chain is walked only after the newest signed checkpoint head
    /// that is still present unchanged (a checkpoint is only ever signed
    /// for heads that passed verification). Rows before it are trusted;
    /// a full walk is needed to re-check them. Cost is proportional to the
    /// rows written since the last checkpoint.
    pub async fn verify_chain_incremental(&self) -> Result<crate::VerifyReport, HistoryError> {
        self.verify_with(
            None,
            VerifyMode {
                incremental: true,
                ignore_file: false,
            },
        )
        .await
    }

    pub(crate) async fn verify_with(
        &self,
        external: Option<&Checkpoint>,
        mode: VerifyMode,
    ) -> Result<crate::VerifyReport, HistoryError> {
        let key = self.chain_key()?.clone();
        let mut report = crate::VerifyReport {
            ok: true,
            checked: 0,
            first_seq: None,
            last_seq: None,
            broken_event_id: None,
            broken_seq: None,
            reason: None,
            legacy_until_seq: None,
            checkpoint_seq: None,
            checkpoint_ts: None,
            tables: Vec::new(),
            incremental: mode.incremental,
            verified_from_seq: None,
            heads: Vec::new(),
            truncation: None,
        };

        // Heads the chains must reach.
        let mut expected: HashMap<String, Vec<Expected>> = HashMap::new();
        if let Some((seq, head)) = self.live_events_head() {
            expected
                .entry(EVENTS_CHAIN.into())
                .or_default()
                .push(Expected {
                    source: "live".into(),
                    seq,
                    head,
                });
        }
        for (c, (seq, head)) in self.inner.aux_heads.lock().await.iter() {
            expected.entry(c.clone()).or_default().push(Expected {
                source: "live".into(),
                seq: *seq,
                head: head.clone(),
            });
        }
        let stored = self.latest_checkpoint().await?;
        let mut checkpoints: Vec<(&str, Checkpoint)> = Vec::new();
        let have_stored = stored.is_some();
        if let Some(cp) = stored {
            checkpoints.push(("stored", cp));
        } else if self.meta(META_CHECKPOINT).await?.is_some() {
            return Ok(fail_report(report, "stored checkpoint is malformed"));
        }
        match self.read_checkpoint_file() {
            _ if mode.ignore_file => {}
            CheckpointFile::Disabled => {}
            CheckpointFile::Present(cp) => checkpoints.push(("file", cp)),
            CheckpointFile::Invalid(msg) => return Ok(fail_report(report, &msg)),
            CheckpointFile::Missing => {
                if !have_stored
                    && self
                        .inner
                        .baseline_missing
                        .load(std::sync::atomic::Ordering::Relaxed)
                {
                    return Ok(fail_report(
                        report,
                        "checkpoint file is missing and the database holds no signed checkpoint \
                         (chain tail and checkpoint may have been deleted)",
                    ));
                }
            }
        }
        if let Some(cp) = external {
            checkpoints.push(("external", cp.clone()));
        }
        // Signed checkpoint heads we may start an incremental walk from.
        let mut starts: HashMap<String, Vec<(i64, String)>> = HashMap::new();
        for (src, cp) in &checkpoints {
            if !cp.verify_mac(&key) {
                return Ok(fail_report(
                    report,
                    &format!("{src} checkpoint signature is invalid (forged or wrong key)"),
                ));
            }
            for h in &cp.heads {
                expected.entry(h.chain.clone()).or_default().push(Expected {
                    source: format!("{src} checkpoint ({})", cp.ts),
                    seq: h.seq,
                    head: h.head.clone(),
                });
                if mode.incremental && *src != "external" {
                    starts
                        .entry(h.chain.clone())
                        .or_default()
                        .push((h.seq, h.head.clone()));
                }
            }
            let ev_seq = cp.head(EVENTS_CHAIN).map(|h| h.seq);
            if ev_seq >= report.checkpoint_seq {
                report.checkpoint_seq = ev_seq;
                report.checkpoint_ts = Some(cp.ts.clone());
            }
        }

        let ev_start = self
            .pick_start(
                EVENTS_CHAIN,
                starts.remove(EVENTS_CHAIN).unwrap_or_default(),
            )
            .await?;
        let ev_head = self
            .verify_events(
                &key,
                &mut report,
                expected.remove(EVENTS_CHAIN).unwrap_or_default(),
                ev_start,
            )
            .await?;
        report.heads.push(ChainHead {
            chain: EVENTS_CHAIN.into(),
            seq: ev_head.0,
            head: ev_head.1,
        });
        for c in TABLE_CHAINS {
            let start = self
                .pick_start(c, starts.remove(c).unwrap_or_default())
                .await?;
            let (t, head, trunc) = self
                .verify_aux(&key, c, expected.remove(c).unwrap_or_default(), start)
                .await?;
            if !t.ok {
                report.ok = false;
                if report.reason.is_none() {
                    report.reason = Some(format!("{c}: {}", t.reason.clone().unwrap_or_default()));
                }
                if report.truncation.is_none() {
                    report.truncation = trunc;
                }
            }
            report.heads.push(ChainHead {
                chain: c.into(),
                seq: head.0,
                head: head.1,
            });
            report.tables.push(t);
        }
        if report.ok {
            report.truncation = None;
        }
        Ok(report)
    }

    /// Newest candidate start `(seq, hash)` whose row is still in the chain
    /// unchanged. `None` = walk from the anchor / genesis.
    async fn pick_start(
        &self,
        chain: &str,
        mut candidates: Vec<(i64, String)>,
    ) -> Result<Option<(i64, String)>, HistoryError> {
        candidates.sort_by_key(|c| std::cmp::Reverse(c.0));
        candidates.dedup();
        for (seq, hash) in candidates {
            if seq <= 0 {
                continue;
            }
            if self.hashes_at(chain, &[seq]).await?.get(&seq) == Some(&hash) {
                return Ok(Some((seq, hash)));
            }
        }
        Ok(None)
    }

    /// `seq -> hash` of the given rows of a chain (missing rows are absent).
    async fn hashes_at(
        &self,
        chain: &str,
        seqs: &[i64],
    ) -> Result<HashMap<i64, String>, HistoryError> {
        let mut out = HashMap::new();
        for chunk in seqs.chunks(100) {
            let mut w = crate::db::Where::default();
            let phs: Vec<String> = chunk
                .iter()
                .map(|s| w.bind(crate::db::Bind::I64(*s)))
                .collect();
            let sql = format!(
                "SELECT seq, hash FROM {chain} WHERE seq IN ({})",
                phs.join(", ")
            );
            for r in sqlx::query_with(sqlx::AssertSqlSafe(sql), w.args())
                .fetch_all(self.pool())
                .await?
            {
                out.insert(
                    r.try_get::<i64, _>("seq")?,
                    r.try_get::<Option<String>, _>("hash")?.unwrap_or_default(),
                );
            }
        }
        Ok(out)
    }

    /// Hashes of expected heads below the walk start (not seen by the walk).
    async fn lookup_below(
        &self,
        chain: &str,
        expected: &[Expected],
        walk_from: i64,
        anchor: &Option<Anchor>,
    ) -> Result<HashMap<i64, String>, HistoryError> {
        let seqs: Vec<i64> = expected
            .iter()
            .map(|e| e.seq)
            .filter(|s| *s > 0 && *s < walk_from && anchor.as_ref().is_none_or(|a| a.seq != *s))
            .collect();
        if seqs.is_empty() {
            return Ok(HashMap::new());
        }
        self.hashes_at(chain, &seqs).await
    }

    /// Walks the events chain; returns the head reached `(seq, hash)`.
    async fn verify_events(
        &self,
        key: &ChainKey,
        report: &mut crate::VerifyReport,
        expected: Vec<Expected>,
        start: Option<(i64, String)>,
    ) -> Result<(i64, String), HistoryError> {
        let legacy_seq = self
            .meta(META_LEGACY_SEQ)
            .await?
            .and_then(|v| v.parse::<i64>().ok());
        let legacy_seal = self.meta(META_LEGACY_SEAL).await?;
        report.legacy_until_seq = legacy_seq;
        let anchor = match self.meta(&anchor_key(EVENTS_CHAIN)).await? {
            None => None,
            Some(v) => match parse_anchor(key, EVENTS_CHAIN, &v) {
                Some(a) if a.signed == Some(true) => Some(a),
                Some(a) => {
                    report.ok = false;
                    report.broken_seq = Some(a.seq + 1);
                    report.reason = Some(
                        "retention anchor is unsigned or its signature is invalid \
                         (deleted prefix / forged genesis)"
                            .into(),
                    );
                    return Ok((0, GENESIS_HASH.into()));
                }
                None => {
                    report.ok = false;
                    report.reason = Some("retention anchor is malformed".into());
                    return Ok((0, GENESIS_HASH.into()));
                }
            },
        };
        let mut cur = Cursor::new(anchor);
        // A full walk reads from the very first row, so a stray row below
        // the anchor is reported as a gap; an incremental one starts after
        // its checkpoint head.
        if let Some((s, h)) = start.filter(|(s, _)| *s >= cur.expect_seq) {
            cur.start_after(s, h);
            report.verified_from_seq = Some(s);
        }
        let mut seen = self
            .lookup_below(EVENTS_CHAIN, &expected, cur.walk_from, &cur.anchor)
            .await?;
        let wanted: HashSet<i64> = expected.iter().map(|e| e.seq).collect();
        let page = self.walk_page_rows(EVENTS_CHAIN);
        let mut first_page = true;
        'pages: loop {
            if !first_page {
                self.walk_pause_point(EVENTS_CHAIN, false, cur.after).await;
            }
            first_page = false;
            let rows = sqlx::query(safe_sql!(
                "SELECT {EVENT_COLS} FROM events WHERE seq > $1 ORDER BY seq LIMIT $2"
            ))
            .bind(cur.after)
            .bind(page)
            .fetch_all(self.pool())
            .await?;
            if rows.is_empty() {
                if self.follow_retention(key, EVENTS_CHAIN, &mut cur).await? {
                    continue 'pages;
                }
                break;
            }
            let events = rows
                .iter()
                .map(event_from_row)
                .collect::<Result<Vec<_>, _>>()?;
            let page_end = events.last().map_or(cur.after, |e| e.row.seq);
            self.walk_pause_point(EVENTS_CHAIN, true, page_end).await;
            let findings = self.findings_for(&events).await?;
            for (ev, fs) in events.iter().zip(findings) {
                let problem = if ev.row.seq != cur.expect_seq {
                    Some(format!(
                        "sequence gap: expected {}, found {}",
                        cur.expect_seq, ev.row.seq
                    ))
                } else if ev.prev_hash != cur.expect_prev {
                    Some("prev_hash does not match the previous event".into())
                } else {
                    let legacy = legacy_seq.is_some_and(|l| ev.row.seq <= l);
                    let h = if legacy {
                        legacy_chain_hash(&ev.prev_hash, &ev.row, &fs)
                    } else {
                        chain_hash(key, &ev.prev_hash, &ev.row, &fs)
                    };
                    if h != ev.hash {
                        Some("content hash mismatch (row or findings modified)".into())
                    } else if legacy_seq == Some(ev.row.seq)
                        && !legacy_seal
                            .as_deref()
                            .is_some_and(|s| legacy_seal_ok(key, ev.row.seq, &ev.hash, s))
                    {
                        Some("legacy chain head does not match its seal".into())
                    } else {
                        None
                    }
                };
                if problem.is_some() && self.follow_retention(key, EVENTS_CHAIN, &mut cur).await? {
                    continue 'pages;
                }
                report.checked += 1;
                report.first_seq.get_or_insert(ev.row.seq);
                report.last_seq = Some(ev.row.seq);
                if let Some(reason) = problem {
                    report.ok = false;
                    report.broken_event_id = Some(ev.row.id.clone());
                    report.broken_seq = Some(ev.row.seq);
                    report.reason = Some(reason);
                    return Ok(cur.head());
                }
                if wanted.contains(&ev.row.seq) {
                    seen.insert(ev.row.seq, ev.hash.clone());
                }
                cur.advance(ev.row.seq, ev.hash.clone());
            }
        }
        let (head_seq, head) = cur.head();
        for e in expected {
            if let Some(f) = check_expected(
                EVENTS_CHAIN,
                &e,
                head_seq,
                cur.walk_from,
                &cur.anchor,
                &seen,
            ) {
                report.ok = false;
                report.broken_seq = Some(head_seq + 1);
                report.reason = Some(f.reason);
                report.truncation = f.truncation;
                return Ok((head_seq, head));
            }
        }
        Ok((head_seq, head))
    }

    /// Walks one auxiliary chain; returns its report, the head reached and
    /// truncation details on a truncation failure.
    async fn verify_aux(
        &self,
        key: &ChainKey,
        chain: &str,
        expected: Vec<Expected>,
        start: Option<(i64, String)>,
    ) -> Result<(TableReport, (i64, String), Option<Truncation>), HistoryError> {
        // `+ts`: MAX over the (few) unchained rows via the seq index, not a
        // backwards walk of the ts index over every chained row. One
        // statement, so the unchained rows, the oldest chained row and the
        // anchor are one state of the table, never a mix of the states
        // before and after a retention run.
        let r = sqlx::query(safe_sql!(
            "SELECT COUNT(*) AS n, MAX(+ts) AS m, \
             (SELECT ts FROM {chain} WHERE seq IS NOT NULL ORDER BY seq LIMIT 1) AS first_ts, \
             (SELECT COUNT(*) FROM meta WHERE key = $1) AS anchored \
             FROM {chain} WHERE seq IS NULL"
        ))
        .bind(anchor_key(chain))
        .fetch_one(self.pool())
        .await?;
        let legacy_unchained: i64 = r.try_get("n")?;
        let legacy_max_ts: Option<i64> = r.try_get("m")?;
        let legacy_problem = if chain == REQUEST_LOG_CHAIN {
            self.request_log_legacy_problem(key, legacy_unchained, legacy_max_ts)
                .await?
        } else {
            aux_legacy_problem(
                legacy_max_ts,
                r.try_get::<Option<i64>, _>("first_ts")?,
                r.try_get::<i64, _>("anchored")? > 0,
            )
        };
        let mut t = TableReport {
            chain: chain.to_string(),
            ok: true,
            checked: 0,
            first_seq: None,
            last_seq: None,
            broken_id: None,
            broken_seq: None,
            reason: None,
            legacy_unchained,
            verified_from_seq: start.as_ref().map(|s| s.0),
        };
        let anchor = match self.meta(&anchor_key(chain)).await? {
            None => None,
            Some(v) => match parse_anchor(key, chain, &v) {
                Some(a) if a.signed == Some(true) => Some(a),
                _ => {
                    t.ok = false;
                    t.reason = Some(
                        "retention anchor is unsigned, malformed or has an invalid signature"
                            .into(),
                    );
                    return Ok((t, (0, GENESIS_HASH.into()), None));
                }
            },
        };
        let mut cur = Cursor::new(anchor);
        if let Some((s, h)) = start.filter(|(s, _)| *s >= cur.expect_seq) {
            cur.start_after(s, h);
        } else {
            t.verified_from_seq = None;
        }
        let mut seen = self
            .lookup_below(chain, &expected, cur.walk_from, &cur.anchor)
            .await?;
        let wanted: HashSet<i64> = expected.iter().map(|e| e.seq).collect();
        let cols = aux_cols(chain);
        let page = self.walk_page_rows(chain);
        let mut first_page = true;
        'pages: loop {
            if !first_page {
                self.walk_pause_point(chain, false, cur.after).await;
            }
            first_page = false;
            let rows = sqlx::query(safe_sql!(
                "SELECT {cols} FROM {chain} WHERE seq IS NOT NULL AND seq > $1 ORDER BY seq LIMIT $2"
            ))
            .bind(cur.after)
            .bind(page)
            .fetch_all(self.pool())
            .await?;
            if rows.is_empty() {
                if self.follow_retention(key, chain, &mut cur).await? {
                    continue 'pages;
                }
                break;
            }
            for r in &rows {
                let row = aux_row(chain, r)?;
                let problem = if row.seq != cur.expect_seq {
                    Some(format!(
                        "sequence gap: expected {}, found {}",
                        cur.expect_seq, row.seq
                    ))
                } else if row
                    .prev_hash
                    .as_ref()
                    .is_some_and(|p| *p != cur.expect_prev)
                {
                    Some("prev_hash does not match the previous row".into())
                } else if row.expected_hash(key, chain, &cur.expect_prev) != row.hash {
                    Some(if row.prev_hash.is_some() {
                        "content hash mismatch (row modified)".into()
                    } else {
                        // The previous hash is not stored: a changed,
                        // re-ordered or swapped row looks the same.
                        "hash mismatch (row modified, or rows re-ordered)".into()
                    })
                } else {
                    None
                };
                if problem.is_some() && self.follow_retention(key, chain, &mut cur).await? {
                    continue 'pages;
                }
                t.checked += 1;
                t.first_seq.get_or_insert(row.seq);
                t.last_seq = Some(row.seq);
                if let Some(reason) = problem {
                    t.ok = false;
                    t.broken_id = Some(row.id);
                    t.broken_seq = Some(row.seq);
                    t.reason = Some(reason);
                    return Ok((t, cur.head(), None));
                }
                if wanted.contains(&row.seq) {
                    seen.insert(row.seq, row.hash.clone());
                }
                cur.advance(row.seq, row.hash);
            }
        }
        let (head_seq, head) = cur.head();
        for e in expected {
            if let Some(f) = check_expected(chain, &e, head_seq, cur.walk_from, &cur.anchor, &seen)
            {
                t.ok = false;
                t.broken_seq = Some(head_seq + 1);
                t.reason = Some(f.reason);
                return Ok((t, (head_seq, head), f.truncation));
            }
        }
        if let Some(reason) = legacy_problem {
            t.ok = false;
            t.reason = Some(reason);
        }
        Ok((t, (head_seq, head), None))
    }

    /// Retention (and early retention, `history.max_db_mb`) removes a
    /// prefix of a chain and signs an anchor at its cut in the same
    /// transaction, while a walk reads the chain in separate pages. When a
    /// walk finds a gap or a row it cannot verify, or reaches the end of
    /// the chain, this reads the anchor again: if it is signed and now at
    /// or past the next row the walk expected, retention removed the rows
    /// ahead of the walk (the walk then continues from the anchor, like a
    /// walk started now, and returns true). Otherwise nothing ahead of the
    /// walk was removed by retention and what the walk found stands; a
    /// newer anchor behind the walk is still taken for the head checks.
    /// Each restart moves the walk forward, so a walk restarts at most
    /// once per retention run that happens while it runs.
    async fn follow_retention(
        &self,
        key: &ChainKey,
        chain: &str,
        cur: &mut Cursor,
    ) -> Result<bool, HistoryError> {
        let Some(a) = self
            .meta(&anchor_key(chain))
            .await?
            .and_then(|v| parse_anchor(key, chain, &v))
            .filter(|a| a.signed == Some(true))
        else {
            return Ok(false);
        };
        if a.seq >= cur.expect_seq {
            cur.restart_at(a);
            return Ok(true);
        }
        if cur.anchor.as_ref().is_none_or(|old| a.seq > old.seq) {
            cur.anchor = Some(a);
        }
        Ok(false)
    }

    /// Unchained `request_log` rows must be the ones sealed at the upgrade
    /// (no more of them, none newer); anything else was inserted outside
    /// the chained writer. Returns the problem, if any.
    async fn request_log_legacy_problem(
        &self,
        key: &ChainKey,
        unchained: i64,
        unchained_max_ts: Option<i64>,
    ) -> Result<Option<String>, HistoryError> {
        let legacy = match self.meta(META_REQUEST_LOG_LEGACY).await? {
            None => None,
            Some(v) => {
                match self.meta(META_REQUEST_LOG_LEGACY_SEAL).await? {
                    Some(seal) if request_log_legacy_seal_ok(key, &v, &seal) => {}
                    Some(_) => {
                        return Ok(Some(
                            "the sealed record of the access records from before the upgrade \
                             (meta request_log_legacy) does not match its signature"
                                .into(),
                        ))
                    }
                    // Not sealed yet: the writer seals it before the first
                    // chained access record (trust on first use).
                    None if self.aux_head(REQUEST_LOG_CHAIN).await?.0 == 0
                        && self.meta(&anchor_key(REQUEST_LOG_CHAIN)).await?.is_none() => {}
                    None => {
                        return Ok(Some(
                            "the record of the access records from before the upgrade \
                             (meta request_log_legacy) is not sealed although the chain grew \
                             (seal deleted)"
                                .into(),
                        ))
                    }
                }
                match parse_request_log_legacy(&v) {
                    Some(l) => Some(l),
                    None => return Ok(Some("meta request_log_legacy is malformed".into())),
                }
            }
        };
        if unchained == 0 {
            return Ok(None);
        }
        let outside = "inserted outside the chained writer (forged rows, or an older release \
                       wrote to this database)";
        Ok(match legacy {
            None => Some(format!(
                "{unchained} unchained access records, but the table held none when the chain \
                 was introduced: {outside}"
            )),
            Some(l) if unchained > l.rows => Some(format!(
                "{unchained} unchained access records, but only {} existed when the chain was \
                 introduced: {outside}",
                l.rows
            )),
            Some(l) if unchained_max_ts.is_some_and(|m| m > l.max_ts) => Some(format!(
                "an unchained access record is newer ({}) than the newest one when the chain \
                 was introduced ({}): {outside}",
                crate::clock::fmt_ms(unchained_max_ts.unwrap_or_default()),
                crate::clock::fmt_ms(l.max_ts)
            )),
            Some(_) => None,
        })
    }

    /// `(seq, hash)` of a table chain: the live head, else the stored one.
    async fn aux_head(&self, chain: &str) -> Result<(i64, String), HistoryError> {
        if let Some(h) = self.inner.aux_heads.lock().await.get(chain) {
            return Ok(h.clone());
        }
        self.load_aux_head(chain).await
    }
}

/// Unchained `block_history` / `admin_access_log` rows are rows written
/// before migration 0002 created the chains, so none of them is newer than
/// the oldest chained row still stored; and since retention removes both
/// kinds with the same cut, none is left once retention removed every
/// chained row (only the anchor remains). An unchained row that breaks
/// this was inserted outside the chained writer. Returns the problem, if
/// any. `legacy_max_ts` is the newest unchained `ts`, `first_ts` the `ts`
/// of the oldest chained row and `anchored` whether the chain has a
/// retention anchor, all read in one statement.
fn aux_legacy_problem(
    legacy_max_ts: Option<i64>,
    first_ts: Option<i64>,
    anchored: bool,
) -> Option<String> {
    let newest = legacy_max_ts?;
    let outside = "inserted outside the chained writer (forged rows, or an older release \
                   wrote to this database)";
    match first_ts {
        Some(first_ts) => (newest > first_ts).then(|| {
            format!(
                "an unchained row is newer ({}) than the oldest chained row ({}), but \
                 unchained rows predate the chain: {outside}",
                crate::clock::fmt_ms(newest),
                crate::clock::fmt_ms(first_ts)
            )
        }),
        None => anchored.then(|| {
            format!(
                "unchained rows remain although retention removed every chained row, and \
                 unchained rows predate the chain: {outside}"
            )
        }),
    }
}

/// How a verification run walks the chains.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct VerifyMode {
    /// Start after the newest signed checkpoint head still in the chain.
    pub incremental: bool,
    /// Leave the checkpoint file out (used to tell a database that fell
    /// slightly behind its checkpoint file after a crash from tampering).
    pub ignore_file: bool,
}

/// Position of a verification walk in one chain.
struct Cursor {
    /// `seq` of the next row the chain must hold.
    expect_seq: i64,
    /// Hash the next row chains from.
    expect_prev: String,
    /// The next page starts after this `seq`.
    after: i64,
    /// Rows below it are not walked: covered by the anchor, or below an
    /// incremental start (their expected heads are looked up).
    walk_from: i64,
    /// Newest signed retention anchor seen.
    anchor: Option<Anchor>,
}

impl Cursor {
    fn new(anchor: Option<Anchor>) -> Self {
        let (expect_prev, expect_seq) = match &anchor {
            Some(a) => (a.hash.clone(), a.seq + 1),
            None => (GENESIS_HASH.to_string(), 1),
        };
        Self {
            expect_seq,
            expect_prev,
            after: i64::MIN,
            walk_from: expect_seq,
            anchor,
        }
    }

    /// Starts after a verified checkpoint head (incremental walk).
    fn start_after(&mut self, seq: i64, hash: String) {
        self.expect_prev = hash;
        self.expect_seq = seq + 1;
        self.after = seq;
        self.walk_from = self.expect_seq;
    }

    /// Continues from an anchor retention signed ahead of the walk.
    fn restart_at(&mut self, a: Anchor) {
        self.expect_prev = a.hash.clone();
        self.expect_seq = a.seq + 1;
        self.after = a.seq;
        self.walk_from = self.walk_from.max(self.expect_seq);
        self.anchor = Some(a);
    }

    /// A verified row.
    fn advance(&mut self, seq: i64, hash: String) {
        self.expect_prev = hash;
        self.expect_seq = seq + 1;
        self.after = seq;
    }

    /// `(seq, hash)` of the last verified row (or the start).
    fn head(&self) -> (i64, String) {
        (self.expect_seq - 1, self.expect_prev.clone())
    }
}

/// A chain that is shorter than an expected head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Truncation {
    pub chain: String,
    /// Where the expected head came from (`live`, `stored checkpoint (..)`, ...).
    pub source: String,
    pub expected_seq: i64,
    pub head_seq: i64,
}

struct ExpectFailure {
    reason: String,
    truncation: Option<Truncation>,
}

fn fail_report(mut r: crate::VerifyReport, reason: &str) -> crate::VerifyReport {
    r.ok = false;
    r.reason = Some(reason.to_string());
    r
}

/// Checks that the chain contains an expected head. `seen` holds the hashes
/// of walked rows and of rows looked up below `walk_from`.
fn check_expected(
    chain: &str,
    e: &Expected,
    head_seq: i64,
    walk_from: i64,
    anchor: &Option<Anchor>,
    seen: &HashMap<i64, String>,
) -> Option<ExpectFailure> {
    let fail = |reason: String| {
        Some(ExpectFailure {
            reason,
            truncation: None,
        })
    };
    if e.seq > head_seq {
        return Some(ExpectFailure {
            reason: format!(
                "chain truncated: newest seq is {head_seq} but the {} head is at seq {}",
                e.source, e.seq
            ),
            truncation: Some(Truncation {
                chain: chain.to_string(),
                source: e.source.clone(),
                expected_seq: e.seq,
                head_seq,
            }),
        });
    }
    if let Some(a) = anchor.as_ref().filter(|a| a.seq == e.seq) {
        return if a.hash != e.head {
            fail(format!(
                "{} head at seq {} does not match the retention anchor",
                e.source, e.seq
            ))
        } else {
            None
        };
    }
    if e.seq == 0 {
        return if e.head != GENESIS_HASH {
            fail(format!(
                "{} head at seq 0 is not the genesis hash",
                e.source
            ))
        } else {
            None
        };
    }
    match seen.get(&e.seq) {
        Some(h) if *h == e.head => None,
        Some(_) => fail(format!(
            "{} head at seq {} does not match the stored chain (rewritten history)",
            e.source, e.seq
        )),
        // Not in the table: removed by retention (covered by the signed
        // anchor) if the anchor is past it, otherwise deleted.
        None if e.seq < walk_from && anchor.as_ref().is_some_and(|a| a.seq > e.seq) => None,
        None => fail(format!(
            "{} head at seq {} is missing from the stored chain (rows deleted)",
            e.source, e.seq
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content<'a>(s: &'a str, n: Option<i64>, seq: i64) -> RequestLogContent<'a> {
        RequestLogContent {
            request_id: s,
            ts: seq.wrapping_mul(-7),
            key_id: Some(s),
            user_id: (seq % 2 == 0).then_some(s),
            client_ip: Some("2001:db8::7"),
            model: None,
            path: Some(s),
            prompt_tokens: n,
            completion_tokens: n.map(|v| v.wrapping_neg()),
            latency_ms: None,
            status: Some(499),
            verdict: s,
            seq,
        }
    }

    /// The directly written canonical JSON is the one `canonical_json`
    /// writes for the same object, so the access-record chain uses exactly
    /// the construction of the other table chains (`aux_chain_hash`).
    #[test]
    fn request_log_canonical_matches_canonical_json() {
        let key = ChainKey::new([7u8; 32]);
        let tricky = [
            "",
            "plain",
            "quote \" backslash \\ slash /",
            "ctrl \u{0} \u{1f} \n \r \t \u{8} \u{c} \u{7f}",
            "한글 키 · 사용자",
            "emoji 🙂 and bidi \u{202e}gnp \u{2066}x\u{2069} zw\u{200b}",
            "\u{fffd}\u{feff}",
        ];
        let nums = [
            None,
            Some(0),
            Some(-1),
            Some(42),
            Some(i64::MAX),
            Some(i64::MIN),
        ];
        for (i, s) in tricky.iter().enumerate() {
            for (j, n) in nums.iter().enumerate() {
                let seq = (i * nums.len() + j) as i64 - 3;
                let c = content(s, *n, seq);
                let want = canonical_json(&c.value());
                assert_eq!(
                    String::from_utf8(c.canonical()).unwrap(),
                    want,
                    "{s:?} {n:?}"
                );
                assert_eq!(
                    c.chain_hash(&key, GENESIS_HASH),
                    aux_chain_hash(&key, REQUEST_LOG_CHAIN, GENESIS_HASH, &c.value())
                );
            }
        }
    }

    /// Every stored column is part of the hash (changing any one changes it).
    #[test]
    fn every_request_log_column_is_hashed() {
        let key = ChainKey::new([9u8; 32]);
        let base = content("req_1", Some(10), 5);
        let h = base.chain_hash(&key, GENESIS_HASH);
        let variants = [
            RequestLogContent {
                request_id: "req_2",
                ..base
            },
            RequestLogContent { ts: 1, ..base },
            RequestLogContent {
                key_id: None,
                ..base
            },
            RequestLogContent {
                user_id: Some("x"),
                ..base
            },
            RequestLogContent {
                client_ip: Some("10.0.0.1"),
                ..base
            },
            RequestLogContent {
                model: Some("m"),
                ..base
            },
            RequestLogContent { path: None, ..base },
            RequestLogContent {
                prompt_tokens: Some(11),
                ..base
            },
            RequestLogContent {
                completion_tokens: None,
                ..base
            },
            RequestLogContent {
                latency_ms: Some(0),
                ..base
            },
            RequestLogContent {
                status: Some(200),
                ..base
            },
            RequestLogContent {
                verdict: "block",
                ..base
            },
            RequestLogContent { seq: 6, ..base },
        ];
        for v in variants {
            assert_ne!(v.chain_hash(&key, GENESIS_HASH), h, "{v:?}");
        }
        // And the previous hash (chain position).
        assert_ne!(base.chain_hash(&key, &"1".repeat(64)), h);
        // A null and an empty string are different values.
        let empty = RequestLogContent {
            model: Some(""),
            ..base
        };
        assert_ne!(empty.chain_hash(&key, GENESIS_HASH), h);
    }

    #[test]
    fn request_log_legacy_record_parses_and_seals() {
        let key = ChainKey::new([3u8; 32]);
        assert_eq!(
            parse_request_log_legacy("12:1796613944720"),
            Some(RequestLogLegacy {
                rows: 12,
                max_ts: 1_796_613_944_720
            })
        );
        assert_eq!(parse_request_log_legacy("12"), None);
        assert_eq!(parse_request_log_legacy("x:1"), None);
        let seal = request_log_legacy_seal(&key, "12:5");
        assert!(request_log_legacy_seal_ok(&key, "12:5", &seal));
        assert!(!request_log_legacy_seal_ok(&key, "13:5", &seal));
        assert!(!request_log_legacy_seal_ok(
            &ChainKey::new([4u8; 32]),
            "12:5",
            &seal
        ));
        // Not interchangeable with the events legacy seal.
        assert!(!legacy_seal_ok(&key, 12, "5", &seal));
    }
}
