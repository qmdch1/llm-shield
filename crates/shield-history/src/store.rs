//! Read/query side of the history DB plus the non-chained writes (notify
//! targets, deliveries, admin access log). Event rows are only written by
//! the single writer task (see `writer.rs`).

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex, RwLock};

use sha2::{Digest, Sha256};
use shield_config::NotifyTarget;
use shield_core::Severity;
use sqlx::any::AnyRow;
use sqlx::{AnyConnection, AnyPool, Row};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::chain::{
    admin_access_content, anchor_key, block_history_content, parse_anchor, RequestLogContent,
    ADMIN_ACCESS_CHAIN, BLOCK_HISTORY_CHAIN, REQUEST_LOG_CHAIN, REQUEST_LOG_COLS,
};
use crate::clock::{fmt_ms, fmt_ts, to_ms, SharedClock};
use crate::crypto::{ChainKey, Cipher};
use crate::db::{self, Bind, Where};
use crate::model::*;
use crate::record::{
    aux_chain_hash, db_text, db_text_opt, EventRow, FindingRow, EVENTS_CHAIN, GENESIS_HASH,
};
use crate::HistoryError;
use shield_core::datetime::UtcDateTime;

const SECRET_AAD: &[u8] = b"shield.notify_target.secret";
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 500;
/// Largest `days` accepted by range queries (100 years).
pub const MAX_QUERY_DAYS: u32 = 36_500;

pub(crate) const EVENT_COLS: &str = "id, seq, ts, ts_ms, type, severity, action, stage, method, \
    request_id, peer_ip, forwarded_chain, client_ip, user_id, key_id, user_agent, tls_fingerprint, \
    model, path, score, rule_id, category, reason_text, summary, block_target, block_level, \
    block_until, strike_count, shadow, body_size, prompt_tokens, raw_ref, payload, prev_hash, hash";

const DELIVERY_COLS: &str = "d.id, d.event_id, d.target_id, d.status, d.attempts, d.next_attempt_at, \
    d.last_http_status, d.last_error, d.delivered_at, d.created_at, t.url AS target_url, e.type AS event_type";

/// Options for opening a store directly (without the writer tasks).
#[derive(Clone)]
pub struct StoreOptions {
    pub max_connections: u32,
    pub cipher: Option<Cipher>,
    /// HMAC key of the audit chains. `None` uses a random per-process key
    /// (only sensible for in-memory databases and tests: the chain cannot
    /// be verified after a restart).
    pub chain_key: Option<ChainKey>,
    /// File holding the latest signed checkpoint outside the database
    /// (normally `<chain key file>.checkpoint`). `None` disables it.
    pub checkpoint_file: Option<std::path::PathBuf>,
    pub clock: SharedClock,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            max_connections: 8,
            cipher: None,
            chain_key: None,
            checkpoint_file: None,
            clock: Arc::new(crate::clock::SystemClock),
        }
    }
}

/// `(seq, hash)` of a chain head.
pub(crate) type Head = (i64, String);

/// Handle to the history database. Cheap to clone.
#[derive(Clone)]
pub struct HistoryStore {
    pub(crate) inner: Arc<StoreInner>,
}

pub(crate) struct StoreInner {
    pub pool: AnyPool,
    pub cipher: Option<Cipher>,
    pub clock: SharedClock,
    pub chain_key: ChainKey,
    pub checkpoint_file: Option<std::path::PathBuf>,
    /// Set at start-up when the DB holds chained rows but neither a stored
    /// checkpoint nor a checkpoint file exists (tail + checkpoint deleted).
    pub baseline_missing: std::sync::atomic::AtomicBool,
    /// Heads of the auxiliary chains. The lock is held across each chained
    /// insert, so it also serializes writers of those tables.
    pub aux_heads: tokio::sync::Mutex<HashMap<String, Head>>,
    /// Events-chain head as last committed by this process' writer.
    live_events_head: Mutex<Option<Head>>,
    targets: RwLock<Vec<NotifyTargetRow>>,
    /// Targets disabled at runtime (id -> reason), e.g. a config target whose
    /// host resolves to a refused address. Cleared by an update / delete.
    disabled: RwLock<HashMap<String, String>>,
    /// Signalled when new deliveries are committed.
    pub wake: Notify,
    /// Debug builds only: pause point of a verification walk (tests).
    #[cfg(debug_assertions)]
    pub walk_hook: Mutex<Option<Arc<crate::chain::WalkHook>>>,
}

// ---------------------------------------------------------------- row helpers

fn s(r: &AnyRow, c: &str) -> Result<String, sqlx::Error> {
    r.try_get::<String, _>(c)
}
fn os(r: &AnyRow, c: &str) -> Result<Option<String>, sqlx::Error> {
    r.try_get::<Option<String>, _>(c)
}
fn i(r: &AnyRow, c: &str) -> Result<i64, sqlx::Error> {
    r.try_get::<i64, _>(c)
}
fn oi(r: &AnyRow, c: &str) -> Result<Option<i64>, sqlx::Error> {
    r.try_get::<Option<i64>, _>(c)
}
fn of(r: &AnyRow, c: &str) -> Result<Option<f64>, sqlx::Error> {
    r.try_get::<Option<f64>, _>(c)
}

pub(crate) fn event_from_row(r: &AnyRow) -> Result<StoredEvent, sqlx::Error> {
    Ok(StoredEvent {
        row: EventRow {
            id: s(r, "id")?,
            seq: i(r, "seq")?,
            ts: s(r, "ts")?,
            ts_ms: i(r, "ts_ms")?,
            kind: s(r, "type")?,
            severity: s(r, "severity")?,
            action: s(r, "action")?,
            stage: s(r, "stage")?,
            method: os(r, "method")?,
            request_id: os(r, "request_id")?,
            peer_ip: os(r, "peer_ip")?,
            forwarded_chain: s(r, "forwarded_chain")?,
            client_ip: os(r, "client_ip")?,
            user_id: os(r, "user_id")?,
            key_id: os(r, "key_id")?,
            user_agent: os(r, "user_agent")?,
            tls_fingerprint: os(r, "tls_fingerprint")?,
            model: os(r, "model")?,
            path: os(r, "path")?,
            score: of(r, "score")?,
            rule_id: os(r, "rule_id")?,
            category: os(r, "category")?,
            reason_text: os(r, "reason_text")?,
            summary: os(r, "summary")?,
            block_target: os(r, "block_target")?,
            block_level: oi(r, "block_level")?,
            block_until: os(r, "block_until")?,
            strike_count: oi(r, "strike_count")?,
            shadow: i(r, "shadow")?,
            body_size: oi(r, "body_size")?,
            prompt_tokens: oi(r, "prompt_tokens")?,
            raw_ref: os(r, "raw_ref")?,
            payload: s(r, "payload")?,
        },
        prev_hash: s(r, "prev_hash")?,
        hash: s(r, "hash")?,
    })
}

fn finding_from_row(r: &AnyRow) -> Result<FindingRow, sqlx::Error> {
    Ok(FindingRow {
        idx: i(r, "idx")?,
        detector: s(r, "detector")?,
        rule_id: s(r, "rule_id")?,
        category: s(r, "category")?,
        method: s(r, "method")?,
        score: of(r, "score")?.unwrap_or_default(),
        stage: s(r, "stage")?,
        evidence: s(r, "evidence")?,
    })
}

fn delivery_from_row(r: &AnyRow) -> Result<DeliveryRow, sqlx::Error> {
    Ok(DeliveryRow {
        id: s(r, "id")?,
        event_id: s(r, "event_id")?,
        target_id: s(r, "target_id")?,
        target_url: os(r, "target_url")?,
        event_type: os(r, "event_type")?,
        status: s(r, "status")?,
        attempts: i(r, "attempts")?,
        next_attempt_at: fmt_ms(i(r, "next_attempt_at")?),
        last_http_status: oi(r, "last_http_status")?,
        // Rows written by older versions may hold a full webhook URL (a
        // credential for Slack-style hooks) inside a reqwest error.
        last_error: os(r, "last_error")?.map(|e| scrub_urls(&e)),
        delivered_at: oi(r, "delivered_at")?.map(fmt_ms),
        created_at: fmt_ms(i(r, "created_at")?),
    })
}

fn target_from_row(r: &AnyRow) -> Result<NotifyTargetRow, sqlx::Error> {
    let secret_enc = os(r, "secret_enc")?;
    let types: Vec<String> = serde_json::from_str(&s(r, "types")?).unwrap_or_default();
    Ok(NotifyTargetRow {
        id: s(r, "id")?,
        url: s(r, "url")?,
        has_secret: secret_enc.is_some(),
        secret_enc,
        min_severity: os(r, "min_severity")?.and_then(|v| Severity::from_str(&v).ok()),
        types,
        enabled: i(r, "enabled")? != 0,
        created_at: fmt_ms(i(r, "created_at")?),
        source: if s(r, "source")? == "config" {
            TargetSource::Config
        } else {
            TargetSource::Api
        },
        disabled_reason: None,
    })
}

/// Replaces every `scheme://...` URL in a message by `scheme://host/…`
/// (webhook paths and queries can be credentials).
pub fn scrub_urls(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(i) = rest.find("://") {
        // Start of the scheme: walk back over [A-Za-z0-9+.-].
        let head = &rest[..i];
        let scheme_start = head
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
            .last()
            .map_or(i, |(j, _)| j);
        out.push_str(&rest[..scheme_start]);
        let after = &rest[i + 3..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | '"' | '\'' | '>' | ','))
            .unwrap_or(after.len());
        let url = &after[..end];
        let host_end = url.find(['/', '?', '#']).unwrap_or(url.len());
        let host = url[..host_end].rsplit('@').next().unwrap_or("");
        out.push_str(&rest[scheme_start..i]);
        out.push_str("://");
        out.push_str(host);
        if host_end < url.len() {
            out.push_str("/…");
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn block_from_row(r: &AnyRow) -> Result<ActiveBlockRow, sqlx::Error> {
    Ok(ActiveBlockRow {
        target: s(r, "target")?,
        level: i(r, "level")?,
        until: os(r, "until")?,
        until_ms: oi(r, "until_ms")?,
        strike_count: i(r, "strike_count")?,
        last_event_id: os(r, "last_event_id")?,
        created_at: fmt_ms(i(r, "created_at")?),
        kernel_drop: oi(r, "kernel_drop")?.map(|v| v != 0),
    })
}

fn block_history_from_row(r: &AnyRow) -> Result<BlockHistoryRow, sqlx::Error> {
    let ts_ms = i(r, "ts")?;
    Ok(BlockHistoryRow {
        id: s(r, "id")?,
        target: s(r, "target")?,
        event_id: os(r, "event_id")?,
        request_id: os(r, "request_id")?,
        action: s(r, "action")?,
        level: oi(r, "level")?,
        until: os(r, "until")?,
        actor: s(r, "actor")?,
        note: os(r, "note")?,
        ts: fmt_ms(ts_ms),
        ts_ms,
    })
}

fn limit_of(l: Option<u32>) -> i64 {
    l.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as i64
}

/// `<ms>:<id>` cursor.
fn parse_ts_cursor(c: &str) -> Result<(i64, String), HistoryError> {
    let (ms, id) = c
        .split_once(':')
        .ok_or_else(|| HistoryError::BadRequest("invalid cursor".into()))?;
    let ms = ms
        .parse::<i64>()
        .map_err(|_| HistoryError::BadRequest("invalid cursor".into()))?;
    Ok((ms, id.to_string()))
}

/// The `raw_requests` row stored under `raw_ref` belongs to the request
/// `rid` (`req_<uuid>`): `raw_ref` is exactly `raw_ref_for` of it.
fn raw_ref_matches(raw_ref: &str, rid: &str) -> bool {
    rid.strip_prefix("req_")
        .and_then(|u| Uuid::parse_str(u).ok())
        .is_some_and(|u| crate::writer::raw_ref_for(&u) == raw_ref)
}

/// `AND col NOT IN (...)` for a list of target ids.
fn exclude_targets(w: &mut Where, col: &'static str, exclude: &[String]) {
    if exclude.is_empty() {
        return;
    }
    let phs: Vec<String> = exclude
        .iter()
        .map(|t| w.bind(Bind::Str(t.clone())))
        .collect();
    w.push_raw(format!("{col} NOT IN ({})", phs.join(", ")));
}

/// Deterministic id for a target defined in the config file.
pub fn config_target_id(url: &str) -> String {
    let h = Sha256::digest(url.as_bytes());
    format!("cfg_{}", &hex::encode(h)[..16])
}

/// Normalizes `evt_...` or a bare UUID to the stored event id.
pub fn normalize_event_id(id: &str) -> String {
    if id.starts_with("evt_") {
        return id.to_string();
    }
    match Uuid::parse_str(id) {
        Ok(u) => crate::record::event_id_str(&u),
        Err(_) => id.to_string(),
    }
}

impl HistoryStore {
    /// Opens (and migrates) the database. Used by [`crate::start`]; also handy
    /// for tools and tests that only read.
    pub async fn connect(url: &str, opts: StoreOptions) -> Result<Self, HistoryError> {
        let pool = db::connect(url, opts.max_connections).await?;
        let chain_key = match opts.chain_key {
            Some(k) => k,
            None => {
                if !url.contains(":memory:") {
                    tracing::warn!(
                        "history store opened without a chain key: using a random key, the audit \
                         chain will not verify after a restart"
                    );
                }
                ChainKey::random()?
            }
        };
        let store = Self {
            inner: Arc::new(StoreInner {
                pool,
                cipher: opts.cipher,
                clock: opts.clock,
                chain_key,
                checkpoint_file: opts.checkpoint_file,
                baseline_missing: std::sync::atomic::AtomicBool::new(false),
                aux_heads: tokio::sync::Mutex::new(HashMap::new()),
                live_events_head: Mutex::new(None),
                targets: RwLock::new(Vec::new()),
                disabled: RwLock::new(HashMap::new()),
                wake: Notify::new(),
                #[cfg(debug_assertions)]
                walk_hook: Mutex::new(None),
            }),
        };
        store.reseal_legacy_secrets().await?;
        store.reload_targets().await?;
        store.init_aux_heads().await?;
        Ok(store)
    }

    pub(crate) fn chain_key(&self) -> Result<&ChainKey, HistoryError> {
        Ok(&self.inner.chain_key)
    }

    /// Events-chain head last committed by this process (if any).
    pub(crate) fn live_events_head(&self) -> Option<Head> {
        self.inner
            .live_events_head
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn set_live_events_head(&self, head: Head) {
        *self
            .inner
            .live_events_head
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(head);
    }

    pub fn pool(&self) -> &AnyPool {
        &self.inner.pool
    }

    pub fn now(&self) -> UtcDateTime {
        self.inner.clock.now()
    }

    pub fn clock(&self) -> SharedClock {
        self.inner.clock.clone()
    }

    /// Resolves when the writer commits new deliveries (or [`Self::wake`] is called).
    pub async fn wait_for_deliveries(&self) {
        self.inner.wake.notified().await
    }

    pub fn wake(&self) {
        self.inner.wake.notify_one();
    }

    pub async fn close(&self) {
        self.inner.pool.close().await;
    }

    // ------------------------------------------------------------ events

    pub async fn list_events(&self, f: &EventFilter) -> Result<Page<StoredEvent>, HistoryError> {
        let mut w = Where::default();
        if let Some(t) = f.from {
            w.push("ts_ms >= {}", vec![Bind::I64(to_ms(t))]);
        }
        if let Some(t) = f.to {
            w.push("ts_ms < {}", vec![Bind::I64(to_ms(t))]);
        }
        if let Some(sv) = f.severity {
            w.push("severity = {}", vec![Bind::Str(sv.as_str().into())]);
        }
        if let Some(k) = &f.kind {
            w.push("type = {}", vec![Bind::Str(k.clone())]);
        }
        if let Some(ip) = &f.ip {
            let ip = ip
                .parse::<std::net::IpAddr>()
                .map(|i| i.to_string())
                .unwrap_or_else(|_| ip.clone());
            w.push(
                "(client_ip = {} OR peer_ip = {})",
                vec![Bind::Str(ip.clone()), Bind::Str(ip)],
            );
        }
        if let Some(u) = &f.user_id {
            w.push("user_id = {}", vec![Bind::Str(u.clone())]);
        }
        if let Some(k) = &f.key_id {
            w.push("key_id = {}", vec![Bind::Str(k.clone())]);
        }
        if let Some(r) = &f.rule_id {
            w.push(
                "(rule_id = {} OR EXISTS (SELECT 1 FROM findings f WHERE f.event_id = events.id AND f.rule_id = {}))",
                vec![Bind::Str(r.clone()), Bind::Str(r.clone())],
            );
        }
        if let Some(c) = &f.category {
            w.push(
                "(category = {} OR EXISTS (SELECT 1 FROM findings f WHERE f.event_id = events.id AND f.category = {}))",
                vec![Bind::Str(c.clone()), Bind::Str(c.clone())],
            );
        }
        if let Some(c) = &f.cursor {
            let seq = c
                .parse::<i64>()
                .map_err(|_| HistoryError::BadRequest("invalid cursor".into()))?;
            w.push("seq < {}", vec![Bind::I64(seq)]);
        }
        let limit = limit_of(f.limit);
        let lp = w.bind(Bind::I64(limit + 1));
        let sql = format!(
            "SELECT {EVENT_COLS} FROM events{} ORDER BY seq DESC LIMIT {lp}",
            w.sql()
        );
        let rows = sqlx::query_with(sqlx::AssertSqlSafe(sql), w.args())
            .fetch_all(&self.inner.pool)
            .await?;
        let mut items = rows
            .iter()
            .map(event_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if items.len() as i64 > limit {
            items.truncate(limit as usize);
            items.last().map(|e| e.row.seq.to_string())
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    pub async fn get_event(&self, id: &str) -> Result<Option<EventDetail>, HistoryError> {
        let id = normalize_event_id(id);
        let row = sqlx::query(safe_sql!("SELECT {EVENT_COLS} FROM events WHERE id = $1"))
            .bind(id.clone())
            .fetch_optional(&self.inner.pool)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let event = event_from_row(&row)?;
        let findings = self.findings_of(&id).await?;
        let deliveries = sqlx::query(safe_sql!(
            "SELECT {DELIVERY_COLS} FROM deliveries d \
             LEFT JOIN notify_targets t ON t.id = d.target_id \
             LEFT JOIN events e ON e.id = d.event_id \
             WHERE d.event_id = $1 ORDER BY d.created_at, d.id"
        ))
        .bind(id)
        .fetch_all(&self.inner.pool)
        .await?
        .iter()
        .map(delivery_from_row)
        .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(EventDetail {
            event,
            findings,
            deliveries,
        }))
    }

    pub async fn findings_of(&self, event_id: &str) -> Result<Vec<FindingRow>, HistoryError> {
        Ok(sqlx::query(
            "SELECT idx, detector, rule_id, category, method, score, stage, evidence \
             FROM findings WHERE event_id = $1 ORDER BY idx",
        )
        .bind(event_id.to_string())
        .fetch_all(&self.inner.pool)
        .await?
        .iter()
        .map(finding_from_row)
        .collect::<Result<Vec<_>, _>>()?)
    }

    pub async fn event_count(&self) -> Result<i64, HistoryError> {
        Ok(sqlx::query("SELECT COUNT(*) AS n FROM events")
            .fetch_one(&self.inner.pool)
            .await?
            .try_get::<i64, _>("n")?)
    }

    /// Number of events from the chain bounds (`MAX(seq) - MIN(seq) + 1`):
    /// exact for an intact chain and O(1), unlike `COUNT(*)`.
    pub async fn event_count_fast(&self) -> Result<i64, HistoryError> {
        let r = sqlx::query("SELECT MIN(seq) AS lo, MAX(seq) AS hi FROM events")
            .fetch_one(&self.inner.pool)
            .await?;
        Ok(match (oi(&r, "lo")?, oi(&r, "hi")?) {
            (Some(lo), Some(hi)) => hi.saturating_sub(lo).saturating_add(1),
            _ => 0,
        })
    }

    // ------------------------------------------------------------ stats

    pub async fn stats(
        &self,
        group: StatsGroup,
        from: Option<UtcDateTime>,
        to: Option<UtcDateTime>,
    ) -> Result<Vec<StatRow>, HistoryError> {
        let mut w = Where::default();
        w.push("type <> {}", vec![Bind::Str("digest".into())]);
        if let Some(t) = from {
            w.push("ts_ms >= {}", vec![Bind::I64(to_ms(t))]);
        }
        if let Some(t) = to {
            w.push("ts_ms < {}", vec![Bind::I64(to_ms(t))]);
        }
        let (expr, order) = match group {
            StatsGroup::Category => ("category", "n DESC, k"),
            StatsGroup::KeyId => ("key_id", "n DESC, k"),
            StatsGroup::Day => ("SUBSTR(ts, 1, 10)", "k"),
        };
        let sql = format!(
            "SELECT {expr} AS k, COUNT(*) AS n FROM events{} GROUP BY {expr} ORDER BY {order}",
            w.sql()
        );
        let rows = sqlx::query_with(sqlx::AssertSqlSafe(sql), w.args())
            .fetch_all(&self.inner.pool)
            .await?;
        rows.iter()
            .map(|r| {
                Ok(StatRow {
                    key: os(r, "k")?,
                    count: i(r, "n")?,
                })
            })
            .collect()
    }

    pub async fn top_attackers(
        &self,
        days: u32,
        limit: u32,
    ) -> Result<Vec<AttackerRow>, HistoryError> {
        if !(1..=MAX_QUERY_DAYS).contains(&days) {
            return Err(HistoryError::BadRequest(format!(
                "days must be between 1 and {MAX_QUERY_DAYS}"
            )));
        }
        let since = to_ms(self.now()).saturating_sub(i64::from(days).saturating_mul(86_400_000));
        let rows = sqlx::query(
            "SELECT client_ip, COUNT(*) AS n, \
             SUM(CASE WHEN action IN ('block', 'quarantine') THEN 1 ELSE 0 END) AS b, \
             MAX(ts_ms) AS last_ms \
             FROM events WHERE ts_ms >= $1 AND client_ip IS NOT NULL \
             AND type NOT IN ('principal.quarantined', 'principal.released', 'digest', 'system.degraded', 'system.model_integrity') \
             GROUP BY client_ip ORDER BY n DESC, client_ip LIMIT $2",
        )
        .bind(since)
        .bind(limit.clamp(1, 1000) as i64)
        .fetch_all(&self.inner.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(AttackerRow {
                    client_ip: s(r, "client_ip")?,
                    events: i(r, "n")?,
                    blocked: oi(r, "b")?.unwrap_or(0),
                    last_seen: fmt_ms(oi(r, "last_ms")?.unwrap_or(0)),
                })
            })
            .collect()
    }

    // ------------------------------------------------------------ blocks

    pub async fn active_blocks(&self) -> Result<Vec<ActiveBlockRow>, HistoryError> {
        Ok(sqlx::query(
            "SELECT target, level, until, until_ms, strike_count, last_event_id, created_at, \
             kernel_drop FROM active_blocks ORDER BY created_at DESC, target",
        )
        .fetch_all(&self.inner.pool)
        .await?
        .iter()
        .map(block_from_row)
        .collect::<Result<Vec<_>, _>>()?)
    }

    pub async fn block_history(
        &self,
        target: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Page<BlockHistoryRow>, HistoryError> {
        let mut w = Where::default();
        if let Some(t) = target {
            w.push("target = {}", vec![Bind::Str(t.to_string())]);
        }
        if let Some(c) = cursor {
            let (ms, id) = parse_ts_cursor(c)?;
            w.push(
                "(ts < {} OR (ts = {} AND id < {}))",
                vec![Bind::I64(ms), Bind::I64(ms), Bind::Str(id)],
            );
        }
        let limit = limit_of(limit);
        let lp = w.bind(Bind::I64(limit + 1));
        let sql = format!(
            "SELECT id, target, event_id, request_id, action, level, until, actor, note, ts \
             FROM block_history{} ORDER BY ts DESC, id DESC LIMIT {lp}",
            w.sql()
        );
        let mut items = sqlx::query_with(sqlx::AssertSqlSafe(sql), w.args())
            .fetch_all(&self.inner.pool)
            .await?
            .iter()
            .map(block_history_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if items.len() as i64 > limit {
            items.truncate(limit as usize);
            items.last().map(|b| format!("{}:{}", b.ts_ms, b.id))
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    /// Block history rows since `since` (oldest first), used to seed
    /// strike counters after a restart.
    pub async fn block_actions_since(
        &self,
        since: UtcDateTime,
    ) -> Result<Vec<BlockHistoryRow>, HistoryError> {
        Ok(sqlx::query(
            "SELECT id, target, event_id, request_id, action, level, until, actor, note, ts \
             FROM block_history WHERE ts >= $1 ORDER BY ts, id",
        )
        .bind(to_ms(since))
        .fetch_all(&self.inner.pool)
        .await?
        .iter()
        .map(block_history_from_row)
        .collect::<Result<Vec<_>, _>>()?)
    }

    /// Writes the `block_history` row (chained after `head`, which is
    /// advanced on success) and updates `active_blocks`.
    pub(crate) async fn apply_block_op(
        conn: &mut AnyConnection,
        key: &ChainKey,
        head: &mut Head,
        op: &BlockOp,
    ) -> Result<(), sqlx::Error> {
        let clean;
        let op = if block_op_needs_db_text(op) {
            clean = block_op_db_text(op);
            &clean
        } else {
            op
        };
        match op {
            BlockOp::Apply {
                target,
                action,
                level,
                until,
                strike_count,
                request_id,
                actor,
                note,
                at,
                kernel_drop,
            } => {
                let until_s = until.map(fmt_ts);
                let until_ms = until.map(to_ms);
                let rid = request_id.as_ref().map(crate::record::request_id_str);
                insert_block_history(
                    conn,
                    key,
                    head,
                    BlockHistoryInsert {
                        target,
                        request_id: rid.as_deref(),
                        action,
                        level: Some(*level as i64),
                        until: until_s.as_deref(),
                        actor,
                        note: note.as_deref(),
                        ts: to_ms(*at),
                    },
                )
                .await?;
                // `kernel_drop` lives in the (unchained) current-state row
                // only; the chained `block_history` row above is unchanged.
                sqlx::query(
                    "INSERT INTO active_blocks (target, level, until, until_ms, strike_count, last_event_id, created_at, kernel_drop) \
                     VALUES ($1, $2, $3, $4, $5, NULL, $6, $7) \
                     ON CONFLICT (target) DO UPDATE SET level = excluded.level, until = excluded.until, \
                     until_ms = excluded.until_ms, strike_count = excluded.strike_count, \
                     kernel_drop = excluded.kernel_drop",
                )
                .bind(target.clone())
                .bind(*level as i64)
                .bind(until_s)
                .bind(until_ms)
                .bind(*strike_count as i64)
                .bind(to_ms(*at))
                .bind(i64::from(*kernel_drop))
                .execute(&mut *conn)
                .await?;
            }
            BlockOp::Remove {
                target,
                action,
                actor,
                note,
                at,
            } => {
                let level: Option<i64> =
                    sqlx::query("SELECT level FROM active_blocks WHERE target = $1")
                        .bind(target.clone())
                        .fetch_optional(&mut *conn)
                        .await?
                        .map(|r| r.try_get::<i64, _>("level"))
                        .transpose()?;
                insert_block_history(
                    conn,
                    key,
                    head,
                    BlockHistoryInsert {
                        target,
                        request_id: None,
                        action,
                        level,
                        until: None,
                        actor,
                        note: note.as_deref(),
                        ts: to_ms(*at),
                    },
                )
                .await?;
                sqlx::query("DELETE FROM active_blocks WHERE target = $1")
                    .bind(target.clone())
                    .execute(&mut *conn)
                    .await?;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ deliveries

    pub async fn list_deliveries(
        &self,
        status: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Page<DeliveryRow>, HistoryError> {
        let mut w = Where::default();
        if let Some(st) = status {
            if !status::ALL.contains(&st) {
                return Err(HistoryError::BadRequest(format!("unknown status {st:?}")));
            }
            w.push("d.status = {}", vec![Bind::Str(st.to_string())]);
        }
        if let Some(c) = cursor {
            let (ms, id) = parse_ts_cursor(c)?;
            w.push(
                "(d.created_at < {} OR (d.created_at = {} AND d.id < {}))",
                vec![Bind::I64(ms), Bind::I64(ms), Bind::Str(id)],
            );
        }
        let limit = limit_of(limit);
        let lp = w.bind(Bind::I64(limit + 1));
        let sql = format!(
            "SELECT {DELIVERY_COLS}, d.created_at AS created_ms FROM deliveries d \
             LEFT JOIN notify_targets t ON t.id = d.target_id \
             LEFT JOIN events e ON e.id = d.event_id{} \
             ORDER BY d.created_at DESC, d.id DESC LIMIT {lp}",
            w.sql()
        );
        let rows = sqlx::query_with(sqlx::AssertSqlSafe(sql), w.args())
            .fetch_all(&self.inner.pool)
            .await?;
        let mut items = Vec::with_capacity(rows.len());
        let mut last_ms = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(delivery_from_row(r)?);
            last_ms.push(i(r, "created_ms")?);
        }
        let next_cursor = if items.len() as i64 > limit {
            items.truncate(limit as usize);
            items
                .last()
                .map(|d| format!("{}:{}", last_ms[limit as usize - 1], d.id))
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    /// Re-queues a failed/dead delivery (attempts and the 24h budget reset).
    pub async fn retry_delivery(&self, id: &str) -> Result<bool, HistoryError> {
        let now = to_ms(self.now());
        let r = sqlx::query(
            "UPDATE deliveries SET status = 'pending', attempts = 0, next_attempt_at = $1, created_at = $1 \
             WHERE id = $2 AND status IN ('failed', 'dead', 'suppressed')",
        )
        .bind(now)
        .bind(id.to_string())
        .execute(&self.inner.pool)
        .await?;
        if r.rows_affected() > 0 {
            self.wake();
        }
        Ok(r.rows_affected() > 0)
    }

    /// Deliveries whose `next_attempt_at <= now` (pending or failed).
    pub async fn due_deliveries(
        &self,
        now: UtcDateTime,
        limit: u32,
    ) -> Result<Vec<DueDelivery>, HistoryError> {
        self.due_deliveries_for(now, limit, None, &[]).await
    }

    /// [`Self::due_deliveries`] restricted to one target and/or excluding
    /// some targets (open circuits, targets already being worked on).
    pub async fn due_deliveries_for(
        &self,
        now: UtcDateTime,
        limit: u32,
        target: Option<&str>,
        exclude: &[String],
    ) -> Result<Vec<DueDelivery>, HistoryError> {
        let mut w = Where::default();
        w.push("d.status IN ('pending', 'failed')", vec![]);
        w.push("d.next_attempt_at <= {}", vec![Bind::I64(to_ms(now))]);
        if let Some(t) = target {
            w.push("d.target_id = {}", vec![Bind::Str(t.to_string())]);
        }
        exclude_targets(&mut w, "d.target_id", exclude);
        let lp = w.bind(Bind::I64(i64::from(limit)));
        let sql = format!(
            "SELECT d.id, d.event_id, d.target_id, d.attempts, d.created_at, d.next_attempt_at, \
             e.type, e.severity, e.payload, e.key_id, e.user_id, e.client_ip, e.category, \
             e.block_target, e.block_level, t.url, t.secret_enc \
             FROM deliveries d \
             JOIN events e ON e.id = d.event_id \
             JOIN notify_targets t ON t.id = d.target_id{} \
             ORDER BY d.next_attempt_at, d.id LIMIT {lp}",
            w.sql()
        );
        let rows = sqlx::query_with(sqlx::AssertSqlSafe(sql), w.args())
            .fetch_all(&self.inner.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let (secret, secret_error) = match os(r, "secret_enc")? {
                Some(enc) => match self.open_secret(&enc) {
                    Ok(s) => (Some(s), None),
                    Err(e) => (None, Some(e.to_string())),
                },
                None => (None, None),
            };
            out.push(DueDelivery {
                id: s(r, "id")?,
                event_id: s(r, "event_id")?,
                target_id: s(r, "target_id")?,
                target_url: s(r, "url")?,
                secret,
                attempts: i(r, "attempts")?,
                created_at_ms: i(r, "created_at")?,
                event_type: s(r, "type")?,
                severity: s(r, "severity")?,
                payload: s(r, "payload")?,
                key_id: os(r, "key_id")?,
                user_id: os(r, "user_id")?,
                client_ip: os(r, "client_ip")?,
                category: os(r, "category")?,
                block_target: os(r, "block_target")?,
                block_level: oi(r, "block_level")?,
                next_attempt_at_ms: i(r, "next_attempt_at")?,
                secret_error,
            });
        }
        Ok(out)
    }

    /// Distinct targets with due deliveries (oldest first), skipping
    /// `exclude`.
    pub async fn due_targets(
        &self,
        now: UtcDateTime,
        exclude: &[String],
        limit: u32,
    ) -> Result<Vec<String>, HistoryError> {
        let mut w = Where::default();
        w.push("status IN ('pending', 'failed')", vec![]);
        w.push("next_attempt_at <= {}", vec![Bind::I64(to_ms(now))]);
        exclude_targets(&mut w, "target_id", exclude);
        let lp = w.bind(Bind::I64(i64::from(limit)));
        let sql = format!(
            "SELECT target_id, MIN(next_attempt_at) AS first FROM deliveries{} \
             GROUP BY target_id ORDER BY first, target_id LIMIT {lp}",
            w.sql()
        );
        sqlx::query_with(sqlx::AssertSqlSafe(sql), w.args())
            .fetch_all(&self.inner.pool)
            .await?
            .iter()
            .map(|r| Ok(s(r, "target_id")?))
            .collect()
    }

    /// Claims a due delivery before it is sent: moves its next attempt to
    /// `lease_until` if it is still in the state it was read in. Returns
    /// false when someone else changed it meanwhile. A crash after the
    /// send leaves the row leased; it becomes due again after the lease
    /// (at most one duplicate, never a loop).
    pub async fn claim_delivery(
        &self,
        d: &DueDelivery,
        lease_until: UtcDateTime,
    ) -> Result<bool, HistoryError> {
        let r = sqlx::query(
            "UPDATE deliveries SET next_attempt_at = $1 \
             WHERE id = $2 AND status IN ('pending', 'failed') AND next_attempt_at = $3",
        )
        .bind(to_ms(lease_until))
        .bind(d.id.clone())
        .bind(d.next_attempt_at_ms)
        .execute(&self.inner.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn update_delivery(&self, id: &str, u: &DeliveryUpdate) -> Result<(), HistoryError> {
        sqlx::query(
            "UPDATE deliveries SET status = $1, attempts = $2, next_attempt_at = $3, \
             last_http_status = $4, last_error = $5, delivered_at = $6 WHERE id = $7",
        )
        .bind(u.status.to_string())
        .bind(u.attempts)
        .bind(u.next_attempt_at_ms)
        .bind(u.last_http_status)
        .bind(db_text_opt(u.last_error.as_deref()))
        .bind(u.delivered_at_ms)
        .bind(id.to_string())
        .execute(&self.inner.pool)
        .await?;
        Ok(())
    }

    /// Moves a delivery's next attempt without counting an attempt (circuit open).
    pub async fn postpone_delivery(&self, id: &str, next: UtcDateTime) -> Result<(), HistoryError> {
        sqlx::query("UPDATE deliveries SET next_attempt_at = $1 WHERE id = $2")
            .bind(to_ms(next))
            .bind(id.to_string())
            .execute(&self.inner.pool)
            .await?;
        Ok(())
    }

    /// Circuit opened: one UPDATE that moves every undelivered row of the
    /// target due before `until` to `until`. Returns the rows moved.
    pub async fn postpone_target(
        &self,
        target_id: &str,
        until: UtcDateTime,
    ) -> Result<u64, HistoryError> {
        let r = sqlx::query(
            "UPDATE deliveries SET next_attempt_at = $1 \
             WHERE target_id = $2 AND status IN ('pending', 'failed') AND next_attempt_at < $1",
        )
        .bind(to_ms(until))
        .bind(target_id.to_string())
        .execute(&self.inner.pool)
        .await?;
        Ok(r.rows_affected())
    }

    /// Marks undelivered rows of a target created at or before `cutoff` as
    /// dead (delivery budget exhausted). One UPDATE; returns the rows.
    pub async fn give_up_target(
        &self,
        target_id: &str,
        cutoff: UtcDateTime,
        reason: &str,
    ) -> Result<u64, HistoryError> {
        let r = sqlx::query(
            "UPDATE deliveries SET status = 'dead', last_error = $1 \
             WHERE target_id = $2 AND status IN ('pending', 'failed') AND created_at <= $3",
        )
        .bind(reason.to_string())
        .bind(target_id.to_string())
        .bind(to_ms(cutoff))
        .execute(&self.inner.pool)
        .await?;
        Ok(r.rows_affected())
    }

    /// Undelivered (pending / failed) rows per target.
    pub async fn pending_per_target(&self) -> Result<Vec<(String, i64)>, HistoryError> {
        sqlx::query(
            "SELECT target_id, COUNT(*) AS n FROM deliveries \
             WHERE status IN ('pending', 'failed') GROUP BY target_id",
        )
        .fetch_all(&self.inner.pool)
        .await?
        .iter()
        .map(|r| Ok((s(r, "target_id")?, i(r, "n")?)))
        .collect()
    }

    /// Drops the `n` oldest lowest-severity undelivered rows of a target
    /// (backlog cap): they become `dead` with a reason. Returns the rows.
    pub async fn drop_backlog(&self, target_id: &str, n: i64) -> Result<u64, HistoryError> {
        if n <= 0 {
            return Ok(0);
        }
        let r = sqlx::query(
            "UPDATE deliveries SET status = 'dead', last_error = 'dropped: target backlog limit' \
             WHERE id IN (SELECT d.id FROM deliveries d JOIN events e ON e.id = d.event_id \
             WHERE d.target_id = $1 AND d.status IN ('pending', 'failed') \
             ORDER BY CASE e.severity WHEN 'info' THEN 0 WHEN 'low' THEN 1 WHEN 'medium' THEN 2 \
             WHEN 'high' THEN 3 ELSE 4 END, d.created_at, d.id LIMIT $2)",
        )
        .bind(target_id.to_string())
        .bind(n)
        .execute(&self.inner.pool)
        .await?;
        Ok(r.rows_affected())
    }

    pub async fn delivery_counts(&self) -> Result<Vec<(String, i64)>, HistoryError> {
        let rows = sqlx::query("SELECT status, COUNT(*) AS n FROM deliveries GROUP BY status")
            .fetch_all(&self.inner.pool)
            .await?;
        rows.iter()
            .map(|r| Ok((s(r, "status")?, i(r, "n")?)))
            .collect()
    }

    // ------------------------------------------------------------ notify targets

    /// Encrypts a target secret: with the raw-body key when configured,
    /// else with a key derived from the chain key (never stored in clear).
    fn seal_secret(&self, secret: &str) -> Result<String, HistoryError> {
        match &self.inner.cipher {
            Some(c) => c.seal_str(secret, SECRET_AAD),
            None => self
                .inner
                .chain_key
                .derive_secret_cipher()
                .seal_str(secret, SECRET_AAD),
        }
    }

    /// Decrypts a stored secret. Legacy `plain:` values are still readable.
    fn open_secret(&self, enc: &str) -> Result<String, HistoryError> {
        if let Some(p) = enc.strip_prefix("plain:") {
            return Ok(p.to_string());
        }
        let derived = self.inner.chain_key.derive_secret_cipher();
        match &self.inner.cipher {
            Some(c) => c
                .open_str(enc, SECRET_AAD)
                .or_else(|_| derived.open_str(enc, SECRET_AAD)),
            None => derived.open_str(enc, SECRET_AAD),
        }
    }

    /// Re-seals legacy `plain:` target secrets with the current key (D85),
    /// in one transaction; each row is updated only if it still holds the
    /// value that was read. The decrypted value does not change. Returns
    /// the number of rows sealed.
    async fn reseal_legacy_secrets(&self) -> Result<usize, HistoryError> {
        let rows = sqlx::query(
            "SELECT id, secret_enc FROM notify_targets WHERE secret_enc LIKE 'plain:%'",
        )
        .fetch_all(&self.inner.pool)
        .await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut tx = self.inner.pool.begin().await?;
        let mut n = 0;
        for r in &rows {
            let (id, old) = (s(r, "id")?, s(r, "secret_enc")?);
            let Some(plain) = old.strip_prefix("plain:") else {
                continue;
            };
            let sealed = self.seal_secret(plain)?;
            let res = sqlx::query(
                "UPDATE notify_targets SET secret_enc = $1 WHERE id = $2 AND secret_enc = $3",
            )
            .bind(sealed)
            .bind(&id)
            .bind(&old)
            .execute(&mut *tx)
            .await?;
            n += res.rows_affected() as usize;
        }
        tx.commit().await?;
        tracing::info!(sealed = n, "re-sealed legacy plaintext webhook secrets");
        Ok(n)
    }

    /// Decrypted secret of a target.
    pub fn target_secret(&self, t: &NotifyTargetRow) -> Result<Option<String>, HistoryError> {
        t.secret_enc
            .as_deref()
            .map(|e| self.open_secret(e))
            .transpose()
    }

    pub async fn reload_targets(&self) -> Result<(), HistoryError> {
        let rows = sqlx::query(
            "SELECT id, url, secret_enc, min_severity, types, enabled, created_at, source \
             FROM notify_targets ORDER BY created_at, id",
        )
        .fetch_all(&self.inner.pool)
        .await?
        .iter()
        .map(target_from_row)
        .collect::<Result<Vec<_>, _>>()?;
        *self
            .inner
            .targets
            .write()
            .unwrap_or_else(|e| e.into_inner()) = rows;
        Ok(())
    }

    /// Cached targets (refreshed on every mutation through this store).
    /// Targets disabled at runtime carry `disabled_reason`.
    pub fn targets(&self) -> Vec<NotifyTargetRow> {
        let disabled = self
            .inner
            .disabled
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut v = self
            .inner
            .targets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for t in &mut v {
            t.disabled_reason = disabled.get(&t.id).cloned();
        }
        v
    }

    /// Stops creating deliveries for a target until it is updated through
    /// the admin API (or Shield restarts). In memory only.
    pub fn disable_target(&self, id: &str, reason: &str) {
        self.inner
            .disabled
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), reason.to_string());
    }

    fn enable_target(&self, id: &str) {
        self.inner
            .disabled
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }

    pub fn target(&self, id: &str) -> Option<NotifyTargetRow> {
        self.targets().into_iter().find(|t| t.id == id)
    }

    /// Ids of enabled targets accepting this event type / severity.
    pub fn matching_targets(&self, kind: &str, severity: Severity) -> Vec<String> {
        let disabled = self
            .inner
            .disabled
            .read()
            .unwrap_or_else(|e| e.into_inner());
        self.inner
            .targets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|t| t.accepts(kind, severity) && !disabled.contains_key(&t.id))
            .map(|t| t.id.clone())
            .collect()
    }

    /// Inserts a runtime (`source = api`) target. Validate the URL first
    /// (`shield_notify::validate_target_url`).
    pub async fn create_target(&self, t: &NewTarget) -> Result<NotifyTargetRow, HistoryError> {
        let id = format!("tgt_{}", Uuid::now_v7().simple());
        self.insert_target(&id, t, TargetSource::Api).await?;
        self.reload_targets().await?;
        self.target(&id)
            .ok_or_else(|| HistoryError::Internal("target vanished".into()))
    }

    async fn insert_target(
        &self,
        id: &str,
        t: &NewTarget,
        source: TargetSource,
    ) -> Result<(), HistoryError> {
        let secret = t
            .secret
            .as_deref()
            .map(|s| self.seal_secret(s))
            .transpose()?;
        sqlx::query(
            "INSERT INTO notify_targets (id, url, secret_enc, min_severity, types, enabled, created_at, source) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (id) DO UPDATE SET url = excluded.url, secret_enc = excluded.secret_enc, \
             min_severity = excluded.min_severity, types = excluded.types, source = excluded.source",
        )
        .bind(id.to_string())
        .bind(t.url.clone())
        .bind(secret)
        .bind(t.min_severity.map(|s| s.as_str().to_string()))
        .bind(serde_json::to_string(&t.types).unwrap_or_else(|_| "[]".into()))
        .bind(t.enabled.unwrap_or(true) as i64)
        .bind(to_ms(self.now()))
        .bind(source.as_str().to_string())
        .execute(&self.inner.pool)
        .await?;
        Ok(())
    }

    pub async fn update_target(
        &self,
        id: &str,
        p: &TargetPatch,
    ) -> Result<Option<NotifyTargetRow>, HistoryError> {
        let Some(cur) = self.target(id) else {
            return Ok(None);
        };
        let url = p.url.clone().unwrap_or(cur.url);
        let secret_enc = match &p.secret {
            None => cur.secret_enc,
            Some(None) => None,
            Some(Some(s)) => Some(self.seal_secret(s)?),
        };
        let min_sev = match p.min_severity {
            None => cur.min_severity,
            Some(v) => v,
        };
        let types = p.types.clone().unwrap_or(cur.types);
        let enabled = p.enabled.unwrap_or(cur.enabled);
        sqlx::query(
            "UPDATE notify_targets SET url = $1, secret_enc = $2, min_severity = $3, types = $4, enabled = $5 \
             WHERE id = $6",
        )
        .bind(url)
        .bind(secret_enc)
        .bind(min_sev.map(|s| s.as_str().to_string()))
        .bind(serde_json::to_string(&types).unwrap_or_else(|_| "[]".into()))
        .bind(enabled as i64)
        .bind(id.to_string())
        .execute(&self.inner.pool)
        .await?;
        self.enable_target(id);
        self.reload_targets().await?;
        Ok(self.target(id))
    }

    /// Deletes a target and its deliveries.
    pub async fn delete_target(&self, id: &str) -> Result<bool, HistoryError> {
        let mut tx = self.inner.pool.begin().await?;
        sqlx::query("DELETE FROM deliveries WHERE target_id = $1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        let r = sqlx::query("DELETE FROM notify_targets WHERE id = $1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.enable_target(id);
        self.reload_targets().await?;
        Ok(r.rows_affected() > 0)
    }

    /// Makes `source = config` rows match the config file: upserts each
    /// target (id derived from the URL) and removes config targets that are
    /// no longer listed. The `enabled` flag set at runtime is preserved.
    /// Rows that already match are not rewritten, so an unchanged config
    /// does not write at every start. Best effort: every target is tried
    /// and the first error is returned at the end.
    pub async fn sync_config_targets(&self, targets: &[NotifyTarget]) -> Result<(), HistoryError> {
        let mut keep = Vec::new();
        let mut first_err: Option<HistoryError> = None;
        let current = self.targets();
        for t in targets {
            let id = config_target_id(&t.url);
            keep.push(id.clone());
            let unchanged = current.iter().find(|c| c.id == id).is_some_and(|c| {
                c.source == TargetSource::Config
                    && c.url == t.url
                    && c.min_severity == t.min_severity
                    && c.types == t.types
                    && match (&c.secret_enc, &t.secret) {
                        (None, None) => true,
                        (Some(enc), Some(want)) => {
                            !enc.starts_with("plain:")
                                && self.open_secret(enc).is_ok_and(|s| s == *want)
                        }
                        _ => false,
                    }
            });
            if unchanged {
                continue;
            }
            if let Err(e) = self
                .insert_target(
                    &id,
                    &NewTarget {
                        url: t.url.clone(),
                        secret: t.secret.clone(),
                        min_severity: t.min_severity,
                        types: t.types.clone(),
                        enabled: Some(true),
                    },
                    TargetSource::Config,
                )
                .await
            {
                tracing::warn!(target_id = %id, error = %e, "cannot store notify target from config");
                first_err.get_or_insert(e);
            }
        }
        let stale: Vec<String> = current
            .iter()
            .filter(|c| c.source == TargetSource::Config && !keep.contains(&c.id))
            .map(|c| c.id.clone())
            .collect();
        for id in stale {
            if let Err(e) = self.delete_target(&id).await {
                tracing::warn!(target_id = %id, error = %e, "cannot remove notify target no longer in config");
                first_err.get_or_insert(e);
            }
        }
        if let Err(e) = self.reload_targets().await {
            first_err.get_or_insert(e);
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    // ------------------------------------------------------------ admin log

    /// [`Self::log_admin_access_from`] without a client address.
    pub async fn log_admin_access(
        &self,
        admin_id: &str,
        endpoint: &str,
        query: Option<&str>,
        status: Option<u16>,
    ) -> Result<(), HistoryError> {
        self.log_admin_access_from(admin_id, endpoint, query, status, None)
            .await
    }

    /// Appends one row to the admin audit trail (hash chained): who
    /// (`admin_id`), what (`endpoint`, `query`), the result (`status`;
    /// `None` for the row written before a state-changing request runs)
    /// and where the request came from (`client_ip`, the TCP peer in its
    /// canonical form).
    pub async fn log_admin_access_from(
        &self,
        admin_id: &str,
        endpoint: &str,
        query: Option<&str>,
        status: Option<u16>,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<(), HistoryError> {
        let client_ip = client_ip.map(|ip| ip.to_canonical().to_string());
        let id = Uuid::now_v7().to_string();
        let ts = to_ms(self.now());
        self.insert_admin_access(&id, ts, admin_id, endpoint, query, status, client_ip)
            .await
    }

    /// Appends one row to the admin audit trail like
    /// [`Self::log_admin_access_from`], with its id and time given: a
    /// record kept while the trail could not be written keeps the time of
    /// what it records. Chained in the order written (its `seq`), so its
    /// time may be older than the row before it. A row whose id is already
    /// stored is refused (a constraint error, see [`Self::is_duplicate`]):
    /// a record handed over twice is written once.
    pub async fn log_admin_record(&self, r: &crate::AdminRecord<'_>) -> Result<(), HistoryError> {
        self.insert_admin_access(
            r.id,
            r.ts_ms,
            r.admin_id,
            r.endpoint,
            r.query,
            r.status,
            r.client_ip.map(|ip| ip.to_canonical().to_string()),
        )
        .await
    }

    /// Whether `e` is the refusal of a row that is stored already (or
    /// otherwise cannot be stored), as opposed to the database being
    /// unavailable: retrying it changes nothing.
    pub fn is_duplicate(e: &HistoryError) -> bool {
        db::is_row_error(e)
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_admin_access(
        &self,
        id: &str,
        ts: i64,
        admin_id: &str,
        endpoint: &str,
        query: Option<&str>,
        status: Option<u16>,
        client_ip: Option<String>,
    ) -> Result<(), HistoryError> {
        let (admin_id, endpoint, query) =
            (&db_text(admin_id), &db_text(endpoint), db_text_opt(query));
        let query = query.as_deref();
        // Holding the head lock across the insert keeps the chain ordered.
        let mut heads = self.inner.aux_heads.lock().await;
        let (prev_seq, prev_hash) = heads
            .get(ADMIN_ACCESS_CHAIN)
            .cloned()
            .unwrap_or((0, GENESIS_HASH.to_string()));
        let seq = prev_seq + 1;
        let status = status.map(i64::from);
        let content = admin_access_content(
            id,
            ts,
            admin_id,
            endpoint,
            query,
            status,
            seq,
            client_ip.as_deref(),
        );
        let hash = aux_chain_hash(
            &self.inner.chain_key,
            ADMIN_ACCESS_CHAIN,
            &prev_hash,
            &content,
        );
        sqlx::query(
            "INSERT INTO admin_access_log (id, ts, admin_id, endpoint, query, status, seq, prev_hash, hash, client_ip) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(id.to_string())
        .bind(ts)
        .bind(admin_id.to_string())
        .bind(endpoint.to_string())
        .bind(query.map(str::to_string))
        .bind(status)
        .bind(seq)
        .bind(prev_hash)
        .bind(hash.clone())
        .bind(client_ip)
        .execute(&self.inner.pool)
        .await?;
        heads.insert(ADMIN_ACCESS_CHAIN.to_string(), (seq, hash));
        Ok(())
    }

    pub async fn admin_access_log(&self, limit: u32) -> Result<Vec<AdminAccessRow>, HistoryError> {
        let rows = sqlx::query(
            "SELECT id, ts, admin_id, endpoint, query, status, client_ip FROM admin_access_log ORDER BY ts DESC, id DESC LIMIT $1",
        )
        .bind(limit.clamp(1, MAX_LIMIT) as i64)
        .fetch_all(&self.inner.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(AdminAccessRow {
                    id: s(r, "id")?,
                    ts: fmt_ms(i(r, "ts")?),
                    admin_id: s(r, "admin_id")?,
                    endpoint: s(r, "endpoint")?,
                    query: os(r, "query")?,
                    status: oi(r, "status")?,
                    client_ip: os(r, "client_ip")?,
                })
            })
            .collect()
    }

    // ------------------------------------------------------------ request log / raw

    /// Writes a batch of access records, chained after the `request_log`
    /// head, in one transaction with the head they lead to: either every
    /// row of the batch and its chain link is committed, or nothing (and
    /// the head stays where it was). Hashing happens here, in the
    /// request-log writer task, never on the request path.
    ///
    /// Access records are append-only: a second record of a request id in
    /// the same batch updates the first one before it is hashed (token
    /// counts, latency, status and verdict, as the upsert of schema v4
    /// did), but a record that is already committed is never changed: a
    /// later one with its id is not written and reported in
    /// [`RequestLogWrite::duplicates`].
    pub(crate) async fn insert_request_logs(
        &self,
        entries: &[RequestLogEntry],
    ) -> Result<RequestLogWrite, HistoryError> {
        let mut rows = merge_request_logs(entries);
        // Lock order everywhere: head lock, then the transaction. Holding it
        // keeps retention (which cuts this chain) out until the commit.
        let mut heads = self.inner.aux_heads.lock().await;
        let start = heads
            .get(REQUEST_LOG_CHAIN)
            .cloned()
            .unwrap_or((0, GENESIS_HASH.to_string()));
        // Fast path: none of the request ids is stored yet (the proxy writes
        // one record per request). If the insert skipped a stored id, its
        // chain position would stay empty: the transaction is rolled back
        // and the batch written again without the stored ids.
        let mut duplicates = 0;
        let mut tx = self.inner.pool.begin().await?;
        if !self.insert_chained_logs(&mut tx, &mut rows, &start).await? {
            tx.rollback().await?;
            tx = self.inner.pool.begin().await?;
            let existing = existing_request_ids(&mut tx, &rows).await?;
            let before = rows.len();
            rows.retain(|r| !existing.contains(&r.request_id));
            duplicates = (before - rows.len()) as u64;
            if !self.insert_chained_logs(&mut tx, &mut rows, &start).await? {
                return Err(HistoryError::Internal(
                    "request_log: a request id was stored while the batch was written".into(),
                ));
            }
        }
        tx.commit().await?;
        if let Some(last) = rows.last() {
            heads.insert(REQUEST_LOG_CHAIN.to_string(), (last.seq, last.hash.clone()));
        }
        Ok(RequestLogWrite {
            written: rows.len() as u64,
            duplicates,
        })
    }

    /// Chains `rows` after `start` (seq and hash of each) and inserts them,
    /// skipping request ids that are already stored. Returns false when one
    /// was skipped: the batch then has a hole and must not be committed.
    async fn insert_chained_logs(
        &self,
        tx: &mut sqlx::Transaction<'static, sqlx::Any>,
        rows: &mut [LogRow],
        start: &Head,
    ) -> Result<bool, HistoryError> {
        let key = &self.inner.chain_key;
        let (mut seq, mut head) = start.clone();
        for r in rows.iter_mut() {
            seq += 1;
            r.seq = seq;
            r.hash = r.content().chain_hash(key, &head);
            head.clone_from(&r.hash);
        }
        let mut rest = &rows[..];
        while !rest.is_empty() {
            let (chunk, tail) = rest.split_at(insert_chunk(rest.len()));
            let mut q = sqlx::query(sqlx::AssertSqlSafe(request_log_insert_sql(chunk.len())));
            for r in chunk {
                q = q
                    .bind(r.request_id.clone())
                    .bind(r.ts)
                    .bind(r.key_id.clone())
                    .bind(r.user_id.clone())
                    .bind(r.client_ip.clone())
                    .bind(r.model.clone())
                    .bind(r.path.clone())
                    .bind(r.prompt_tokens)
                    .bind(r.completion_tokens)
                    .bind(r.latency_ms)
                    .bind(r.status)
                    .bind(r.verdict.clone())
                    .bind(r.seq)
                    .bind(r.hash.clone());
            }
            if q.execute(&mut **tx).await?.rows_affected() != chunk.len() as u64 {
                return Ok(false);
            }
            rest = tail;
        }
        Ok(true)
    }

    /// Access records, newest first (`GET /admin/requests`). The cursor is
    /// `<ms>:<request id>` of the last row of the previous page.
    pub async fn list_request_log(
        &self,
        f: &RequestLogFilter,
    ) -> Result<Page<RequestLogRow>, HistoryError> {
        let mut w = Where::default();
        if let Some(t) = f.from {
            w.push("ts >= {}", vec![Bind::I64(to_ms(t))]);
        }
        if let Some(t) = f.to {
            w.push("ts < {}", vec![Bind::I64(to_ms(t))]);
        }
        if let Some(ip) = &f.ip {
            // Stored in canonical form; accept any spelling of the address.
            let ip = ip
                .parse::<std::net::IpAddr>()
                .map(|i| i.to_string())
                .unwrap_or_else(|_| ip.clone());
            w.push("client_ip = {}", vec![Bind::Str(ip)]);
        }
        if let Some(u) = &f.user_id {
            w.push("user_id = {}", vec![Bind::Str(u.clone())]);
        }
        if let Some(k) = &f.key_id {
            w.push("key_id = {}", vec![Bind::Str(k.clone())]);
        }
        if let Some(m) = &f.model {
            w.push("model = {}", vec![Bind::Str(m.clone())]);
        }
        if let Some(v) = &f.verdict {
            w.push("verdict = {}", vec![Bind::Str(v.clone())]);
        }
        if let Some(st) = f.status {
            w.push("status = {}", vec![Bind::I64(i64::from(st))]);
        }
        if let Some(c) = &f.cursor {
            let (ms, id) = parse_ts_cursor(c)?;
            w.push(
                "(ts < {} OR (ts = {} AND request_id < {}))",
                vec![Bind::I64(ms), Bind::I64(ms), Bind::Str(id)],
            );
        }
        let limit = limit_of(f.limit);
        let lp = w.bind(Bind::I64(limit + 1));
        let sql = format!(
            "SELECT request_id, ts, key_id, user_id, client_ip, model, path, prompt_tokens, \
             completion_tokens, latency_ms, status, verdict FROM request_log{} \
             ORDER BY ts DESC, request_id DESC LIMIT {lp}",
            w.sql()
        );
        let mut items = sqlx::query_with(sqlx::AssertSqlSafe(sql), w.args())
            .fetch_all(&self.inner.pool)
            .await?
            .iter()
            .map(|r| {
                let ts_ms = i(r, "ts")?;
                Ok(RequestLogRow {
                    request_id: s(r, "request_id")?,
                    ts: fmt_ms(ts_ms),
                    ts_ms,
                    key_id: os(r, "key_id")?,
                    user_id: os(r, "user_id")?,
                    client_ip: os(r, "client_ip")?,
                    model: os(r, "model")?,
                    path: os(r, "path")?,
                    prompt_tokens: oi(r, "prompt_tokens")?,
                    completion_tokens: oi(r, "completion_tokens")?,
                    latency_ms: oi(r, "latency_ms")?,
                    status: oi(r, "status")?,
                    verdict: s(r, "verdict")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()?;
        let next_cursor = if items.len() as i64 > limit {
            items.truncate(limit as usize);
            items
                .last()
                .map(|r| format!("{}:{}", r.ts_ms, r.request_id))
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    pub async fn request_log_count(&self) -> Result<i64, HistoryError> {
        Ok(sqlx::query("SELECT COUNT(*) AS n FROM request_log")
            .fetch_one(&self.inner.pool)
            .await?
            .try_get::<i64, _>("n")?)
    }

    /// Decrypts a stored raw request (`raw_ref` of an event).
    pub async fn read_raw(&self, raw_ref: &str) -> Result<Option<Vec<u8>>, HistoryError> {
        let Some(c) = &self.inner.cipher else {
            return Err(HistoryError::Config("no encryption key configured".into()));
        };
        let row =
            sqlx::query("SELECT request_id, nonce, ciphertext FROM raw_requests WHERE id = $1")
                .bind(raw_ref.to_string())
                .fetch_optional(&self.inner.pool)
                .await?;
        let Some(r) = row else { return Ok(None) };
        let rid = s(&r, "request_id")?;
        // The authenticated data is the request id stored in the row, so
        // the row must be the one of this reference: otherwise a row copied
        // from another request (id, nonce and ciphertext) would decrypt as
        // this event's evidence.
        if !raw_ref_matches(raw_ref, &rid) {
            return Err(HistoryError::Tampered(
                "stored raw request does not belong to this reference".into(),
            ));
        }
        Ok(Some(c.decrypt(
            &s(&r, "nonce")?,
            &s(&r, "ciphertext")?,
            rid.as_bytes(),
        )?))
    }

    // ------------------------------------------------------------ verification

    /// Re-computes every audit chain (events, `block_history`,
    /// `admin_access_log`) and checks it against the live heads and the
    /// last stored checkpoint. See [`Self::verify_chain_against`].
    pub async fn verify_chain(&self) -> Result<VerifyReport, HistoryError> {
        self.verify_chain_against(None).await
    }

    pub(crate) async fn findings_for(
        &self,
        events: &[StoredEvent],
    ) -> Result<Vec<Vec<FindingRow>>, HistoryError> {
        let mut w = Where::default();
        let phs: Vec<String> = events
            .iter()
            .map(|e| w.bind(Bind::Str(e.row.id.clone())))
            .collect();
        let sql = format!(
            "SELECT event_id, idx, detector, rule_id, category, method, score, stage, evidence \
             FROM findings WHERE event_id IN ({}) ORDER BY event_id, idx",
            phs.join(", ")
        );
        let rows = sqlx::query_with(sqlx::AssertSqlSafe(sql), w.args())
            .fetch_all(&self.inner.pool)
            .await?;
        let mut map: std::collections::HashMap<String, Vec<FindingRow>> = Default::default();
        for r in &rows {
            map.entry(s(r, "event_id")?)
                .or_default()
                .push(finding_from_row(r)?);
        }
        Ok(events
            .iter()
            .map(|e| map.remove(&e.row.id).unwrap_or_default())
            .collect())
    }

    /// `(seq, hash)` of the newest event (or the anchor / genesis).
    pub(crate) async fn chain_head(&self) -> Result<(i64, String), HistoryError> {
        let row = sqlx::query("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&self.inner.pool)
            .await?;
        if let Some(r) = row {
            return Ok((i(&r, "seq")?, s(&r, "hash")?));
        }
        let anchor = sqlx::query("SELECT value FROM meta WHERE key = $1")
            .bind(anchor_key(EVENTS_CHAIN))
            .fetch_optional(&self.inner.pool)
            .await?
            .map(|r| r.try_get::<String, _>("value"))
            .transpose()?;
        Ok(anchor
            .and_then(|v| parse_anchor(&self.inner.chain_key, EVENTS_CHAIN, &v))
            .map(|a| (a.seq, a.hash))
            .unwrap_or((0, GENESIS_HASH.to_string())))
    }
}

/// Outcome of [`HistoryStore::insert_request_logs`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RequestLogWrite {
    /// Access records committed (and chained).
    pub written: u64,
    /// Records not written because their request id is already stored.
    pub duplicates: u64,
}

/// An access record as stored (and hashed).
struct LogRow {
    request_id: String,
    ts: i64,
    key_id: Option<String>,
    user_id: Option<String>,
    client_ip: Option<String>,
    model: Option<String>,
    path: Option<String>,
    prompt_tokens: Option<i64>,
    completion_tokens: Option<i64>,
    latency_ms: Option<i64>,
    status: Option<i64>,
    verdict: String,
    seq: i64,
    hash: String,
}

impl LogRow {
    fn new(e: &RequestLogEntry) -> Self {
        Self {
            request_id: crate::record::request_id_str(&e.request_id),
            ts: to_ms(e.ts),
            key_id: db_text_opt(e.key_id.as_deref()),
            user_id: db_text_opt(e.user_id.as_deref()),
            client_ip: e.client_ip.map(|i| i.to_string()),
            model: db_text_opt(e.model.as_deref()),
            path: db_text_opt(e.path.as_deref()),
            prompt_tokens: e.prompt_tokens.map(|v| v as i64),
            completion_tokens: e.completion_tokens.map(|v| v as i64),
            latency_ms: e.latency_ms.map(|v| v as i64),
            status: e.status.map(i64::from),
            verdict: db_text(&e.verdict),
            seq: 0,
            hash: String::new(),
        }
    }

    fn content(&self) -> RequestLogContent<'_> {
        RequestLogContent {
            request_id: &self.request_id,
            ts: self.ts,
            key_id: self.key_id.as_deref(),
            user_id: self.user_id.as_deref(),
            client_ip: self.client_ip.as_deref(),
            model: self.model.as_deref(),
            path: self.path.as_deref(),
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
            latency_ms: self.latency_ms,
            status: self.status,
            verdict: &self.verdict,
            seq: self.seq,
        }
    }
}

/// Rows of a batch in arrival order, one per request id: a later entry
/// of the same id updates what the schema v4 upsert updated (token
/// counts, latency, status, verdict) and keeps the rest of the first.
fn merge_request_logs(entries: &[RequestLogEntry]) -> Vec<LogRow> {
    let mut rows: Vec<LogRow> = Vec::with_capacity(entries.len());
    let mut at: HashMap<Uuid, usize> = HashMap::with_capacity(entries.len());
    for e in entries {
        match at.get(&e.request_id) {
            Some(&i) => {
                let r = &mut rows[i];
                r.prompt_tokens = e.prompt_tokens.map(|v| v as i64);
                r.completion_tokens = e.completion_tokens.map(|v| v as i64);
                r.latency_ms = e.latency_ms.map(|v| v as i64);
                r.status = e.status.map(i64::from);
                r.verdict = db_text(&e.verdict);
            }
            None => {
                at.insert(e.request_id, rows.len());
                rows.push(LogRow::new(e));
            }
        }
    }
    rows
}

/// Most access records per INSERT statement (14 bound values each).
const INSERT_CHUNK_MAX: usize = 64;

/// Rows of the next statement: the largest power of two up to
/// [`INSERT_CHUNK_MAX`], so only a handful of distinct statements exist
/// (each one prepared once per connection and cached).
fn insert_chunk(remaining: usize) -> usize {
    let n = remaining.min(INSERT_CHUNK_MAX);
    1 << (usize::BITS - 1 - n.leading_zeros())
}

/// `INSERT INTO request_log (...) VALUES (...), ... ON CONFLICT DO
/// NOTHING` for `rows` rows (a power of two up to [`INSERT_CHUNK_MAX`]).
fn request_log_insert_sql(rows: usize) -> &'static str {
    static SQL: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    let all = SQL.get_or_init(|| {
        let cols = REQUEST_LOG_COLS.split(',').count();
        (0..=INSERT_CHUNK_MAX.trailing_zeros())
            .map(|p| {
                let n = 1usize << p;
                let values: Vec<String> = (0..n)
                    .map(|r| {
                        let phs: Vec<String> =
                            (1..=cols).map(|c| format!("${}", r * cols + c)).collect();
                        format!("({})", phs.join(", "))
                    })
                    .collect();
                format!(
                    "INSERT INTO request_log ({REQUEST_LOG_COLS}) VALUES {} \
                     ON CONFLICT (request_id) DO NOTHING",
                    values.join(", ")
                )
            })
            .collect()
    });
    &all[rows.trailing_zeros() as usize]
}

/// Request ids of `rows` that are already stored.
async fn existing_request_ids(
    conn: &mut AnyConnection,
    rows: &[LogRow],
) -> Result<std::collections::HashSet<String>, sqlx::Error> {
    let mut found = std::collections::HashSet::new();
    let mut rest = rows;
    while !rest.is_empty() {
        let (chunk, tail) = rest.split_at(insert_chunk(rest.len()));
        let mut w = Where::default();
        let phs: Vec<String> = chunk
            .iter()
            .map(|r| w.bind(Bind::Str(r.request_id.clone())))
            .collect();
        let sql = format!(
            "SELECT request_id FROM request_log WHERE request_id IN ({})",
            phs.join(", ")
        );
        for r in sqlx::query_with(sqlx::AssertSqlSafe(sql), w.args())
            .fetch_all(&mut *conn)
            .await?
        {
            found.insert(s(&r, "request_id")?);
        }
        rest = tail;
    }
    Ok(found)
}

/// Fields of a new `block_history` row.
/// Whether a text of `op` holds a NUL (see [`db_text`]).
fn block_op_needs_db_text(op: &BlockOp) -> bool {
    let (target, actor, note) = match op {
        BlockOp::Apply {
            target,
            actor,
            note,
            ..
        }
        | BlockOp::Remove {
            target,
            actor,
            note,
            ..
        } => (target, actor, note),
    };
    [Some(target.as_str()), Some(actor.as_str()), note.as_deref()]
        .into_iter()
        .flatten()
        .any(|s| s.contains('\0'))
}

/// `op` with its texts as stored ([`db_text`]).
fn block_op_db_text(op: &BlockOp) -> BlockOp {
    let mut op = op.clone();
    match &mut op {
        BlockOp::Apply {
            target,
            actor,
            note,
            ..
        }
        | BlockOp::Remove {
            target,
            actor,
            note,
            ..
        } => {
            *target = db_text(target);
            *actor = db_text(actor);
            *note = db_text_opt(note.as_deref());
        }
    }
    op
}

struct BlockHistoryInsert<'a> {
    target: &'a str,
    request_id: Option<&'a str>,
    action: &'a str,
    level: Option<i64>,
    until: Option<&'a str>,
    actor: &'a str,
    note: Option<&'a str>,
    ts: i64,
}

async fn insert_block_history(
    conn: &mut AnyConnection,
    key: &ChainKey,
    head: &mut Head,
    b: BlockHistoryInsert<'_>,
) -> Result<(), sqlx::Error> {
    let id = Uuid::now_v7().to_string();
    let seq = head.0 + 1;
    let content = block_history_content(
        &id,
        b.target,
        b.request_id,
        b.action,
        b.level,
        b.until,
        b.actor,
        b.note,
        b.ts,
        seq,
    );
    let hash = aux_chain_hash(key, BLOCK_HISTORY_CHAIN, &head.1, &content);
    sqlx::query(
        "INSERT INTO block_history (id, target, event_id, request_id, action, level, until, actor, note, ts, \
         seq, prev_hash, hash) VALUES ($1, $2, NULL, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(b.target.to_string())
    .bind(b.request_id.map(str::to_string))
    .bind(b.action.to_string())
    .bind(b.level)
    .bind(b.until.map(str::to_string))
    .bind(b.actor.to_string())
    .bind(b.note.map(str::to_string))
    .bind(b.ts)
    .bind(seq)
    .bind(head.1.clone())
    .bind(hash.clone())
    .execute(&mut *conn)
    .await?;
    *head = (seq, hash);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_chunks_are_powers_of_two() {
        for (n, want) in [
            (1, 1),
            (2, 2),
            (3, 2),
            (36, 32),
            (63, 32),
            (64, 64),
            (100, 64),
            (256, 64),
        ] {
            assert_eq!(insert_chunk(n), want, "{n}");
        }
        let mut sizes = std::collections::BTreeSet::new();
        for total in 1..=600usize {
            let (mut rest, mut sum) = (total, 0);
            while rest > 0 {
                let c = insert_chunk(rest);
                sizes.insert(c);
                sum += c;
                rest -= c;
            }
            assert_eq!(sum, total);
        }
        assert_eq!(sizes.len(), 7, "{sizes:?}");
        for size in sizes {
            let sql = request_log_insert_sql(size);
            assert_eq!(sql.matches('(').count(), size + 2, "{sql}");
            assert!(
                sql.contains(&format!("${}) ON CONFLICT", size * 14)),
                "{sql}"
            );
        }
    }

    /// A second record of a request id in the same batch updates what the
    /// schema v4 upsert updated and keeps everything else of the first.
    #[test]
    fn batch_duplicates_merge_like_the_old_upsert() {
        let id = Uuid::now_v7();
        let first = RequestLogEntry {
            request_id: id,
            ts: shield_core::datetime::UtcDateTime::now(),
            key_id: Some("k".into()),
            user_id: Some("u".into()),
            client_ip: Some("10.0.0.1".parse().unwrap()),
            model: Some("m".into()),
            path: Some("/v1/chat/completions".into()),
            prompt_tokens: Some(1),
            completion_tokens: Some(2),
            latency_ms: Some(3),
            status: Some(200),
            verdict: "allow".into(),
        };
        let other = RequestLogEntry {
            request_id: Uuid::now_v7(),
            ..first.clone()
        };
        let second = RequestLogEntry {
            key_id: Some("changed".into()),
            prompt_tokens: None,
            completion_tokens: Some(9),
            latency_ms: Some(30),
            status: Some(499),
            verdict: "error".into(),
            ..first.clone()
        };
        let rows = merge_request_logs(&[first, other, second]);
        assert_eq!(rows.len(), 2);
        let r = &rows[0];
        assert_eq!(r.key_id.as_deref(), Some("k"));
        assert_eq!(
            (r.prompt_tokens, r.completion_tokens, r.latency_ms, r.status),
            (None, Some(9), Some(30), Some(499))
        );
        assert_eq!(r.verdict, "error");
    }

    #[test]
    fn urls_are_scrubbed_from_messages() {
        let m = "request failed: error sending request for url \
                 (https://hooks.slack.com/services/T000/B000/XXXXSECRET): connection refused";
        let s = scrub_urls(m);
        assert!(!s.contains("XXXXSECRET") && !s.contains("T000"), "{s}");
        assert!(s.contains("https://hooks.slack.com/…"), "{s}");
        assert_eq!(
            scrub_urls("a http://u:p@h.example:8/x?y b"),
            "a http://h.example:8/… b"
        );
        assert_eq!(scrub_urls("no url here"), "no url here");
        assert_eq!(scrub_urls("HTTP 500"), "HTTP 500");
    }
}
