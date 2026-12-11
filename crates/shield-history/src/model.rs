//! Public row / query types returned by [`crate::HistoryStore`].

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use shield_core::datetime::UtcDateTime;
use shield_core::Severity;
use uuid::Uuid;

use crate::record::{EventRow, FindingRow};

/// A page of results with an opaque cursor for the next page.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// Filters for `GET /admin/events`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EventFilter {
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    pub from: Option<UtcDateTime>,
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    pub to: Option<UtcDateTime>,
    /// Exact severity.
    pub severity: Option<Severity>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// Matches `client_ip` or `peer_ip`.
    pub ip: Option<String>,
    pub user_id: Option<String>,
    pub key_id: Option<String>,
    /// Matches the primary rule or any finding.
    pub rule_id: Option<String>,
    /// Matches the primary category or any finding.
    pub category: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<u32>,
}

/// A stored event with its chain hashes.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredEvent {
    pub row: EventRow,
    pub prev_hash: String,
    pub hash: String,
}

impl StoredEvent {
    /// JSON view in the docs/04 section 4 shape (payload omitted).
    pub fn to_json(&self) -> Value {
        let mut v = serde_json::to_value(&self.row).unwrap_or(Value::Null);
        if let Value::Object(m) = &mut v {
            m.remove("payload");
            m.remove("ts_ms");
            let chain: Value =
                serde_json::from_str(&self.row.forwarded_chain).unwrap_or(Value::Array(vec![]));
            m.insert("forwarded_chain".into(), chain);
            m.insert("shadow".into(), Value::Bool(self.row.shadow != 0));
            m.insert("event_id".into(), Value::String(self.row.id.clone()));
            m.insert("prev_hash".into(), Value::String(self.prev_hash.clone()));
            m.insert("hash".into(), Value::String(self.hash.clone()));
        }
        v
    }

    pub fn payload(&self) -> Value {
        serde_json::from_str(&self.row.payload).unwrap_or(Value::Null)
    }
}

/// An event with findings and delivery history (`GET /admin/events/{id}`).
#[derive(Debug, Clone)]
pub struct EventDetail {
    pub event: StoredEvent,
    pub findings: Vec<FindingRow>,
    pub deliveries: Vec<DeliveryRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetSource {
    Config,
    Api,
}

impl TargetSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetSource::Config => "config",
            TargetSource::Api => "api",
        }
    }
}

/// A webhook target (`notify_targets`). The secret is never serialized.
#[derive(Debug, Clone, Serialize)]
pub struct NotifyTargetRow {
    pub id: String,
    pub url: String,
    #[serde(skip)]
    pub secret_enc: Option<String>,
    pub has_secret: bool,
    pub min_severity: Option<Severity>,
    pub types: Vec<String>,
    pub enabled: bool,
    pub created_at: String,
    pub source: TargetSource,
    /// Set when Shield disabled the target at runtime (e.g. its host
    /// resolves to a refused internal address); no deliveries are created.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,
}

impl NotifyTargetRow {
    /// Severity and type-glob filter. `system.checkpoint` (96 a day) goes
    /// only to targets that opt in with a type pattern other than a bare
    /// `*` that matches it (e.g. `system.checkpoint` or `system.*`).
    pub fn accepts(&self, kind: &str, severity: Severity) -> bool {
        if !self.enabled || self.disabled_reason.is_some() {
            return false;
        }
        if kind == crate::CHECKPOINT_EVENT {
            return self.types.iter().any(|g| g != "*" && glob_match(g, kind));
        }
        self.min_severity.is_none_or(|m| severity >= m)
            && (self.types.is_empty() || self.types.iter().any(|g| glob_match(g, kind)))
    }
}

/// New target (runtime registration or config sync).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct NewTarget {
    pub url: String,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub min_severity: Option<Severity>,
    #[serde(default)]
    pub types: Vec<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Partial update (`PATCH /admin/notify/targets/{id}`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TargetPatch {
    #[serde(default)]
    pub url: Option<String>,
    /// `Some(None)` (JSON `null`) removes the secret.
    #[serde(default, deserialize_with = "double_option")]
    pub secret: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    pub min_severity: Option<Option<Severity>>,
    #[serde(default)]
    pub types: Option<Vec<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

fn double_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// Delivery status values.
pub mod status {
    pub const PENDING: &str = "pending";
    pub const DELIVERED: &str = "delivered";
    /// Last attempt failed; another attempt is scheduled.
    pub const FAILED: &str = "failed";
    /// Gave up (24h after creation).
    pub const DEAD: &str = "dead";
    /// Dropped by the dedup window (counted in a later digest).
    pub const SUPPRESSED: &str = "suppressed";
    pub const ALL: &[&str] = &[PENDING, DELIVERED, FAILED, DEAD, SUPPRESSED];
}

#[derive(Debug, Clone, Serialize)]
pub struct DeliveryRow {
    pub id: String,
    pub event_id: String,
    pub target_id: String,
    pub target_url: Option<String>,
    pub event_type: Option<String>,
    pub status: String,
    pub attempts: i64,
    pub next_attempt_at: String,
    pub last_http_status: Option<i64>,
    pub last_error: Option<String>,
    pub delivered_at: Option<String>,
    pub created_at: String,
}

/// A delivery that is due, joined with everything the worker needs.
#[derive(Debug, Clone)]
pub struct DueDelivery {
    pub id: String,
    pub event_id: String,
    pub target_id: String,
    pub target_url: String,
    pub secret: Option<String>,
    pub attempts: i64,
    pub created_at_ms: i64,
    pub event_type: String,
    pub severity: String,
    pub payload: String,
    pub key_id: Option<String>,
    pub user_id: Option<String>,
    pub client_ip: Option<String>,
    pub category: Option<String>,
    /// `block.target` of the event (`principal.*` events).
    pub block_target: Option<String>,
    /// `block.level` of the event (`principal.*` events).
    pub block_level: Option<i64>,
    /// Next attempt time stored in the row when it was read (used to claim
    /// the delivery before sending).
    pub next_attempt_at_ms: i64,
    /// The target has a signing secret that cannot be decrypted (wrong key):
    /// the delivery must fail rather than go out unsigned.
    pub secret_error: Option<String>,
}

/// Result of one delivery attempt.
#[derive(Debug, Clone)]
pub struct DeliveryUpdate {
    pub status: &'static str,
    pub attempts: i64,
    pub next_attempt_at_ms: i64,
    pub last_http_status: Option<i64>,
    pub last_error: Option<String>,
    pub delivered_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveBlockRow {
    pub target: String,
    pub level: i64,
    /// `None` = indefinite.
    pub until: Option<String>,
    #[serde(skip)]
    pub until_ms: Option<i64>,
    pub strike_count: i64,
    pub last_event_id: Option<String>,
    pub created_at: String,
    /// May be dropped in the kernel (`auto_block.kernel_drop`, see
    /// [`BlockOp::Apply::kernel_drop`]); `None` for rows written before
    /// schema v3 (unknown). Not part of the admin API output.
    #[serde(skip)]
    pub kernel_drop: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockHistoryRow {
    pub id: String,
    pub target: String,
    pub event_id: Option<String>,
    pub request_id: Option<String>,
    pub action: String,
    pub level: Option<i64>,
    pub until: Option<String>,
    pub actor: String,
    pub note: Option<String>,
    pub ts: String,
    #[serde(skip)]
    pub ts_ms: i64,
}

/// Block mutation persisted by the writer task (keeps ordering with events).
#[derive(Debug, Clone)]
pub enum BlockOp {
    /// `blocked` or `extended`.
    Apply {
        target: String,
        action: &'static str,
        level: u8,
        until: Option<UtcDateTime>,
        strike_count: u32,
        request_id: Option<Uuid>,
        actor: String,
        note: Option<String>,
        at: UtcDateTime,
        /// The block qualifies for kernel drop (`auto_block.kernel_drop`):
        /// a manual IP block, or an automatic all-scope IP block from
        /// attack evidence whose client address was the TCP peer. Stored in
        /// `active_blocks.kernel_drop` only (not in the chained
        /// `block_history` row), so a restart re-adds the block to the nft
        /// sets.
        kernel_drop: bool,
    },
    /// `released` or `expired`.
    Remove {
        target: String,
        action: &'static str,
        actor: String,
        note: Option<String>,
        at: UtcDateTime,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct StatRow {
    pub key: Option<String>,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackerRow {
    pub client_ip: String,
    pub events: i64,
    pub blocked: i64,
    pub last_seen: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatsGroup {
    Category,
    KeyId,
    Day,
}

/// Hash chain verification result.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub checked: u64,
    pub first_seq: Option<i64>,
    pub last_seq: Option<i64>,
    /// First broken event, if any.
    pub broken_event_id: Option<String>,
    pub broken_seq: Option<i64>,
    pub reason: Option<String>,
    /// Events up to this seq predate the keyed chain (migration 0002) and are
    /// verified with unkeyed SHA-256 up to their sealed head.
    pub legacy_until_seq: Option<i64>,
    /// Events-chain seq of the newest checkpoint verified against.
    pub checkpoint_seq: Option<i64>,
    pub checkpoint_ts: Option<String>,
    /// The other chains, in this order: `block_history`,
    /// `admin_access_log`, `request_log` (access records).
    pub tables: Vec<crate::chain::TableReport>,
    /// Only rows after the newest verified checkpoint were walked.
    pub incremental: bool,
    /// Incremental runs: events seq the walk started after.
    pub verified_from_seq: Option<i64>,
    /// Chain heads reached by the walk (events first).
    pub heads: Vec<crate::chain::ChainHead>,
    /// Set when the failure is a chain shorter than an expected head.
    #[serde(skip)]
    pub truncation: Option<crate::chain::Truncation>,
}

/// Filters for `GET /admin/requests` (the access records of
/// `request_log`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RequestLogFilter {
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    pub from: Option<UtcDateTime>,
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    pub to: Option<UtcDateTime>,
    /// Client address.
    pub ip: Option<String>,
    pub user_id: Option<String>,
    pub key_id: Option<String>,
    pub model: Option<String>,
    /// `allow`, `alert`, `redact`, `block` or `error`.
    pub verdict: Option<String>,
    /// HTTP status sent to the client.
    pub status: Option<u16>,
    pub cursor: Option<String>,
    pub limit: Option<u32>,
}

/// One access record as the admin API returns it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RequestLogRow {
    pub request_id: String,
    /// When the request arrived (RFC 3339).
    pub ts: String,
    #[serde(skip)]
    pub ts_ms: i64,
    pub key_id: Option<String>,
    pub user_id: Option<String>,
    pub client_ip: Option<String>,
    pub model: Option<String>,
    pub path: Option<String>,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub latency_ms: Option<i64>,
    pub status: Option<i64>,
    pub verdict: String,
}

/// One `request_log` row (metadata only, never the prompt).
#[derive(Debug, Clone)]
pub struct RequestLogEntry {
    pub request_id: Uuid,
    pub ts: UtcDateTime,
    pub key_id: Option<String>,
    pub user_id: Option<String>,
    pub client_ip: Option<IpAddr>,
    pub model: Option<String>,
    pub path: Option<String>,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub latency_ms: Option<u64>,
    pub status: Option<u16>,
    /// `allow`, `alert`, `block`, `redact`, `error`, ...
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminAccessRow {
    pub id: String,
    pub ts: String,
    pub admin_id: String,
    pub endpoint: String,
    pub query: Option<String>,
    pub status: Option<i64>,
    /// Where the request came from (the TCP peer). `None` for rows
    /// written before the address was recorded (schema v4).
    pub client_ip: Option<String>,
}

/// `*` / `?` wildcard match (event type filters such as `inbound.*`).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match("inbound.*", "inbound.blocked"));
        assert!(!glob_match("inbound.*", "response.blocked"));
        assert!(glob_match("*", "digest"));
        assert!(glob_match("*.blocked", "egress.blocked"));
        assert!(glob_match("principal.quarantined", "principal.quarantined"));
        assert!(!glob_match("principal", "principal.quarantined"));
    }
}
