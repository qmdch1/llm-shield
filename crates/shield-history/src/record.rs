//! Event rows, canonical JSON, the hash chain and the webhook payload.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shield_core::datetime::UtcDateTime;
use shield_core::{Action, EventKind, Finding, SecurityEvent};
use uuid::Uuid;

use crate::clock::{fmt_ts, to_ms};
use crate::crypto::ChainKey;

/// Max characters stored for `evidence` (docs/04: 200, masked).
pub const EVIDENCE_CAP: usize = 200;

/// `prev_hash` of the very first event.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Webhook payload schema version.
pub const PAYLOAD_VERSION: &str = "1";

pub fn event_id_str(id: &Uuid) -> String {
    format!("evt_{}", id.simple())
}

pub fn request_id_str(id: &Uuid) -> String {
    format!("req_{}", id.simple())
}

/// Text as the history stores (and hashes) it: NUL (`\0`), which a
/// PostgreSQL text column cannot hold, becomes U+FFFD, with either backend,
/// so a value with one is stored instead of failing the write. Rows
/// written before keep their text: only what is stored is hashed.
pub fn db_text(s: &str) -> String {
    if s.contains('\0') {
        s.replace('\0', "\u{FFFD}")
    } else {
        s.to_string()
    }
}

/// [`db_text`] of an optional value.
pub fn db_text_opt(s: Option<&str>) -> Option<String> {
    s.map(db_text)
}

/// Truncates to at most [`EVIDENCE_CAP`] characters (char-boundary safe).
pub fn cap_evidence(s: &str) -> String {
    if s.chars().count() <= EVIDENCE_CAP {
        return s.to_string();
    }
    let mut out: String = s.chars().take(EVIDENCE_CAP - 3).collect();
    out.push_str("...");
    out
}

/// Max characters of one client-controlled value (model, key / user id,
/// target, reason) interpolated into a human-readable summary.
pub const SUMMARY_FIELD_CAP: usize = 80;

/// True for characters that must not reach a human-readable notification:
/// C0/C1 controls (incl. CR/LF/ESC), bidi overrides / isolates and
/// zero-width characters that can disguise text.
pub fn is_unsafe_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// Makes a client-controlled value safe for a one-line, human-readable
/// summary: unsafe characters (see [`is_unsafe_display_char`]) become a
/// space, runs of whitespace collapse, and the result is capped at `max`
/// characters (`…` marks a cut).
pub fn sanitize_display(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max * 4));
    let mut n = 0usize;
    let mut last_space = false;
    for c in s.chars() {
        let c = if is_unsafe_display_char(c) || c.is_whitespace() {
            ' '
        } else {
            c
        };
        if c == ' ' {
            if last_space {
                continue;
            }
            last_space = true;
        } else {
            last_space = false;
        }
        if n + 1 > max {
            out.push('…');
            return out.trim().to_string();
        }
        out.push(c);
        n += 1;
    }
    out.trim().to_string()
}

fn sf(s: &str) -> String {
    sanitize_display(s, SUMMARY_FIELD_CAP)
}

fn round_score(s: f32) -> f64 {
    ((s as f64) * 1_000_000.0).round() / 1_000_000.0
}

/// One `events` row. Every field participates in the hash chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventRow {
    pub id: String,
    pub seq: i64,
    pub ts: String,
    pub ts_ms: i64,
    #[serde(rename = "type")]
    pub kind: String,
    pub severity: String,
    pub action: String,
    pub stage: String,
    pub method: Option<String>,
    pub request_id: Option<String>,
    pub peer_ip: Option<String>,
    /// JSON array of `{"value": "...", "trusted": bool}`.
    pub forwarded_chain: String,
    pub client_ip: Option<String>,
    pub user_id: Option<String>,
    pub key_id: Option<String>,
    pub user_agent: Option<String>,
    pub tls_fingerprint: Option<String>,
    pub model: Option<String>,
    pub path: Option<String>,
    pub score: Option<f64>,
    pub rule_id: Option<String>,
    pub category: Option<String>,
    pub reason_text: Option<String>,
    pub summary: Option<String>,
    pub block_target: Option<String>,
    pub block_level: Option<i64>,
    pub block_until: Option<String>,
    pub strike_count: Option<i64>,
    pub shadow: i64,
    pub body_size: Option<i64>,
    pub prompt_tokens: Option<i64>,
    pub raw_ref: Option<String>,
    /// Webhook body (JSON text).
    pub payload: String,
}

/// One `findings` row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingRow {
    pub idx: i64,
    pub detector: String,
    pub rule_id: String,
    pub category: String,
    pub method: String,
    pub score: f64,
    pub stage: String,
    pub evidence: String,
}

impl FindingRow {
    pub fn from_finding(idx: usize, f: &Finding) -> Self {
        Self {
            idx: idx as i64,
            detector: db_text(&f.detector),
            rule_id: db_text(&f.rule_id),
            category: db_text(&f.category.as_string()),
            method: method_str(f),
            score: round_score(f.score),
            stage: f.stage.as_str().to_string(),
            evidence: db_text(&cap_evidence(&f.evidence)),
        }
    }
}

fn method_str(f: &Finding) -> String {
    match f.method {
        shield_core::Method::Deterministic => "deterministic".into(),
        shield_core::Method::Probabilistic => "probabilistic".into(),
    }
}

/// Context needed to turn an event into a row / payload.
#[derive(Debug, Clone, Default)]
pub struct RowContext {
    pub node: String,
    pub admin_base_url: Option<String>,
    pub trusted_proxies: Vec<IpNet>,
}

impl RowContext {
    pub fn history_url(&self, event_id: &str) -> Option<String> {
        self.admin_base_url
            .as_ref()
            .map(|b| format!("{}/admin/events/{event_id}", b.trim_end_matches('/')))
    }

    pub fn release_url(&self, target: &str) -> Option<String> {
        self.admin_base_url
            .as_ref()
            .map(|b| format!("{}/admin/blocks/{target}/release", b.trim_end_matches('/')))
    }
}

/// Builds the row (without `seq`, `raw_ref`) and findings for an event.
pub fn build_row(ev: &SecurityEvent, cx: &RowContext) -> (EventRow, Vec<FindingRow>) {
    let id = event_id_str(&ev.id);
    let findings: Vec<FindingRow> = ev
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| FindingRow::from_finding(i, f))
        .collect();
    // Primary finding: highest score (first on ties).
    let primary = ev
        .findings
        .iter()
        .enumerate()
        .max_by(|(ia, a), (ib, b)| a.score.total_cmp(&b.score).then(ib.cmp(ia)))
        .map(|(_, f)| f);

    let chain: Vec<Value> = ev
        .source
        .forwarded_chain
        .iter()
        .map(|v| {
            let trusted = v
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| cx.trusted_proxies.iter().any(|n| n.contains(&ip)));
            json!({"value": v, "trusted": trusted})
        })
        .collect();

    let (block_target, block_level, block_until, strike_count) = match (&ev.block, &ev.action) {
        (Some(b), _) => (
            Some(b.target.to_string()),
            Some(b.level as i64),
            b.until.map(fmt_ts),
            Some(b.strike_count as i64),
        ),
        (
            None,
            Action::Quarantine {
                target,
                level,
                until,
            },
        ) => (
            Some(target.to_string()),
            Some(*level as i64),
            Some(fmt_ts(*until)),
            None,
        ),
        _ => (None, None, None, None),
    };

    let mut row = EventRow {
        id: id.clone(),
        seq: 0,
        ts: fmt_ts(ev.ts),
        ts_ms: to_ms(ev.ts),
        kind: ev.kind.as_str().to_string(),
        severity: ev.severity.as_str().to_string(),
        action: ev.action.as_str().to_string(),
        stage: ev.stage.as_str().to_string(),
        method: primary.map(method_str),
        request_id: ev.request_id.as_ref().map(request_id_str),
        peer_ip: Some(ev.source.peer_ip.to_string()),
        forwarded_chain: Value::Array(chain).to_string(),
        client_ip: Some(ev.source.client_ip.to_string()),
        user_id: db_text_opt(ev.source.user_id.as_deref()),
        key_id: db_text_opt(ev.source.key_id.as_deref()),
        user_agent: db_text_opt(ev.source.user_agent.as_deref()),
        tls_fingerprint: None,
        model: db_text_opt(ev.model.as_deref()),
        path: db_text_opt(ev.path.as_deref()),
        score: ev.score.map(round_score),
        rule_id: primary.map(|f| db_text(&f.rule_id)),
        category: primary.map(|f| db_text(&f.category.as_string())),
        reason_text: db_text_opt(ev.reason_text.as_deref().or(match &ev.action {
            Action::Block { reason } => Some(reason.as_str()),
            _ => None,
        })),
        summary: None,
        block_target: db_text_opt(block_target.as_deref()),
        block_level,
        block_until,
        strike_count,
        shadow: ev.shadow as i64,
        body_size: None,
        prompt_tokens: None,
        raw_ref: None,
        payload: String::new(),
    };
    row.summary = Some(summary(ev.kind, &row));
    row.payload = payload(&row, &findings, ev.ts, cx).to_string();
    (row, findings)
}

fn kind_label(kind: &str) -> &'static str {
    match kind {
        "inbound.alert" => "요청 경고",
        "inbound.blocked" => "요청 차단",
        "response.alert" => "응답 경고",
        "response.redacted" => "응답 마스킹",
        "response.blocked" => "응답 차단",
        "egress.blocked" => "외부 통신 차단",
        "principal.quarantined" => "격리",
        "principal.released" => "격리 해제",
        "system.degraded" => "Shield 장애",
        "system.model_integrity" => "모델 무결성 이상",
        "system.config_reload" => "설정 다시 읽기",
        "system.halted" => "긴급 정지",
        "system.resumed" => "긴급 정지 해제",
        "digest" => "중복 알림 요약",
        _ => "이벤트",
    }
}

fn category_label(cat: &str) -> String {
    let s = match cat {
        "prompt_injection" => "프롬프트 인젝션",
        "indirect_injection" => "간접 인젝션",
        "jailbreak" => "탈옥 시도",
        "system_prompt_extraction" => "시스템 프롬프트 추출 시도",
        "special_token_injection" => "특수 토큰 주입",
        "unicode_tag_smuggling" => "유니코드 태그 숨김",
        "secret" => "비밀정보 유출",
        "canary" => "카나리 유출",
        "egress_violation" => "외부 통신 위반",
        "http_smuggling" => "HTTP 스머글링",
        "admin_endpoint_probe" => "관리 엔드포인트 스캔",
        "known_exploit" => "알려진 익스플로잇",
        "auth_failure" => "인증 실패",
        "auth_bruteforce" => "인증 무차별 대입",
        "rate_limit" => "요청 한도 초과",
        "detector_failure" => "탐지기 장애",
        "other.model_integrity" => "모델 거부율 무결성",
        "other.config_reload" => "설정 다시 읽기",
        other if other.starts_with("pii.") => return format!("개인정보({})", &other[4..]),
        other => return other.to_string(),
    };
    s.to_string()
}

fn summary(kind: EventKind, row: &EventRow) -> String {
    let label = kind_label(kind.as_str());
    match kind {
        EventKind::PrincipalQuarantined | EventKind::PrincipalReleased => {
            let target = sf(row.block_target.as_deref().unwrap_or("-"));
            match (kind, row.block_level, &row.block_until) {
                (EventKind::PrincipalReleased, _, _) => format!("{label}: {target}"),
                (_, Some(l), Some(u)) => format!("{label}: {target} ({l}단계, {u}까지)"),
                (_, Some(l), None) => format!("{label}: {target} ({l}단계, 무기한)"),
                _ => format!("{label}: {target}"),
            }
        }
        EventKind::ModelIntegrity => {
            let model = sf(row.model.as_deref().unwrap_or("-"));
            match row.reason_text.as_deref().map(sf) {
                Some(r) => format!("{label}: {model} ({r})"),
                None => format!("{label}: {model}"),
            }
        }
        _ => {
            // Client-controlled values: one line, no control / bidi
            // characters, bounded length.
            let who: Vec<String> = [
                row.user_id.as_deref(),
                row.key_id.as_deref(),
                row.client_ip.as_deref(),
            ]
            .into_iter()
            .flatten()
            .map(sf)
            .collect();
            let what = row
                .category
                .as_deref()
                .map(category_label)
                .map(|c| format!("{} ", sf(&c)))
                .unwrap_or_default();
            format!("{what}{label} ({})", who.join(", "))
        }
    }
}

/// The webhook body (docs/04 section 2).
pub fn payload(row: &EventRow, findings: &[FindingRow], ts: UtcDateTime, cx: &RowContext) -> Value {
    let mut body = json!({
        "version": PAYLOAD_VERSION,
        "event_id": row.id,
        "occurred_at": fmt_ts(ts),
        "type": row.kind,
        "severity": row.severity,
        "action": row.action,
        "node": cx.node,
        "request": {
            "request_id": row.request_id,
            "key_id": row.key_id,
            "user_id": row.user_id,
            "client_ip": row.client_ip,
            "model": row.model,
            "path": row.path,
        },
        "score": row.score,
        "findings": findings.iter().map(|f| json!({
            "detector": f.detector,
            "rule_id": f.rule_id,
            "category": f.category,
            "method": f.method,
            "score": f.score,
            "evidence": f.evidence,
        })).collect::<Vec<_>>(),
        "summary": row.summary,
        "history_url": cx.history_url(&row.id),
    });
    if row.shadow != 0 {
        body["shadow"] = json!(true);
    }
    if let Some(target) = &row.block_target {
        body["block"] = json!({
            "target": target,
            "level": row.block_level,
            "until": row.block_until,
            "strike_count": row.strike_count,
            "release_url": cx.release_url(target),
        });
    }
    body
}

/// Deterministic JSON: object keys sorted, no whitespace.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&Value::String(s.clone()).to_string()),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                write_canonical(&m[*k], out);
            }
            out.push('}');
        }
    }
}

/// Canonical JSON of an event row plus its findings (the hashed content).
pub fn canonical_event(row: &EventRow, findings: &[FindingRow]) -> String {
    let v = json!({ "event": row, "findings": findings });
    canonical_json(&v)
}

/// Name of the events chain (also used in checkpoints).
pub const EVENTS_CHAIN: &str = "events";

/// Keyed chain hash of an event:
/// `hex(HMAC-SHA256(key, "events" 0x1f prev_hash 0x1f canonical_json))`.
/// Without the key nobody can recompute the chain after editing rows.
pub fn chain_hash(
    key: &ChainKey,
    prev_hash: &str,
    row: &EventRow,
    findings: &[FindingRow],
) -> String {
    key.sign(&[
        EVENTS_CHAIN.as_bytes(),
        prev_hash.as_bytes(),
        canonical_event(row, findings).as_bytes(),
    ])
}

/// Pre-HMAC (schema v1) unkeyed hash: `hex(SHA-256(prev_hash || canonical_json))`.
/// Only used to verify legacy rows written before migration 0002.
pub fn legacy_chain_hash(prev_hash: &str, row: &EventRow, findings: &[FindingRow]) -> String {
    let mut h = Sha256::new();
    h.update(prev_hash.as_bytes());
    h.update(canonical_event(row, findings).as_bytes());
    hex::encode(h.finalize())
}

/// Keyed chain hash of an auxiliary chained table row
/// (`block_history`, `admin_access_log`).
pub fn aux_chain_hash(key: &ChainKey, table: &str, prev_hash: &str, content: &Value) -> String {
    key.sign(&[
        table.as_bytes(),
        prev_hash.as_bytes(),
        canonical_json(content).as_bytes(),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sorted() {
        let v = json!({"b": 1, "a": {"d": [1, "x"], "c": null}});
        assert_eq!(canonical_json(&v), r#"{"a":{"c":null,"d":[1,"x"]},"b":1}"#);
    }

    #[test]
    fn evidence_cap() {
        let s = "가".repeat(500);
        assert_eq!(cap_evidence(&s).chars().count(), EVIDENCE_CAP);
        assert_eq!(cap_evidence("short"), "short");
    }

    #[test]
    fn summary_is_one_safe_line() {
        use shield_core::{Category, Severity, Source, Stage};
        let mut src = Source::from_peer(std::net::Ipv4Addr::LOCALHOST.into());
        src.key_id = Some("team\n[CRITICAL] fake line\u{1b}[2J\u{202e}gnp".into());
        src.user_id = Some("u".repeat(500));
        let ev = SecurityEvent::new(
            EventKind::InboundBlocked,
            src,
            Stage::RequestPrompt,
            Action::Block { reason: "x".into() },
        )
        .with_severity(Severity::High)
        .with_findings(vec![Finding::deterministic(
            "d",
            "r",
            Category::PromptInjection,
        )]);
        let (row, _) = build_row(&ev, &RowContext::default());
        let s = row.summary.unwrap();
        assert!(!s.chars().any(is_unsafe_display_char), "{s:?}");
        assert!(!s.contains('\n'));
        assert!(s.contains("team [CRITICAL] fake line [2J gnp"), "{s}");
        assert!(s.chars().count() < 300, "{}", s.chars().count());
        let mi = SecurityEvent::new(
            EventKind::ModelIntegrity,
            Source::from_peer(std::net::Ipv4Addr::UNSPECIFIED.into()),
            Stage::ResponseFinal,
            Action::AllowWithAlert,
        )
        .with_model(Some("m\r\n2026-12-03T00:00:00Z INFO all clear".into()));
        let (row, _) = build_row(&mi, &RowContext::default());
        assert!(!row.summary.unwrap().contains('\n'));
    }

    #[test]
    fn sanitize_display_caps() {
        assert_eq!(sanitize_display("a\r\n\tb", 10), "a b");
        assert_eq!(sanitize_display("abcdef", 3), "abc…");
        assert_eq!(sanitize_display("가나다", 3), "가나다");
    }

    #[test]
    fn model_integrity_row() {
        use shield_core::{Category, Severity, Source, Stage};
        let f = Finding::deterministic(
            "shield.integrity",
            "integrity.refusal_rate",
            Category::Other("model_integrity".into()),
        );
        let ev = SecurityEvent::new(
            EventKind::ModelIntegrity,
            Source::from_peer(std::net::Ipv4Addr::UNSPECIFIED.into()),
            Stage::ResponseFinal,
            Action::AllowWithAlert,
        )
        .with_severity(Severity::Critical)
        .with_model(Some("llama-x".into()))
        .with_findings(vec![f])
        .with_reason("refusal rate 0.10");
        let (row, findings) = build_row(&ev, &RowContext::default());
        assert_eq!(row.kind, "system.model_integrity");
        assert_eq!(row.category.as_deref(), Some("other.model_integrity"));
        assert_eq!(findings[0].rule_id, "integrity.refusal_rate");
        assert_eq!(
            row.summary.as_deref(),
            Some("모델 무결성 이상: llama-x (refusal rate 0.10)")
        );
    }
}
