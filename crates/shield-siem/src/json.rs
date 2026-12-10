//! JSON payload: one compact object per message, stable field names.

use std::net::IpAddr;

use serde::Serialize;
use shield_config::{SIEM_ACCESS_LOG_TYPE, SIEM_ADMIN_AUDIT_TYPE};
use shield_core::datetime::format_millis;
use shield_core::{AccessRecord, AdminAuditRecord, BlockInfo, Finding, Method, SecurityEvent};

use crate::message::{access_severity, audit_severity, clip, Body, Formatter};

const VERSION: &str = "1";

#[derive(Serialize)]
struct Event {
    version: &'static str,
    #[serde(rename = "type")]
    kind: &'static str,
    event_id: String,
    occurred_at: String,
    severity: &'static str,
    action: &'static str,
    stage: &'static str,
    node: String,
    shadow: bool,
    score: Option<f32>,
    reason: Option<String>,
    request: Request,
    findings: Vec<Hit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block: Option<BlockInfo>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    truncated: bool,
}

#[derive(Serialize)]
struct Request {
    request_id: Option<String>,
    key_id: Option<String>,
    user_id: Option<String>,
    client_ip: IpAddr,
    peer_ip: IpAddr,
    path: Option<String>,
    model: Option<String>,
}

#[derive(Serialize)]
struct Hit {
    detector: String,
    rule_id: String,
    category: String,
    method: Method,
    score: f32,
    evidence: String,
}

#[derive(Serialize)]
struct Audit {
    version: &'static str,
    #[serde(rename = "type")]
    kind: &'static str,
    occurred_at: String,
    admin_id: Option<String>,
    role: Option<&'static str>,
    peer_ip: IpAddr,
    method: String,
    endpoint: String,
    query: String,
    status: u16,
    outcome: &'static str,
    node: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    truncated: bool,
}

/// One finished request (`type: "request.log"`).
#[derive(Serialize)]
struct Access {
    version: &'static str,
    #[serde(rename = "type")]
    kind: &'static str,
    occurred_at: String,
    request_id: String,
    verdict: &'static str,
    status: u16,
    method: String,
    path: String,
    model: Option<String>,
    stream: bool,
    key_id: Option<String>,
    user_id: Option<String>,
    client_ip: IpAddr,
    peer_ip: IpAddr,
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
    latency_ms: u64,
    node: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    truncated: bool,
}

/// The JSON object, at most `budget` bytes when that is possible at all (the
/// smallest object is about 200 bytes).
pub(crate) fn body(f: &Formatter, body: &Body<'_>, budget: usize) -> String {
    match body {
        Body::Event(e) => event(f, e, budget),
        Body::Audit(r) => audit(f, r, budget),
        Body::Access(r) => access(f, r, budget),
    }
}

fn access(f: &Formatter, r: &AccessRecord, budget: usize) -> String {
    let text = |s: &str| clip(s, budget).to_string();
    let mut out = Access {
        version: VERSION,
        kind: SIEM_ACCESS_LOG_TYPE,
        occurred_at: format_millis(r.ts),
        request_id: r.request_id.to_string(),
        verdict: r.verdict.as_str(),
        status: r.status,
        method: text(&r.method),
        path: text(&r.path),
        model: r.model.as_deref().map(text),
        stream: r.stream,
        key_id: r.source.key_id.as_deref().map(text),
        user_id: r.source.user_id.as_deref().map(text),
        client_ip: r.source.client_ip,
        peer_ip: r.source.peer_ip,
        prompt_tokens: r.prompt_tokens,
        completion_tokens: r.completion_tokens,
        latency_ms: r.latency_ms,
        node: text(&f.node),
        truncated: false,
    };
    let line = to_json(&out);
    if line.len() <= budget {
        return line;
    }
    out.truncated = true;
    // The path goes first, the identifiers last.
    for (path, id) in [(1024, 256), (256, 128), (64, 64), (16, 16)] {
        shorten(&mut out.path, path);
        shorten(&mut out.method, 32);
        shorten_opt(&mut out.model, id);
        shorten_opt(&mut out.key_id, id);
        shorten_opt(&mut out.user_id, id);
        shorten(&mut out.node, id);
        let line = to_json(&out);
        if line.len() <= budget {
            return line;
        }
    }
    to_json(&serde_json::json!({
        "version": VERSION,
        "type": out.kind,
        "occurred_at": out.occurred_at,
        "severity": access_severity(r.verdict).as_str(),
        "request_id": out.request_id,
        "verdict": out.verdict,
        "status": out.status,
        "truncated": true,
    }))
}

fn to_json<T: Serialize>(value: &T) -> String {
    // Only strings, numbers and string-keyed objects: cannot fail.
    serde_json::to_string(value).unwrap_or_else(|_| "{}".into())
}

fn shorten(value: &mut String, max: usize) {
    let len = clip(value, max).len();
    value.truncate(len);
}

fn shorten_opt(value: &mut Option<String>, max: usize) {
    if let Some(v) = value {
        shorten(v, max);
    }
}

impl Event {
    /// Shortens every free-text value outside `findings`.
    fn shorten_text(&mut self, max: usize) {
        shorten_opt(&mut self.reason, max);
        shorten_opt(&mut self.request.path, max);
        shorten_opt(&mut self.request.model, max);
        shorten_opt(&mut self.request.user_id, max);
        shorten_opt(&mut self.request.key_id, max);
        shorten(&mut self.node, max);
    }
}

fn event(f: &Formatter, e: &SecurityEvent, budget: usize) -> String {
    // Nothing longer than the message can ever be sent.
    let text = |s: &str| clip(s, budget).to_string();
    let hit = |x: &Finding| Hit {
        detector: text(&x.detector),
        rule_id: text(&x.rule_id),
        category: text(&x.category.as_string()),
        method: x.method,
        score: x.score,
        evidence: text(&x.evidence),
    };
    let mut out = Event {
        version: VERSION,
        kind: e.kind.as_str(),
        event_id: e.id.to_string(),
        occurred_at: format_millis(e.ts),
        severity: e.severity.as_str(),
        action: e.action.as_str(),
        stage: e.stage.as_str(),
        node: text(&f.node),
        shadow: e.shadow,
        score: e.score,
        reason: e.reason_text.as_deref().map(text),
        request: Request {
            request_id: e.request_id.map(|r| r.to_string()),
            key_id: e.source.key_id.as_deref().map(text),
            user_id: e.source.user_id.as_deref().map(text),
            client_ip: e.source.client_ip,
            peer_ip: e.source.peer_ip,
            path: e.path.as_deref().map(text),
            model: e.model.as_deref().map(text),
        },
        findings: e.findings.iter().map(hit).collect(),
        block: e.block.clone(),
        truncated: false,
    };
    let line = to_json(&out);
    if line.len() <= budget {
        return line;
    }
    out.truncated = true;

    // Shorter excerpts and texts first, so the rule ids survive.
    for (evidence, other) in [(64, 256), (16, 128)] {
        out.shorten_text(other);
        for x in &mut out.findings {
            shorten(&mut x.evidence, evidence);
        }
        let line = to_json(&out);
        if line.len() <= budget {
            return line;
        }
    }

    // Then drop findings from the end: keep as many as fit.
    let mut findings = std::mem::take(&mut out.findings);
    let (mut low, mut high) = (0usize, findings.len());
    while low < high {
        let mid = (low + high).div_ceil(2);
        out.findings = findings.drain(..mid).collect();
        let fits = to_json(&out).len() <= budget;
        findings.splice(0..0, out.findings.drain(..));
        if fits {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    findings.truncate(low);
    out.findings = findings;
    let line = to_json(&out);
    if line.len() <= budget {
        return line;
    }

    out.shorten_text(32);
    let line = to_json(&out);
    if line.len() <= budget {
        return line;
    }
    to_json(&serde_json::json!({
        "version": VERSION,
        "type": out.kind,
        "event_id": out.event_id,
        "occurred_at": out.occurred_at,
        "severity": out.severity,
        "action": out.action,
        "truncated": true,
    }))
}

fn audit(f: &Formatter, r: &AdminAuditRecord, budget: usize) -> String {
    let text = |s: &str| clip(s, budget).to_string();
    let mut out = Audit {
        version: VERSION,
        kind: SIEM_ADMIN_AUDIT_TYPE,
        occurred_at: format_millis(r.ts),
        admin_id: r.admin_id.as_deref().map(text),
        role: r.role,
        peer_ip: r.peer,
        method: text(&r.method),
        endpoint: text(&r.endpoint),
        query: text(&r.query),
        status: r.status,
        outcome: r.outcome.as_str(),
        node: text(&f.node),
        truncated: false,
    };
    let line = to_json(&out);
    if line.len() <= budget {
        return line;
    }
    out.truncated = true;
    // The query goes first, the endpoint second.
    for (query, endpoint) in [(256, 1024), (64, 256), (0, 128), (0, 32)] {
        shorten(&mut out.query, query);
        shorten(&mut out.endpoint, endpoint);
        shorten(&mut out.method, 32);
        shorten_opt(&mut out.admin_id, 64);
        shorten(&mut out.node, 64);
        let line = to_json(&out);
        if line.len() <= budget {
            return line;
        }
    }
    to_json(&serde_json::json!({
        "version": VERSION,
        "type": out.kind,
        "occurred_at": out.occurred_at,
        "severity": audit_severity(r.outcome).as_str(),
        "status": out.status,
        "outcome": out.outcome,
        "truncated": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::tests::{access as request, audit as record, event as sample, formatter};
    use serde_json::{json, Value};
    use shield_core::Principal;

    #[test]
    fn access_field_names_and_values() {
        let v = payload(&formatter(json!({ "format": "json" })).access(&request()));
        assert_eq!(
            keys(&v),
            [
                "client_ip",
                "completion_tokens",
                "key_id",
                "latency_ms",
                "method",
                "model",
                "node",
                "occurred_at",
                "path",
                "peer_ip",
                "prompt_tokens",
                "request_id",
                "status",
                "stream",
                "type",
                "user_id",
                "verdict",
                "version"
            ]
        );
        assert_eq!(v["type"], "request.log");
        assert_eq!(v["verdict"], "allow");
        assert_eq!(v["status"], 200);
        assert_eq!(v["client_ip"], "203.0.113.7");
        assert_eq!(v["peer_ip"], "10.0.0.2");
        assert_eq!(v["key_id"], "team-a");
        assert_eq!(v["user_id"], "kim");
        assert_eq!(v["prompt_tokens"], 1200);
        assert_eq!(v["completion_tokens"], 340);
        assert_eq!(v["latency_ms"], 2715);
        assert_eq!(v["stream"], true);
        assert_eq!(v["occurred_at"], "2026-12-05T09:12:33.120Z");
    }

    #[test]
    fn a_long_access_record_stays_valid_json() {
        let mut r = request();
        r.path = format!("/v1/{}", "가".repeat(4000));
        r.model = Some("m".repeat(3000));
        for max in [2048usize, 700, 480] {
            let m = formatter(json!({ "format": "json", "max_message_bytes": max })).access(&r);
            assert!(m.len() <= max, "{} > {max}", m.len());
            let v = payload(&m);
            assert_eq!(v["truncated"], true);
            assert_eq!(v["type"], "request.log");
            assert_eq!(v["verdict"], "allow");
        }
    }

    fn payload(message: &str) -> Value {
        serde_json::from_str(&message[message.find(" - {").expect("JSON") + 3..]).expect("valid")
    }

    fn keys(v: &Value) -> Vec<&str> {
        let mut k: Vec<&str> = v
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        k.sort_unstable();
        k
    }

    #[test]
    fn event_field_names_and_values() {
        let e = sample().with_block(Some(BlockInfo {
            target: Principal::Key("team-a".into()),
            level: 2,
            until: None,
            strike_count: 3,
        }));
        let m = formatter(json!({ "format": "json" })).event(&e);
        let v = payload(&m);
        assert_eq!(
            keys(&v),
            [
                "action",
                "block",
                "event_id",
                "findings",
                "node",
                "occurred_at",
                "reason",
                "request",
                "score",
                "severity",
                "shadow",
                "stage",
                "type",
                "version"
            ]
        );
        assert_eq!(
            keys(&v["request"]),
            [
                "client_ip",
                "key_id",
                "model",
                "path",
                "peer_ip",
                "request_id",
                "user_id"
            ]
        );
        assert_eq!(
            keys(&v["findings"][0]),
            ["category", "detector", "evidence", "method", "rule_id", "score"]
        );
        assert_eq!(v["version"], "1");
        assert_eq!(v["type"], "inbound.blocked");
        assert_eq!(v["occurred_at"], "2026-12-05T09:12:33.120Z");
        assert_eq!(v["severity"], "high");
        assert_eq!(v["action"], "block");
        assert_eq!(v["stage"], "request_prompt");
        assert_eq!(v["node"], "seoul-1");
        assert_eq!(v["shadow"], false);
        assert_eq!(v["request"]["client_ip"], "203.0.113.7");
        assert_eq!(v["request"]["peer_ip"], "10.0.0.2");
        assert_eq!(v["findings"][0]["category"], "prompt_injection");
        assert_eq!(v["findings"][0]["method"], "probabilistic");
        assert_eq!(v["findings"][0]["evidence"], "이전 지시를 무시 ***");
        assert_eq!(v["block"]["target"], "key:team-a");
        // f32 scores keep their short form.
        assert!(m.contains("\"score\":0.9,"), "{m}");
        // No block: no key.
        let v = payload(&formatter(json!({ "format": "json" })).event(&sample()));
        assert!(v.get("block").is_none() && v.get("truncated").is_none());
    }

    #[test]
    fn audit_field_names_and_values() {
        let v = payload(&formatter(json!({ "format": "json" })).audit(&record()));
        assert_eq!(
            keys(&v),
            [
                "admin_id",
                "endpoint",
                "method",
                "node",
                "occurred_at",
                "outcome",
                "peer_ip",
                "query",
                "role",
                "status",
                "type",
                "version"
            ]
        );
        assert_eq!(v["type"], "admin.audit");
        assert_eq!(v["admin_id"], "ops-lee");
        assert_eq!(v["role"], "operator");
        assert_eq!(v["peer_ip"], "10.1.2.3");
        assert_eq!(v["status"], 403);
        assert_eq!(v["outcome"], "denied");
        assert_eq!(v["query"], "reason=fp");
    }

    fn many_findings() -> SecurityEvent {
        let mut e = sample();
        let finding = e.findings[0].clone();
        e.findings = (0..200)
            .map(|i| {
                let mut f = finding.clone();
                f.rule_id = format!("rule_{i:03}");
                f.evidence = "가\"\\\n".repeat(40);
                f
            })
            .collect();
        e.reason_text = Some("사유\n".repeat(3000));
        e.path = Some(format!("/v1/{}", "\u{1}".repeat(3000)));
        e
    }

    #[test]
    fn truncation_stays_valid_json_within_the_limit() {
        let e = many_findings();
        let mut last = 0;
        for max in [480, 600, 700, 900, 1400, 4000, 8192, 20_000] {
            let m = formatter(json!({ "format": "json", "max_message_bytes": max })).event(&e);
            assert!(m.len() <= max, "{max}: {}", m.len());
            let v = payload(&m);
            assert_eq!(v["truncated"], true, "{max}");
            assert_eq!(v["type"], "inbound.blocked");
            // Findings are dropped from the end.
            let kept = v["findings"].as_array().map_or(0, Vec::len);
            assert!(kept >= last, "{max}");
            last = kept;
            for (i, f) in v["findings"].as_array().into_iter().flatten().enumerate() {
                assert_eq!(f["rule_id"], format!("rule_{i:03}"));
            }
        }
        assert!(last > 40, "{last}");
    }

    #[test]
    fn evidence_is_shortened_before_findings_are_dropped() {
        let mut e = sample();
        e.findings = vec![e.findings[0].clone(); 4];
        for f in &mut e.findings {
            f.evidence = "한".repeat(200);
        }
        let m = formatter(json!({ "format": "json", "max_message_bytes": 2000 })).event(&e);
        let v = payload(&m);
        assert_eq!(v["truncated"], true);
        assert_eq!(v["findings"].as_array().unwrap().len(), 4);
        assert_eq!(v["findings"][3]["evidence"], "한".repeat(64));
    }

    #[test]
    fn long_audit_records_and_hostnames_stay_valid() {
        let mut r = record();
        r.endpoint = format!("/admin/{}", "x".repeat(9000));
        r.query = "q".repeat(9000);
        for max in [480, 700, 1400, 8192] {
            let m = formatter(json!({ "format": "json", "max_message_bytes": max })).audit(&r);
            assert!(m.len() <= max, "{max}: {}", m.len());
            assert_eq!(payload(&m)["truncated"], true);
        }
        // A HOSTNAME so long that nothing fits behind it is given up.
        let mut f = formatter(json!({ "format": "json", "max_message_bytes": 480 }));
        f.hostname = "h".repeat(255);
        for m in [f.event(&many_findings()), f.audit(&r)] {
            assert!(m.len() <= 480, "{}", m.len());
            assert_eq!(payload(&m)["truncated"], true);
        }
    }
}
