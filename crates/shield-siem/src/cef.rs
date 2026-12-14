//! ArcSight Common Event Format payload.
//!
//! Extensions are written with the security-relevant fields first and the
//! values a client controls (model, path, reason) last, each of them capped:
//! a line cut at the length limit still carries the rules and the verdict.

use shield_core::datetime::unix_millis;
use shield_core::{AccessRecord, AdminAuditRecord, SecurityEvent, Severity};

use crate::message::{access_severity, audit_severity, clip, clip_bytes, Body, Formatter};

/// Longest identifier (user, key, model, rule id) in characters.
const MAX_ID_CHARS: usize = 256;
/// Longest path or query in characters.
const MAX_PATH_CHARS: usize = 1024;
/// Rule ids listed in `cs2`.
const MAX_RULES: usize = 8;

fn cef_severity(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 1,
        Severity::Low => 3,
        Severity::Medium => 5,
        Severity::High => 8,
        Severity::Critical => 10,
    }
}

/// Appends a header field value: `\` and `|` escaped, line breaks become a
/// space, other control characters are removed.
fn header_value(out: &mut String, value: &str) {
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\n' | '\r' | '\u{2028}' | '\u{2029}' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
}

/// An extension value: `\` and `=` escaped, line breaks become `\n` / `\r`,
/// other control characters are removed.
fn extension_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' | '\u{2028}' | '\u{2029}' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// `s` cut to at most `max` bytes without splitting a character or an escape
/// sequence.
pub(crate) fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let s = clip_bytes(s, max);
    let backslashes = s.len() - s.trim_end_matches('\\').len();
    &s[..s.len() - backslashes % 2]
}

#[derive(Default)]
struct Extensions(String);

impl Extensions {
    fn push(&mut self, key: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        self.0.push_str(key);
        self.0.push('=');
        self.0.push_str(&extension_value(value));
    }

    /// A custom field with its label; both omitted without a value.
    fn labelled(&mut self, key: &str, label: &str, value: Option<&str>) {
        if let Some(value) = value.filter(|v| !v.is_empty()) {
            self.push(&format!("{key}Label"), label);
            self.push(key, value);
        }
    }
}

/// The header fields of a line that vary.
struct Header<'a> {
    signature: &'a str,
    name: &'a str,
    severity: Severity,
}

impl Header<'_> {
    /// `CEF:0|...|severity|` with an already escaped signature.
    fn render(&self, version: &str, signature: &str) -> String {
        let mut out = String::from("CEF:0|LLM Shield|shield|");
        header_value(&mut out, version);
        out.push('|');
        out.push_str(signature);
        out.push('|');
        header_value(&mut out, self.name);
        out.push('|');
        out.push_str(&cef_severity(self.severity).to_string());
        out.push('|');
        out
    }

    /// The seven header fields in at most `budget` bytes: the signature (a
    /// rule id, the only long field) is shortened when the whole header
    /// does not fit. `None` when not even an empty signature fits.
    fn fitting(&self, version: &str, budget: usize) -> Option<String> {
        let mut signature = String::new();
        header_value(&mut signature, clip(self.signature, MAX_ID_CHARS));
        let full = self.render(version, &signature);
        if full.len() <= budget {
            return Some(full);
        }
        let fixed = full.len() - signature.len();
        let room = budget.checked_sub(fixed)?;
        Some(self.render(version, cut(&signature, room)))
    }
}

/// True when `s` has a `=` that is not escaped (a `key=`).
fn has_key(s: &str) -> bool {
    let mut escaped = false;
    for c in s.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '=' => return true,
            _ => {}
        }
    }
    false
}

/// The CEF line, at most `budget` bytes: `msg` is cut first, then the
/// extensions. The seven header fields are always complete, an extension
/// is never cut inside its key, and an escape sequence is never split.
/// `None` when not even the header fits in `budget`.
pub(crate) fn body(f: &Formatter, body: &Body<'_>, budget: usize) -> Option<String> {
    let (header, extensions, msg) = match body {
        Body::Event(e) => event(f, e),
        Body::Audit(r) => (audit_header(r), audit(f, r), None),
        Body::Access(r) => (access_header(r), access(f, r), None),
    };
    let mut line = header.fitting(&f.version, budget)?;
    let header_len = line.len();
    line.push_str(&extensions);
    if let Some(msg) = msg.filter(|m| !m.is_empty()) {
        // No point in escaping more than can ever be sent.
        let msg = extension_value(clip(msg, budget));
        let room = budget.saturating_sub(line.len() + " msg=".len());
        let msg = cut(&msg, room);
        if !msg.is_empty() {
            line.push_str(" msg=");
            line.push_str(msg);
        }
    }
    if line.len() > budget {
        let end = cut(&line, budget).len();
        line.truncate(end);
        // Cut inside a key (the last word has no `=`): drop that word, so
        // no partial key is read as part of the previous value.
        let extensions = &line[header_len..];
        let last_word = extensions.rfind(' ').map_or(0, |i| i + 1);
        if !has_key(&extensions[last_word..]) {
            line.truncate(header_len + last_word.saturating_sub(1));
        }
    }
    Some(line)
}

/// Header, extensions without `msg`, and the `msg` value.
fn event<'a>(f: &Formatter, e: &'a SecurityEvent) -> (Header<'a>, String, Option<&'a str>) {
    let first = e.findings.first();
    let signature = first
        .map(|x| x.rule_id.as_str())
        .filter(|r| !r.is_empty())
        .unwrap_or(e.kind.as_str());

    let mut rules: Vec<&str> = Vec::new();
    for finding in &e.findings {
        let rule = clip(&finding.rule_id, MAX_ID_CHARS);
        if rules.len() < MAX_RULES && !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    let id = |s: &'a Option<String>| s.as_deref().map(|s| clip(s, MAX_ID_CHARS));

    let mut x = Extensions::default();
    x.push("rt", &unix_millis(e.ts).to_string());
    x.push("externalId", &e.id.to_string());
    x.push("act", e.action.as_str());
    x.push("src", &e.source.client_ip.to_string());
    x.push("suser", id(&e.source.user_id).unwrap_or_default());
    x.push("dvchost", &f.hostname);
    x.labelled("cs1", "keyId", id(&e.source.key_id));
    x.labelled("cs2", "rules", Some(&rules.join(",")));
    let category = first.map(|x| x.category.as_string());
    x.labelled(
        "cs3",
        "category",
        category.as_deref().map(|c| clip(c, MAX_ID_CHARS)),
    );
    let request_id = e.request_id.map(|r| r.to_string());
    x.labelled("cs4", "requestId", request_id.as_deref());
    x.labelled("cs5", "stage", Some(e.stage.as_str()));
    let score = e.score.map(|s| s.to_string());
    x.labelled("cn1", "score", score.as_deref());
    x.labelled(
        "flexString1",
        "shadow",
        Some(if e.shadow { "true" } else { "false" }),
    );
    let block = e.block.as_ref().map(|b| b.target.to_string());
    x.labelled(
        "flexString2",
        "blockTarget",
        block.as_deref().map(|b| clip(b, MAX_ID_CHARS)),
    );
    x.labelled("cs6", "model", id(&e.model));
    x.push(
        "request",
        e.path
            .as_deref()
            .map(|p| clip(p, MAX_PATH_CHARS))
            .unwrap_or_default(),
    );

    let msg = e
        .reason_text
        .as_deref()
        .filter(|r| !r.is_empty())
        .or_else(|| first.map(|x| x.evidence.as_str()));
    let header = Header {
        signature,
        name: e.kind.as_str(),
        severity: e.severity,
    };
    (header, x.0, msg)
}

fn audit_header(r: &AdminAuditRecord) -> Header<'static> {
    Header {
        signature: shield_config::SIEM_ADMIN_AUDIT_TYPE,
        name: r.outcome.as_str(),
        severity: audit_severity(r.outcome),
    }
}

fn access_header(r: &AccessRecord) -> Header<'static> {
    Header {
        signature: shield_config::SIEM_ACCESS_LOG_TYPE,
        name: r.verdict.as_str(),
        severity: access_severity(r.verdict),
    }
}

/// Extensions of an admin audit record.
fn audit(f: &Formatter, r: &AdminAuditRecord) -> String {
    let mut x = Extensions::default();
    x.push("rt", &unix_millis(r.ts).to_string());
    x.push("outcome", r.outcome.as_str());
    x.push(
        "suser",
        r.admin_id
            .as_deref()
            .map(|a| clip(a, MAX_ID_CHARS))
            .unwrap_or_default(),
    );
    x.push("src", &r.peer.to_string());
    x.push("dvchost", &f.hostname);
    x.push("requestMethod", clip(&r.method, 32));
    x.labelled("cs1", "role", r.role);
    x.labelled("cn1", "status", Some(&r.status.to_string()));
    x.push("request", clip(&r.endpoint, MAX_PATH_CHARS));
    x.labelled("cs2", "query", Some(clip(&r.query, MAX_PATH_CHARS)));

    x.0
}

/// Extensions of one finished request (signature id `request.log`, name =
/// the verdict).
fn access(f: &Formatter, r: &AccessRecord) -> String {
    let id = |s: &Option<String>| s.as_deref().map(|s| clip(s, MAX_ID_CHARS).to_string());
    let number = |n: Option<u64>| n.map(|n| n.to_string());

    let mut x = Extensions::default();
    x.push("rt", &unix_millis(r.ts).to_string());
    x.push("outcome", r.verdict.as_str());
    x.push("src", &r.source.client_ip.to_string());
    x.push(
        "suser",
        id(&r.source.user_id).as_deref().unwrap_or_default(),
    );
    x.push("dvchost", &f.hostname);
    x.push("requestMethod", clip(&r.method, 32));
    x.labelled("cs1", "keyId", id(&r.source.key_id).as_deref());
    x.labelled("cs2", "promptTokens", number(r.prompt_tokens).as_deref());
    x.labelled(
        "cs3",
        "completionTokens",
        number(r.completion_tokens).as_deref(),
    );
    x.labelled("cs4", "requestId", Some(&r.request_id.to_string()));
    x.labelled("cn1", "status", Some(&r.status.to_string()));
    x.labelled("cn2", "latencyMs", Some(&r.latency_ms.to_string()));
    x.labelled(
        "flexString1",
        "stream",
        Some(if r.stream { "true" } else { "false" }),
    );
    x.labelled("cs6", "model", id(&r.model).as_deref());
    x.push("request", clip(&r.path, MAX_PATH_CHARS));

    x.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::tests::{access as request, audit as record, event as sample, formatter};
    use serde_json::json;
    use shield_core::{AccessVerdict, BlockInfo, Principal};

    #[test]
    fn access_line() {
        let m = formatter(json!({})).access(&request());
        assert!(
            m.starts_with("<134>1 2026-12-05T09:12:33.120Z gw01 shield 4242 request.log - "),
            "{m}"
        );
        assert_eq!(
            cef(&m),
            "CEF:0|LLM Shield|shield|1.2.3|request.log|allow|1|\
             rt=1796461953120 outcome=allow src=203.0.113.7 suser=kim dvchost=gw01 \
             requestMethod=POST cs1Label=keyId cs1=team-a cs2Label=promptTokens cs2=1200 \
             cs3Label=completionTokens cs3=340 cs4Label=requestId \
             cs4=01938f2a-7b00-7000-8000-000000000001 cn1Label=status cn1=200 \
             cn2Label=latencyMs cn2=2715 flexString1Label=stream flexString1=true \
             cs6Label=model cs6=qwen3-32b request=/v1/chat/completions"
        );
        // A refused request: no tokens, no model, anonymous; severity medium.
        let mut r = request();
        r.verdict = AccessVerdict::Block;
        r.status = 403;
        r.source.user_id = None;
        r.source.key_id = None;
        r.model = None;
        r.prompt_tokens = None;
        r.completion_tokens = None;
        r.path = "/v1/chat/completions\nforged=1|x".into();
        let m = formatter(json!({})).access(&r);
        assert!(m.starts_with("<132>1 "), "{m}");
        assert!(
            cef(&m).starts_with("CEF:0|LLM Shield|shield|1.2.3|request.log|block|5|"),
            "{m}"
        );
        assert!(
            !m.contains("suser=") && !m.contains("cs1") && !m.contains("cs2") && !m.contains("cs6"),
            "{m}"
        );
        // Client text cannot start a new line or a new extension.
        assert!(!m.contains('\n'), "{m}");
        assert!(
            m.ends_with("request=/v1/chat/completions\\nforged\\=1|x"),
            "{m}"
        );
    }

    /// The CEF part of a message.
    fn cef(message: &str) -> &str {
        &message[message.find("CEF:0|").expect("CEF")..]
    }

    /// Splits at unescaped `|`.
    fn header_fields(line: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let (mut start, mut escaped) = (0, false);
        for (i, c) in line.char_indices() {
            match c {
                '|' if !escaped && out.len() < 7 => {
                    out.push(&line[start..i]);
                    start = i + 1;
                }
                '\\' => escaped = !escaped,
                _ => escaped = false,
            }
        }
        out.push(&line[start..]);
        out
    }

    #[test]
    fn event_line() {
        let m = formatter(json!({})).event(&sample());
        assert_eq!(
            cef(&m),
            "CEF:0|LLM Shield|shield|1.2.3|ignore_previous|inbound.blocked|8|\
             rt=1796461953120 externalId=01938f2a-7b3c-7d11-9a54-2f6f0c1d2e3f act=block \
             src=203.0.113.7 suser=kim dvchost=gw01 cs1Label=keyId cs1=team-a \
             cs2Label=rules cs2=ignore_previous cs3Label=category cs3=prompt_injection \
             cs4Label=requestId cs4=01938f2a-7b00-7000-8000-000000000001 \
             cs5Label=stage cs5=request_prompt cn1Label=score cn1=0.9 \
             flexString1Label=shadow flexString1=false cs6Label=model cs6=qwen3-32b \
             request=/v1/chat/completions msg=prompt injection (score 0.90)"
        );
    }

    #[test]
    fn absent_values_are_omitted() {
        let mut e = sample().with_findings(Vec::new()).with_model(None);
        e.source.user_id = None;
        e.source.key_id = None;
        e.request_id = None;
        e.path = None;
        e.reason_text = None;
        let m = formatter(json!({})).event(&e);
        let line = cef(&m);
        // The event type stands in for the rule id.
        assert_eq!(header_fields(line)[4], "inbound.blocked");
        for key in [
            "suser=", "request=", "msg=", "cs1", "cs2", "cs3", "cs4", "cn1", "cs6",
        ] {
            assert!(!line.contains(key), "{key} in {line}");
        }
        assert!(line.contains("flexString1=false"), "{line}");
    }

    #[test]
    fn severities_block_target_shadow_and_evidence() {
        for (severity, n) in [
            (Severity::Info, "1"),
            (Severity::Low, "3"),
            (Severity::Medium, "5"),
            (Severity::High, "8"),
            (Severity::Critical, "10"),
        ] {
            let mut e = sample();
            e.severity = severity;
            let m = formatter(json!({})).event(&e);
            assert_eq!(header_fields(cef(&m))[6], n);
        }
        let mut e = sample().with_shadow(true).with_block(Some(BlockInfo {
            target: Principal::Key("team-a".into()),
            level: 1,
            until: None,
            strike_count: 3,
        }));
        e.reason_text = None;
        let m = formatter(json!({})).event(&e);
        assert!(
            m.contains("flexString2Label=blockTarget flexString2=key:team-a"),
            "{m}"
        );
        assert!(m.contains("flexString1=true"), "{m}");
        assert!(m.ends_with(" msg=이전 지시를 무시 ***"), "{m}");
    }

    #[test]
    fn at_most_eight_rules() {
        let mut e = sample();
        let finding = e.findings[0].clone();
        e.findings = (0..20)
            .map(|i| {
                let mut f = finding.clone();
                f.rule_id = format!("r{i}");
                f
            })
            .collect();
        let m = formatter(json!({})).event(&e);
        assert!(m.contains(" cs2=r0,r1,r2,r3,r4,r5,r6,r7 cs3Label="), "{m}");
    }

    #[test]
    fn escaping() {
        let mut e = sample();
        e.findings[0].rule_id = "a|b\\c=d\ne".into();
        e.reason_text = Some("x=1|y\\z\r\n한글\u{1}\u{0}\t끝".into());
        let mut f = formatter(json!({}));
        f.version = "1|2\\3".into();
        let m = f.event(&e);
        let fields = header_fields(cef(&m));
        // Header: `\` and `|` escaped, `=` not, line break flattened.
        assert_eq!(fields[3], "1\\|2\\\\3");
        assert_eq!(fields[4], "a\\|b\\\\c=d e");
        assert_eq!(fields.len(), 8);
        // Extensions: `\` and `=` escaped, `|` not, line breaks as \n \r,
        // other control characters removed.
        assert!(m.ends_with(" msg=x\\=1|y\\\\z\\r\\n한글끝"), "{m}");
        assert!(m.contains(" cs2=a|b\\\\c\\=d\\ne "), "{m}");
    }

    #[test]
    fn msg_is_cut_first_at_a_character_boundary() {
        let mut e = sample();
        e.reason_text = Some("한".repeat(1000));
        let full = formatter(json!({})).event(&e);
        let kept = &full[..full.find(" msg=").unwrap()];
        for max in 600..620 {
            let m = formatter(json!({ "max_message_bytes": max })).event(&e);
            assert!(m.len() <= max && m.len() > max - 3, "{max}: {}", m.len());
            assert!(m.starts_with(kept), "{m}");
            assert!(m.ends_with('한'), "{m}");
        }
    }

    #[test]
    fn escape_sequences_are_not_split() {
        let mut e = sample();
        e.reason_text = Some("\\".repeat(1000));
        for max in 600..604 {
            let m = formatter(json!({ "max_message_bytes": max })).event(&e);
            let value = &m[m.find(" msg=").unwrap() + 5..];
            assert_eq!(value.len() % 2, 0, "{value}");
        }
        assert_eq!(cut("ab\\=c", 3), "ab");
        assert_eq!(cut("ab\\\\c", 3), "ab");
        assert_eq!(cut("ab\\\\c", 4), "ab\\\\");
        assert_eq!(cut("한글", 4), "한");
    }

    #[test]
    fn then_the_whole_line_and_long_client_values_do_not_hide_the_rules() {
        let mut e = sample();
        e.path = Some(format!("/v1/{}", "a".repeat(20_000)));
        e.model = Some("m".repeat(20_000));
        let m = formatter(json!({ "transport": "udp" })).event(&e);
        assert!(m.len() <= 1400, "{}", m.len());
        assert!(m.contains(" cs2=ignore_previous "), "{m}");
        assert!(m.contains(" cn1=0.9 "), "{m}");
        let m = formatter(json!({ "max_message_bytes": 480 })).event(&e);
        assert_eq!(m.len(), 480);
    }

    #[test]
    fn audit_line() {
        let m = formatter(json!({})).audit(&record());
        assert_eq!(
            cef(&m),
            "CEF:0|LLM Shield|shield|1.2.3|admin.audit|denied|5|\
             rt=1796461980007 outcome=denied suser=ops-lee src=10.1.2.3 dvchost=gw01 \
             requestMethod=POST cs1Label=role cs1=operator cn1Label=status cn1=403 \
             request=/admin/blocks/ip:203.0.113.7/release cs2Label=query cs2=reason\\=fp"
        );
        let mut r = record();
        r.admin_id = None;
        r.role = None;
        r.query = String::new();
        let m = formatter(json!({})).audit(&r);
        assert!(
            !m.contains("suser=") && !m.contains("cs1") && !m.contains("cs2"),
            "{m}"
        );
    }
}
