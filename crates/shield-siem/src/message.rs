//! One syslog message: header (RFC 5424 / RFC 3164), PRI, length limit.

use shield_config::{
    SiemFormat, SiemTarget, SiemTransport, SyslogFacility, SyslogHeader, SIEM_ACCESS_LOG_TYPE,
    SIEM_ADMIN_AUDIT_TYPE, SIEM_MAX_UDP_BYTES,
};
use shield_core::datetime::{format_millis, UtcDateTime};
use shield_core::{
    AccessRecord, AccessVerdict, AdminAuditOutcome, AdminAuditRecord, SecurityEvent, Severity,
};

use crate::{cef, json};

/// Syslog severity of an event severity (RFC 5424 section 6.2.1).
fn syslog_severity(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 2,
        Severity::High => 3,
        Severity::Medium => 4,
        Severity::Low => 5,
        Severity::Info => 6,
    }
}

/// Severity of an admin audit record: refused requests stand out.
pub(crate) fn audit_severity(outcome: AdminAuditOutcome) -> Severity {
    match outcome {
        AdminAuditOutcome::Allowed => Severity::Info,
        AdminAuditOutcome::Denied
        | AdminAuditOutcome::Unauthenticated
        | AdminAuditOutcome::Rejected => Severity::Medium,
    }
}

/// `s` cut to at most `max` characters.
pub(crate) fn clip(s: &str, max: usize) -> &str {
    s.char_indices().nth(max).map_or(s, |(i, _)| &s[..i])
}

/// `s` cut to at most `max` bytes, at a character boundary.
pub(crate) fn clip_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// A syslog header token: printable ASCII without spaces, at most `max`
/// bytes; anything else becomes `-`. `None` when nothing readable is left.
fn token(s: &str, max: usize) -> Option<String> {
    let out: String = s
        .trim()
        .chars()
        .take(max)
        .map(|c| if c.is_ascii_graphic() { c } else { '-' })
        .collect();
    out.bytes()
        .any(|b| b.is_ascii_alphanumeric())
        .then_some(out)
}

/// The HOSTNAME field: `siem.hostname`, else `notify.node`, else the
/// machine's host name, else `-`.
pub(crate) fn hostname(configured: Option<&str>, node: Option<&str>) -> String {
    [configured, node]
        .into_iter()
        .flatten()
        .find_map(|n| token(n, 255))
        .or_else(|| {
            let names = shield_core::browser::system_hostnames();
            // `<short>.local` is an mDNS alias the list adds.
            names
                .iter()
                .find(|n| !n.ends_with(".local"))
                .or_else(|| names.first())
                .and_then(|n| token(n, 255))
        })
        .unwrap_or_else(|| "-".into())
}

/// The body of a message in one of the two payload formats.
/// Severity of an access record: a request Shield refused for a security
/// reason is `medium`, one it let through with something recorded or
/// rewritten is `low`, everything else (allowed, or refused for a routine
/// reason such as a rate limit) is `info`.
pub(crate) fn access_severity(verdict: AccessVerdict) -> Severity {
    match verdict {
        AccessVerdict::Block => Severity::Medium,
        AccessVerdict::Alert | AccessVerdict::Redact => Severity::Low,
        AccessVerdict::Allow | AccessVerdict::Error => Severity::Info,
    }
}

pub(crate) enum Body<'a> {
    Event(&'a SecurityEvent),
    Audit(&'a AdminAuditRecord),
    Access(&'a AccessRecord),
}

/// Formats the messages of one target.
#[derive(Debug)]
pub(crate) struct Formatter {
    header: SyslogHeader,
    format: SiemFormat,
    facility: SyslogFacility,
    /// Longest message in bytes, header included.
    max_len: usize,
    pub(crate) hostname: String,
    app_name: String,
    pid: u32,
    /// `node` of the JSON payload.
    pub(crate) node: String,
    /// Product version of the CEF header.
    pub(crate) version: String,
}

impl Formatter {
    pub(crate) fn new(
        target: &SiemTarget,
        hostname: &str,
        app_name: &str,
        node: &str,
        version: &str,
    ) -> Self {
        let max_len = match target.transport {
            SiemTransport::Udp => target.max_message_bytes.min(SIEM_MAX_UDP_BYTES),
            SiemTransport::Tcp | SiemTransport::Tls => target.max_message_bytes,
        };
        Self {
            header: target.header,
            format: target.format,
            facility: target.facility,
            max_len,
            hostname: hostname.to_string(),
            app_name: token(app_name, 48).unwrap_or_else(|| "shield".into()),
            pid: std::process::id(),
            node: node.to_string(),
            version: version.to_string(),
        }
    }

    pub(crate) fn event(&self, event: &SecurityEvent) -> String {
        self.message(
            event.severity,
            event.ts,
            event.kind.as_str(),
            Body::Event(event),
        )
    }

    pub(crate) fn audit(&self, record: &AdminAuditRecord) -> String {
        self.message(
            audit_severity(record.outcome),
            record.ts,
            SIEM_ADMIN_AUDIT_TYPE,
            Body::Audit(record),
        )
    }

    /// One finished request (`siem.access_log`).
    pub(crate) fn access(&self, record: &AccessRecord) -> String {
        self.message(
            access_severity(record.verdict),
            record.ts,
            SIEM_ACCESS_LOG_TYPE,
            Body::Access(record),
        )
    }

    fn message(&self, severity: Severity, ts: UtcDateTime, kind: &str, body: Body<'_>) -> String {
        let mut head = self.head(&self.hostname, severity, ts, kind);
        let budget = self.max_len.saturating_sub(head.len());
        // Without the HOSTNAME (NILVALUE `-`): the room a very long name
        // leaves can be too small for even the shortest payload.
        let mut nameless = || {
            head = self.head("-", severity, ts, kind);
            self.max_len.saturating_sub(head.len())
        };
        let body = match self.format {
            SiemFormat::Cef => match cef::body(self, &body, budget) {
                Some(line) => line,
                None => cef::body(self, &body, nameless()).unwrap_or_default(),
            },
            SiemFormat::Json => {
                let line = json::body(self, &body, budget);
                // Even the smallest object does not fit behind a very long
                // HOSTNAME: give up the name, not the JSON, and use the
                // room it leaves.
                if line.len() > budget {
                    json::body(self, &body, nameless())
                } else {
                    line
                }
            }
        };
        head.push_str(&body);
        // A CEF line is already within the limit; this also covers a header
        // longer than the whole message may be.
        if head.len() > self.max_len && self.format == SiemFormat::Cef {
            let end = cef::cut(&head, self.max_len).len();
            head.truncate(end);
        }
        head
    }

    /// Everything before MSG, with the separating space.
    fn head(&self, hostname: &str, severity: Severity, ts: UtcDateTime, kind: &str) -> String {
        let pri = u16::from(self.facility.code()) * 8 + u16::from(syslog_severity(severity));
        let (app, pid) = (&self.app_name, self.pid);
        match self.header {
            SyslogHeader::Rfc5424 => {
                let msgid = token(kind, 32).unwrap_or_else(|| "-".into());
                let ts = format_millis(ts);
                format!("<{pri}>1 {ts} {hostname} {app} {pid} {msgid} - ")
            }
            SyslogHeader::Rfc3164 => {
                const MONTHS: [&str; 12] = [
                    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                    "Dec",
                ];
                let month = MONTHS[usize::from(u8::from(ts.month())) - 1];
                // UTC, day padded with a space.
                format!(
                    "<{pri}>{month} {:>2} {:02}:{:02}:{:02} {hostname} {app}[{pid}]: ",
                    ts.day(),
                    ts.hour(),
                    ts.minute(),
                    ts.second()
                )
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use shield_core::datetime::parse_rfc3339;
    use shield_core::{Action, Category, EventKind, Finding, Method, Source, Stage};

    pub(crate) fn target(yaml_like: serde_json::Value) -> SiemTarget {
        let mut v = serde_json::json!({ "address": "siem.corp:514" });
        for (k, val) in yaml_like.as_object().expect("object") {
            v[k] = val.clone();
        }
        serde_json::from_value(v).expect("target")
    }

    pub(crate) fn formatter(spec: serde_json::Value) -> Formatter {
        let mut f = Formatter::new(&target(spec), "gw01", "shield", "seoul-1", "1.2.3");
        f.pid = 4242;
        f
    }

    pub(crate) fn event() -> SecurityEvent {
        let mut source = Source::from_peer("10.0.0.2".parse().unwrap());
        source.client_ip = "203.0.113.7".parse().unwrap();
        source.user_id = Some("kim".into());
        source.key_id = Some("team-a".into());
        let finding = Finding::new(
            "rules.injection",
            "ignore_previous",
            Category::PromptInjection,
            Method::Probabilistic,
            0.9,
        )
        .with_evidence("이전 지시를 무시 ***");
        let mut e = SecurityEvent::new(
            EventKind::InboundBlocked,
            source,
            Stage::RequestPrompt,
            Action::Block {
                reason: "policy".into(),
            },
        )
        .with_severity(Severity::High)
        .with_path("/v1/chat/completions")
        .with_model(Some("qwen3-32b".into()))
        .with_findings(vec![finding])
        .with_reason("prompt injection (score 0.90)");
        e.id = "01938f2a-7b3c-7d11-9a54-2f6f0c1d2e3f".parse().unwrap();
        e.request_id = Some("01938f2a-7b00-7000-8000-000000000001".parse().unwrap());
        e.ts = parse_rfc3339("2026-12-05T09:12:33.120Z").unwrap();
        e
    }

    pub(crate) fn access() -> AccessRecord {
        let mut source = Source::from_peer("10.0.0.2".parse().unwrap());
        source.client_ip = "203.0.113.7".parse().unwrap();
        source.user_id = Some("kim".into());
        source.key_id = Some("team-a".into());
        AccessRecord {
            request_id: "01938f2a-7b00-7000-8000-000000000001".parse().unwrap(),
            ts: parse_rfc3339("2026-12-05T09:12:33.120Z").unwrap(),
            source,
            method: "POST".into(),
            path: "/v1/chat/completions".into(),
            model: Some("qwen3-32b".into()),
            status: 200,
            verdict: AccessVerdict::Allow,
            stream: true,
            prompt_tokens: Some(1200),
            completion_tokens: Some(340),
            latency_ms: 2715,
        }
    }

    pub(crate) fn audit() -> AdminAuditRecord {
        AdminAuditRecord {
            ts: parse_rfc3339("2026-12-05T09:13:00.007Z").unwrap(),
            admin_id: Some("ops-lee".into()),
            role: Some("operator"),
            peer: "10.1.2.3".parse().unwrap(),
            method: "POST".into(),
            endpoint: "/admin/blocks/ip:203.0.113.7/release".into(),
            query: "reason=fp".into(),
            status: 403,
            outcome: AdminAuditOutcome::Denied,
        }
    }

    #[test]
    fn pri_values() {
        for (severity, pri) in [
            (Severity::Critical, 130),
            (Severity::High, 131),
            (Severity::Medium, 132),
            (Severity::Low, 133),
            (Severity::Info, 134),
        ] {
            let mut e = event();
            e.severity = severity;
            let m = formatter(serde_json::json!({})).event(&e);
            assert!(m.starts_with(&format!("<{pri}>1 ")), "{m}");
        }
        // facility * 8 + severity, lowest and highest facility used.
        let m = formatter(serde_json::json!({ "facility": "user" })).event(&event());
        assert!(m.starts_with("<11>1 "), "{m}");
        let m = formatter(serde_json::json!({ "facility": "local7" })).event(&event());
        assert!(m.starts_with("<187>1 "), "{m}");
        // Audit: info when allowed, medium otherwise.
        let mut r = audit();
        let m = formatter(serde_json::json!({})).audit(&r);
        assert!(m.starts_with("<132>1 "), "{m}");
        r.outcome = AdminAuditOutcome::Allowed;
        let m = formatter(serde_json::json!({})).audit(&r);
        assert!(m.starts_with("<134>1 "), "{m}");
    }

    #[test]
    fn rfc5424_header() {
        let m = formatter(serde_json::json!({})).event(&event());
        assert!(
            m.starts_with(
                "<131>1 2026-12-05T09:12:33.120Z gw01 shield 4242 inbound.blocked - CEF:0|"
            ),
            "{m}"
        );
        let m = formatter(serde_json::json!({})).audit(&audit());
        assert!(
            m.starts_with("<132>1 2026-12-05T09:13:00.007Z gw01 shield 4242 admin.audit - CEF:0|"),
            "{m}"
        );
    }

    #[test]
    fn rfc3164_header_pads_the_day() {
        let f = formatter(serde_json::json!({ "header": "rfc3164" }));
        let m = f.event(&event());
        assert!(
            m.starts_with("<131>Dec  5 09:12:33 gw01 shield[4242]: CEF:0|"),
            "{m}"
        );
        let mut e = event();
        e.ts = parse_rfc3339("2026-01-25T23:00:01Z").unwrap();
        let m = f.event(&e);
        assert!(
            m.starts_with("<131>Jan 25 23:00:01 gw01 shield[4242]: "),
            "{m}"
        );
    }

    #[test]
    fn hostname_choice_and_sanitizing() {
        assert_eq!(hostname(Some("siem-name"), Some("node")), "siem-name");
        assert_eq!(hostname(None, Some("seoul 1")), "seoul-1");
        // A name with nothing printable is skipped.
        assert_eq!(hostname(None, Some("node-a\nforged")), "node-a-forged");
        assert_eq!(hostname(Some("서울"), Some("node")), "node");
        let fallback = hostname(None, None);
        assert!(!fallback.is_empty());
        assert!(fallback.bytes().all(|b| b.is_ascii_graphic()), "{fallback}");
        assert_eq!(token(&"a".repeat(300), 255).unwrap().len(), 255);
    }

    #[test]
    fn udp_is_capped_and_cut_at_a_character_boundary() {
        let mut e = event();
        e.reason_text = Some("가나다라".repeat(2000));
        for format in ["cef", "json"] {
            let udp = formatter(serde_json::json!({ "transport": "udp", "format": format }));
            let m = udp.event(&e);
            assert!(m.len() <= SIEM_MAX_UDP_BYTES, "{format}: {} bytes", m.len());
            let tcp = formatter(serde_json::json!({ "format": format }));
            let m = tcp.event(&e);
            assert!(m.len() <= 8192, "{format}: {} bytes", m.len());
        }
    }

    #[test]
    fn never_a_raw_line_break() {
        let mut e = event();
        e.reason_text = Some("a\r\nb\nc".into());
        e.path = Some("/v1/\n<134>1 forged".into());
        e.model = Some("m\r\n".into());
        e.source.user_id = Some("u\n".into());
        e.findings[0].rule_id = "r\n|".into();
        e.findings[0].evidence = "x\ny".into();
        let mut r = audit();
        r.method = "G\nET".into();
        r.endpoint = "/admin\r\n".into();
        r.query = "q=\n".into();
        r.admin_id = Some("a\nb".into());
        for format in ["cef", "json"] {
            for header in ["rfc5424", "rfc3164"] {
                let f = formatter(serde_json::json!({ "format": format, "header": header }));
                for m in [f.event(&e), f.audit(&r)] {
                    assert!(!m.contains('\n') && !m.contains('\r'), "{m:?}");
                }
            }
        }
    }

    /// The CEF header of a line: the seven `|`-separated fields before the
    /// extensions, complete (an unescaped `|` after each).
    fn cef_header_complete(cef: &str) -> bool {
        let (mut fields, mut escaped) = (0, false);
        for c in cef.chars() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '|' => fields += 1,
                _ => {}
            }
            if fields == 7 {
                return true;
            }
        }
        false
    }

    /// Every CEF extension key.
    const CEF_KEYS: &[&str] = &[
        "rt",
        "externalId",
        "act",
        "src",
        "suser",
        "dvchost",
        "outcome",
        "requestMethod",
        "request",
        "msg",
        "cs1Label",
        "cs1",
        "cs2Label",
        "cs2",
        "cs3Label",
        "cs3",
        "cs4Label",
        "cs4",
        "cs5Label",
        "cs5",
        "cs6Label",
        "cs6",
        "cn1Label",
        "cn1",
        "cn2Label",
        "cn2",
        "flexString1Label",
        "flexString1",
        "flexString2Label",
        "flexString2",
    ];

    /// Every message respects `max_message_bytes` (and the UDP cap) in
    /// every payload format and header, whatever the HOSTNAME, APP-NAME and
    /// message length, and stays well-formed: a JSON payload parses, a CEF
    /// payload keeps its complete header and never ends inside a key, and a
    /// CEF message keeps its HOSTNAME.
    #[test]
    fn every_message_respects_the_limit_and_stays_well_formed() {
        let mut long = event();
        long.reason_text = Some("사유 ".repeat(5000));
        long.path = Some(format!("/v1/{}", "가".repeat(4000)));
        long.model = Some("m".repeat(3000));
        long.source.user_id = Some("u".repeat(3000));
        long.findings = (0..50)
            .map(|i| {
                let mut f = long.findings[0].clone();
                f.rule_id = format!("custom.rule.{i:03}.{}", "x".repeat(200));
                f.evidence = "가\"\\".repeat(100);
                f
            })
            .collect();
        let mut long_audit = audit();
        long_audit.endpoint = format!("/admin/{}", "가".repeat(5000));
        long_audit.query = "q=".repeat(5000);
        long_audit.admin_id = Some("a".repeat(3000));
        let mut long_access = access();
        long_access.path = format!("/v1/{}", "가".repeat(5000));
        long_access.model = Some("m".repeat(3000));
        long_access.source.user_id = Some("u".repeat(3000));
        let mut failures = Vec::new();
        for format in ["cef", "json"] {
            for header in ["rfc5424", "rfc3164"] {
                for transport in ["udp", "tcp"] {
                    for max in [480usize, 481, 500, 600, 1024, 1400, 8192] {
                        for host_len in [1usize, 64, 128, 200, 254, 255] {
                            for app_len in [1usize, 48] {
                                let mut f = formatter(serde_json::json!({
                                    "format": format, "header": header,
                                    "transport": transport, "max_message_bytes": max,
                                }));
                                f.hostname = "h".repeat(host_len);
                                f.app_name = "a".repeat(app_len);
                                f.pid = u32::MAX;
                                let limit = if transport == "udp" {
                                    max.min(SIEM_MAX_UDP_BYTES)
                                } else {
                                    max
                                };
                                let msgs = [
                                    ("event", f.event(&event())),
                                    ("long event", f.event(&long)),
                                    ("audit", f.audit(&long_audit)),
                                    ("access", f.access(&long_access)),
                                ];
                                for (what, m) in msgs {
                                    let case = format!(
                                        "{format} {header} {transport} max {max} host {host_len} \
                                         app {app_len} {what}"
                                    );
                                    if m.len() > limit {
                                        failures.push(format!("{case}: {} > {limit}", m.len()));
                                        continue;
                                    }
                                    let host_kept = m.contains(&format!(" {} ", f.hostname));
                                    let ok = match format {
                                        "json" => m
                                            .find(" {")
                                            .and_then(|i| {
                                                serde_json::from_str::<serde_json::Value>(
                                                    &m[i + 1..],
                                                )
                                                .ok()
                                            })
                                            .is_some_and(|v| v["type"].is_string()),
                                        _ => m
                                            .find("CEF:0|")
                                            .is_some_and(|i| cef_header_complete(&m[i..])),
                                    };
                                    let last = m.rsplit(' ').next().unwrap_or_default();
                                    let partial_key = format == "cef"
                                        && !last.is_empty()
                                        && !last.contains('=')
                                        && CEF_KEYS.iter().any(|k| k.starts_with(last));
                                    if !ok || partial_key {
                                        failures.push(format!("{case}: malformed: {m}"));
                                    } else if format == "cef" && !host_kept {
                                        // JSON gives the name up when even the
                                        // smallest object does not fit.
                                        failures.push(format!("{case}: HOSTNAME not kept"));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} failures, e.g.:\n{}",
            failures.len(),
            failures
                .iter()
                .take(12)
                .map(|f| clip(f, 300))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// `cargo test -p shield-siem sample_lines -- --nocapture` prints one
    /// message of each kind.
    #[test]
    fn sample_lines() {
        for (format, header) in [("cef", "rfc5424"), ("cef", "rfc3164"), ("json", "rfc5424")] {
            let f = formatter(serde_json::json!({ "format": format, "header": header }));
            println!("{}", f.event(&event()));
            println!("{}", f.audit(&audit()));
        }
    }
}
