//! Request-side DLP (`inbound.dlp`) end to end with the real engine
//! (`shield_dlp::register_prompt`): block (403 `sensitive_data_blocked`,
//! never a strike), alert, redact of the forwarded body on every route,
//! scope / roles, shadow mode, failure policy, large requests, off.

use crate::common;
use crate::ollama_support;
use crate::responses_common;

use std::sync::Arc;
use std::time::Duration;

use common::{chat_body, DummyDetector, TestBlockList};
use serde_json::{json, Value};
use shield_core::{
    Category, EventKind, Finding, PromptAction, PromptInspector, PromptMatch, Registry,
    SecurityEvent,
};

const RRN: &str = "900101-1234568";
const RRN2: &str = "850315-2345678";
const CARD: &str = "4539-5787-6362-1486";
const PHONE: &str = "010-1234-5678";

/// `inbound.dlp` lines (indented under `dlp:`), appended to the inbound
/// section of the base config.
fn dlp_yaml(lines: &str) -> String {
    let mut out = String::from("  dlp:\n");
    for l in lines.lines().filter(|l| !l.trim().is_empty()) {
        out.push_str("    ");
        out.push_str(l.trim_start());
        out.push('\n');
    }
    out
}

/// The registry with the real engine for `lines`.
fn with_dlp(r: Registry, lines: &str) -> Registry {
    let yaml = format!(
        "{}{}",
        common::base_yaml("127.0.0.1:1".parse().unwrap()),
        dlp_yaml(lines)
    );
    let cfg = shield_config::Config::from_yaml_str_with(&yaml, |_| None).expect("dlp config");
    shield_dlp::register_prompt(r, &cfg.inbound.dlp).expect("dlp engine")
}

/// A shield with `inbound.dlp` = `lines`; `tweak` edits the YAML after.
async fn start(
    lines: &'static str,
    tweak: impl FnOnce(String) -> String,
    reg: impl FnOnce(Registry) -> Registry,
) -> common::Shield {
    common::start(
        move |y| tweak(y + &dlp_yaml(lines)),
        move |r| with_dlp(reg(r), lines),
    )
    .await
}

async fn json_of(r: reqwest::Response) -> (u16, Value) {
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

fn event_json(evs: &[SecurityEvent]) -> String {
    serde_json::to_string(evs).unwrap()
}

/// No raw value anywhere in `evs`.
fn assert_no_raw(evs: &[SecurityEvent], raw: &[&str]) {
    let s = event_json(evs);
    for r in raw {
        assert!(!s.contains(r), "raw value {r:?} in event: {s}");
        let digits: String = r.chars().filter(char::is_ascii_digit).collect();
        assert!(!s.contains(&digits), "raw digits of {r:?} in event: {s}");
    }
}

const BLOCK: &str = "enabled: true";

#[tokio::test]
async fn block_names_the_kinds_and_is_never_a_strike() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(BLOCK, |y| y, {
        let bl = bl.clone();
        move |r| r.with_blocklist(bl)
    })
    .await;
    let text = format!("고객 {RRN}, 배우자 {RRN2}, 카드 {CARD} 로 조회해줘");
    let (status, v) = json_of(s.chat(chat_body(&text, false)).await).await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"]["type"], "invalid_request_error");
    assert_eq!(v["error"]["code"], "sensitive_data_blocked");
    assert_eq!(
        v["error"]["message"],
        "The request was blocked because it contains sensitive data. \
         Found: card number (1), resident registration number (2)."
    );
    let raw = v.to_string();
    assert!(!raw.contains(RRN) && !raw.contains(CARD));
    assert_eq!(s.mock.hits(), 0, "never forwarded");

    let evs = s
        .events_where(|e| e.kind == EventKind::InboundBlocked)
        .await;
    assert_eq!(evs.len(), 1);
    let ev = &evs[0];
    assert!(!ev.shadow);
    assert!(
        matches!(&ev.action, shield_core::Action::Block { reason } if reason == "sensitive_data")
    );
    assert!(ev.block.is_none());
    assert_eq!(ev.findings.len(), 3);
    assert!(ev
        .findings
        .iter()
        .any(|f| f.rule_id == "dlp.pii.rrn" && f.evidence.starts_with("900101-1******")));
    assert!(ev
        .findings
        .iter()
        .all(|f| matches!(&f.category, Category::Pii(_))));
    assert_no_raw(&evs, &[RRN, RRN2, CARD]);

    // Repeating it never earns a block: the same client keeps getting the
    // DLP answer, and a clean request passes.
    for _ in 0..12 {
        let (status, v) = json_of(s.chat(chat_body(&text, false)).await).await;
        assert_eq!(status, 403);
        assert_eq!(v["error"]["code"], "sensitive_data_blocked");
    }
    assert!(bl.violations.lock().unwrap().is_empty(), "no strike");
    let (status, _) = json_of(s.chat(chat_body("hello", false)).await).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn block_message_in_korean_with_contact() {
    let s = start(
        BLOCK,
        |y| format!("{y}\nmessages:\n  language: ko\n  contact: '문의: 정보보호팀 (내선 1234)'\n"),
        |r| r,
    )
    .await;
    let (status, v) = json_of(
        s.chat(chat_body(&format!("주민번호 {RRN} 확인"), false))
            .await,
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(
        v["error"]["message"],
        "요청에 민감정보가 포함되어 차단되었습니다. (탐지 항목: 주민등록번호 1건) \
         문의: 정보보호팀 (내선 1234)"
    );
    assert_eq!(v["error"]["code"], "sensitive_data_blocked");
}

#[tokio::test]
async fn attack_block_takes_precedence() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(BLOCK, |y| y, {
        let bl = bl.clone();
        move |r| r.with_detector(Arc::new(DummyDetector)).with_blocklist(bl)
    })
    .await;
    let (status, v) = json_of(s.chat(chat_body(&format!("BADWORD {RRN}"), false)).await).await;
    assert_eq!(status, 403);
    assert_eq!(v["error"]["code"], "request_blocked");
    assert_eq!(bl.violations.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn alert_forwards_and_records_masked_evidence() {
    let s = start(
        "enabled: true\npii: { phone: alert }\nsecrets: null",
        |y| y,
        |r| r,
    )
    .await;
    let body = chat_body(&format!("call me at {PHONE}"), false);
    let (status, _) = json_of(s.chat(body.clone()).await).await;
    assert_eq!(status, 200);
    assert_eq!(s.mock.last().2, body, "forwarded unchanged");
    let evs = s.events_where(|e| e.kind == EventKind::InboundAlert).await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].findings[0].rule_id, "dlp.pii.phone_mobile");
    assert!(evs[0].findings[0].evidence.contains("***"));
    assert_eq!(evs[0].action, shield_core::Action::AllowWithAlert);
    assert_no_raw(&evs, &[PHONE]);
}

const REDACT: &str = "enabled: true\npii: { rrn: redact, phone: redact }\nsecrets: null";

#[tokio::test]
async fn redact_chat_completions_strings_and_parts() {
    let s = start(REDACT, |y| y, |r| r).await;
    let body = json!({"model":"m","messages":[
        {"role":"system","content":"keep 010-9999-8888 here"},
        {"role":"user","content":format!("내 번호는 {PHONE} 이고 주민번호는 {RRN}")},
        {"role":"assistant","content":"ok"},
        {"role":"user","content":[{"type":"text","text":format!("again {RRN}")}]}
    ]});
    let (status, v) = json_of(s.chat(body).await).await;
    assert_eq!(status, 200, "{v}");
    let fwd = s.mock.last().2;
    let m = &fwd["messages"];
    assert_eq!(
        m[1]["content"],
        "내 번호는 ***-****-5678 이고 주민번호는 900101-1******"
    );
    assert_eq!(m[3]["content"][0]["text"], "again 900101-1******");
    // System is not a checked role by default.
    assert_eq!(m[0]["content"], "keep 010-9999-8888 here");
    assert!(!fwd.to_string().contains(RRN) && !fwd.to_string().contains(PHONE));
    // One alert-level event, for the new content only (message 3).
    let evs = s.events_where(|e| e.kind == EventKind::InboundAlert).await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].findings.len(), 1, "{:?}", evs[0].findings);
    assert!(evs[0].findings[0].evidence.contains("message 3"));
    // The event says what was done: the value was masked, not only seen.
    assert!(
        matches!(evs[0].action, shield_core::Action::Redact(_)),
        "{:?}",
        evs[0].action
    );
    assert!(!evs[0].shadow);
    assert_no_raw(&evs, &[RRN, PHONE]);

    // Streaming request: the forwarded body is masked as well.
    let mut body = chat_body(&format!("stream {RRN}"), true);
    body["stream"] = json!(true);
    let r = s.chat(body).await;
    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap();
    assert!(text.contains("[DONE]"));
    assert_eq!(
        s.mock.last().2["messages"][0]["content"],
        "stream 900101-1******"
    );
}

#[tokio::test]
async fn redact_completions_and_embeddings() {
    let s = start(REDACT, |y| y, |r| r).await;
    let r = s
        .post("/v1/completions")
        .json(
            &json!({"model":"m","prompt":[format!("a {RRN}"), "b"],"suffix":format!("s {PHONE}")}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let (path, _, fwd) = s.mock.last();
    assert_eq!(path, "/v1/completions");
    assert_eq!(fwd["prompt"], json!(["a 900101-1******", "b"]));
    assert_eq!(fwd["suffix"], "s ***-****-5678");

    let r = s
        .post("/v1/embeddings")
        .json(&json!({"model":"m","input":format!("embed {RRN}")}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let (path, _, fwd) = s.mock.last();
    assert_eq!(path, "/v1/embeddings");
    assert_eq!(fwd["input"], "embed 900101-1******");
}

#[tokio::test]
async fn block_on_streaming_and_other_routes() {
    let s = start(BLOCK, |y| y, |r| r).await;
    let (status, v) = json_of(s.chat(chat_body(&format!("x {RRN}"), true)).await).await;
    assert_eq!(status, 403);
    assert_eq!(v["error"]["code"], "sensitive_data_blocked");
    let r = s
        .post("/v1/embeddings")
        .json(&json!({"model":"m","input":["ok", format!("card {CARD}")]}))
        .send()
        .await
        .unwrap();
    let (status, v) = json_of(r).await;
    assert_eq!(status, 403);
    assert_eq!(v["error"]["code"], "sensitive_data_blocked");
    assert_eq!(s.mock.hits(), 0);
}

#[tokio::test]
async fn redact_responses_api() {
    let lines = "enabled: true\npii: { rrn: redact }\nsecrets: null\nroles: [user, tool, system]";
    let h = responses_common::start(&dlp_yaml(lines), |y| y, move |r| with_dlp(r, lines)).await;
    let (status, v) = h
        .create(
            json!({"model":"m","instructions":format!("sys {RRN}"),"input":[
                {"role":"user","content":[{"type":"input_text","text":format!("u {RRN}")}]},
                {"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"},
                {"type":"function_call_output","call_id":"call_1","output":format!("tool {RRN}")}
            ]}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let (_, fwd) = h.up.last();
    assert_eq!(fwd["instructions"], "sys 900101-1******");
    assert_eq!(fwd["input"][0]["content"][0]["text"], "u 900101-1******");
    assert_eq!(fwd["input"][2]["output"], "tool 900101-1******");
    assert_eq!(fwd["input"][1]["call_id"], "call_1");
    assert!(!fwd.to_string().contains(RRN));

    let (status, _) = h
        .create(json!({"model":"m","input":format!("plain {RRN}")}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(h.up.last().1["input"], "plain 900101-1******");

    // Block on the Responses API.
    let lines = "enabled: true";
    let h = responses_common::start(&dlp_yaml(lines), |y| y, move |r| with_dlp(r, lines)).await;
    let (status, v) = h
        .create(json!({"model":"m","input":format!("x {RRN}")}))
        .await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"]["code"], "sensitive_data_blocked");
    assert_eq!(h.up.hits(), 0);
}

#[tokio::test]
async fn redact_and_block_on_ollama_native_routes() {
    let s = ollama_support::start(
        |y| y.replace("inbound:\n", &format!("inbound:\n{}", dlp_yaml(REDACT))),
        |r| with_dlp(r, REDACT),
        |_| {},
    )
    .await;
    let (status, text) = s
        .send(
            "/api/chat",
            json!({"model":"m","stream":false,"messages":[{"role":"user","content":format!("내 번호 {PHONE}")}]}),
        )
        .await;
    assert_eq!(status, 200, "{text}");
    let (path, _, fwd) = s.mock.last();
    assert_eq!(path, "/api/chat");
    assert_eq!(fwd["messages"][0]["content"], "내 번호 ***-****-5678");
    let (status, _) = s
        .send(
            "/api/generate",
            json!({"model":"m","stream":false,"prompt":format!("p {RRN}")}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(s.mock.last().2["prompt"], "p 900101-1******");

    let s = ollama_support::start(
        |y| y.replace("inbound:\n", &format!("inbound:\n{}", dlp_yaml(BLOCK))),
        |r| with_dlp(r, BLOCK),
        |_| {},
    )
    .await;
    let (status, text) = s
        .send(
            "/api/generate",
            json!({"model":"m","prompt":format!("p {RRN}")}),
        )
        .await;
    assert_eq!(status, 403, "{text}");
    // Ollama's error shape carries the message.
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["error"],
        "The request was blocked because it contains sensitive data. \
         Found: resident registration number (1)."
    );
    assert_eq!(s.mock.hits(), 0);
}

fn conversation(old: &str, new: &str) -> Value {
    json!({"model":"m","messages":[
        {"role":"user","content":old},
        {"role":"assistant","content":"noted"},
        {"role":"user","content":new}
    ]})
}

#[tokio::test]
async fn scope_new_judges_only_new_content() {
    let s = start(BLOCK, |y| y, |r| r).await;
    // The value is in an earlier turn: not judged again.
    let (status, _) = json_of(s.chat(conversation(&format!("my {RRN}"), "thanks")).await).await;
    assert_eq!(status, 200);
    let (status, _) = json_of(s.chat(conversation("hi", &format!("my {RRN}"))).await).await;
    assert_eq!(status, 403);

    let s = start("enabled: true\nscope: all", |y| y, |r| r).await;
    let (status, _) = json_of(s.chat(conversation(&format!("my {RRN}"), "thanks")).await).await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn redact_rewrites_old_turns_but_reports_only_new_ones() {
    let s = start(REDACT, |y| y, |r| r).await;
    let (status, _) = json_of(s.chat(conversation(&format!("my {RRN}"), "thanks")).await).await;
    assert_eq!(status, 200);
    assert_eq!(
        s.mock.last().2["messages"][0]["content"],
        "my 900101-1******"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        s.sink
            .events()
            .iter()
            .all(|e| e.kind != EventKind::InboundAlert),
        "an old value raises no event"
    );
}

/// With a redact rule configured the forwarded body is rewritten; a value
/// of a `block` kind in an earlier turn (not judged under `scope: new`)
/// is then masked too, and a new one still refuses the request.
#[tokio::test]
async fn block_kinds_in_earlier_turns_are_masked_when_the_body_is_rewritten() {
    let s = start(
        "enabled: true\npii: { rrn: block, phone: redact }",
        |y| y,
        |r| r,
    )
    .await;
    let old = format!("my number is {RRN}, call {PHONE}");
    let (status, _) = json_of(s.chat(conversation(&old, "thanks")).await).await;
    assert_eq!(status, 200);
    let sent = s.mock.last().2["messages"][0]["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!sent.contains(RRN) && !sent.contains(PHONE), "{sent}");
    assert!(sent.contains("900101-1******"), "{sent}");
    assert_eq!(s.mock.last().2["messages"][2]["content"], "thanks");
    // New content with the block kind is refused as before.
    let hits = s.mock.hits();
    let (status, v) = json_of(s.chat(conversation("hi", &format!("my {RRN}"))).await).await;
    assert_eq!(status, 403);
    assert_eq!(v["error"]["code"], "sensitive_data_blocked");
    assert_eq!(s.mock.hits(), hits);
}

#[tokio::test]
async fn roles_select_what_is_checked() {
    // Only tool results: the user's own text passes.
    let s = start("enabled: true\nroles: [tool]", |y| y, |r| r).await;
    let (status, _) = json_of(s.chat(chat_body(&format!("my {RRN}"), false)).await).await;
    assert_eq!(status, 200);
    let body = json!({"model":"m","messages":[
        {"role":"user","content":"look it up"},
        {"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"crm","arguments":"{}"}}]},
        {"role":"tool","tool_call_id":"call_1","content":format!("record: {RRN}")}
    ]});
    let (status, v) = json_of(s.chat(body).await).await;
    assert_eq!(status, 403, "{v}");

    // System prompts: judged only under scope: all.
    let sys = json!({"model":"m","messages":[
        {"role":"system","content":format!("operator {RRN}")},
        {"role":"user","content":"hi"}
    ]});
    let s = start("enabled: true\nroles: [user, system]", |y| y, |r| r).await;
    assert_eq!(json_of(s.chat(sys.clone()).await).await.0, 200);
    let s = start(
        "enabled: true\nroles: [user, system]\nscope: all",
        |y| y,
        |r| r,
    )
    .await;
    assert_eq!(json_of(s.chat(sys).await).await.0, 403);
}

#[tokio::test]
async fn shadow_mode_and_inbound_alert_only_record() {
    for tweak in [
        (|y: String| y.replace("mode: enforce", "mode: shadow")) as fn(String) -> String,
        |y: String| y.replace("inbound:\n", "inbound:\n  action: alert\n"),
    ] {
        let s = start(
            "enabled: true\npii: { rrn: block, phone: redact }",
            tweak,
            |r| r,
        )
        .await;
        let body = chat_body(&format!("{RRN} {PHONE}"), false);
        let (status, v) = json_of(s.chat(body.clone()).await).await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(s.mock.last().2, body, "nothing rewritten");
        let evs = s
            .events_where(|e| e.kind == EventKind::InboundBlocked)
            .await;
        assert_eq!(evs.len(), 1);
        assert!(evs[0].shadow);
        assert_no_raw(&evs, &[RRN, PHONE]);
    }
}

#[tokio::test]
async fn applies_under_inbound_action_off() {
    let s = start(
        BLOCK,
        |y| y.replace("inbound:\n", "inbound:\n  action: off\n"),
        |r| r,
    )
    .await;
    let (status, v) = json_of(s.chat(chat_body(&format!("x {RRN}"), false)).await).await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"]["code"], "sensitive_data_blocked");
}

#[tokio::test]
async fn large_request_takes_the_offload_path() {
    let s = start(REDACT, |y| y, |r| r).await;
    // ~200 KB of text (well above the inline limit), under the token cap.
    let filler = "routine meeting notes, lorem ipsum dolor sit amet. ".repeat(2_000);
    let text = format!("{filler}끝에 {RRN} {filler}");
    let (status, v) = json_of(s.chat(chat_body(&text, false)).await).await;
    assert_eq!(status, 200, "{v}");
    let fwd = s.mock.last().2;
    let c = fwd["messages"][0]["content"].as_str().unwrap();
    assert!(c.contains("끝에 900101-1******") && !c.contains(RRN));

    let s = start(BLOCK, |y| y, |r| r).await;
    let (status, _) = json_of(s.chat(chat_body(&text, false)).await).await;
    assert_eq!(status, 403);
}

/// Sleeps or panics: an inspection failure.
struct Broken {
    panic: bool,
}

impl PromptInspector for Broken {
    fn id(&self) -> &'static str {
        "test.broken_dlp"
    }
    fn scan(&self, _text: &str) -> Vec<PromptMatch> {
        if self.panic {
            panic!("broken prompt inspector");
        }
        std::thread::sleep(Duration::from_secs(2));
        vec![PromptMatch {
            span: 0..1,
            kind: "keyword".into(),
            action: PromptAction::Block,
            replacement: "*".into(),
            finding: Finding::deterministic("t", "t", Category::Secret),
        }]
    }
}

#[tokio::test]
async fn failure_policy_closed_and_open() {
    let big = "x".repeat(64 * 1024);
    for (policy, panic) in [
        ("closed", false),
        ("closed", true),
        ("open", false),
        ("open", true),
    ] {
        let bl = Arc::new(TestBlockList::default());
        let s = common::start(
            move |y| {
                y.replace(
                    "failure_policy: closed",
                    &format!("failure_policy: {policy}"),
                ) + &dlp_yaml(BLOCK)
            },
            {
                let bl = bl.clone();
                move |r| {
                    r.with_prompt_inspector(Arc::new(Broken { panic }))
                        .with_blocklist(bl)
                }
            },
        )
        .await;
        let text = if panic { "short" } else { big.as_str() };
        let (status, v) = json_of(s.chat(chat_body(text, false)).await).await;
        let what = format!("{policy} panic={panic}");
        if policy == "closed" {
            assert_eq!(status, 503, "{what}: {v}");
            assert_eq!(v["error"]["code"], "inspection_unavailable", "{what}");
            assert_eq!(s.mock.hits(), 0, "{what}");
        } else {
            assert_eq!(status, 200, "{what}: {v}");
            assert_eq!(s.mock.hits(), 1, "{what}");
        }
        assert!(
            bl.violations.lock().unwrap().is_empty(),
            "{what}: no strike"
        );
        let evs = s
            .events_where(|e| e.kind == EventKind::SystemDegraded)
            .await;
        assert_eq!(evs.len(), 1, "{what}");
        assert_eq!(evs[0].findings[0].rule_id, "prompt_dlp_failure");
    }
}

#[tokio::test]
async fn off_is_todays_behaviour() {
    // Engine registered but the section disabled, and the default config.
    for lines in ["enabled: false", "pii: { rrn: block }"] {
        let s = start(lines, |y| y, |r| r).await;
        let body = chat_body(&format!("x {RRN} {CARD}"), false);
        let (status, _) = json_of(s.chat(body.clone()).await).await;
        assert_eq!(status, 200);
        assert_eq!(s.mock.last().2, body);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(s.sink.events().is_empty(), "{:?}", s.sink.events());
    }
    // No engine registered at all, section enabled: nothing happens.
    let s = common::start(|y| y + &dlp_yaml(BLOCK), |r| r).await;
    let (status, _) = json_of(s.chat(chat_body(&format!("x {RRN}"), false)).await).await;
    assert_eq!(status, 200);
}

/// A document attachment is forwarded as text: its RRN is redacted in the
/// forwarded text part; under `block` it refuses the request. Needs the
/// media models (skipped without them).
#[tokio::test]
async fn document_attachment_with_an_rrn() {
    use base64::Engine as _;
    let doc = format!("고객 명단\n홍길동 {RRN}\n").into_bytes();
    let body = json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"text","text":"Summarise the file."},
        {"type":"file","file":{"file_data": format!("data:text/plain;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(&doc)),"filename":"list.txt"}}]}]});
    let Some(s) = common::start_media(|y| y + &dlp_yaml(REDACT), |r| with_dlp(r, REDACT)).await
    else {
        return;
    };
    let (status, v) = json_of(s.chat(body.clone()).await).await;
    assert_eq!(status, 200, "{v}");
    let fwd = s.mock.last().2.to_string();
    assert!(
        !fwd.contains(RRN) && fwd.contains("900101-1******"),
        "{fwd}"
    );

    let Some(s) = common::start_media(|y| y + &dlp_yaml(BLOCK), |r| with_dlp(r, BLOCK)).await
    else {
        return;
    };
    let (status, v) = json_of(s.chat(body).await).await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"]["code"], "sensitive_data_blocked");
    // The one number in the file is counted once, in the notice and in
    // the event.
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("resident registration number (1)"),
        "one value, one count: {msg}"
    );
    let evs = s
        .events_where(|e| e.kind == EventKind::InboundBlocked)
        .await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].findings.len(), 1, "{:?}", evs[0].findings);
    assert_eq!(
        evs[0].reason_text.as_deref(),
        Some("sensitive data in request (rrn=1)")
    );
}

#[path = "dlp_audit.rs"]
mod dlp_audit;
