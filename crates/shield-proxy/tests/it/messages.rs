//! `messages`: configured client-facing block notices (language, contact
//! line, overrides) on every route that shows one. The default texts are
//! covered by the existing tests (`BLOCKED_MESSAGE`,
//! `RESPONSE_BLOCKED_MESSAGE`).

use crate::common;
use crate::ollama_support;
use crate::responses_common;

use std::sync::Arc;

use common::{chat_body, delta_text, parse_sse, DummyDetector, NeedleFactory};
use serde_json::{json, Value};
use shield_core::Registry;

const KO_BLOCKED: &str = "보안 정책에 따라 요청이 차단되었습니다. 문의: 정보보호팀 (내선 1234)";
const KO_RESPONSE_BLOCKED: &str =
    "보안 정책에 따라 응답이 차단되었습니다. 문의: 정보보호팀 (내선 1234)";

fn korean(y: String) -> String {
    format!("{y}\nmessages:\n  language: ko\n  contact: '문의: 정보보호팀 (내선 1234)'\n")
}

fn detect_and_dlp(r: Registry) -> Registry {
    r.with_detector(Arc::new(DummyDetector))
        .with_response_inspector(Arc::new(NeedleFactory {
            needle: "TOPSECRET",
            redact: None,
        }))
}

#[tokio::test]
async fn korean_notices_on_chat_completions() {
    let s = common::start(korean, detect_and_dlp).await;
    // Blocked request: 403, same code and shape, Korean text, no reason.
    let r = s.chat(chat_body("please BADWORD now", false)).await;
    assert_eq!(r.status(), 403);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["message"], KO_BLOCKED);
    assert_eq!(v["error"]["code"], "request_blocked");
    assert_eq!(v["error"]["type"], "invalid_request_error");
    assert!(!v.to_string().contains("BADWORD") && !v.to_string().contains("dummy"));

    // Blocked non-streaming response.
    s.mock.set_pieces(&["the TOPSECRET is 42"]);
    let v: Value = s.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert_eq!(v["choices"][0]["finish_reason"], "content_filter");
    assert_eq!(v["choices"][0]["message"]["content"], KO_RESPONSE_BLOCKED);

    // Blocked mid-stream: the SSE stream ends with `content_filter` and no
    // notice text (unchanged OpenAI shape); nothing of the needle leaks.
    s.mock.set_pieces(&["fine ", "TOP", "SECRET more"]);
    let r = s.chat(chat_body("hi", true)).await;
    let text = r.text().await.unwrap();
    let (chunks, done) = parse_sse(&text);
    assert!(done);
    assert!(!text.contains("TOPSECRET"));
    assert!(chunks
        .iter()
        .any(|c| c["choices"][0]["finish_reason"] == "content_filter"));

    // /v1/completions: the replaced text is configured too.
    s.mock.set_pieces(&["TOPSECRET"]);
    let v: Value = s
        .post("/v1/completions")
        .json(&json!({"model":"m","prompt":"hi"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["choices"][0]["text"], KO_RESPONSE_BLOCKED);
}

/// `messages.stream_notice`: the chunk that ends a blocked stream carries
/// the notice as its last content; without the setting the stream has no
/// such text (tested above). The `/v1/completions` shape is covered by the
/// stream inspector's unit tests.
#[tokio::test]
async fn a_blocked_stream_can_carry_the_notice() {
    let s = common::start(|y| korean(y) + "  stream_notice: true\n", detect_and_dlp).await;
    let notice = format!("\n\n{KO_RESPONSE_BLOCKED}");

    s.mock.set_pieces(&["fine ", "TOP", "SECRET more"]);
    let text = s.chat(chat_body("hi", true)).await.text().await.unwrap();
    let (chunks, done) = parse_sse(&text);
    assert!(done, "{text}");
    assert!(!text.contains("TOPSECRET"));
    let last = chunks
        .iter()
        .find(|c| c["choices"][0]["finish_reason"] == "content_filter")
        .unwrap_or_else(|| panic!("no content_filter chunk: {text}"));
    assert_eq!(last["choices"][0]["delta"]["content"], notice.as_str());
    // What the user reads ends with the notice: nothing follows it.
    let shown = delta_text(&chunks);
    assert!(shown.ends_with(&notice), "{shown:?}");
    assert!(
        !shown.contains("TOP") && !shown.contains("more"),
        "{shown:?}"
    );

    // A stream that is not blocked is untouched.
    s.mock.set_pieces(&["all ", "fine"]);
    let text = s.chat(chat_body("hi", true)).await.text().await.unwrap();
    let (chunks, _) = parse_sse(&text);
    assert_eq!(delta_text(&chunks), "all fine");
    assert!(!text.contains(KO_RESPONSE_BLOCKED));
}

#[tokio::test]
async fn overrides_replace_the_builtin_texts() {
    let s = common::start(
        |y| {
            format!(
                "{y}\nmessages:\n  blocked: 'Blocked by ACME policy.'\n  \
                 response_blocked: 'Answer withheld by ACME policy.'\n  \
                 contact: 'Help: security@acme.example'\n"
            )
        },
        detect_and_dlp,
    )
    .await;
    let v: Value = s
        .chat(chat_body("BADWORD", false))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        v["error"]["message"],
        "Blocked by ACME policy. Help: security@acme.example"
    );
    s.mock.set_pieces(&["TOPSECRET"]);
    let v: Value = s.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert_eq!(
        v["choices"][0]["message"]["content"],
        "Answer withheld by ACME policy. Help: security@acme.example"
    );
}

/// Block-list and IP-list refusals use the configured text as well.
#[tokio::test]
async fn transport_blocks_use_the_configured_text() {
    let s = common::start(
        |y| korean(y).replace("inbound:\n", "inbound:\n  ip_deny: ['127.0.0.0/8']\n"),
        |r| r,
    )
    .await;
    let r = s.chat(chat_body("hi", false)).await;
    assert_eq!(r.status(), 403);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["message"], KO_BLOCKED);
}

#[tokio::test]
async fn korean_notices_on_ollama_native_routes() {
    let s = ollama_support::start(korean, detect_and_dlp, |_| {}).await;
    // Blocked request in Ollama's error shape.
    let (status, text) = s
        .send("/api/generate", json!({"model":"m","prompt":"BADWORD"}))
        .await;
    assert_eq!(status, 403, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["error"], KO_BLOCKED);

    // Blocked mid-stream: the error line the client sees.
    s.mock.set_pieces(&["Fine. TOP", "SECRET and more"]);
    let (status, text) = s
        .send(
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}]}),
        )
        .await;
    assert_eq!(status, 200);
    let lines = ollama_support::ndjson(&text);
    assert_eq!(lines.last().unwrap()["error"], KO_RESPONSE_BLOCKED);
    assert!(!text.contains("TOPSECRET"));

    // Blocked non-streamed answer.
    s.mock.set_pieces(&["TOPSECRET"]);
    let (_, text) = s
        .send(
            "/api/chat",
            json!({"model":"m","stream":false,"messages":[{"role":"user","content":"hi"}]}),
        )
        .await;
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["message"]["content"], KO_RESPONSE_BLOCKED);
    assert_eq!(v["done_reason"], "content_filter");
}

#[tokio::test]
async fn korean_notices_on_the_responses_api() {
    let h = responses_common::start("", korean, |r| {
        r.with_detector(Arc::new(DummyDetector))
            .with_response_inspector(Arc::new(NeedleFactory {
                needle: "CANARY-7f3a9",
                redact: None,
            }))
    })
    .await;
    let (status, v) = h
        .create(json!({"model":"m","input":"please BADWORD"}))
        .await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"]["message"], KO_BLOCKED);
    assert_eq!(v["error"]["code"], "request_blocked");

    h.up.set_output(
        json!([{"type":"message","id":"m1","role":"assistant","status":"completed",
        "content":[{"type":"output_text","text":"leak CANARY-7f3a9 now"}]}]),
    );
    let (status, v) = h.create(json!({"model":"m","input":"hi"})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "incomplete");
    assert_eq!(v["incomplete_details"]["reason"], "content_filter");
    let text: String = v["output"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["type"] == "message")
        .flat_map(|i| i["content"].as_array().unwrap().clone())
        .filter_map(|p| p["text"].as_str().map(str::to_string))
        .collect();
    assert_eq!(text, KO_RESPONSE_BLOCKED);
    assert!(!v.to_string().contains("CANARY-7f3a9"));
}
