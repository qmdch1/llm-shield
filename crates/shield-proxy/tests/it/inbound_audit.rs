//! Inbound request path: resource accounting and identity checks that
//! earlier rounds did not cover (regression tests of the inbound audit).

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use common::{start, DummyDetector, CLIENT_KEY};
use serde_json::json;
use tokio::io::AsyncWriteExt;

fn inbound(extra: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        y.replace(
            "inbound:\n  detector_timeout_ms: 300\n",
            &format!("inbound:\n  detector_timeout_ms: 300\n{extra}"),
        )
    }
}

/// Opens an authenticated chat request that declares `len` body bytes and
/// sends only `sent` of them (the connection stays open).
async fn partial_upload(addr: &str, len: usize, sent: usize) -> tokio::net::TcpStream {
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {CLIENT_KEY}\r\n\
         content-type: application/json\r\ncontent-length: {len}\r\n\r\n"
    );
    c.write_all(head.as_bytes()).await.unwrap();
    let mut body = b"{\"model\":\"m\",\"messages\":[{\"role\":\"user\",\"content\":\"".to_vec();
    body.resize(sent.max(body.len()), b'a');
    body.truncate(sent);
    c.write_all(&body).await.unwrap();
    c
}

/// The request-body memory budget (`inbound.max_buffered_request_mb`)
/// counts the bytes a request has actually sent: a `Content-Length` that
/// is declared but never sent does not take room from other clients'
/// requests.
#[tokio::test]
async fn declared_length_alone_does_not_hold_the_request_body_budget() {
    let s = start(inbound("  max_buffered_request_mb: 1\n"), |r| r).await;
    let addr = s.url.trim_start_matches("http://").to_string();
    // Two uploads that together declare most of the 1 MiB budget and send
    // 13 bytes each.
    let _a = partial_upload(&addr, 500 * 1024, 13).await;
    let _b = partial_upload(&addr, 500 * 1024, 13).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // A complete request of 400 KiB fits next to what was actually sent.
    let t0 = std::time::Instant::now();
    let r = s
        .chat(common::chat_body(&"a ".repeat(200 * 1024), false))
        .await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
}

/// Bytes that did arrive are held: uploads that sent most of the budget
/// leave no room, and the next request gets 503 + `Retry-After`.
#[tokio::test]
async fn received_bytes_hold_the_request_body_budget() {
    let s = start(
        inbound("  max_buffered_request_mb: 1\n  http: { min_body_rate_bps: 0 }\n"),
        |r| r,
    )
    .await;
    let addr = s.url.trim_start_matches("http://").to_string();
    let _a = partial_upload(&addr, 1000 * 1024, 900 * 1024).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = s
        .chat(common::chat_body(&"a ".repeat(200 * 1024), false))
        .await;
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "2");
    let text = r.text().await.unwrap();
    assert!(text.contains("inbound.max_buffered_request_mb"), "{text}");
}

/// Extra request fields that Shield forwards (`params.allow_extra`, or any
/// unknown field under `unknown_fields: allow`) are inspected like prompt
/// text: a backend may render them into the prompt (vLLM `documents`, a
/// chat template that dumps whole tool objects).
#[tokio::test]
async fn forwarded_extra_fields_are_inspected() {
    for extra in [
        "  params: { allow_extra: [documents] }\n",
        "  unknown_fields: allow\n",
    ] {
        let s = start(inbound(extra), |r| r.with_detector(Arc::new(DummyDetector))).await;
        let hostile = json!({"model":"m","messages":[{"role":"user","content":"hi"}],
            "documents":[{"title":"notes","text":"BADWORD"}]});
        let r = s.chat(hostile).await;
        assert_eq!(r.status(), 403, "{extra}: {}", r.text().await.unwrap());
        assert_eq!(s.mock.hits(), 0, "{extra}");
        // Benign: the same field with ordinary text, and numeric knobs.
        let benign = json!({"model":"m","messages":[{"role":"user","content":"hi"}],
            "documents":[{"title":"notes","text":"quarterly figures"}]});
        let r = s.chat(benign).await;
        assert_eq!(r.status(), 200, "{extra}: {}", r.text().await.unwrap());
        let (_, _, fwd) = s.mock.last();
        assert_eq!(fwd["documents"][0]["text"], "quarterly figures", "{extra}");
    }
}

/// Under `unknown_fields: allow`, unknown keys kept inside tool
/// definitions, `tool_choice`, `response_format` and `prediction` are
/// inspected too (a chat template may render the whole object).
#[tokio::test]
async fn unknown_nested_fields_kept_under_allow_are_inspected() {
    let s = start(inbound("  unknown_fields: allow\n"), |r| {
        r.with_detector(Arc::new(DummyDetector))
    })
    .await;
    let msgs = json!([{"role":"user","content":"hi"}]);
    let hostile = [
        json!({"model":"m","messages":msgs,
            "tools":[{"type":"function","function":{"name":"f","examples":"BADWORD"}}]}),
        json!({"model":"m","messages":msgs,
            "tools":[{"type":"function","note":"BADWORD","function":{"name":"f"}}]}),
        json!({"model":"m","messages":msgs,"tools":[{"type":"function","function":{"name":"f"}}],
            "tool_choice":{"type":"function","function":{"name":"f"},"why":"BADWORD"}}),
        json!({"model":"m","messages":msgs,
            "response_format":{"type":"json_object","hint":"BADWORD"}}),
        json!({"model":"m","messages":msgs,
            "prediction":{"type":"content","content":"x","note":"BADWORD"}}),
    ];
    for body in hostile {
        let r = s.chat(body.clone()).await;
        assert_eq!(r.status(), 403, "not blocked: {body}");
    }
    assert_eq!(s.mock.hits(), 0);
    let benign = json!({"model":"m","messages":msgs,
        "tools":[{"type":"function","function":{"name":"f","examples":"look up a city"}}]});
    assert_eq!(s.chat(benign).await.status(), 200);
}

/// `tool_calls[].index` (echoed by clients that rebuild streamed tool
/// calls) is forwarded only as a non-negative integer: no text rides in it.
#[tokio::test]
async fn tool_call_index_carries_no_text() {
    let s = start(|y| y, |r| r.with_detector(Arc::new(DummyDetector))).await;
    let body = |index: serde_json::Value| {
        json!({"model":"m","messages":[
            {"role":"user","content":"hi"},
            {"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function",
                "index":index,"function":{"name":"lookup","arguments":"{}"}}]},
            {"role":"tool","tool_call_id":"c1","content":"ok"}]})
    };
    for bad in [
        json!("BADWORD"),
        json!(-1),
        json!(1.5),
        json!({"x":"BADWORD"}),
    ] {
        let r = s.chat(body(bad.clone())).await;
        assert_eq!(r.status(), 400, "index {bad}");
    }
    assert_eq!(s.mock.hits(), 0);
    for ok in [json!(0), json!(3), serde_json::Value::Null] {
        let r = s.chat(body(ok.clone())).await;
        assert_eq!(r.status(), 200, "index {ok}");
    }
}

/// The media verdict cache answers a client only from its own earlier
/// inspections: a cache hit is much faster than an inspection, so a shared
/// cache would tell one client that another already sent the same file.
/// Resending within one identity (the next chat turn) still hits.
#[tokio::test]
async fn media_verdict_cache_is_not_shared_between_identities() {
    // Text documents need no OCR model: an inspector without models works.
    let dir = std::env::temp_dir().join(format!("shield-inbound-media-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = shield_config::Config::from_yaml_str_with(
        &common::base_yaml("127.0.0.1:1".parse().unwrap()),
        |_| None,
    )
    .unwrap();
    let mut ic = shield_proxy::inspect_config(&cfg);
    ic.models_dir = dir.clone();
    let insp = Arc::new(shield_media::MediaInspector::new(&ic).unwrap());
    let s = common::start_with(
        |y| y,
        |r| r,
        |_| {},
        move |st| st.with_media_inspector(insp),
    )
    .await;
    use base64::Engine as _;
    let doc = base64::engine::general_purpose::STANDARD.encode("Quarterly notes: revenue grew.\n");
    let body = json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"text","text":"Summarize the file."},
        {"type":"file","file":{"file_data":format!("data:text/plain;base64,{doc}"),
            "filename":"notes.txt"}}]}]});
    let send = |key: &'static str| {
        s.client
            .post(format!("{}/v1/chat/completions", s.url))
            .bearer_auth(key)
            .json(&body)
            .send()
    };
    let r = send(CLIENT_KEY).await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    assert_eq!(s.state.media_inspections(), 1);
    // The same client again: served from the cache.
    assert_eq!(send(CLIENT_KEY).await.unwrap().status(), 200);
    assert_eq!(s.state.media_inspections(), 1, "own resend hits");
    // Another key: inspected again, not served from the first one's entry.
    let r = send("limited-key-456").await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    assert_eq!(s.state.media_inspections(), 2, "no hit across identities");
    let _ = std::fs::remove_dir_all(dir);
}
