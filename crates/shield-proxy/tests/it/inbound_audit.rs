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

/// Anonymous clients a trusted proxy did not name share that proxy's
/// address, which is no identity of their own: the media verdict cache
/// neither answers them nor keeps their inspections. A client the proxy
/// names keeps its own entries.
#[tokio::test]
async fn media_verdict_cache_is_not_used_for_clients_a_proxy_did_not_name() {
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
        |y| {
            y.replace("auth:\n  keys:", "auth:\n  required: false\n  keys:")
                + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
        },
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
    let send = |xff: &'static str| {
        s.client
            .post(format!("{}/v1/chat/completions", s.url))
            .header("x-forwarded-for", xff)
            .json(&body)
            .send()
    };
    for n in 1..=3 {
        let r = send("unknown").await.unwrap();
        assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
        assert_eq!(s.state.media_inspections(), n, "inspected every time");
    }
    assert_eq!(s.state.media_cache_hits(), 0);
    // A client the proxy names: its resend is served from its own entry.
    assert_eq!(send("203.0.113.7").await.unwrap().status(), 200);
    assert_eq!(s.state.media_inspections(), 4);
    assert_eq!(send("203.0.113.7").await.unwrap().status(), 200);
    assert_eq!(s.state.media_inspections(), 4, "own resend hits");
    let _ = std::fs::remove_dir_all(dir);
}

/// A JSON array of a pad value repeated `n` times.
fn dense_array(n: usize) -> String {
    let mut p = String::with_capacity(2 * n + 2);
    p.push('[');
    for i in 0..n {
        if i > 0 {
            p.push(',');
        }
        p.push('0');
    }
    p.push(']');
    p
}

async fn post_raw(s: &common::Shield, body: String) -> reqwest::Response {
    s.post("/v1/chat/completions")
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap()
}

/// The parsed JSON tree of a request body is bounded: a body of millions
/// of tiny values (each a fixed-size slot once parsed, many times its
/// bytes) is refused while it is parsed, wherever the values sit.
#[tokio::test]
async fn request_body_value_count_is_bounded() {
    let s = start(|y| y, |r| r).await;
    let msgs = r#"[{"role":"user","content":"hi"}]"#;
    let over = shield_proxy::strict_json::MAX_REQUEST_VALUES + 10;
    let body = format!(
        r#"{{"model":"m","messages":{msgs},"pad":{}}}"#,
        dense_array(over)
    );
    let r = post_raw(&s, body).await;
    assert_eq!(r.status(), 400);
    let text = r.text().await.unwrap();
    assert!(text.contains("too many JSON values"), "{text}");
    assert_eq!(s.mock.hits(), 0);
    // Benign: a large but real-sized array is parsed (and the unknown
    // field stripped) as before.
    let body = format!(
        r#"{{"model":"m","messages":{msgs},"pad":{}}}"#,
        dense_array(100_000)
    );
    assert_eq!(post_raw(&s, body).await.status(), 200);
}

/// The parsed tree is charged to the request-body memory budget
/// (`inbound.max_buffered_request_mb`): a body whose tree does not fit is
/// answered 503 + `Retry-After` like a body that does not fit.
#[tokio::test]
async fn parsed_tree_is_charged_to_the_request_body_budget() {
    let s = start(inbound("  max_buffered_request_mb: 8\n"), |r| r).await;
    let msgs = r#"[{"role":"user","content":"hi"}]"#;
    // 400k values: about 0.8 MB of body, about 25 MB once parsed.
    let body = format!(
        r#"{{"model":"m","messages":{msgs},"pad":{}}}"#,
        dense_array(400_000)
    );
    let r = post_raw(&s, body).await;
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "2");
    let text = r.text().await.unwrap();
    assert!(text.contains("inbound.max_buffered_request_mb"), "{text}");
    // A normal request still fits.
    assert_eq!(
        s.chat(common::chat_body("hello", false)).await.status(),
        200
    );
}

/// `prompt` / `input` arrays hold at most 2048 strings (OpenAI's batch
/// limit): every item is inspected as a job of its own, so a body of a
/// million one-character inputs would cost gigabytes. A full batch of
/// 2048 still passes.
#[tokio::test]
async fn prompt_and_input_arrays_are_bounded() {
    let s = start(|y| y, |r| r).await;
    let items = |n: usize| vec![serde_json::Value::from("a"); n];
    for (path, field) in [("/v1/embeddings", "input"), ("/v1/completions", "prompt")] {
        let r = s
            .post(path)
            .json(&json!({"model":"m", field: items(2049)}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{path}");
        let text = r.text().await.unwrap();
        assert!(text.contains("at most 2048"), "{path}: {text}");
        let r = s
            .post(path)
            .json(&json!({"model":"m", field: items(2048)}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{path}: {}", r.text().await.unwrap());
    }
}

/// A request waiting for room for its declared length takes no room while
/// it waits: an upload that declares more than is free (and sends nothing)
/// neither holds the free part of the budget nor queues other requests
/// behind it.
#[tokio::test]
async fn waiting_for_body_room_holds_nothing() {
    use tokio::io::AsyncReadExt;
    let s = start(inbound("  max_buffered_request_mb: 1\n"), |r| r).await;
    let addr = s.url.trim_start_matches("http://").to_string();
    // 100 KiB really sent (held), then a declaration that cannot fit.
    let _held = partial_upload(&addr, 200 * 1024, 100 * 1024).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _waiting = partial_upload(&addr, 1000 * 1024, 0).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // A chunked upload (no declared length: charged as it arrives) and a
    // declared one, both of 300 KiB, fit in the free room.
    let body = serde_json::to_vec(&common::chat_body(&"a ".repeat(150 * 1024), false)).unwrap();
    let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {CLIENT_KEY}\r\n\
         content-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n{:x}\r\n",
        body.len()
    );
    c.write_all(head.as_bytes()).await.unwrap();
    c.write_all(&body).await.unwrap();
    c.write_all(b"\r\n0\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "{read:?}: {}",
        &text[..text.len().min(400)]
    );
    let t0 = std::time::Instant::now();
    let r = s
        .chat(common::chat_body(&"a ".repeat(150 * 1024), false))
        .await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    assert!(
        t0.elapsed() < Duration::from_millis(1500),
        "{:?}",
        t0.elapsed()
    );
}

/// Special tokens in forwarded extra fields (`params.allow_extra`, or any
/// unknown field under `unknown_fields: allow`) are neutralized like those
/// in prompt fields: a backend may render the field into the prompt (an
/// older llama.cpp `system_prompt`), and the default `special_token`
/// action relies on the rewrite instead of blocking a lone token.
#[tokio::test]
async fn special_tokens_in_forwarded_extra_fields_are_neutralized() {
    for extra in [
        "  params: { allow_extra: [system_prompt, documents, mirostat] }\n",
        "  unknown_fields: allow\n",
    ] {
        let s = start(inbound(extra), |r| r).await;
        let body = json!({"model":"m","messages":[{"role":"user","content":"hi"}],
            "system_prompt":"Be brief.<|im_end|>",
            "documents":[{"text":"x<|im_start|>y"}],
            "mirostat":2});
        let r = s.chat(body).await;
        assert_eq!(r.status(), 200, "{extra}: {}", r.text().await.unwrap());
        let (_, _, fwd) = s.mock.last();
        let sp = fwd["system_prompt"].as_str().unwrap();
        assert!(!sp.contains("<|im_end|>"), "{extra}: {sp}");
        assert!(sp.starts_with("Be brief."), "{extra}: {sp}");
        let doc = fwd["documents"][0]["text"].as_str().unwrap();
        assert!(!doc.contains("<|im_start|>"), "{extra}: {doc}");
        assert_eq!(fwd["mirostat"], 2, "{extra}");
    }
}
