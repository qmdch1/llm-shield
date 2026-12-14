//! Media input on `/v1/chat/completions` (`inbound.media`) without the
//! inspection models: validation, caps, refusals (fail-closed), and the
//! request-body memory budget (`inbound.max_buffered_request_mb`). The
//! inspection itself is tested in `media_inspect.rs` (needs the models).

use crate::common;

use std::time::Duration;

use base64::Engine as _;
use common::{start, CLIENT_KEY};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn inbound(extra: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        y.replace(
            "inbound:\n  detector_timeout_ms: 300\n",
            &format!("inbound:\n  detector_timeout_ms: 300\n{extra}"),
        )
    }
}

fn png(extra: usize) -> String {
    base64::engine::general_purpose::STANDARD
        .encode([&b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"[..], &vec![0u8; extra]].concat())
}

fn image_body(text: &str, url: &str) -> Value {
    json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"text","text":text},
        {"type":"image_url","image_url":{"url":url,"detail":"low"}}]}]})
}

async fn status_text(r: reqwest::Response) -> (u16, String) {
    let s = r.status().as_u16();
    (s, r.text().await.unwrap())
}

/// Without a loaded inspector (models missing, or not started) every media
/// item is refused with 503 `media_inspection_unavailable` naming the fix;
/// text requests are unaffected; nothing reaches the upstream.
#[tokio::test]
async fn media_are_refused_while_inspection_is_unavailable() {
    let s = start(|y| y, |r| r).await;
    let wav = base64::engine::general_purpose::STANDARD.encode(b"RIFF\x24\0\0\0WAVEfmt \x10\0\0\0");
    for body in [
        image_body(
            "what is this?",
            &format!("data:image/png;base64,{}", png(32)),
        ),
        json!({"model":"m","messages":[{"role":"user","content":[
            {"type":"input_audio","input_audio":{"data":wav,"format":"wav"}}]}]}),
        json!({"model":"m","messages":[{"role":"user","content":[
            {"type":"file","file":{"file_data":"data:application/pdf;base64,JVBERi0xLjQK","filename":"a.pdf"}}]}]}),
    ] {
        let r = s.chat(body).await;
        assert_eq!(r.status(), 503);
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["error"]["code"], "media_inspection_unavailable", "{v}");
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(msg.contains("shield models fetch"), "{msg}");
    }
    assert_eq!(s.mock.hits(), 0);
    let ev = s
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.rule_id == "media_inspection_unavailable")
        })
        .await;
    assert!(!ev.is_empty());
    assert!(ev[0].block.is_none(), "never a strike");
    // Text-only requests are served normally.
    let (status, text) = status_text(s.chat(common::chat_body("hello", false)).await).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(s.mock.hits(), 1);
}

/// Models missing at startup: the inspector still loads (text-based
/// documents need no model), `start_media_inspection` reports the
/// degraded kinds with the fix (`shield models fetch --dir ...`), images
/// are refused and a text file is inspected and forwarded.
#[tokio::test]
async fn missing_models_degrade_the_load_with_the_fetch_command() {
    let dir = std::env::temp_dir().join(format!("shield-no-models-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let models = dir.display().to_string();
    let s = start(
        move |y| {
            y.replace(
                "inbound:\n  detector_timeout_ms: 300\n",
                &format!(
                    "inbound:\n  detector_timeout_ms: 300\n  media: {{ inspect: {{ models_dir: {models:?} }} }}\n"
                ),
            )
        },
        |r| r,
    )
    .await;
    assert_eq!(s.state.media_inspect_config().models_dir, dir);
    let ready = s.state.start_media_inspection().await.expect("loads");
    let why = ready.degraded().expect("degraded");
    assert!(
        why.contains("shield models fetch") && why.contains(&dir.display().to_string()),
        "{why}"
    );
    assert!(
        why.starts_with("image: missing OCR models, document: ok (scanned pages: refused"),
        "{why}"
    );
    assert!(why.contains("images, image-only (scanned) document pages, audio are refused"));
    assert!(s.state.media_inspection_available());
    let body = image_body("hi", &format!("data:image/png;base64,{}", png(8)));
    let (status, text) = status_text(s.chat(body).await).await;
    assert_eq!(status, 503, "{text}");
    assert!(text.contains("media_inspection_unavailable"), "{text}");
    assert!(text.contains("cannot inspect images"), "{text}");
    let file = serde_json::json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"file","file":{"file_data":"data:text/plain;base64,TWVldGluZyBhdCB0aHJlZS4K",
         "filename":"notes.txt"}}]}]});
    let (status, text) = status_text(s.chat(file).await).await;
    assert_eq!(status, 200, "{text}");
    assert!(
        s.mock.last().2["messages"][0]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Meeting at three."),
        "forwarded as text"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Remote URLs are always refused: Shield does not fetch them and the model
/// server must not fetch what Shield did not inspect. The old host
/// allowlist is ignored.
#[tokio::test]
async fn remote_image_urls_are_always_refused() {
    let s = start(
        inbound("  media: { allowed_url_hosts: [img.example.com] }\n"),
        |r| r,
    )
    .await;
    for url in [
        "https://img.example.com/cat.png",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:8080/admin",
    ] {
        let (status, text) = status_text(s.chat(image_body("hi", url)).await).await;
        assert_eq!(status, 400, "{url}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["error"]["code"], "media_url_not_allowed");
        assert!(text.contains("data: URI"), "{text}");
    }
    assert_eq!(s.mock.hits(), 0);
}

/// `file_id` references cannot be inspected: refused.
#[tokio::test]
async fn file_references_are_refused() {
    let s = start(|y| y, |r| r).await;
    let body = json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"text","text":"summarise"},
        {"type":"file","file":{"file_id":"file-abc"}}]}]});
    let (status, text) = status_text(s.chat(body).await).await;
    assert_eq!(status, 400, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["error"]["code"], "unsupported_content");
    assert!(text.contains("file_data"), "{text}");
    assert_eq!(s.mock.hits(), 0);
}

#[tokio::test]
async fn caps_and_invalid_data_are_refused_with_the_key_named() {
    let s = start(
        inbound("  max_body_kb: 16\n  media: { max_items: 2, max_item_kb: 4, max_body_kb: 64 }\n"),
        |r| r,
    )
    .await;
    let small = format!("data:image/png;base64,{}", png(16));
    // Oversized item: 413 naming the key (before anything is decoded).
    let big = format!("data:image/png;base64,{}", png(8 * 1024));
    let (status, text) = status_text(s.chat(image_body("hi", &big)).await).await;
    assert_eq!(status, 413, "{text}");
    assert!(text.contains("inbound.media.max_item_kb"), "{text}");
    // Too many items.
    let body = json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"image_url","image_url":{"url":small}},
        {"type":"image_url","image_url":{"url":small}},
        {"type":"image_url","image_url":{"url":small}}]}]});
    let (status, text) = status_text(s.chat(body).await).await;
    assert_eq!(status, 400);
    assert!(text.contains("inbound.media.max_items"), "{text}");
    // A body with media may use the media body limit (here 2 x 3 KiB of
    // images plus 20 KiB of text > 16 KiB text limit): it gets as far as
    // the inspection (unavailable here: 503, not 413)...
    let mid = format!("data:image/png;base64,{}", png(3 * 1024));
    let body = json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"text","text":"y".repeat(20 * 1024)},
        {"type":"image_url","image_url":{"url":mid}},
        {"type":"image_url","image_url":{"url":mid}}]}]});
    let (status, text) = status_text(s.chat(body).await).await;
    assert_eq!(status, 503, "{text}");
    assert!(text.contains("media_inspection_unavailable"), "{text}");
    // ... but not beyond it,
    let body = json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"text","text":"y".repeat(80 * 1024)},
        {"type":"image_url","image_url":{"url":small}}]}]});
    let (status, text) = status_text(s.chat(body).await).await;
    assert_eq!(status, 413);
    assert!(text.contains("inbound.media.max_body_kb"), "{text}");
    // and a text-only body keeps inbound.max_body_kb.
    let (status, text) = status_text(
        s.chat(common::chat_body(&"z".repeat(20 * 1024), false))
            .await,
    )
    .await;
    assert_eq!(status, 413);
    assert!(text.contains("16 KiB (inbound.max_body_kb)"), "{text}");
    // Only base64 data: URIs of an image type are image_url values.
    for url in [
        "data:image/png;base64,not base64!",
        "data:text/plain;base64,aGk=",
        "data:text/html,<script>",
    ] {
        let (status, text) = status_text(s.chat(image_body("hi", url)).await).await;
        assert_eq!(status, 400, "{url}: {text}");
        assert!(text.contains("invalid_media"), "{text}");
    }
    assert_eq!(s.mock.hits(), 0);
}

/// `inbound.media.max_items: 0` restores the v0.1.0 refusal.
#[tokio::test]
async fn media_can_be_turned_off() {
    let s = start(inbound("  media: { max_items: 0 }\n"), |r| r).await;
    let body = image_body("hi", &format!("data:image/png;base64,{}", png(8)));
    let (status, text) = status_text(s.chat(body).await).await;
    assert_eq!(status, 400);
    assert!(text.contains("unsupported_content"), "{text}");
    let why = s.state.start_media_inspection().await.unwrap_err();
    assert!(why.contains("max_items is 0"), "{why}");
}

/// Request bodies held at once share `inbound.max_buffered_request_mb`: a
/// request that finds no room waits briefly, then gets 503 + Retry-After;
/// a body larger than the whole budget gets 413.
#[tokio::test]
async fn request_body_budget_answers_503_when_exhausted() {
    let s = start(
        inbound("  max_buffered_request_mb: 1\n  http: { min_body_rate_bps: 0 }\n"),
        |r| r,
    )
    .await;
    let addr = s.url.trim_start_matches("http://").to_string();
    // A slow upload holding about 900 KiB of the 1 MiB budget: the budget
    // counts the bytes that arrived, so it sends all but the last 100.
    let len = 900 * 1024;
    let mut slow = tokio::net::TcpStream::connect(&addr).await.unwrap();
    slow.write_all(
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {CLIENT_KEY}\r\n\
             content-type: application/json\r\ncontent-length: {len}\r\n\r\n{{\"model\":\"m\","
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    slow.write_all(&vec![b' '; len - 113]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let body = common::chat_body(&"a".repeat(len - 100), false);
    let r = s.chat(body).await;
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "2");
    let v: Value = r.json().await.unwrap();
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("inbound.max_buffered_request_mb"));
    // Room again once the slow upload is gone (400 KiB stays under
    // `max_input_tokens`).
    drop(slow);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let r = s
        .chat(common::chat_body(&"a ".repeat(200 * 1024), false))
        .await;
    assert_eq!(r.status(), 200);
    // Larger than the whole budget: 413 before the body is read (only the
    // headers are sent; the answer comes at once).
    let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
    c.write_all(
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {CLIENT_KEY}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n",
            1100 * 1024
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let head = String::from_utf8_lossy(&buf[..n]);
    assert!(head.starts_with("HTTP/1.1 413"), "{head}");
    assert!(head.contains("inbound.max_buffered_request_mb"), "{head}");
}
