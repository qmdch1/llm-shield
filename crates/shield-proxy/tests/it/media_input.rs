//! Image / audio input on `/v1/chat/completions` (`inbound.media`) and the
//! request-body memory budget (`inbound.max_buffered_request_mb`).

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use common::{start, DummyDetector, CLIENT_KEY};
use serde_json::{json, Value};
use shield_core::{EventKind, Severity};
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

#[tokio::test]
async fn data_uri_images_pass_with_an_info_event() {
    let s = start(|y| y, |r| r).await;
    let body = image_body(
        "what is this?",
        &format!("data:image/png;base64,{}", png(32)),
    );
    let (status, text) = status_text(s.chat(body.clone()).await).await;
    assert_eq!(status, 200, "{text}");
    // Forwarded unchanged (no re-serialization of the image).
    assert_eq!(s.mock.last().2["messages"], body["messages"]);
    let ev = s
        .events_where(|e| e.findings.iter().any(|f| f.rule_id == "unscanned_media"))
        .await;
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].kind, EventKind::InboundAlert);
    assert_eq!(ev[0].severity, Severity::Info);
    assert!(ev[0].block.is_none());

    // Audio input.
    let wav = base64::engine::general_purpose::STANDARD.encode(b"RIFF\x24\0\0\0WAVEfmt \x10\0\0\0");
    let body = json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"input_audio","input_audio":{"data":wav,"format":"wav"}}]}]});
    let (status, text) = status_text(s.chat(body).await).await;
    assert_eq!(status, 200, "{text}");
}

#[tokio::test]
async fn text_next_to_an_image_is_still_inspected() {
    let s = start(|y| y, |r| r.with_detector(Arc::new(DummyDetector))).await;
    let body = image_body("x BADWORD", &format!("data:image/png;base64,{}", png(8)));
    let (status, _) = status_text(s.chat(body).await).await;
    assert_eq!(status, 403);
    assert_eq!(s.mock.hits(), 0);
}

/// Remote URLs are refused (the model server would fetch them) unless the
/// host is allowlisted, https only.
#[tokio::test]
async fn remote_image_urls_need_an_allowlisted_https_host() {
    let s = start(|y| y, |r| r).await;
    for url in [
        "https://img.example.com/cat.png",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:8080/admin",
    ] {
        let (status, text) = status_text(s.chat(image_body("hi", url)).await).await;
        assert_eq!(status, 400, "{url}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["error"]["code"], "media_url_not_allowed");
        assert!(text.contains("inbound.media.allowed_url_hosts"), "{text}");
    }
    assert_eq!(s.mock.hits(), 0);

    let s = start(
        inbound("  media: { allowed_url_hosts: [img.example.com] }\n"),
        |r| r.with_detector(Arc::new(DummyDetector)),
    )
    .await;
    let (status, _) = status_text(
        s.chat(image_body("hi", "https://img.example.com/cat.png"))
            .await,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = status_text(
        s.chat(image_body("hi", "http://img.example.com/cat.png"))
            .await,
    )
    .await;
    assert_eq!(status, 400, "https only");
    // The URL text is inspected with the message.
    let (status, _) = status_text(
        s.chat(image_body("hi", "https://img.example.com/BADWORD.png"))
            .await,
    )
    .await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn caps_and_invalid_data_are_refused_with_the_key_named() {
    let s = start(
        inbound("  max_body_kb: 16\n  media: { max_items: 2, max_item_kb: 4, max_body_kb: 64 }\n"),
        |r| r,
    )
    .await;
    let small = format!("data:image/png;base64,{}", png(16));
    // Oversized item: 413 naming the key.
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
    // images plus 20 KiB of text > 16 KiB text limit)...
    let mid = format!("data:image/png;base64,{}", png(3 * 1024));
    let body = json!({"model":"m","messages":[{"role":"user","content":[
        {"type":"text","text":"y".repeat(20 * 1024)},
        {"type":"image_url","image_url":{"url":mid}},
        {"type":"image_url","image_url":{"url":mid}}]}]});
    let (status, text) = status_text(s.chat(body).await).await;
    assert_eq!(status, 200, "{text}");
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
    // Declared type must match the data; base64 must be valid.
    for url in [
        "data:image/jpeg;base64,iVBORw0KGgoAAAANSUhEUg==",
        "data:image/png;base64,not base64!",
        "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
        "data:text/html,<script>",
    ] {
        let (status, text) = status_text(s.chat(image_body("hi", url)).await).await;
        assert_eq!(status, 400, "{url}: {text}");
        assert!(text.contains("invalid_media"), "{text}");
    }
    assert_eq!(s.mock.hits(), 1);
}

/// `inbound.media.max_items: 0` restores the v0.1.0 refusal.
#[tokio::test]
async fn media_can_be_turned_off() {
    let s = start(inbound("  media: { max_items: 0 }\n"), |r| r).await;
    let body = image_body("hi", &format!("data:image/png;base64,{}", png(8)));
    let (status, text) = status_text(s.chat(body).await).await;
    assert_eq!(status, 400);
    assert!(text.contains("unsupported_content"), "{text}");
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
    // A slow upload holding 900 KiB of the 1 MiB budget.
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
    tokio::time::sleep(Duration::from_millis(200)).await;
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
