//! Inbound request path: resource accounting and identity checks that
//! earlier rounds did not cover (regression tests of the inbound audit).

use crate::common;

use std::time::Duration;

use common::{start, CLIENT_KEY};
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
