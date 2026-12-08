//! `auth.required: false`: anonymous traffic is the normal traffic and
//! meets the authenticated per-IP ceilings (`per_ip_authenticated_rpm`,
//! `max_inflight_per_client_authenticated`); failed credentials stay on
//! the strict limits.

use crate::common;

use std::time::Duration;

use common::{chat_body, start};
use tokio::io::AsyncWriteExt;

fn auth_off(rate: &'static str, http: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        y.replace("auth:\n  keys:", "auth:\n  required: false\n  keys:")
            .replace("rate_limit: { per_key_rpm: 1000, per_ip_rpm: 1000 }", rate)
            .replace(
                "inbound:\n  detector_timeout_ms: 300\n",
                &format!("inbound:\n  detector_timeout_ms: 300\n{http}"),
            )
    }
}

async fn anonymous_chat(s: &common::Shield) -> u16 {
    s.client
        .post(format!("{}/v1/chat/completions", s.url))
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn anonymous_requests_meet_the_authenticated_per_ip_ceiling() {
    let s = start(
        auth_off(
            "rate_limit: { per_key_rpm: 1000, per_ip_rpm: 2, per_ip_authenticated_rpm: 50 }",
            "",
        ),
        |r| r,
    )
    .await;
    for i in 0..10 {
        assert_eq!(anonymous_chat(&s).await, 200, "request {i}");
    }
    // Failed credentials are charged to the strict per-IP bucket.
    let bad = |s: &common::Shield| {
        s.client
            .post(format!("{}/v1/chat/completions", s.url))
            .bearer_auth("wrong-key")
            .json(&chat_body("hi", false))
            .send()
    };
    assert_eq!(bad(&s).await.unwrap().status(), 401);
    assert_eq!(bad(&s).await.unwrap().status(), 401);
    assert_eq!(bad(&s).await.unwrap().status(), 429);
    // Anonymous traffic is unaffected (its own ceiling).
    assert_eq!(anonymous_chat(&s).await, 200);
}

/// With authentication required, anonymous requests keep the strict limit
/// (they fail authentication anyway).
#[tokio::test]
async fn required_auth_keeps_the_strict_per_ip_limit() {
    let s = start(
        |y| {
            y.replace(
                "rate_limit: { per_key_rpm: 1000, per_ip_rpm: 1000 }",
                "rate_limit: { per_key_rpm: 1000, per_ip_rpm: 2, per_ip_authenticated_rpm: 50 }",
            )
        },
        |r| r,
    )
    .await;
    assert_eq!(anonymous_chat(&s).await, 401);
    assert_eq!(anonymous_chat(&s).await, 401);
    assert_eq!(anonymous_chat(&s).await, 429);
}

/// In-flight slots: anonymous requests use the authenticated cap.
#[tokio::test]
async fn anonymous_requests_meet_the_authenticated_inflight_cap() {
    let s = start(
        auth_off(
            "rate_limit: { per_key_rpm: 1000, per_ip_rpm: 1000 }",
            "  http: { max_inflight_per_client: 1, max_inflight_per_client_authenticated: 4, min_body_rate_bps: 0 }\n",
        ),
        |r| r,
    )
    .await;
    let addr = s.url.trim_start_matches("http://").to_string();
    // Three uploads in progress hold three slots.
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
        c.write_all(
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\n\
                 content-length: 1000\r\n\r\n{{"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        held.push(c);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // A fourth fits under the authenticated cap (4), not under 1.
    assert_eq!(anonymous_chat(&s).await, 200);
    let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
    c.write_all(
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\n\
             content-length: 1000\r\n\r\n{{"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    held.push(c);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(anonymous_chat(&s).await, 429, "cap of 4 reached");
    drop(held);
}
