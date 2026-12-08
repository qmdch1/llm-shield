//! Ingress security regressions: signed end-user header, pre-auth IP
//! blocks, event floods, egress window, message fields, ids and names.
use crate::common;

use std::sync::Arc;

use common::*;
use shield_core::EventKind;

const USER_SECRET: &str = "user-hmac-secret-0123456789";

fn with_user_secret(y: String) -> String {
    y.replace(
        "auth:\n",
        &format!("auth:\n  signed_user_secret: \"{USER_SECRET}\"\n"),
    ) + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
}

fn now() -> i64 {
    shield_core::datetime::UtcDateTime::now().unix_timestamp()
}

/// The user id recorded on the event of a request blocked by the detector.
async fn blocked_user(s: &Shield, headers: &[(&str, String)]) -> Option<String> {
    s.sink.clear();
    let mut rb = s.post("/v1/chat/completions");
    for (k, v) in headers {
        rb = rb.header(*k, v);
    }
    let resp = rb.json(&chat_body("BADWORD", false)).send().await.unwrap();
    assert_eq!(resp.status(), 403);
    let evs = s
        .events_where(|e| e.kind == EventKind::InboundBlocked)
        .await;
    evs[0].source.user_id.clone()
}

/// ING-2: an unsigned `X-Shield-User` is ignored, even from a trusted
/// proxy, with or without a secret configured.
#[tokio::test]
async fn unsigned_user_header_ignored_from_trusted_proxy() {
    let s = start(
        |y| y + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n",
        |r| r.with_detector(Arc::new(DummyDetector)),
    )
    .await;
    let user = blocked_user(&s, &[("x-shield-user", "victim".into())]).await;
    assert_eq!(user, None);

    let s = start(with_user_secret, |r| {
        r.with_detector(Arc::new(DummyDetector))
    })
    .await;
    let user = blocked_user(&s, &[("x-shield-user", "victim".into())]).await;
    assert_eq!(user, None);
}

/// ING-2: the signature is timestamped and bound to the API key.
#[tokio::test]
async fn signed_user_header_requires_fresh_key_bound_signature() {
    let s = start(with_user_secret, |r| {
        r.with_detector(Arc::new(DummyDetector))
    })
    .await;
    let secret = USER_SECRET.as_bytes();
    let sign = |t, key: Option<&str>, user| shield_proxy::auth::sign_user(secret, t, key, user);

    let ok = sign(now(), Some("test-key"), "kim");
    let user = blocked_user(
        &s,
        &[
            ("x-shield-user", "kim".into()),
            ("x-shield-user-signature", ok),
        ],
    )
    .await;
    assert_eq!(user.as_deref(), Some("kim"));

    for bad in [
        sign(now() - 301, Some("test-key"), "kim"),
        sign(now(), Some("limited-key"), "kim"),
        sign(now(), None, "kim"),
        sign(now(), Some("test-key"), "lee"),
    ] {
        let user = blocked_user(
            &s,
            &[
                ("x-shield-user", "kim".into()),
                ("x-shield-user-signature", bad),
            ],
        )
        .await;
        assert_eq!(user, None);
    }

    // Legacy format is off by default.
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
    mac.update(b"kim");
    let legacy = hex::encode(mac.finalize().into_bytes());
    let user = blocked_user(
        &s,
        &[
            ("x-shield-user", "kim".into()),
            ("x-shield-user-signature", legacy.clone()),
        ],
    )
    .await;
    assert_eq!(user, None);

    let s = start(
        |y| with_user_secret(y).replace("auth:\n", "auth:\n  legacy_user_signature: true\n"),
        |r| r.with_detector(Arc::new(DummyDetector)),
    )
    .await;
    let user = blocked_user(
        &s,
        &[
            ("x-shield-user", "kim".into()),
            ("x-shield-user-signature", legacy),
        ],
    )
    .await;
    assert_eq!(user.as_deref(), Some("kim"));
}

/// OPS-8: any Authorization header used to skip the pre-auth IP block.
#[tokio::test]
async fn ip_block_applies_to_requests_with_bogus_credentials() {
    let bl = Arc::new(TestBlockList::default());
    *bl.blocked_ip.lock().unwrap() = Some("127.0.0.1".parse().unwrap());
    let s = start(|y| y, {
        let bl = bl.clone();
        |r| r.with_blocklist(bl)
    })
    .await;
    for auth in ["Basic eA==", "Bearer not-a-real-key", "Bearer"] {
        let resp = s
            .client
            .post(format!("{}/v1/chat/completions", s.url))
            .header("authorization", auth)
            .json(&chat_body("hi", false))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "{auth}");
    }
    assert_eq!(*bl.auth_failures.lock().unwrap(), 0);
    assert_eq!(s.mock.hits(), 0);
}

/// OPS-1: an unauthenticated flood of admin-path probes and bad keys is
/// rate limited before any event, and the events are aggregated. Requests
/// that present a key meet the credentialed per-IP ceiling before
/// authentication (default 10x `per_ip_rpm`; pinned to 5 here) and are
/// charged to `per_ip_rpm` when the key fails.
#[tokio::test]
async fn unauthenticated_flood_is_rate_limited_and_aggregated() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(
        |y| {
            y.replace(
                "per_key_rpm: 1000, per_ip_rpm: 1000",
                "per_key_rpm: 1000, per_ip_rpm: 5, per_ip_authenticated_rpm: 5",
            )
        },
        {
            let bl = bl.clone();
            |r| r.with_blocklist(bl)
        },
    )
    .await;
    let mut statuses = Vec::new();
    for i in 0..40 {
        let resp = s
            .client
            .get(format!("{}/api/pull?x={i}", s.url))
            .send()
            .await
            .unwrap();
        statuses.push(resp.status().as_u16());
        let resp = s
            .client
            .post(format!("{}/v1/chat/completions", s.url))
            .bearer_auth("bogus")
            .json(&chat_body("hi", false))
            .send()
            .await
            .unwrap();
        statuses.push(resp.status().as_u16());
    }
    assert!(
        statuses.iter().filter(|&&c| c == 429).count() >= 70,
        "{statuses:?}"
    );
    // Only requests within the rate limit reached the probe / auth checks.
    assert!(bl.violations.lock().unwrap().len() <= 5);
    assert!(*bl.auth_failures.lock().unwrap() <= 5);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let n = s.sink.events().len();
    assert!(n <= 3, "{n} events for one flooding address");
}

/// EGR-1: a request whose body is still being trickled in must not hold an
/// active-request entry (which opens the egress window).
#[tokio::test]
async fn trickled_body_does_not_open_egress_window() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let slot: Arc<std::sync::Mutex<Option<shield_proxy::AppState>>> = Default::default();
    let s = start_with(|y| y, |r| r, |_| {}, {
        let slot = slot.clone();
        move |st| {
            *slot.lock().unwrap() = Some(st.clone());
            st
        }
    })
    .await;
    let state = slot.lock().unwrap().clone().unwrap();
    let body = serde_json::to_vec(&chat_body("hi", false)).unwrap();
    let mut tcp = tokio::net::TcpStream::connect(s.url.trim_start_matches("http://"))
        .await
        .unwrap();
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {CLIENT_KEY}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    tcp.write_all(&body[..5]).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        state.active_requests().len(),
        0,
        "egress window opened before the body was read"
    );
    tcp.write_all(&body[5..]).await.unwrap();
    let mut resp = String::new();
    tcp.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(state.active_requests().len(), 0);
}
