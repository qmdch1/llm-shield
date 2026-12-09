//! Client identity behind a trusted proxy (round 9, W1).
use crate::common;

use common::*;
use reqwest::header::HeaderValue;

/// A trusted proxy that appends to the client's own `X-Forwarded-For`
/// line (nginx `$proxy_add_x_forwarded_for`) forwards client bytes as they
/// are. One non-ASCII byte written by the client used to make the whole
/// line unreadable, so the client resolved to the proxy itself: outside
/// `ip_deny`, inside an `ip_allow` that lists the proxy, exempt from IP
/// blocks (trusted proxies are never blocked) and on the proxy's per-IP
/// rate-limit bucket.
#[tokio::test]
async fn non_ascii_xff_prefix_cannot_turn_the_client_into_the_proxy() {
    let deny = start(
        |y| {
            y.replace("inbound:\n", "inbound:\n  ip_deny: [\"203.0.113.0/24\"]\n")
                + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
        },
        |r| r,
    )
    .await;
    let allow_proxy_only = start(
        |y| {
            y.replace("inbound:\n", "inbound:\n  ip_allow: [\"127.0.0.1/32\"]\n")
                + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
        },
        |r| r,
    )
    .await;
    for s in [&deny, &allow_proxy_only] {
        // Baseline: the appended client address is the client.
        let resp = s
            .post("/v1/chat/completions")
            .header("x-forwarded-for", "203.0.113.7")
            .json(&chat_body("hi", false))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
        for raw in [&b"\xff, 203.0.113.7"[..], b"\xc3\xa9\x80, 203.0.113.7"] {
            let resp = s
                .post("/v1/chat/completions")
                .header("x-forwarded-for", HeaderValue::from_bytes(raw).unwrap())
                .json(&chat_body("hi", false))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                403,
                "client resolved to the trusted proxy: {}",
                String::from_utf8_lossy(raw)
            );
        }
        assert_eq!(s.mock.hits(), 0);
    }
}
