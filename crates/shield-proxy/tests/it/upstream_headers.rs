//! `upstream.headers`: extra headers on every upstream request (gateway
//! credentials such as Cloudflare AI Gateway's `cf-aig-authorization`).
use crate::common;

use std::sync::Arc;

use common::*;
use serde_json::json;
use shield_config::Config;

const GATEWAY_SECRET: &str = "gw-token-SECRET-7";

fn with_headers(y: String) -> String {
    y.replace(
        &format!("  api_key: \"{UPSTREAM_KEY}\"\n"),
        &format!(
            "  api_key: \"{UPSTREAM_KEY}\"\n  headers:\n    \
             cf-aig-authorization: {{ secret: \"Bearer {GATEWAY_SECRET}\" }}\n    \
             X-Team: {{ value: llm-platform }}\n"
        ),
    )
}

/// The configured headers reach the upstream on generation and discovery
/// requests, once each, with the configured value: a client header of the
/// same name never replaces it.
#[tokio::test]
async fn configured_headers_are_sent_and_win_over_client_headers() {
    let s = start(with_headers, |r| r).await;
    let resp = s
        .post("/v1/chat/completions")
        .header("cf-aig-authorization", "Bearer client-value")
        .header("x-team", "client")
        .header("x-other", "client")
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let (_, h, _) = s.mock.last();
    let all = |name: &str| -> Vec<String> {
        h.get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        all("cf-aig-authorization"),
        [format!("Bearer {GATEWAY_SECRET}")]
    );
    assert_eq!(all("x-team"), ["llm-platform"]);
    assert!(
        all("x-other").is_empty(),
        "client headers are not forwarded"
    );
    assert_eq!(all("authorization"), [format!("Bearer {UPSTREAM_KEY}")]);

    let resp = s
        .client
        .get(format!("{}/v1/models", s.url))
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let (_, h, _) = s.mock.last();
    assert_eq!(
        h["cf-aig-authorization"].to_str().unwrap(),
        format!("Bearer {GATEWAY_SECRET}")
    );
    assert_eq!(h["x-team"], "llm-platform");
}

/// Without the setting nothing extra is sent.
#[tokio::test]
async fn no_headers_by_default() {
    let s = start(|y| y, |r| r).await;
    let resp = s
        .post("/v1/chat/completions")
        .header("cf-aig-authorization", "Bearer client-value")
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let (_, h, _) = s.mock.last();
    assert!(!h.contains_key("cf-aig-authorization"));
}

/// Headers Shield sets itself, hop-by-hop and framing headers are refused
/// when the configuration loads, and the message names the header only.
#[tokio::test]
async fn reserved_headers_are_refused_at_load() {
    let (up, _mock) = start_mock().await;
    for name in [
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Upgrade",
        "TE",
        "Authorization",
        "X-Request-Id",
        "Accept-Encoding",
        "Content-Type",
        "X-Shield-User",
    ] {
        let yaml = base_yaml(up).replace(
            &format!("  api_key: \"{UPSTREAM_KEY}\"\n"),
            &format!(
                "  api_key: \"{UPSTREAM_KEY}\"\n  headers:\n    {name}: {{ secret: \"{GATEWAY_SECRET}\" }}\n"
            ),
        );
        let err = Config::from_yaml_str_with(&yaml, |_| None)
            .unwrap_err()
            .to_string();
        assert!(err.contains(name), "{name}: {err}");
        assert!(
            !err.contains(GATEWAY_SECRET),
            "{name}: the value is repeated"
        );
    }
}

/// A secret value appears nowhere Shield shows its configuration or its
/// events: not in `Debug`, not when serialised, not in any event.
#[tokio::test]
async fn secret_values_are_redacted() {
    let s = start(with_headers, |r| r).await;
    let (up, _mock) = start_mock().await;
    let cfg = Arc::new(Config::from_yaml_str_with(&with_headers(base_yaml(up)), |_| None).unwrap());
    assert!(!format!("{cfg:?}").contains(GATEWAY_SECRET));
    assert!(format!("{cfg:?}").contains("llm-platform"));
    assert!(!serde_json::to_string(&*cfg)
        .unwrap()
        .contains(GATEWAY_SECRET));

    // Allowed and failing upstream requests.
    assert_eq!(s.chat(chat_body("hi", false)).await.status(), 200);
    *s.mock.fail.lock().unwrap() = Some((500, json!({"error": "boom"})));
    let _ = s.chat(chat_body("hi", true)).await.text().await;
    for ev in s.sink.events() {
        let text = serde_json::to_string(&ev).unwrap();
        assert!(!text.contains(GATEWAY_SECRET), "{text}");
    }
}
