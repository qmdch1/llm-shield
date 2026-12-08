//! Browser origin control and DNS-rebinding Host check (D106).
use crate::common;

use std::time::Duration;

use common::*;
use serde_json::Value;
use shield_core::{EventKind, SecurityEvent};

const ALLOWED: &str = "https://chat.example.internal";

/// Inserts an `inbound.http.browser` block (`body` lines indented by 6).
fn browser(body: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        let indented: String = body.lines().map(|l| format!("      {l}\n")).collect();
        y.replace(
            "inbound:\n",
            &format!("inbound:\n  http:\n    browser:\n{indented}"),
        )
    }
}

fn allow_chat() -> impl FnOnce(String) -> String {
    browser("allowed_origins: [\"https://chat.example.internal\"]")
}

async fn origin_events(s: &Shield, rule: &str) -> Vec<SecurityEvent> {
    let rule = rule.to_string();
    s.events_where(move |e| {
        e.findings
            .iter()
            .any(|f| f.detector == "shield.origin" && f.rule_id == rule)
    })
    .await
}

fn no_origin_events(s: &Shield) -> bool {
    !s.sink
        .events()
        .iter()
        .any(|e| e.findings.iter().any(|f| f.detector == "shield.origin"))
}

async fn error_code(resp: reqwest::Response) -> String {
    let v: Value = resp.json().await.unwrap();
    v["error"]["code"].as_str().unwrap_or_default().to_string()
}

fn chat_with(s: &Shield, headers: &[(&str, &str)]) -> reqwest::RequestBuilder {
    let mut rb = s.post("/v1/chat/completions").json(&chat_body("hi", false));
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    rb
}

fn port(s: &Shield) -> String {
    s.url.rsplit(':').next().unwrap().to_string()
}

#[tokio::test]
async fn curl_style_request_without_origin_passes() {
    let s = start(|y| y, |r| r).await;
    let resp = s.chat(chat_body("hi", false)).await;
    assert_eq!(resp.status(), 200);
    assert!(!resp.headers().contains_key("access-control-allow-origin"));
    assert!(resp.headers()["vary"].to_str().unwrap().contains("Origin"));
    // Same-origin / user-initiated fetch metadata is fine too.
    let resp = chat_with(&s, &[("sec-fetch-site", "same-origin")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(s.mock.hits(), 2);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(no_origin_events(&s));
}

#[tokio::test]
async fn evil_origin_is_rejected_with_event() {
    let s = start(allow_chat(), |r| r).await;
    let resp = chat_with(&s, &[("origin", "https://evil.example")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert!(!resp.headers().contains_key("access-control-allow-origin"));
    assert_eq!(error_code(resp).await, "origin_not_allowed");
    assert_eq!(s.mock.hits(), 0, "never forwarded");

    let evs = origin_events(&s, "origin.cross_site").await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].kind, EventKind::InboundBlocked);
    assert!(!evs[0].shadow);
    assert!(evs[0].findings[0].evidence.contains("evil.example"));

    // Repeats from the same address are aggregated (one event per minute).
    for _ in 0..3 {
        let r = chat_with(&s, &[("origin", "https://evil.example")])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(origin_events(&s, "origin.cross_site").await.len(), 1);
}

// With a valid key, `Origin: null` (desktop apps) passes by default now
// (`allow_app_origins`, see tests/ops_request.rs); the v0.1.0 behaviour
// is opt-in.
#[tokio::test]
async fn null_origin_and_cross_site_fetch_metadata_are_rejected() {
    let s = start(
        browser("allowed_origins: [\"https://chat.example.internal\"]\nallow_app_origins: false"),
        |r| r,
    )
    .await;
    let resp = chat_with(&s, &[("origin", "null")]).send().await.unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(origin_events(&s, "origin.null").await.len(), 1);

    let resp = chat_with(&s, &[("sec-fetch-site", "cross-site")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(origin_events(&s, "origin.cross_site").await.len(), 1);
    assert_eq!(s.mock.hits(), 0);
}

#[tokio::test]
async fn null_origin_allowed_when_listed() {
    let s = start(browser("allowed_origins: [\"null\"]"), |r| r).await;
    let resp = chat_with(&s, &[("origin", "null")]).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["access-control-allow-origin"], "null");
}

#[tokio::test]
async fn allowlisted_origin_passes_with_cors_headers() {
    let s = start(allow_chat(), |r| r).await;
    let resp = chat_with(&s, &[("origin", ALLOWED), ("sec-fetch-site", "cross-site")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let h = resp.headers();
    assert_eq!(h["access-control-allow-origin"], ALLOWED);
    assert!(h["vary"].to_str().unwrap().contains("Origin"));
    assert!(h["access-control-expose-headers"]
        .to_str()
        .unwrap()
        .contains("x-request-id"));
    assert!(!h.contains_key("access-control-allow-credentials"));

    // Streaming responses and errors (e.g. 401) carry it too, so the page
    // can read the error.
    let resp = s
        .post("/v1/chat/completions")
        .header("origin", ALLOWED)
        .json(&chat_body("hi", true))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["access-control-allow-origin"], ALLOWED);
    let resp = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .header("origin", ALLOWED)
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.headers()["access-control-allow-origin"], ALLOWED);
    assert!(no_origin_events(&s));
}

#[tokio::test]
async fn preflight() {
    let s = start(allow_chat(), |r| r).await;
    let preflight = |origin: &'static str| {
        s.client
            .request(
                reqwest::Method::OPTIONS,
                format!("{}/v1/chat/completions", s.url),
            )
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "authorization, content-type",
            )
    };

    let resp = preflight(ALLOWED).send().await.unwrap();
    assert_eq!(resp.status(), 204);
    let h = resp.headers();
    assert_eq!(h["access-control-allow-origin"], ALLOWED);
    assert_eq!(h["access-control-allow-methods"], "GET, POST, OPTIONS");
    let allow_headers = h["access-control-allow-headers"].to_str().unwrap();
    for name in ["authorization", "content-type", "x-shield-user"] {
        assert!(allow_headers.contains(name), "{allow_headers}");
    }
    assert_eq!(h["access-control-max-age"], "600");
    assert!(h["vary"].to_str().unwrap().contains("Origin"));
    assert!(!h.contains_key("access-control-allow-credentials"));

    let resp = preflight("https://evil.example").send().await.unwrap();
    assert_eq!(resp.status(), 403);
    assert!(!resp.headers().contains_key("access-control-allow-origin"));
    assert!(!resp.headers().contains_key("access-control-allow-methods"));
    assert_eq!(origin_events(&s, "origin.cross_site").await.len(), 1);
    assert_eq!(s.mock.hits(), 0);

    // A plain OPTIONS (no preflight headers) is still not an API method.
    let resp = s
        .client
        .request(
            reqwest::Method::OPTIONS,
            format!("{}/v1/chat/completions", s.url),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 405);
}

#[tokio::test]
async fn rebinding_host_is_rejected() {
    let s = start(|y| y, |r| r).await;
    let p = port(&s);
    for host in [
        format!("attacker.example:{p}"),
        format!("localhost.attacker.com:{p}"),
        format!("2130706433:{p}"),
        format!("0x7f000001:{p}"),
        format!("127.0.0.1.nip.io:{p}"),
    ] {
        let resp = s
            .client
            .get(format!("{}/v1/models", s.url))
            .bearer_auth(CLIENT_KEY)
            .header("host", &host)
            .header("sec-fetch-site", "same-origin")
            .header("sec-fetch-mode", "cors")
            .header("sec-fetch-dest", "empty")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "{host}");
        assert_eq!(error_code(resp).await, "origin_not_allowed");
    }
    assert_eq!(s.mock.hits(), 0);
    let evs = origin_events(&s, "host.rebinding").await;
    assert!(!evs.is_empty());
    assert_eq!(evs[0].kind, EventKind::InboundBlocked);

    // Same-origin rebinding: the page's Origin equals the attacker Host.
    let resp = chat_with(
        &s,
        &[
            ("host", &format!("attacker.example:{p}")),
            ("origin", &format!("http://attacker.example:{p}")),
        ],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(error_code(resp).await, "origin_not_allowed");
    assert_eq!(s.mock.hits(), 0);

    // Liveness: Host check applies, no Origin check.
    let health = |host: String| {
        s.client
            .get(format!("{}/healthz", s.url))
            .header("host", host)
            .header("origin", "https://evil.example")
            .send()
    };
    assert_eq!(
        health(format!("attacker.example:{p}"))
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        health(format!("127.0.0.1:{p}")).await.unwrap().status(),
        200
    );
}

#[tokio::test]
async fn unlisted_dns_host_without_browser_signal_passes() {
    let s = start(|y| y, |r| r).await;
    let p = port(&s);
    let host = format!("llm.corp.example:{p}");
    // SDK / curl / app backend: no Origin, no Sec-Fetch-* -> no Host check.
    let resp = chat_with(&s, &[("host", &host)]).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let resp = s
        .client
        .get(format!("{}/healthz", s.url))
        .header("host", &host)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(no_origin_events(&s));

    // The same Host from a browser is a rebinding attempt.
    let resp = chat_with(
        &s,
        &[
            ("host", &host),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
        ],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(error_code(resp).await, "origin_not_allowed");
    assert_eq!(origin_events(&s, "host.rebinding").await.len(), 1);
    // With an Origin (even an allowlisted-looking one): checked as well.
    let resp = chat_with(
        &s,
        &[("host", &host), ("origin", "https://chat.example.internal")],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(s.mock.hits(), 1);
}

#[tokio::test]
async fn host_rebinding_with_origin_is_rejected_even_if_origin_listed() {
    let s = start(allow_chat(), |r| r).await;
    let p = port(&s);
    let resp = chat_with(
        &s,
        &[
            ("host", &format!("attacker.example:{p}")),
            ("origin", ALLOWED),
        ],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(origin_events(&s, "host.rebinding").await.len(), 1);
    assert_eq!(s.mock.hits(), 0);
}

#[tokio::test]
async fn ip_localhost_and_listed_hosts_pass() {
    let s = start(browser("allowed_hosts: [\"*.corp.example\"]"), |r| r).await;
    let p = port(&s);
    for host in [
        format!("127.0.0.1:{p}"),
        "127.0.0.1".to_string(),
        format!("[::1]:{p}"),
        format!("10.0.0.5:{p}"),
        format!("localhost:{p}"),
        format!("LOCALHOST.:{p}"),
        format!("shield:{p}"),
        format!("shield.corp.example:{p}"),
        format!("SHIELD.Corp.Example.:{p}"),
    ] {
        let resp = s
            .client
            .get(format!("{}/v1/models", s.url))
            .bearer_auth(CLIENT_KEY)
            .header("host", &host)
            .header("sec-fetch-site", "same-origin")
            .header("sec-fetch-mode", "cors")
            .header("sec-fetch-dest", "empty")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{host}");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(no_origin_events(&s));
}

#[tokio::test]
async fn alert_mode_passes_but_records() {
    let s = start(
        browser("action: alert\nallowed_origins: [\"https://chat.example.internal\"]"),
        |r| r,
    )
    .await;
    let resp = chat_with(&s, &[("origin", "https://evil.example")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "alert mode forwards");
    assert!(
        !resp.headers().contains_key("access-control-allow-origin"),
        "but never grants CORS to an unlisted origin"
    );
    assert_eq!(s.mock.hits(), 1);
    let evs = origin_events(&s, "origin.cross_site").await;
    assert_eq!(evs.len(), 1);
    assert!(evs[0].shadow, "recorded, not enforced");

    let resp = s
        .client
        .get(format!("{}/v1/models", s.url))
        .bearer_auth(CLIENT_KEY)
        .header("host", "attacker.example")
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(origin_events(&s, "host.rebinding").await[0].shadow);
}

#[tokio::test]
async fn off_mode_disables_checks() {
    let s = start(browser("action: off"), |r| r).await;
    let resp = chat_with(
        &s,
        &[
            ("origin", "https://evil.example"),
            ("host", "attacker.example"),
        ],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(no_origin_events(&s));
}

/// What Chrome sends for a DNS-rebound page's same-origin `fetch()` over
/// plain HTTP: no `Origin`, no `Sec-Fetch-*` (Fetch Metadata is for secure
/// contexts only), but the usual browser headers.
const CHROME_GET: &[(&str, &str)] = &[
    (
        "sec-ch-ua",
        "\"Chromium\";v=\"130\", \"Not?A_Brand\";v=\"99\"",
    ),
    ("sec-ch-ua-mobile", "?0"),
    (
        "user-agent",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
         (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    ),
    ("accept", "*/*"),
    ("accept-language", "en-US,en;q=0.9"),
];

fn models(s: &Shield, host: &str, headers: &[(&str, &str)]) -> reqwest::RequestBuilder {
    let mut rb = s
        .client
        .get(format!("{}/v1/models", s.url))
        .bearer_auth(CLIENT_KEY)
        .header("host", host);
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    rb
}

#[tokio::test]
async fn rebound_same_origin_get_without_fetch_metadata_is_rejected() {
    let s = start(|y| y, |r| r).await;
    let p = port(&s);
    // Chrome-like GET to the rebound DNS name: 403, never forwarded.
    let resp = models(&s, &format!("rebind.attacker.example:{p}"), CHROME_GET)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(error_code(resp).await, "origin_not_allowed");
    let evs = origin_events(&s, "host.rebinding").await;
    assert_eq!(evs.len(), 1);
    assert!(
        evs[0].findings[0]
            .evidence
            .contains("host=rebind.attacker.example"),
        "{}",
        evs[0].findings[0].evidence
    );
    assert!(
        evs[0].findings[0]
            .evidence
            .contains("[browser signal: sec-ch-ua]"),
        "evidence names the signal: {}",
        evs[0].findings[0].evidence
    );
    // Liveness and chat go through the same check.
    let resp = s
        .client
        .get(format!("{}/healthz", s.url))
        .header("host", format!("rebind.attacker.example:{p}"))
        .header("user-agent", "Mozilla/5.0 Gecko/20100101 Firefox/130.0")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // The same browser headers with an IP-literal Host: served.
    let resp = models(&s, &format!("127.0.0.1:{p}"), CHROME_GET)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resp = models(&s, &format!("localhost:{p}"), CHROME_GET)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn sdk_like_get_with_unlisted_dns_host_passes_unless_strict() {
    let sdk: &[(&str, &str)] = &[
        ("user-agent", "OpenAI/Python 1.54.0"),
        ("accept", "application/json"),
        ("x-stainless-lang", "python"),
    ];
    // Node's undici fetch (OpenAI Node SDK v5+, LangChain.js): a lone
    // `sec-fetch-mode: cors` and `accept-language: *`.
    let undici: &[(&str, &str)] = &[
        ("user-agent", "node"),
        ("accept", "*/*"),
        ("accept-language", "*"),
        ("sec-fetch-mode", "cors"),
    ];
    let s = start(|y| y, |r| r).await;
    let host = format!("llm.corp.example:{}", port(&s));
    for headers in [sdk, undici, &[][..]] {
        let resp = models(&s, &host, headers).send().await.unwrap();
        assert_eq!(resp.status(), 200, "{headers:?}");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(no_origin_events(&s));

    // strict_host: the Host check runs for every request.
    let s = start(browser("strict_host: true"), |r| r).await;
    let p = port(&s);
    let host = format!("llm.corp.example:{p}");
    for headers in [sdk, undici, &[][..]] {
        let resp = models(&s, &host, headers).send().await.unwrap();
        assert_eq!(resp.status(), 403, "{headers:?}");
        assert_eq!(error_code(resp).await, "origin_not_allowed");
    }
    let evs = origin_events(&s, "host.rebinding").await;
    assert_eq!(evs.len(), 1, "aggregated per address and rule");
    assert!(
        evs[0].findings[0].evidence.contains("[strict_host]"),
        "{}",
        evs[0].findings[0].evidence
    );
    // Accepted hosts keep working, and allowed_hosts opens a name.
    for ok in [format!("127.0.0.1:{p}"), format!("shield:{p}")] {
        let resp = models(&s, &ok, sdk).send().await.unwrap();
        assert_eq!(resp.status(), 200, "{ok}");
    }
    let s = start(
        browser("strict_host: true\nallowed_hosts: [\"llm.corp.example\"]"),
        |r| r,
    )
    .await;
    let host = format!("llm.corp.example:{}", port(&s));
    let resp = models(&s, &host, sdk).send().await.unwrap();
    assert_eq!(resp.status(), 200);
}
