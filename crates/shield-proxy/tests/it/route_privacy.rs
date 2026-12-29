//! What a client without credentials can learn about the served routes:
//! CORS preflights get one answer for every path, and with
//! `auth.check_before_routing` every request without valid credentials
//! gets the same 401 whatever its path (`/healthz` aside). A path Shield
//! does not serve still raises its event; one request earns at most one
//! strike.
use crate::common;

use std::sync::Arc;

use common::*;
use shield_core::Category;

const ALLOWED: &str = "https://chat.example.internal";

/// Served paths, a wrong method on one, unknown and probe paths.
const PATHS: &[&str] = &[
    "/v1/chat/completions",
    "/v1/models",
    "/v1/no-such-route",
    "/v2/anything",
    "/metrics",
    "/admin/config",
    "/.env",
];

fn allow_chat(extra: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        y.replace(
            "inbound:\n",
            &format!(
                "inbound:\n  http:\n    browser:\n      allowed_origins: [\"{ALLOWED}\"]\n{extra}"
            ),
        )
    }
}

fn check_first(y: String) -> String {
    y.replace(
        "auth:\n  keys:",
        "auth:\n  check_before_routing: true\n  keys:",
    )
}

async fn shield(tweak: impl FnOnce(String) -> String) -> (Shield, Arc<TestBlockList>) {
    let bl = Arc::new(TestBlockList::default());
    let b = bl.clone();
    (start(tweak, move |r| r.with_blocklist(b)).await, bl)
}

fn strikes(bl: &TestBlockList) -> usize {
    bl.violations.lock().unwrap().len()
}

fn auth_failures(bl: &TestBlockList) -> u32 {
    *bl.auth_failures.lock().unwrap()
}

/// Status, the CORS / `Allow` headers and the body of a response: what a
/// client could compare between paths.
async fn shape(resp: reqwest::Response) -> (u16, Vec<(String, String)>, String) {
    let status = resp.status().as_u16();
    let mut headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter(|(n, _)| {
            let n = n.as_str();
            n.starts_with("access-control-") || n == "allow" || n == "content-type"
        })
        .map(|(n, v)| (n.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    headers.sort();
    (status, headers, resp.text().await.unwrap())
}

async fn preflight(s: &Shield, origin: &str, path: &str) -> (u16, Vec<(String, String)>, String) {
    let resp = s
        .client
        .request(reqwest::Method::OPTIONS, format!("{}{path}", s.url))
        .header("origin", origin)
        .header("access-control-request-method", "POST")
        .header(
            "access-control-request-headers",
            "authorization, content-type",
        )
        .send()
        .await
        .unwrap();
    shape(resp).await
}

/// An allowlisted web origin and an app origin get the same preflight
/// answer for a served path and for any other path; the unknown probe
/// paths raise their event without a strike.
#[tokio::test]
async fn cors_preflight_answer_does_not_depend_on_the_path() {
    let (s, bl) = shield(allow_chat("")).await;
    for origin in [ALLOWED, "app://chatbox"] {
        let served = preflight(&s, origin, PATHS[0]).await;
        assert_eq!(served.0, 204, "{origin}");
        assert!(
            served
                .1
                .iter()
                .any(|(n, v)| n == "access-control-allow-origin" && v == origin),
            "{served:?}"
        );
        for path in &PATHS[1..] {
            assert_eq!(preflight(&s, origin, path).await, served, "{origin} {path}");
        }
    }
    assert_eq!(strikes(&bl), 0, "a preflight is never a strike");
    assert_eq!(auth_failures(&bl), 0);
    let probes = s
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.category == Category::AdminEndpointProbe)
        })
        .await;
    assert!(!probes.is_empty(), "unknown probe paths are still recorded");
    assert!(probes
        .iter()
        .all(|e| e.findings[0].evidence.contains("preflight, no strike")));
    assert_eq!(s.mock.hits(), 0);
}

/// In alert mode a preflight from an origin that is not allowlisted gets
/// an answer without CORS headers, the same for every path.
#[tokio::test]
async fn cors_preflight_in_alert_mode_does_not_depend_on_the_path() {
    let (s, bl) = shield(allow_chat("      action: alert\n")).await;
    let served = preflight(&s, "https://evil.example", PATHS[0]).await;
    assert_eq!(served.0, 204);
    assert!(!served
        .1
        .iter()
        .any(|(n, _)| n == "access-control-allow-origin"));
    for path in &PATHS[1..] {
        assert_eq!(
            preflight(&s, "https://evil.example", path).await,
            served,
            "{path}"
        );
    }
    assert_eq!(strikes(&bl), 0);
}

async fn call(
    s: &Shield,
    method: reqwest::Method,
    path: &str,
    key: Option<&str>,
) -> (u16, Vec<(String, String)>, String) {
    let mut rb = s.client.request(method, format!("{}{path}", s.url));
    if let Some(k) = key {
        rb = rb.bearer_auth(k);
    }
    shape(rb.send().await.unwrap()).await
}

/// `auth.check_before_routing`: without valid credentials a served path,
/// a wrong method on it, an unknown path and a probe path get the same
/// 401; the probe path earns its one probe strike and no authentication
/// failure on top. With a valid key the usual 404 / 405 answers apply;
/// `/healthz` is unchanged.
#[tokio::test]
async fn check_before_routing_answers_one_401_without_valid_credentials() {
    let (s, bl) = shield(check_first).await;
    use reqwest::Method;
    let served = call(&s, Method::GET, "/v1/models", None).await;
    assert_eq!(served.0, 401);
    for (method, path) in [
        (Method::GET, "/v1/chat/completions"),
        (Method::OPTIONS, "/v1/chat/completions"),
        (Method::GET, "/v1/no-such-route"),
        (Method::POST, "/v2/anything"),
        (Method::GET, "/metrics"),
        (Method::GET, "/v1/responses/resp_abc"),
        (Method::GET, "/api/tags"),
    ] {
        assert_eq!(
            call(&s, method.clone(), path, None).await,
            served,
            "{method} {path}"
        );
    }
    // A wrong key: the same answer.
    assert_eq!(
        call(&s, Method::GET, "/v1/no-such-route", Some("wrong-key")).await,
        served
    );
    assert_eq!(strikes(&bl), 0);
    let failures = auth_failures(&bl);
    assert_eq!(failures, 9, "each refusal outside a probe path is counted");

    // A probe path: the same 401, one strike (the probe), no
    // authentication failure on top; the event is raised.
    for key in [None, Some("wrong-key")] {
        assert_eq!(call(&s, Method::GET, "/admin/config", key).await, served);
    }
    assert_eq!(strikes(&bl), 2, "one probe strike per request");
    assert_eq!(auth_failures(&bl), failures, "not counted twice");
    assert!(!s
        .events_where(|e| e
            .findings
            .iter()
            .any(|f| f.rule_id == "admin_endpoint_probe"))
        .await
        .is_empty());

    // `/healthz` needs no credentials (GET / HEAD; others 404).
    assert_eq!(call(&s, Method::GET, "/healthz", None).await.0, 200);
    assert_eq!(call(&s, Method::POST, "/healthz", None).await.0, 404);

    // With a valid key: the route answers as without the setting.
    let key = Some(CLIENT_KEY);
    assert_eq!(call(&s, Method::GET, "/v1/no-such-route", key).await.0, 404);
    assert_eq!(
        call(&s, Method::GET, "/v1/chat/completions", key).await.0,
        405
    );
    assert_eq!(call(&s, Method::GET, "/v1/models", key).await.0, 200);
    assert_eq!(call(&s, Method::GET, "/.env", key).await.0, 404);
    assert_eq!(strikes(&bl), 3, "an authenticated probe keeps its strike");
    assert_eq!(s.mock.hits(), 1, "only the authenticated /v1/models");
}

/// Off (default): the route is looked up first, as before; a probe path
/// without credentials earns its probe strike only.
#[tokio::test]
async fn route_is_looked_up_first_by_default() {
    let (s, bl) = shield(|y| y).await;
    let (status, _, body) = call(&s, reqwest::Method::GET, "/v1/no-such-route", None).await;
    assert_eq!(status, 404);
    assert!(body.contains("Unknown route"), "{body}");
    assert_eq!(
        call(&s, reqwest::Method::GET, "/v1/chat/completions", None)
            .await
            .0,
        405
    );
    assert_eq!(
        call(&s, reqwest::Method::GET, "/admin/config", None)
            .await
            .0,
        404
    );
    assert_eq!(strikes(&bl), 1);
    assert_eq!(auth_failures(&bl), 0);
    assert_eq!(
        call(&s, reqwest::Method::GET, "/v1/models", None).await.0,
        401
    );
    assert_eq!(auth_failures(&bl), 1);
}

/// With `auth.required: false` the setting only refuses wrong
/// credentials before the route: anonymous requests are routed.
#[tokio::test]
async fn check_before_routing_without_required_auth_refuses_wrong_keys_only() {
    let (s, bl) = shield(|y| {
        check_first(y).replace(
            "auth:\n  check_before_routing",
            "auth:\n  required: false\n  check_before_routing",
        )
    })
    .await;
    assert_eq!(
        call(&s, reqwest::Method::GET, "/v1/no-such-route", None)
            .await
            .0,
        404
    );
    assert_eq!(
        call(
            &s,
            reqwest::Method::GET,
            "/v1/no-such-route",
            Some("wrong-key")
        )
        .await
        .0,
        401
    );
    assert_eq!(auth_failures(&bl), 1);
}
