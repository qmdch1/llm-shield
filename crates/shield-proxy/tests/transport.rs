//! Transport-level hardening of the inbound listener: canonical
//! (IPv4-mapped) peer addresses, connection limits, HTTP/2 idle / age /
//! stream-flood handling, slow request bodies, refused protocol upgrades and
//! the upstream request-id echo.
mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use shield_config::Config;
use shield_core::{MemorySink, Registry, SecurityEvent};
use shield_proxy::{AppState, ConnInfo};
use tokio::net::TcpListener;
use tower::ServiceExt;

// ---------------------------------------------------------------- helpers

/// Inserts `inbound` keys (two-space indented lines) and appends top-level
/// YAML (e.g. an `auto_block:` section) to the base test config.
fn yaml(upstream: SocketAddr, inbound: &str, top: &str) -> String {
    base_yaml(upstream).replace("inbound:\n", &format!("inbound:\n{inbound}")) + top
}

/// An `AppState` over a mock upstream, for driving the router directly with
/// an injected peer address (no listener).
async fn app(inbound: &str, top: &str) -> (AppState, MemorySink) {
    let (up, _mock) = start_mock().await;
    let config =
        Arc::new(Config::from_yaml_str_with(&yaml(up, inbound, top), |_| None).expect("config"));
    let sink = MemorySink::new();
    let state = AppState::new(config, Registry::new().with_sink(Arc::new(sink.clone()))).unwrap();
    (state, sink)
}

/// `GET /v1/models` through the router as if it came from `peer`.
async fn models_from(state: &AppState, peer: &str, xff: Option<&str>) -> StatusCode {
    let mut req =
        Request::get("/v1/models").header("authorization", format!("Bearer {CLIENT_KEY}"));
    if let Some(x) = xff {
        req = req.header("x-forwarded-for", x);
    }
    let mut req = req.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnInfo {
        peer: peer.parse().unwrap(),
        tls: false,
    });
    state.router().oneshot(req).await.unwrap().status()
}

fn rule_events(sink: &MemorySink, rule: &str) -> Vec<SecurityEvent> {
    sink.events()
        .into_iter()
        .filter(|e| e.findings.iter().any(|f| f.rule_id == rule))
        .collect()
}

// ---------------------------------------------------------------- 1. IPv4-mapped peers

/// `ip_deny` / `ip_allow` with IPv4 nets must hold for an IPv4 client that a
/// dual-stack listener reports as `::ffff:a.b.c.d`, and nets written in
/// mapped form must hold for plain IPv4 peers.
#[tokio::test]
async fn ip_lists_match_ipv4_mapped_peers() {
    const MAPPED: &str = "[::ffff:127.0.0.1]:40000";
    const V4: &str = "127.0.0.1:40000";

    let (s, sink) = app("  ip_deny: [\"127.0.0.0/8\"]\n", "").await;
    assert_eq!(models_from(&s, MAPPED, None).await, StatusCode::FORBIDDEN);
    let ev = &rule_events(&sink, "ip_denied")[0];
    assert_eq!(ev.source.peer_ip.to_string(), "127.0.0.1");
    assert_eq!(ev.source.client_ip.to_string(), "127.0.0.1");

    let (s, _) = app("  ip_deny: [\"::ffff:127.0.0.1/128\"]\n", "").await;
    assert_eq!(models_from(&s, V4, None).await, StatusCode::FORBIDDEN);
    assert_eq!(models_from(&s, MAPPED, None).await, StatusCode::FORBIDDEN);

    let (s, _) = app("  ip_allow: [\"127.0.0.0/8\"]\n", "").await;
    assert_eq!(models_from(&s, MAPPED, None).await, StatusCode::OK);
    assert_eq!(models_from(&s, V4, None).await, StatusCode::OK);
    assert_eq!(
        models_from(&s, "[::ffff:10.0.0.1]:1", None).await,
        StatusCode::FORBIDDEN
    );

    let (s, _) = app("  ip_allow: [\"::ffff:127.0.0.0/104\"]\n", "").await;
    assert_eq!(models_from(&s, V4, None).await, StatusCode::OK);
    assert_eq!(models_from(&s, MAPPED, None).await, StatusCode::OK);
    // `::/0` is IPv6 only; it does not admit IPv4 (mapped or not).
    let (s, _) = app("  ip_allow: [\"::/0\"]\n", "").await;
    assert_eq!(models_from(&s, MAPPED, None).await, StatusCode::FORBIDDEN);
    assert_eq!(models_from(&s, "[::1]:1", None).await, StatusCode::OK);
}

/// A trusted proxy reached over a dual-stack listener still has its
/// `X-Forwarded-For` honoured, and mapped XFF entries are canonical.
#[tokio::test]
async fn trusted_proxy_and_xff_entries_are_canonical() {
    let trusted = "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n";
    let (s, sink) = app("  ip_deny: [\"203.0.113.0/24\"]\n", trusted).await;
    // Mapped proxy peer, IPv4 client entry.
    assert_eq!(
        models_from(&s, "[::ffff:127.0.0.1]:1", Some("203.0.113.7")).await,
        StatusCode::FORBIDDEN
    );
    // IPv4 proxy peer, mapped client entry.
    assert_eq!(
        models_from(&s, "127.0.0.1:1", Some("::ffff:203.0.113.8")).await,
        StatusCode::FORBIDDEN
    );
    let evs = rule_events(&sink, "ip_denied");
    assert!(evs
        .iter()
        .any(|e| e.source.client_ip.to_string() == "203.0.113.7"));
    assert!(evs
        .iter()
        .any(|e| e.source.client_ip.to_string() == "203.0.113.8"));
    // A mapped trusted hop is skipped; the client before it is used.
    assert_eq!(
        models_from(&s, "127.0.0.1:1", Some("203.0.113.9, ::ffff:127.0.0.1")).await,
        StatusCode::FORBIDDEN
    );
    // Trusted proxies written in mapped form.
    let (s, _) = app(
        "  ip_deny: [\"203.0.113.0/24\"]\n",
        "auto_block:\n  trusted_proxies: [\"::ffff:127.0.0.1/128\"]\n",
    )
    .await;
    assert_eq!(
        models_from(&s, "127.0.0.1:1", Some("203.0.113.7")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        models_from(&s, "127.0.0.1:1", Some("198.51.100.1")).await,
        StatusCode::OK
    );
}

/// End to end on a real dual-stack `[::]` listener (skipped where the host
/// has no IPv6 or binds v6-only).
#[tokio::test]
async fn dual_stack_listener_applies_ipv4_lists() {
    let Ok(listener) = TcpListener::bind("[::]:0").await else {
        eprintln!("skipped: cannot bind [::]");
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let (up, _mock) = start_mock().await;
    let cfg = yaml(up, "  ip_deny: [\"127.0.0.0/8\"]\n", "");
    let config = Arc::new(Config::from_yaml_str_with(&cfg, |_| None).unwrap());
    let sink = MemorySink::new();
    let state = AppState::new(config, Registry::new().with_sink(Arc::new(sink.clone()))).unwrap();
    tokio::spawn(shield_proxy::serve(
        listener,
        state,
        None,
        std::future::pending(),
    ));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = match client
        .get(format!("http://127.0.0.1:{port}/v1/models"))
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("skipped: listener is not dual-stack ({e})");
            return;
        }
    };
    assert_eq!(resp.status(), 403, "IPv4 ip_deny bypassed via ::ffff: peer");
    let ev = &rule_events(&sink, "ip_denied")[0];
    assert_eq!(ev.source.peer_ip.to_string(), "127.0.0.1");
}
