//! Failed-login lockout of the admin API, keyed per client: IPv4 by
//! address (all of 127/8 is one client), IPv6 by /64 (IPv4-mapped IPv6 is
//! the IPv4 address). The full-table behaviour is unit-tested in the crate
//! (it needs a controllable clock).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use shield_admin::{router, AdminState};
use shield_config::HistoryConfig;
use shield_history::{HistoryHandle, HistoryOptions, HistorySink};
use tower::ServiceExt;

const TOKEN: &str = "admintoken-0123456789abcdef";

struct Env {
    _dir: tempfile::TempDir,
    _sink: Arc<HistorySink>,
    handle: HistoryHandle,
    app: Router,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    let (sink, handle) = shield_history::start_with(
        &cfg,
        HistoryOptions {
            retention_interval: None,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let app = router(AdminState::new(sink.clone()).with_token("ops", TOKEN));
    Env {
        _dir: dir,
        _sink: sink,
        handle,
        app,
    }
}

/// `GET /admin/events` from `peer` (as the listener's `ConnectInfo`).
async fn from_peer(app: &Router, token: &str, peer: &str) -> StatusCode {
    let mut req = Request::builder()
        .method(Method::GET)
        .uri("/admin/events")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let ip: std::net::IpAddr = peer.parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::new(
            ip, 40000,
        )));
    app.clone().oneshot(req).await.unwrap().status()
}

/// Ten failures from `peers` (cycled), each answered 401.
async fn ten_failures(app: &Router, peers: &[String]) {
    for i in 0..10 {
        let p = &peers[i % peers.len()];
        assert_eq!(
            from_peer(app, "guess", p).await,
            StatusCode::UNAUTHORIZED,
            "{p}"
        );
    }
}

#[tokio::test]
async fn rotating_addresses_inside_one_v6_64_hits_the_lockout() {
    let e = env().await;
    // A host owns its /64 and can use a fresh source address per attempt.
    let peers: Vec<String> = (1..=10).map(|i| format!("2001:db8:1:2::{i:x}")).collect();
    ten_failures(&e.app, &peers).await;
    // Locked out: any address of that /64, even with the right token.
    for p in ["2001:db8:1:2::ffff", "2001:db8:1:2:ffff:ffff:ffff:ffff"] {
        assert_eq!(
            from_peer(&e.app, TOKEN, p).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{p}"
        );
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn different_v6_64s_are_independent() {
    let e = env().await;
    let peers: Vec<String> = (1..=10).map(|i| format!("2001:db8:1:2::{i:x}")).collect();
    ten_failures(&e.app, &peers).await;
    assert_eq!(
        from_peer(&e.app, TOKEN, "2001:db8:1:2::1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // The neighbouring /64s are other clients.
    for p in ["2001:db8:1:3::1", "2001:db8:1:1::1", "::1"] {
        assert_eq!(from_peer(&e.app, TOKEN, p).await, StatusCode::OK, "{p}");
    }
    // Nine failures spread over two /64s lock neither out.
    let a: Vec<String> = (1..=9).map(|i| format!("2001:db8:aa::{i:x}")).collect();
    let b: Vec<String> = (1..=9).map(|i| format!("2001:db8:bb::{i:x}")).collect();
    for (pa, pb) in a.iter().zip(&b) {
        assert_eq!(
            from_peer(&e.app, "guess", pa).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            from_peer(&e.app, "guess", pb).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        from_peer(&e.app, TOKEN, "2001:db8:aa::1").await,
        StatusCode::OK
    );
    assert_eq!(
        from_peer(&e.app, TOKEN, "2001:db8:bb::1").await,
        StatusCode::OK
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn ipv4_clients_are_keyed_by_address() {
    let e = env().await;
    ten_failures(&e.app, &["192.0.2.10".to_string()]).await;
    assert_eq!(
        from_peer(&e.app, TOKEN, "192.0.2.10").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // The same address written as IPv4-mapped IPv6 is the same client.
    assert_eq!(
        from_peer(&e.app, TOKEN, "::ffff:192.0.2.10").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Its neighbours (same /24, same /31) are not affected.
    for p in ["192.0.2.11", "192.0.2.9", "198.51.100.10"] {
        assert_eq!(from_peer(&e.app, TOKEN, p).await, StatusCode::OK, "{p}");
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn loopback_addresses_are_one_client() {
    let e = env().await;
    // On Linux any 127/8 address can be used as a source address.
    let peers: Vec<String> = (1..=10).map(|i| format!("127.0.0.{i}")).collect();
    ten_failures(&e.app, &peers).await;
    for p in ["127.0.0.1", "127.1.2.3", "::ffff:127.0.0.1"] {
        assert_eq!(
            from_peer(&e.app, TOKEN, p).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{p}"
        );
    }
    // IPv6 loopback is another client.
    assert_eq!(from_peer(&e.app, TOKEN, "::1").await, StatusCode::OK);
    e.handle.shutdown().await;
}
