//! Failed-login lockout of the admin API, keyed per client: IPv4 by
//! address (all of 127/8 is one client), IPv6 by /64 (IPv4-mapped IPv6 is
//! the IPv4 address). When the table of clients is full, further clients
//! share one limit; the host itself and clients that authenticated before
//! keep a limit of their own. What depends on time (ends of lockouts,
//! eviction, forgetting) is unit-tested in the crate, which needs a
//! controllable clock.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use shield_admin::totp::{self, TotpSecret};
use shield_admin::{router, AdminState};
use shield_config::HistoryConfig;
use shield_core::datetime;
use shield_history::{HistoryHandle, HistoryOptions, HistorySink};
use tower::ServiceExt;

const TOKEN: &str = "admintoken-0123456789abcdef";
/// Clients tracked at once (`AUTH_MAX_CLIENTS`).
const TABLE: usize = 4096;
/// A token with a second factor, and its secret.
const KIM: &str = "kim-token-0123456789abcdef";
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

struct Env {
    _dir: tempfile::TempDir,
    sink: Arc<HistorySink>,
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
    let secret = dir.path().join("kim.totp");
    std::fs::write(&secret, SECRET).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let admin = serde_yaml::from_str(&format!(
        "tokens: [{{id: kim, sha256: {}, totp_secret_file: '{}'}}]",
        hex::encode(Sha256::digest(KIM.as_bytes())),
        secret.display()
    ))
    .unwrap();
    let app = router(
        AdminState::new(sink.clone())
            .with_token("ops", TOKEN)
            .with_access_config(&admin)
            .unwrap(),
    );
    Env {
        _dir: dir,
        sink,
        handle,
        app,
    }
}

/// `GET /admin/events` from `peer` (as the listener's `ConnectInfo`).
async fn from_peer(app: &Router, token: &str, peer: &str) -> StatusCode {
    answer(app, token, peer, None).await.0
}

/// [`from_peer`] with a one-time code: the whole answer.
async fn answer(
    app: &Router,
    token: &str,
    peer: &str,
    otp: Option<&str>,
) -> (StatusCode, HeaderMap, String) {
    let mut b = Request::builder()
        .method(Method::GET)
        .uri("/admin/events")
        .header("authorization", format!("Bearer {token}"));
    if let Some(code) = otp {
        b = b.header("x-shield-otp", code);
    }
    let mut req = b.body(Body::empty()).unwrap();
    let ip: std::net::IpAddr = peer.parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::new(
            ip, 40000,
        )));
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    (
        parts.status,
        parts.headers,
        String::from_utf8(body.to_vec()).unwrap(),
    )
}

/// One failure from each of `TABLE` clients (10.1.0.0, 10.1.0.1, ...).
async fn fill_table(app: &Router) {
    for i in 0..TABLE {
        let p = format!("10.1.{}.{}", i / 256, i % 256);
        assert_eq!(
            from_peer(app, "guess", &p).await,
            StatusCode::UNAUTHORIZED,
            "{p}"
        );
    }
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

#[tokio::test]
async fn clients_beyond_a_full_table_share_one_limit() {
    let e = env().await;
    // This administrator's client authenticated before.
    let known = "192.0.2.10";
    assert_eq!(from_peer(&e.app, TOKEN, known).await, StatusCode::OK);
    fill_table(&e.app).await;

    // Ten failures, each from another client: IPv4 and IPv6 alike.
    let peers: Vec<String> = (0..5)
        .flat_map(|i| [format!("198.51.100.{i}"), format!("2001:db8:{i:x}::1")])
        .collect();
    ten_failures(&e.app, &peers).await;

    // No further client has its token looked at, a correct one neither.
    for p in ["203.0.113.5", "2001:db8:ffff::1", "198.51.100.0"] {
        for token in [TOKEN, "guess"] {
            assert_eq!(
                from_peer(&e.app, token, p).await,
                StatusCode::TOO_MANY_REQUESTS,
                "{p}"
            );
        }
    }
    // The answer is that of a client with a lockout of its own.
    for _ in 0..9 {
        from_peer(&e.app, "guess", "10.1.0.0").await;
    }
    let (own_status, own_headers, own_body) = answer(&e.app, TOKEN, "10.1.0.0", None).await;
    let (status, headers, body) = answer(&e.app, TOKEN, "203.0.113.5", None).await;
    assert_eq!(own_status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!((status, &body), (own_status, &own_body));
    let names = |h: &HeaderMap| h.keys().map(|k| k.to_string()).collect::<Vec<_>>();
    assert_eq!(names(&headers), names(&own_headers));
    for h in [&headers, &own_headers] {
        let wait: u64 = h["retry-after"].to_str().unwrap().parse().unwrap();
        assert!((1..=60).contains(&wait), "{wait}");
    }

    // The known client and the host itself are not affected.
    for p in [known, "127.0.0.1", "::1"] {
        assert_eq!(from_peer(&e.app, TOKEN, p).await, StatusCode::OK, "{p}");
    }
    // Their own failures lock out that client alone.
    ten_failures(&e.app, &[known.to_string()]).await;
    assert_eq!(
        from_peer(&e.app, TOKEN, known).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    for p in ["127.0.0.1", "::1"] {
        assert_eq!(from_peer(&e.app, TOKEN, p).await, StatusCode::OK, "{p}");
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn a_client_is_known_only_after_every_authentication_step() {
    let e = env().await;
    let secret = TotpSecret::from_base32(SECRET).unwrap();
    let unix = u64::try_from(datetime::unix_millis(e.sink.store().now()) / 1000).unwrap();
    let step = totp::step_of(unix);
    let right = secret.code_at(unix);
    let near: Vec<String> = (step - 3..=step + 3)
        .map(|s| secret.code_at_step(s))
        .collect();
    let wrong = (0..10)
        .map(|d| d.to_string().repeat(6))
        .find(|c| !near.contains(c))
        .unwrap();
    fill_table(&e.app).await;

    // The token and the code: known. The token without a code, or with a
    // wrong one: not.
    let (complete, no_code, wrong_code) = ("192.0.2.10", "192.0.2.11", "192.0.2.12");
    let (s, _, body) = answer(&e.app, KIM, complete, Some(&right)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, _, body) = answer(&e.app, KIM, no_code, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(body.contains("otp_required"), "{body}");
    let (s, _, body) = answer(&e.app, KIM, wrong_code, Some(&wrong)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(body.contains("otp_invalid"), "{body}");

    // The wrong code was the first of the ten failures.
    for i in 0..9 {
        let p = format!("198.51.100.{i}");
        assert_eq!(
            from_peer(&e.app, "guess", &p).await,
            StatusCode::UNAUTHORIZED,
            "{p}"
        );
    }
    assert_eq!(from_peer(&e.app, KIM, complete).await, StatusCode::OK);
    for p in [no_code, wrong_code] {
        assert_eq!(
            from_peer(&e.app, TOKEN, p).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{p}"
        );
    }
    e.handle.shutdown().await;
}
