//! Roles, expiry, source networks, `whoami`, the audit sink and the
//! reload of the access model.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use shield_admin::{rbac, router, AdminRole, AdminState, AdminToken, ENV_TOKEN_ID};
use shield_config::{AdminConfig, HistoryConfig};
use shield_core::{AdminAuditOutcome, AdminAuditRecord, AdminAuditSink};
use shield_history::{HistoryHandle, HistoryOptions, HistorySink, ManualClock};
use tower::ServiceExt;

const ADMIN: &str = "admin-token-0123456789";
const OPERATOR: &str = "operator-token-0123456789";
const AUDITOR: &str = "auditor-token-0123456789";

fn h(t: &str) -> String {
    hex::encode(Sha256::digest(t.as_bytes()))
}

struct Env {
    _dir: tempfile::TempDir,
    sink: Arc<HistorySink>,
    handle: HistoryHandle,
    clock: ManualClock,
}

async fn history() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    let clock = ManualClock::fixed();
    let (sink, handle) = shield_history::start_with(
        &cfg,
        HistoryOptions {
            retention_interval: None,
            clock: Arc::new(clock.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    Env {
        _dir: dir,
        sink,
        handle,
        clock,
    }
}

/// `admin:` section from YAML (the configuration format).
fn admin_cfg(yaml: &str) -> AdminConfig {
    serde_yaml::from_str(yaml).unwrap()
}

/// The three role tokens (the admin one without a `role`: the default).
fn three_roles() -> AdminConfig {
    admin_cfg(&format!(
        "tokens:\n\
         - {{id: alice, sha256: {}}}\n\
         - {{id: oscar, sha256: {}, role: operator}}\n\
         - {{id: audrey, sha256: {}, role: auditor}}\n",
        h(ADMIN),
        h(OPERATOR),
        h(AUDITOR)
    ))
}

#[derive(Default)]
struct Collect(Mutex<Vec<AdminAuditRecord>>);

impl AdminAuditSink for Collect {
    fn record(&self, r: &AdminAuditRecord) {
        self.0.lock().unwrap().push(r.clone());
    }
}

impl Collect {
    fn take(&self) -> Vec<AdminAuditRecord> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

struct Resp {
    status: StatusCode,
    body: Value,
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    peer: Option<&str>,
    extra: &[(&str, &str)],
) -> Resp {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let mut req = b.body(Body::empty()).unwrap();
    if let Some(p) = peer {
        let addr: SocketAddr = match p.parse::<std::net::IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, 40000),
            Err(_) => p.parse().unwrap(),
        };
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));
    }
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

async fn get(app: &Router, uri: &str, token: &str, peer: &str) -> Resp {
    send(app, Method::GET, uri, Some(token), Some(peer), &[]).await
}

/// A concrete path for a route template.
fn concrete(template: &str) -> String {
    template
        .replace("{id}", "nope")
        .replace("{target}", "ip:198.51.100.9")
}

#[tokio::test]
async fn role_route_matrix() {
    let e = history().await;
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&three_roles())
            .unwrap(),
    );
    let roles = [
        (AdminRole::Auditor, AUDITOR),
        (AdminRole::Operator, OPERATOR),
        (AdminRole::Admin, ADMIN),
    ];
    let rank = |r: AdminRole| match r {
        AdminRole::Auditor => 0,
        AdminRole::Operator => 1,
        AdminRole::Admin => 2,
    };
    for (method, template, required) in rbac::PERMISSIONS {
        let method: Method = method.parse().unwrap();
        let uri = concrete(template);
        for (role, token) in roles {
            let r = send(
                &app,
                method.clone(),
                &uri,
                Some(token),
                Some("127.0.0.1"),
                &[],
            )
            .await;
            if rank(role) >= rank(*required) {
                assert_ne!(
                    r.status,
                    StatusCode::FORBIDDEN,
                    "{method} {uri} as {role:?}: {}",
                    r.body
                );
                assert_ne!(r.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            } else {
                assert_eq!(
                    r.status,
                    StatusCode::FORBIDDEN,
                    "{method} {uri} as {role:?}"
                );
                assert_eq!(r.body["reason"], "insufficient_role");
                assert_eq!(r.body["required_role"], required.as_str());
                assert_eq!(r.body["role"], role.as_str());
                // Nothing else.
                assert_eq!(r.body.as_object().unwrap().len(), 4, "{}", r.body);
            }
        }
    }
    // Spot checks of the brief's table.
    for (m, uri, role, want_forbidden) in [
        (Method::GET, "/admin/metrics", AUDITOR, false),
        (Method::POST, "/admin/audit/verify", AUDITOR, false),
        (Method::POST, "/admin/reload", AUDITOR, true),
        (Method::POST, "/admin/reload", OPERATOR, false),
        (Method::POST, "/admin/blocks", AUDITOR, true),
        (Method::POST, "/admin/notify/targets", OPERATOR, true),
        (
            Method::POST,
            "/admin/notify/targets/x/test",
            OPERATOR,
            false,
        ),
        (Method::POST, "/admin/audit/checkpoint", OPERATOR, true),
        (Method::POST, "/admin/audit/checkpoint", ADMIN, false),
        (Method::POST, "/admin/session/end", AUDITOR, false),
    ] {
        let r = send(&app, m.clone(), uri, Some(role), Some("127.0.0.1"), &[]).await;
        assert_eq!(
            r.status == StatusCode::FORBIDDEN,
            want_forbidden,
            "{m} {uri}"
        );
    }
    // Deny by default: unrouted paths and unserved methods need admin.
    let r = get(&app, "/admin/not-a-route", AUDITOR, "127.0.0.1").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.body["required_role"], "admin");
    let r = get(&app, "/admin/not-a-route", ADMIN, "127.0.0.1").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = send(
        &app,
        Method::PUT,
        "/admin/events",
        Some(OPERATOR),
        Some("127.0.0.1"),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(
        &app,
        Method::PUT,
        "/admin/events",
        Some(ADMIN),
        Some("127.0.0.1"),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    // HEAD counts as GET.
    let r = send(
        &app,
        Method::HEAD,
        "/admin/status",
        Some(AUDITOR),
        Some("127.0.0.1"),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn default_role_is_admin_and_existing_builders_stay_admin() {
    let e = history().await;
    let cfg = admin_cfg(&format!("tokens:\n- {{id: old, sha256: {}}}\n", h(ADMIN)));
    assert_eq!(cfg.tokens[0].role, AdminRole::Admin);
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg)
            .unwrap()
            .with_hashed_tokens(vec![("hashed", h(OPERATOR))])
            .unwrap()
            .with_token("plain", AUDITOR),
    );
    for t in [ADMIN, OPERATOR, AUDITOR] {
        let r = send(
            &app,
            Method::POST,
            "/admin/audit/checkpoint",
            Some(t),
            Some("127.0.0.1"),
            &[],
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let r = get(&app, "/admin/whoami", t, "127.0.0.1").await;
        assert_eq!(r.body["role"], "admin");
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn expiry_is_checked_per_request_and_counts_as_a_failed_login() {
    let e = history().await;
    let now = e.sink.store().now();
    let in_1h = shield_core::datetime::format_rfc3339(shield_core::datetime::saturating_add(
        now,
        shield_core::datetime::SignedDuration::hours(1),
    ));
    let cfg = admin_cfg(&format!(
        "tokens:\n\
         - {{id: temp, sha256: {}, role: operator, expires_at: \"{in_1h}\"}}\n\
         - {{id: alice, sha256: {}}}\n",
        h(OPERATOR),
        h(ADMIN)
    ));
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg)
            .unwrap(),
    );
    // Not yet expired: works, and whoami shows the expiry.
    let r = get(&app, "/admin/whoami", OPERATOR, "192.0.2.10").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["id"], "temp");
    assert_eq!(r.body["expires_at"], in_1h.as_str());

    // The clock passes expires_at, no reload: same answer as an unknown token.
    e.clock.advance(Duration::from_secs(3600));
    let expired = get(&app, "/admin/whoami", OPERATOR, "192.0.2.10").await;
    let unknown = get(&app, "/admin/whoami", "no-such-token-at-all", "192.0.2.11").await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    assert_eq!(expired.body, unknown.body);
    assert!(!expired.body.to_string().contains("expire"));

    // Expired attempts count toward the lockout: 9 more and the client is
    // locked out, also for a valid token.
    for _ in 0..9 {
        let r = get(&app, "/admin/status", OPERATOR, "192.0.2.10").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let r = get(&app, "/admin/status", ADMIN, "192.0.2.10").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // Other clients are not affected.
    let r = get(&app, "/admin/status", ADMIN, "192.0.2.12").await;
    assert_eq!(r.status, StatusCode::OK);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn global_allowed_ips_reject_before_authentication() {
    let e = history().await;
    let mut cfg = three_roles();
    cfg.allowed_ips = vec![
        "10.0.0.0/8".parse().unwrap(),
        "2001:db8::/32".parse().unwrap(),
    ];
    let sink = Arc::new(Collect::default());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg)
            .unwrap()
            .with_audit_sink(sink.clone()),
    );
    for peer in ["10.1.2.3", "::ffff:10.1.2.3", "2001:db8::5"] {
        assert_eq!(
            get(&app, "/admin/status", AUDITOR, peer).await.status,
            StatusCode::OK,
            "{peer}"
        );
    }
    // Outside: 403 for a valid token, an invalid one and none at all; the
    // answer never depends on the token.
    let valid = get(&app, "/admin/status", ADMIN, "192.0.2.1").await;
    let invalid = get(&app, "/admin/status", "wrong-token", "192.0.2.1").await;
    let none = send(
        &app,
        Method::GET,
        "/admin/status",
        None,
        Some("192.0.2.1"),
        &[],
    )
    .await;
    let v6 = get(&app, "/admin/status", ADMIN, "2001:db9::1").await;
    let mapped = get(&app, "/admin/status", ADMIN, "::ffff:192.0.2.1").await;
    for r in [&valid, &invalid, &none, &v6, &mapped] {
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.body, valid.body);
    }
    assert_eq!(valid.body["reason"], "ip_not_allowed");
    // No ConnectInfo: fail closed.
    let r = send(&app, Method::GET, "/admin/status", Some(ADMIN), None, &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // A flood from outside: refused before the token is looked at, so no
    // failed logins (no unauthenticated record below).
    for _ in 0..20 {
        get(&app, "/admin/status", "wrong-token", "192.0.2.1").await;
    }
    // Rate limited: one audit row and one sink record for all of these.
    let rows = e.sink.store().admin_access_log(100).await.unwrap();
    let rejected: Vec<_> = rows.iter().filter(|r| r.admin_id == "-").collect();
    assert_eq!(rejected.len(), 1, "{rows:?}");
    assert!(rejected[0]
        .query
        .as_deref()
        .unwrap()
        .contains("ip_not_allowed"));
    let recs = sink.take();
    let rej: Vec<_> = recs
        .iter()
        .filter(|r| r.outcome == AdminAuditOutcome::Rejected)
        .collect();
    assert_eq!(rej.len(), 1, "{recs:?}");
    assert_eq!(rej[0].status, 403);
    assert_eq!(rej[0].admin_id, None);
    assert_eq!(rej[0].peer.to_string(), "192.0.2.1");
    assert!(!recs
        .iter()
        .any(|r| r.outcome == AdminAuditOutcome::Unauthenticated));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn token_allowed_ips_deny_after_authentication() {
    let e = history().await;
    let cfg = admin_cfg(&format!(
        "tokens:\n\
         - {{id: lan, sha256: {}, allowed_ips: [192.0.2.0/24, \"2001:db8:1::/48\"]}}\n\
         - {{id: mapped, sha256: {}, allowed_ips: [\"::ffff:198.51.100.0/120\"]}}\n",
        h(ADMIN),
        h(OPERATOR)
    ));
    let sink = Arc::new(Collect::default());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg)
            .unwrap()
            .with_audit_sink(sink.clone()),
    );
    for peer in ["192.0.2.5", "::ffff:192.0.2.5", "2001:db8:1:2::9"] {
        assert_eq!(
            get(&app, "/admin/status", ADMIN, peer).await.status,
            StatusCode::OK,
            "{peer}"
        );
    }
    // A mapped network in the config matches a plain IPv4 peer.
    assert_eq!(
        get(&app, "/admin/status", OPERATOR, "198.51.100.7")
            .await
            .status,
        StatusCode::OK
    );
    for peer in ["198.51.100.1", "2001:db8:2::1", "::ffff:203.0.113.1"] {
        let r = get(&app, "/admin/events?limit=1", ADMIN, peer).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{peer}");
        assert_eq!(r.body["reason"], "token_ip_not_allowed");
    }
    // Denied requests are in the audit trail with the admin id.
    let rows = e.sink.store().admin_access_log(100).await.unwrap();
    let denied: Vec<_> = rows
        .iter()
        .filter(|r| r.admin_id == "lan" && r.status == Some(403))
        .collect();
    assert_eq!(denied.len(), 3, "{rows:?}");
    for r in &denied {
        assert_eq!(r.endpoint, "GET /admin/events");
        let q = r.query.as_deref().unwrap();
        assert!(q.starts_with("denied token_ip_not_allowed"), "{q}");
        assert!(q.ends_with("; query=limit=1"), "{q}");
    }
    let recs = sink.take();
    let d: Vec<_> = recs
        .iter()
        .filter(|r| r.outcome == AdminAuditOutcome::Denied)
        .collect();
    assert_eq!(d.len(), 3);
    assert_eq!(d[0].admin_id.as_deref(), Some("lan"));
    assert_eq!(d[0].role, Some("admin"));
    assert_eq!(d[0].query, "limit=1");
    e.handle.shutdown().await;
}

#[tokio::test]
async fn denied_role_is_audited_and_queryable() {
    let e = history().await;
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&three_roles())
            .unwrap(),
    );
    let r = send(
        &app,
        Method::POST,
        "/admin/reload",
        Some(AUDITOR),
        Some("127.0.0.1"),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(
        &app,
        Method::POST,
        "/admin/blocks",
        Some(AUDITOR),
        Some("127.0.0.1"),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // An auditor can read who was denied what.
    let r = get(&app, "/admin/audit/access-log", AUDITOR, "127.0.0.1").await;
    assert_eq!(r.status, StatusCode::OK);
    let denied: Vec<&Value> = r.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["admin_id"] != "-" && row["status"] == 403)
        .collect();
    assert_eq!(denied.len(), 2, "{}", r.body);
    assert_eq!(denied[0]["admin_id"], "audrey");
    assert_eq!(denied[0]["endpoint"], "POST /admin/blocks");
    assert_eq!(
        denied[0]["query"],
        "denied insufficient_role: required=operator role=auditor"
    );
    // Every row says where the request came from.
    assert_eq!(denied[0]["client_ip"], "127.0.0.1");
    assert!(
        r.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["client_ip"] == "127.0.0.1"),
        "{}",
        r.body
    );
    // A denied state-changing request has no intent row (it never ran).
    let rows = e.sink.store().admin_access_log(100).await.unwrap();
    assert!(!rows
        .iter()
        .any(|r| r.endpoint == "POST /admin/blocks" && r.status.is_none()));
    // The chain stays valid.
    let r = get(&app, "/admin/audit/verify", AUDITOR, "127.0.0.1").await;
    assert_eq!(r.body["ok"], true, "{}", r.body);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn whoami_lists_the_permissions_of_the_role() {
    let e = history().await;
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&three_roles())
            .unwrap(),
    );
    let r = get(&app, "/admin/whoami", AUDITOR, "127.0.0.1").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["id"], "audrey");
    assert_eq!(r.body["role"], "auditor");
    assert_eq!(r.body["expires_at"], Value::Null);
    let perms: Vec<String> = serde_json::from_value(r.body["permissions"].clone()).unwrap();
    assert_eq!(perms, rbac::permissions_of(AdminRole::Auditor));
    assert!(perms.contains(&"GET /admin/events/{id}".to_string()));
    assert!(perms.contains(&"POST /admin/audit/verify".to_string()));
    assert!(!perms.iter().any(|p| p == "POST /admin/reload"));
    let r = get(&app, "/admin/whoami", ADMIN, "127.0.0.1").await;
    assert_eq!(r.body["role"], "admin");
    assert_eq!(
        r.body["permissions"].as_array().unwrap().len(),
        rbac::PERMISSIONS.len()
    );
    // id, role, expires_at, mfa (no second factor: no session field),
    // permissions, previous_access (the admin's first request: none).
    assert_eq!(r.body["mfa"], false);
    assert_eq!(r.body["previous_access"], Value::Null);
    assert_eq!(r.body.as_object().unwrap().len(), 6);
    assert!(perms.contains(&"POST /admin/session/end".to_string()));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn notify_target_urls_are_redacted_below_admin() {
    let e = history().await;
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&three_roles())
            .unwrap(),
    );
    e.sink
        .store()
        .create_target(
            &serde_json::from_value(serde_json::json!({
                "url": "https://hooks.example.com/services/T0/B0/SECRETPATH?token=abc",
                "secret": "hmac-secret-value"
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    for (t, redacted) in [(AUDITOR, true), (OPERATOR, true), (ADMIN, false)] {
        let r = get(&app, "/admin/notify/targets", t, "127.0.0.1").await;
        assert_eq!(r.status, StatusCode::OK);
        let all = r.body.to_string();
        assert!(!all.contains("hmac-secret-value"), "{all}");
        assert_eq!(r.body["items"][0]["has_secret"], true);
        assert_eq!(!all.contains("SECRETPATH"), redacted, "{all}");
        if redacted {
            assert_eq!(r.body["items"][0]["url"], "https://hooks.example.com/...");
            assert_eq!(r.body["items"][0]["url_redacted"], true);
        }
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn audit_sink_gets_one_record_per_request_for_every_outcome() {
    let e = history().await;
    let sink = Arc::new(Collect::default());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&three_roles())
            .unwrap()
            .with_audit_sink(sink.clone()),
    );
    // Allowed.
    let r = get(&app, "/admin/events?limit=2", AUDITOR, "192.0.2.20").await;
    assert_eq!(r.status, StatusCode::OK);
    let recs = sink.take();
    assert_eq!(recs.len(), 1);
    let a = &recs[0];
    assert_eq!(a.outcome, AdminAuditOutcome::Allowed);
    assert_eq!(a.admin_id.as_deref(), Some("audrey"));
    assert_eq!(a.role, Some("auditor"));
    assert_eq!(a.peer.to_string(), "192.0.2.20");
    assert_eq!(a.method, "GET");
    assert_eq!(a.endpoint, "/admin/events");
    assert_eq!(a.query, "limit=2");
    assert_eq!(a.status, 200);
    assert_eq!(a.ts, e.sink.store().now());
    // Allowed with a handler error status: one record (not two for the
    // intent row of a state-changing request).
    let r = send(
        &app,
        Method::POST,
        "/admin/reload",
        Some(OPERATOR),
        Some("192.0.2.20"),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    let recs = sink.take();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].outcome, AdminAuditOutcome::Allowed);
    assert_eq!(recs[0].status, 503);
    // Denied.
    send(
        &app,
        Method::POST,
        "/admin/reload",
        Some(AUDITOR),
        Some("192.0.2.20"),
        &[],
    )
    .await;
    let recs = sink.take();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].outcome, AdminAuditOutcome::Denied);
    assert_eq!(recs[0].status, 403);
    assert_eq!(recs[0].admin_id.as_deref(), Some("audrey"));
    // Unauthenticated: rate limited (one record for a burst).
    for _ in 0..5 {
        let r = get(&app, "/admin/status", "wrong-secret-token", "192.0.2.30").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let recs = sink.take();
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].outcome, AdminAuditOutcome::Unauthenticated);
    assert_eq!(recs[0].status, 401);
    assert_eq!(recs[0].admin_id, None);
    assert_eq!(recs[0].role, None);
    // Rejected before authentication (browser signal): rate limited too.
    for _ in 0..5 {
        let r = send(
            &app,
            Method::GET,
            "/admin/status",
            Some(ADMIN),
            Some("192.0.2.40"),
            &[("origin", "http://evil.example")],
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    let recs = sink.take();
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].outcome, AdminAuditOutcome::Rejected);
    assert_eq!(recs[0].admin_id, None);
    // No record ever holds a token.
    let rows = e.sink.store().admin_access_log(100).await.unwrap();
    for t in [ADMIN, OPERATOR, AUDITOR, "wrong-secret-token"] {
        assert!(!format!("{rows:?}").contains(t));
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn audit_sink_records_never_contain_tokens() {
    let e = history().await;
    let sink = Arc::new(Collect::default());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&three_roles())
            .unwrap()
            .with_audit_sink(sink.clone()),
    );
    get(&app, "/admin/status", ADMIN, "192.0.2.1").await;
    get(&app, "/admin/status", "bad-token-value-xyz", "192.0.2.2").await;
    send(
        &app,
        Method::POST,
        "/admin/audit/checkpoint",
        Some(AUDITOR),
        Some("192.0.2.3"),
        &[],
    )
    .await;
    let recs = sink.take();
    assert_eq!(recs.len(), 3);
    let all = format!("{recs:?}");
    for t in [ADMIN, AUDITOR, "bad-token-value-xyz", "Bearer"] {
        assert!(!all.contains(t), "{all}");
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn reload_swaps_roles_expiry_and_networks_together() {
    let e = history().await;
    let state = AdminState::new(e.sink.clone())
        .with_access_config(&three_roles())
        .unwrap()
        .with_token(ENV_TOKEN_ID, "environment-token-0123");
    let access = state.access();
    let app = router(state);
    let lan = "192.0.2.5";
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/admin/reload",
            Some(AUDITOR),
            Some(lan),
            &[]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    // New configuration: audrey becomes operator, oscar expires in the
    // past, alice is limited to another network, a global network list.
    let past = shield_core::datetime::format_rfc3339(shield_core::datetime::saturating_sub(
        e.sink.store().now(),
        shield_core::datetime::SignedDuration::hours(1),
    ));
    let next = admin_cfg(&format!(
        "allowed_ips: [192.0.2.0/24, 198.51.100.0/24]\n\
         tokens:\n\
         - {{id: alice, sha256: {}, allowed_ips: [198.51.100.0/24]}}\n\
         - {{id: oscar, sha256: {}, role: operator, expires_at: \"{past}\"}}\n\
         - {{id: audrey, sha256: {}, role: operator}}\n",
        h(ADMIN),
        h(OPERATOR),
        h(AUDITOR)
    ));
    let prepared = access.prepare_config(&next).unwrap();
    assert_eq!(prepared.expired_ids(e.sink.store().now()), vec!["oscar"]);
    // Nothing changes before the install.
    assert!(access.allowed_ips().is_empty());
    assert_eq!(
        get(&app, "/admin/status", ADMIN, lan).await.status,
        StatusCode::OK
    );
    access.install(prepared);

    assert_eq!(access.allowed_ips().len(), 2);
    let r = send(
        &app,
        Method::POST,
        "/admin/reload",
        Some(AUDITOR),
        Some(lan),
        &[],
    )
    .await;
    assert_ne!(r.status, StatusCode::FORBIDDEN, "audrey is operator now");
    assert_eq!(
        get(&app, "/admin/status", OPERATOR, lan).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(&app, "/admin/status", ADMIN, lan).await.body["reason"],
        "token_ip_not_allowed"
    );
    assert_eq!(
        get(&app, "/admin/status", ADMIN, "198.51.100.3")
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        get(&app, "/admin/status", ADMIN, "203.0.113.1").await.body["reason"],
        "ip_not_allowed"
    );
    // The env token is kept (and bound by the global list like any other).
    assert_eq!(
        get(&app, "/admin/whoami", "environment-token-0123", lan)
            .await
            .body["id"],
        "env"
    );

    // Invalid sets leave everything as it is.
    let dup = admin_cfg(&format!(
        "tokens:\n- {{id: a, sha256: {}}}\n- {{id: a, sha256: {}}}\n",
        h("1"),
        h("2")
    ));
    assert!(access.prepare_config(&dup).is_err());
    let reserved = admin_cfg(&format!("tokens:\n- {{id: env, sha256: {}}}\n", h("1")));
    let err = access.prepare_config(&reserved).err().unwrap();
    assert!(err.contains("reserved"), "{err}");
    assert!(access.prepare(vec![("env", h("1"))], &[]).is_err());
    assert_eq!(access.allowed_ips().len(), 2);
    assert_eq!(access.token_ids(), vec!["env", "alice", "oscar", "audrey"]);

    // The legacy `prepare` keeps the running networks.
    let legacy = access
        .prepare(vec![("bob", h("bob-token-0123456"))], &[])
        .unwrap();
    access.install(legacy);
    assert_eq!(access.allowed_ips().len(), 2);
    assert_eq!(access.token_ids(), vec!["env", "bob"]);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn env_token_id_is_reserved_for_the_environment_variable() {
    let e = history().await;
    let cfg = admin_cfg(&format!("tokens:\n- {{id: env, sha256: {}}}\n", h(ADMIN)));
    let err = AdminState::new(e.sink.clone())
        .with_access_config(&cfg)
        .err()
        .unwrap();
    assert!(err.contains("reserved"), "{err}");
    assert!(AdminState::new(e.sink.clone())
        .with_hashed_tokens(vec![("env", h(ADMIN))])
        .is_err());
    // The environment token: id env, role admin, no expiry.
    let app = router(AdminState::new(e.sink.clone()).with_token(ENV_TOKEN_ID, ADMIN));
    let r = get(&app, "/admin/whoami", ADMIN, "127.0.0.1").await;
    assert_eq!(r.body["id"], "env");
    assert_eq!(r.body["role"], "admin");
    assert_eq!(r.body["expires_at"], Value::Null);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn tokens_built_in_code_carry_role_expiry_and_networks() {
    let e = history().await;
    let t = AdminToken::from_plain("svc", AUDITOR)
        .with_role(AdminRole::Auditor)
        .with_allowed_ips(["10.0.0.0/8".parse().unwrap()]);
    assert_eq!(t.role(), AdminRole::Auditor);
    let app = router(AdminState::new(e.sink.clone()).with_admin_token(t));
    assert_eq!(
        get(&app, "/admin/status", AUDITOR, "10.2.3.4").await.status,
        StatusCode::OK
    );
    assert_eq!(
        get(&app, "/admin/status", AUDITOR, "192.0.2.1")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let r = send(
        &app,
        Method::POST,
        "/admin/reload",
        Some(AUDITOR),
        Some("10.2.3.4"),
        &[],
    )
    .await;
    assert_eq!(r.body["required_role"], "operator");
    e.handle.shutdown().await;
}

/// A request path may hold non-ASCII text (the URI parser lets UTF-8
/// through), which a client controls: bidi overrides, zero-width or
/// look-alike characters could make an audit row read as another endpoint
/// wherever it is shown. Rows and audit-sink records keep such bytes
/// percent-encoded (lossless; ASCII paths are unchanged).
#[tokio::test]
async fn audit_rows_keep_non_ascii_path_bytes_encoded() {
    let e = history().await;
    let sink = Arc::new(Collect::default());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&three_roles())
            .unwrap()
            .with_audit_sink(sink.clone()),
    );
    let r = get(&app, "/admin/events/\u{202e}gnp.exe", AUDITOR, "127.0.0.1").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    let r = send(
        &app,
        Method::POST,
        "/admin/blocks/user:\u{a0}x/release",
        Some(AUDITOR),
        Some("127.0.0.1"),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let rows = e.sink.store().admin_access_log(100).await.unwrap();
    let endpoints: Vec<&str> = rows.iter().map(|r| r.endpoint.as_str()).collect();
    assert!(
        endpoints.contains(&"GET /admin/events/%E2%80%AEgnp.exe"),
        "{endpoints:?}"
    );
    assert!(
        endpoints.contains(&"POST /admin/blocks/user:%C2%A0x/release"),
        "{endpoints:?}"
    );
    assert!(endpoints.iter().all(|e| e.is_ascii()), "{endpoints:?}");
    let records = sink.take();
    assert_eq!(records.len(), 2);
    assert!(
        records.iter().all(|r| r.endpoint.is_ascii()),
        "{:?}",
        records.iter().map(|r| &r.endpoint).collect::<Vec<_>>()
    );
    assert_eq!(records[0].endpoint, "/admin/events/%E2%80%AEgnp.exe");
    // ASCII paths are kept as they are (also their own percent escapes).
    let r = get(&app, "/admin/events/a%20b", AUDITOR, "127.0.0.1").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let rows = e.sink.store().admin_access_log(100).await.unwrap();
    assert!(rows.iter().any(|r| r.endpoint == "GET /admin/events/a%20b"));
    e.handle.shutdown().await;
}
