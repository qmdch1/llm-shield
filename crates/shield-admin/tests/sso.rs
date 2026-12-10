//! Single sign-on (`admin.jwt`) through the [`AdminSso`] hook: role
//! mapping, ids in the audit trail, refusals as failed logins, static
//! tokens next to it, `admin.allowed_ips`, no TOTP step.
//!
//! The fake authenticator stands in for the JWT verifier: a bearer token
//! `fake.<JSON claims>` is "verified" (expiry against the history's
//! clock) and mapped with the real [`shield_admin::sso::map_claims`].

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shield_admin::sso::SsoFuture;
use shield_admin::{router, AdminRole, AdminSso, AdminState, SsoAdmin};
use shield_config::{AdminConfig, AdminJwtConfig, HistoryConfig};
use shield_core::{datetime, AdminAuditOutcome, AdminAuditRecord, AdminAuditSink};
use shield_history::{HistoryHandle, HistoryOptions, HistorySink, ManualClock};
use tower::ServiceExt;

const ALICE: &str = "alice-token-0123456789abcdef";
const KIM: &str = "kim-token-0123456789abcdef";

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

fn jwt_cfg(extra: &str) -> AdminJwtConfig {
    serde_yaml::from_str(&format!(
        "issuer: https://sso.corp.local/realms/corp\n\
         audience: [llm-shield-admin]\n\
         jwks_url: https://sso.corp.local/certs\n\
         id_claim: preferred_username\n\
         role_claim: realm_access.roles\n\
         roles: {{ admin: [shield-admin], operator: [shield-ops], auditor: [shield-audit] }}\n{extra}"
    ))
    .unwrap()
}

/// Stands in for the JWT adapter of the binary.
struct FakeSso {
    cfg: AdminJwtConfig,
    clock: ManualClock,
    calls: AtomicUsize,
    /// Returned as is instead of mapping claims, when set.
    forced: Mutex<Option<SsoAdmin>>,
}

impl FakeSso {
    fn new(cfg: AdminJwtConfig, clock: ManualClock) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            clock,
            calls: AtomicUsize::new(0),
            forced: Mutex::new(None),
        })
    }
}

impl AdminSso for FakeSso {
    fn authenticate<'a>(&'a self, bearer: &'a str) -> SsoFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let claims = bearer.strip_prefix("fake.")?;
            if let Some(a) = self.forced.lock().unwrap().clone() {
                return Some(Ok(a));
            }
            let Ok(Value::Object(claims)) = serde_json::from_str::<Value>(claims) else {
                return Some(Err("malformed token".into()));
            };
            let now = datetime::unix_millis(shield_history::Clock::now(&self.clock)) / 1000;
            match claims.get("exp").and_then(Value::as_i64) {
                Some(exp) if now <= exp => {}
                _ => return Some(Err("invalid claims: exp".into())),
            }
            Some(shield_admin::sso::map_claims(&self.cfg, &claims))
        })
    }
}

fn token(claims: Value) -> String {
    format!("fake.{claims}")
}

#[derive(Default)]
struct Collect(Mutex<Vec<AdminAuditRecord>>);

impl AdminAuditSink for Collect {
    fn record(&self, r: &AdminAuditRecord) {
        self.0.lock().unwrap().push(r.clone());
    }
}

struct Resp {
    status: StatusCode,
    body: Value,
}

async fn send(app: &Router, method: Method, uri: &str, bearer: &str, peer: &str) -> Resp {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap();
    let ip: std::net::IpAddr = peer.parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::new(ip, 40000)));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

async fn get(app: &Router, uri: &str, bearer: &str, peer: &str) -> Resp {
    send(app, Method::GET, uri, bearer, peer).await
}

fn static_tokens() -> AdminConfig {
    serde_yaml::from_str(&format!(
        "tokens:\n- {{id: alice, sha256: {}}}\n- {{id: kim, sha256: {}, role: auditor}}\n",
        h(ALICE),
        h(KIM)
    ))
    .unwrap()
}

impl Env {
    /// Unix seconds `d` from now.
    fn exp_in(&self, d: Duration) -> i64 {
        datetime::unix_millis(self.sink.store().now()) / 1000 + d.as_secs() as i64
    }
}

#[tokio::test]
async fn roles_come_from_the_role_claim_and_ids_are_prefixed() {
    let e = history().await;
    let sso = FakeSso::new(jwt_cfg(""), e.clock.clone());
    let audit = Arc::new(Collect::default());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&static_tokens())
            .unwrap()
            .with_sso(sso.clone())
            .with_audit_sink(audit.clone()),
    );
    let exp = e.exp_in(Duration::from_secs(300));
    let ops = token(json!({"preferred_username": "kim.sh", "exp": exp,
        "realm_access": {"roles": ["offline_access", "shield-audit", "shield-ops"]}}));
    let r = get(&app, "/admin/whoami", &ops, "192.0.2.10").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["id"], "sso:kim.sh");
    assert_eq!(r.body["role"], "operator");
    assert_eq!(r.body["mfa"], false);
    assert!(r.body.get("mfa_session_expires_at").is_none());
    let want_exp = datetime::format_rfc3339(datetime::from_unix_millis(exp * 1000).unwrap());
    assert_eq!(r.body["expires_at"], want_exp.as_str());
    // The role decides like for static tokens.
    let r = send(
        &app,
        Method::POST,
        "/admin/audit/checkpoint",
        &ops,
        "192.0.2.10",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.body["reason"], "insufficient_role");
    assert_eq!(r.body["role"], "operator");
    // The highest matching role wins.
    let admin = token(json!({"preferred_username": "lee", "exp": exp,
        "realm_access": {"roles": ["shield-audit", "shield-admin", "shield-ops"]}}));
    let r = send(
        &app,
        Method::POST,
        "/admin/audit/checkpoint",
        &admin,
        "192.0.2.10",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // The audit trail names the administrator as sso:<id>.
    let rows = e.sink.store().admin_access_log(50).await.unwrap();
    assert!(
        rows.iter()
            .any(|r| r.admin_id == "sso:kim.sh" && r.endpoint == "GET /admin/whoami"),
        "{rows:?}"
    );
    assert!(rows.iter().any(|r| r.admin_id == "sso:kim.sh"
        && r.status == Some(403)
        && r.query
            .as_deref()
            .is_some_and(|q| q.starts_with("denied insufficient_role"))));
    assert!(rows
        .iter()
        .any(|r| r.admin_id == "sso:lee" && r.endpoint == "POST /admin/audit/checkpoint"));
    let recs = audit.0.lock().unwrap().clone();
    assert!(recs.iter().any(|r| r.admin_id.as_deref() == Some("sso:lee")
        && r.role == Some("admin")
        && r.outcome == AdminAuditOutcome::Allowed));
    assert!(recs
        .iter()
        .any(|r| r.admin_id.as_deref() == Some("sso:kim.sh")
            && r.outcome == AdminAuditOutcome::Denied));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn refused_sso_tokens_are_failed_logins() {
    let e = history().await;
    let sso = FakeSso::new(jwt_cfg(""), e.clock.clone());
    let audit = Arc::new(Collect::default());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&static_tokens())
            .unwrap()
            .with_sso(sso.clone())
            .with_audit_sink(audit.clone()),
    );
    let exp = e.exp_in(Duration::from_secs(60));
    let unknown = get(&app, "/admin/status", "no-such-token-at-all", "192.0.2.20").await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    let no_role = token(json!({"preferred_username": "kim", "exp": exp,
        "realm_access": {"roles": ["employees"]}}));
    let r = get(&app, "/admin/status", &no_role, "192.0.2.20").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Same answer as an unknown token: the reason is in the server log
    // only.
    assert_eq!(r.body, unknown.body);
    // Expired (the verifier's decision).
    let good = token(json!({"preferred_username": "kim", "exp": exp,
        "realm_access": {"roles": ["shield-ops"]}}));
    assert_eq!(
        get(&app, "/admin/status", &good, "192.0.2.20").await.status,
        StatusCode::OK
    );
    e.clock.advance(Duration::from_secs(61));
    let r = get(&app, "/admin/status", &good, "192.0.2.20").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body, unknown.body);
    // Unauthenticated in the audit trail (admin id `-`).
    let recs = audit.0.lock().unwrap().clone();
    assert!(recs
        .iter()
        .any(|r| r.outcome == AdminAuditOutcome::Unauthenticated && r.admin_id.is_none()));
    assert!(!recs
        .iter()
        .any(|r| r.admin_id.as_deref() == Some("sso:kim") && r.status == 401));
    // Counted: 3 failures so far (unknown, no role, expired); 7 more and
    // the client is locked out, also for a valid static token.
    for _ in 0..7 {
        assert_eq!(
            get(&app, "/admin/status", &no_role, "192.0.2.20")
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        get(&app, "/admin/status", ALICE, "192.0.2.20").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        get(&app, "/admin/status", ALICE, "192.0.2.21").await.status,
        StatusCode::OK
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn static_tokens_keep_working_and_never_reach_the_authenticator() {
    let e = history().await;
    let sso = FakeSso::new(jwt_cfg(""), e.clock.clone());
    let state = AdminState::new(e.sink.clone())
        .with_access_config(&static_tokens())
        .unwrap()
        .with_sso(sso.clone());
    let app = router(state.clone());
    let r = get(&app, "/admin/whoami", ALICE, "192.0.2.30").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["id"], "alice");
    let r = get(&app, "/admin/whoami", KIM, "192.0.2.30").await;
    assert_eq!(r.body["role"], "auditor");
    assert_eq!(sso.calls.load(Ordering::SeqCst), 0);
    // An unknown token is asked about (and refused: not one of its own).
    assert_eq!(
        get(&app, "/admin/status", "something-else", "192.0.2.30")
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(sso.calls.load(Ordering::SeqCst), 1);
    // A reload of the token set keeps single sign-on.
    let p = state.access().prepare_config(&static_tokens()).unwrap();
    state.access().install(p);
    assert!(state.access().has_sso());
    let exp = e.exp_in(Duration::from_secs(60));
    let t = token(json!({"preferred_username": "kim", "exp": exp,
        "realm_access": {"roles": "shield-audit"}}));
    assert_eq!(
        get(&app, "/admin/status", &t, "192.0.2.30").await.status,
        StatusCode::OK
    );
    // Turned off: refused like any unknown token.
    state.access().set_sso(None);
    assert!(!state.access().has_sso());
    assert_eq!(
        get(&app, "/admin/status", &t, "192.0.2.30").await.status,
        StatusCode::UNAUTHORIZED
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn without_single_sign_on_nothing_changes() {
    let e = history().await;
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&static_tokens())
            .unwrap(),
    );
    let exp = e.exp_in(Duration::from_secs(60));
    let t = token(json!({"preferred_username": "kim", "exp": exp,
        "realm_access": {"roles": ["shield-admin"]}}));
    let r = get(&app, "/admin/status", &t, "192.0.2.35").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body, json!({"error": "unauthorized"}));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn require_amr_is_enforced_and_shown_as_mfa() {
    let e = history().await;
    let sso = FakeSso::new(jwt_cfg("require_amr: [mfa, otp]\n"), e.clock.clone());
    let app = router(AdminState::new(e.sink.clone()).with_sso(sso));
    let exp = e.exp_in(Duration::from_secs(60));
    let pwd = token(
        json!({"preferred_username": "kim", "exp": exp, "amr": ["pwd"],
        "realm_access": {"roles": ["shield-ops"]}}),
    );
    assert_eq!(
        get(&app, "/admin/whoami", &pwd, "192.0.2.40").await.status,
        StatusCode::UNAUTHORIZED
    );
    let otp = token(
        json!({"preferred_username": "kim", "exp": exp, "amr": ["pwd", "otp"],
        "realm_access": {"roles": ["shield-ops"]}}),
    );
    let r = get(&app, "/admin/whoami", &otp, "192.0.2.40").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["mfa"], true);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn allowed_ips_apply_and_there_is_no_totp_step() {
    let e = history().await;
    let sso = FakeSso::new(jwt_cfg(""), e.clock.clone());
    let mut cfg = static_tokens();
    cfg.allowed_ips = vec!["10.0.0.0/8".parse().unwrap()];
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg)
            .unwrap()
            .with_sso(sso.clone()),
    );
    let exp = e.exp_in(Duration::from_secs(60));
    let t = token(json!({"preferred_username": "kim", "exp": exp,
        "realm_access": {"roles": ["shield-ops"]}}));
    let r = get(&app, "/admin/status", &t, "192.0.2.50").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.body["reason"], "ip_not_allowed");
    // Refused before the token is looked at.
    assert_eq!(sso.calls.load(Ordering::SeqCst), 0);
    // Inside: works without any one-time code.
    assert_eq!(
        get(&app, "/admin/status", &t, "10.1.2.3").await.status,
        StatusCode::OK
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn an_authenticator_cannot_hand_out_static_ids() {
    let e = history().await;
    let sso = FakeSso::new(jwt_cfg(""), e.clock.clone());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&static_tokens())
            .unwrap()
            .with_sso(sso.clone()),
    );
    for id in ["alice", "sso:", "sso:a\nb"] {
        *sso.forced.lock().unwrap() = Some(SsoAdmin {
            id: id.into(),
            role: AdminRole::Admin,
            expires_at: None,
            mfa: false,
        });
        let r = get(&app, "/admin/whoami", "fake.{}", "192.0.2.60").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{id:?}");
    }
    e.handle.shutdown().await;
}
