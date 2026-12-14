//! Second factor of admin tokens (TOTP, `admin.tokens[].totp_secret_file`,
//! `admin.mfa.session_minutes`): codes, replay, sessions, lockout, audit,
//! unusable secret files and reloads. Time comes from the history's
//! manual clock (no sleeping).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use shield_admin::totp::{self, TotpSecret};
use shield_admin::{router, AdminState, AdminToken, ENV_TOKEN_ID};
use shield_config::{AdminConfig, HistoryConfig};
use shield_core::{datetime, AdminAuditOutcome, AdminAuditRecord, AdminAuditSink};
use shield_history::{HistoryHandle, HistoryOptions, HistorySink, ManualClock};
use tower::ServiceExt;

const KIM: &str = "kim-token-0123456789abcdef";
const ALICE: &str = "alice-token-0123456789abcdef";
const AUDREY: &str = "audrey-token-0123456789abcdef";
/// 20 bytes, base32 (as an authenticator app shows it: groups, lower case).
const SECRET_A: &str = "jbsw y3dp ehpk 3pxp jbsw y3dp ehpk 3pxp";
const SECRET_B: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn h(t: &str) -> String {
    hex::encode(Sha256::digest(t.as_bytes()))
}

struct Env {
    dir: tempfile::TempDir,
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
        dir,
        sink,
        handle,
        clock,
    }
}

impl Env {
    /// Writes a secret file (mode 0600) in the test directory.
    fn secret_file(&self, name: &str, text: &str) -> PathBuf {
        let p = self.dir.path().join(name);
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, text).unwrap();
        set_mode(&p, 0o600);
        p
    }

    fn unix(&self) -> u64 {
        u64::try_from(datetime::unix_millis(self.sink.store().now()) / 1000).unwrap()
    }

    /// The code of `secret` at the current step.
    fn code(&self, secret: &str) -> String {
        TotpSecret::from_base32(secret)
            .unwrap()
            .code_at(self.unix())
    }

    /// The code of `secret` `delta` steps from the current one.
    fn code_off(&self, secret: &str, delta: i64) -> String {
        let step = totp::step_of(self.unix()) as i64 + delta;
        TotpSecret::from_base32(secret)
            .unwrap()
            .code_at_step(step as u64)
    }

    /// A well-formed code that is none of the window's codes of `secret`.
    fn wrong_code(&self, secret: &str) -> String {
        let window: Vec<String> = (-1..=1).map(|d| self.code_off(secret, d)).collect();
        ["000000", "111111", "222222", "333333"]
            .into_iter()
            .find(|c| !window.iter().any(|w| w == c))
            .unwrap()
            .to_string()
    }

    fn rfc3339_in(&self, d: Duration) -> String {
        datetime::format_rfc3339(datetime::saturating_add(
            self.sink.store().now(),
            datetime::duration_from_std(d).unwrap(),
        ))
    }
}

fn set_mode(p: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = (p, mode);
}

fn admin_cfg(yaml: &str) -> AdminConfig {
    serde_yaml::from_str(yaml).unwrap()
}

/// kim (operator, TOTP `file`), alice (admin, no second factor), audrey
/// (auditor, TOTP `file`).
fn cfg_with(file: &Path, extra: &str) -> AdminConfig {
    admin_cfg(&format!(
        "tokens:\n\
         - {{id: kim, sha256: {}, role: operator, totp_secret_file: '{}'}}\n\
         - {{id: alice, sha256: {}}}\n\
         - {{id: audrey, sha256: {}, role: auditor, totp_secret_file: '{}'}}\n{extra}",
        h(KIM),
        file.display(),
        h(ALICE),
        h(AUDREY),
        file.display(),
    ))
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
    www_authenticate: Option<String>,
    body: Value,
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: &str,
    peer: Option<&str>,
    otp: &[&str],
) -> Resp {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    for code in otp {
        b = b.header("x-shield-otp", *code);
    }
    let mut req = b.body(Body::empty()).unwrap();
    if let Some(p) = peer {
        let ip: std::net::IpAddr = p.parse().unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::new(ip, 40000)));
    }
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let www_authenticate = resp
        .headers()
        .get("www-authenticate")
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        www_authenticate,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

async fn get(app: &Router, uri: &str, token: &str, peer: &str, otp: &[&str]) -> Resp {
    send(app, Method::GET, uri, token, Some(peer), otp).await
}

fn assert_otp(r: &Resp, error: &str) {
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert_eq!(r.body, serde_json::json!({ "error": error }));
    assert_eq!(r.www_authenticate.as_deref(), Some("Bearer"));
}

#[tokio::test]
async fn a_code_opens_a_session_for_that_token_and_address() {
    let e = history().await;
    let file = e.secret_file("kim.totp", SECRET_A);
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg_with(&file, ""))
            .unwrap(),
    );
    // No code, no session.
    assert_otp(
        &get(&app, "/admin/status", KIM, "192.0.2.10", &[]).await,
        "otp_required",
    );
    // A wrong code.
    let wrong = e.wrong_code(SECRET_A);
    assert_otp(
        &get(&app, "/admin/status", KIM, "192.0.2.10", &[&wrong]).await,
        "otp_invalid",
    );
    // The right one (with white space around it).
    let code = format!(" {} ", e.code(SECRET_A));
    let r = get(&app, "/admin/whoami", KIM, "192.0.2.10", &[&code]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let session_end = e.rfc3339_in(Duration::from_secs(15 * 60));
    assert_eq!(r.body["mfa"], true);
    assert_eq!(r.body["mfa_session_expires_at"], session_end.as_str());
    // Within the session: no code needed from that address, and the
    // session is not extended by use.
    e.clock.advance(Duration::from_secs(10 * 60));
    let r = get(&app, "/admin/whoami", KIM, "192.0.2.10", &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["mfa_session_expires_at"], session_end.as_str());
    // Not from another address, and not for another token of the same
    // secret from that address.
    assert_otp(
        &get(&app, "/admin/status", KIM, "192.0.2.11", &[]).await,
        "otp_required",
    );
    assert_otp(
        &get(&app, "/admin/status", AUDREY, "192.0.2.10", &[]).await,
        "otp_required",
    );
    // An IPv4-mapped peer is the same address.
    assert_eq!(
        get(&app, "/admin/status", KIM, "::ffff:192.0.2.10", &[])
            .await
            .status,
        StatusCode::OK
    );
    // Over: a code is needed again.
    e.clock.advance(Duration::from_secs(5 * 60));
    assert_otp(
        &get(&app, "/admin/status", KIM, "192.0.2.10", &[]).await,
        "otp_required",
    );
    // A token without a second factor is unaffected.
    let r = get(&app, "/admin/whoami", ALICE, "192.0.2.10", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["mfa"], false);
    assert!(r.body.get("mfa_session_expires_at").is_none(), "{}", r.body);
    // A code sent with a token without a second factor is ignored.
    assert_eq!(
        get(&app, "/admin/status", ALICE, "192.0.2.10", &["abc"])
            .await
            .status,
        StatusCode::OK
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn codes_are_single_use_within_a_one_step_window() {
    let e = history().await;
    let file = e.secret_file("kim.totp", SECRET_A);
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg_with(&file, ""))
            .unwrap(),
    );
    let peer = "192.0.2.10";
    // Two steps off: refused either way.
    for d in [-2, 2] {
        let c = e.code_off(SECRET_A, d);
        assert_otp(
            &get(&app, "/admin/status", KIM, peer, &[&c]).await,
            "otp_invalid",
        );
    }
    // The previous step (a slow clock) is accepted...
    let prev = e.code_off(SECRET_A, -1);
    assert_eq!(
        get(&app, "/admin/status", KIM, peer, &[&prev]).await.status,
        StatusCode::OK
    );
    // ... once: a code carried within the session is still checked.
    assert_otp(
        &get(&app, "/admin/status", KIM, peer, &[&prev]).await,
        "otp_invalid",
    );
    // The session from that code still works without a code.
    assert_eq!(
        get(&app, "/admin/status", KIM, peer, &[]).await.status,
        StatusCode::OK
    );
    // The current step, then the next one (a fast clock).
    let cur = e.code(SECRET_A);
    assert_eq!(
        get(&app, "/admin/status", KIM, peer, &[&cur]).await.status,
        StatusCode::OK
    );
    let next = e.code_off(SECRET_A, 1);
    assert_eq!(
        get(&app, "/admin/status", KIM, peer, &[&next]).await.status,
        StatusCode::OK
    );
    // A step before the last accepted one is a replay too, also from
    // another address.
    let fresh_cur = e.code(SECRET_A);
    assert_otp(
        &get(&app, "/admin/status", KIM, "192.0.2.99", &[&fresh_cur]).await,
        "otp_invalid",
    );
    // A minute later (a step after the last accepted one) codes work again.
    e.clock.advance(Duration::from_secs(60));
    let c = e.code(SECRET_A);
    assert_eq!(
        get(&app, "/admin/status", KIM, "192.0.2.99", &[&c])
            .await
            .status,
        StatusCode::OK
    );
    // The replay state is per token: audrey shares the secret file and
    // may use the same code once herself.
    assert_eq!(
        get(&app, "/admin/status", AUDREY, peer, &[&c]).await.status,
        StatusCode::OK
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn malformed_codes_and_header_shapes() {
    let e = history().await;
    let file = e.secret_file("kim.totp", SECRET_A);
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg_with(&file, ""))
            .unwrap(),
    );
    let peer = "192.0.2.30";
    for bad in ["12345", "1234567", "12a456", "12 345"] {
        assert_otp(
            &get(&app, "/admin/status", KIM, peer, &[bad]).await,
            "otp_invalid",
        );
    }
    // Two headers (even with the right code) are malformed.
    let c = e.code(SECRET_A);
    assert_otp(
        &get(&app, "/admin/status", KIM, "192.0.2.31", &[&c, &c]).await,
        "otp_invalid",
    );
    // An empty header is no code.
    assert_otp(
        &get(&app, "/admin/status", KIM, "192.0.2.31", &["  "]).await,
        "otp_required",
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn wrong_codes_count_toward_the_lockout_missing_codes_do_not() {
    let e = history().await;
    let file = e.secret_file("kim.totp", SECRET_A);
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg_with(&file, ""))
            .unwrap(),
    );
    // Missing codes: never a failed login.
    for _ in 0..25 {
        assert_otp(
            &get(&app, "/admin/status", KIM, "192.0.2.20", &[]).await,
            "otp_required",
        );
    }
    let c = e.code(SECRET_A);
    assert_eq!(
        get(&app, "/admin/status", KIM, "192.0.2.20", &[&c])
            .await
            .status,
        StatusCode::OK
    );
    // Wrong (and malformed) codes: ten a minute, then the client is
    // locked out, also for a right code and for another token.
    let wrong = e.wrong_code(SECRET_A);
    for i in 0..10 {
        let code = if i % 2 == 0 { wrong.as_str() } else { "x" };
        assert_otp(
            &get(&app, "/admin/status", KIM, "192.0.2.21", &[code]).await,
            "otp_invalid",
        );
    }
    let next = e.code_off(SECRET_A, 1);
    let r = get(&app, "/admin/status", KIM, "192.0.2.21", &[&next]).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    let r = get(&app, "/admin/status", ALICE, "192.0.2.21", &[]).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // Other clients are not affected.
    assert_eq!(
        get(&app, "/admin/status", ALICE, "192.0.2.22", &[])
            .await
            .status,
        StatusCode::OK
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn otp_refusals_are_audited_with_the_token_id() {
    let e = history().await;
    let file = e.secret_file("kim.totp", SECRET_A);
    let sink = Arc::new(Collect::default());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg_with(&file, ""))
            .unwrap()
            .with_audit_sink(sink.clone()),
    );
    let peer = "192.0.2.40";
    assert_otp(
        &get(&app, "/admin/events?limit=5", KIM, peer, &[]).await,
        "otp_required",
    );
    let wrong = e.wrong_code(SECRET_A);
    assert_otp(
        &get(&app, "/admin/events", KIM, peer, &[&wrong]).await,
        "otp_invalid",
    );
    let rows = e.sink.store().admin_access_log(100).await.unwrap();
    let kim: Vec<_> = rows.iter().filter(|r| r.admin_id == "kim").collect();
    assert_eq!(kim.len(), 2, "{rows:?}");
    let queries: Vec<&str> = kim.iter().map(|r| r.query.as_deref().unwrap()).collect();
    assert!(
        queries.contains(&"denied otp_required; query=limit=5"),
        "{queries:?}"
    );
    assert!(queries.contains(&"denied otp_invalid"), "{queries:?}");
    for r in &kim {
        assert_eq!(r.status, Some(401));
        assert_eq!(r.endpoint, "GET /admin/events");
        assert!(!r.query.as_deref().unwrap().contains(&wrong));
    }
    // No unauthenticated row: the token itself was valid.
    assert!(!rows.iter().any(|r| r.admin_id == "-"), "{rows:?}");
    let recs = sink.0.lock().unwrap().clone();
    assert_eq!(recs.len(), 2, "{recs:?}");
    for r in &recs {
        assert_eq!(r.outcome, AdminAuditOutcome::Denied);
        assert_eq!(r.admin_id.as_deref(), Some("kim"));
        assert_eq!(r.role, Some("operator"));
        assert_eq!(r.status, 401);
        assert!(!r.query.contains(&wrong));
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn token_networks_come_before_the_code_and_the_role_after() {
    let e = history().await;
    let file = e.secret_file("kim.totp", SECRET_A);
    let cfg = admin_cfg(&format!(
        "tokens:\n\
         - {{id: kim, sha256: {}, role: operator, allowed_ips: [10.0.0.0/8], totp_secret_file: '{}'}}\n\
         - {{id: audrey, sha256: {}, role: auditor, totp_secret_file: '{}'}}\n",
        h(KIM),
        file.display(),
        h(AUDREY),
        file.display(),
    ));
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg)
            .unwrap(),
    );
    // Outside the token's networks: 403 before any code is looked at (the
    // code is not used up).
    let c = e.code(SECRET_A);
    let r = get(&app, "/admin/status", KIM, "192.0.2.1", &[&c]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.body["reason"], "token_ip_not_allowed");
    assert_eq!(
        get(&app, "/admin/status", KIM, "10.1.2.3", &[&c])
            .await
            .status,
        StatusCode::OK
    );
    // An auditor on an operator route: the code first, then the role.
    let r = send(
        &app,
        Method::POST,
        "/admin/reload",
        AUDREY,
        Some("10.9.9.9"),
        &[],
    )
    .await;
    assert_otp(&r, "otp_required");
    let next = e.code_off(SECRET_A, 1);
    let r = send(
        &app,
        Method::POST,
        "/admin/reload",
        AUDREY,
        Some("10.9.9.9"),
        &[&next],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert_eq!(r.body["reason"], "insufficient_role");
    e.handle.shutdown().await;
}

#[tokio::test]
async fn an_unusable_secret_file_refuses_the_token_and_never_downgrades_it() {
    let e = history().await;
    let good = e.secret_file("good.totp", SECRET_A);
    let writable = e.secret_file("writable.totp", SECRET_A);
    set_mode(&writable, 0o666);
    let garbage = e.secret_file("garbage.totp", "not base32 at all!");
    let short = e.secret_file("short.totp", "MZXW6YTBOI");
    let missing = e.dir.path().join("missing.totp");
    let mut yaml = String::from("tokens:\n");
    let mut tokens = Vec::new();
    for (i, path) in [&missing, &writable, &garbage, &short].iter().enumerate() {
        let token = format!("broken-token-{i}-0123456789");
        yaml.push_str(&format!(
            "- {{id: broken{i}, sha256: {}, totp_secret_file: '{}'}}\n",
            h(&token),
            path.display()
        ));
        tokens.push(token);
    }
    yaml.push_str(&format!("- {{id: alice, sha256: {}}}\n", h(ALICE)));
    yaml.push_str(&format!(
        "- {{id: kim, sha256: {}, role: operator, totp_secret_file: '{}'}}\n",
        h(KIM),
        good.display()
    ));
    let cfg = admin_cfg(&yaml);

    // Start-up: the admin API runs; the problems are reported.
    let (state, problems) = AdminState::new(e.sink.clone())
        .with_access_config_report(&cfg)
        .unwrap();
    assert_eq!(problems.len(), 4, "{problems:?}");
    for (i, (p, path)) in problems
        .iter()
        .zip([&missing, &writable, &garbage, &short])
        .enumerate()
    {
        assert!(p.contains(&format!("\"broken{i}\"")), "{p}");
        assert!(p.contains(&path.display().to_string()), "{p}");
        assert!(!p.contains("JBSW"), "{p}");
    }
    assert_eq!(state.access().mfa_problems(), problems);
    let tokens_dbg = format!("{:?}", state.tokens());
    assert!(!tokens_dbg.contains("JBSW"), "{tokens_dbg}");
    let app = router(state.clone());
    for t in &tokens {
        // Without a code, with any code, many times: refused, never
        // accepted with one factor, and not a failed login.
        for _ in 0..6 {
            assert_otp(
                &get(&app, "/admin/status", t, "192.0.2.50", &[]).await,
                "otp_unavailable",
            );
            assert_otp(
                &get(&app, "/admin/status", t, "192.0.2.50", &["123456"]).await,
                "otp_unavailable",
            );
        }
    }
    // The other tokens work (and the client was not locked out).
    assert_eq!(
        get(&app, "/admin/status", ALICE, "192.0.2.50", &[])
            .await
            .status,
        StatusCode::OK
    );
    let c = e.code(SECRET_A);
    assert_eq!(
        get(&app, "/admin/status", KIM, "192.0.2.50", &[&c])
            .await
            .status,
        StatusCode::OK
    );
    // Audited with the token id.
    let rows = e.sink.store().admin_access_log(200).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.admin_id == "broken0" && r.query.as_deref() == Some("denied otp_unavailable")));

    // A reload with such a file is rejected; the running set stays.
    let err = state.access().prepare_config(&cfg).err().unwrap();
    assert!(err.contains("totp_secret_file"), "{err}");
    assert!(err.contains("broken1"), "{err}");
    // Fixed files: the reload goes through and the token works with a code.
    for p in [&writable, &garbage, &short] {
        std::fs::write(p, SECRET_B).unwrap();
        set_mode(p, 0o600);
    }
    std::fs::write(&missing, SECRET_B).unwrap();
    set_mode(&missing, 0o600);
    let p = state.access().prepare_config(&cfg).unwrap();
    assert!(p.mfa_problems().is_empty());
    state.access().install(p);
    assert!(state.access().mfa_problems().is_empty());
    e.clock.advance(Duration::from_secs(30));
    let c = e.code(SECRET_B);
    assert_eq!(
        get(&app, "/admin/status", &tokens[0], "192.0.2.51", &[&c])
            .await
            .status,
        StatusCode::OK
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn reload_replaces_secrets_and_session_length() {
    let e = history().await;
    let file = e.secret_file("kim.totp", SECRET_A);
    let state = AdminState::new(e.sink.clone())
        .with_access_config(&cfg_with(&file, ""))
        .unwrap();
    let app = router(state.clone());
    let peer = "192.0.2.60";
    let c = e.code(SECRET_A);
    assert_eq!(
        get(&app, "/admin/status", KIM, peer, &[&c]).await.status,
        StatusCode::OK
    );
    assert_eq!(state.access().mfa_session_minutes(), 15);

    // The file is replaced (rotation) and the access set reloaded, with a
    // shorter session.
    std::fs::write(&file, SECRET_B).unwrap();
    let p = state
        .access()
        .prepare_config(&cfg_with(&file, "mfa: { session_minutes: 2 }\n"))
        .unwrap();
    state.access().install(p);
    assert_eq!(state.access().mfa_session_minutes(), 2);
    // The session of the old secret is over; its codes are refused.
    assert_otp(
        &get(&app, "/admin/status", KIM, peer, &[]).await,
        "otp_required",
    );
    e.clock.advance(Duration::from_secs(30));
    let old = e.code(SECRET_A);
    let new = e.code(SECRET_B);
    assert_ne!(old, new);
    assert_otp(
        &get(&app, "/admin/status", KIM, peer, &[&old]).await,
        "otp_invalid",
    );
    let r = get(&app, "/admin/whoami", KIM, peer, &[&new]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        r.body["mfa_session_expires_at"],
        e.rfc3339_in(Duration::from_secs(120)).as_str()
    );
    e.clock.advance(Duration::from_secs(119));
    assert_eq!(
        get(&app, "/admin/status", KIM, peer, &[]).await.status,
        StatusCode::OK
    );
    e.clock.advance(Duration::from_secs(1));
    assert_otp(
        &get(&app, "/admin/status", KIM, peer, &[]).await,
        "otp_required",
    );
    // Replacing the token (same id) ends its sessions too.
    e.clock.advance(Duration::from_secs(30));
    let c = e.code(SECRET_B);
    assert_eq!(
        get(&app, "/admin/status", KIM, peer, &[&c]).await.status,
        StatusCode::OK
    );
    let other = "kim-new-token-0123456789abcdef";
    let cfg = admin_cfg(&format!(
        "tokens:\n- {{id: kim, sha256: {}, role: operator, totp_secret_file: '{}'}}\n",
        h(other),
        file.display()
    ));
    state
        .access()
        .install(state.access().prepare_config(&cfg).unwrap());
    assert_otp(
        &get(&app, "/admin/status", other, peer, &[]).await,
        "otp_required",
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn env_token_and_tokens_built_in_code() {
    let e = history().await;
    let secret = TotpSecret::from_base32(SECRET_B).unwrap();
    let app = router(
        AdminState::new(e.sink.clone())
            .with_token(ENV_TOKEN_ID, ALICE)
            .with_admin_token(AdminToken::from_plain("coded", KIM).with_totp(secret)),
    );
    // SHIELD_ADMIN_TOKEN has no second factor.
    let r = get(&app, "/admin/whoami", ALICE, "192.0.2.70", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["id"], "env");
    assert_eq!(r.body["mfa"], false);
    // A token built in code with a secret needs a code.
    assert_otp(
        &get(&app, "/admin/status", KIM, "192.0.2.70", &[]).await,
        "otp_required",
    );
    let c = e.code(SECRET_B);
    assert_eq!(
        get(&app, "/admin/status", KIM, "192.0.2.70", &[&c])
            .await
            .status,
        StatusCode::OK
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn no_session_without_connect_info() {
    let e = history().await;
    let file = e.secret_file("kim.totp", SECRET_A);
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg_with(&file, ""))
            .unwrap(),
    );
    let c = e.code(SECRET_A);
    let r = send(&app, Method::GET, "/admin/whoami", KIM, None, &[&c]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["mfa"], true);
    assert!(r.body.get("mfa_session_expires_at").is_none());
    let r = send(&app, Method::GET, "/admin/status", KIM, None, &[]).await;
    assert_otp(&r, "otp_required");
    e.handle.shutdown().await;
}

#[tokio::test]
async fn sso_prefix_is_reserved_for_configured_ids() {
    let e = history().await;
    let cfg = admin_cfg(&format!(
        "tokens:\n- {{id: 'sso:kim', sha256: {}}}\n",
        h(KIM)
    ));
    let err = AdminState::new(e.sink.clone())
        .with_access_config(&cfg)
        .err()
        .unwrap();
    assert!(err.contains("reserved for single sign-on"), "{err}");
    let state = AdminState::new(e.sink.clone());
    assert!(state.access().prepare_config(&cfg).is_err());
    e.handle.shutdown().await;
}

/// Wrong one-time codes are also counted per token, whatever address they
/// come from: ten within a minute lock that token's codes out (429, the
/// code is not checked, also a right one), so spreading guesses over many
/// addresses (each below the address lockout) gains nothing. Sessions
/// already open, other tokens and other addresses' sessions keep working;
/// the lock ends, a right code then works and clears the count.
#[tokio::test]
async fn wrong_codes_are_limited_per_token_across_addresses() {
    let e = history().await;
    let file = e.secret_file("kim.totp", SECRET_A);
    let sink = Arc::new(Collect::default());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg_with(&file, ""))
            .unwrap()
            .with_audit_sink(sink.clone()),
    );
    // The administrator's own session, opened before the guessing.
    let c = e.code(SECRET_A);
    assert_eq!(
        get(&app, "/admin/whoami", KIM, "192.0.2.50", &[&c])
            .await
            .status,
        StatusCode::OK
    );
    e.clock.advance(Duration::from_secs(30));
    let wrong = e.wrong_code(SECRET_A);
    for i in 1..=10 {
        let peer = format!("198.51.100.{i}");
        assert_otp(
            &get(&app, "/admin/status", KIM, &peer, &[&wrong]).await,
            "otp_invalid",
        );
    }
    // The right code from yet another address is not even checked.
    let right = e.code(SECRET_A);
    let r = get(&app, "/admin/whoami", KIM, "198.51.100.11", &[&right]).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert_eq!(
        r.body,
        serde_json::json!({
            "error": "too many failed authentication attempts",
            "reason": "otp_locked",
        })
    );
    let last = sink.0.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last.outcome, AdminAuditOutcome::Denied);
    assert_eq!(last.admin_id.as_deref(), Some("kim"));
    assert_eq!(last.status, 429);
    // None of these addresses is locked out (one failure each), the open
    // session works without a code, another token with a code works.
    assert_eq!(
        get(&app, "/admin/status", ALICE, "198.51.100.1", &[])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        get(&app, "/admin/whoami", KIM, "192.0.2.50", &[])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        get(&app, "/admin/whoami", AUDREY, "198.51.100.12", &[&right])
            .await
            .status,
        StatusCode::OK
    );
    // Over: the next code works and the count starts again.
    e.clock.advance(Duration::from_secs(61));
    let next = e.code(SECRET_A);
    let r = get(&app, "/admin/whoami", KIM, "198.51.100.11", &[&next]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    e.clock.advance(Duration::from_secs(30));
    let wrong = e.wrong_code(SECRET_A);
    for i in 20..29 {
        let peer = format!("198.51.100.{i}");
        assert_otp(
            &get(&app, "/admin/status", KIM, &peer, &[&wrong]).await,
            "otp_invalid",
        );
    }
    let next = e.code(SECRET_A);
    assert_eq!(
        get(&app, "/admin/whoami", KIM, "198.51.100.30", &[&next])
            .await
            .status,
        StatusCode::OK,
        "nine wrong codes, then the right one: accepted"
    );
    e.handle.shutdown().await;
}
