//! Sign-out on the server and duplicate sessions: `POST
//! /admin/session/end` (ends the caller's own second-factor session from
//! its own address), `admin.mfa.single_session` (one session per token, at
//! start and after a reload) and `previous_access` of `GET /admin/whoami`
//! (the administrator's authenticated request before the current one,
//! memory only). Time comes from the history's manual clock.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shield_admin::sso::SsoFuture;
use shield_admin::totp::{self, TotpSecret};
use shield_admin::{router, AdminRole, AdminSso, AdminState, SsoAdmin, ENV_TOKEN_ID};
use shield_config::{AdminConfig, HistoryConfig};
use shield_core::{datetime, AdminAuditOutcome, AdminAuditRecord, AdminAuditSink};
use shield_history::{HistoryHandle, HistoryOptions, HistorySink, ManualClock};
use tower::ServiceExt;

const KIM: &str = "kim-token-0123456789abcdef";
const ALICE: &str = "alice-token-0123456789abcdef";
const AUDREY: &str = "audrey-token-0123456789abcdef";
const ENV: &str = "environment-token-0123456789";
const SSO: &str = "sso-bearer-0123456789abcdef";
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

const A: &str = "192.0.2.10";
const B: &str = "192.0.2.20";
const C: &str = "198.51.100.30";

fn h(t: &str) -> String {
    hex::encode(Sha256::digest(t.as_bytes()))
}

struct Env {
    dir: tempfile::TempDir,
    sink: Arc<HistorySink>,
    handle: HistoryHandle,
    clock: ManualClock,
    records: Arc<Collect>,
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
        records: Arc::new(Collect::default()),
    }
}

impl Env {
    fn secret_file(&self) -> PathBuf {
        let p = self.dir.path().join("kim.totp");
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, SECRET).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        p
    }

    fn now_rfc3339(&self) -> String {
        datetime::format_rfc3339(self.sink.store().now())
    }

    /// The code of the current step (move the clock on by 30 s before the
    /// next one: a step is accepted once per token).
    fn code(&self) -> String {
        let unix = u64::try_from(datetime::unix_millis(self.sink.store().now()) / 1000).unwrap();
        TotpSecret::from_base32(SECRET).unwrap().code_at(unix)
    }

    /// A well-formed code that is none of the window's codes.
    fn wrong_code(&self) -> String {
        let unix = u64::try_from(datetime::unix_millis(self.sink.store().now()) / 1000).unwrap();
        let step = totp::step_of(unix);
        let s = TotpSecret::from_base32(SECRET).unwrap();
        let window: Vec<String> = (step - 1..=step + 1).map(|x| s.code_at_step(x)).collect();
        ["000000", "111111", "222222", "333333"]
            .into_iter()
            .find(|c| !window.iter().any(|w| w == c))
            .unwrap()
            .to_string()
    }

    fn next_step(&self) {
        self.clock.advance(Duration::from_secs(30));
    }

    /// kim (operator, TOTP), audrey (auditor, TOTP, the same secret),
    /// alice (admin, no second factor), `SHIELD_ADMIN_TOKEN`, single sign-on
    /// and the audit sink; `mfa` is the `admin.mfa` section.
    fn state(&self, file: &Path, mfa: &str) -> AdminState {
        AdminState::new(self.sink.clone())
            .with_audit_sink(self.records.clone())
            .with_token(ENV_TOKEN_ID, ENV)
            .with_access_config(&cfg(file, mfa))
            .unwrap()
            .with_sso(Arc::new(FakeSso))
    }
}

fn cfg(file: &Path, mfa: &str) -> AdminConfig {
    serde_yaml::from_str(&format!(
        "tokens:\n\
         - {{id: kim, sha256: {}, role: operator, totp_secret_file: '{}'}}\n\
         - {{id: alice, sha256: {}}}\n\
         - {{id: audrey, sha256: {}, role: auditor, totp_secret_file: '{}'}}\n\
         mfa: {{ {mfa} }}\n",
        h(KIM),
        file.display(),
        h(ALICE),
        h(AUDREY),
        file.display(),
    ))
    .unwrap()
}

/// A single sign-on authenticator that accepts one bearer token as
/// `sso:lee`, auditor, with the identity provider's second factor.
struct FakeSso;

impl AdminSso for FakeSso {
    fn authenticate<'a>(&'a self, bearer: &'a str) -> SsoFuture<'a> {
        Box::pin(async move {
            (bearer == SSO).then(|| SsoAdmin::new("lee", AdminRole::Auditor, None, true))
        })
    }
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

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: &str,
    peer: Option<&str>,
    otp: Option<&str>,
) -> Resp {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    if let Some(code) = otp {
        b = b.header("x-shield-otp", code);
    }
    let mut req = b.body(Body::empty()).unwrap();
    if let Some(p) = peer {
        let ip: std::net::IpAddr = p.parse().unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::new(ip, 40000)));
    }
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

async fn get(app: &Router, token: &str, peer: &str) -> Resp {
    send(app, Method::GET, "/admin/status", token, Some(peer), None).await
}

async fn whoami(app: &Router, token: &str, peer: &str, otp: Option<&str>) -> Resp {
    send(app, Method::GET, "/admin/whoami", token, Some(peer), otp).await
}

async fn end(app: &Router, token: &str, peer: Option<&str>, otp: Option<&str>) -> Resp {
    send(app, Method::POST, "/admin/session/end", token, peer, otp).await
}

fn assert_ok(r: &Resp) {
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

fn assert_otp_required(r: &Resp) {
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert_eq!(r.body, json!({"error": "otp_required"}));
}

// ------------------------------------------------------------ session end

#[tokio::test]
async fn session_end_ends_only_the_callers_session_from_the_callers_address() {
    let e = history().await;
    let file = e.secret_file();
    let app = router(e.state(&file, ""));
    // kim from A and from B, audrey from A.
    assert_ok(&whoami(&app, KIM, A, Some(&e.code())).await);
    e.next_step();
    assert_ok(&whoami(&app, KIM, B, Some(&e.code())).await);
    e.next_step();
    let audrey_code = e.code();
    assert_ok(&whoami(&app, AUDREY, A, Some(&audrey_code)).await);

    // kim ends the session from A: no code needed (the session carries it).
    let r = end(&app, KIM, Some(A), None).await;
    assert_ok(&r);
    assert_eq!(r.body, json!({"ended": true}));
    // The next request of kim from A needs a new code.
    assert_otp_required(&get(&app, KIM, A).await);
    // Untouched: kim from B, audrey from A.
    assert_ok(&get(&app, KIM, B).await);
    assert_ok(&get(&app, AUDREY, A).await);
    // Ending again: refused for want of a code, like any request without a
    // session (the console takes it as "already ended").
    assert_otp_required(&end(&app, KIM, Some(A), None).await);
    // The code that opened audrey's session cannot open one again (replay).
    let r = whoami(&app, AUDREY, C, Some(&audrey_code)).await;
    assert_eq!(r.body, json!({"error": "otp_invalid"}));

    // The lowest role may end its own session.
    let r = end(&app, AUDREY, Some(A), None).await;
    assert_eq!(r.body, json!({"ended": true}));
    assert_otp_required(&get(&app, AUDREY, A).await);

    // A request that carries a code opens the session and ends it.
    e.next_step();
    let r = end(&app, KIM, Some(C), Some(&e.code())).await;
    assert_eq!(r.body, json!({"ended": true}), "{}", r.body);
    assert_otp_required(&get(&app, KIM, C).await);
    // A wrong code is refused (and counted) as everywhere else.
    let r = end(&app, KIM, Some(C), Some(&e.wrong_code())).await;
    assert_eq!(r.body, json!({"error": "otp_invalid"}));

    // No session to end: a token without a second factor, the environment
    // token, a single sign-on token, a request without ConnectInfo.
    for token in [ALICE, ENV, SSO] {
        let r = end(&app, token, Some(A), None).await;
        assert_ok(&r);
        assert_eq!(r.body, json!({"ended": false}), "{token}");
        assert_ok(&get(&app, token, A).await);
    }
    e.next_step();
    let r = end(&app, KIM, None, Some(&e.code())).await;
    assert_eq!(r.body, json!({"ended": false}));
    // kim from B still has its session.
    assert_ok(&get(&app, KIM, B).await);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn session_end_is_audited_like_every_state_changing_request() {
    let e = history().await;
    let file = e.secret_file();
    let app = router(e.state(&file, ""));
    assert_ok(&whoami(&app, KIM, A, Some(&e.code())).await);
    let _ = e.records.0.lock().unwrap().drain(..);
    assert_eq!(end(&app, KIM, Some(A), None).await.body["ended"], true);
    assert_otp_required(&end(&app, KIM, Some(A), None).await);

    let rows = e.sink.store().admin_access_log(20).await.unwrap();
    let mine: Vec<(Option<i64>, Option<&str>, Option<&str>)> = rows
        .iter()
        .filter(|r| r.admin_id == "kim" && r.endpoint == "POST /admin/session/end")
        .map(|r| (r.status, r.query.as_deref(), r.client_ip.as_deref()))
        .collect();
    assert_eq!(
        mine,
        vec![
            (Some(401), Some("denied otp_required"), Some(A)),
            (Some(200), None, Some(A)),
            (None, None, Some(A)),
        ],
        "intent row first, then the result; the second call is a denied row"
    );
    let recs = e.records.0.lock().unwrap().clone();
    let outcomes: Vec<(AdminAuditOutcome, u16)> = recs
        .iter()
        .filter(|r| r.endpoint == "/admin/session/end")
        .map(|r| (r.outcome, r.status))
        .collect();
    assert_eq!(
        outcomes,
        vec![
            (AdminAuditOutcome::Allowed, 200),
            (AdminAuditOutcome::Denied, 401)
        ]
    );
    for r in &recs {
        assert_eq!(r.admin_id.as_deref(), Some("kim"));
        assert!(!format!("{r:?}").contains(KIM));
    }

    // The audit log cannot be written: the end is refused (503) like every
    // state-changing request and the session stays; reads, whoami
    // included, keep working.
    e.next_step();
    assert_ok(&whoami(&app, KIM, A, Some(&e.code())).await);
    sqlx::query(
        "CREATE TRIGGER no_audit BEFORE INSERT ON admin_access_log \
         BEGIN SELECT RAISE(ABORT, 'disk I/O error (test)'); END",
    )
    .execute(e.sink.store().pool())
    .await
    .unwrap();
    let r = end(&app, KIM, Some(A), None).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.body);
    assert_ok(&get(&app, KIM, A).await);
    let r = whoami(&app, KIM, A, None).await;
    assert_ok(&r);
    assert!(r.body["previous_access"].is_object(), "{}", r.body);
    e.handle.shutdown().await;
}

// ------------------------------------------------------------ single session

#[tokio::test]
async fn single_session_ends_the_tokens_sessions_from_other_addresses() {
    let e = history().await;
    let file = e.secret_file();
    let state = e.state(&file, "single_session: true");
    assert!(state.access().mfa_single_session());
    let app = router(state);
    assert_ok(&whoami(&app, KIM, A, Some(&e.code())).await);
    assert_ok(&whoami(&app, AUDREY, A, Some(&e.code())).await);
    e.next_step();
    // kim signs in from B: kim's session from A is over, audrey's is not.
    assert_ok(&whoami(&app, KIM, B, Some(&e.code())).await);
    assert_otp_required(&get(&app, KIM, A).await);
    assert_ok(&get(&app, KIM, B).await);
    assert_ok(&get(&app, AUDREY, A).await);
    // A wrong code from A does not end B's session.
    let r = whoami(&app, KIM, A, Some(&e.wrong_code())).await;
    assert_eq!(r.body, json!({"error": "otp_invalid"}));
    assert_ok(&get(&app, KIM, B).await);
    // A new code from the same address keeps (renews) the session there.
    e.next_step();
    assert_ok(&whoami(&app, KIM, B, Some(&e.code())).await);
    assert_ok(&get(&app, KIM, B).await);
    // Back to A: B is over.
    e.next_step();
    assert_ok(&whoami(&app, KIM, A, Some(&e.code())).await);
    assert_otp_required(&get(&app, KIM, B).await);
    // A code accepted without ConnectInfo (no session of its own) ends
    // the sessions from every address.
    e.next_step();
    assert_ok(
        &send(
            &app,
            Method::GET,
            "/admin/whoami",
            KIM,
            None,
            Some(&e.code()),
        )
        .await,
    );
    assert_otp_required(&get(&app, KIM, A).await);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn single_session_off_keeps_sessions_from_several_addresses() {
    let e = history().await;
    let file = e.secret_file();
    let state = e.state(&file, "");
    assert!(!state.access().mfa_single_session());
    let app = router(state);
    assert_ok(&whoami(&app, KIM, A, Some(&e.code())).await);
    e.next_step();
    assert_ok(&whoami(&app, KIM, B, Some(&e.code())).await);
    e.next_step();
    assert_ok(&whoami(&app, KIM, C, Some(&e.code())).await);
    for peer in [A, B, C] {
        assert_ok(&get(&app, KIM, peer).await);
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn single_session_follows_a_reload() {
    let e = history().await;
    let file = e.secret_file();
    let state = e.state(&file, "");
    let app = router(state.clone());
    assert_ok(&whoami(&app, KIM, A, Some(&e.code())).await);
    e.next_step();
    assert_ok(&whoami(&app, KIM, B, Some(&e.code())).await);

    // Turned on by a reload: of the two sessions only the newer (B) stays.
    let p = state
        .access()
        .prepare_config(&cfg(&file, "single_session: true"))
        .unwrap();
    state.access().install(p);
    assert!(state.access().mfa_single_session());
    assert_eq!(
        state.access().mfa_session_minutes(),
        15,
        "the rest of admin.mfa"
    );
    assert_otp_required(&get(&app, KIM, A).await);
    assert_ok(&get(&app, KIM, B).await);

    // A reload that lists only tokens keeps it (`prepare` knows no mfa).
    let p = state
        .access()
        .prepare([("kim", h(KIM)), ("alice", h(ALICE))], &[])
        .unwrap();
    state.access().install(p);
    assert!(state.access().mfa_single_session());

    // Turned off again: two places may hold sessions at once.
    let p = state
        .access()
        .prepare_config(&cfg(&file, "single_session: false, session_minutes: 30"))
        .unwrap();
    state.access().install(p);
    assert!(!state.access().mfa_single_session());
    assert_eq!(state.access().mfa_session_minutes(), 30);
    e.next_step();
    assert_ok(&whoami(&app, KIM, A, Some(&e.code())).await);
    e.next_step();
    assert_ok(&whoami(&app, KIM, C, Some(&e.code())).await);
    assert_ok(&get(&app, KIM, A).await);
    assert_ok(&get(&app, KIM, C).await);
    e.handle.shutdown().await;
}

// ------------------------------------------------------------ previous access

#[tokio::test]
async fn whoami_shows_the_previous_authenticated_request() {
    let e = history().await;
    let file = e.secret_file();
    let app = router(e.state(&file, ""));

    // First request since the start: nothing recorded.
    let r = whoami(&app, ALICE, A, None).await;
    assert_ok(&r);
    assert_eq!(r.body["previous_access"], Value::Null, "{}", r.body);
    let first = e.now_rfc3339();

    // A later request from another address: the first one.
    e.clock.advance(Duration::from_secs(90));
    let r = whoami(&app, ALICE, B, None).await;
    assert_eq!(
        r.body["previous_access"],
        json!({"ts": first, "client_ip": A}),
        "{}",
        r.body
    );
    // Any authenticated request counts, also one the role refuses.
    e.clock.advance(Duration::from_secs(5));
    let at_status = e.now_rfc3339();
    assert_ok(&get(&app, ALICE, C).await);
    let r = whoami(&app, ALICE, A, None).await;
    assert_eq!(
        r.body["previous_access"],
        json!({"ts": at_status, "client_ip": C})
    );
    e.clock.advance(Duration::from_secs(5));
    let refused_at = e.now_rfc3339();
    let r = send(
        &app,
        Method::POST,
        "/admin/reload",
        AUDREY,
        Some(B),
        Some(&e.code()),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r = whoami(&app, AUDREY, B, None).await;
    assert_eq!(
        r.body["previous_access"],
        json!({"ts": refused_at, "client_ip": B})
    );

    // Not by requests that fail authentication: an unknown token, a
    // missing or wrong code, another token's requests.
    let before = whoami(&app, KIM, A, Some(&e.code())).await;
    assert_ok(&before);
    let kim_at = e.now_rfc3339();
    e.clock.advance(Duration::from_secs(60));
    assert_otp_required(&get(&app, KIM, C).await);
    let r = whoami(&app, KIM, C, Some(&e.wrong_code())).await;
    assert_eq!(r.body, json!({"error": "otp_invalid"}));
    assert_eq!(
        get(&app, "not-a-token-at-all", C).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_ok(&get(&app, ALICE, C).await);
    let r = whoami(&app, KIM, A, None).await;
    assert_eq!(
        r.body["previous_access"],
        json!({"ts": kim_at, "client_ip": A})
    );

    // Single sign-on administrators by their `sso:` id; the IPv4-mapped
    // form of an address is shown as IPv4.
    assert_eq!(
        whoami(&app, SSO, "::ffff:192.0.2.77", None).await.body["previous_access"],
        Value::Null
    );
    let sso_at = e.now_rfc3339();
    let r = whoami(&app, SSO, A, None).await;
    assert_eq!(r.body["id"], "sso:lee");
    assert_eq!(
        r.body["previous_access"],
        json!({"ts": sso_at, "client_ip": "192.0.2.77"})
    );

    // Without ConnectInfo the address is unknown.
    let r = send(&app, Method::GET, "/admin/whoami", ENV, None, None).await;
    assert_eq!(r.body["previous_access"], Value::Null);
    let r = send(&app, Method::GET, "/admin/whoami", ENV, Some(A), None).await;
    assert_eq!(
        r.body["previous_access"],
        json!({"ts": e.now_rfc3339(), "client_ip": null})
    );

    // Memory only: a new admin state (a restart) knows nothing.
    let fresh = router(e.state(&file, ""));
    assert_eq!(
        whoami(&fresh, ALICE, A, None).await.body["previous_access"],
        Value::Null
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn previous_access_is_kept_for_a_bounded_number_of_ids() {
    let e = history().await;
    // 4096 + 1 single sign-on administrators (ids the identity provider
    // names; nothing else can add ids).
    struct Many;
    impl AdminSso for Many {
        fn authenticate<'a>(&'a self, bearer: &'a str) -> SsoFuture<'a> {
            Box::pin(async move {
                let id = bearer.strip_prefix("many.")?;
                Some(SsoAdmin::new(id, AdminRole::Auditor, None, false))
            })
        }
    }
    let app = router(
        AdminState::new(e.sink.clone())
            .with_token("alice", ALICE)
            .with_sso(Arc::new(Many)),
    );
    assert_ok(&whoami(&app, ALICE, A, None).await);
    for i in 0..4096 {
        assert_ok(&whoami(&app, &format!("many.u{i}"), B, None).await);
    }
    // alice was used longest ago: dropped; the newest id is still known.
    assert_eq!(
        whoami(&app, ALICE, A, None).await.body["previous_access"],
        Value::Null
    );
    assert!(whoami(&app, "many.u4095", B, None).await.body["previous_access"].is_object());
    e.handle.shutdown().await;
}
