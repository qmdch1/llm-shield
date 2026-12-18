//! The server's idle clock of web console sessions (`shield_admin::idle`,
//! `admin.console.idle_minutes`): console requests of a session idle for
//! longer than the limit are refused and the token's second-factor session
//! ends, whatever the page does. Time comes from the history's manual
//! clock.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::Value;
use shield_admin::console::ConsoleSettings;
use shield_admin::idle::{IDLE_HEADER, SESSION_HEADER};
use shield_admin::totp::TotpSecret;
use shield_admin::{router, AdminState, AdminToken};
use shield_config::{AdminRole, HistoryConfig, MessageLanguage};
use shield_core::datetime;
use shield_history::{HistoryHandle, HistoryOptions, HistorySink, ManualClock};
use tower::ServiceExt;

const ADMIN: &str = "idle-admin-token-0123456789abcdef";
const MFA: &str = "idle-mfa-token-0123456789abcdef";
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const HOST: &str = "127.0.0.1:9000";
const PEER: &str = "127.0.0.1";
const S1: &str = "0123456789abcdef0123456789abcdef";
const S2: &str = "fedcba9876543210fedcba9876543210";
const CHROME: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36";

struct Env {
    _dir: tempfile::TempDir,
    sink: Arc<HistorySink>,
    _handle: HistoryHandle,
    clock: ManualClock,
}

async fn env() -> Env {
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
        _handle: handle,
        clock,
    }
}

impl Env {
    fn app(&self, idle_minutes: u32) -> Router {
        router(
            AdminState::new(self.sink.clone())
                .with_token("admin-1", ADMIN)
                .with_admin_token(
                    AdminToken::from_plain("kim", MFA)
                        .with_role(AdminRole::Operator)
                        .with_totp(TotpSecret::from_base32(SECRET).unwrap()),
                )
                .with_console(
                    ConsoleSettings::new(MessageLanguage::En, None).with_idle_minutes(idle_minutes),
                ),
        )
    }

    fn code(&self) -> String {
        let unix = u64::try_from(datetime::unix_millis(self.sink.store().now()) / 1000).unwrap();
        TotpSecret::from_base32(SECRET).unwrap().code_at(unix)
    }

    fn advance(&self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
    }

    async fn audit_queries(&self) -> Vec<String> {
        self.sink
            .store()
            .admin_access_log(500)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|r| r.query)
            .collect()
    }
}

/// What the console page sends: Fetch Metadata, the console header, the
/// session id and the idle report (each optional).
fn console(token: &str, session: Option<&str>, idle: Option<&str>) -> Vec<(&'static str, String)> {
    let mut h = vec![
        ("host", HOST.to_string()),
        ("sec-fetch-site", "same-origin".into()),
        ("sec-fetch-mode", "same-origin".into()),
        ("sec-fetch-dest", "empty".into()),
        ("x-shield-console", "1".into()),
        ("user-agent", CHROME.into()),
        ("authorization", format!("Bearer {token}")),
    ];
    if let Some(s) = session {
        h.push((SESSION_HEADER, s.into()));
    }
    if let Some(i) = idle {
        h.push((IDLE_HEADER, i.into()));
    }
    h
}

fn curl(token: &str) -> Vec<(&'static str, String)> {
    vec![
        ("host", HOST.to_string()),
        ("user-agent", "curl/8.4.0".into()),
        ("authorization", format!("Bearer {token}")),
    ]
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&'static str, String)],
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method.clone()).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, v.as_str());
    }
    if method == Method::POST {
        b = b
            .header("content-type", "application/json")
            .header("origin", format!("https://{HOST}"));
    }
    let body = if method == Method::POST {
        Body::from("{}")
    } else {
        Body::empty()
    };
    let mut req = b.body(body).unwrap();
    let addr: SocketAddr = format!("{PEER}:40000").parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(addr));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn whoami(app: &Router, h: &[(&'static str, String)]) -> (StatusCode, Value) {
    send(app, Method::GET, "/admin/whoami", h).await
}

#[tokio::test]
async fn a_console_request_needs_a_session_id() {
    let e = env().await;
    let app = e.app(10);
    for bad in [None, Some("ABC"), Some("0123456789abcdef")] {
        let (st, body) = whoami(&app, &console(ADMIN, bad, Some("0"))).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{bad:?}");
        assert_eq!(body["error"], "console_session_required");
    }
    assert!(e
        .audit_queries()
        .await
        .iter()
        .any(|q| q == "denied console_session_required"));
    // Not a failed login: the next request with a session id passes.
    for _ in 0..12 {
        whoami(&app, &console(ADMIN, None, None)).await;
    }
    let (st, _) = whoami(&app, &console(ADMIN, Some(S1), Some("0"))).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn a_session_without_input_is_refused_after_the_limit_and_stays_refused() {
    let e = env().await;
    let app = e.app(10);
    let (st, _) = whoami(&app, &console(ADMIN, Some(S1), Some("0"))).await;
    assert_eq!(st, StatusCode::OK);
    // The page's refreshes report a growing idle time: no activity.
    for secs in [120, 240, 360, 480] {
        e.advance(120);
        let (st, _) = send(
            &app,
            Method::GET,
            "/admin/status",
            &console(ADMIN, Some(S1), Some(&secs.to_string())),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{secs}");
    }
    // Without the idle header nothing moves either.
    e.advance(119);
    let (st, _) = whoami(&app, &console(ADMIN, Some(S1), None)).await;
    assert_eq!(st, StatusCode::OK);
    e.advance(1);
    let (st, body) = whoami(&app, &console(ADMIN, Some(S1), Some("0"))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "console_idle");
    // Reported input afterwards does not bring it back.
    let (st, body) = whoami(&app, &console(ADMIN, Some(S1), Some("0"))).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("console_idle"))
    );
    let (st, _) = send(
        &app,
        Method::POST,
        "/admin/session/end",
        &console(ADMIN, Some(S1), Some("0")),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // The same token outside the console has no idle clock.
    let (st, _) = whoami(&app, &curl(ADMIN)).await;
    assert_eq!(st, StatusCode::OK);
    // A new sign-in (new session id) starts a new clock.
    let (st, _) = whoami(&app, &console(ADMIN, Some(S2), Some("0"))).await;
    assert_eq!(st, StatusCode::OK);
    let q = e.audit_queries().await;
    assert!(
        q.iter().filter(|q| *q == "denied console_idle").count() >= 3,
        "{q:?}"
    );
}

#[tokio::test]
async fn reported_input_keeps_a_session_alive() {
    let e = env().await;
    let app = e.app(10);
    let (st, _) = whoami(&app, &console(ADMIN, Some(S1), Some("0"))).await;
    assert_eq!(st, StatusCode::OK);
    // A heartbeat every 5 minutes reporting input 20 s before it: 1 hour.
    for _ in 0..12 {
        e.advance(300);
        let (st, _) = whoami(&app, &console(ADMIN, Some(S1), Some("20"))).await;
        assert_eq!(st, StatusCode::OK);
    }
    // Input reported as older than the limit does not count.
    e.advance(300);
    let (st, _) = whoami(&app, &console(ADMIN, Some(S1), Some("100000"))).await;
    assert_eq!(st, StatusCode::OK);
    e.advance(300);
    let (st, body) = whoami(&app, &console(ADMIN, Some(S1), Some("0"))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "console_idle");
}

#[tokio::test]
async fn an_idle_session_ends_the_second_factor_session() {
    let e = env().await;
    let app = e.app(10);
    // Sign-in with a code opens the second-factor session.
    let mut h = console(MFA, Some(S1), Some("0"));
    h.push(("x-shield-otp", e.code()));
    let (st, me) = whoami(&app, &h).await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert!(me["mfa_session_expires_at"].is_string());
    // Within the second-factor session: no code needed.
    e.advance(60);
    let (st, _) = whoami(&app, &console(MFA, Some(S1), Some("60"))).await;
    assert_eq!(st, StatusCode::OK);
    e.advance(540);
    let (st, body) = whoami(&app, &console(MFA, Some(S1), Some("600"))).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("console_idle"))
    );
    // admin.mfa.session_minutes (15) has not passed, but the session is
    // over: a new sign-in and the `shield` commands need a new code.
    let (st, body) = whoami(&app, &console(MFA, Some(S2), Some("0"))).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("otp_required"))
    );
    let (st, body) = whoami(&app, &curl(MFA)).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("otp_required"))
    );
    e.advance(30);
    let mut h = console(MFA, Some(S2), Some("0"));
    h.push(("x-shield-otp", e.code()));
    let (st, _) = whoami(&app, &h).await;
    assert_eq!(st, StatusCode::OK);
    // The old session id does not end the new second-factor session.
    let (st, _) = whoami(&app, &console(MFA, Some(S1), Some("0"))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = whoami(&app, &console(MFA, Some(S2), Some("0"))).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn a_refused_request_does_not_move_the_clock() {
    let e = env().await;
    let app = e.app(10);
    let (st, _) = whoami(&app, &console(MFA, Some(S1), Some("0"))).await;
    // otp_required: the session clock started but took no input.
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    e.advance(599);
    let (st, _) = whoami(&app, &console(MFA, Some(S1), Some("0"))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    e.advance(1);
    let mut h = console(MFA, Some(S1), Some("0"));
    h.push(("x-shield-otp", e.code()));
    let (st, body) = whoami(&app, &h).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("console_idle"))
    );
}

#[tokio::test]
async fn no_clock_when_the_idle_sign_out_is_off() {
    let e = env().await;
    let app = e.app(0);
    let (st, _) = whoami(&app, &console(ADMIN, None, None)).await;
    assert_eq!(st, StatusCode::OK);
    e.advance(24 * 3600);
    let (st, _) = whoami(&app, &console(ADMIN, Some(S1), None)).await;
    assert_eq!(st, StatusCode::OK);
}
