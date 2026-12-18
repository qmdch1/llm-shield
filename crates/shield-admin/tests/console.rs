//! The web console (`admin.console`, `shield_admin::console`) with the real
//! `router()`: the static files and their headers, the browser-guard
//! exception (what passes and what stays refused), the token / second
//! factor / role / audit path of the console's API calls, the `Host`
//! allow-list and `admin.allowed_ips`, scans of the embedded files, and
//! the Node tests of the scripts (`tests/js`, run when `node` is on PATH).
//!
//! The browser protection without the console is covered by `tests/api.rs`
//! (unchanged); `console_off_*` below checks that nothing of the console
//! leaks into such an installation.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shield_admin::console::{self, ConsoleSettings, ASSETS, CONFIG_PATH, INDEX};
use shield_admin::totp::TotpSecret;
use shield_admin::{router, AdminState, AdminToken};
use shield_block::AutoBlock;
use shield_config::{AdminConfig, AutoBlockConfig, HistoryConfig, MessageLanguage};
use shield_core::{datetime, AdminAuditOutcome, AdminAuditRecord, AdminAuditSink};
use shield_history::{HistoryHandle, HistoryOptions, HistorySink, ManualClock};
use tower::ServiceExt;

const ADMIN: &str = "console-admin-token-0123456789";
const AUDITOR: &str = "console-auditor-token-0123456789";
const MFA: &str = "console-mfa-token-0123456789";
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const HOST: &str = "127.0.0.1:9000";
const SESSION: &str = "00112233445566778899aabbccddeeff";
const CHROME: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36";

// ------------------------------------------------------------ set-up

#[derive(Default)]
struct Records(Mutex<Vec<AdminAuditRecord>>);

impl AdminAuditSink for Records {
    fn record(&self, r: &AdminAuditRecord) {
        self.0.lock().unwrap().push(r.clone());
    }
}

impl Records {
    fn take(&self) -> Vec<AdminAuditRecord> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

struct Env {
    dir: tempfile::TempDir,
    sink: Arc<HistorySink>,
    handle: HistoryHandle,
    records: Arc<Records>,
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
            clock: Arc::new(ManualClock::fixed()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    Env {
        dir,
        sink,
        handle,
        records: Arc::new(Records::default()),
    }
}

fn settings() -> ConsoleSettings {
    ConsoleSettings::new(MessageLanguage::Ko, Some("shield-a".into()))
}

impl Env {
    /// Tokens: admin (`ADMIN`), auditor (`AUDITOR`), operator with a
    /// second factor (`MFA`); auto-block and the audit sink are set.
    fn state(&self) -> AdminState {
        let ab: AutoBlockConfig = serde_yaml::from_str("{}").unwrap();
        AdminState::new(self.sink.clone())
            .with_blocks(Arc::new(AutoBlock::new(&ab, Some(self.sink.clone()))))
            .with_audit_sink(self.records.clone())
            .with_token("admin-1", ADMIN)
            .with_admin_token(
                AdminToken::from_plain("audrey", AUDITOR)
                    .with_role(shield_config::AdminRole::Auditor),
            )
            .with_admin_token(
                AdminToken::from_plain("kim", MFA)
                    .with_role(shield_config::AdminRole::Operator)
                    .with_totp(TotpSecret::from_base32(SECRET).unwrap()),
            )
    }

    fn on(&self) -> Router {
        router(self.state().with_console(settings()))
    }

    fn off(&self) -> Router {
        router(self.state())
    }

    /// The current TOTP code of `SECRET` (the history's manual clock).
    fn code(&self) -> String {
        let unix = u64::try_from(datetime::unix_millis(self.sink.store().now()) / 1000).unwrap();
        TotpSecret::from_base32(SECRET).unwrap().code_at(unix)
    }

    async fn access_log(&self) -> Vec<shield_history::AdminAccessRow> {
        self.sink.store().admin_access_log(100).await.unwrap()
    }
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn reason(&self) -> String {
        self.json()["reason"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }
}

/// One request with `headers` (in order, repeats allowed), from `peer`
/// (`ConnectInfo`, as the admin listener provides it) when given.
async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, String)],
    peer: Option<&str>,
    body: Option<Value>,
) -> Answer {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, v.as_str());
    }
    let body = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let mut req = b.body(body).unwrap();
    if let Some(p) = peer {
        let addr: SocketAddr = format!("{p}:40000").parse().unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));
    }
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        headers,
        body,
    }
}

type Headers = Vec<(&'static str, String)>;

/// What Chromium sends for the address typed into the address bar.
fn nav(host: &str, site: &str) -> Headers {
    vec![
        ("host", host.into()),
        ("sec-fetch-site", site.into()),
        ("sec-fetch-mode", "navigate".into()),
        ("sec-fetch-dest", "document".into()),
        ("sec-fetch-user", "?1".into()),
        ("upgrade-insecure-requests", "1".into()),
        ("user-agent", CHROME.into()),
        ("accept", "text/html,application/xhtml+xml".into()),
        ("accept-language", "ko-KR,ko;q=0.9".into()),
        ("sec-ch-ua", "\"Chromium\";v=\"130\"".into()),
    ]
}

/// A script or style sheet the page loads.
fn asset(host: &str, dest: &str) -> Headers {
    vec![
        ("host", host.into()),
        ("sec-fetch-site", "same-origin".into()),
        ("sec-fetch-mode", "no-cors".into()),
        ("sec-fetch-dest", dest.into()),
        ("user-agent", CHROME.into()),
        ("accept-language", "ko-KR".into()),
    ]
}

/// The console's `fetch` (mode `same-origin`, credentials `omit`) with
/// `token` (none when empty); POSTs carry the page's own `Origin`.
fn api(host: &str, token: &str, post: bool) -> Headers {
    let mut h: Headers = vec![
        ("host", host.into()),
        ("sec-fetch-site", "same-origin".into()),
        ("sec-fetch-mode", "same-origin".into()),
        ("sec-fetch-dest", "empty".into()),
        ("x-shield-console", "1".into()),
        // The page's session id and its idle report (`shield_admin::idle`).
        ("x-shield-console-session", SESSION.into()),
        ("x-shield-console-idle", "0".into()),
        ("accept", "application/json".into()),
        ("user-agent", CHROME.into()),
        ("accept-language", "ko-KR".into()),
    ];
    if !token.is_empty() {
        h.push(("authorization", format!("Bearer {token}")));
    }
    if post {
        h.push(("origin", format!("https://{host}")));
    }
    h
}

fn without(h: &Headers, name: &str) -> Headers {
    h.iter().filter(|(n, _)| *n != name).cloned().collect()
}

fn with(h: &Headers, name: &'static str, value: &str) -> Headers {
    let mut h = without(h, name);
    h.push((name, value.into()));
    h
}

fn curl(token: Option<&str>) -> Headers {
    let mut h: Headers = vec![("host", HOST.into()), ("user-agent", "curl/8.4.0".into())];
    if let Some(t) = token {
        h.push(("authorization", format!("Bearer {t}")));
    }
    h
}

/// Every path the console serves, with the headers a browser sends for it.
fn console_paths() -> Vec<(&'static str, &'static str, Headers)> {
    let mut v = vec![
        ("/console", "text/html; charset=utf-8", nav(HOST, "none")),
        ("/console/", "text/html; charset=utf-8", nav(HOST, "none")),
        (
            CONFIG_PATH,
            "application/json; charset=utf-8",
            api(HOST, "", false),
        ),
    ];
    for a in ASSETS {
        v.push((a.path, a.content_type, asset(HOST, a.dest)));
    }
    v
}

const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("content-security-policy", console::CONTENT_SECURITY_POLICY),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("x-content-type-options", "nosniff"),
    ("cache-control", "no-store"),
    ("cross-origin-resource-policy", "same-origin"),
    ("cross-origin-opener-policy", "same-origin"),
];

fn assert_no_cors_or_cookie(h: &HeaderMap, what: &str) {
    assert!(
        !h.keys().any(|k| k.as_str().starts_with("access-control-")),
        "{what}: no CORS headers"
    );
    assert!(h.get("set-cookie").is_none(), "{what}: no cookie");
}

// ------------------------------------------------------------ console off

#[tokio::test]
async fn console_off_serves_no_page_and_refuses_every_browser_request() {
    let e = env().await;
    let app = e.off();
    for (path, _, headers) in console_paths() {
        let a = send(&app, Method::GET, path, &headers, None, None).await;
        assert_eq!(a.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(a.reason(), "browser_request", "{path}");
        // Not served to non-browser clients either: unrouted, behind the token.
        let a = send(&app, Method::GET, path, &curl(None), None, None).await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{path}");
        let a = send(&app, Method::GET, path, &curl(Some(ADMIN)), None, None).await;
        assert_eq!(a.status, StatusCode::NOT_FOUND, "{path}");
        assert!(a.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json"));
        assert!(a.headers.get("content-security-policy").is_none(), "{path}");
    }
    // The console's own API call, token and all: refused as before.
    for (method, uri, post) in [
        (Method::GET, "/admin/whoami", false),
        (Method::GET, "/admin/status", false),
        (Method::POST, "/admin/reload", true),
        (Method::POST, "/admin/session/end", true),
    ] {
        let a = send(&app, method, uri, &api(HOST, ADMIN, post), None, None).await;
        assert_eq!(a.status, StatusCode::FORBIDDEN, "{uri}");
        assert_eq!(a.reason(), "browser_request", "{uri}");
        assert_no_cors_or_cookie(&a.headers, uri);
    }
    e.handle.shutdown().await;
}

// ------------------------------------------------------------ files

#[tokio::test]
async fn console_files_have_their_types_and_every_security_header() {
    let e = env().await;
    let app = e.on();
    for (path, content_type, headers) in console_paths() {
        // As the browser loads it, and as a client without browser signals:
        // no token is needed either way.
        for (who, h) in [("browser", headers.clone()), ("curl", curl(None))] {
            let a = send(&app, Method::GET, path, &h, Some("127.0.0.1"), None).await;
            assert_eq!(a.status, StatusCode::OK, "{who} {path}: {:?}", a.json());
            assert_eq!(a.headers["content-type"], content_type, "{who} {path}");
            for (name, value) in SECURITY_HEADERS {
                assert_eq!(a.headers[*name], *value, "{who} {path}: {name}");
            }
            assert_no_cors_or_cookie(&a.headers, path);
            if path != CONFIG_PATH {
                let want = if path.starts_with("/console/") && path != "/console/" {
                    ASSETS.iter().find(|x| x.path == path).unwrap().body
                } else {
                    INDEX.body
                };
                assert_eq!(&a.body[..], want, "{who} {path}");
            }
        }
    }
    // config.json: the non-secret settings only.
    let a = send(&app, Method::GET, CONFIG_PATH, &curl(None), None, None).await;
    let v = a.json();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["idle_minutes", "language", "node", "notice", "version"],
        "{v}"
    );
    assert_eq!(v["language"], "ko");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["node"], "shield-a");
    assert_eq!(
        v["idle_minutes"], 10,
        "the default of admin.console.idle_minutes"
    );
    assert_eq!(v["notice"], Value::Null);
    let en = router(
        e.state()
            .with_console(ConsoleSettings::new(MessageLanguage::En, None)),
    );
    let v = send(&en, Method::GET, CONFIG_PATH, &curl(None), None, None)
        .await
        .json();
    assert_eq!(
        v,
        json!({"language": "en", "version": env!("CARGO_PKG_VERSION"), "node": null,
            "idle_minutes": 10, "notice": null})
    );
    // Holding no data, the files are neither audited nor counted.
    assert!(e.access_log().await.is_empty());
    assert!(e.records.take().is_empty());
    e.handle.shutdown().await;
}

#[tokio::test]
async fn api_responses_keep_the_json_hardening_with_the_console_on() {
    let e = env().await;
    let app = e.on();
    for (uri, token, want) in [
        ("/admin/status", Some(ADMIN), StatusCode::OK),
        ("/admin/status", None, StatusCode::UNAUTHORIZED),
        ("/admin/events/nope", Some(ADMIN), StatusCode::NOT_FOUND),
        ("/not/a/route", Some(ADMIN), StatusCode::NOT_FOUND),
        ("/not/a/route", None, StatusCode::UNAUTHORIZED),
        ("/console/nope", None, StatusCode::UNAUTHORIZED),
        ("/console/index.html", Some(ADMIN), StatusCode::NOT_FOUND),
    ] {
        let a = send(&app, Method::GET, uri, &curl(token), None, None).await;
        assert_eq!(a.status, want, "{uri}");
        assert_eq!(a.headers["cache-control"], "no-store", "{uri}");
        assert_eq!(a.headers["x-content-type-options"], "nosniff", "{uri}");
        let ct = a.headers["content-type"].to_str().unwrap();
        assert!(ct.starts_with("application/json"), "{uri}: {ct}");
    }
    // Other methods on the console's paths are not served.
    let a = send(&app, Method::POST, "/console/", &curl(None), None, None).await;
    assert_eq!(a.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(a.headers["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn config_json_carries_the_idle_limit_and_the_notice_and_nothing_else() {
    let e = env().await;
    let notice = "\u{acbd}\u{ace0}: \u{c778}\u{ac00}\u{b41c} \u{c0ac}\u{c6a9}\u{c790}\u{b9cc}\r\n\
                  <img src=x onerror=alert(1)></script>\n\tline 3";
    let cfg: AdminConfig = serde_yaml::from_str(&format!(
        "tokens: []\nconsole: {{ enabled: true, idle_minutes: 3, notice: {} }}\n",
        serde_json::to_string(notice).unwrap()
    ))
    .unwrap();
    let s = ConsoleSettings::from_config(&cfg.console, MessageLanguage::En, Some("n1".into()));
    assert_eq!(s.idle_minutes(), 3);
    let app = router(e.state().with_console(s));
    for headers in [api(HOST, "", false), curl(None)] {
        let a = send(
            &app,
            Method::GET,
            CONFIG_PATH,
            &headers,
            Some("127.0.0.1"),
            None,
        )
        .await;
        assert_eq!(a.status, StatusCode::OK);
        assert_eq!(a.headers["content-type"], "application/json; charset=utf-8");
        let v = a.json();
        assert_eq!(v.as_object().unwrap().len(), 5, "{v}");
        assert_eq!(v["idle_minutes"], 3);
        // As configured (line breaks as \n), never touched otherwise: the
        // page shows it as text.
        assert_eq!(v["notice"], notice.replace("\r\n", "\n").as_str(), "{v}");
        // No token, hash, address or path of the configuration in it.
        let body = String::from_utf8_lossy(&a.body).to_string();
        let dir = e.dir.path().display().to_string();
        for leak in [
            ADMIN, AUDITOR, MFA, SECRET, "sha256", "allowed", "tokens", &dir,
        ] {
            assert!(!body.contains(leak), "{leak}: {body}");
        }
    }
    // Off, and the second line of defence for settings built in code:
    // control and bidi override characters are dropped, the length is
    // capped, a blank notice is none, the limit is capped at 720.
    let s = ConsoleSettings::new(MessageLanguage::Ko, None)
        .with_idle_minutes(0)
        .with_notice(Some("a\u{202e}b\u{0007}c\rd\u{2066}".into()));
    let v: Value = serde_json::from_str(&s.config_json()).unwrap();
    assert_eq!(v["idle_minutes"], 0);
    assert_eq!(v["notice"], "abc\nd");
    let s = ConsoleSettings::new(MessageLanguage::Ko, None)
        .with_idle_minutes(100_000)
        .with_notice(Some(" \n\t ".into()));
    assert_eq!(s.idle_minutes(), console::IDLE_MAX_MINUTES);
    assert_eq!(s.notice(), None);
    let long = "\u{ac00}".repeat(5000);
    let s = ConsoleSettings::new(MessageLanguage::Ko, None).with_notice(Some(long));
    assert_eq!(
        s.notice().unwrap().chars().count(),
        shield_config::CONSOLE_NOTICE_MAX_CHARS
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn the_consoles_policy_enforces_trusted_types() {
    let e = env().await;
    let app = e.on();
    let csp = console::CONTENT_SECURITY_POLICY;
    for want in [
        "default-src 'none'",
        "script-src 'self'",
        "frame-ancestors 'none'",
        "form-action 'none'",
        "base-uri 'none'",
        "require-trusted-types-for 'script'",
        "trusted-types 'none'",
    ] {
        assert!(csp.split(';').any(|d| d.trim() == want), "{want} in {csp}");
    }
    assert!(!csp.contains("unsafe"), "{csp}");
    for (path, _, headers) in console_paths() {
        let a = send(&app, Method::GET, path, &headers, Some("127.0.0.1"), None).await;
        assert_eq!(a.headers["content-security-policy"], csp, "{path}");
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn console_sign_out_ends_the_second_factor_session() {
    let e = env().await;
    let app = e.on();
    let peer = Some("127.0.0.1");
    let mut h = api(HOST, MFA, false);
    h.push(("x-shield-otp", e.code()));
    let a = send(&app, Method::GET, "/admin/whoami", &h, peer, None).await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(a.json()["previous_access"], Value::Null);
    // The page's sign-out: a same-origin POST with its header and Origin.
    let a = send(
        &app,
        Method::POST,
        "/admin/session/end",
        &api(HOST, MFA, true),
        peer,
        Some(json!({})),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(a.json(), json!({"ended": true}));
    // The next call needs a new code; a second sign-out is "already ended".
    for (method, uri, post) in [
        (Method::GET, "/admin/whoami", false),
        (Method::POST, "/admin/session/end", true),
    ] {
        let a = send(&app, method, uri, &api(HOST, MFA, post), peer, None).await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(a.json()["error"], "otp_required", "{uri}");
    }
    // Tokens without a second factor (the auditor, the lowest role): ended
    // false, and whoami shows the previous request.
    let a = send(
        &app,
        Method::POST,
        "/admin/session/end",
        &api(HOST, AUDITOR, true),
        peer,
        Some(json!({})),
    )
    .await;
    assert_eq!(a.json(), json!({"ended": false}));
    let a = send(
        &app,
        Method::GET,
        "/admin/whoami",
        &api(HOST, AUDITOR, false),
        peer,
        None,
    )
    .await;
    assert_eq!(a.json()["previous_access"]["client_ip"], "127.0.0.1");
    let rows = e.access_log().await;
    assert!(rows.iter().any(|r| r.admin_id == "kim"
        && r.endpoint == "POST /admin/session/end"
        && r.status == Some(200)));
    assert!(rows.iter().any(|r| r.admin_id == "audrey"
        && r.endpoint == "POST /admin/session/end"
        && r.status == Some(200)));
    e.handle.shutdown().await;
}

// ------------------------------------------------------------ the guard

#[tokio::test]
async fn only_the_consoles_own_browser_requests_pass_the_guard() {
    let e = env().await;
    let app = e.on();
    let get = Method::GET;
    let post = Method::POST;
    let a = api(HOST, ADMIN, false);
    let p = api(HOST, ADMIN, true);
    let block =
        Some(json!({"target": "ip:10.0.0.7", "reason": "console test", "duration_secs": 60}));
    type Case = (
        &'static str,
        Method,
        &'static str,
        Headers,
        Option<Value>,
        StatusCode,
    );
    let cases: Vec<Case> = vec![
        // Allowed: the page, its files, its API calls.
        (
            "typed address",
            get.clone(),
            "/console/",
            nav(HOST, "none"),
            None,
            StatusCode::OK,
        ),
        (
            "reload of the page",
            get.clone(),
            "/console/",
            nav(HOST, "same-origin"),
            None,
            StatusCode::OK,
        ),
        (
            "script",
            get.clone(),
            "/console/app.js",
            asset(HOST, "script"),
            None,
            StatusCode::OK,
        ),
        (
            "style sheet",
            get.clone(),
            "/console/app.css",
            asset(HOST, "style"),
            None,
            StatusCode::OK,
        ),
        (
            "whoami",
            get.clone(),
            "/admin/whoami",
            a.clone(),
            None,
            StatusCode::OK,
        ),
        (
            "events",
            get.clone(),
            "/admin/events?limit=5",
            a.clone(),
            None,
            StatusCode::OK,
        ),
        (
            "cors mode",
            get.clone(),
            "/admin/status",
            with(&a, "sec-fetch-mode", "cors"),
            None,
            StatusCode::OK,
        ),
        (
            "manual block",
            post.clone(),
            "/admin/blocks",
            p.clone(),
            block.clone(),
            StatusCode::CREATED,
        ),
        (
            "a cookie of another app",
            get.clone(),
            "/admin/stats",
            with(&a, "cookie", "JSESSIONID=x"),
            None,
            StatusCode::OK,
        ),
        (
            "sign-out (session end)",
            post.clone(),
            "/admin/session/end",
            p.clone(),
            Some(json!({})),
            StatusCode::OK,
        ),
        // Refused: everything else a browser can send.
        (
            "link from another site",
            get.clone(),
            "/console/",
            nav(HOST, "cross-site"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "link from a sibling",
            get.clone(),
            "/console/",
            nav(HOST, "same-site"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "framed",
            get.clone(),
            "/console/",
            with(&nav(HOST, "same-origin"), "sec-fetch-dest", "iframe"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "navigation to the API",
            get.clone(),
            "/admin/status",
            with(
                &nav(HOST, "none"),
                "authorization",
                &format!("Bearer {ADMIN}"),
            ),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "script of another site",
            get.clone(),
            "/console/app.js",
            with(&asset(HOST, "script"), "sec-fetch-site", "cross-site"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "without the console header",
            get.clone(),
            "/admin/whoami",
            without(&a, "x-shield-console"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "POST without the console header",
            post.clone(),
            "/admin/blocks",
            without(&p, "x-shield-console"),
            block.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            "from another Origin",
            post.clone(),
            "/admin/blocks",
            with(&p, "origin", "https://evil.example"),
            block.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            "Origin with another port",
            post.clone(),
            "/admin/blocks",
            with(&p, "origin", "https://127.0.0.1:9001"),
            block.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            "Origin null",
            post.clone(),
            "/admin/blocks",
            with(&p, "origin", "null"),
            block.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            "cross-site fetch",
            get.clone(),
            "/admin/whoami",
            with(&a, "sec-fetch-site", "cross-site"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "same-site fetch",
            get.clone(),
            "/admin/whoami",
            with(&a, "sec-fetch-site", "same-site"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "without Sec-Fetch-Site",
            get.clone(),
            "/admin/whoami",
            without(&a, "sec-fetch-site"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "plain HTTP (no Fetch Metadata)",
            get.clone(),
            "/admin/whoami",
            without(
                &without(&without(&a, "sec-fetch-site"), "sec-fetch-dest"),
                "sec-fetch-mode",
            ),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "no-cors (img, form)",
            get.clone(),
            "/admin/whoami",
            with(&a, "sec-fetch-mode", "no-cors"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "as an image",
            get.clone(),
            "/admin/whoami",
            with(&a, "sec-fetch-dest", "image"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "DELETE (not used by the console)",
            Method::DELETE,
            "/admin/blocks/ip:10.0.0.7",
            p.clone(),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "preflight",
            Method::OPTIONS,
            "/admin/blocks",
            with(&p, "access-control-request-method", "POST"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "unknown console file",
            get.clone(),
            "/console/app.js.map",
            asset(HOST, "script"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "config.json without the header",
            get.clone(),
            CONFIG_PATH,
            without(&api(HOST, "", false), "x-shield-console"),
            None,
            StatusCode::FORBIDDEN,
        ),
        // The new route is no exception: another site cannot sign the
        // administrator out either.
        (
            "session end from another site",
            post.clone(),
            "/admin/session/end",
            with(&p, "sec-fetch-site", "cross-site"),
            Some(json!({})),
            StatusCode::FORBIDDEN,
        ),
        (
            "session end from a sibling host",
            post.clone(),
            "/admin/session/end",
            with(&p, "sec-fetch-site", "same-site"),
            Some(json!({})),
            StatusCode::FORBIDDEN,
        ),
        (
            "session end from another Origin",
            post.clone(),
            "/admin/session/end",
            with(&p, "origin", "https://evil.example"),
            Some(json!({})),
            StatusCode::FORBIDDEN,
        ),
        (
            "session end without the console header",
            post.clone(),
            "/admin/session/end",
            without(&p, "x-shield-console"),
            Some(json!({})),
            StatusCode::FORBIDDEN,
        ),
        (
            "session end as a form (no-cors)",
            post.clone(),
            "/admin/session/end",
            with(&p, "sec-fetch-mode", "no-cors"),
            Some(json!({})),
            StatusCode::FORBIDDEN,
        ),
        (
            "session end as a navigation",
            post.clone(),
            "/admin/session/end",
            with(
                &nav(HOST, "same-origin"),
                "authorization",
                &format!("Bearer {ADMIN}"),
            ),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "session end without Fetch Metadata",
            post.clone(),
            "/admin/session/end",
            without(&p, "sec-fetch-site"),
            Some(json!({})),
            StatusCode::FORBIDDEN,
        ),
        (
            "session end preflight",
            Method::OPTIONS,
            "/admin/session/end",
            with(&p, "access-control-request-method", "POST"),
            None,
            StatusCode::FORBIDDEN,
        ),
    ];
    let mut failures = Vec::new();
    for (name, method, uri, headers, body, want) in cases {
        let a = send(&app, method.clone(), uri, &headers, Some("127.0.0.1"), body).await;
        if a.status != want {
            failures.push(format!(
                "{name}: {method} {uri} -> {} {:?}",
                a.status,
                a.json()
            ));
            continue;
        }
        assert_no_cors_or_cookie(&a.headers, name);
        if want == StatusCode::FORBIDDEN && a.reason() != "browser_request" {
            failures.push(format!("{name}: reason {:?}", a.reason()));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    e.handle.shutdown().await;
}

#[tokio::test]
async fn console_api_calls_take_the_token_path_and_are_audited() {
    let e = env().await;
    let app = e.on();
    let peer = Some("127.0.0.1");
    // A valid token: answered and audited like any other client.
    let a = send(
        &app,
        Method::GET,
        "/admin/whoami",
        &api(HOST, ADMIN, false),
        peer,
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(a.json()["id"], "admin-1");
    assert_eq!(a.json()["mfa"], false);
    let block = json!({"target": "ip:10.0.0.7", "reason": "console test", "duration_secs": 60});
    let a = send(
        &app,
        Method::POST,
        "/admin/blocks",
        &api(HOST, ADMIN, true),
        peer,
        Some(block),
    )
    .await;
    assert_eq!(a.status, StatusCode::CREATED, "{:?}", a.json());
    assert_eq!(a.json()["actor"], "admin-1");
    let rows = e.access_log().await;
    let endpoints: Vec<(&str, &str, Option<i64>)> = rows
        .iter()
        .map(|r| (r.admin_id.as_str(), r.endpoint.as_str(), r.status))
        .collect();
    assert!(
        endpoints.contains(&("admin-1", "GET /admin/whoami", Some(200))),
        "{endpoints:?}"
    );
    assert!(
        endpoints.contains(&("admin-1", "POST /admin/blocks", Some(201))),
        "{endpoints:?}"
    );
    let recs = e.records.take();
    assert!(recs.iter().any(|r| r.admin_id.as_deref() == Some("admin-1")
        && r.endpoint == "/admin/blocks"
        && r.outcome == AdminAuditOutcome::Allowed
        && r.status == 201));
    // The token never reaches the trail.
    for r in &rows {
        assert!(!format!("{r:?}").contains(ADMIN));
    }

    // No token, a wrong token: 401 as for any client.
    let a = send(
        &app,
        Method::GET,
        "/admin/whoami",
        &api(HOST, "", false),
        peer,
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    let a = send(
        &app,
        Method::GET,
        "/admin/whoami",
        &api(HOST, "wrong-token", false),
        peer,
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);

    // The role is checked and the refusal audited with the token id.
    let block = json!({"target": "ip:10.0.0.8", "reason": "auditor try", "duration_secs": 60});
    let a = send(
        &app,
        Method::POST,
        "/admin/blocks",
        &api(HOST, AUDITOR, true),
        peer,
        Some(block),
    )
    .await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    assert_eq!(a.reason(), "insufficient_role");
    let a = send(
        &app,
        Method::GET,
        "/admin/events/x/raw",
        &api(HOST, AUDITOR, false),
        peer,
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    let rows = e.access_log().await;
    assert!(rows.iter().any(|r| r.admin_id == "audrey"
        && r.endpoint == "POST /admin/blocks"
        && r.query
            .as_deref()
            .is_some_and(|q| q.starts_with("denied insufficient_role"))));

    // A refused browser request is audited as before the token check
    // (admin id `-`, rate limited).
    let a = send(
        &app,
        Method::GET,
        "/admin/whoami",
        &with(&api(HOST, ADMIN, false), "sec-fetch-site", "cross-site"),
        peer,
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    let rows = e.access_log().await;
    assert!(rows.iter().any(|r| r.admin_id == "-"
        && r.query
            .as_deref()
            .is_some_and(|q| q.contains("browser_request"))));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn host_names_and_allowed_ips_still_apply_to_the_console() {
    let e = env().await;
    let app = e.on();
    // A foreign host name (DNS rebinding: the page is "same-origin" with
    // itself, Origin and Host agree, and still the name is refused).
    let evil = "rebind.attacker.example:9000";
    let rebinding = with(
        &api(evil, ADMIN, true),
        "origin",
        "http://rebind.attacker.example:9000",
    );
    for (name, method, uri, headers) in [
        ("page", Method::GET, "/console/", nav(evil, "none")),
        (
            "script",
            Method::GET,
            "/console/app.js",
            asset(evil, "script"),
        ),
        ("config", Method::GET, CONFIG_PATH, api(evil, "", false)),
        ("api", Method::GET, "/admin/whoami", api(evil, ADMIN, false)),
        ("rebinding", Method::POST, "/admin/reload", rebinding),
    ] {
        let a = send(&app, method, uri, &headers, Some("127.0.0.1"), None).await;
        assert_eq!(a.status, StatusCode::FORBIDDEN, "{name}");
        assert_eq!(a.reason(), "host_not_allowed", "{name}");
    }
    // An accepted name works.
    let named = router(
        e.state()
            .with_allowed_hosts(["shield.corp.example"])
            .with_console(settings()),
    );
    let host = "shield.corp.example";
    let a = send(
        &named,
        Method::GET,
        "/console/",
        &nav(host, "none"),
        Some("127.0.0.1"),
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::OK);
    let a = send(
        &named,
        Method::POST,
        "/admin/blocks",
        &api(host, ADMIN, true),
        Some("127.0.0.1"),
        Some(json!({"target": "ip:10.0.0.7", "reason": "x", "duration_secs": 60})),
    )
    .await;
    assert_eq!(a.status, StatusCode::CREATED, "{:?}", a.json());

    // admin.allowed_ips: the page and the API alike.
    let limited = router(
        e.state()
            .with_allowed_ips(["10.0.0.0/8".parse().unwrap()])
            .with_console(settings()),
    );
    for (peer, want) in [
        (Some("10.1.2.3"), StatusCode::OK),
        (Some("192.168.1.5"), StatusCode::FORBIDDEN),
        (None, StatusCode::FORBIDDEN),
    ] {
        for (path, headers) in [
            ("/console/", nav(HOST, "none")),
            ("/console/app.js", asset(HOST, "script")),
            ("/admin/whoami", api(HOST, ADMIN, false)),
        ] {
            let a = send(&limited, Method::GET, path, &headers, peer, None).await;
            assert_eq!(a.status, want, "{path} from {peer:?}");
            if want == StatusCode::FORBIDDEN {
                assert_eq!(a.reason(), "ip_not_allowed", "{path} from {peer:?}");
            }
        }
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn the_second_factor_applies_to_console_calls() {
    let e = env().await;
    let app = e.on();
    let peer = Some("127.0.0.1");
    let call = |otp: Option<String>| {
        let mut h = api(HOST, MFA, false);
        if let Some(c) = otp {
            h.push(("x-shield-otp", c));
        }
        h
    };
    let a = send(&app, Method::GET, "/admin/whoami", &call(None), peer, None).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    assert_eq!(a.json()["error"], "otp_required");
    let a = send(
        &app,
        Method::GET,
        "/admin/whoami",
        &call(Some("12345x".into())),
        peer,
        None,
    )
    .await;
    assert_eq!(a.json()["error"], "otp_invalid");
    let a = send(
        &app,
        Method::GET,
        "/admin/whoami",
        &call(Some(e.code())),
        peer,
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(a.json()["mfa"], true);
    assert!(a.json()["mfa_session_expires_at"].is_string());
    // The session: no code from the same address, a code again from another.
    let a = send(&app, Method::GET, "/admin/status", &call(None), peer, None).await;
    assert_eq!(a.status, StatusCode::OK);
    for other in ["127.0.0.2", "10.0.0.9"] {
        let a = send(
            &app,
            Method::GET,
            "/admin/status",
            &call(None),
            Some(other),
            None,
        )
        .await;
        assert_eq!(a.json()["error"], "otp_required", "{other}");
    }
    // A replayed code is refused.
    let a = send(
        &app,
        Method::GET,
        "/admin/status",
        &call(Some(e.code())),
        peer,
        None,
    )
    .await;
    assert_eq!(a.json()["error"], "otp_invalid");
    // denied otp_* rows carry the token id, never the code.
    let rows = e.access_log().await;
    assert!(rows.iter().any(|r| r.admin_id == "kim"
        && r.query
            .as_deref()
            .is_some_and(|q| q.starts_with("denied otp_required"))));
    for r in &rows {
        assert!(!format!("{r:?}").contains(&e.code()));
    }

    // A token whose secret file is unusable: otp_unavailable.
    let file = e.dir.path().join("missing.totp");
    let cfg: AdminConfig = serde_yaml::from_str(&format!(
        "tokens:\n- {{id: lee, sha256: {}, totp_secret_file: '{}'}}\n",
        hex::encode(Sha256::digest(b"lee-token-0123456789abcdef")),
        file.display()
    ))
    .unwrap();
    let broken = router(
        AdminState::new(e.sink.clone())
            .with_access_config(&cfg)
            .unwrap()
            .with_console(settings()),
    );
    let a = send(
        &broken,
        Method::GET,
        "/admin/whoami",
        &api(HOST, "lee-token-0123456789abcdef", false),
        peer,
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    assert_eq!(a.json()["error"], "otp_unavailable");
    e.handle.shutdown().await;
}

#[tokio::test]
async fn the_lockout_applies_to_console_calls() {
    let e = env().await;
    let app = e.on();
    let peer = Some("10.0.0.20");
    for i in 0..10 {
        let a = send(
            &app,
            Method::GET,
            "/admin/whoami",
            &api(HOST, &format!("guess-{i}"), false),
            peer,
            None,
        )
        .await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "guess {i}");
    }
    // Locked out: even the right token is refused, through the console too.
    let a = send(
        &app,
        Method::GET,
        "/admin/whoami",
        &api(HOST, ADMIN, false),
        peer,
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(a.headers.get("retry-after").is_some());
    // Wrong one-time codes count as well (another client).
    let peer = Some("10.0.0.21");
    for _ in 0..10 {
        let mut h = api(HOST, MFA, false);
        h.push(("x-shield-otp", "000000".into()));
        let a = send(&app, Method::GET, "/admin/whoami", &h, peer, None).await;
        if a.status == StatusCode::OK {
            // 000000 happened to be the current code: nothing to test with it.
            e.handle.shutdown().await;
            return;
        }
    }
    let a = send(
        &app,
        Method::GET,
        "/admin/whoami",
        &api(HOST, ADMIN, false),
        peer,
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS);
    e.handle.shutdown().await;
}

#[test]
fn a_non_loopback_listener_needs_tls() {
    let a = |s: &str| s.parse::<SocketAddr>().unwrap();
    assert!(console::serve_check(a("127.0.0.1:9000"), false).is_ok());
    assert!(console::serve_check(a("[::1]:9000"), false).is_ok());
    assert!(console::serve_check(a("10.0.9.5:9443"), true).is_ok());
    assert!(console::serve_check(a("10.0.9.5:9000"), false).is_err());
    assert!(console::serve_check(a("0.0.0.0:9000"), false).is_err());
    assert!(console::serve_check(a("[::]:9000"), false).is_err());
}

// ------------------------------------------------------------ the files themselves

fn assets_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/console")
}

fn read(name: &str) -> String {
    std::fs::read_to_string(assets_dir().join(name)).unwrap()
}

/// A small matcher for the source scan (no regex crate, so nothing is
/// added to the dependency tree). A pattern is a sequence of literal parts
/// that may be separated by white space (`\s*`), with optional word
/// boundaries; three rules need a few lines of their own.
mod scan {
    fn ident(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_' || c == '$'
    }

    fn skip_ws(s: &str, mut i: usize) -> usize {
        while let Some(c) = s[i..].chars().next().filter(|c| c.is_whitespace()) {
            i += c.len_utf8();
        }
        i
    }

    fn starts(s: &str, i: usize, p: &str, ci: bool) -> bool {
        let rest = &s.as_bytes()[i..];
        rest.len() >= p.len()
            && if ci {
                rest[..p.len()].eq_ignore_ascii_case(p.as_bytes())
            } else {
                &rest[..p.len()] == p.as_bytes()
            }
    }

    /// End of `parts` matched at `i` (white space allowed between parts).
    fn seq(s: &str, mut i: usize, parts: &[&str], ci: bool) -> Option<usize> {
        for (n, p) in parts.iter().enumerate() {
            if n > 0 {
                i = skip_ws(s, i);
            }
            if !starts(s, i, p, ci) {
                return None;
            }
            i += p.len();
        }
        Some(i)
    }

    fn boundary_before(s: &str, i: usize) -> bool {
        s[..i].chars().next_back().is_none_or(|c| !ident(c))
    }

    fn boundary_after(s: &str, i: usize) -> bool {
        s[i..].chars().next().is_none_or(|c| !ident(c))
    }

    pub enum Rule {
        /// Parts, word boundary before, word boundary after, ignore case.
        Seq(Vec<&'static str>, bool, bool, bool),
        /// `setAttribute('href' | 'src' | 'srcdoc' | 'action' |
        /// 'formaction' | 'style' | 'on...'` (any quote, any case).
        SetAttribute,
        /// `.on<letters> =`.
        HandlerProperty,
        /// `//host.tld/`.
        ProtocolRelative,
    }

    pub fn matches(s: &str, rule: &Rule) -> bool {
        s.char_indices().any(|(i, _)| match rule {
            Rule::Seq(parts, before, after, ci) => {
                (!before || boundary_before(s, i))
                    && seq(s, i, parts, *ci).is_some_and(|end| !after || boundary_after(s, end))
            }
            Rule::SetAttribute => seq(s, i, &["setattribute", "("], true).is_some_and(|j| {
                let j = skip_ws(s, j);
                let Some(q) = s[j..].chars().next().filter(|c| "'\"`".contains(*c)) else {
                    return false;
                };
                let name: String = s[j + 1..]
                    .chars()
                    .take_while(|c| *c != q)
                    .collect::<String>()
                    .to_ascii_lowercase();
                ["href", "src", "srcdoc", "action", "formaction", "style"].contains(&name.as_str())
                    || (name.len() > 2 && name.starts_with("on"))
            }),
            Rule::HandlerProperty => seq(s, i, &[".", "on"], false).is_some_and(|j| {
                let letters = s[j..]
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase())
                    .count();
                letters > 0 && s[skip_ws(s, j + letters)..].starts_with('=')
            }),
            Rule::ProtocolRelative => {
                s[i..].starts_with("//") && {
                    let run: String = s[i + 2..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                        .collect();
                    let next = s[i + 2 + run.len()..].chars().next();
                    let tld = run.rsplit('.').next().unwrap_or("");
                    next == Some('/')
                        && run.contains('.')
                        && run.len() > tld.len() + 1
                        && tld.len() >= 2
                        && tld.chars().all(|c| c.is_ascii_alphabetic())
                }
            }
        })
    }

    /// The source without comments, like `code()` of
    /// tests/js/scripts.test.js: `/* ... */`, then `//` to the end of a line
    /// unless after `:` or `\`.
    pub fn code(src: &str) -> String {
        let mut out = String::new();
        let mut rest = src;
        while let Some(i) = rest.find("/*") {
            out.push_str(&rest[..i]);
            rest = rest[i + 2..]
                .find("*/")
                .map_or("", |j| &rest[i + 2 + j + 2..]);
        }
        out.push_str(rest);
        out.lines()
            .map(|l| {
                let cut = l
                    .match_indices("//")
                    .map(|(i, _)| i)
                    .find(|&i| i == 0 || !matches!(l.as_bytes()[i - 1], b':' | b'\\'));
                &l[..cut.unwrap_or(l.len())]
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Attributes of every tag of an HTML document: `(tag, name, value)`,
    /// names and tags in lower case.
    pub fn attributes(html: &str) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for chunk in html.split('<').skip(1) {
            let tag_text = chunk.split('>').next().unwrap_or("");
            if tag_text.starts_with('!') || tag_text.starts_with('/') {
                continue;
            }
            let mut chars = tag_text.chars().peekable();
            let tag: String = chars
                .by_ref()
                .take_while(|c| !c.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            loop {
                while chars.next_if(|c| c.is_whitespace() || *c == '/').is_some() {}
                let name: String =
                    std::iter::from_fn(|| chars.next_if(|c| !c.is_whitespace() && *c != '='))
                        .collect();
                if name.is_empty() {
                    break;
                }
                while chars.next_if(|c| c.is_whitespace()).is_some() {}
                let mut value = String::new();
                if chars.next_if_eq(&'=').is_some() {
                    while chars.next_if(|c| c.is_whitespace()).is_some() {}
                    match chars.next_if(|c| *c == '"' || *c == '\'') {
                        Some(q) => value = chars.by_ref().take_while(|c| *c != q).collect(),
                        None => {
                            value = std::iter::from_fn(|| chars.next_if(|c| !c.is_whitespace()))
                                .collect()
                        }
                    }
                }
                out.push((tag.clone(), name.to_ascii_lowercase(), value));
            }
        }
        out
    }
}

use scan::Rule;

/// `(rule, what)`; kept in step with `FORBIDDEN` of tests/js/scripts.test.js.
fn forbidden() -> Vec<(Rule, &'static str)> {
    let lit = |p: &'static str| Rule::Seq(vec![p], false, false, false);
    let word = |parts: Vec<&'static str>, after: bool| Rule::Seq(parts, true, after, false);
    let mut v = vec![
        (lit("innerHTML"), "innerHTML"),
        (lit("outerHTML"), "outerHTML"),
        (lit("insertAdjacentHTML"), "insertAdjacentHTML"),
        (lit("createContextualFragment"), "createContextualFragment"),
        (lit("DOMParser"), "DOMParser"),
        (
            Rule::Seq(vec!["document", ".", "write"], false, false, false),
            "document.write",
        ),
        (word(vec!["eval", "("], false), "eval"),
        (word(vec!["new", "Function"], true), "new Function"),
        (word(vec!["Function", "("], false), "Function()"),
        (Rule::SetAttribute, "URL, style or handler attribute"),
        (Rule::HandlerProperty, "event handler property"),
        (
            Rule::Seq(vec!["javascript:"], false, false, true),
            "javascript: URL",
        ),
        (word(vec!["import", "("], false), "dynamic import"),
        (lit("localStorage"), "browser storage"),
        (lit("sessionStorage"), "browser storage"),
        (lit("indexedDB"), "browser storage"),
        (
            Rule::Seq(vec!["document", ".", "cookie"], false, false, false),
            "cookies",
        ),
        (word(vec!["location", "="], false), "location changes"),
        (word(vec!["window", ".", "open"], true), "window.open"),
        (
            Rule::Seq(vec!["http://"], false, false, true),
            "absolute URL",
        ),
        (
            Rule::Seq(vec!["https://"], false, false, true),
            "absolute URL",
        ),
        (Rule::ProtocolRelative, "protocol-relative URL"),
        (word(vec!["XMLHttpRequest"], true), "other network APIs"),
        (word(vec!["WebSocket"], true), "other network APIs"),
        (word(vec!["EventSource"], true), "other network APIs"),
        (lit("sendBeacon"), "other network APIs"),
    ];
    for f in ["setTimeout", "setInterval"] {
        for q in ["'", "\"", "`"] {
            v.push((
                word(vec![f, "(", q], false),
                "setTimeout / setInterval with a string",
            ));
        }
    }
    for p in ["href", "src", "srcdoc", "action", "formAction", "cssText"] {
        v.push((
            Rule::Seq(vec![".", p, "="], false, false, false),
            "URL or style property",
        ));
    }
    for m in ["log", "info", "warn", "error", "debug", "trace", "dir"] {
        v.push((
            word(vec!["console", ".", m], true),
            "browser console output",
        ));
    }
    for m in ["href", "assign", "replace", "search", "hash"] {
        v.push((word(vec!["location", ".", m], true), "location changes"));
    }
    v
}

#[test]
fn the_scripts_hold_no_markup_code_or_url_sink_and_no_external_reference() {
    let rules = forbidden();
    let hit = |s: &str| {
        rules
            .iter()
            .find(|(r, _)| scan::matches(s, r))
            .map(|(_, w)| *w)
    };
    // The scan catches what it is meant to catch, and only that.
    for (sample, want) in [
        ("el.innerHTML = x", "innerHTML"),
        (
            "el.insertAdjacentHTML('beforeend', x)",
            "insertAdjacentHTML",
        ),
        ("document . write(x)", "document.write"),
        ("x = eval (y)", "eval"),
        ("new  Function('a')", "new Function"),
        (
            "setTimeout('alert(1)', 1)",
            "setTimeout / setInterval with a string",
        ),
        (
            "setInterval( `x`, 1)",
            "setTimeout / setInterval with a string",
        ),
        ("a.href = x", "URL or style property"),
        ("img.src=x", "URL or style property"),
        (
            "el.setAttribute( \"OnClick\", x)",
            "URL, style or handler attribute",
        ),
        (
            "el.setAttribute('style', x)",
            "URL, style or handler attribute",
        ),
        ("el.onerror = f", "event handler property"),
        ("window.localStorage.setItem(1)", "browser storage"),
        ("console.log(token)", "browser console output"),
        ("location.assign(x)", "location changes"),
        ("location = x", "location changes"),
        ("fetch('HTTPS://cdn.example/x')", "absolute URL"),
        ("import('x.js')", "dynamic import"),
        ("a = '//cdn.example.com/x.js'", "protocol-relative URL"),
        ("new WebSocket(u)", "other network APIs"),
    ] {
        assert_eq!(hit(sample), Some(want), "{sample}");
    }
    for clean in [
        "el.setAttribute('aria-label', x)",
        "retrieval(x)",
        "el.addEventListener('click', f)",
        "const one = 1; x.onlyText",
        "// Controls, bidi overrides",
        "Core.display(v)",
        "a.value = b",
    ] {
        assert_eq!(hit(clean), None, "{clean}");
    }
    assert_eq!(
        scan::code("a(); // b.innerHTML\n/* c.innerHTML */ d"),
        "a(); \n d"
    );
    assert_eq!(scan::code("x = 'a://b'; // c"), "x = 'a://b'; ");

    let mut scripts = Vec::new();
    for entry in std::fs::read_dir(assets_dir()).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.ends_with(".js") {
            scripts.push(name);
        }
    }
    scripts.sort();
    assert_eq!(scripts, ["app.js", "core.js", "i18n.js"]);
    for s in &scripts {
        let src = read(s);
        // Every script on disk is one the page loads, embedded as it is.
        let path = format!("/console/{s}");
        let a = ASSETS.iter().find(|a| a.path == path).expect("embedded");
        assert_eq!(a.body, src.as_bytes(), "{s} embedded as on disk");
        // The one URL the page sets: in saveFile() of app.js, a blob: URL
        // it has just made from its own Blob (report export). Exactly these
        // two lines, once, in app.js only (as tests/js/scripts.test.js).
        const BLOB_DOWNLOAD: &str =
            "const blobUrl = env.createObjectURL(blob);\n      link.href = blobUrl;\n";
        assert_eq!(
            src.matches(BLOB_DOWNLOAD).count(),
            usize::from(s == "app.js"),
            "{s}: the blob: download link"
        );
        let src = src.replacen(BLOB_DOWNLOAD, "", 1);
        // Comments too: nothing that reads like a recipe for these.
        for text in [src.clone(), scan::code(&src)] {
            if let Some(what) = hit(&text) {
                panic!("{s}: {what}");
            }
        }
        // Not minified, no hidden or reordering characters.
        for (i, line) in src.lines().enumerate() {
            assert!(line.chars().count() <= 200, "{s}:{}: long line", i + 1);
        }
        assert!(
            !src.chars().any(|c| matches!(c,
                '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')),
            "{s}: hidden characters"
        );
    }
}

#[test]
fn the_style_sheet_and_page_reference_nothing_outside_the_listener() {
    let css = read("app.css");
    let css_code: String = css
        .split("*/")
        .map(|chunk| chunk.split("/*").next().unwrap_or(""))
        .collect();
    for bad in [
        "url(",
        "@import",
        "@font-face",
        "http:",
        "https:",
        "//",
        "expression(",
        "\\",
    ] {
        assert!(!css_code.contains(bad), "app.css: {bad}");
    }

    let html = read("index.html");
    let lower = html.to_ascii_lowercase();
    // Scripts: external, deferred, exactly the embedded ones in order, no
    // inline code.
    let mut srcs = Vec::new();
    for chunk in lower.split("<script").skip(1) {
        let (attrs, after) = chunk.split_once('>').expect("script tag");
        let inline = after.split("</script>").next().unwrap_or("");
        assert!(inline.trim().is_empty(), "inline script");
        assert!(attrs.contains(" defer"), "deferred: {attrs}");
        srcs.push(
            attrs
                .split("src=\"")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .expect("src")
                .to_string(),
        );
    }
    let want: Vec<String> = ASSETS
        .iter()
        .filter(|a| a.dest == "script")
        .map(|a| a.path.to_string())
        .collect();
    assert_eq!(
        srcs, want,
        "the page loads exactly the embedded scripts, in order"
    );
    assert!(!lower.contains("<style"), "inline style");
    // No handler or style attribute; every reference is a console file
    // (the favicon link is an empty data URL, so the browser asks for no
    // /favicon.ico).
    let attrs = scan::attributes(&html);
    assert!(attrs.len() > 10, "parsed the page: {attrs:?}");
    let mut refs = Vec::new();
    for (tag, name, value) in &attrs {
        assert!(!name.starts_with("on"), "<{tag} {name}>: handler attribute");
        assert_ne!(name, "style", "<{tag}>: style attribute");
        if [
            "src",
            "href",
            "action",
            "formaction",
            "srcset",
            "poster",
            "data",
            "background",
        ]
        .contains(&name.as_str())
        {
            assert!(
                value == "data:," || ASSETS.iter().any(|a| a.path == value),
                "<{tag} {name}={value:?}>"
            );
            refs.push(value.clone());
        }
    }
    assert_eq!(
        refs.len(),
        ASSETS.len() + 1,
        "stylesheet, three scripts, favicon: {refs:?}"
    );
    for bad in [
        "http:", "https:", "//", "<iframe", "<object", "<embed", "<base", "<form", "<img", "<a ",
    ] {
        assert!(!lower.contains(bad), "index.html: {bad}");
    }
    assert!(lower.contains(r#"<meta name="referrer" content="no-referrer">"#));
    // Size of everything embedded (kept small; no bundled libraries).
    let total: usize = INDEX.body.len() + ASSETS.iter().map(|a| a.body.len()).sum::<usize>();
    assert!(total < 280 * 1024, "embedded console: {total} bytes");
}

// ------------------------------------------------------------ Node tests

/// `node --test` on tests/js (the DOM-free logic, the dictionary, the
/// source scan and the smoke test of the page). Without Node on PATH the
/// test prints a note and passes; set `SHIELD_REQUIRE_NODE=1` to make a
/// missing Node a failure (CI).
#[test]
fn node_tests_of_the_scripts() {
    let required = std::env::var("SHIELD_REQUIRE_NODE").is_ok_and(|v| v == "1");
    let version = match Command::new("node").arg("--version").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => {
            assert!(!required, "SHIELD_REQUIRE_NODE=1 but `node` is not on PATH");
            eprintln!("note: `node` is not on PATH; the console's JavaScript tests (tests/js) were not run");
            return;
        }
    };
    let major: u32 = version
        .trim_start_matches('v')
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    if major < 18 {
        assert!(
            !required,
            "node {version} has no test runner (18 or later needed)"
        );
        eprintln!("note: node {version} is older than 18 (no node:test); tests/js were not run");
        return;
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/js");
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".test.js"))
        .collect();
    files.sort();
    assert!(files.len() >= 4, "{files:?}");
    let out = Command::new("node")
        .arg("--test")
        .args(&files)
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "node --test failed ({version}):\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pass = stdout
        .lines()
        .find_map(|l| l.strip_prefix("# pass "))
        .unwrap_or("?");
    eprintln!("node {version}: tests/js passed ({pass} tests)");
}
