//! Changes of the configuration file through the admin API
//! (`shield_admin::manage`): token management (`/admin/tokens...`) and
//! configuration editing (`/admin/config`). The role matrix, refusals, the
//! secret shown once, changes taking effect through the reload, the
//! rollback of a refused reload, the switch (`admin.manage.enabled`), the
//! second-factor rule, the upstream credential guard and the audit trail. The configuration file and the reload are fakes that behave like
//! the binary's: settings are made on the YAML tree, the reload installs
//! the file's `admin.tokens`.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shield_admin::manage::{self, Applied, Change, ChangeError, ConfigFile, Setting};
use shield_admin::totp::TotpSecret;
use shield_admin::{router, AdminAccessHandle, AdminState, AdminToken, Reloader};
use shield_config::reload::{ReloadOutcome, ReloadReport, ReloadStats};
use shield_config::{AdminConfig, AdminRole, HistoryConfig};
use shield_core::datetime;
use shield_history::{HistoryHandle, HistoryOptions, HistorySink, ManualClock};
use tower::ServiceExt;

const BOSS: &str = "tokens-boss-token-0123456789abcdef";
const OPERATOR: &str = "tokens-operator-token-0123456789";
const AUDITOR: &str = "tokens-auditor-token-0123456789";
const OLD: &str = "tokens-old-admin-token-0123456789";
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
/// The second factor of `BOSS`: changes need one.
const BOSS_SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
/// An admin token without a second factor.
const PLAIN: &str = "tokens-plain-admin-token-0123456789";

fn sha(s: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// The file as the binary keeps it: text, changed through the YAML tree.
struct FakeFile {
    text: Mutex<String>,
    writes: AtomicUsize,
}

impl ConfigFile for FakeFile {
    fn read(&self) -> Result<String, String> {
        Ok(self.text.lock().unwrap().clone())
    }

    fn apply(&self, text: &str, change: &Change) -> Result<Applied, ChangeError> {
        let mut root = manage::parse_root(text).map_err(ChangeError::Io)?;
        match change {
            Change::Token(t) => manage::apply_token_change(&mut root, t)?,
            Change::Setting(s) => fake_setting(&mut root, s)?,
        }
        let new = serde_yaml::to_string(&root).unwrap();
        // Validated like a load: the admin section must parse.
        admin_section(&new).map_err(ChangeError::Invalid)?;
        Ok(Applied {
            text: new,
            notes: vec![],
        })
    }

    fn write(&self, text: &str) -> Result<(), String> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        *self.text.lock().unwrap() = text.to_string();
        Ok(())
    }

    fn settings(&self, text: &str) -> Result<Value, String> {
        let root = manage::parse_root(text)?;
        let v = serde_json::to_value(&root).map_err(|e| e.to_string())?;
        Ok(json!({
            "input": v["inbound"]["action"].as_str().unwrap_or("block"),
            "mode": v["mode"].as_str().unwrap_or("enforce"),
            "allow": v["inbound"]["ip_allow"].clone(),
        }))
    }
}

/// What the binary does with `shield set`, for the settings these tests
/// use; an `ftp://` upstream is refused like the command refuses it.
fn fake_setting(root: &mut serde_yaml::Mapping, s: &Setting) -> Result<(), ChangeError> {
    use serde_yaml::Value as Y;
    let section = |root: &mut serde_yaml::Mapping, k: &str| -> serde_yaml::Mapping {
        root.get(k)
            .and_then(Y::as_mapping)
            .cloned()
            .unwrap_or_default()
    };
    match s {
        Setting::Input(v) => {
            let mut inbound = section(root, "inbound");
            inbound.insert("action".into(), Y::String(v.clone()));
            root.insert("inbound".into(), Y::Mapping(inbound));
        }
        Setting::Mode(v) => {
            root.insert("mode".into(), Y::String(v.clone()));
        }
        Setting::AllowAdd(n) => {
            let mut inbound = section(root, "inbound");
            let mut list = inbound
                .get("ip_allow")
                .and_then(Y::as_sequence)
                .cloned()
                .unwrap_or_default();
            list.push(Y::String(n.clone()));
            inbound.insert("ip_allow".into(), Y::Sequence(list));
            root.insert("inbound".into(), Y::Mapping(inbound));
        }
        Setting::Upstream(u) if u.starts_with("ftp:") => {
            return Err(ChangeError::Invalid(format!("{u:?}: not an http(s) URL")))
        }
        other => return Err(ChangeError::Invalid(format!("{other:?} not in this test"))),
    }
    Ok(())
}

fn admin_section(text: &str) -> Result<AdminConfig, String> {
    let root = manage::parse_root(text)?;
    let admin = root.get("admin").cloned().unwrap_or_default();
    serde_yaml::from_value(admin).map_err(|e| e.to_string())
}

/// Installs the file's `admin.tokens`, like the binary's reload; refuses
/// when `reject` is set.
struct FakeReloader {
    file: Arc<FakeFile>,
    access: Mutex<Option<AdminAccessHandle>>,
    reject: AtomicBool,
    calls: AtomicUsize,
    /// Written to the file during a reload (someone else changing it
    /// meanwhile).
    meanwhile: Mutex<Option<String>>,
}

impl FakeReloader {
    fn install(&self) -> Result<(), String> {
        let admin = admin_section(&self.file.read()?)?;
        let access = self.access.lock().unwrap().clone().unwrap();
        access.install(access.prepare_config(&admin)?);
        Ok(())
    }
}

impl Reloader for FakeReloader {
    fn reload(&self, trigger: String) -> Pin<Box<dyn Future<Output = ReloadReport> + Send>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(text) = self.meanwhile.lock().unwrap().take() {
            *self.file.text.lock().unwrap() = text;
        }
        let rejected = self.reject.load(Ordering::SeqCst);
        let outcome = if rejected {
            ReloadOutcome::Rejected
        } else {
            self.install().expect("installable");
            ReloadOutcome::Applied
        };
        Box::pin(async move {
            ReloadReport {
                outcome,
                trigger,
                config: "/etc/shield/shield.yaml".into(),
                applied: vec!["admin.tokens".into()],
                restart_required: vec![],
                warnings: vec![],
                error: rejected.then(|| "refused for the test".into()),
                duration_ms: 1,
            }
        })
    }

    fn stats(&self) -> ReloadStats {
        ReloadStats::default()
    }
}

struct Env {
    _dir: tempfile::TempDir,
    sink: Arc<HistorySink>,
    _handle: HistoryHandle,
    file: Arc<FakeFile>,
    reloader: Arc<FakeReloader>,
    app: Router,
}

fn initial_file() -> String {
    format!(
        "# header\nadmin:\n  tokens:\n  - id: olive\n    sha256: {}\n    role: operator\n  - id: \
         audrey\n    sha256: {}\n    role: auditor\n  - id: old\n    sha256: {}\nauth:\n  keys:\n  \
         - id: app\n    sha256: {}\n",
        sha(OPERATOR),
        sha(AUDITOR),
        sha(OLD),
        sha("sk-app-key-for-the-test-0123456789"),
    )
}

async fn history() -> (tempfile::TempDir, Arc<HistorySink>, HistoryHandle) {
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
    (dir, sink, handle)
}

/// The current code of `secret` on the history clock of `e`.
fn code(e: &Env, secret: &str) -> String {
    let unix = u64::try_from(datetime::unix_millis(e.sink.store().now()) / 1000).unwrap();
    TotpSecret::from_base32(secret).unwrap().code_at(unix)
}

/// Changes on (`admin.manage.enabled`), `BOSS` with a second factor whose
/// session is open from the tests' address, and `PLAIN` without one.
async fn env_with(extra: impl FnOnce(AdminState) -> AdminState) -> Env {
    let e = env_bare(|s| {
        extra(
            s.with_manage(true)
                .with_admin_token(
                    AdminToken::from_plain("boss", BOSS)
                        .with_totp(TotpSecret::from_base32(BOSS_SECRET).unwrap()),
                )
                .with_token("plain", PLAIN),
        )
    })
    .await;
    let otp = code(&e, BOSS_SECRET);
    let (st, me) = send(
        &e.app,
        Method::GET,
        "/admin/whoami",
        Some(BOSS),
        None,
        &[("x-shield-otp", otp)],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me}");
    e
}

async fn env_bare(extra: impl FnOnce(AdminState) -> AdminState) -> Env {
    let (dir, sink, handle) = history().await;
    let file = Arc::new(FakeFile {
        text: Mutex::new(initial_file()),
        writes: AtomicUsize::new(0),
    });
    let reloader = Arc::new(FakeReloader {
        file: file.clone(),
        access: Mutex::new(None),
        reject: AtomicBool::new(false),
        calls: AtomicUsize::new(0),
        meanwhile: Mutex::new(None),
    });
    let state = extra(
        AdminState::new(sink.clone())
            .with_reloader(reloader.clone())
            .with_config_file(file.clone()),
    );
    *reloader.access.lock().unwrap() = Some(state.access());
    reloader.install().unwrap();
    reloader.calls.store(0, Ordering::SeqCst);
    Env {
        _dir: dir,
        sink,
        _handle: handle,
        file,
        reloader,
        app: router(state),
    }
}

async fn env() -> Env {
    env_with(|s| s).await
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
    extra: &[(&str, String)],
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:9000");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in extra {
        b = b.header(*k, v.as_str());
    }
    let mut req = match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string())),
        None => b.body(Body::empty()),
    }
    .unwrap();
    let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(peer));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(app: &Router, uri: &str, token: &str) -> (StatusCode, Value) {
    send(app, Method::GET, uri, Some(token), None, &[]).await
}

async fn post(app: &Router, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
    send(app, Method::POST, uri, Some(token), Some(body), &[]).await
}

impl Env {
    async fn base(&self) -> String {
        let (st, l) = get(&self.app, "/admin/tokens", BOSS).await;
        assert_eq!(st, StatusCode::OK, "{l}");
        l["base"].as_str().unwrap().to_string()
    }

    fn text(&self) -> String {
        self.file.read().unwrap()
    }

    async fn audit(&self) -> Vec<(String, String, Option<String>, Option<i64>)> {
        self.sink
            .store()
            .admin_access_log(500)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.admin_id, r.endpoint, r.query, r.status))
            .collect()
    }
}

#[tokio::test]
async fn only_the_admin_role_reaches_token_management() {
    let e = env().await;
    let base = e.base().await;
    let routes: [(Method, &str, Value); 4] = [
        (Method::GET, "/admin/tokens", Value::Null),
        (
            Method::POST,
            "/admin/tokens",
            json!({"kind": "admin", "id": "x", "role": "auditor", "base": base, "dry_run": true}),
        ),
        (
            Method::POST,
            "/admin/tokens/admin/old",
            json!({"role": "auditor", "base": base, "dry_run": true}),
        ),
        (
            Method::POST,
            "/admin/tokens/admin/old/revoke",
            json!({"base": base, "dry_run": true}),
        ),
    ];
    for (m, uri, body) in &routes {
        let body = (!body.is_null()).then(|| body.clone());
        for token in [OPERATOR, AUDITOR] {
            let (st, b) = send(&e.app, m.clone(), uri, Some(token), body.clone(), &[]).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{m} {uri}: {b}");
            assert_eq!(b["reason"], "insufficient_role");
        }
        let (st, _) = send(&e.app, m.clone(), uri, None, body.clone(), &[]).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{m} {uri}");
        let (st, b) = send(&e.app, m.clone(), uri, Some(BOSS), body.clone(), &[]).await;
        assert_eq!(st, StatusCode::OK, "{m} {uri}: {b}");
    }
    // Previews only: nothing written, nothing reloaded.
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 0);
    assert_eq!(e.reloader.calls.load(Ordering::SeqCst), 0);
    // Other methods are not routes.
    let (st, _) = send(
        &e.app,
        Method::DELETE,
        "/admin/tokens/admin/old",
        Some(BOSS),
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);

    // Without a configuration file: unavailable.
    let (_d, sink, _h) = history().await;
    let bare = router(AdminState::new(sink).with_token("boss", BOSS));
    let (st, _) = get(&bare, "/admin/tokens", BOSS).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn the_list_never_shows_secrets_or_hashes() {
    let e = env().await;
    let (st, l) = get(&e.app, "/admin/tokens", BOSS).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(l["you"], "boss");
    assert_eq!(l["second_factor_required"], true);
    assert_eq!(l["changes_enabled"], true);
    assert_eq!(l["second_factor"], true);
    let ids: Vec<&str> = l["admin"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["olive", "audrey", "old"]);
    assert_eq!(l["admin"][2]["role"], "admin");
    assert_eq!(l["api"][0]["id"], "app");
    assert_eq!(l["api"][0]["models"], json!(["*"]));
    let text = l.to_string();
    assert!(!text.contains("sha256"), "{text}");
    for secret in [OPERATOR, AUDITOR, OLD] {
        assert!(!text.contains(&sha(secret)), "{text}");
    }
}

#[tokio::test]
async fn a_new_token_is_previewed_then_created_with_its_secret_shown_once() {
    let e = env().await;
    let base = e.base().await;
    let before = e.text();
    let body = json!({
        "kind": "admin", "id": "ci", "role": "auditor",
        "expires_at": "2099-01-01T09:00:00+09:00", "allowed_ips": ["127.0.0.1"],
        "base": base,
    });
    let mut preview = body.clone();
    preview["dry_run"] = json!(true);
    let (st, p) = post(&e.app, "/admin/tokens", BOSS, preview).await;
    assert_eq!(st, StatusCode::OK, "{p}");
    assert_eq!(p["dry_run"], true);
    assert!(p.get("secret").is_none(), "{p}");
    let diff: Vec<&str> = p["diff"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap())
        .collect();
    assert!(
        diff.contains(&"+- id: ci") || diff.iter().any(|l| l.ends_with("- id: ci")),
        "{diff:?}"
    );
    assert!(
        diff.iter().any(|l| l.contains("sha256: <redacted>")),
        "{diff:?}"
    );
    assert!(
        diff.iter().any(|l| l.contains("2099-01-01T00:00:00Z")),
        "{diff:?}"
    );
    assert_eq!(e.text(), before, "a preview writes nothing");

    let (st, c) = post(&e.app, "/admin/tokens", BOSS, body.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{c}");
    let secret = c["secret"].as_str().unwrap().to_string();
    assert!(secret.starts_with("shield-auditor-"), "{secret}");
    assert_eq!(c["reload"]["outcome"], "applied");
    assert_ne!(c["base"], json!(base));
    // The file holds the hash only; the token works after the reload.
    let text = e.text();
    assert!(text.contains(&sha(&secret)) && !text.contains(&secret));
    let (st, me) = send(
        &e.app,
        Method::GET,
        "/admin/whoami",
        Some(&secret),
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert_eq!(me["role"], "auditor");
    // The list shows it, never the secret again.
    let (_, l) = get(&e.app, "/admin/tokens", BOSS).await;
    assert!(!l.to_string().contains(&secret));
    assert_eq!(l["admin"][3]["allowed_ips"], json!(["127.0.0.1/32"]));

    // Same request again: the base is stale.
    let (st, b) = post(&e.app, "/admin/tokens", BOSS, body).await;
    assert_eq!(st, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["error"], "config_changed");
    assert_eq!(b["base"], l["base"]);

    // The audit trail: the request and what it changed, never the secret.
    let audit = e.audit().await;
    assert!(
        audit.iter().any(|(who, ep, q, st)| who == "boss"
            && ep == "POST /admin/tokens"
            && q.as_deref()
                == Some(
                    "token created kind=admin id=ci role=auditor \
                     expires_at=2099-01-01T00:00:00Z allowed_ips=127.0.0.1/32"
                )
            && *st == Some(200)),
        "{audit:?}"
    );
    let all = format!("{audit:?}");
    assert!(!all.contains(&secret) && !all.contains(&sha(&secret)));

    // An API key gets its own prefix and default models.
    let base = e.base().await;
    let (st, k) = post(
        &e.app,
        "/admin/tokens",
        BOSS,
        json!({"kind": "api", "id": "app2", "models": ["llama3*"], "base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{k}");
    assert!(k["secret"].as_str().unwrap().starts_with("sk-shield-"));
    let (_, l) = get(&e.app, "/admin/tokens", BOSS).await;
    assert_eq!(l["api"][1]["models"], json!(["llama3*"]));
}

#[tokio::test]
async fn bad_requests_are_refused_before_anything_changes() {
    let e = env().await;
    let base = e.base().await;
    let cases = [
        (
            json!({"kind": "admin", "id": "bad id", "role": "admin", "base": base}),
            400,
        ),
        (
            json!({"kind": "admin", "id": "env", "role": "admin", "base": base}),
            400,
        ),
        (json!({"kind": "admin", "id": "x", "base": base}), 400),
        (
            json!({"kind": "admin", "id": "x", "role": "root", "base": base}),
            400,
        ),
        (
            json!({"kind": "api", "id": "x", "role": "admin", "base": base}),
            400,
        ),
        (
            json!({"kind": "admin", "id": "x", "role": "admin", "models": ["*"], "base": base}),
            400,
        ),
        (
            json!({"kind": "admin", "id": "x", "role": "admin", "expires_at": "soon", "base": base}),
            400,
        ),
        (
            json!({"kind": "admin", "id": "x", "role": "admin", "allowed_ips": ["x"], "base": base}),
            400,
        ),
        (
            json!({"kind": "admin", "id": "x", "role": "admin", "sha256": "00", "base": base}),
            422,
        ),
        (json!({"kind": "user", "id": "x", "base": base}), 422),
        (
            json!({"kind": "admin", "id": "olive", "role": "admin", "base": base}),
            409,
        ),
        (
            json!({"kind": "admin", "id": "x", "role": "admin", "base": "0"}),
            409,
        ),
    ];
    for (body, want) in cases {
        let (st, b) = post(&e.app, "/admin/tokens", BOSS, body.clone()).await;
        assert_eq!(st.as_u16(), want, "{body}: {b}");
    }
    let update_cases = [
        ("/admin/tokens/admin/old", json!({"base": base}), 400),
        (
            "/admin/tokens/admin/old",
            json!({"enabled": false, "base": base}),
            400,
        ),
        (
            "/admin/tokens/api/app",
            json!({"role": "admin", "base": base}),
            400,
        ),
        (
            "/admin/tokens/admin/nobody",
            json!({"role": "admin", "base": base}),
            404,
        ),
        (
            "/admin/tokens/user/old",
            json!({"role": "admin", "base": base}),
            404,
        ),
        (
            "/admin/tokens/admin/nobody/revoke",
            json!({"base": base}),
            404,
        ),
    ];
    for (uri, body, want) in update_cases {
        let (st, b) = post(&e.app, uri, BOSS, body.clone()).await;
        assert_eq!(st.as_u16(), want, "{uri} {body}: {b}");
    }
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 0);
    assert_eq!(e.reloader.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn changes_take_effect_and_nobody_changes_their_own_token() {
    let e = env().await;
    // The token in use cannot change or revoke itself.
    let base = e.base().await;
    let (st, b) = post(
        &e.app,
        "/admin/tokens/admin/old/revoke",
        OLD,
        json!({"base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["error"], "own_token");
    let (st, b) = post(
        &e.app,
        "/admin/tokens/admin/old",
        OLD,
        json!({"role": "auditor", "base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{b}");

    // Demote, then expire, then revoke "old" with another admin token.
    let (st, b) = post(
        &e.app,
        "/admin/tokens/admin/old",
        BOSS,
        json!({"role": "auditor", "allowed_ips": ["10.0.0.0/8"], "base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let (st, me) = get(&e.app, "/admin/whoami", OLD).await;
    // From 127.0.0.1, outside the new network limit: refused.
    assert_eq!(st, StatusCode::FORBIDDEN, "{me}");
    let base = e.base().await;
    let (st, b) = post(
        &e.app,
        "/admin/tokens/admin/old",
        BOSS,
        json!({"allowed_ips": [], "base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let (st, me) = get(&e.app, "/admin/whoami", OLD).await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert_eq!(me["role"], "auditor");

    let base = e.base().await;
    let (st, b) = post(
        &e.app,
        "/admin/tokens/admin/old",
        BOSS,
        json!({"expires_at": "2000-01-01T00:00:00Z", "base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let (st, _) = get(&e.app, "/admin/whoami", OLD).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (_, l) = get(&e.app, "/admin/tokens", BOSS).await;
    assert_eq!(l["admin"][2]["expired"], true);

    let base = e.base().await;
    let (st, b) = post(
        &e.app,
        "/admin/tokens/admin/old/revoke",
        BOSS,
        json!({"base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert!(b["diff"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l == "-  - id: old"
            || l.as_str().unwrap().starts_with('-') && l.as_str().unwrap().contains("id: old")));
    assert!(!e.text().contains("id: old"));
    let audit = e.audit().await;
    for want in [
        "token updated kind=admin id=old role=auditor allowed_ips=10.0.0.0/8",
        "token updated kind=admin id=old allowed_ips=any",
        "token updated kind=admin id=old expires_at=2000-01-01T00:00:00Z",
        "token revoked kind=admin id=old",
    ] {
        assert!(
            audit.iter().any(|(_, _, q, _)| q.as_deref() == Some(want)),
            "{want}: {audit:?}"
        );
    }

    // An API key can be disabled.
    let base = e.base().await;
    let (st, b) = post(
        &e.app,
        "/admin/tokens/api/app",
        BOSS,
        json!({"enabled": false, "base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let (_, l) = get(&e.app, "/admin/tokens", BOSS).await;
    assert_eq!(l["api"][0]["enabled"], false);
}

#[tokio::test]
async fn a_change_the_reload_refuses_is_written_back() {
    let e = env().await;
    let before = e.text();
    let base = e.base().await;
    e.reloader.reject.store(true, Ordering::SeqCst);
    let (st, b) = post(
        &e.app,
        "/admin/tokens/admin/old/revoke",
        BOSS,
        json!({"base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["error"], "reload_rejected");
    assert_eq!(b["reload"]["outcome"], "rejected");
    assert_eq!(b["written_back"], true);
    assert_eq!(e.text(), before);
    // Written, then written back.
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 2);
    let (st, _) = get(&e.app, "/admin/whoami", OLD).await;
    assert_eq!(st, StatusCode::OK);
    let audit = e.audit().await;
    assert!(audit.iter().any(|(_, _, q, st)| q.as_deref()
        == Some("token revoked kind=admin id=old; refused by reload")
        && *st == Some(422)));
}

/// A file changed by someone else while the refused reload ran is left
/// as they wrote it, not replaced by the text from before the change.
#[tokio::test]
async fn a_file_changed_meanwhile_is_not_written_back() {
    let e = env().await;
    let base = e.base().await;
    e.reloader.reject.store(true, Ordering::SeqCst);
    let theirs = format!("{}mode: shadow\n", initial_file());
    *e.reloader.meanwhile.lock().unwrap() = Some(theirs.clone());
    let (st, b) = post(
        &e.app,
        "/admin/tokens/admin/old/revoke",
        BOSS,
        json!({"base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["error"], "reload_rejected");
    assert_eq!(b["written_back"], false);
    assert_eq!(e.text(), theirs);
    // Written once (the change), never back.
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 1);
    let audit = e.audit().await;
    assert!(
        audit.iter().any(|(_, _, q, st)| q.as_deref()
            == Some("token revoked kind=admin id=old; refused by reload; file not written back")
            && *st == Some(422)),
        "{audit:?}"
    );
}

#[tokio::test]
async fn only_a_request_that_passed_a_second_factor_may_change_tokens() {
    let e = env_with(|s| {
        s.with_admin_token(
            AdminToken::from_plain("kim", "tokens-kim-token-0123456789abcdef")
                .with_role(AdminRole::Admin)
                .with_totp(TotpSecret::from_base32(SECRET).unwrap()),
        )
    })
    .await;
    // Without a second factor the list can be read, nothing changed.
    let (st, l) = get(&e.app, "/admin/tokens", PLAIN).await;
    assert_eq!(st, StatusCode::OK, "{l}");
    assert_eq!(l["second_factor"], false);
    let base = l["base"].as_str().unwrap().to_string();
    for (uri, body) in [
        (
            "/admin/tokens",
            json!({"kind": "admin", "id": "x", "role": "auditor", "base": base, "dry_run": true}),
        ),
        (
            "/admin/tokens/admin/old",
            json!({"role": "auditor", "base": base}),
        ),
        ("/admin/tokens/admin/old/revoke", json!({"base": base})),
    ] {
        let (st, b) = post(&e.app, uri, PLAIN, body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{uri}: {b}");
        assert_eq!(b["reason"], "second_factor_required", "{uri}");
    }
    // With one (a code, then the session it opened), changes go through.
    let otp = code(&e, SECRET);
    let (st, l) = send(
        &e.app,
        Method::GET,
        "/admin/tokens",
        Some("tokens-kim-token-0123456789abcdef"),
        None,
        &[("x-shield-otp", otp)],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{l}");
    assert_eq!(l["second_factor_required"], true);
    assert_eq!(l["second_factor"], true);
    assert_eq!(l["you"], "kim");
    let (st, b) = post(
        &e.app,
        "/admin/tokens/admin/old",
        "tokens-kim-token-0123456789abcdef",
        json!({"role": "auditor", "base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 1);
}

/// `admin.manage.enabled` off (the default): everything can be read,
/// every change is refused, also previews and with a second factor.
#[tokio::test]
async fn changes_are_refused_unless_turned_on() {
    let e = env_with(|s| s.with_manage(false)).await;
    let (st, l) = get(&e.app, "/admin/tokens", BOSS).await;
    assert_eq!(st, StatusCode::OK, "{l}");
    assert_eq!(l["changes_enabled"], false);
    let base = l["base"].as_str().unwrap().to_string();
    let (st, c) = get(&e.app, "/admin/config", BOSS).await;
    assert_eq!(st, StatusCode::OK, "{c}");
    assert_eq!(c["changes_enabled"], false);
    let cbase = c["base"].as_str().unwrap().to_string();
    for (uri, body) in [
        (
            "/admin/tokens",
            json!({"kind": "admin", "id": "x", "role": "auditor", "base": base, "dry_run": true}),
        ),
        (
            "/admin/tokens",
            json!({"kind": "api", "id": "x", "base": base}),
        ),
        (
            "/admin/tokens/admin/old",
            json!({"role": "auditor", "base": base}),
        ),
        ("/admin/tokens/admin/old/revoke", json!({"base": base})),
        (
            "/admin/config",
            json!({"setting": "mode", "value": "shadow", "base": cbase, "dry_run": true}),
        ),
        (
            "/admin/config",
            json!({"setting": "mode", "value": "shadow", "base": cbase}),
        ),
    ] {
        for token in [BOSS, PLAIN] {
            let (st, b) = post(&e.app, uri, token, body.clone()).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{uri}: {b}");
            assert_eq!(b["reason"], "management_disabled", "{uri}: {b}");
        }
    }
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 0);
    assert_eq!(e.reloader.calls.load(Ordering::SeqCst), 0);
    let (st, me) = get(&e.app, "/admin/whoami", OLD).await;
    assert_eq!(st, StatusCode::OK, "{me}");
}

// ------------------------------------------------------------ configuration editing

async fn config_base(e: &Env) -> String {
    let (st, c) = get(&e.app, "/admin/config", BOSS).await;
    assert_eq!(st, StatusCode::OK, "{c}");
    c["base"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn only_the_admin_role_edits_the_configuration() {
    let e = env().await;
    let base = config_base(&e).await;
    let body = json!({"setting": "mode", "value": "shadow", "base": base, "dry_run": true});
    for token in [OPERATOR, AUDITOR] {
        let (st, b) = get(&e.app, "/admin/config", token).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
        let (st, b) = post(&e.app, "/admin/config", token, body.clone()).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
        assert_eq!(b["reason"], "insufficient_role");
    }
    let (st, _) = send(&e.app, Method::GET, "/admin/config", None, None, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, c) = get(&e.app, "/admin/config", BOSS).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(c["settings"]["mode"], "enforce");
    assert_eq!(
        c["editable"].as_array().unwrap().len(),
        manage::SETTINGS.len()
    );
    let (st, b) = post(&e.app, "/admin/config", BOSS, body).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_setting_is_previewed_applied_reloaded_and_audited() {
    let e = env().await;
    let before = e.text();
    let base = config_base(&e).await;
    let (st, p) = post(
        &e.app,
        "/admin/config",
        BOSS,
        json!({"setting": "input", "value": "alert", "base": base, "dry_run": true}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p}");
    assert!(
        p["diff"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l == "+  action: alert"),
        "{p}"
    );
    // The preview hides the token hashes it shows as context.
    assert!(!p.to_string().contains(&sha(OPERATOR)));
    assert_eq!(e.text(), before);

    let (st, a) = post(
        &e.app,
        "/admin/config",
        BOSS,
        json!({"setting": "input", "value": "alert", "base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{a}");
    assert_eq!(a["reload"]["outcome"], "applied");
    assert_eq!(e.reloader.calls.load(Ordering::SeqCst), 1);
    let (_, c) = get(&e.app, "/admin/config", BOSS).await;
    assert_eq!(c["settings"]["input"], "alert");
    assert_eq!(c["base"], a["base"]);
    let audit = e.audit().await;
    assert!(
        audit.iter().any(|(who, ep, q, st)| who == "boss"
            && ep == "POST /admin/config"
            && q.as_deref() == Some("setting input=alert")
            && *st == Some(200)),
        "{audit:?}"
    );

    // Refused by the reload: written back.
    let now = e.text();
    e.reloader.reject.store(true, Ordering::SeqCst);
    let base = config_base(&e).await;
    let (st, b) = post(
        &e.app,
        "/admin/config",
        BOSS,
        json!({"setting": "mode", "value": "shadow", "base": base}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["error"], "reload_rejected");
    assert_eq!(e.text(), now);
}

#[tokio::test]
async fn bad_settings_are_refused_before_anything_changes() {
    let e = env().await;
    let base = config_base(&e).await;
    let cases = [
        (json!({"setting": "raw", "value": "x", "base": base}), 400),
        (
            json!({"setting": "input", "value": "maybe", "base": base}),
            400,
        ),
        (
            json!({"setting": "allow_remove", "value": "all", "base": base}),
            400,
        ),
        (json!({"setting": "alert_remove", "base": base}), 400),
        (
            json!({"setting": "alert_add", "value": "https://h.example", "min_severity": "loud", "base": base}),
            400,
        ),
        // The file is never taken as text.
        (
            json!({"setting": "mode", "value": "shadow", "text": "mode: shadow", "base": base}),
            422,
        ),
        (
            json!({"setting": "upstream", "value": "ftp://h.example", "base": base}),
            422,
        ),
        (
            json!({"setting": "mode", "value": "shadow", "base": "stale"}),
            409,
        ),
    ];
    for (body, want) in cases {
        let (st, b) = post(&e.app, "/admin/config", BOSS, body.clone()).await;
        assert_eq!(st.as_u16(), want, "{body}: {b}");
    }
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 0);
    assert_eq!(e.reloader.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn configuration_editing_needs_a_second_factor() {
    let e = env().await;
    let (st, c) = get(&e.app, "/admin/config", PLAIN).await;
    assert_eq!(st, StatusCode::OK, "{c}");
    assert_eq!(c["second_factor"], false);
    let (st, b) = post(
        &e.app,
        "/admin/config",
        PLAIN,
        json!({"setting": "mode", "value": "shadow", "base": c["base"], "dry_run": true}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["reason"], "second_factor_required");
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 0);
}

/// The upstream cannot be moved to another address through the API while
/// the file sets `upstream.api_key`.
#[tokio::test]
async fn an_upstream_with_a_credential_is_moved_in_the_file_only() {
    let e = env().await;
    let with_key = |url: &str| {
        format!(
            "{}upstream:\n  url: {url}\n  api_key: upstream-key-for-the-test\n",
            initial_file()
        )
    };
    *e.file.text.lock().unwrap() = with_key("http://10.0.0.5:8000");
    for (url, want) in [
        ("http://evil.example:8000", 409),
        ("https://10.0.0.5:8000", 409),
        ("http://10.0.0.5:8001", 409),
        ("http://u@10.0.0.6:8000/v1", 409),
        // Same scheme, host and port: the change goes on (the fake file
        // refuses it later, as not part of these tests).
        ("http://10.0.0.5:8000/v1", 422),
        ("HTTP://10.0.0.5:8000", 422),
    ] {
        let base = config_base(&e).await;
        let (st, b) = post(
            &e.app,
            "/admin/config",
            BOSS,
            json!({"setting": "upstream", "value": url, "base": base, "dry_run": true}),
        )
        .await;
        assert_eq!(st.as_u16(), want, "{url}: {b}");
        if want == 409 {
            assert_eq!(b["error"], "upstream_credentials", "{url}");
            assert!(!b.to_string().contains("upstream-key-for-the-test"));
        }
    }
    // An address that cannot be read (an environment reference) counts as
    // another address.
    *e.file.text.lock().unwrap() = with_key("${UPSTREAM_URL}");
    let base = config_base(&e).await;
    let (st, b) = post(
        &e.app,
        "/admin/config",
        BOSS,
        json!({"setting": "upstream", "value": "http://10.0.0.5:8000", "base": base, "dry_run": true}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{b}");
    // Without a credential the check does not apply.
    *e.file.text.lock().unwrap() =
        format!("{}upstream:\n  url: http://10.0.0.5:8000\n", initial_file());
    let base = config_base(&e).await;
    let (st, b) = post(
        &e.app,
        "/admin/config",
        BOSS,
        json!({"setting": "upstream", "value": "http://evil.example:8000", "base": base, "dry_run": true}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 0);
}

/// `upstream.headers.<name>.secret` never shows in a configuration
/// preview: not as context, not when it changes; a `value` does.
#[tokio::test]
async fn upstream_header_secrets_are_redacted_in_the_preview() {
    let with_headers = |secret: &str| {
        format!(
            "{}upstream:\n  url: http://10.0.0.5:8000\n  headers:\n    X-Gateway-Id: {{ value: gw-id-for-the-test }}\n    X-Gateway-Auth:\n      secret: {secret}\n",
            initial_file()
        )
    };
    let old = with_headers("header-secret-for-the-test-1");
    let new = with_headers("header-secret-for-the-test-2");
    let (diff, _) = manage::redacted_diff(&old, &new);
    let text = diff.join("\n");
    assert!(!text.contains("header-secret-for-the-test"), "{text}");
    assert!(
        diff.iter()
            .any(|l| l.starts_with('-') && l.contains("secret: <redacted>")),
        "{text}"
    );
    assert!(
        diff.iter()
            .any(|l| l.starts_with('+') && l.contains("secret: <redacted, changed>")),
        "{text}"
    );
    // Unchanged, next to a change the API previews: shown redacted.
    let e = env().await;
    *e.file.text.lock().unwrap() = format!("{old}mode: enforce\n");
    let base = config_base(&e).await;
    let (st, p) = post(
        &e.app,
        "/admin/config",
        BOSS,
        json!({"setting": "mode", "value": "shadow", "base": base, "dry_run": true}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p}");
    let text = p.to_string();
    assert!(!text.contains("header-secret-for-the-test"), "{text}");
    assert!(text.contains("secret: <redacted>"), "{text}");
    let (_, c) = get(&e.app, "/admin/config", BOSS).await;
    assert!(!c.to_string().contains("header-secret-for-the-test"), "{c}");
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 0);
}

/// An `upstream.headers` secret is an upstream credential like
/// `upstream.api_key`: the upstream is moved to another address in the
/// file only; a plain header `value` does not count.
#[tokio::test]
async fn an_upstream_with_a_header_secret_is_moved_in_the_file_only() {
    let e = env().await;
    let file = |header: &str| {
        format!(
            "{}upstream:\n  url: http://10.0.0.5:8000\n  headers:\n    X-Gateway-Id: {{ value: gw-id-for-the-test }}\n{header}",
            initial_file()
        )
    };
    let preview = |url: &'static str| {
        let e = &e;
        async move {
            let base = config_base(e).await;
            post(
                &e.app,
                "/admin/config",
                BOSS,
                json!({"setting": "upstream", "value": url, "base": base, "dry_run": true}),
            )
            .await
        }
    };
    for secret in [
        "    X-Gateway-Auth:\n      secret: header-secret-for-the-test\n",
        "    X-Gateway-Auth: { secret: '${GATEWAY_AUTH}' }\n",
    ] {
        *e.file.text.lock().unwrap() = file(secret);
        for url in ["http://evil.example:8000", "https://10.0.0.5:8000"] {
            let (st, b) = preview(url).await;
            assert_eq!(st, StatusCode::CONFLICT, "{url}: {b}");
            assert_eq!(b["error"], "upstream_credentials", "{url}");
            assert!(!b.to_string().contains("header-secret-for-the-test"), "{b}");
        }
        // Same scheme, host and port: the change goes on (the fake file
        // refuses it later, as not part of these tests).
        let (st, b) = preview("http://10.0.0.5:8000/v1").await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    }
    // Header values only: the check does not apply.
    *e.file.text.lock().unwrap() = file("");
    let (st, b) = preview("http://evil.example:8000").await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(e.file.writes.load(Ordering::SeqCst), 0);
    assert_eq!(e.reloader.calls.load(Ordering::SeqCst), 0);
}
