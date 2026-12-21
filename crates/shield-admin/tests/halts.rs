//! Kill switch routes: `GET/POST /admin/halts`, release by `POST
//! .../release` and `DELETE`, the `halt` part of status and metrics, the
//! audit trail, and engaging while the audit log cannot be written.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shield_admin::{router, AdminState};
use shield_block::halt::{HaltBoard, RestoreOutcome};
use shield_config::HistoryConfig;
use shield_core::{AdminAuditRecord, AdminAuditSink, HaltScope, HaltSubject, HaltSwitch};
use shield_history::{HistoryHandle, HistoryOptions, HistorySink};
use tower::ServiceExt;

const TOKEN: &str = "admintoken";

struct Env {
    dir: tempfile::TempDir,
    sink: Arc<HistorySink>,
    handle: HistoryHandle,
    board: Arc<HaltBoard>,
    app: Router,
}

/// A board persisted in a temporary data directory.
fn board_in(dir: &std::path::Path) -> HaltBoard {
    HaltBoard::new()
        .with_store(
            dir.join(shield_block::halt::HALT_FILE),
            dir.join("responses-state.key"),
            true,
        )
        .with_node(Some("shield-a".into()))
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
    let board = Arc::new(board_in(dir.path()));
    assert!(matches!(board.restore(), RestoreOutcome::Empty));
    let app = router(
        AdminState::new(sink.clone())
            .with_halts(board.clone())
            .with_token("ops", TOKEN),
    );
    Env {
        dir,
        sink,
        handle,
        board,
        app,
    }
}

async fn call(app: &Router, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {TOKEN}"));
    let body = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, v)
}

fn subject<'a>(ip: &str, key: Option<&'a str>) -> HaltSubject<'a> {
    HaltSubject {
        ip: Some(ip.parse::<IpAddr>().unwrap()),
        key_id: key,
        user_id: None,
    }
}

#[tokio::test]
async fn engage_list_status_metrics_release() {
    let e = env().await;
    let (s, v) = call(&e.app, Method::GET, "/admin/halts", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["items"], json!([]));
    assert_eq!(v["stats"]["global"], Value::Null);
    assert_eq!(v["stats"]["failsafe"], false);

    // The whole service, agent traffic only, until released.
    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "global", "scope": "agents", "note": "incident 12"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["target"], "global");
    assert_eq!(v["scope"], "agents");
    assert_eq!(v["origin"], "manual");
    assert_eq!(v["actor"], "ops");
    assert_eq!(v["note"], "incident 12");
    assert_eq!(v["node"], "shield-a");
    assert_eq!(v["until"], Value::Null);
    assert!(v["since"].is_string());
    assert_eq!(v["replaced"], Value::Null);
    assert_eq!(v["persistence"], "saved");
    let hit = e.board.check(&subject("10.0.0.1", Some("team-a")), true);
    assert_eq!(hit.map(|h| h.scope), Some(HaltScope::Agents));
    assert!(e
        .board
        .check(&subject("10.0.0.1", Some("team-a")), false)
        .is_none());

    // One key, every request, for ten minutes; then lowered to agents.
    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "key:team-a", "scope": "all", "duration_secs": 600})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(v["until"].is_string());
    assert!(e
        .board
        .check(&subject("10.0.0.1", Some("team-a")), false)
        .is_some());
    assert!(e
        .board
        .check(&subject("10.0.0.1", Some("team-b")), false)
        .is_none());
    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "key:team-a", "scope": "agents"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["replaced"]["scope"], "all", "{v}");
    assert!(e
        .board
        .check(&subject("10.0.0.1", Some("team-a")), false)
        .is_none());

    // Status: shown, and a halt alone does not make the service unhealthy.
    let (_, st) = call(&e.app, Method::GET, "/admin/status", None).await;
    assert_eq!(st["halt"]["global"], "agents", "{st}");
    assert_eq!(st["halt"]["global_agents"], 1);
    assert_eq!(st["halt"]["principals_agents"], 1);
    assert_eq!(st["halt"]["persistence"], "saved");
    assert_eq!(st["ok"], true, "{st}");
    let (_, m) = call(&e.app, Method::GET, "/admin/metrics", None).await;
    assert_eq!(m["halt"]["global_agents"], 1, "{m}");
    let (s, text) = call(
        &e.app,
        Method::GET,
        "/admin/metrics?format=prometheus",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let text = text.as_str().unwrap().to_string();
    assert!(
        text.contains("shield_halt_global{scope=\"agents\"} 1"),
        "{text}"
    );
    assert!(text.contains("shield_halt_global{scope=\"all\"} 0"));
    assert!(text.contains("shield_halt_principals{scope=\"agents\"} 1"));
    assert!(text.contains("shield_halt_failsafe 0"));

    // Release: by POST .../release with a note, then by DELETE.
    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/halts/key:team-a/release",
        Some(json!({"note": "false positive"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["released"], "key:team-a");
    assert_eq!(v["records"][0]["scope"], "agents");
    assert_eq!(v["persistence"], "saved");
    let (s, _) = call(
        &e.app,
        Method::POST,
        "/admin/halts/key:team-a/release",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "nothing halted there any more");
    let (s, _) = call(&e.app, Method::DELETE, "/admin/halts/global", None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&e.app, Method::GET, "/admin/halts", None).await;
    assert_eq!(v["items"], json!([]));
    assert!(e
        .board
        .check(&subject("10.0.0.1", Some("team-a")), true)
        .is_none());

    // Every change is in the admin audit trail: intent row, then result.
    let rows = e.sink.store().admin_access_log(50).await.unwrap();
    let of = |endpoint: &str| -> Vec<Option<i64>> {
        rows.iter()
            .filter(|r| r.endpoint == endpoint)
            .map(|r| r.status)
            .collect()
    };
    assert_eq!(
        of("POST /admin/halts"),
        vec![Some(201), None, Some(201), None, Some(201), None]
    );
    assert_eq!(
        of("POST /admin/halts/key:team-a/release"),
        vec![Some(404), None, Some(200), None]
    );
    assert_eq!(of("DELETE /admin/halts/global"), vec![Some(200), None]);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn bad_requests_change_nothing() {
    let e = env().await;
    for body in [
        json!({"target": "bogus", "scope": "all"}),
        json!({"target": "host:x", "scope": "all"}),
        json!({"target": "global", "scope": "all", "duration_secs": 0}),
        json!({"target": "global", "scope": "all", "duration_secs": 400_000_000u64}),
        json!({"target": "global", "scope": "all", "duration_secs": 60,
               "until": "2099-01-01T00:00:00Z"}),
        json!({"target": "global", "scope": "all", "until": "2001-01-01T00:00:00Z"}),
        json!({"target": "global", "scope": "all", "note": "x".repeat(501)}),
    ] {
        let (s, v) = call(&e.app, Method::POST, "/admin/halts", Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {v}");
    }
    // Not even the shape: an unknown scope or field.
    for body in [
        json!({"target": "global", "scope": "everything"}),
        json!({"target": "global", "scope": "all", "force": true}),
        json!({"target": "global"}),
    ] {
        let (s, _) = call(&e.app, Method::POST, "/admin/halts", Some(body.clone())).await;
        assert!(s.is_client_error(), "{body}: {s}");
    }
    let (s, _) = call(&e.app, Method::POST, "/admin/halts/bogus/release", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(e.board.list().is_empty());
    e.handle.shutdown().await;
}

#[tokio::test]
async fn without_a_board_the_routes_are_unavailable() {
    let e = env().await;
    let app = router(AdminState::new(e.sink.clone()).with_token("ops", TOKEN));
    let (s, _) = call(&app, Method::GET, "/admin/halts", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    let (s, _) = call(
        &app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "global", "scope": "all"})),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    let (_, st) = call(&app, Method::GET, "/admin/status", None).await;
    assert_eq!(st["halt"], Value::Null);
    e.handle.shutdown().await;
}

#[derive(Default)]
struct Collect(Mutex<Vec<AdminAuditRecord>>);

impl AdminAuditSink for Collect {
    fn record(&self, r: &AdminAuditRecord) {
        self.0.lock().unwrap().push(r.clone());
    }
}

/// An emergency stop does not wait for the audit database; releasing
/// a halt does, and so does anything that would cover less than the halt
/// in effect. Every attempt still reaches the audit sink.
#[tokio::test]
async fn engaging_works_without_the_audit_log_releasing_does_not() {
    let e = env().await;
    let audit = Arc::new(Collect::default());
    let app = router(
        AdminState::new(e.sink.clone())
            .with_halts(e.board.clone())
            .with_token("ops", TOKEN)
            .with_audit_sink(audit.clone()),
    );
    sqlx::query(
        "CREATE TRIGGER no_audit BEFORE INSERT ON admin_access_log \
         BEGIN SELECT RAISE(ABORT, 'disk I/O error (test)'); END",
    )
    .execute(e.sink.store().pool())
    .await
    .unwrap();
    let (s, v) = call(
        &app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "global", "scope": "all", "note": "disk full"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["audit_logged"], false, "{v}");
    assert!(e.board.check(&subject("10.0.0.1", None), false).is_some());
    let (s, _) = call(&app, Method::DELETE, "/admin/halts/global", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert!(e.board.check(&subject("10.0.0.1", None), false).is_some());

    // A narrower scope or an earlier end is refused.
    for body in [
        json!({"target": "global", "scope": "agents"}),
        json!({"target": "global", "scope": "agents", "duration_secs": 1}),
        json!({"target": "global", "scope": "all", "duration_secs": 60}),
    ] {
        let (s, v) = call(&app, Method::POST, "/admin/halts", Some(body.clone())).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}: {v}");
    }
    let g = e.board.get(&shield_core::HaltTarget::Global).unwrap();
    assert_eq!(
        (g.scope, g.until_ms, g.note.as_deref()),
        (HaltScope::All, None, Some("disk full"))
    );
    // As strict (a new note) is taken.
    let (s, v) = call(
        &app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "global", "scope": "all", "note": "still disk full"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // A principal: a new halt, then only wider or longer ones.
    let until = |mins: i64| {
        shield_core::datetime::format_rfc3339(shield_core::datetime::saturating_add(
            shield_core::datetime::UtcDateTime::now(),
            shield_core::datetime::SignedDuration::minutes(mins),
        ))
    };
    let at_20 = until(20);
    let (s, v) = call(
        &app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "key:team-a", "scope": "agents", "until": at_20})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for body in [
        json!({"target": "key:team-a", "scope": "agents", "until": until(10)}),
        json!({"target": "key:team-a", "scope": "all", "until": until(10)}),
    ] {
        let (s, v) = call(&app, Method::POST, "/admin/halts", Some(body.clone())).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}: {v}");
    }
    for body in [
        json!({"target": "key:team-a", "scope": "all", "until": at_20}),
        json!({"target": "key:team-a", "scope": "all"}),
    ] {
        let (s, v) = call(&app, Method::POST, "/admin/halts", Some(body.clone())).await;
        assert_eq!(s, StatusCode::CREATED, "{body}: {v}");
    }
    let k = e.board.get(&"key:team-a".parse().unwrap()).unwrap();
    assert_eq!((k.scope, k.until_ms), (HaltScope::All, None));

    // Other changes are refused as before.
    let (s, _) = call(&app, Method::POST, "/admin/reload", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);

    // The audit sink saw every attempt, with its outcome.
    let records = audit.0.lock().unwrap().clone();
    let engages: Vec<u16> = records
        .iter()
        .filter(|r| r.method == "POST" && r.endpoint == "/admin/halts")
        .map(|r| r.status)
        .collect();
    assert_eq!(
        engages,
        vec![201, 503, 503, 503, 201, 201, 503, 503, 201, 201],
        "{records:?}"
    );
    assert!(records.iter().all(|r| r.admin_id.as_deref() == Some("ops")));
    e.handle.shutdown().await;
}

/// A damaged record keeps the service halted (fail closed), makes the
/// status unhealthy, and only an explicit release of `global` lifts it.
#[tokio::test]
async fn a_damaged_record_halts_until_released() {
    let e = env().await;
    let (s, _) = call(
        &e.app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "key:team-a", "scope": "agents"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let path = e.dir.path().join(shield_block::halt::HALT_FILE);
    let mut text = std::fs::read_to_string(&path).unwrap();
    text = text.replace("team-a", "team-b");
    std::fs::write(&path, text).unwrap();

    // A restart: the record no longer verifies.
    let board = Arc::new(board_in(e.dir.path()));
    assert!(matches!(board.restore(), RestoreOutcome::Failsafe { .. }));
    let app = router(
        AdminState::new(e.sink.clone())
            .with_halts(board.clone())
            .with_token("ops", TOKEN),
    );
    assert!(board.check(&subject("10.0.0.1", None), false).is_some());
    let (_, st) = call(&app, Method::GET, "/admin/status", None).await;
    assert_eq!(st["ok"], false, "{st}");
    assert_eq!(st["halt"]["failsafe"], true);
    assert_eq!(st["halt"]["global"], "all");
    let (_, v) = call(&app, Method::GET, "/admin/halts", None).await;
    assert_eq!(v["items"][0]["origin"], "failsafe", "{v}");

    // A global halt an operator engaged meanwhile outlives the fail-safe
    // halt's release, and the answer says so.
    let (s, v) = call(
        &app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "global", "scope": "agents", "note": "incident 7"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = call(
        &app,
        Method::POST,
        "/admin/halts/global/release",
        Some(json!({"note": "record checked, restored from backup"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["records"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["records"][0]["origin"], "failsafe", "{v}");
    assert_eq!(v["still_halted"]["origin"], "manual", "{v}");
    assert_eq!(v["still_halted"]["scope"], "agents", "{v}");
    let w = v["warnings"][0].as_str().unwrap();
    assert!(w.contains("release global again"), "{w}");
    assert!(board.check(&subject("10.0.0.1", None), false).is_none());
    assert!(board.check(&subject("10.0.0.1", None), true).is_some());

    let (s, v) = call(
        &app,
        Method::POST,
        "/admin/halts/global/release",
        Some(json!({"note": "incident 7 closed"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["records"][0]["origin"], "manual", "{v}");
    assert!(v.get("warnings").is_none(), "{v}");
    assert!(board.check(&subject("10.0.0.1", None), true).is_none());
    let (_, st) = call(&app, Method::GET, "/admin/status", None).await;
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["halt"]["failsafe"], false);
    e.handle.shutdown().await;
}

/// The binary sets a warning when principal halts do not reach every
/// egress connection: the answer to a principal halt carries it.
#[tokio::test]
async fn a_principal_halt_carries_the_egress_warning() {
    let e = env().await;
    let dir = tempfile::tempdir().unwrap();
    let board = Arc::new(board_in(dir.path()).with_egress_warning(Some("egress note".into())));
    assert!(matches!(board.restore(), RestoreOutcome::Empty));
    let app = router(
        AdminState::new(e.sink.clone())
            .with_halts(board)
            .with_token("ops", TOKEN),
    );
    let (s, v) = call(
        &app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "key:team-a", "scope": "agents"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["warnings"], json!(["egress note"]));
    let (s, v) = call(
        &app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "global", "scope": "agents"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        v["warnings"],
        Value::Null,
        "a global halt reaches everything"
    );
    let (_, v) = call(
        &e.app,
        Method::POST,
        "/admin/halts",
        Some(json!({"target": "key:team-a", "scope": "agents"})),
    )
    .await;
    assert_eq!(v["warnings"], Value::Null, "none set");
    e.handle.shutdown().await;
}
