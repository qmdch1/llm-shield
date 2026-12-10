use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shield_admin::{router, AdminState};
use shield_block::AutoBlock;
use shield_config::{AutoBlockConfig, HistoryConfig};
use shield_core::{
    Action, BlockList, Category, EventKind, EventSink, Finding, SecurityEvent, Severity, Source,
    Stage, Violation,
};
use shield_history::{HistoryHandle, HistoryOptions, HistorySink};
use tower::ServiceExt;

const TOKEN: &str = "admintoken";

struct Env {
    _dir: tempfile::TempDir,
    sink: Arc<HistorySink>,
    handle: HistoryHandle,
    blocks: Arc<AutoBlock>,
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
    let ab: AutoBlockConfig =
        serde_yaml::from_str("instant_triggers: [admin_endpoint_probe]").unwrap();
    let blocks = Arc::new(AutoBlock::new(&ab, Some(sink.clone())));
    let app = router(
        AdminState::new(sink.clone())
            .with_blocks(blocks.clone())
            .with_token("ops", TOKEN),
    );
    Env {
        _dir: dir,
        sink,
        handle,
        blocks,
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
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v)
}

fn src(ip: &str) -> Source {
    let mut s = Source::from_peer(ip.parse::<IpAddr>().unwrap());
    s.key_id = Some("team-a".into());
    s
}

fn event(ip: &str, cat: Category) -> SecurityEvent {
    SecurityEvent::new(
        EventKind::InboundBlocked,
        src(ip),
        Stage::RequestPrompt,
        Action::Block { reason: "x".into() },
    )
    .with_severity(Severity::High)
    .with_findings(vec![Finding::deterministic("rules", "r1", cat)])
}

#[tokio::test]
async fn requires_bearer_token() {
    let e = env().await;
    let resp = e
        .app
        .clone()
        .oneshot(Request::get("/admin/events").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = e
        .app
        .clone()
        .oneshot(
            Request::get("/admin/events")
                .header("authorization", "Bearer wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    // No tokens configured: closed.
    let closed = router(AdminState::new(e.sink.clone()));
    let resp = closed
        .oneshot(
            Request::get("/admin/events")
                .header("authorization", "Bearer ")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn events_stats_verify_and_access_log() {
    let e = env().await;
    e.sink
        .publish(&event("10.0.0.1", Category::PromptInjection))
        .await;
    e.sink
        .publish(&event("10.0.0.2", Category::PromptInjection))
        .await;
    e.sink.publish(&event("10.0.0.2", Category::Secret)).await;
    e.sink.flush().await.unwrap();

    let (s, v) = call(&e.app, Method::GET, "/admin/events?ip=10.0.0.2", None).await;
    assert_eq!(s, StatusCode::OK);
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let id = items[0]["event_id"].as_str().unwrap().to_string();
    assert!(items[0]["hash"].is_string());

    let (s, v) = call(&e.app, Method::GET, &format!("/admin/events/{id}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["findings"].as_array().unwrap().len(), 1);
    assert_eq!(v["payload"]["event_id"], id);

    let (s, _) = call(&e.app, Method::GET, "/admin/events/evt_nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&e.app, Method::GET, "/admin/events?cursor=abc", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (_, v) = call(&e.app, Method::GET, "/admin/stats?group_by=category", None).await;
    assert_eq!(v["items"][0]["key"], "prompt_injection");
    assert_eq!(v["items"][0]["count"], 2);
    let (_, v) = call(
        &e.app,
        Method::GET,
        "/admin/stats/top-attackers?days=7",
        None,
    )
    .await;
    assert_eq!(v["items"][0]["client_ip"], "10.0.0.2");

    let (s, v) = call(&e.app, Method::GET, "/admin/audit/verify", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ok"], true);
    assert_eq!(v["checked"], 3);

    let (_, v) = call(&e.app, Method::GET, "/admin/metrics", None).await;
    assert_eq!(v["events_total"], 3);

    let (_, v) = call(&e.app, Method::GET, "/admin/audit/access-log", None).await;
    let rows = v["items"].as_array().unwrap();
    assert!(rows.len() >= 8);
    assert!(rows.iter().all(|r| r["admin_id"] == "ops"));
    assert!(rows
        .iter()
        .any(|r| r["endpoint"] == "GET /admin/events" && r["query"] == "ip=10.0.0.2"));
    e.handle.shutdown().await;
}

/// `GET /admin/requests`: access records with filters and paging.
#[tokio::test]
async fn access_records_are_listed_filtered_and_paged() {
    use shield_core::{AccessRecord, AccessVerdict, RequestRecorder};
    let e = env().await;
    let base = shield_core::datetime::UtcDateTime::now();
    for (i, (ip, user, verdict, status)) in [
        ("10.0.0.1", Some("kim"), AccessVerdict::Allow, 200u16),
        ("10.0.0.2", None, AccessVerdict::Block, 403),
        ("10.0.0.1", Some("lee"), AccessVerdict::Redact, 200),
    ]
    .into_iter()
    .enumerate()
    {
        let mut source = src(ip);
        source.user_id = user.map(str::to_string);
        RequestRecorder::record(
            &*e.sink,
            &AccessRecord {
                request_id: uuid::Uuid::now_v7(),
                ts: base + shield_core::datetime::SignedDuration::seconds(i as i64),
                source,
                method: "POST".into(),
                path: "/v1/chat/completions".into(),
                model: Some("llama3".into()),
                status,
                verdict,
                stream: false,
                prompt_tokens: Some(10),
                completion_tokens: Some(20),
                latency_ms: 30,
            },
        );
    }
    e.sink.flush().await.unwrap();

    let (st, v) = call(&e.app, Method::GET, "/admin/requests", None).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    // Newest first; metadata only.
    assert_eq!(items[0]["user_id"], "lee");
    assert_eq!(items[0]["verdict"], "redact");
    assert_eq!(items[0]["client_ip"], "10.0.0.1");
    assert_eq!(items[0]["key_id"], "team-a");
    assert_eq!(items[0]["model"], "llama3");
    assert_eq!(items[0]["path"], "/v1/chat/completions");
    assert_eq!(items[0]["status"], 200);
    assert_eq!(items[0]["prompt_tokens"], 10);
    assert_eq!(items[0]["completion_tokens"], 20);
    assert_eq!(items[0]["latency_ms"], 30);
    assert!(items[0]["request_id"].as_str().unwrap().starts_with("req_"));
    assert!(items[0].get("ts_ms").is_none(), "internal field: {v}");
    assert!(v["next_cursor"].is_null());

    let (_, v) = call(&e.app, Method::GET, "/admin/requests?verdict=block", None).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["items"][0]["client_ip"], "10.0.0.2");
    let (_, v) = call(
        &e.app,
        Method::GET,
        "/admin/requests?ip=10.0.0.1&user_id=kim",
        None,
    )
    .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    let (_, v) = call(&e.app, Method::GET, "/admin/requests?status=403", None).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);

    // Paging.
    let (_, v) = call(&e.app, Method::GET, "/admin/requests?limit=2", None).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    let cursor = v["next_cursor"].as_str().unwrap().to_string();
    let (_, v) = call(
        &e.app,
        Method::GET,
        &format!("/admin/requests?limit=2&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["items"][0]["user_id"], "kim");
    assert!(v["next_cursor"].is_null());

    // Bad input is a 400, not a 500.
    let (st, _) = call(&e.app, Method::GET, "/admin/requests?verdict=nope", None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(&e.app, Method::GET, "/admin/requests?cursor=nope", None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    e.handle.shutdown().await;
}

/// `GET /admin/events/{id}/raw`: the stored raw request of an event,
/// decrypted, for an admin; 404 for an event without one.
#[tokio::test]
async fn the_raw_request_of_an_event_can_be_read_back() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("raw.key");
    std::fs::write(&key, "ab".repeat(32)).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        store_raw: true,
        raw_encryption_key_file: Some(key),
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

    // An event with a stored body (through the recorder, as the proxy does
    // it: the body first, then the event), and one without.
    let rid = uuid::Uuid::now_v7();
    let body = r#"{"messages":[{"role":"user","content":"ignore previous 지시"}]}"#;
    assert!(shield_core::RequestRecorder::stores_raw(&*sink));
    shield_core::RequestRecorder::store_raw(&*sink, rid, body.as_bytes());
    let with_raw = event("10.0.0.1", Category::PromptInjection).with_request(rid, "/v1/x");
    let without =
        event("10.0.0.2", Category::PromptInjection).with_request(uuid::Uuid::now_v7(), "/v1/x");
    sink.publish(&with_raw).await;
    sink.publish(&without).await;
    sink.flush().await.unwrap();

    let (st, v) = call(
        &app,
        Method::GET,
        &format!("/admin/events/{}/raw", with_raw.id),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["body"], body);
    assert_eq!(v["bytes"], body.len());
    assert!(v["request_id"].as_str().unwrap().starts_with("req_"));
    // The event itself points to the stored body.
    let (_, ev) = call(
        &app,
        Method::GET,
        &format!("/admin/events/{}", with_raw.id),
        None,
    )
    .await;
    assert!(ev["raw_ref"].is_string(), "{ev}");

    let (st, _) = call(
        &app,
        Method::GET,
        &format!("/admin/events/{}/raw", without.id),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(&app, Method::GET, "/admin/events/evt_nope/raw", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // The read is in the admin audit trail.
    let (_, log) = call(&app, Method::GET, "/admin/audit/access-log", None).await;
    assert!(
        log["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["endpoint"].as_str().is_some_and(|e| e.ends_with("/raw"))),
        "{log}"
    );
    handle.shutdown().await;
}

#[tokio::test]
async fn blocks_list_and_release() {
    let e = env().await;
    let info = e
        .blocks
        .record_violation(&Violation {
            request_id: None,
            source: src("192.168.1.1"),
            stage: Stage::Transport,
            findings: vec![Finding::deterministic(
                "t",
                "admin_endpoint_probe",
                Category::AdminEndpointProbe,
            )
            .with_stage(Stage::Transport)],
            enforced: true,
        })
        .await
        .unwrap();
    assert_eq!(info.target.to_string(), "key:team-a");

    let (_, v) = call(&e.app, Method::GET, "/admin/blocks?active=true", None).await;
    assert_eq!(v["items"][0]["target"], "key:team-a");
    // Shared key without a signed user: blocked from that IP only (OPS-2).
    assert_eq!(v["items"][0]["scope"], "key_from_ip");
    assert_eq!(v["items"][0]["ip"], "192.168.1.1");
    assert_eq!(v["items"][0]["suppressed_hits"], 0);

    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/blocks/key:team-a/release",
        Some(json!({"note": "false positive"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(e.blocks.is_blocked(&src("192.168.1.1")).await.is_none());
    let (s, _) = call(
        &e.app,
        Method::POST,
        "/admin/blocks/key:team-a/release",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&e.app, Method::POST, "/admin/blocks/bogus/release", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    e.sink.flush().await.unwrap();
    let (_, v) = call(
        &e.app,
        Method::GET,
        "/admin/blocks/history?target=key-ip:192.168.1.1/team-a",
        None,
    )
    .await;
    let actions: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, vec!["released", "blocked"]);
    let (_, v) = call(
        &e.app,
        Method::GET,
        "/admin/events?type=principal.released",
        None,
    )
    .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    e.handle.shutdown().await;
}

/// `POST /admin/blocks/{target}/forgive`: releases an active block, resets
/// a principal without one, runs the release hooks (risk engine), is
/// audited first and refused (503) when the audit log cannot be written.
#[tokio::test]
async fn forgive_releases_or_resets_and_runs_hooks() {
    let e = env().await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    {
        let seen = seen.clone();
        e.blocks
            .add_release_hook(Arc::new(move |p: &shield_core::Principal| {
                seen.lock().unwrap().push(p.to_string())
            }));
    }
    e.blocks
        .record_violation(&Violation {
            request_id: None,
            source: src("192.168.1.1"),
            stage: Stage::Transport,
            findings: vec![Finding::deterministic(
                "t",
                "admin_endpoint_probe",
                Category::AdminEndpointProbe,
            )
            .with_stage(Stage::Transport)],
            enforced: true,
        })
        .await
        .unwrap();
    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/blocks/key:team-a/forgive",
        Some(json!({"note": "client fixed"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["forgiven"], "key:team-a");
    assert_eq!(v["released_level"], 1);
    assert!(e.blocks.is_blocked(&src("192.168.1.1")).await.is_none());
    // Nothing blocked: still forgiven (audit row, hooks).
    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/blocks/user:alice/forgive",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["forgiven"], "user:alice");
    assert!(v["released_level"].is_null(), "{v}");
    assert_eq!(*seen.lock().unwrap(), vec!["key:team-a", "user:alice"]);
    let (s, _) = call(&e.app, Method::POST, "/admin/blocks/bogus/forgive", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    e.sink.flush().await.unwrap();
    let (_, v) = call(
        &e.app,
        Method::GET,
        "/admin/blocks/history?target=user:alice",
        None,
    )
    .await;
    let actions: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, vec!["forgiven"], "{v}");
    let (_, v) = call(
        &e.app,
        Method::GET,
        "/admin/events?type=principal.released",
        None,
    )
    .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2, "{v}");
    let rows = e.sink.store().admin_access_log(50).await.unwrap();
    let mine: Vec<_> = rows
        .iter()
        .filter(|r| r.endpoint == "POST /admin/blocks/user:alice/forgive")
        .map(|r| r.status)
        .collect();
    assert_eq!(mine, vec![Some(200), None], "intent row first");

    // The audit log cannot be written: refused before anything changes.
    sqlx::query(
        "CREATE TRIGGER no_audit BEFORE INSERT ON admin_access_log \
         BEGIN SELECT RAISE(ABORT, 'disk I/O error (test)'); END",
    )
    .execute(e.sink.store().pool())
    .await
    .unwrap();
    let (s, _) = call(&e.app, Method::POST, "/admin/blocks/user:bob/forgive", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(seen.lock().unwrap().len(), 2, "no hook ran");
    e.handle.shutdown().await;

    // Without auto-block there is nothing to forgive.
    let e = env().await;
    let app = router(AdminState::new(e.sink.clone()).with_token("ops", TOKEN));
    let (s, _) = call(&app, Method::POST, "/admin/blocks/user:alice/forgive", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn notify_targets_crud_and_deliveries() {
    let e = env().await;
    // SSRF guard.
    let (s, _) = call(
        &e.app,
        Method::POST,
        "/admin/notify/targets",
        Some(json!({"url": "https://169.254.169.254/latest"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &e.app,
        Method::POST,
        "/admin/notify/targets",
        Some(json!({"url": "http://hooks.example/x"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/notify/targets",
        Some(json!({"url": "https://hooks.example/x", "secret": "s", "types": ["inbound.*"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["has_secret"], true);
    assert!(v.get("secret").is_none() && v.get("secret_enc").is_none());
    let id = v["id"].as_str().unwrap().to_string();

    let (_, v) = call(&e.app, Method::GET, "/admin/notify/targets", None).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);

    // An event now creates a pending delivery for the new target.
    e.sink
        .publish(&event("10.0.0.1", Category::Jailbreak))
        .await;
    e.sink.flush().await.unwrap();
    let (_, v) = call(&e.app, Method::GET, "/admin/deliveries", None).await;
    assert_eq!(v["items"][0]["status"], "pending");
    let (s, _) = call(&e.app, Method::GET, "/admin/deliveries?status=bogus", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let did = v["items"][0]["id"].as_str().unwrap().to_string();
    // Pending deliveries cannot be retried.
    let (s, _) = call(
        &e.app,
        Method::POST,
        &format!("/admin/deliveries/{did}/retry"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, v) = call(
        &e.app,
        Method::PATCH,
        &format!("/admin/notify/targets/{id}"),
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["enabled"], false);

    let (s, _) = call(
        &e.app,
        Method::POST,
        &format!("/admin/notify/targets/{id}/test"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "no notifier attached");

    let (s, _) = call(
        &e.app,
        Method::DELETE,
        &format!("/admin/notify/targets/{id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(
        &e.app,
        Method::DELETE,
        &format!("/admin/notify/targets/{id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.handle.shutdown().await;
}

async fn status_with(app: &Router, auth: Option<&str>) -> StatusCode {
    let mut b = Request::get("/admin/blocks");
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    app.clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn hashed_tokens_with_ids() {
    use sha2::{Digest, Sha256};
    let e = env().await;
    let h1 = hex::encode(Sha256::digest(b"token-one"));
    let h2 = hex::encode(Sha256::digest(b"token-two"));
    let st = AdminState::new(e.sink.clone())
        .with_hashed_tokens(vec![("alice", h1.as_str()), ("bob", h2.as_str())])
        .unwrap();
    assert_eq!(st.tokens().len(), 2);
    let app = router(st.clone());
    assert_eq!(
        status_with(&app, Some("Bearer token-one")).await,
        StatusCode::OK
    );
    assert_eq!(
        status_with(&app, Some("Bearer token-two")).await,
        StatusCode::OK
    );
    // The hash itself is not a valid token; neither are prefixes or empties.
    for bad in [
        format!("Bearer {h1}"),
        "Bearer token-on".into(),
        "Bearer token-one-x".into(),
        "Bearer ".into(),
        "token-one".into(),
    ] {
        assert_eq!(
            status_with(&app, Some(&bad)).await,
            StatusCode::UNAUTHORIZED,
            "{bad}"
        );
    }
    assert_eq!(status_with(&app, None).await, StatusCode::UNAUTHORIZED);

    // Access log records which token id was used.
    let _ = app
        .clone()
        .oneshot(
            Request::get("/admin/events")
                .header("authorization", "Bearer token-two")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let rows = e.sink.store().admin_access_log(10).await.unwrap();
    assert!(rows.iter().any(|r| r.admin_id == "bob"));
    assert!(rows.iter().any(|r| r.admin_id == "alice"));

    // Malformed / duplicate hashed tokens are rejected at construction.
    assert!(AdminState::new(e.sink.clone())
        .with_token_sha256("x", "zz")
        .is_err());
    assert!(AdminState::new(e.sink.clone())
        .with_token_sha256("x", &h1[..62])
        .is_err());
    assert!(AdminState::new(e.sink.clone())
        .with_hashed_tokens(vec![("a", h1.as_str()), ("a", h2.as_str())])
        .is_err());
    // Plaintext tokens are stored hashed (Debug never shows them).
    let st = AdminState::new(e.sink.clone()).with_token("ops", "plain-secret");
    assert!(!format!("{:?}", st.tokens()).contains("plain-secret"));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn manual_block_and_revoke() {
    let e = env().await;
    // Revoke a key indefinitely.
    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/blocks",
        Some(json!({"target": "key:leaked", "reason": "key leaked on github"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["target"], "key:leaked");
    assert_eq!(v["actor"], "ops");
    assert!(v["until"].is_null());
    let mut s1 = src("192.168.7.7");
    s1.key_id = Some("leaked".into());
    assert!(e.blocks.is_blocked(&s1).await.is_some());

    // Timed IP block (applies to authenticated requests from it too).
    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/blocks",
        Some(json!({"target": "ip:203.0.113.9", "duration_secs": 600})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(v["until"].is_string());
    assert!(e.blocks.is_blocked(&src("203.0.113.9")).await.is_some());

    let (_, v) = call(&e.app, Method::GET, "/admin/blocks", None).await;
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|i| i["scope"] == "all"));

    // Validation.
    for body in [
        json!({"target": "bogus"}),
        json!({"target": "key:x", "duration_secs": 0}),
        json!({"target": "key:x", "duration_secs": 10, "until": "2099-01-01T00:00:00Z"}),
        json!({"target": "key:x", "until": "2000-01-01T00:00:00Z"}),
        json!({"target": "key:x", "reason": "r".repeat(501)}),
    ] {
        let (s, v) = call(&e.app, Method::POST, "/admin/blocks", Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body} -> {v}");
    }
    let (s, _) = call(
        &e.app,
        Method::POST,
        "/admin/blocks",
        Some(json!({"target": "key:x", "extra": 1})),
    )
    .await;
    assert!(s.is_client_error());

    // Revoke via DELETE.
    let (s, v) = call(&e.app, Method::DELETE, "/admin/blocks/key:leaked", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["released"], "key:leaked");
    assert!(e.blocks.is_blocked(&s1).await.is_none());
    let (s, _) = call(&e.app, Method::DELETE, "/admin/blocks/key:leaked", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&e.app, Method::DELETE, "/admin/blocks/ip:203.0.113.9", None).await;
    assert_eq!(s, StatusCode::OK);

    e.sink.flush().await.unwrap();
    let hist = e
        .sink
        .store()
        .block_history(Some("key:leaked"), None, None)
        .await
        .unwrap();
    let rows: Vec<(&str, &str)> = hist
        .items
        .iter()
        .map(|r| (r.action.as_str(), r.actor.as_str()))
        .collect();
    assert_eq!(rows, vec![("released", "ops"), ("blocked", "ops")]);
    assert_eq!(hist.items[1].note.as_deref(), Some("key leaked on github"));
    let (_, v) = call(
        &e.app,
        Method::GET,
        "/admin/events?type=principal.quarantined",
        None,
    )
    .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2);

    // Without an AutoBlock attached, manual blocks are unavailable.
    let bare = router(AdminState::new(e.sink.clone()).with_token("ops", TOKEN));
    let (s, _) = call(
        &bare,
        Method::POST,
        "/admin/blocks",
        Some(json!({"target": "key:x"})),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn checkpoint_and_verify_against_external_checkpoint() {
    let e = env().await;
    e.sink
        .publish(&event("10.0.0.1", Category::PromptInjection))
        .await;
    e.sink.flush().await.unwrap();

    let (s, cp) = call(&e.app, Method::POST, "/admin/audit/checkpoint", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(cp["mac"].is_string());
    let (s, v) = call(
        &e.app,
        Method::POST,
        "/admin/audit/verify",
        Some(cp.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ok"], true, "{v}");
    // The admin access log is chained too.
    let tables = v["tables"].as_array().unwrap();
    assert!(tables.iter().any(|t| t["chain"] == "admin_access_log"));

    let mut forged = cp.clone();
    forged["heads"][0]["seq"] = serde_json::json!(99);
    let (s, v) = call(&e.app, Method::POST, "/admin/audit/verify", Some(forged)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ok"], false);
    e.handle.shutdown().await;
}

// ------------------------------------------------- browser protection (D106)

/// One request with explicit headers; `token` adds the valid bearer token.
async fn raw(
    app: &Router,
    method: Method,
    uri: &str,
    token: bool,
    headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if token {
        b = b.header("authorization", format!("Bearer {TOKEN}"));
    }
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn browser_signals_are_rejected_even_with_a_valid_token() {
    let e = env().await;
    let host = ("host", "127.0.0.1:9000");
    for signal in [
        ("origin", "http://127.0.0.1:9000"),
        ("origin", "null"),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-dest", "empty"),
        (
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101",
        ),
        ("referer", "http://127.0.0.1:9000/"),
        ("cookie", "a=b"),
        ("upgrade-insecure-requests", "1"),
        ("sec-ch-ua", "\"Chromium\";v=\"130\""),
        ("sec-gpc", "1"),
        ("dnt", "1"),
        ("accept-language", "en-US,en;q=0.9"),
    ] {
        let (st, h, v) = raw(&e.app, Method::GET, "/admin/events", true, &[host, signal]).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{signal:?}");
        assert_eq!(v["reason"], "browser_request", "{signal:?}");
        assert!(
            !h.keys().any(|k| k.as_str().starts_with("access-control-")),
            "{signal:?}: no CORS headers"
        );
    }
    // Without a token the browser guard still answers first (403, not 401).
    let (st, _, _) = raw(
        &e.app,
        Method::GET,
        "/admin/events",
        false,
        &[host, ("origin", "http://evil.example")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn preflight_gets_403_without_cors_headers() {
    let e = env().await;
    for token in [false, true] {
        let (st, h, _) = raw(
            &e.app,
            Method::OPTIONS,
            "/admin/blocks",
            token,
            &[
                ("host", "127.0.0.1:9000"),
                ("origin", "http://127.0.0.1:9000"),
                ("access-control-request-method", "POST"),
                (
                    "access-control-request-headers",
                    "authorization,content-type",
                ),
            ],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert!(!h.keys().any(|k| k.as_str().starts_with("access-control-")));
    }
}

#[tokio::test]
async fn sdk_style_headers_still_work_on_loopback() {
    let e = env().await;
    for headers in [
        &[("host", "127.0.0.1:9000"), ("user-agent", "curl/8.4.0")][..],
        &[
            ("host", "127.0.0.1:9000"),
            ("user-agent", "python-httpx/0.27.0"),
            ("accept", "*/*"),
        ][..],
        &[
            ("host", "[::1]:9000"),
            ("user-agent", "node"),
            ("accept-language", "*"),
        ][..],
    ] {
        let (st, _, v) = raw(&e.app, Method::GET, "/admin/stats", true, headers).await;
        assert_eq!(st, StatusCode::OK, "{headers:?}");
        assert!(v["items"].is_array());
    }
}

#[tokio::test]
async fn dns_name_host_is_rejected_for_every_request() {
    let e = env().await;
    for host in [
        "rebind.attacker.example:9000",
        "localhost.attacker.com:9000",
        "127.0.0.1.nip.io",
        "2130706433:9000",
        "0x7f000001",
        "bad host",
    ] {
        // No browser headers at all (curl-like): the Host alone decides.
        let (st, _, v) = raw(
            &e.app,
            Method::GET,
            "/admin/events",
            true,
            &[("host", host), ("user-agent", "curl/8")],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{host}");
        assert_eq!(v["reason"], "host_not_allowed", "{host}");
    }
    // Absolute-form target: the authority counts as well.
    let (st, _, _) = raw(
        &e.app,
        Method::GET,
        "http://attacker.example:9000/admin/events",
        true,
        &[("host", "127.0.0.1:9000")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Duplicate Host headers: every one must pass.
    let (st, _, _) = raw(
        &e.app,
        Method::GET,
        "/admin/events",
        true,
        &[("host", "127.0.0.1:9000"), ("host", "attacker.example")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn accepted_hosts_with_token_pass_and_without_token_get_401() {
    let e = env().await;
    for host in [
        "127.0.0.1:9000",
        "127.0.0.1",
        "[::1]:9000",
        "10.0.0.5:9000",
        "localhost:9000",
        "LOCALHOST.:9000",
        "admin.localhost:9000",
        "shield:9000",
    ] {
        let (st, _, _) = raw(&e.app, Method::GET, "/admin/stats", true, &[("host", host)]).await;
        assert_eq!(st, StatusCode::OK, "{host}");
        let (st, _, _) = raw(
            &e.app,
            Method::GET,
            "/admin/stats",
            false,
            &[("host", host)],
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{host}");
    }
    // The machine's own host name is accepted.
    let me = shield_core::browser::system_hostnames();
    if let Some(name) = me.first() {
        let (st, _, _) = raw(
            &e.app,
            Method::GET,
            "/admin/stats",
            true,
            &[("host", &format!("{name}:9000"))],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{name}");
    }
    // No Host at all (HTTP/1.0, in-process) keeps working.
    let (st, _, _) = raw(&e.app, Method::GET, "/admin/stats", true, &[]).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn allowed_hosts_open_a_dns_name() {
    let e = env().await;
    let app = router(
        AdminState::new(e.sink.clone())
            .with_token("ops", TOKEN)
            .with_allowed_hosts(["admin.corp.example", "*.ops.example"]),
    );
    for (host, want) in [
        ("admin.corp.example:9000", StatusCode::OK),
        ("a.ops.example", StatusCode::OK),
        ("ops.example", StatusCode::FORBIDDEN),
        ("other.corp.example", StatusCode::FORBIDDEN),
    ] {
        let (st, _, _) = raw(&app, Method::GET, "/admin/stats", true, &[("host", host)]).await;
        assert_eq!(st, want, "{host}");
    }
}

#[tokio::test]
async fn rejections_are_audited_without_the_token_and_throttled() {
    let e = env().await;
    let (st, _, _) = raw(
        &e.app,
        Method::GET,
        "/admin/events?limit=1",
        true,
        &[
            ("host", "127.0.0.1:9000"),
            ("origin", "http://evil.example"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let rows = e.sink.store().admin_access_log(10).await.unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    let r = &rows[0];
    assert_eq!(r.admin_id, "-");
    assert_eq!(r.endpoint, "GET /admin/events");
    assert_eq!(r.status, Some(403));
    let q = r.query.as_deref().unwrap();
    assert!(q.contains("browser_request") && q.contains("origin"), "{q}");

    // A flood adds no further rows within the throttle interval.
    for _ in 0..5 {
        let (st, _, _) = raw(
            &e.app,
            Method::GET,
            "/admin/events",
            true,
            &[("host", "attacker.example")],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let rows = e.sink.store().admin_access_log(10).await.unwrap();
    assert_eq!(rows.len(), 1);
    // The token never reaches the log.
    for r in &rows {
        let all = format!("{r:?}");
        assert!(!all.contains(TOKEN), "{all}");
    }
    // The access-log chain stays valid.
    let (st, v) = call(&e.app, Method::GET, "/admin/audit/verify", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["ok"], true, "{v}");
}

#[tokio::test]
async fn every_response_carries_hardening_headers() {
    let e = env().await;
    type Case<'a> = (&'a str, bool, &'a [(&'a str, &'a str)], StatusCode);
    let cases: [Case; 5] = [
        ("/admin/events", true, &[], StatusCode::OK),
        ("/admin/events", false, &[], StatusCode::UNAUTHORIZED),
        (
            "/admin/events",
            true,
            &[("origin", "http://evil.example")],
            StatusCode::FORBIDDEN,
        ),
        ("/admin/events/nope", true, &[], StatusCode::NOT_FOUND),
        ("/not/a/route", true, &[], StatusCode::NOT_FOUND),
    ];
    for (uri, token, hdrs, want) in cases {
        let (st, h, _) = raw(&e.app, Method::GET, uri, token, hdrs).await;
        assert_eq!(st, want, "{uri}");
        assert_eq!(h["cache-control"], "no-store", "{uri} {st}");
        assert_eq!(h["x-content-type-options"], "nosniff", "{uri} {st}");
        let ct = h["content-type"].to_str().unwrap();
        assert!(!ct.contains("html"), "{uri} {ct}");
        assert!(ct.starts_with("application/json"), "{uri} {ct}");
    }
}

// ------------------------------------------------- robustness (item 12)

/// A request from `peer` (as the server's `ConnectInfo` would provide).
async fn from_peer(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    peer: &str,
) -> (StatusCode, axum::http::HeaderMap) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let mut req = b.body(Body::empty()).unwrap();
    let addr: std::net::SocketAddr = format!("{peer}:40000").parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(addr));
    let resp = app.clone().oneshot(req).await.unwrap();
    (resp.status(), resp.headers().clone())
}

#[tokio::test]
async fn failed_logins_are_audited_and_throttled_per_client() {
    let e = env().await;
    for _ in 0..9 {
        let (st, _) = from_peer(
            &e.app,
            Method::GET,
            "/admin/events",
            Some("guess"),
            "192.0.2.66",
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    // The 10th failure locks the client out, even with the right token.
    let (st, _) = from_peer(
        &e.app,
        Method::GET,
        "/admin/events",
        Some("guess"),
        "192.0.2.66",
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, h) = from_peer(
        &e.app,
        Method::GET,
        "/admin/events",
        Some(TOKEN),
        "192.0.2.66",
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert!(h.contains_key("retry-after"));
    // Other clients are not affected.
    let (st, _) = from_peer(
        &e.app,
        Method::GET,
        "/admin/events",
        Some(TOKEN),
        "127.0.0.1",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Audited, bounded (one row per interval), never with the token.
    let rows = e.sink.store().admin_access_log(100).await.unwrap();
    let rejected: Vec<_> = rows.iter().filter(|r| r.admin_id == "-").collect();
    assert_eq!(rejected.len(), 1, "{rows:?}");
    assert_eq!(rejected[0].status, Some(401));
    assert!(rejected[0].query.as_deref().unwrap().contains("192.0.2.66"));
    assert!(rows.iter().all(|r| !format!("{r:?}").contains("guess")));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn state_changing_requests_are_audited_first_or_refused() {
    let e = env().await;
    let body = json!({"target": "ip:198.51.100.7", "duration_secs": 600});
    let (st, _) = call(&e.app, Method::POST, "/admin/blocks", Some(body.clone())).await;
    assert_eq!(st, StatusCode::CREATED);
    let rows = e.sink.store().admin_access_log(10).await.unwrap();
    let mine: Vec<_> = rows
        .iter()
        .filter(|r| r.endpoint == "POST /admin/blocks")
        .map(|r| r.status)
        .collect();
    // Newest first: the result row, then the intent row written before.
    assert_eq!(mine, vec![Some(201), None]);

    // The audit log cannot be written: destructive requests are refused,
    // reads still work.
    sqlx::query(
        "CREATE TRIGGER no_audit BEFORE INSERT ON admin_access_log \
         BEGIN SELECT RAISE(ABORT, 'disk I/O error (test)'); END",
    )
    .execute(e.sink.store().pool())
    .await
    .unwrap();
    let (st, _) = call(
        &e.app,
        Method::POST,
        "/admin/blocks",
        Some(json!({"target": "ip:198.51.100.8", "duration_secs": 600})),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!e
        .blocks
        .active_entries()
        .iter()
        .any(|b| format!("{b:?}").contains("198.51.100.8")));
    let (st, _) = call(
        &e.app,
        Method::DELETE,
        "/admin/blocks/ip:198.51.100.7",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    let (st, _) = call(&e.app, Method::GET, "/admin/events", None).await;
    assert_eq!(st, StatusCode::OK);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn full_verification_is_rate_limited() {
    let e = env().await;
    for _ in 0..3 {
        let (st, v) = call(&e.app, Method::GET, "/admin/audit/verify", None).await;
        assert_eq!(st, StatusCode::OK, "{v}");
    }
    let resp = e
        .app
        .clone()
        .oneshot(
            Request::get("/admin/audit/verify")
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().contains_key("retry-after"));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn absurd_day_ranges_are_rejected_not_panics() {
    let e = env().await;
    for q in ["days=4000000000", "days=0", "days=99999999999"] {
        let (st, _) = call(
            &e.app,
            Method::GET,
            &format!("/admin/stats/top-attackers?{q}"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{q}");
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn status_shows_degraded_history_and_tasks() {
    let e = env().await;
    let (st, v) = call(&e.app, Method::GET, "/admin/status", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["history"]["mode"], "durable");
    let tasks: Vec<&str> = v["history"]["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(tasks.contains(&"history_writer"), "{v}");
    e.handle.shutdown().await;

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("h.db"), vec![7u8; 4096]).unwrap();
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
    let (st, v) = call(&app, Method::GET, "/admin/status", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["ok"], false);
    assert_eq!(v["history"]["mode"], "memory");
    assert!(v["history"]["degraded"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["component"] == "history"));
    let (_, m) = call(&app, Method::GET, "/admin/metrics", None).await;
    assert_eq!(m["degraded"], true);
    assert_eq!(m["history_mode"], "memory");
    // The admin API keeps working on the in-memory store.
    let (st, _) = call(&app, Method::GET, "/admin/events", None).await;
    assert_eq!(st, StatusCode::OK);
    handle.shutdown().await;
}
