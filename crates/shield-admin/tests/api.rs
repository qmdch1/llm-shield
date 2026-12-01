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
        "/admin/blocks/history?target=key:team-a",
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
