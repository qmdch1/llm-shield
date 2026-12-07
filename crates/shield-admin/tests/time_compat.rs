//! Admin API timestamps: `until` (body) and `from` / `to` (query) accept and
//! reject what the chrono based code did, with the same error text; the
//! responses and stored rows carry the same timestamp text (golden values
//! recorded with chrono 0.4.45).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use shield_admin::{router, AdminState};
use shield_block::AutoBlock;
use shield_config::{AutoBlockConfig, HistoryConfig};
use shield_history::{HistoryHandle, HistoryOptions, HistorySink};
use tower::ServiceExt;

const TOKEN: &str = "admintoken";

struct Env {
    _dir: tempfile::TempDir,
    sink: Arc<HistorySink>,
    handle: HistoryHandle,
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
    let ab: AutoBlockConfig = serde_yaml::from_str("{}").unwrap();
    let blocks = Arc::new(AutoBlock::new(&ab, Some(sink.clone())));
    let app = router(
        AdminState::new(sink.clone())
            .with_blocks(blocks)
            .with_token("ops", TOKEN),
    );
    Env {
        _dir: dir,
        sink,
        handle,
        app,
    }
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, String) {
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
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn block_until_forms_round_trip_with_the_old_text() {
    let e = env().await;
    for (i, (until, want, stored)) in [
        (
            "2099-01-02T03:04:05Z",
            "2099-01-02T03:04:05Z",
            "2099-01-02T03:04:05.000Z",
        ),
        (
            "2099-01-02T12:04:05.123456+09:00",
            "2099-01-02T03:04:05.123456Z",
            "2099-01-02T03:04:05.123Z",
        ),
        (
            "2099-01-01 22:04:05.5-05:00",
            "2099-01-02T03:04:05.500Z",
            "2099-01-02T03:04:05.500Z",
        ),
        (
            "2099-01-02T03:04:05.987654321z",
            "2099-01-02T03:04:05.987654321Z",
            "2099-01-02T03:04:05.987Z",
        ),
        (
            "+10000-01-01T00:00:00UTC",
            "+10000-01-01T00:00:00Z",
            "+10000-01-01T00:00:00.000Z",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let target = format!("user:u{i}");
        let (s, body) = call(
            &e.app,
            Method::POST,
            "/admin/blocks",
            Some(json!({ "target": target, "until": until })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{until}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["until"], want, "{until}");
        let (_, list) = call(&e.app, Method::GET, "/admin/blocks", None).await;
        let list: Value = serde_json::from_str(&list).unwrap();
        let entry = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["target"] == target)
            .unwrap_or_else(|| panic!("{list}"))
            .clone();
        assert_eq!(entry["until"], want, "{until}");
        e.sink.flush().await.unwrap();
        let rows = e.sink.store().active_blocks().await.unwrap();
        let row = rows.iter().find(|r| r.target == target).unwrap();
        assert_eq!(row.until.as_deref(), Some(stored), "{until}");
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn bad_block_until_keeps_the_error_text() {
    let e = env().await;
    for (until, status, want) in [
        (
            json!("2099-02-30T00:00:00Z"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "Failed to deserialize the JSON body into the target type: until: input is out of range at line 1 column 49",
        ),
        (
            json!("2099-01-02"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "Failed to deserialize the JSON body into the target type: until: premature end of input at line 1 column 39",
        ),
        (
            json!("2099-01-02T03:04:05+09"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "Failed to deserialize the JSON body into the target type: until: premature end of input at line 1 column 51",
        ),
        (
            json!(4_102_444_800u64),
            StatusCode::UNPROCESSABLE_ENTITY,
            "Failed to deserialize the JSON body into the target type: until: invalid type: integer `4102444800`, expected an RFC 3339 formatted date and time string at line 1 column 37",
        ),
        (
            json!("2001-01-01T00:00:00Z"),
            StatusCode::BAD_REQUEST,
            "{\"error\":\"until must be in the future\"}",
        ),
    ] {
        let (s, body) = call(
            &e.app,
            Method::POST,
            "/admin/blocks",
            Some(json!({ "until": until, "target": "user:x" })),
        )
        .await;
        assert_eq!((s, body.as_str()), (status, want), "{until}");
    }
    e.handle.shutdown().await;
}

#[tokio::test]
async fn query_timestamps_keep_their_forms_and_errors() {
    let e = env().await;
    for uri in [
        "/admin/events?from=2025-12-01T00:00:00Z&to=2025-12-02T09:00:00%2B09:00",
        "/admin/events?from=2025-12-01%2000:00:00.5z",
        "/admin/events?to=2025-12-01T00:00:00UTC",
        "/admin/stats?group_by=day&from=2025-12-01T00:00:00-0130&to=2025-12-02T00:00:00Z",
    ] {
        let (s, body) = call(&e.app, Method::GET, uri, None).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {body}");
    }
    for (uri, want) in [
        (
            // An unencoded `+` is a space in a query string.
            "/admin/events?from=2025-12-01T09:00:00+09:00",
            "Failed to deserialize query string: from: input contains invalid characters",
        ),
        (
            "/admin/events?to=2025-12-01",
            "Failed to deserialize query string: to: premature end of input",
        ),
        (
            "/admin/events?from=",
            "Failed to deserialize query string: from: premature end of input",
        ),
        (
            "/admin/stats?from=2025-12-32T00:00:00Z",
            "Failed to deserialize query string: from: input is out of range",
        ),
    ] {
        let (s, body) = call(&e.app, Method::GET, uri, None).await;
        assert_eq!((s, body.as_str()), (StatusCode::BAD_REQUEST, want), "{uri}");
    }
    e.handle.shutdown().await;
}
