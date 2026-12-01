//! Admin API (docs/04 section 6): history queries, blocks, notify targets,
//! deliveries, chain verification and basic metrics.
//!
//! Entry point: [`router`], mounted by the binary on the separate admin
//! listener (`listen.admin`). Every request needs `Authorization: Bearer
//! <token>` and is written to `admin_access_log`.
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use shield_block::AutoBlock;
use shield_core::{
    Action, BlockInfo, EventKind, Principal, SecurityEvent, Severity, Source, Stage,
};
use shield_history::{
    BlockOp, EventFilter, HistoryError, HistorySink, NewTarget, StatsGroup, TargetPatch,
};
use shield_notify::{validate_target_url, Notifier, UrlPolicy};
use subtle::ConstantTimeEq;

/// Shared state of the admin API.
#[derive(Clone)]
pub struct AdminState {
    pub history: Arc<HistorySink>,
    pub blocks: Option<Arc<AutoBlock>>,
    pub notifier: Option<Notifier>,
    /// Bearer tokens accepted as `(admin_id, token)`. Empty = every request
    /// is rejected (the API is never open by default).
    pub tokens: Vec<(String, String)>,
}

impl AdminState {
    pub fn new(history: Arc<HistorySink>) -> Self {
        Self {
            history,
            blocks: None,
            notifier: None,
            tokens: Vec::new(),
        }
    }

    pub fn with_blocks(mut self, blocks: Arc<AutoBlock>) -> Self {
        self.blocks = Some(blocks);
        self
    }

    pub fn with_notifier(mut self, notifier: Notifier) -> Self {
        self.notifier = Some(notifier);
        self
    }

    pub fn with_token(mut self, admin_id: impl Into<String>, token: impl Into<String>) -> Self {
        self.tokens.push((admin_id.into(), token.into()));
        self
    }

    fn authenticate(&self, header: Option<&str>) -> Option<String> {
        let presented = header?.strip_prefix("Bearer ")?.trim().as_bytes();
        let mut found = None;
        for (id, tok) in &self.tokens {
            if !tok.is_empty() && bool::from(tok.as_bytes().ct_eq(presented)) {
                found = Some(id.clone());
            }
        }
        found
    }
}

/// API error -> JSON `{"error": "..."}`. Internal details are logged, not returned.
#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    NotFound,
    Unavailable(&'static str),
    Internal,
}

impl From<HistoryError> for ApiError {
    fn from(e: HistoryError) -> Self {
        match e {
            HistoryError::BadRequest(m) => ApiError::BadRequest(m),
            other => {
                tracing::error!(error = %other, "admin api error");
                ApiError::Internal
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (code, msg) = match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not found".into()),
            ApiError::Unavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m.into()),
            ApiError::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into()),
        };
        (code, Json(json!({ "error": msg }))).into_response()
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

fn to_value<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// Builds the admin router (all routes under `/admin`).
pub fn router(state: AdminState) -> Router {
    Router::new()
        .route("/admin/events", get(list_events))
        .route("/admin/events/{id}", get(get_event))
        .route("/admin/stats", get(stats))
        .route("/admin/stats/top-attackers", get(top_attackers))
        .route("/admin/blocks", get(list_blocks))
        .route("/admin/blocks/history", get(block_history))
        .route("/admin/blocks/{target}/release", post(release_block))
        .route("/admin/deliveries", get(list_deliveries))
        .route("/admin/deliveries/{id}/retry", post(retry_delivery))
        .route("/admin/audit/verify", get(verify_chain))
        .route("/admin/audit/access-log", get(access_log))
        .route(
            "/admin/notify/targets",
            get(list_targets).post(create_target),
        )
        .route(
            "/admin/notify/targets/{id}",
            axum::routing::patch(update_target).delete(delete_target),
        )
        .route("/admin/notify/targets/{id}/test", post(test_target))
        .route("/admin/metrics", get(metrics))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_and_audit,
        ))
        .with_state(state)
}

async fn auth_and_audit(State(st): State<AdminState>, req: Request, next: Next) -> Response {
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(admin_id) = st.authenticate(auth) else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    };
    let endpoint = format!("{} {}", req.method(), req.uri().path());
    let query = req.uri().query().map(str::to_string);
    let resp = next.run(req).await;
    if let Err(e) = st
        .history
        .store()
        .log_admin_access(
            &admin_id,
            &endpoint,
            query.as_deref(),
            Some(resp.status().as_u16()),
        )
        .await
    {
        tracing::error!(error = %e, "failed to write admin access log");
    }
    resp
}

// ---------------------------------------------------------------- events

async fn list_events(State(st): State<AdminState>, Query(f): Query<EventFilter>) -> ApiResult {
    let page = st.history.store().list_events(&f).await?;
    Ok(Json(json!({
        "items": page.items.iter().map(|e| e.to_json()).collect::<Vec<_>>(),
        "next_cursor": page.next_cursor,
    })))
}

async fn get_event(State(st): State<AdminState>, Path(id): Path<String>) -> ApiResult {
    let d = st
        .history
        .store()
        .get_event(&id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut v = d.event.to_json();
    v["findings"] = to_value(&d.findings);
    v["deliveries"] = to_value(&d.deliveries);
    v["payload"] = d.event.payload();
    Ok(Json(v))
}

#[derive(Deserialize)]
struct StatsQuery {
    group_by: Option<StatsGroup>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

async fn stats(State(st): State<AdminState>, Query(q): Query<StatsQuery>) -> ApiResult {
    let group = q.group_by.unwrap_or(StatsGroup::Category);
    let rows = st.history.store().stats(group, q.from, q.to).await?;
    Ok(Json(json!({ "items": rows })))
}

#[derive(Deserialize)]
struct TopQuery {
    days: Option<u32>,
    limit: Option<u32>,
}

async fn top_attackers(State(st): State<AdminState>, Query(q): Query<TopQuery>) -> ApiResult {
    let rows = st
        .history
        .store()
        .top_attackers(q.days.unwrap_or(7), q.limit.unwrap_or(20))
        .await?;
    Ok(Json(json!({ "items": rows })))
}

// ---------------------------------------------------------------- blocks

#[derive(Deserialize)]
struct BlocksQuery {
    #[allow(dead_code)]
    active: Option<bool>,
}

async fn list_blocks(State(st): State<AdminState>, Query(_q): Query<BlocksQuery>) -> ApiResult {
    // Only active blocks are listed here; past ones are in /admin/blocks/history.
    let items = match &st.blocks {
        Some(b) => to_value(&b.active()),
        None => to_value(&st.history.store().active_blocks().await?),
    };
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct HistoryQuery {
    target: Option<String>,
    cursor: Option<String>,
    limit: Option<u32>,
}

async fn block_history(State(st): State<AdminState>, Query(q): Query<HistoryQuery>) -> ApiResult {
    let page = st
        .history
        .store()
        .block_history(q.target.as_deref(), q.cursor.as_deref(), q.limit)
        .await?;
    Ok(Json(to_value(&page)))
}

#[derive(Deserialize, Default)]
struct ReleaseBody {
    note: Option<String>,
}

async fn release_block(
    State(st): State<AdminState>,
    Path(target): Path<String>,
    body: Option<Json<ReleaseBody>>,
) -> ApiResult {
    let principal: Principal = target.parse().map_err(ApiError::BadRequest)?;
    let note = body.and_then(|b| b.0.note);
    let level = match &st.blocks {
        Some(b) => {
            b.release(&principal, "admin", note)
                .ok_or(ApiError::NotFound)?
                .level
        }
        None => {
            let key = principal.to_string();
            let row = st
                .history
                .store()
                .active_blocks()
                .await?
                .into_iter()
                .find(|r| r.target == key)
                .ok_or(ApiError::NotFound)?;
            st.history.record_block(BlockOp::Remove {
                target: key,
                action: "released",
                actor: "admin".into(),
                note,
                at: st.history.store().now(),
            })?;
            row.level.clamp(1, 255) as u8
        }
    };
    let ip = match &principal {
        Principal::Ip(ip) => *ip,
        _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let ev = SecurityEvent::new(
        EventKind::PrincipalReleased,
        Source::from_peer(ip),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(Severity::Info)
    .with_reason("released by admin")
    .with_block(Some(BlockInfo {
        target: principal.clone(),
        level,
        until: None,
        strike_count: 0,
    }));
    let _ = st.history.try_record(&ev);
    Ok(Json(
        json!({ "released": principal.to_string(), "level": level }),
    ))
}

// ---------------------------------------------------------------- deliveries

#[derive(Deserialize)]
struct DeliveriesQuery {
    status: Option<String>,
    cursor: Option<String>,
    limit: Option<u32>,
}

async fn list_deliveries(
    State(st): State<AdminState>,
    Query(q): Query<DeliveriesQuery>,
) -> ApiResult {
    let page = st
        .history
        .store()
        .list_deliveries(q.status.as_deref(), q.cursor.as_deref(), q.limit)
        .await?;
    Ok(Json(to_value(&page)))
}

async fn retry_delivery(State(st): State<AdminState>, Path(id): Path<String>) -> ApiResult {
    if st.history.store().retry_delivery(&id).await? {
        Ok(Json(json!({ "retried": id })))
    } else {
        Err(ApiError::NotFound)
    }
}

// ---------------------------------------------------------------- audit

async fn verify_chain(State(st): State<AdminState>) -> ApiResult {
    Ok(Json(to_value(&st.history.store().verify_chain().await?)))
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<u32>,
}

async fn access_log(State(st): State<AdminState>, Query(q): Query<LimitQuery>) -> ApiResult {
    let rows = st
        .history
        .store()
        .admin_access_log(q.limit.unwrap_or(100))
        .await?;
    Ok(Json(json!({ "items": rows })))
}

// ---------------------------------------------------------------- notify targets

fn url_policy(st: &AdminState) -> UrlPolicy {
    st.notifier
        .as_ref()
        .map(|n| n.url_policy().clone())
        .unwrap_or_default()
}

async fn list_targets(State(st): State<AdminState>) -> ApiResult {
    Ok(Json(json!({ "items": st.history.store().targets() })))
}

async fn create_target(
    State(st): State<AdminState>,
    Json(t): Json<NewTarget>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    validate_target_url(&t.url, &url_policy(&st)).map_err(ApiError::BadRequest)?;
    let row = st.history.store().create_target(&t).await?;
    Ok((StatusCode::CREATED, Json(to_value(&row))))
}

async fn update_target(
    State(st): State<AdminState>,
    Path(id): Path<String>,
    Json(p): Json<TargetPatch>,
) -> ApiResult {
    if let Some(url) = &p.url {
        validate_target_url(url, &url_policy(&st)).map_err(ApiError::BadRequest)?;
    }
    let row = st
        .history
        .store()
        .update_target(&id, &p)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(to_value(&row)))
}

async fn delete_target(
    State(st): State<AdminState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if st.history.store().delete_target(&id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

async fn test_target(State(st): State<AdminState>, Path(id): Path<String>) -> ApiResult {
    let notifier = st
        .notifier
        .as_ref()
        .ok_or(ApiError::Unavailable("notifier not running"))?;
    let t = st.history.store().target(&id).ok_or(ApiError::NotFound)?;
    let r = notifier.send_test(&t).await?;
    Ok(Json(to_value(&r)))
}

// ---------------------------------------------------------------- metrics

async fn metrics(State(st): State<AdminState>) -> ApiResult {
    let store = st.history.store();
    let deliveries: serde_json::Map<String, Value> = store
        .delivery_counts()
        .await?
        .into_iter()
        .map(|(k, n)| (k, json!(n)))
        .collect();
    let active_blocks = match &st.blocks {
        Some(b) => b.active().len(),
        None => store.active_blocks().await?.len(),
    };
    Ok(Json(json!({
        "events_total": store.event_count().await?,
        "request_log_total": store.request_log_count().await?,
        "history_queue": st.history.stats().snapshot(),
        "deliveries": deliveries,
        "active_blocks": active_blocks,
        "notify_targets": store.targets().len(),
        "circuits": st.notifier.as_ref().map(|n| to_value(&n.circuits())),
    })))
}
