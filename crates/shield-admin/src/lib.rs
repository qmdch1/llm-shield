//! Admin API (docs/04 section 6): history queries, blocks, notify targets,
//! deliveries, chain verification and basic metrics.
//!
//! Entry point: [`router`], mounted by the binary on the separate admin
//! listener (`listen.admin`). Every request needs `Authorization: Bearer
//! <token>` and is written to `admin_access_log`.
//!
//! Browser protection (D106), checked before the token and for every
//! request: the API has no browser UI, so a request with a browser signal
//! (`Origin`, `Sec-Fetch-*`, a `Mozilla/` user agent, `Referer`, `Cookie`,
//! ... see [`shield_core::browser`]) gets 403, and so does a request whose
//! `Host` / `:authority` is not an IP literal, `localhost` /
//! `*.localhost`, a single-label name, the machine's host name or an
//! [`AdminState::with_allowed_hosts`] entry (DNS rebinding). No CORS header
//! is ever sent; preflights (`OPTIONS` with `Origin`) get 403.
//!
//! Every response (including 401/403/404) carries `Cache-Control: no-store`,
//! `X-Content-Type-Options: nosniff` and a non-HTML `Content-Type` (D105).
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shield_block::AutoBlock;
use shield_core::browser::{browser_signal, system_hostnames, HostRule};
use shield_core::{
    Action, BlockInfo, EventKind, Principal, SecurityEvent, Severity, Source, Stage,
};
use shield_history::{
    BlockOp, EventFilter, HistoryError, HistorySink, NewTarget, StatsGroup, TargetPatch,
};
use shield_notify::{vet_target_url, Notifier, SystemLookup, UrlPolicy, VetError};
use subtle::ConstantTimeEq;

/// One accepted admin token, stored only as its SHA-256.
#[derive(Clone)]
pub struct AdminToken {
    pub id: String,
    sha256: [u8; 32],
}

impl std::fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminToken")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl AdminToken {
    /// From a plaintext token (hashed immediately; the plaintext is not kept).
    pub fn from_plain(id: impl Into<String>, token: &str) -> Self {
        Self {
            id: id.into(),
            sha256: Sha256::digest(token.as_bytes()).into(),
        }
    }

    /// From a pre-hashed token: 64 hex chars of SHA-256(token)
    /// (the `admin.tokens[].sha256` config format).
    pub fn from_sha256_hex(id: impl Into<String>, sha256_hex: &str) -> Result<Self, String> {
        let id = id.into();
        let bytes = hex::decode(sha256_hex.trim())
            .map_err(|_| format!("admin token {id:?}: sha256 must be hex"))?;
        let sha256: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("admin token {id:?}: sha256 must be 32 bytes (64 hex chars)"))?;
        if id.is_empty() {
            return Err("admin token id must not be empty".into());
        }
        Ok(Self { id, sha256 })
    }
}

/// Shared state of the admin API.
#[derive(Clone)]
pub struct AdminState {
    pub history: Arc<HistorySink>,
    pub blocks: Option<Arc<AutoBlock>>,
    pub notifier: Option<Notifier>,
    /// Accepted tokens (hashed). Empty = every request is rejected (the API
    /// is never open by default).
    pub tokens: Vec<AdminToken>,
    /// Extra accepted `Host` names (exact or `*.suffix`) besides IP
    /// literals, `localhost`, single-label names and the machine's host
    /// names, e.g. a DNS name of a reverse proxy in front of the admin API.
    pub allowed_hosts: Vec<String>,
}

impl AdminState {
    pub fn new(history: Arc<HistorySink>) -> Self {
        Self {
            history,
            blocks: None,
            notifier: None,
            tokens: Vec::new(),
            allowed_hosts: Vec::new(),
        }
    }

    /// Adds accepted `Host` names (exact or `*.suffix`).
    pub fn with_allowed_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_hosts.extend(hosts.into_iter().map(Into::into));
        self
    }

    pub fn with_blocks(mut self, blocks: Arc<AutoBlock>) -> Self {
        self.blocks = Some(blocks);
        self
    }

    pub fn with_notifier(mut self, notifier: Notifier) -> Self {
        self.notifier = Some(notifier);
        self
    }

    /// Adds a plaintext token (stored hashed). Empty tokens are ignored.
    pub fn with_token(mut self, admin_id: impl Into<String>, token: impl Into<String>) -> Self {
        let token = token.into();
        if !token.is_empty() {
            self.tokens.push(AdminToken::from_plain(admin_id, &token));
        }
        self
    }

    /// Adds one pre-hashed token (`sha256` = hex SHA-256 of the token).
    pub fn with_token_sha256(
        mut self,
        admin_id: impl Into<String>,
        sha256_hex: &str,
    ) -> Result<Self, String> {
        self.tokens
            .push(AdminToken::from_sha256_hex(admin_id, sha256_hex)?);
        Ok(self)
    }

    /// Adds pre-hashed tokens as `(id, sha256_hex)` pairs, e.g. from the
    /// `admin.tokens: [{id, sha256}]` config section. Ids must be unique.
    pub fn with_hashed_tokens<I, A, B>(mut self, tokens: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = (A, B)>,
        A: Into<String>,
        B: AsRef<str>,
    {
        for (id, h) in tokens {
            let t = AdminToken::from_sha256_hex(id, h.as_ref())?;
            if self.tokens.iter().any(|x| x.id == t.id) {
                return Err(format!("duplicate admin token id {:?}", t.id));
            }
            self.tokens.push(t);
        }
        Ok(self)
    }

    /// Hashes the presented token and compares it in constant time against
    /// every configured hash (no early exit, no length leak).
    fn authenticate(&self, header: Option<&str>) -> Option<String> {
        let presented = header?.strip_prefix("Bearer ")?.trim();
        if presented.is_empty() {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        let mut found = None;
        for t in &self.tokens {
            if bool::from(t.sha256.ct_eq(&digest)) {
                found = Some(t.id.clone());
            }
        }
        found
    }
}

/// Authenticated admin id, put into request extensions by the auth layer.
#[derive(Debug, Clone)]
pub struct AdminId(pub String);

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
    let guard = Arc::new(BrowserGuard::new(&state));
    Router::new()
        .route("/admin/events", get(list_events))
        .route("/admin/events/{id}", get(get_event))
        .route("/admin/stats", get(stats))
        .route("/admin/stats/top-attackers", get(top_attackers))
        .route("/admin/blocks", get(list_blocks).post(create_block))
        .route("/admin/blocks/{target}", delete(revoke_block))
        .route("/admin/blocks/history", get(block_history))
        .route("/admin/blocks/{target}/release", post(release_block))
        .route("/admin/deliveries", get(list_deliveries))
        .route("/admin/deliveries/{id}/retry", post(retry_delivery))
        .route(
            "/admin/audit/verify",
            get(verify_chain).post(verify_chain_against),
        )
        .route("/admin/audit/checkpoint", post(create_checkpoint))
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
        // Outermost: runs before the token check.
        .layer(middleware::from_fn_with_state(guard, browser_guard))
        .with_state(state)
        // Very outermost, also for unrouted paths and 401/403/404.
        .layer(middleware::from_fn(harden_headers))
}

/// D105: no caching of admin responses, no MIME sniffing, and a
/// `Content-Type` that a browser cannot render as HTML.
async fn harden_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let safe = h
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            v.starts_with("application/json") || v.starts_with("text/plain")
        })
        .unwrap_or(false);
    if !safe {
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    resp
}

// ------------------------------------------------------- browser guard

/// Minimum seconds between two audit rows for rejected requests.
const REJECT_LOG_INTERVAL_MS: u64 = 60_000;
const MAX_EVIDENCE: usize = 120;

/// Why a request was turned away before authentication.
enum Rejected {
    /// Carries this browser signal header.
    Browser(&'static str),
    /// `what` (`host` / `authority`) is not an accepted name.
    Host { what: &'static str, value: String },
}

impl Rejected {
    fn reason(&self) -> &'static str {
        match self {
            Rejected::Browser(_) => "browser_request",
            Rejected::Host { .. } => "host_not_allowed",
        }
    }

    /// Short printable evidence (never a token: `Authorization` is not read).
    fn evidence(&self) -> String {
        match self {
            Rejected::Browser(signal) => format!("browser signal: {signal}"),
            Rejected::Host { what, value } => format!("{what}={value}"),
        }
    }
}

struct BrowserGuard {
    hosts: HostRule,
    history: Arc<HistorySink>,
    start: Instant,
    /// Millis since `start` of the last audit row, `u64::MAX` before the first.
    last_logged: AtomicU64,
    suppressed: AtomicU64,
}

impl BrowserGuard {
    fn new(state: &AdminState) -> Self {
        let mut hosts = HostRule::new(true);
        for h in system_hostnames().iter().chain(&state.allowed_hosts) {
            hosts.add(h);
        }
        Self {
            hosts,
            history: state.history.clone(),
            start: Instant::now(),
            last_logged: AtomicU64::new(u64::MAX),
            suppressed: AtomicU64::new(0),
        }
    }

    /// No browser signal, and every `Host` / authority acceptable.
    /// Allocation-free for requests that pass with an IP-literal Host.
    fn check(&self, uri: &Uri, headers: &HeaderMap) -> Result<(), Rejected> {
        if let Some(signal) =
            browser_signal(headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())))
        {
            return Err(Rejected::Browser(signal));
        }
        if let Some(a) = uri.authority() {
            if !self.hosts.allows_raw(a.as_str()) {
                return Err(Rejected::host("authority", a.as_str().as_bytes()));
            }
        }
        for v in headers.get_all(header::HOST) {
            if !v.to_str().is_ok_and(|h| self.hosts.allows_raw(h)) {
                return Err(Rejected::host("host", v.as_bytes()));
            }
        }
        Ok(())
    }

    /// `Some(n)` when an audit row may be written now (`n` rejections were
    /// suppressed since the last one). Unauthenticated callers must not be
    /// able to grow the hash chain without bound.
    fn admit_log(&self) -> Option<u64> {
        let now = self.start.elapsed().as_millis() as u64;
        loop {
            let last = self.last_logged.load(Ordering::Relaxed);
            if last != u64::MAX && now.saturating_sub(last) < REJECT_LOG_INTERVAL_MS {
                self.suppressed.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            if self
                .last_logged
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Some(self.suppressed.swap(0, Ordering::Relaxed));
            }
        }
    }

    async fn record(&self, endpoint: &str, why: &Rejected) {
        let Some(suppressed) = self.admit_log() else {
            return;
        };
        let evidence = why.evidence();
        tracing::warn!(
            reason = why.reason(),
            evidence = %evidence,
            suppressed,
            "admin request rejected before authentication (browser protection)"
        );
        let detail = format!(
            "rejected {}: {evidence}; suppressed={suppressed}",
            why.reason()
        );
        if let Err(e) = self
            .history
            .store()
            .log_admin_access(REJECTED_ADMIN_ID, endpoint, Some(&detail), Some(403))
            .await
        {
            tracing::error!(error = %e, "failed to write admin access log");
        }
    }
}

/// `admin_id` of access-log rows of requests rejected before the token check.
const REJECTED_ADMIN_ID: &str = "-";

impl Rejected {
    fn host(what: &'static str, value: &[u8]) -> Self {
        Rejected::Host {
            what,
            value: printable(&String::from_utf8_lossy(value)),
        }
    }
}

/// ASCII-graphic characters only, at most [`MAX_EVIDENCE`] of them.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .take(MAX_EVIDENCE)
        .collect()
}

async fn browser_guard(State(g): State<Arc<BrowserGuard>>, req: Request, next: Next) -> Response {
    match g.check(req.uri(), req.headers()) {
        Ok(()) => next.run(req).await,
        Err(why) => {
            let endpoint = format!("{} {}", req.method(), printable(req.uri().path()));
            g.record(&endpoint, &why).await;
            // No CORS headers, ever: a browser can neither preflight nor
            // read this.
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "forbidden", "reason": why.reason()})),
            )
                .into_response()
        }
    }
}

async fn auth_and_audit(State(st): State<AdminState>, mut req: Request, next: Next) -> Response {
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
    req.extensions_mut().insert(AdminId(admin_id.clone()));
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
        Some(b) => to_value(&b.active_entries()),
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

/// Max length of a free-text reason / note.
const MAX_NOTE: usize = 500;
/// Longest manual block with an explicit duration (10 years).
const MAX_BLOCK_SECS: u64 = 10 * 365 * 24 * 3600;

fn check_note(note: Option<String>) -> Result<Option<String>, ApiError> {
    match note {
        Some(n) if n.chars().count() > MAX_NOTE => Err(ApiError::BadRequest(format!(
            "reason/note longer than {MAX_NOTE} characters"
        ))),
        other => Ok(other.filter(|n| !n.trim().is_empty())),
    }
}

fn principal_ip(p: &Principal) -> IpAddr {
    match p {
        Principal::Ip(ip) => *ip,
        _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    }
}

async fn release_block(
    State(st): State<AdminState>,
    Extension(admin): Extension<AdminId>,
    Path(target): Path<String>,
    body: Option<Json<ReleaseBody>>,
) -> ApiResult {
    let note = check_note(body.and_then(|b| b.0.note))?;
    do_release(&st, &admin.0, &target, note).await
}

/// `DELETE /admin/blocks/{target}`: revoke a block (same as release).
async fn revoke_block(
    State(st): State<AdminState>,
    Extension(admin): Extension<AdminId>,
    Path(target): Path<String>,
    body: Option<Json<ReleaseBody>>,
) -> ApiResult {
    let note = check_note(body.and_then(|b| b.0.note))?;
    do_release(&st, &admin.0, &target, note).await
}

async fn do_release(st: &AdminState, actor: &str, target: &str, note: Option<String>) -> ApiResult {
    let principal: Principal = target.parse().map_err(ApiError::BadRequest)?;
    let (principal, level) = match &st.blocks {
        Some(b) => {
            let r = b
                .release(&principal, actor, note)
                .ok_or(ApiError::NotFound)?;
            (r.target, r.level)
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
                actor: actor.to_string(),
                note,
                at: st.history.store().now(),
            })?;
            (principal, row.level.clamp(1, 255) as u8)
        }
    };
    let ev = SecurityEvent::new(
        EventKind::PrincipalReleased,
        Source::from_peer(principal_ip(&principal)),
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

/// Body of `POST /admin/blocks`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBlock {
    /// `key:<id>`, `user:<id>` or `ip:<addr>`.
    target: String,
    /// Block duration in seconds; omit (and omit `until`) for an indefinite
    /// block that needs an explicit release (key/user revocation).
    duration_secs: Option<u64>,
    /// Absolute expiry (RFC 3339), alternative to `duration_secs`.
    until: Option<DateTime<Utc>>,
    reason: Option<String>,
}

/// `POST /admin/blocks`: manual block of a key, user or IP.
async fn create_block(
    State(st): State<AdminState>,
    Extension(admin): Extension<AdminId>,
    Json(b): Json<CreateBlock>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let blocks = st
        .blocks
        .as_ref()
        .ok_or(ApiError::Unavailable("auto-block is not running"))?;
    let principal: Principal = b.target.parse().map_err(ApiError::BadRequest)?;
    let reason = check_note(b.reason)?;
    let now = st.history.store().now();
    let until = match (b.duration_secs, b.until) {
        (Some(_), Some(_)) => {
            return Err(ApiError::BadRequest(
                "give either duration_secs or until, not both".into(),
            ))
        }
        (Some(0), None) => return Err(ApiError::BadRequest("duration_secs must be > 0".into())),
        (Some(s), None) if s > MAX_BLOCK_SECS => {
            return Err(ApiError::BadRequest(format!(
                "duration_secs must be <= {MAX_BLOCK_SECS} (omit it for an indefinite block)"
            )))
        }
        (Some(s), None) => Some(now + chrono::Duration::seconds(s as i64)),
        (None, Some(u)) if u <= now => {
            return Err(ApiError::BadRequest("until must be in the future".into()))
        }
        (None, Some(u)) => Some(u),
        (None, None) => None,
    };
    let info = blocks.block_manual(principal, until, &admin.0, reason.clone());
    let action = match info.until {
        Some(until) => Action::Quarantine {
            target: info.target.clone(),
            level: info.level,
            until,
        },
        None => Action::Block {
            reason: "blocked by admin".into(),
        },
    };
    let ev = SecurityEvent::new(
        EventKind::PrincipalQuarantined,
        Source::from_peer(principal_ip(&info.target)),
        Stage::Transport,
        action,
    )
    .with_severity(Severity::Medium)
    .with_reason(reason.as_deref().unwrap_or("blocked by admin"))
    .with_block(Some(info.clone()));
    let _ = st.history.try_record(&ev);
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "target": info.target.to_string(),
            "level": info.level,
            "until": info.until,
            "actor": admin.0,
            "reason": reason,
        })),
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

/// `POST /admin/audit/verify` with a checkpoint kept outside the DB (from
/// the webhook receiver or the `shield::audit` log) as the body: verifies
/// that the chains still contain that signed head.
async fn verify_chain_against(
    State(st): State<AdminState>,
    Json(cp): Json<shield_history::Checkpoint>,
) -> ApiResult {
    Ok(Json(to_value(
        &st.history.store().verify_chain_against(Some(&cp)).await?,
    )))
}

/// `POST /admin/audit/checkpoint`: emit a signed checkpoint now.
async fn create_checkpoint(State(st): State<AdminState>) -> ApiResult {
    Ok(Json(to_value(&st.history.checkpoint().await?)))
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

/// Full SSRF vetting (static checks + DNS resolution) of a target URL. A
/// host that does not resolve yet is accepted: the send-time resolver
/// vets whatever it resolves to later and pins that address.
async fn vet_url(st: &AdminState, url: &str) -> Result<(), ApiError> {
    let r = match &st.notifier {
        Some(n) => n.vet_url(url).await,
        None => vet_target_url(url, &url_policy(st), &SystemLookup).await,
    };
    match r {
        Ok(()) => Ok(()),
        Err(VetError::Unresolved(e)) => {
            tracing::warn!(url, error = %e, "notify target does not resolve yet");
            Ok(())
        }
        Err(VetError::Rejected(e)) => Err(ApiError::BadRequest(e)),
    }
}

async fn create_target(
    State(st): State<AdminState>,
    Json(t): Json<NewTarget>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    vet_url(&st, &t.url).await?;
    let row = st.history.store().create_target(&t).await?;
    Ok((StatusCode::CREATED, Json(to_value(&row))))
}

async fn update_target(
    State(st): State<AdminState>,
    Path(id): Path<String>,
    Json(p): Json<TargetPatch>,
) -> ApiResult {
    if let Some(url) = &p.url {
        vet_url(&st, url).await?;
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
