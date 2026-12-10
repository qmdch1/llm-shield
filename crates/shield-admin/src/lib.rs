//! Admin API (docs/04 section 6): history queries, blocks, notify targets,
//! deliveries, chain verification, metrics (JSON or Prometheus text, see
//! [`prometheus`]) and configuration reload (`POST /admin/reload`, see
//! [`Reloader`]).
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
//!
//! Token rotation without a restart: the accepted tokens and `Host` names
//! live behind one `ArcSwap` ([`AdminAccessHandle`]) that a configuration
//! reload replaces (`admin.tokens`, `admin.allowed_hosts`). Each request
//! loads it once, when it is checked: a request already authenticated
//! finishes normally, the next request is checked against the new set (a
//! removed token gets 401 from then on). Tokens added in code rather than
//! from the configuration ([`AdminState::with_token`], e.g.
//! `SHIELD_ADMIN_TOKEN`) are kept by a reload.
#![forbid(unsafe_code)]

pub mod prometheus;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use axum::extract::{ConnectInfo, Extension, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shield_block::AutoBlock;
use shield_config::reload::{ReloadOutcome, ReloadReport, ReloadStats};
use shield_core::browser::{browser_signal, system_hostnames, HostRule};
use shield_core::datetime::{self, Rfc3339, SignedDuration, UtcDateTime};
use shield_core::{
    Action, BlockInfo, EventKind, Principal, SecurityEvent, Severity, Source, Stage,
};
use shield_history::{
    BlockOp, EventFilter, HistoryError, HistorySink, LogThrottle, NewTarget, StatsGroup,
    TargetPatch, VerifyError,
};
use shield_notify::{vet_target_url, Notifier, SystemLookup, UrlPolicy, VetError};
use subtle::ConstantTimeEq;

/// Runs configuration reloads for `POST /admin/reload` (the binary
/// implements it; SIGHUP goes through the same implementation, and
/// concurrent reloads are serialised there).
pub trait Reloader: Send + Sync + 'static {
    /// Re-reads and applies the configuration file. `trigger` names who
    /// asked (`admin:<token id>`).
    fn reload(&self, trigger: String) -> Pin<Box<dyn Future<Output = ReloadReport> + Send>>;
    /// Reload counters for `/admin/metrics`.
    fn stats(&self) -> ReloadStats;
}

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

/// Who may use the admin API: the accepted tokens (hashed; none = every
/// request is rejected, the API is never open by default) and the extra
/// accepted `Host` names (exact or `*.suffix`) besides IP literals,
/// `localhost`, single-label names and the machine's host names, e.g. a
/// DNS name of a reverse proxy in front of the admin API.
#[derive(Debug, Clone)]
struct AdminAccess {
    /// Added in code ([`AdminState::with_token`],
    /// [`AdminState::with_token_sha256`]): kept by reloads.
    fixed: Vec<AdminToken>,
    /// From the configuration (`admin.tokens`,
    /// [`AdminState::with_hashed_tokens`]): replaced by reloads.
    configured: Vec<AdminToken>,
    allowed_hosts: Vec<String>,
    /// `allowed_hosts` plus the built-in names, compiled.
    hosts: HostRule,
}

impl AdminAccess {
    fn new(
        fixed: Vec<AdminToken>,
        configured: Vec<AdminToken>,
        allowed_hosts: Vec<String>,
    ) -> Self {
        let mut hosts = HostRule::new(true);
        for h in system_hostnames().iter().chain(&allowed_hosts) {
            hosts.add(h);
        }
        Self {
            fixed,
            configured,
            allowed_hosts,
            hosts,
        }
    }

    fn tokens(&self) -> impl Iterator<Item = &AdminToken> {
        self.fixed.iter().chain(&self.configured)
    }
}

/// Swaps the admin tokens and `Host` names of a running admin API
/// (configuration reload; see the crate docs). Cheap to clone.
#[derive(Clone)]
pub struct AdminAccessHandle(Arc<ArcSwap<AdminAccess>>);

/// A checked token set and host list, ready for
/// [`AdminAccessHandle::install`].
pub struct PreparedAccess {
    configured: Vec<AdminToken>,
    allowed_hosts: Vec<String>,
}

impl PreparedAccess {
    /// No token at all would be accepted after the install (the
    /// configuration lists none and none was added in code).
    pub fn locks_out(&self, handle: &AdminAccessHandle) -> bool {
        self.configured.is_empty() && handle.0.load().fixed.is_empty()
    }
}

impl AdminAccessHandle {
    /// Checks the configured tokens as `(id, sha256_hex)` pairs (the
    /// `admin.tokens` format; ids unique) and the `admin.allowed_hosts`
    /// list, without applying anything.
    pub fn prepare<I, A, B>(
        &self,
        tokens: I,
        allowed_hosts: &[String],
    ) -> Result<PreparedAccess, String>
    where
        I: IntoIterator<Item = (A, B)>,
        A: Into<String>,
        B: AsRef<str>,
    {
        let mut configured: Vec<AdminToken> = Vec::new();
        for (id, h) in tokens {
            let t = AdminToken::from_sha256_hex(id, h.as_ref())?;
            if configured.iter().any(|x| x.id == t.id) {
                return Err(format!("duplicate admin token id {:?}", t.id));
            }
            configured.push(t);
        }
        Ok(PreparedAccess {
            configured,
            allowed_hosts: allowed_hosts.to_vec(),
        })
    }

    /// Publishes a prepared token set and host list (one atomic swap; the
    /// tokens added in code are kept). Requests checked from now on use
    /// it; a request already authenticated finishes normally.
    pub fn install(&self, p: PreparedAccess) {
        let fixed = self.0.load().fixed.clone();
        self.0.store(Arc::new(AdminAccess::new(
            fixed,
            p.configured,
            p.allowed_hosts,
        )));
    }

    /// Ids of the accepted tokens.
    pub fn token_ids(&self) -> Vec<String> {
        self.0.load().tokens().map(|t| t.id.clone()).collect()
    }

    fn update(&self, f: impl FnOnce(&mut AdminAccess)) {
        let mut a = AdminAccess::clone(&self.0.load());
        f(&mut a);
        self.0.store(Arc::new(AdminAccess::new(
            a.fixed,
            a.configured,
            a.allowed_hosts,
        )));
    }
}

/// Shared state of the admin API.
#[derive(Clone)]
pub struct AdminState {
    pub history: Arc<HistorySink>,
    pub blocks: Option<Arc<AutoBlock>>,
    pub notifier: Option<Notifier>,
    /// Accepted tokens and `Host` names (see [`AdminAccessHandle`]).
    access: AdminAccessHandle,
    /// `POST /admin/reload` (503 when `None`).
    pub reloader: Option<Arc<dyn Reloader>>,
    auth_failures: Arc<AuthThrottle>,
    metrics_cache: Arc<tokio::sync::Mutex<Option<(Instant, Value)>>>,
}

impl AdminState {
    pub fn new(history: Arc<HistorySink>) -> Self {
        Self {
            history,
            blocks: None,
            notifier: None,
            access: AdminAccessHandle(Arc::new(ArcSwap::from_pointee(AdminAccess::new(
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )))),
            reloader: None,
            auth_failures: Arc::new(AuthThrottle::new()),
            metrics_cache: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    /// The handle a configuration reload uses to swap the tokens and
    /// `Host` names (shared with every clone of this state and with the
    /// router built from it).
    pub fn access(&self) -> AdminAccessHandle {
        self.access.clone()
    }

    /// The accepted tokens (hashed).
    pub fn tokens(&self) -> Vec<AdminToken> {
        self.access.0.load().tokens().cloned().collect()
    }

    /// The extra accepted `Host` names.
    pub fn allowed_hosts(&self) -> Vec<String> {
        self.access.0.load().allowed_hosts.clone()
    }

    /// Adds accepted `Host` names (exact or `*.suffix`).
    pub fn with_allowed_hosts<I, S>(self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.access
            .update(|a| a.allowed_hosts.extend(hosts.into_iter().map(Into::into)));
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

    /// Enables `POST /admin/reload` (and the reload metrics).
    pub fn with_reloader(mut self, reloader: Arc<dyn Reloader>) -> Self {
        self.reloader = Some(reloader);
        self
    }

    /// Adds a plaintext token (stored hashed). Empty tokens are ignored.
    /// Kept by configuration reloads (e.g. `SHIELD_ADMIN_TOKEN`).
    pub fn with_token(self, admin_id: impl Into<String>, token: impl Into<String>) -> Self {
        let token = token.into();
        if !token.is_empty() {
            let t = AdminToken::from_plain(admin_id, &token);
            self.access.update(|a| a.fixed.push(t));
        }
        self
    }

    /// Adds one pre-hashed token (`sha256` = hex SHA-256 of the token).
    /// Kept by configuration reloads.
    pub fn with_token_sha256(
        self,
        admin_id: impl Into<String>,
        sha256_hex: &str,
    ) -> Result<Self, String> {
        let t = AdminToken::from_sha256_hex(admin_id, sha256_hex)?;
        self.access.update(|a| a.fixed.push(t));
        Ok(self)
    }

    /// Adds pre-hashed tokens as `(id, sha256_hex)` pairs, e.g. from the
    /// `admin.tokens: [{id, sha256}]` config section. Ids must be unique.
    /// A configuration reload replaces them ([`AdminAccessHandle`]).
    pub fn with_hashed_tokens<I, A, B>(self, tokens: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = (A, B)>,
        A: Into<String>,
        B: AsRef<str>,
    {
        let current = self.access.0.load_full();
        let mut added: Vec<AdminToken> = Vec::new();
        for (id, h) in tokens {
            let t = AdminToken::from_sha256_hex(id, h.as_ref())?;
            if current.tokens().chain(&added).any(|x| x.id == t.id) {
                return Err(format!("duplicate admin token id {:?}", t.id));
            }
            added.push(t);
        }
        self.access.update(|a| a.configured.extend(added));
        Ok(self)
    }

    /// Hashes the presented token and compares it in constant time against
    /// every accepted hash (no early exit, no length leak). One load of the
    /// current token set.
    fn authenticate(&self, header: Option<&str>) -> Option<String> {
        let presented = header?.strip_prefix("Bearer ")?.trim();
        if presented.is_empty() {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        let access = self.access.0.load();
        let mut found = None;
        for t in access.tokens() {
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
    /// 429, optionally with `Retry-After` seconds.
    TooMany(String, Option<u64>),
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

impl From<VerifyError> for ApiError {
    fn from(e: VerifyError) -> Self {
        match e {
            VerifyError::Busy => ApiError::TooMany(e.to_string(), Some(60)),
            VerifyError::RateLimited { retry_after_s } => {
                ApiError::TooMany(e.to_string(), Some(retry_after_s))
            }
            VerifyError::Failed(h) => h.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (code, msg, retry) = match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m, None),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not found".into(), None),
            ApiError::Unavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m.into(), None),
            ApiError::TooMany(m, r) => (StatusCode::TOO_MANY_REQUESTS, m, r),
            ApiError::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error".into(),
                None,
            ),
        };
        let mut resp = (code, Json(json!({ "error": msg }))).into_response();
        if let Some(r) = retry {
            if let Ok(v) = HeaderValue::from_str(&r.max(1).to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        resp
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
        .route("/admin/blocks/{target}/forgive", post(forgive_block))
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
        .route("/admin/status", get(status))
        .route("/admin/reload", post(reload))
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
    /// The accepted `Host` names (swapped by reloads).
    access: AdminAccessHandle,
    history: Arc<HistorySink>,
    start: Instant,
    /// Millis since `start` of the last audit row, `u64::MAX` before the first.
    last_logged: AtomicU64,
    suppressed: AtomicU64,
}

impl BrowserGuard {
    fn new(state: &AdminState) -> Self {
        Self {
            access: state.access.clone(),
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
        let access = self.access.0.load();
        let hosts = &access.hosts;
        if let Some(a) = uri.authority() {
            if !hosts.allows_raw(a.as_str()) {
                return Err(Rejected::host("authority", a.as_str().as_bytes()));
            }
        }
        for v in headers.get_all(header::HOST) {
            if !v.to_str().is_ok_and(|h| hosts.allows_raw(h)) {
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

// ------------------------------------------------------- failed logins

/// Failed authentications per client before it is locked out.
const AUTH_MAX_FAILURES: u32 = 10;
/// Window the failures are counted in.
const AUTH_WINDOW: Duration = Duration::from_secs(60);
/// First lockout; doubles for repeat offenders up to [`AUTH_MAX_LOCKOUT`].
const AUTH_LOCKOUT: Duration = Duration::from_secs(60);
const AUTH_MAX_LOCKOUT: Duration = Duration::from_secs(900);
/// Clients tracked at once (what happens beyond it: see [`AuthThrottle`]).
const AUTH_MAX_CLIENTS: usize = 4096;
/// IPv6 clients are tracked per /64, like the admin listener's per-IP
/// connection cap: a host normally owns a whole /64 and can use any
/// source address in it.
const AUTH_V6_PREFIX: u32 = 64;
/// At most one "table full" warning per this interval.
const AUTH_FULL_LOG_EVERY: Duration = Duration::from_secs(60);

/// The client a peer address counts as: IPv4 (and IPv4-mapped IPv6) by
/// address, except that all of 127.0.0.0/8 is one client (a local user can
/// use any loopback source address on Linux); IPv6 by its /64.
fn auth_client(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) if v4.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(
            u128::from(v6) & (u128::MAX << (128 - AUTH_V6_PREFIX)),
        )),
    }
}

/// How a client is shown in log lines (`2001:db8::/64`, `127.0.0.0/8`).
fn auth_client_label(client: Option<IpAddr>) -> String {
    match client {
        None => "unknown".into(),
        Some(IpAddr::V4(v4)) if v4.is_loopback() => "127.0.0.0/8".into(),
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => format!("{v6}/{AUTH_V6_PREFIX}"),
    }
}

#[derive(Debug)]
struct AuthEntry {
    window_start: Instant,
    failures: u32,
    blocked_until: Option<Instant>,
    lockouts: u32,
}

impl AuthEntry {
    /// When both the lockout and the failure window are over (the entry
    /// can then be evicted). Only ever moves later for a given entry.
    fn expires(&self) -> Instant {
        let window_end = self.window_start + AUTH_WINDOW;
        self.blocked_until.map_or(window_end, |u| u.max(window_end))
    }
}

/// What [`AuthThrottle::failure`] did with a failed authentication.
#[derive(Debug, PartialEq, Eq)]
enum AuthFailure {
    /// Counted; the client is not locked out (yet).
    Counted,
    /// Counted, and the client is locked out from now on for this long.
    LockedOut(Duration),
    /// Not counted: the table is full of live entries (see
    /// [`AuthThrottle`]).
    Untracked,
}

struct AuthTable {
    clients: HashMap<Option<IpAddr>, AuthEntry>,
    /// No tracked entry expires before this instant (a lower bound), so a
    /// full table is only swept when the sweep can evict something.
    next_expiry: Instant,
}

/// Throttle of failed admin authentications per client (bounded memory).
///
/// Clients are the peer address when the server provides `ConnectInfo`
/// (the admin listener always does), mapped by [`auth_client`]: IPv4 by
/// address (127/8 as one client), IPv6 by /64. Requests without
/// `ConnectInfo` (a router served some other way) are one client.
///
/// [`AUTH_MAX_FAILURES`] failures within [`AUTH_WINDOW`] lock the client
/// out for [`AUTH_LOCKOUT`], doubling for each repeat up to
/// [`AUTH_MAX_LOCKOUT`]. A lockout refuses every request of the client
/// with 429, also one with a correct token: a guess made during the
/// lockout is never confirmed. The trade-off: whoever shares the client's
/// address (another local user on 127.0.0.1, the same NAT, the same IPv6
/// /64) can lock the operator out for up to 15 minutes.
///
/// At most [`AUTH_MAX_CLIENTS`] clients are tracked. A failure from a new
/// client when the table is full first evicts the entries whose lockout
/// and failure window are both over. If every entry is still live, the new
/// client is not tracked: its failures are not counted, it is not locked
/// out, and a warning is logged (at most once a minute). There is
/// deliberately no shared bucket for such clients: whoever filled the
/// table could then lock out every client not yet tracked, the operator
/// included. The flip side: an attacker who keeps more than 4096 clients
/// (IPv4 addresses or IPv6 /64s) live gets unthrottled guesses from further
/// ones, which is why admin tokens must be long random strings (Shield
/// refuses a `SHIELD_ADMIN_TOKEN` shorter than 16 characters).
struct AuthThrottle {
    table: Mutex<AuthTable>,
    /// One audit row per interval for failed / throttled requests.
    audit: LogThrottle,
    /// One "table full" warning per interval.
    full_log: LogThrottle,
}

impl AuthThrottle {
    fn new() -> Self {
        Self {
            table: Mutex::new(AuthTable {
                clients: HashMap::new(),
                next_expiry: Instant::now(),
            }),
            audit: LogThrottle::new(Duration::from_secs(10)),
            full_log: LogThrottle::new(AUTH_FULL_LOG_EVERY),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AuthTable> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remaining lockout of the client `peer` belongs to.
    fn blocked(&self, peer: Option<IpAddr>) -> Option<Duration> {
        self.blocked_at(peer, Instant::now())
    }

    fn blocked_at(&self, peer: Option<IpAddr>, now: Instant) -> Option<Duration> {
        self.lock()
            .clients
            .get(&peer.map(auth_client))
            .and_then(|e| e.blocked_until)
            .and_then(|u| u.checked_duration_since(now))
            .filter(|d| !d.is_zero())
    }

    /// Counts a failed authentication of the client `peer` belongs to.
    fn failure(&self, peer: Option<IpAddr>) -> AuthFailure {
        self.failure_at(peer, Instant::now())
    }

    fn failure_at(&self, peer: Option<IpAddr>, now: Instant) -> AuthFailure {
        let key = peer.map(auth_client);
        let mut t = self.lock();
        let t = &mut *t;
        if !t.clients.contains_key(&key) {
            if t.clients.len() >= AUTH_MAX_CLIENTS {
                if now < t.next_expiry {
                    return AuthFailure::Untracked;
                }
                t.clients.retain(|_, e| e.expires() > now);
                t.next_expiry = t
                    .clients
                    .values()
                    .map(AuthEntry::expires)
                    .min()
                    .unwrap_or(now);
                if t.clients.len() >= AUTH_MAX_CLIENTS {
                    return AuthFailure::Untracked;
                }
            }
            t.next_expiry = t.next_expiry.min(now + AUTH_WINDOW);
        }
        let e = t.clients.entry(key).or_insert(AuthEntry {
            window_start: now,
            failures: 0,
            blocked_until: None,
            lockouts: 0,
        });
        if now.duration_since(e.window_start) >= AUTH_WINDOW {
            e.window_start = now;
            e.failures = 0;
        }
        e.failures += 1;
        if e.failures >= AUTH_MAX_FAILURES {
            let lock =
                (AUTH_LOCKOUT * 2u32.saturating_pow(e.lockouts.min(4))).min(AUTH_MAX_LOCKOUT);
            e.lockouts += 1;
            e.failures = 0;
            e.window_start = now;
            e.blocked_until = Some(now + lock);
            return AuthFailure::LockedOut(lock);
        }
        AuthFailure::Counted
    }
}

/// True for requests that change state (audited before they run).
fn is_mutating(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    !(matches!(*method, Method::GET | Method::HEAD)
        || (*method == Method::POST && path == "/admin/audit/verify"))
}

async fn auth_and_audit(State(st): State<AdminState>, mut req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_canonical());
    if let Some(wait) = st.auth_failures.blocked(peer) {
        let endpoint = format!("{} {}", req.method(), printable(req.uri().path()));
        audit_rejection(&st, endpoint, peer, 429).await;
        return ApiError::TooMany(
            "too many failed authentication attempts".into(),
            Some(wait.as_secs().max(1)),
        )
        .into_response();
    }
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(admin_id) = st.authenticate(auth) else {
        match st.auth_failures.failure(peer) {
            AuthFailure::Counted => {}
            AuthFailure::LockedOut(lock) => tracing::warn!(
                peer = ?peer,
                client = %auth_client_label(peer.map(auth_client)),
                lockout_s = lock.as_secs(),
                "admin API: too many failed authentications; client locked out"
            ),
            AuthFailure::Untracked => {
                if let Some(suppressed) = st.auth_failures.full_log.admit() {
                    tracing::warn!(
                        peer = ?peer,
                        tracked = AUTH_MAX_CLIENTS,
                        suppressed,
                        "admin API: failed-authentication table is full (every tracked client \
                         failed within the last minute or is locked out); failures from new \
                         clients are not counted and do not lock them out"
                    );
                }
            }
        }
        let endpoint = format!("{} {}", req.method(), printable(req.uri().path()));
        audit_rejection(&st, endpoint, peer, 401).await;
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
    let store = st.history.store();
    // State-changing requests are audited before they run; if the audit
    // row cannot be written the action is refused (reads still work).
    if is_mutating(req.method(), req.uri().path()) {
        if !st.history.is_persistent() {
            tracing::warn!(
                target: "shield::audit",
                admin_id = %admin_id,
                endpoint = %endpoint,
                "admin action while history is degraded (audit row kept in memory only)"
            );
        }
        if let Err(e) = store
            .log_admin_access(&admin_id, &endpoint, query.as_deref(), None)
            .await
        {
            tracing::error!(error = %e, endpoint = %endpoint, "cannot write the admin audit log; refusing a state-changing request");
            return ApiError::Unavailable(
                "admin audit log unavailable; state-changing requests are refused",
            )
            .into_response();
        }
    }
    let resp = next.run(req).await;
    if let Err(e) = store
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

/// Audit row for a failed / throttled authentication: at most one per
/// interval (with the number held back), never the presented token.
async fn audit_rejection(st: &AdminState, endpoint: String, peer: Option<IpAddr>, status: u16) {
    let Some(suppressed) = st.auth_failures.audit.admit() else {
        return;
    };
    let who = peer.map_or_else(|| "unknown".to_string(), |p| p.to_string());
    let detail = format!(
        "{} from {who}; suppressed={suppressed}",
        if status == 429 {
            "throttled"
        } else {
            "unauthorized"
        }
    );
    tracing::warn!(peer = %who, status, suppressed, "admin request rejected (authentication)");
    if let Err(e) = st
        .history
        .store()
        .log_admin_access(REJECTED_ADMIN_ID, &endpoint, Some(&detail), Some(status))
        .await
    {
        tracing::error!(error = %e, "failed to write admin access log");
    }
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
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    from: Option<UtcDateTime>,
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    to: Option<UtcDateTime>,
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

/// `POST /admin/blocks/{target}/forgive`: releases the principal's
/// blocks if any and, also without an active block, clears its strikes and
/// escalation history (the next block starts at level 1) and its
/// cumulative risk state (release hooks), e.g. after fixing a client that
/// produced false positives. Audited like a release (`forgiven` /
/// `released` audit row, `principal.released` event).
async fn forgive_block(
    State(st): State<AdminState>,
    Extension(admin): Extension<AdminId>,
    Path(target): Path<String>,
    body: Option<Json<ReleaseBody>>,
) -> ApiResult {
    let note = check_note(body.and_then(|b| b.0.note))?;
    let blocks = st
        .blocks
        .as_ref()
        .ok_or(ApiError::Unavailable("auto-block is not running"))?;
    let principal: Principal = target.parse().map_err(ApiError::BadRequest)?;
    let f = blocks.forgive(&principal, &admin.0, note);
    let ev = SecurityEvent::new(
        EventKind::PrincipalReleased,
        Source::from_peer(principal_ip(&f.target)),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(Severity::Info)
    .with_reason(if f.released_level.is_some() {
        "released and forgiven by admin"
    } else {
        "forgiven by admin"
    })
    .with_block(Some(BlockInfo {
        target: f.target.clone(),
        level: f.released_level.unwrap_or(0),
        until: None,
        strike_count: 0,
    }));
    let _ = st.history.try_record(&ev);
    Ok(Json(json!({
        "forgiven": f.target.to_string(),
        "released_level": f.released_level,
        "reset": f.reset,
    })))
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
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    until: Option<UtcDateTime>,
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
        (Some(s), None) => Some(datetime::saturating_add(
            now,
            SignedDuration::seconds(s as i64),
        )),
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
            "until": info.until.map(Rfc3339),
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

/// `GET /admin/audit/verify`: full walk of every chain (one at a time,
/// rate limited: 429 with `Retry-After`).
async fn verify_chain(State(st): State<AdminState>) -> ApiResult {
    Ok(Json(to_value(&st.history.verify_full(None).await?)))
}

/// `POST /admin/audit/verify` with a checkpoint kept outside the DB (from
/// the webhook receiver or the `shield::audit` log) as the body: verifies
/// that the chains still contain that signed head.
async fn verify_chain_against(
    State(st): State<AdminState>,
    Json(cp): Json<shield_history::Checkpoint>,
) -> ApiResult {
    Ok(Json(to_value(&st.history.verify_full(Some(&cp)).await?)))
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

/// How long the expensive `/admin/metrics` counts are reused.
const METRICS_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize)]
struct MetricsQuery {
    format: Option<String>,
}

/// `GET /admin/metrics`: JSON (default) or the Prometheus text format
/// (`?format=prometheus`, or an `Accept` header that prefers `text/plain`
/// / `application/openmetrics-text`; see [`prometheus`]).
async fn metrics(
    State(st): State<AdminState>,
    Query(q): Query<MetricsQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    let text =
        prometheus::wants_prometheus(q.format.as_deref(), accept).map_err(ApiError::BadRequest)?;
    let doc = metrics_doc(&st).await?;
    if !text {
        return Ok(Json(doc).into_response());
    }
    Ok((
        [
            (header::CONTENT_TYPE, prometheus::CONTENT_TYPE),
            (header::VARY, "Accept"),
        ],
        prometheus::render(&doc),
    )
        .into_response())
}

/// The `/admin/metrics` document (both formats render it).
async fn metrics_doc(st: &AdminState) -> Result<Value, ApiError> {
    let store = st.history.store();
    // COUNT(*) over whole tables is cached (single flight); the event
    // total comes from the chain bounds.
    let counted = {
        let mut g = st.metrics_cache.lock().await;
        match g.as_ref() {
            Some((at, v)) if at.elapsed() < METRICS_TTL => v.clone(),
            _ => {
                let deliveries: serde_json::Map<String, Value> = store
                    .delivery_counts()
                    .await?
                    .into_iter()
                    .map(|(k, n)| (k, json!(n)))
                    .collect();
                let v = json!({
                    "request_log_total": store.request_log_count().await?,
                    "deliveries": deliveries,
                });
                *g = Some((Instant::now(), v.clone()));
                v
            }
        }
    };
    let active_blocks = match &st.blocks {
        Some(b) => b.active().len(),
        None => store.active_blocks().await?.len(),
    };
    let status = st.history.status();
    Ok(json!({
        "events_total": store.event_count_fast().await?,
        "request_log_total": counted["request_log_total"],
        "history_queue": st.history.stats().snapshot(),
        "history_mode": status.mode,
        "degraded": !status.degraded.is_empty() || !status.ok,
        "deliveries": counted["deliveries"],
        "active_blocks": active_blocks,
        "notify_targets": store.targets().len(),
        "circuits": st.notifier.as_ref().map(|n| to_value(&n.circuits())),
        "notify": st.notifier.as_ref().map(|n| to_value(&n.stats())),
        "config_reload": st.reloader.as_ref().map(|r| to_value(&r.stats())),
    }))
}

// ---------------------------------------------------------------- reload

/// `POST /admin/reload`: re-reads the configuration file and applies the
/// reloadable keys (200 with the report), or keeps the running
/// configuration and explains why (422 with the report). Concurrent
/// reloads (also SIGHUP) run one after the other.
async fn reload(State(st): State<AdminState>, Extension(admin): Extension<AdminId>) -> Response {
    let Some(r) = st.reloader.clone() else {
        return ApiError::Unavailable("configuration reload is not available").into_response();
    };
    let report = r.reload(format!("admin:{}", admin.0)).await;
    let code = match report.outcome {
        ReloadOutcome::Applied => StatusCode::OK,
        ReloadOutcome::Rejected => StatusCode::UNPROCESSABLE_ENTITY,
    };
    (code, Json(report)).into_response()
}

/// `GET /admin/status`: degraded components, supervised tasks, history
/// mode and integrity, notify worker state. `ok` is false when anything
/// is degraded.
async fn status(State(st): State<AdminState>) -> ApiResult {
    let history = st.history.status();
    let disabled: Vec<Value> = st
        .history
        .store()
        .targets()
        .into_iter()
        .filter_map(|t| {
            t.disabled_reason
                .map(|r| json!({ "target_id": t.id, "reason": r }))
        })
        .collect();
    let notify = st.notifier.as_ref().map(|n| {
        json!({
            "stats": n.stats(),
            "circuits": n.circuits(),
            "disabled_targets": disabled,
        })
    });
    Ok(Json(json!({
        "ok": history.ok,
        "history": history,
        "notify": notify,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(i: usize) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i as u32)))
    }

    /// Fills the table with `AUTH_MAX_CLIENTS` clients, one failure each
    /// at `at` (10.0.0.0, 10.0.0.1, ...).
    fn fill(t: &AuthThrottle, at: Instant) {
        for i in 0..AUTH_MAX_CLIENTS {
            assert_eq!(t.failure_at(v4(i), at), AuthFailure::Counted);
        }
        assert_eq!(t.lock().clients.len(), AUTH_MAX_CLIENTS);
    }

    /// Fails for `peer` until it is locked out (at most
    /// `AUTH_MAX_FAILURES` times); the lockout.
    fn lock_out(t: &AuthThrottle, peer: Option<IpAddr>, at: Instant) -> Duration {
        for _ in 0..AUTH_MAX_FAILURES {
            match t.failure_at(peer, at) {
                AuthFailure::Counted => {}
                AuthFailure::LockedOut(d) => return d,
                AuthFailure::Untracked => panic!("{peer:?} is not tracked"),
            }
        }
        panic!("{peer:?} was not locked out")
    }

    #[test]
    fn clients_are_ipv4_addresses_and_ipv6_64s() {
        let c = |s: &str| auth_client(s.parse().unwrap()).to_string();
        assert_eq!(c("192.0.2.10"), "192.0.2.10");
        assert_eq!(c("::ffff:192.0.2.10"), "192.0.2.10");
        assert_eq!(c("127.3.4.5"), "127.0.0.1");
        assert_eq!(c("::ffff:127.0.0.9"), "127.0.0.1");
        assert_eq!(c("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
        assert_eq!(c("2001:db8:1:2::"), "2001:db8:1:2::");
        assert_eq!(c("::1"), "::");
        assert_eq!(c("fe80::1"), "fe80::");
        assert_eq!(
            auth_client_label(Some(auth_client("2001:db8::7".parse().unwrap()))),
            "2001:db8::/64"
        );
        assert_eq!(
            auth_client_label(Some(auth_client("127.0.0.2".parse().unwrap()))),
            "127.0.0.0/8"
        );
        assert_eq!(auth_client_label(None), "unknown");
    }

    #[test]
    fn lockout_escalates_and_ends() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        let peer = "2001:db8::1".parse().ok();
        assert_eq!(lock_out(&t, peer, t0), AUTH_LOCKOUT);
        assert_eq!(
            t.blocked_at("2001:db8::2".parse().ok(), t0),
            Some(AUTH_LOCKOUT)
        );
        assert_eq!(t.blocked_at(peer, t0 + AUTH_LOCKOUT), None);
        // A repeat offender is locked out twice as long.
        assert_eq!(lock_out(&t, peer, t0 + AUTH_LOCKOUT), AUTH_LOCKOUT * 2);
        // Requests without ConnectInfo are one client of their own.
        assert_eq!(t.blocked_at(None, t0), None);
        assert_eq!(lock_out(&t, None, t0), AUTH_LOCKOUT);
        assert!(t.blocked_at(None, t0).is_some());
    }

    #[test]
    fn full_table_evicts_expired_entries() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        fill(&t, t0);
        // One of them is locked out half-way through the window (so the
        // lockout lasts past the window).
        let locked = v4(7);
        lock_out(&t, locked, t0 + AUTH_WINDOW / 2);
        let new = "192.0.2.1".parse().ok();
        // Within the window every entry is live: the new client is not
        // tracked.
        assert_eq!(
            t.failure_at(new, t0 + AUTH_WINDOW / 2),
            AuthFailure::Untracked
        );
        // Once the window is over, expired entries are evicted and the new
        // client is counted (and can be locked out); the locked-out entry
        // is kept.
        let later = t0 + AUTH_WINDOW;
        assert_eq!(lock_out(&t, new, later), AUTH_LOCKOUT);
        assert!(t.blocked_at(new, later).is_some());
        assert!(t.blocked_at(locked, later).is_some());
        let g = t.lock();
        assert_eq!(g.clients.len(), 2, "only the two live entries are kept");
        assert!(!g.clients.contains_key(&None), "no shared bucket");
    }

    #[test]
    fn full_table_of_live_entries_does_not_lock_out_a_new_client() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        fill(&t, t0);
        for i in 0..3 * AUTH_MAX_FAILURES {
            let at = t0 + Duration::from_millis(u64::from(i));
            // New clients (also a new /64 per attempt) are not counted...
            assert_eq!(
                t.failure_at("192.0.2.1".parse().ok(), at),
                AuthFailure::Untracked
            );
            let v6 = format!("2001:db8:{i:x}::1");
            assert_eq!(t.failure_at(v6.parse().ok(), at), AuthFailure::Untracked);
            // ... and never locked out, nor is any other new client.
            assert_eq!(t.blocked_at("192.0.2.1".parse().ok(), at), None);
            assert_eq!(t.blocked_at("198.51.100.1".parse().ok(), at), None);
            assert_eq!(t.blocked_at(None, at), None);
        }
        // Tracked clients are still counted and locked out.
        assert_eq!(lock_out(&t, v4(1), t0), AUTH_LOCKOUT);
        let g = t.lock();
        assert_eq!(g.clients.len(), AUTH_MAX_CLIENTS);
        assert!(!g.clients.contains_key(&None), "no shared bucket");
    }

    #[test]
    fn a_full_table_is_swept_only_when_an_entry_can_expire() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        let s = Duration::from_secs;
        t.failure_at(v4(0), t0);
        for i in 1..AUTH_MAX_CLIENTS {
            t.failure_at(v4(i), t0 + s(30));
        }
        let new = "192.0.2.1".parse().ok();
        // The first sweep finds nothing to evict and remembers the
        // earliest expiry.
        assert_eq!(t.failure_at(new, t0 + s(30)), AuthFailure::Untracked);
        assert_eq!(t.lock().next_expiry, t0 + AUTH_WINDOW);
        // The entry that expires first is locked out: its expiry moves
        // later, the bound stays (it is only a lower bound).
        assert_eq!(lock_out(&t, v4(0), t0 + s(10)), AUTH_LOCKOUT);
        assert_eq!(t.failure_at(new, t0 + s(59)), AuthFailure::Untracked);
        assert_eq!(t.lock().next_expiry, t0 + AUTH_WINDOW);
        // At the bound the sweep runs, evicts nothing and moves the bound.
        assert_eq!(t.failure_at(new, t0 + s(60)), AuthFailure::Untracked);
        assert_eq!(t.lock().next_expiry, t0 + s(10) + AUTH_LOCKOUT);
        // Once the lockout is over that entry is evicted.
        assert_eq!(t.failure_at(new, t0 + s(70)), AuthFailure::Counted);
        let g = t.lock();
        assert!(!g.clients.contains_key(&v4(0)));
        assert!(g.clients.contains_key(&new.map(auth_client)));
        assert_eq!(g.clients.len(), AUTH_MAX_CLIENTS);
    }
}
