//! The request entry point. Check order:
//!
//! 0. `GET /healthz` liveness (no auth, no upstream, no event; only the
//!    listener's connection limits apply; an upgrade request gets 400)
//! 1. request id, source (peer / trusted XFF)
//! 2. ip_deny / ip_allow, block list (IP; every request, a credential
//!    only continues to be proven), per-IP rate limit (`per_ip_rpm` for
//!    requests without credentials; requests that present credentials
//!    only meet the `per_ip_authenticated_rpm` ceiling here and are
//!    charged to `per_ip_rpm` if authentication fails), mTLS identity
//!    allowlist. Nothing before the rate limit emits more than one event
//!    per address and rule per minute (OPS-1).
//!    Protocol upgrade requests (`Upgrade:`, incl. `h2c`, or
//!    `Connection: upgrade`) get 400, an aggregated event and (HTTP/1) a
//!    closed connection (D107; after the per-IP rate limit). HTTP/2 never
//!    gets here: connection-specific headers make the stream malformed.
//!    `CONNECT` and `TRACE` get 405 with `Allow`, an aggregated event
//!    (`protocol_connect` / `method_not_allowed`) and (HTTP/1) a closed
//!    connection. Like refused upgrades they are not block-list strikes: a
//!    client with `HTTPS_PROXY` pointed at the API port by mistake must not
//!    lock itself out, and a refused tunnel gains an attacker nothing.
//!    Browser origin control + DNS-rebinding Host check (D106, after the
//!    per-IP rate limit; `/healthz` gets the Host check only); CORS
//!    preflights from allowlisted origins are answered here. App origins
//!    (`null`, `file://`, `app://`...) with credentials are decided after
//!    authentication (a valid key or JWT passes).
//! 3. per-client in-flight cap (credentialed requests counted apart,
//!    against `max_inflight_per_client_authenticated`)
//! 4. path/method allowlist (probe events)
//! 5. API key / JWT auth
//! 6. block list (key/user)
//! 7. per-user (key + user) and per-key rate limits; JWT users each get
//!    a bucket at the policy key's rate (optional `jwt_org_rpm` ceiling)
//! 8. body limits, strict JSON, validation, global concurrency (after the
//!    body), RBAC
//! 9. cumulative principal risk (D45), tool hygiene + inbound detectors,
//!    oracle-probing check (D75) -> policy. A fail-closed block caused by
//!    detector failures alone is 503 `inspection_unavailable` with
//!    `Retry-After` (413 `inspection_budget_exceeded` for the byte
//!    allowance), never a block-list violation.
//! 10. token quota reservation
//! 11. forward upstream (cache salt, decoy tool, response inspection)
//!
//! Every response gets `Cache-Control: no-store` and `Vary` (D105).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use serde_json::Value;
use shield_core::{
    severity_for, Action, ActiveRequest, ActiveRequestGuard, BlockInfo, Category, EventKind,
    Finding, InspectCtx, Method as DetMethod, SecurityEvent, Severity, Source, Stage, Violation,
};
use uuid::Uuid;

use crate::auth::AuthOutcome;
use crate::client_ip::{in_nets, resolve_source};
use crate::error::ApiError;
use crate::origin::{BrowserGuard, Rejection};

use crate::pipeline::{inbound_text_only, run_inbound};
use crate::quota::{Reservation, StreamMeter};
use crate::ratelimit::CounterGuard;
use crate::request::{prepare_with, Endpoint, Limits};
use crate::response::inspect_json_response;
use crate::sse::StreamInspector;
use crate::state::AppState;
use shield_config::InboundAction;

/// Upstream non-streaming responses larger than this are rejected.
const MAX_UPSTREAM_BODY: usize = 32 * 1024 * 1024;
const DETECTOR: &str = "shield.proxy";
/// Liveness endpoint path (also used by `shield health`).
pub const HEALTH_PATH: &str = "/healthz";

/// Listener-level rules (no request): global connection cap reached,
/// per-IP connection cap reached (D4), HTTP/2 stream flood (D7).
pub(crate) const RULE_MAX_CONNECTIONS: &str = "max_connections";
pub(crate) const RULE_MAX_CONNECTIONS_PER_IP: &str = "max_connections_per_ip";
pub(crate) const RULE_H2_STREAM_FLOOD: &str = "h2_stream_flood";
/// Request body below `inbound.http.min_body_rate_bps` (slow POST, D5).
pub(crate) const RULE_SLOW_BODY: &str = "body_rate_too_low";
/// Protocol upgrade request refused (D107).
pub(crate) const RULE_UPGRADE: &str = "protocol_upgrade";
/// `CONNECT` (tunnel / open-proxy attempt) refused.
pub(crate) const RULE_CONNECT: &str = "protocol_connect";
/// Wrong method for a served path; also `TRACE` (refused for every path).
pub(crate) const RULE_METHOD_NOT_ALLOWED: &str = "method_not_allowed";

/// Transport rejections that unauthenticated or flooding clients can
/// trigger once per request or connection (404, probes, 401, 405, 429, IP
/// deny, connection caps, slow bodies). Their events are aggregated per
/// client address and rule (OPS-1).
const AGGREGATED_RULES: &[&str] = &[
    "ip_denied",
    "rate_limit_ip",
    "rate_limit_key",
    "rate_limit_user",
    "inflight_per_client",
    "path_not_allowed",
    "admin_endpoint_probe",
    RULE_METHOD_NOT_ALLOWED,
    "auth_failure",
    crate::origin::RULE_CROSS_SITE,
    crate::origin::RULE_NULL,
    crate::origin::RULE_HOST,
    RULE_MAX_CONNECTIONS,
    RULE_MAX_CONNECTIONS_PER_IP,
    RULE_H2_STREAM_FLOOD,
    RULE_SLOW_BODY,
    RULE_UPGRADE,
    RULE_CONNECT,
];

/// Grace period before `inbound.http.min_body_rate_bps` is enforced.
const BODY_RATE_GRACE: Duration = Duration::from_secs(5);

/// Transport events raised by the listener outside any request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnEvent {
    /// `inbound.http.max_connections` reached: accepting is paused.
    MaxConnections,
    /// `inbound.http.max_connections_per_ip` reached: connection dropped.
    MaxConnectionsPerIp,
    /// More than `http2_max_streams_per_sec` streams on one connection:
    /// connection dropped, block-list violation (D7, Rapid Reset).
    H2StreamFlood,
}

impl ConnEvent {
    fn spec(self) -> (&'static str, Category, Severity, &'static str, bool) {
        match self {
            ConnEvent::MaxConnections => (
                RULE_MAX_CONNECTIONS,
                Category::ResourceAbuse,
                Severity::Medium,
                "connection limit reached",
                false,
            ),
            ConnEvent::MaxConnectionsPerIp => (
                RULE_MAX_CONNECTIONS_PER_IP,
                Category::RateLimit,
                Severity::Low,
                "per-ip connection limit",
                false,
            ),
            ConnEvent::H2StreamFlood => (
                RULE_H2_STREAM_FLOOD,
                Category::ResourceAbuse,
                Severity::High,
                "http/2 stream flood",
                true,
            ),
        }
    }
}

/// Publishes a listener event for `peer` in the background (the accept loop
/// and connection tasks never wait for sinks). Aggregated per address and
/// rule like request-level rejections; a violation is always recorded and
/// a resulting block always published (OPS-1). `detail` is built only when
/// the event is published.
pub(crate) fn spawn_connection_event(
    state: &AppState,
    peer: IpAddr,
    ev: ConnEvent,
    detail: impl FnOnce() -> String,
) {
    let (rule_id, category, severity, reason, violation) = ev.spec();
    let admitted = gate_addr(state, &peer, rule_id);
    if admitted.is_none() && !violation {
        return;
    }
    let state = state.clone();
    let evidence = detail();
    tokio::spawn(async move {
        emit_transport(
            &state,
            &Source::from_peer(peer),
            None,
            DETECTOR,
            category,
            rule_id,
            severity,
            reason,
            evidence,
            admitted,
            violation,
            false,
        )
        .await;
    });
}

/// Aggregation gate for (client address, rule); see `event_gate::EventGate`.
fn gate_addr(state: &AppState, ip: &IpAddr, rule_id: &'static str) -> Option<u64> {
    let v6 = state.config().inbound.rate_limit.ipv6_prefix;
    let addr = crate::ratelimit::ip_key(ip, v6);
    state.inner.event_gate.admit(addr, rule_id)
}

/// A transport event, tied to a request (`request`: id and path) or not.
fn transport_ev(
    source: &Source,
    request: Option<(Uuid, &str)>,
    kind: EventKind,
    action: Action,
) -> SecurityEvent {
    let ev = SecurityEvent::new(kind, source.clone(), Stage::Transport, action);
    match request {
        Some((id, path)) => ev.with_request(id, path),
        None => ev,
    }
}

/// Publishes a transport rejection; `admitted` is the aggregation gate's
/// verdict (`None`: suppressed). With `violation`, a block-list violation
/// is recorded first, and a resulting block is published even when the
/// event itself is suppressed.
#[allow(clippy::too_many_arguments)]
async fn emit_transport(
    state: &AppState,
    source: &Source,
    request: Option<(Uuid, &str)>,
    detector: &'static str,
    category: Category,
    rule_id: &'static str,
    severity: Severity,
    reason: &str,
    evidence: String,
    admitted: Option<u64>,
    violation: bool,
    shadow: bool,
) {
    let mut finding = Finding::deterministic(detector, rule_id, category)
        .with_stage(Stage::Transport)
        .with_evidence(evidence.clone());
    let block = if violation {
        state
            .registry()
            .blocklist
            .record_violation(&Violation {
                request_id: request.map(|r| r.0),
                source: source.clone(),
                stage: Stage::Transport,
                findings: vec![finding.clone()],
                enforced: true,
            })
            .await
    } else {
        None
    };
    if admitted.is_none() && block.is_none() {
        return;
    }
    let suppressed = admitted.unwrap_or(0);
    let reason = if suppressed > 0 {
        finding = finding.with_evidence(format!("{evidence} (+{suppressed} similar suppressed)"));
        format!("{reason} (+{suppressed} similar suppressed)")
    } else {
        reason.to_string()
    };
    let ev = transport_ev(
        source,
        request,
        EventKind::InboundBlocked,
        Action::Block {
            reason: reason.clone(),
        },
    )
    .with_severity(severity)
    .with_findings(vec![finding])
    .with_reason(reason)
    .with_shadow(shadow)
    .with_block(block.clone());
    state.registry().publish(&ev).await;
    publish_quarantine(state, source, request, block).await;
}

async fn publish_quarantine(
    state: &AppState,
    source: &Source,
    request: Option<(Uuid, &str)>,
    block: Option<BlockInfo>,
) {
    let Some(block) = block else { return };
    let action = match block.until {
        Some(until) => Action::Quarantine {
            target: block.target.clone(),
            level: block.level,
            until,
        },
        None => Action::Block {
            reason: format!("manual_release:{}", block.target),
        },
    };
    let ev = transport_ev(source, request, EventKind::PrincipalQuarantined, action)
        .with_severity(Severity::High)
        .with_block(Some(block));
    state.registry().publish(&ev).await;
}

/// Connection metadata inserted by the server for every request.
#[derive(Debug, Clone, Copy)]
pub struct ConnInfo {
    pub peer: SocketAddr,
    pub tls: bool,
}

pub async fn handle(State(state): State<AppState>, req: Request) -> Response {
    let request_id = Uuid::now_v7();
    // Compiled once by `serve`; built on the fly when the router is used
    // without it.
    let guard = req
        .extensions()
        .get::<Arc<BrowserGuard>>()
        .cloned()
        .unwrap_or_else(|| Arc::new(BrowserGuard::from_config(state.config())));
    let cors = guard.cors_origin(req.headers());
    // An app origin (desktop client) accepted after authentication.
    let mut cors_app = None;
    let mut resp = match handle_inner(&state, request_id, &guard, req, &mut cors_app).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    };
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&request_id.to_string()) {
        h.insert("x-request-id", v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::VARY,
        HeaderValue::from_static("Authorization, X-Shield-User, Origin"),
    );
    if let Some(origin) = cors.or(cors_app) {
        crate::origin::apply_cors(h, origin);
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// The TCP peer, canonical (an IPv4-mapped peer of a dual-stack listener
/// is its IPv4 address, so IPv4 lists match it).
fn peer_of(req: &Request) -> IpAddr {
    let ip = if let Some(ci) = req.extensions().get::<ConnInfo>() {
        ci.peer.ip()
    } else if let Some(ci) = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
    {
        ci.0.ip()
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    ip.to_canonical()
}

struct Ctx<'a> {
    state: &'a AppState,
    request_id: Uuid,
    path: String,
    source: Source,
}

impl Ctx<'_> {
    fn event(&self, kind: EventKind, stage: Stage, action: Action) -> SecurityEvent {
        SecurityEvent::new(kind, self.source.clone(), stage, action)
            .with_request(self.request_id, self.path.clone())
    }

    /// Publishes a transport-level rejection event; optionally records a
    /// violation. Events of [`AGGREGATED_RULES`] are aggregated
    /// per client address and rule (one event per window, carrying the
    /// number suppressed since the last one); a violation is always
    /// recorded and a resulting block is always published (OPS-1).
    async fn transport_event(
        &self,
        category: Category,
        rule_id: &'static str,
        severity: Severity,
        reason: &str,
        violation: bool,
    ) {
        self.transport_event_full(
            DETECTOR, category, rule_id, severity, reason, None, violation, false,
        )
        .await;
    }

    /// Origin / Host rejection (D106). Never a block-list strike: the
    /// client address is the victim's browser, not the attacker. `shadow`
    /// in `action: alert` (recorded, not enforced).
    async fn origin_event(&self, rej: &Rejection, shadow: bool) {
        let (category, reason) = match rej.rule {
            crate::origin::RULE_HOST => ("dns_rebinding", "host not allowed (dns rebinding)"),
            crate::origin::RULE_NULL => ("cross_origin", "null origin not allowed"),
            _ => ("cross_origin", "cross-site browser request"),
        };
        self.transport_event_full(
            crate::origin::DETECTOR,
            Category::Other(category.into()),
            rej.rule,
            Severity::Medium,
            reason,
            Some(&rej.evidence),
            false,
            shadow,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn transport_event_full(
        &self,
        detector: &'static str,
        category: Category,
        rule_id: &'static str,
        severity: Severity,
        reason: &str,
        detail: Option<&str>,
        violation: bool,
        shadow: bool,
    ) {
        let gated = AGGREGATED_RULES.contains(&rule_id);
        let admitted = if gated { self.gate(rule_id) } else { Some(0) };
        let evidence = match detail {
            Some(d) => format!("{} {d}", truncate_path(&self.path)),
            None => truncate_path(&self.path),
        };
        emit_transport(
            self.state,
            &self.source,
            Some((self.request_id, &self.path)),
            detector,
            category,
            rule_id,
            severity,
            reason,
            evidence,
            admitted,
            violation,
            shadow,
        )
        .await;
    }

    /// Aggregation gate for (client address, rule); see `event_gate::EventGate`.
    fn gate(&self, rule_id: &'static str) -> Option<u64> {
        gate_addr(self.state, &self.source.client_ip, rule_id)
    }

    /// Alert for a request that is forwarded anyway (fields stripped),
    /// aggregated per client address and rule like transport rejections:
    /// an SDK that always sends the same extra field must not produce one
    /// event per request.
    async fn gated_alert(&self, rule_id: &'static str, reason: &str, evidence: String) {
        let Some(suppressed) = self.gate(rule_id) else {
            return;
        };
        let (reason, evidence) = if suppressed > 0 {
            (
                format!("{reason} (+{suppressed} similar suppressed)"),
                format!("{evidence} (+{suppressed} similar suppressed)"),
            )
        } else {
            (reason.to_string(), evidence)
        };
        let finding = Finding::deterministic(DETECTOR, rule_id, Category::ParamPolicy)
            .with_stage(Stage::Transport)
            .with_evidence(evidence);
        let ev = self
            .event(
                EventKind::InboundAlert,
                Stage::Transport,
                Action::AllowWithAlert,
            )
            .with_severity(Severity::Low)
            .with_findings(vec![finding])
            .with_reason(reason);
        self.state.registry().publish(&ev).await;
    }

    async fn record_violation(
        &self,
        stage: Stage,
        findings: Vec<Finding>,
        enforced: bool,
    ) -> Option<BlockInfo> {
        self.state
            .registry()
            .blocklist
            .record_violation(&Violation {
                request_id: Some(self.request_id),
                source: self.source.clone(),
                stage,
                findings,
                enforced,
            })
            .await
    }

    async fn publish_quarantine(&self, block: Option<BlockInfo>) {
        publish_quarantine(
            self.state,
            &self.source,
            Some((self.request_id, &self.path)),
            block,
        )
        .await;
    }
}

fn truncate_path(p: &str) -> String {
    p.chars().take(120).collect()
}

/// 403 for a browser origin / Host rejection, naming the setting that
/// allows it.
fn origin_rejected(rule: &str) -> ApiError {
    let msg = if rule == crate::origin::RULE_HOST {
        "Browser requests to this host name are not allowed (DNS-rebinding protection). \
         To allow it, add the name to inbound.http.browser.allowed_hosts."
    } else {
        "Browser requests from this origin are not allowed. To allow a web app, add its \
         origin to inbound.http.browser.allowed_origins (desktop apps are accepted with a \
         valid API key: inbound.http.browser.allow_app_origins)."
    };
    ApiError::new(
        StatusCode::FORBIDDEN,
        "invalid_request_error",
        "origin_not_allowed",
        msg,
    )
}

/// 404 that lists the served routes (`inbound.allowed_paths`) and points
/// Ollama / Responses API clients at the OpenAI-compatible routes.
fn route_not_found(path: &str, allowed: &[String]) -> ApiError {
    let routes: Vec<String> = allowed
        .iter()
        .filter_map(|p| Endpoint::from_path(p).map(|e| format!("{} {p}", e.method())))
        .collect();
    let hint = if path.starts_with("/api/") {
        " Ollama clients: use the OpenAI-compatible base URL ending in /v1 \
         (Ollama's native /api/* routes are not served)."
    } else if path.starts_with("/v1/responses") {
        " The Responses API is not served: use /v1/chat/completions."
    } else if !path.starts_with("/v1/") {
        " Use the OpenAI-compatible base URL ending in /v1."
    } else {
        ""
    };
    ApiError::new(
        StatusCode::NOT_FOUND,
        "invalid_request_error",
        "not_found",
        format!(
            "Unknown route. Supported routes: {}.{hint}",
            routes.join(", ")
        ),
    )
}

/// 413 naming the limit and its setting.
fn payload_too_large(limit_kb: usize) -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request_error",
        "payload_too_large",
        format!("Request body too large: the limit is {limit_kb} KiB (inbound.max_body_kb)."),
    )
}

/// Seconds a client is asked to wait after `inspection_unavailable`.
const INSPECTION_RETRY_AFTER_S: u64 = 2;

/// The answer to a request blocked only because inspection failed
/// (fail-closed): Shield could not inspect it, the client did nothing
/// wrong. 413 when every failure is the detection byte allowance (the
/// input itself is too large to inspect; retrying cannot help), else 503
/// with `Retry-After` (timeouts, guard errors, open breakers).
fn inspection_error(failures: &[(&'static str, shield_core::DetectorError)]) -> ApiError {
    let bytes = shield_core::budget::Exhausted::Bytes.to_string();
    let over_budget = failures
        .iter()
        .all(|(_, e)| matches!(e, shield_core::DetectorError::Failed(m) if *m == bytes));
    if over_budget {
        return ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request_error",
            "inspection_budget_exceeded",
            "The request has more text than the security inspection may scan \
             (inbound.detect_budget_bytes / inbound.detect_budget_scale). Send less text.",
        );
    }
    let mut e = ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "server_error",
        "inspection_unavailable",
        "The security inspection could not complete (detector timeout or error), so the \
         request was not forwarded. Retry shortly.",
    );
    e.retry_after_s = Some(INSPECTION_RETRY_AFTER_S);
    e
}

/// A blocking verdict that rests on fail-closed detector failures only:
/// without the `detector_failure` findings neither the policy nor the risk
/// tracker would block.
fn failure_only_block(
    state: &AppState,
    ctx: &InspectCtx,
    findings: &[Finding],
    failures: &[(&'static str, shield_core::DetectorError)],
) -> bool {
    if failures.is_empty() || !state.fail_closed() {
        return false;
    }
    let rest: Vec<Finding> = findings
        .iter()
        .filter(|f| f.category != Category::DetectorFailure)
        .cloned()
        .collect();
    !rest.iter().any(|f| f.detector == crate::risk::DETECTOR)
        && !state.registry().policy.decide(ctx, &rest).is_blocking()
}

async fn handle_inner(
    state: &AppState,
    request_id: Uuid,
    guard: &BrowserGuard,
    req: Request,
    cors_app: &mut Option<HeaderValue>,
) -> Result<Response, ApiError> {
    // 0. Liveness: answered before anything that can emit an event or
    // touch per-client state, so container health checks (from loopback,
    // whatever `ip_allow` says) never create noise.
    if req.uri().path() == HEALTH_PATH && matches!(*req.method(), Method::GET | Method::HEAD) {
        // Host check only (no Origin check, no event): a rebound name must
        // not even learn that a shield answers here.
        if guard.action == InboundAction::Block
            && guard.check_host(req.uri(), req.headers()).is_err()
        {
            return Err(origin_rejected(crate::origin::RULE_HOST));
        }
        if wants_upgrade(req.headers()) {
            return Ok(refuse_upgrade(req.version()));
        }
        return Ok((
            [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
            "ok\n",
        )
            .into_response());
    }
    let cfg = state.config();
    let peer = peer_of(&req);
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let mut source = resolve_source(peer, req.headers(), &cfg.auto_block.trusted_proxies);
    let mut cx = Ctx {
        state,
        request_id,
        path: path.clone(),
        source: source.clone(),
    };

    // 2. Static IP allow/deny lists (D3), the block list (IP only), the
    // per-IP rate limit.
    // Addresses are canonical and nets in IPv4-mapped form match their
    // IPv4 addresses (`client_ip::net_contains`).
    let ib = &cfg.inbound;
    let denied = in_nets(&source.client_ip, &ib.ip_deny) || in_nets(&source.peer_ip, &ib.ip_deny);
    // Both the (XFF-derived) client and the peer must be allowed: a client
    // behind a trusted proxy cannot choose an allowlisted address, and a
    // direct peer cannot pass on a forged client address alone.
    let not_allowed = !ib.ip_allow.is_empty()
        && !(in_nets(&source.client_ip, &ib.ip_allow) && in_nets(&source.peer_ip, &ib.ip_allow));
    if denied || not_allowed {
        cx.transport_event(
            Category::Other("ip_denied".into()),
            "ip_denied",
            Severity::Low,
            "client ip not allowed",
            false,
        )
        .await;
        return Err(ApiError::blocked());
    }
    // Pre-auth block list check (IP principal) for every request. A
    // request that presents credentials may continue only to prove them:
    // a VALID credential is then checked against its own identity (step 6),
    // so blocks earned by unauthenticated traffic from a shared IP (NAT,
    // proxy) never lock out valid keys. Any invalid credential (bogus key,
    // `Basic ...`) on a blocked IP ends in 403 at step 5.
    let presents_token = req
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION);
    let ip_blocked = state
        .registry()
        .blocklist
        .is_blocked(&source)
        .await
        .is_some();
    if ip_blocked && !presents_token {
        return Err(ApiError::blocked());
    }

    // Per-IP rate limit, before anything that can emit an event, so an
    // unauthenticated flood is throttled before it reaches the event
    // pipeline (OPS-1). Requests that present credentials only meet the
    // much higher per-IP ceiling here (a whole organisation behind one
    // NAT / proxy address); their keys and users have buckets of their
    // own (step 7), and failed credentials are charged to the per-IP
    // bucket after authentication (step 5).
    let ip_check = if presents_token {
        state.inner.limits.check_ip_authenticated(&source.client_ip)
    } else {
        state.inner.limits.check_ip(&source.client_ip)
    };
    if let Err(retry) = ip_check {
        cx.transport_event(
            Category::RateLimit,
            "rate_limit_ip",
            Severity::Low,
            "per-ip rate limit",
            false,
        )
        .await;
        return Err(ApiError::rate_limited(retry));
    }

    // Protocol upgrades (D107): never performed, so never silently ignored
    // either (a client that switches protocols anyway would have its next
    // bytes parsed as a request). HTTP/1 connections are closed after the
    // refusal; HTTP/2 forbids these headers (h2 rejects such streams).
    if wants_upgrade(req.headers()) {
        cx.transport_event(
            Category::ProtocolViolation,
            RULE_UPGRADE,
            Severity::Low,
            "protocol upgrade refused",
            false,
        )
        .await;
        return Ok(refuse_upgrade(req.version()));
    }

    // CONNECT (tunnel / open-proxy attempt; authority-form target, so it
    // never matches a served path) and TRACE (cross-site tracing) are
    // refused for every target: 405 with `Allow`, an aggregated event (no
    // strike, see the module docs) and (HTTP/1) a closed connection so
    // tunnel bytes sent after the request are never parsed.
    if method == Method::CONNECT || method == Method::TRACE {
        let (rule, reason) = if method == Method::CONNECT {
            (RULE_CONNECT, "connect (tunnel) refused")
        } else {
            (RULE_METHOD_NOT_ALLOWED, "trace refused")
        };
        cx.transport_event(
            Category::ProtocolViolation,
            rule,
            Severity::Medium,
            reason,
            false,
        )
        .await;
        return Ok(refuse_method(req.version(), guard.enabled()));
    }

    // Browser origin control and DNS-rebinding Host check (D106). After
    // the per-IP rate limit; events are aggregated per address and rule.
    // App origins (desktop clients: `null`, `file://`, `app://`...) that
    // present credentials are decided after authentication instead.
    let mut deferred_origin: Option<(Rejection, HeaderValue)> = None;
    if guard.enabled() {
        let alert = guard.action == InboundAction::Alert;
        // `true`: a Host rejection under `strict_host` (never deferred).
        let verdict = match guard.check_host(req.uri(), req.headers()) {
            Err(rej) => Err((rej, guard.strict_host())),
            Ok(()) => guard
                .check_origin(req.headers())
                .map_err(|rej| (rej, false)),
        };
        let preflight = crate::origin::is_preflight(&method, req.headers())
            && Endpoint::from_path(&path).is_some()
            && cfg.inbound.allowed_paths.contains(&path);
        let app_origin = guard.app_origin(req.headers());
        let cors = match (verdict, app_origin) {
            (Ok(origin), _) => origin,
            // A preflight never carries credentials: answered so the app
            // can send the real request, which must then authenticate.
            (Err((_, false)), Some(origin)) if preflight => Some(origin),
            (Err((rej, false)), Some(origin)) if presents_token => {
                deferred_origin = Some((rej, origin));
                None
            }
            (Err((rej, _)), _) => {
                cx.origin_event(&rej, alert).await;
                if !alert {
                    return Err(origin_rejected(rej.rule));
                }
                None
            }
        };
        // CORS preflight (carries no credentials): answered before auth
        // for the served API paths. Without an allowlisted origin (alert
        // mode) the answer has no CORS headers, so the browser fails it.
        if preflight {
            return Ok(guard.preflight_response(cors));
        }
    }

    // mTLS identity allowlist (D2). The certificate chain was verified in
    // the handshake; without a certificate (`client_auth: optional`) the
    // request continues with API key auth only.
    let client_cert = req
        .extensions()
        .get::<std::sync::Arc<crate::mtls::ClientCert>>()
        .cloned();
    let mtls = cfg
        .tls
        .as_ref()
        .filter(|t| t.enabled && t.client_ca.is_some());
    let mut cert_user = None;
    if let (Some(tls), Some(cert)) = (mtls, &client_cert) {
        match cert.allowed_identity(&tls.client_allowed_identities) {
            Some(id) => {
                if tls.client_identity_as_user {
                    cert_user = Some(id.to_string());
                }
            }
            None => {
                cx.transport_event(
                    Category::AuthFailure,
                    "client_cert_not_allowed",
                    Severity::Medium,
                    "client certificate identity not allowed",
                    false,
                )
                .await;
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "invalid_request_error",
                    "client_certificate_not_allowed",
                    "The client certificate is not allowed.",
                ));
            }
        }
    }
    // 3. Per-client in-flight cap (D4). The global permit is taken only
    // after the body has been read, so slow uploads cannot exhaust it.
    // Requests with credentials are counted apart, against a higher cap
    // (many users behind one address).
    let inflight = if presents_token {
        state
            .inner
            .inflight
            .try_acquire_credentialed(&source.client_ip, cfg.inbound.http.inflight_authenticated())
    } else {
        state.inner.inflight.try_acquire(&source.client_ip)
    };
    let Some(inflight) = inflight else {
        cx.transport_event(
            Category::RateLimit,
            "inflight_per_client",
            Severity::Low,
            "per-client in-flight limit",
            false,
        )
        .await;
        return Err(ApiError::rate_limited(1));
    };

    // 4. Path / method allowlist.
    let endpoint = Endpoint::from_path(&path).filter(|_| cfg.inbound.allowed_paths.contains(&path));
    let Some(endpoint) = endpoint else {
        if crate::probe::is_admin_probe(&path) {
            cx.transport_event(
                Category::AdminEndpointProbe,
                "admin_endpoint_probe",
                Severity::High,
                "admin endpoint probe",
                true,
            )
            .await;
        } else {
            cx.transport_event(
                Category::PathNotAllowed,
                "path_not_allowed",
                Severity::Low,
                "path not allowed",
                false,
            )
            .await;
        }
        return Err(route_not_found(&path, &cfg.inbound.allowed_paths));
    };
    if method != endpoint.method() {
        cx.transport_event(
            Category::ProtocolViolation,
            RULE_METHOD_NOT_ALLOWED,
            Severity::Low,
            "method not allowed",
            false,
        )
        .await;
        // RFC 9110 15.5.6: a 405 carries the methods the target accepts.
        let allow = match (endpoint.method() == Method::GET, guard.enabled()) {
            (true, false) => "GET",
            (true, true) => "GET, OPTIONS",
            (false, false) => "POST",
            (false, true) => "POST, OPTIONS",
        };
        let mut resp = ApiError::method_not_allowed().into_response();
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static(allow));
        return Ok(resp);
    }

    // 5. Authentication.
    // JWT bearer tokens (D13) carry the policy of `auth.jwt.key`.
    let mut jwt_user = None;
    let outcome = match (
        &state.inner.jwt,
        crate::auth::Authenticator::bearer(req.headers()),
    ) {
        (Some(jwt), Some(token)) if crate::jwt::looks_like_jwt(token) => {
            match jwt.verify(token).await {
                Ok(user) => {
                    let policy = cfg.auth.jwt.as_ref().map(|j| j.key.as_str());
                    match policy.and_then(|id| state.inner.auth.usable_key(id)) {
                        Some(idx) => {
                            jwt_user = Some(user);
                            AuthOutcome::Ok(idx)
                        }
                        None => AuthOutcome::Failed,
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "JWT rejected");
                    AuthOutcome::Failed
                }
            }
        }
        _ => state.inner.auth.authenticate(req.headers()),
    };
    let key = match outcome {
        AuthOutcome::Ok(idx) => Some(state.inner.auth.key(idx).clone()),
        AuthOutcome::Anonymous if ip_blocked => return Err(ApiError::blocked()),
        AuthOutcome::Anonymous => None,
        AuthOutcome::Failed if ip_blocked => return Err(ApiError::blocked()),
        AuthOutcome::Failed => {
            let block = state
                .registry()
                .blocklist
                .record_auth_failure(&source)
                .await;
            // Failed credentials count against the per-IP bucket (before
            // authentication they only met the credentialed ceiling).
            let err = match presents_token.then(|| state.inner.limits.check_ip(&source.client_ip)) {
                Some(Err(retry)) => ApiError::rate_limited(retry),
                _ => ApiError::unauthorized(),
            };
            let admitted = cx.gate("auth_failure");
            if admitted.is_none() && block.is_none() {
                return Err(err);
            }
            let finding = Finding::deterministic(DETECTOR, "auth_failure", Category::AuthFailure)
                .with_stage(Stage::Transport);
            let ev = cx
                .event(
                    EventKind::InboundBlocked,
                    Stage::Transport,
                    Action::Block {
                        reason: "authentication failed".into(),
                    },
                )
                .with_severity(Severity::Low)
                .with_findings(vec![finding])
                .with_block(block.clone());
            let ev = match admitted {
                Some(n) if n > 0 => {
                    ev.with_reason(format!("authentication failed (+{n} similar suppressed)"))
                }
                _ => ev,
            };
            state.registry().publish(&ev).await;
            cx.publish_quarantine(block).await;
            return Err(err);
        }
    };
    // App origin with credentials (step 2): a valid key or JWT passes and
    // gets CORS headers; anything else gets the deferred rejection.
    if let Some((rej, origin)) = deferred_origin {
        if key.is_some() {
            *cors_app = Some(origin);
        } else {
            let alert = guard.action == InboundAction::Alert;
            cx.origin_event(&rej, alert).await;
            if !alert {
                return Err(origin_rejected(rej.rule));
            }
        }
    }
    source.key_id = key.as_ref().map(|k| k.id.clone());
    // End-user identity: JWT claim > mTLS certificate > signed header.
    // Externally verified identities are escaped into unambiguous
    // principal ids; the signed header must already be one.
    let via_jwt = jwt_user.is_some();
    let verified_user = jwt_user
        .or(cert_user)
        .map(|u| crate::auth::escape_principal_id(&u))
        .filter(|u| !u.is_empty());
    let jwt_identity = via_jwt && verified_user.is_some();
    source.user_id = verified_user.or_else(|| signed_user(state, req.headers(), &source));
    cx.source = source.clone();

    // 6. Block list with identity.
    if (source.key_id.is_some() || source.user_id.is_some())
        && state
            .registry()
            .blocklist
            .is_blocked(&source)
            .await
            .is_some()
    {
        return Err(ApiError::blocked());
    }

    // 7. Rate limits by identity. JWT users (D13) each have a bucket at
    // the policy key's rate: an SSO organisation must not share the one
    // `auth.jwt.key` bucket. `rate_limit.jwt_org_rpm` adds an optional
    // shared ceiling.
    if let (true, Some(k), Some(user)) = (jwt_identity, &key, &source.user_id) {
        if let Err(retry) = state.inner.limits.check_jwt_user(&k.id, user) {
            cx.transport_event(
                Category::RateLimit,
                "rate_limit_user",
                Severity::Low,
                "per-user rate limit",
                false,
            )
            .await;
            return Err(ApiError::rate_limited(retry));
        }
        if let Err(retry) = state.inner.limits.check_jwt_org(&k.id) {
            cx.transport_event(
                Category::RateLimit,
                "rate_limit_key",
                Severity::Low,
                "jwt organisation rate limit",
                false,
            )
            .await;
            return Err(ApiError::rate_limited(retry));
        }
    } else {
        // Other identities (mTLS, signed header): per-user rate limit (key
        // + user), then the key's own ceiling.
        if let Some(user) = &source.user_id {
            if let Err(retry) = state
                .inner
                .limits
                .check_user(source.key_id.as_deref(), user)
            {
                cx.transport_event(
                    Category::RateLimit,
                    "rate_limit_user",
                    Severity::Low,
                    "per-user rate limit",
                    false,
                )
                .await;
                return Err(ApiError::rate_limited(retry));
            }
        }
        if let Some(k) = &key {
            if let Err(retry) = state.inner.limits.check_key(&k.id) {
                cx.transport_event(
                    Category::RateLimit,
                    "rate_limit_key",
                    Severity::Low,
                    "per-key rate limit",
                    false,
                )
                .await;
                return Err(ApiError::rate_limited(retry));
            }
        }
    }

    // The active-request entry opens the egress window (EGR-1): it is
    // registered only right before forwarding upstream, after the body
    // was read, authenticated, validated and passed inbound policy, and
    // dropped when the upstream response is complete.
    let register = |model: Option<String>| {
        state.active_requests().register(ActiveRequest {
            request_id,
            started_at: chrono::Utc::now(),
            client_ip: source.client_ip,
            key_id: source.key_id.clone(),
            user_id: source.user_id.clone(),
            path: path.clone(),
            model,
        })
    };

    if endpoint == Endpoint::Models {
        let _permit = global_permit(state)?;
        let _guard = register(None);
        return forward_models(state, request_id, key.as_ref()).await;
    }

    // 8. Body: content type, size, strict JSON, validation.
    let ct_ok = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        });
    if !ct_ok {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_request_error",
            "unsupported_media_type",
            "Content-Type must be application/json.",
        ));
    }
    let limit = cfg.inbound.max_body_kb * 1024;
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > limit) {
        return Err(payload_too_large(cfg.inbound.max_body_kb));
    }
    // Total timeout plus a minimum average rate after a grace period, so
    // a slow POST cannot hold a connection and an in-flight slot for the
    // whole timeout (D5).
    let http = &cfg.inbound.http;
    let bytes = match read_body(
        req.into_body(),
        limit,
        declared,
        Duration::from_secs(http.body_read_timeout_s),
        http.min_body_rate_bps,
        BODY_RATE_GRACE,
    )
    .await
    {
        Ok(b) => b,
        Err(BodyError::TooLarge) => return Err(payload_too_large(cfg.inbound.max_body_kb)),
        Err(BodyError::Timeout) => return Err(ApiError::request_timeout()),
        Err(BodyError::TooSlow) => {
            cx.transport_event(
                Category::ResourceAbuse,
                RULE_SLOW_BODY,
                Severity::Low,
                "request body below minimum rate",
                false,
            )
            .await;
            return Err(ApiError::request_timeout());
        }
    };
    let permit = global_permit(state)?;

    let depth = cfg.inbound.json_max_depth;
    let parsed = match crate::strict_json::parse(&bytes, depth) {
        Ok(v) => v,
        Err(e) => {
            let rule = e.rule_id();
            cx.transport_event(
                Category::ProtocolViolation,
                rule,
                Severity::Low,
                rule,
                false,
            )
            .await;
            return Err(ApiError::bad_request(
                "invalid_json",
                e.client_message(depth),
            ));
        }
    };
    let limits = Limits::for_key(&cfg.inbound, key.as_ref());
    let mut prepared = match prepare_with(endpoint, parsed, &cfg.inbound, limits) {
        Ok(p) => p,
        Err(rej) => {
            let severity = if rej.strike {
                Severity::Medium
            } else {
                Severity::Low
            };
            cx.transport_event(
                rej.category.clone(),
                rej.rule_id,
                severity,
                rej.rule_id,
                rej.strike,
            )
            .await;
            return Err(rej.into_error());
        }
    };
    if !prepared.stripped_server_fields.is_empty() {
        cx.gated_alert(
            "server_owned_field_stripped",
            "server-owned field stripped",
            prepared.stripped_server_fields.join(","),
        )
        .await;
    }
    if !prepared.stripped_fields.is_empty() {
        cx.gated_alert(
            "unknown_field_stripped",
            "unknown field stripped",
            prepared.stripped_fields.join(","),
        )
        .await;
    }
    if let (Some(k), Some(m)) = (&key, &prepared.model) {
        if !k.allows_model(m) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "invalid_request_error",
                "model_not_allowed",
                "The API key is not allowed to use this model.",
            ));
        }
    }
    if let Some(k) = &key {
        if let Some(t) = prepared.tool_names.iter().find(|t| !k.allows_tool(t)) {
            cx.transport_event(
                Category::ParamPolicy,
                "tool_not_allowed",
                Severity::Low,
                "tool not allowed for key",
                false,
            )
            .await;
            tracing::debug!(tool = %t, key = %k.id, "tool not allowed");
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "invalid_request_error",
                "tool_not_allowed",
                "The API key is not allowed to use one of the requested tools.",
            ));
        }
    }
    // Refusal-integrity hold (D120): no per-request event (avoid floods).
    if endpoint != Endpoint::Embeddings
        && state.inner.integrity.is_blocked(prepared.model.as_deref())
    {
        tracing::debug!(model = ?prepared.model, "model held by integrity probe");
        return Err(ApiError::model_integrity());
    }

    // Request-side tool hygiene (D55, D89, D90): blocking findings join the
    // detector findings below, alert-only findings go into an alert event.
    let tool_guard = &cfg.tool_guard;
    let inbound_action = cfg.inbound.action;
    let inbound_on = inbound_action != InboundAction::Off;
    let hygiene = if inbound_on && endpoint == Endpoint::ChatCompletions && tool_guard.enabled {
        crate::tool_hygiene::check(
            tool_guard,
            &prepared.body,
            &crate::tenant::principal(&source),
            &state.inner.tool_pins,
        )
    } else {
        Default::default()
    };

    // 9. Inbound detectors -> policy. `inbound.action: alert` makes the
    // inbound verdict shadow-only; `off` skips detectors and policy.
    let response_shadow = state.shadow();
    let shadow = response_shadow || inbound_action == InboundAction::Alert;
    let mut ictx = InspectCtx::new(
        request_id,
        source.clone(),
        Stage::RequestPrompt,
        path.clone(),
    );
    ictx.model = prepared.model.clone();
    ictx.shadow = shadow;
    // Cumulative risk (D45): a tripped principal is blocked before any
    // detector runs (in alert/shadow mode it is only recorded).
    let risk = &state.inner.risk;
    let risk_on = inbound_on && risk.enabled();
    let principal = crate::tenant::principal(&source);
    let mut risk_findings = Vec::new();
    let mut skip_detectors = false;
    if risk_on {
        if let Some(score) = risk.assess(&principal, None).cumulative {
            risk_findings.push(risk_finding(
                crate::risk::CUMULATIVE,
                format!("cumulative risk {score:.2}"),
            ));
            skip_detectors = !shadow;
        }
    }
    // Detector time and scan allowance grow with the request text, so a
    // large legitimate context is inspected instead of timing out (each
    // still has its configured floor).
    let ib = &cfg.inbound;
    let text_bytes = prepared
        .segments
        .iter()
        .map(|s| s.text.len())
        .sum::<usize>() as u64;
    let timeout = Duration::from_millis(
        ib.detector_timeout_ms
            .saturating_add(ib.detector_timeout_per_mib_ms.saturating_mul(text_bytes) >> 20),
    );
    let budget_bytes = ib.detect_budget_bytes.max(
        usize::try_from(text_bytes)
            .unwrap_or(usize::MAX)
            .saturating_mul(ib.detect_budget_scale),
    );
    let result = if skip_detectors {
        Default::default()
    } else if inbound_on {
        run_inbound(
            state.registry(),
            &ictx,
            &prepared.segments,
            (timeout, cfg.guard.timeout.0, budget_bytes),
        )
        .await
    } else {
        inbound_text_only(state.registry(), &prepared.segments)
    };
    let mut findings = result.findings;

    if !result.failures.is_empty() {
        let failed: Vec<Finding> = result
            .failures
            .iter()
            .map(|(id, e)| {
                Finding::new(
                    *id,
                    "detector_failure",
                    Category::DetectorFailure,
                    DetMethod::Deterministic,
                    1.0,
                )
                .with_stage(Stage::RequestPrompt)
                .with_evidence(e.to_string())
            })
            .collect();
        let ev = cx
            .event(
                EventKind::SystemDegraded,
                Stage::RequestPrompt,
                if state.fail_closed() {
                    Action::Block {
                        reason: "detector_failure".into(),
                    }
                } else {
                    Action::Allow
                },
            )
            .with_severity(Severity::High)
            .with_model(prepared.model.clone())
            .with_findings(failed.clone())
            .with_shadow(shadow)
            .with_reason(if state.fail_closed() {
                "detector failure (fail-closed)"
            } else {
                "detector failure (fail-open)"
            });
        state.registry().publish(&ev).await;
        if state.fail_closed() {
            findings.extend(failed);
        } else if result
            .failures
            .iter()
            .any(|(_, e)| shield_core::budget::is_exhausted_error(e))
        {
            // D114: fail-open lets an input that exhausts the detection
            // budget through with partial detection. Count it as a strike
            // so padding requests to dodge the detectors ends in a block
            // (fail-closed already blocks it as a detector failure).
            let finding = Finding::new(
                DETECTOR,
                "detect_budget_exhausted",
                Category::ResourceAbuse,
                DetMethod::Deterministic,
                1.0,
            )
            .with_stage(Stage::RequestPrompt)
            .with_evidence("detection budget exhausted (fail-open)");
            let block = cx
                .record_violation(Stage::RequestPrompt, vec![finding], !shadow)
                .await;
            cx.publish_quarantine(block).await;
        }
    }

    findings.extend(hygiene.block);
    let tool_alerts = hygiene.alert;
    // Oracle probing (D75): the prompt is a variant of recently blocked ones.
    let sketch = if risk_on {
        risk.sketch(&result.last_user_text)
    } else {
        None
    };
    if let Some(n) = sketch
        .as_ref()
        .and_then(|s| risk.assess(&principal, Some(s)).oracle_matches)
    {
        risk_findings.push(risk_finding(
            crate::risk::ORACLE,
            format!("similar to {n} recently blocked prompts"),
        ));
    }
    let mut action = if inbound_on {
        state.registry().policy.decide(&ictx, &findings)
    } else {
        Action::Allow
    };
    // Alert-level, non-blocking verdicts feed the cumulative score.
    let near_miss = (!action.is_blocking())
        .then(|| findings.iter().map(|f| f.score).fold(0.0f32, f32::max))
        .filter(|&m| {
            m >= cfg.inbound.thresholds.alert
                || (m > 0.0 && matches!(action, Action::AllowWithAlert | Action::Redact(_)))
        });
    if let Some(first) = risk_findings.first() {
        if !action.is_blocking() {
            action = Action::Block {
                reason: first.rule_id.clone(),
            };
        }
        findings.extend(risk_findings);
    }
    if state.fail_closed() && !result.failures.is_empty() && !action.is_blocking() {
        action = Action::Block {
            reason: "detector_failure".into(),
        };
    }
    if risk_on {
        if action.is_blocking() {
            risk.record_blocked(&principal, sketch);
        } else if let Some(score) = near_miss {
            if risk.record_alert(&principal, score) {
                tracing::info!(principal = %principal, "cumulative risk threshold reached");
            }
        }
    }
    // Fail-closed detector failures alone: Shield could not inspect the
    // request, the client did not attack. Still not forwarded, but no
    // block-list violation and a retryable status.
    let inspection_failed =
        action.is_blocking() && failure_only_block(state, &ictx, &findings, &result.failures);
    if action.is_blocking() {
        let enforced = !shadow;
        let block = if inspection_failed {
            None
        } else {
            cx.record_violation(Stage::RequestPrompt, findings.clone(), enforced)
                .await
        };
        let severity = severity_for(&findings, &action);
        findings.extend(tool_alerts);
        let ev = cx
            .event(
                EventKind::InboundBlocked,
                Stage::RequestPrompt,
                action.clone(),
            )
            .with_severity(severity)
            .with_model(prepared.model.clone())
            .with_findings(findings)
            .with_shadow(shadow)
            .with_block(block.clone());
        state.registry().publish(&ev).await;
        cx.publish_quarantine(block).await;
        if enforced {
            return Err(if inspection_failed {
                inspection_error(&result.failures)
            } else {
                ApiError::blocked()
            });
        }
    } else if (matches!(action, Action::AllowWithAlert | Action::Redact(_)) && !findings.is_empty())
        || !tool_alerts.is_empty()
    {
        if !matches!(action, Action::AllowWithAlert | Action::Redact(_)) {
            findings.clear();
        }
        findings.extend(tool_alerts);
        let severity = severity_for(&findings, &Action::AllowWithAlert);
        let ev = cx
            .event(
                EventKind::InboundAlert,
                Stage::RequestPrompt,
                Action::AllowWithAlert,
            )
            .with_severity(severity)
            .with_model(prepared.model.clone())
            .with_findings(findings)
            .with_shadow(shadow);
        state.registry().publish(&ev).await;
    }

    // 10. Token quota (D68/D69): input estimate + max_tokens x n must fit
    // in the key's daily/monthly quota (per-key overrides first) and, when
    // configured, the user's (key + user).
    let buckets = crate::quota::buckets_for(
        &cfg.inbound.quota,
        key.as_ref(),
        source.key_id.as_deref(),
        source.user_id.as_deref(),
    );
    let reservation = if buckets.is_empty() {
        None
    } else {
        let amount = prepared
            .input_tokens
            .saturating_add(prepared.max_output_tokens);
        match state.inner.quota.reserve_limits(&buckets, amount) {
            Ok(r) => Some(r),
            Err(period) => {
                let what = match period {
                    crate::quota::QuotaPeriod::Daily => "daily token quota exceeded",
                    crate::quota::QuotaPeriod::Monthly => "monthly token quota exceeded",
                };
                cx.transport_event(
                    Category::ResourceAbuse,
                    "token_quota",
                    Severity::Low,
                    what,
                    false,
                )
                .await;
                return Err(ApiError::quota_exceeded(period));
            }
        }
    };

    // 11. Forward.
    // Only the tool guard reads these (declared tools, session facts and
    // the D91 write history, which scans the whole conversation).
    let mut request_tools = if tool_guard.enabled {
        crate::toolguard::request_tools(&prepared.body)
    } else {
        None
    };
    // Decoy tool (D56): added after detection and RBAC, so it is neither
    // scanned nor subject to `allow_tools`; the response guard blocks calls.
    if endpoint == Endpoint::ChatCompletions && tool_guard.enabled && tool_guard.decoy_tool {
        if let Some(t) =
            crate::tool_hygiene::inject_decoy(&mut prepared.body, request_tools.as_ref())
        {
            request_tools = Some(t);
            prepared.modified = true;
        }
    }
    // Prefix-cache isolation (D112): the salt always comes from Shield
    // (client values were rejected/stripped as a server-owned field).
    if endpoint.generates_text() {
        if let Some(salt) = state.inner.cache_salt.salt(&source) {
            prepared.add_field(crate::tenant::CACHE_SALT_FIELD, Value::String(salt));
        }
    }
    // Unchanged bodies are forwarded as received (no re-serialization).
    let body = prepared
        .body_bytes(&bytes)
        .map_err(|_| ApiError::internal())?;
    drop(prepared.body);
    let mut rctx = ictx.clone();
    // The response side follows the global mode, not the inbound action.
    rctx.shadow = response_shadow;
    rctx.prompt_text = Some(result.prompt_text.into());
    rctx.tools = request_tools;
    // Leakage checks compare the output with the prompt the operator
    // protects: the injected prompt in replace mode, otherwise the
    // system/developer text of the request (M12).
    let system_text = match (&cfg.inbound.client_system_role, &cfg.inbound.system_prompt) {
        (shield_config::SystemRolePolicy::Replace, Some(p)) if !p.is_empty() => p.clone(),
        _ => result.system_text,
    };
    if !system_text.is_empty() {
        rctx.system_prompt = Some(system_text.into());
    }
    let guard = register(prepared.model.clone());
    forward_generation(
        state,
        endpoint,
        &path,
        body,
        prepared.stream,
        rctx,
        Held {
            guard,
            permit,
            inflight,
            reservation,
            input_tokens: prepared.input_tokens,
            client_usage: prepared.client_usage,
        },
    )
    .await
}

#[derive(Debug, PartialEq, Eq)]
enum BodyError {
    /// Over the size limit, or the body stream failed.
    TooLarge,
    /// `body_read_timeout_s` elapsed.
    Timeout,
    /// Average rate below `min_body_rate_bps` after the grace period.
    TooSlow,
}

/// Reads a request body of at most `limit` bytes within `timeout`. With
/// `min_rate_bps > 0`, the average rate since the start must stay at or
/// above it once `grace` has passed (checked while waiting, so a stalled
/// client is cut at the moment its average drops below the floor). A body
/// that arrives in one chunk is returned without copying.
async fn read_body(
    body: Body,
    limit: usize,
    size_hint: Option<usize>,
    timeout: Duration,
    min_rate_bps: u64,
    grace: Duration,
) -> Result<Bytes, BodyError> {
    let start = tokio::time::Instant::now();
    let deadline = start + timeout;
    let mut stream = body.into_data_stream();
    let mut first: Option<Bytes> = None;
    let mut buf: Vec<u8> = Vec::new();
    let mut received: u64 = 0;
    let sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep);
    loop {
        // The instant at which `received` bytes fall below the floor.
        let slow_at = (min_rate_bps > 0).then(|| {
            let needed = Duration::from_millis(received.saturating_mul(1000) / min_rate_bps);
            start + grace.max(needed)
        });
        let rate_bound = slow_at.filter(|t| *t < deadline);
        sleep.as_mut().reset(rate_bound.unwrap_or(deadline));
        tokio::select! {
            chunk = stream.next() => match chunk {
                None => break,
                Some(Err(_)) => return Err(BodyError::TooLarge),
                Some(Ok(c)) => {
                    received = received.saturating_add(c.len() as u64);
                    if received > limit as u64 {
                        return Err(BodyError::TooLarge);
                    }
                    match first.take() {
                        None if buf.is_empty() => first = Some(c),
                        prev => {
                            if let Some(f) = prev {
                                let want = size_hint.unwrap_or(0).max(f.len() + c.len());
                                buf.reserve(want.min(limit));
                                buf.extend_from_slice(&f);
                            }
                            buf.extend_from_slice(&c);
                        }
                    }
                }
            },
            () = &mut sleep => {
                return Err(if rate_bound.is_some() {
                    BodyError::TooSlow
                } else {
                    BodyError::Timeout
                });
            }
        }
    }
    Ok(if buf.is_empty() {
        first.unwrap_or_default()
    } else {
        Bytes::from(buf)
    })
}

/// An `Upgrade` header (any protocol, `h2c` included) or a `Connection`
/// header listing the `upgrade` token (comma lists, any case, repeated
/// headers). A request without either costs two header lookups.
fn wants_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        || headers.get_all(header::CONNECTION).iter().any(|v| {
            v.as_bytes()
                .split(|b| *b == b',')
                .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
        })
}

/// 400 `upgrade_not_supported` for a refused upgrade (D107; not 426,
/// which would have to name a protocol to upgrade to). On HTTP/1 the connection is closed
/// after the response (`Connection: close`), so bytes a client sends in the
/// new protocol are never parsed as further requests.
fn refuse_upgrade(version: axum::http::Version) -> Response {
    let mut resp = ApiError::upgrade_refused().into_response();
    if version <= axum::http::Version::HTTP_11 {
        resp.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

/// 405 for a method Shield never serves (`CONNECT`, `TRACE`), with an
/// `Allow` header listing the methods it does serve (`OPTIONS` only when
/// browser origin control answers CORS preflights). On HTTP/1 the
/// connection is closed after the response, like a refused upgrade.
fn refuse_method(version: axum::http::Version, preflight: bool) -> Response {
    let mut resp = ApiError::method_not_allowed().into_response();
    let h = resp.headers_mut();
    h.insert(
        header::ALLOW,
        HeaderValue::from_static(if preflight {
            "GET, HEAD, POST, OPTIONS"
        } else {
            "GET, HEAD, POST"
        }),
    );
    if version <= axum::http::Version::HTTP_11 {
        h.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

/// A block-level finding of the risk tracker (`risk.cumulative` /
/// `risk.oracle`).
fn risk_finding(rule: &'static str, evidence: String) -> Finding {
    Finding::deterministic(crate::risk::DETECTOR, rule, Category::Other(rule.into()))
        .with_stage(Stage::RequestPrompt)
        .with_evidence(evidence)
}

fn global_permit(state: &AppState) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    state
        .inner
        .concurrency
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::overloaded())
}

/// Resources a forwarded request holds until its response is finished.
struct Held {
    guard: ActiveRequestGuard,
    permit: tokio::sync::OwnedSemaphorePermit,
    inflight: CounterGuard,
    reservation: Option<Reservation>,
    input_tokens: u64,
    /// The client asked for the stream usage chunk (ING-5).
    client_usage: bool,
}

/// Resolves the signed end-user id (`X-Shield-User`). The header is
/// honoured only with a valid, fresh signature bound to the request's API
/// key (`auth.signed_user_secret`); otherwise it is ignored, whatever the
/// peer address (ING-2). The header is never forwarded upstream.
fn signed_user(state: &AppState, headers: &HeaderMap, source: &Source) -> Option<String> {
    let cfg = state.config();
    let name = cfg.auto_block.signed_user_header.as_str();
    let user = headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|u| !u.is_empty())?;
    let auth = &state.inner.auth;
    if !auth.has_user_secret() {
        tracing::debug!(peer = %source.peer_ip, "user header ignored: no signed_user_secret");
        return None;
    }
    if !crate::auth::valid_principal_id(user) {
        tracing::warn!(peer = %source.peer_ip, "invalid user id in signed user header");
        return None;
    }
    let sig = headers
        .get(format!("{name}-Signature"))
        .and_then(|v| v.to_str().ok())?;
    let now = chrono::Utc::now().timestamp();
    match auth.verify_user_signature(user, source.key_id.as_deref(), sig, now) {
        Some(true) => Some(user.to_string()),
        _ => {
            tracing::warn!(peer = %source.peer_ip, "invalid signed user header");
            None
        }
    }
}

fn upstream_request(
    state: &AppState,
    method: Method,
    path: &str,
    request_id: Uuid,
) -> reqwest::RequestBuilder {
    let url = format!("{}{}", state.inner.upstream_base, path);
    let mut rb = state
        .inner
        .client
        .request(method, url)
        .timeout(Duration::from_secs(state.config().upstream.timeout_s))
        .header("x-request-id", request_id.to_string());
    if let Some(k) = &state.config().upstream.api_key {
        rb = rb.bearer_auth(k);
    }
    rb
}

fn map_send_error(e: &reqwest::Error) -> ApiError {
    tracing::warn!(error = %e, "upstream request failed");
    if e.is_timeout() {
        ApiError::upstream(StatusCode::GATEWAY_TIMEOUT)
    } else {
        ApiError::upstream(StatusCode::BAD_GATEWAY)
    }
}

async fn read_limited(resp: reqwest::Response) -> Result<Bytes, ApiError> {
    if resp
        .content_length()
        .is_some_and(|n| n as usize > MAX_UPSTREAM_BODY)
    {
        return Err(ApiError::upstream(StatusCode::BAD_GATEWAY));
    }
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| map_send_error(&e))?;
        if buf.len() + chunk.len() > MAX_UPSTREAM_BODY {
            return Err(ApiError::upstream(StatusCode::BAD_GATEWAY));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(buf))
}

fn json_response(status: StatusCode, v: &Value) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        v.to_string(),
    )
        .into_response()
}

/// Upstream 4xx bodies are never echoed (they can carry prompt fragments,
/// model paths and limits, and skip DLP); only this many bytes are read to
/// look for an allowlisted `error.code`.
const MAX_UPSTREAM_ERROR_BODY: usize = 16 * 1024;

/// Maps a non-2xx upstream response to a fixed error (D111). Only the
/// status class and an allowlisted `error.code` survive.
async fn upstream_error(resp: reqwest::Response) -> ApiError {
    let status = resp.status().as_u16();
    if !(400..500).contains(&status) {
        return ApiError::upstream(StatusCode::BAD_GATEWAY);
    }
    let mut code = None;
    if resp
        .content_length()
        .is_none_or(|n| n <= MAX_UPSTREAM_ERROR_BODY as u64)
    {
        if let Ok(Ok(bytes)) = tokio::time::timeout(Duration::from_secs(5), resp.bytes()).await {
            if bytes.len() <= MAX_UPSTREAM_ERROR_BODY {
                code = serde_json::from_slice::<Value>(&bytes).ok().and_then(|v| {
                    v.pointer("/error/code")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            }
        }
    }
    sanitized_client_error(status, code.as_deref())
}

fn sanitized_client_error(status: u16, code: Option<&str>) -> ApiError {
    match (status, code) {
        (_, Some("context_length_exceeded")) | (413, _) => ApiError::bad_request(
            "context_length_exceeded",
            "The request exceeds the model's context length.",
        ),
        (404, _) | (_, Some("model_not_found")) => ApiError::new(
            StatusCode::NOT_FOUND,
            "invalid_request_error",
            "model_not_found",
            "The requested model is not available.",
        ),
        (429, _) => {
            let mut e = ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_error",
                "upstream_busy",
                "The model server is busy, retry later.",
            );
            e.retry_after_s = Some(1);
            e
        }
        (408, _) => ApiError::upstream(StatusCode::GATEWAY_TIMEOUT),
        // Credential / routing problems between Shield and the backend are
        // not the client's business.
        (401 | 403 | 405 | 407, _) => ApiError::upstream(StatusCode::BAD_GATEWAY),
        _ => ApiError::bad_request(
            "upstream_rejected",
            "The model server rejected the request.",
        ),
    }
}

/// Why an upstream response failed the `x-request-id` echo check (D81).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EchoFailure {
    /// An `x-request-id` that is not ours: cross-wired or spoofed.
    Mismatch,
    /// No `x-request-id` although `upstream.require_request_id_echo` is set.
    Missing,
}

/// D81: an upstream that echoes `x-request-id` must echo ours (a mismatch
/// means a cross-wired or spoofed response), whatever the status. With
/// `require` (`upstream.require_request_id_echo`) a successful (2xx)
/// response without the header fails too. A non-2xx response without it is
/// accepted: its body is replaced by a sanitized error anyway, and many
/// servers emit error replies from a layer that does not echo headers.
/// Shared by the request path and the integrity probe.
pub(crate) fn request_id_echo(
    headers: &HeaderMap,
    request_id: Uuid,
    require: bool,
    success: bool,
) -> Result<(), EchoFailure> {
    match headers.get("x-request-id") {
        Some(v) => {
            let mut buf = Uuid::encode_buffer();
            if v.as_bytes() != request_id.hyphenated().encode_lower(&mut buf).as_bytes() {
                return Err(EchoFailure::Mismatch);
            }
            Ok(())
        }
        None if require && success => Err(EchoFailure::Missing),
        None => Ok(()),
    }
}

/// [`request_id_echo`] for a proxied request: a failure is a 502 (before
/// the status check, on every forwarded path, streaming or not).
fn check_request_id(
    headers: &HeaderMap,
    status: reqwest::StatusCode,
    request_id: Uuid,
    require: bool,
) -> Result<(), ApiError> {
    match request_id_echo(headers, request_id, require, status.is_success()) {
        Ok(()) => Ok(()),
        Err(EchoFailure::Mismatch) => {
            tracing::warn!(%request_id, "upstream x-request-id mismatch");
            Err(ApiError::upstream(StatusCode::BAD_GATEWAY))
        }
        Err(EchoFailure::Missing) => {
            tracing::warn!(%request_id, "upstream x-request-id missing (require_request_id_echo)");
            Err(ApiError::upstream(StatusCode::BAD_GATEWAY))
        }
    }
}

/// Output tokens estimated from a non-streaming response (~2 chars/token).
fn estimate_output_tokens(v: &Value) -> u64 {
    let chars: usize = v
        .get("choices")
        .and_then(Value::as_array)
        .map(|cs| {
            cs.iter()
                .map(|c| {
                    let msg = c
                        .pointer("/message/content")
                        .or_else(|| c.get("text"))
                        .and_then(Value::as_str)
                        .map_or(0, |s| s.chars().count());
                    let tools = c
                        .pointer("/message/tool_calls")
                        .map_or(0, |t| t.to_string().chars().count());
                    msg + tools
                })
                .sum()
        })
        .unwrap_or(0);
    chars.div_ceil(2) as u64
}

fn usage_total(v: &Value) -> Option<u64> {
    v.pointer("/usage/total_tokens").and_then(Value::as_u64)
}

async fn forward_models(
    state: &AppState,
    request_id: Uuid,
    key: Option<&crate::auth::KeyEntry>,
) -> Result<Response, ApiError> {
    let resp = upstream_request(state, Method::GET, "/v1/models", request_id)
        .send()
        .await
        .map_err(|e| map_send_error(&e))?;
    check_request_id(
        resp.headers(),
        resp.status(),
        request_id,
        state.config().upstream.require_request_id_echo,
    )?;
    if !resp.status().is_success() {
        return Err(upstream_error(resp).await);
    }
    let bytes = read_limited(resp).await?;
    let v: Value =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
    // Only allowlisted fields of each entry reach the client (RSP-4).
    let mut v = crate::response::rebuild_models(&v)
        .ok_or_else(|| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
    if let Some(k) = key.filter(|k| !k.allows_all_models()) {
        if let Some(data) = v.get_mut("data").and_then(Value::as_array_mut) {
            data.retain(|m| {
                m.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| k.allows_model(id))
            });
        }
    }
    Ok(json_response(StatusCode::OK, &v))
}

async fn forward_generation(
    state: &AppState,
    endpoint: Endpoint,
    path: &str,
    body: Bytes,
    stream: bool,
    ctx: InspectCtx,
    mut held: Held,
) -> Result<Response, ApiError> {
    // Upstream failures before any output: charge nothing.
    let release = |held: &mut Held| {
        if let Some(r) = held.reservation.take() {
            r.release();
        }
    };
    let sent = upstream_request(state, Method::POST, path, ctx.request_id)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::ACCEPT,
            if stream {
                "text/event-stream"
            } else {
                "application/json"
            },
        )
        .body(body)
        .send()
        .await;
    let resp = match sent {
        Ok(r) => r,
        Err(e) => {
            release(&mut held);
            return Err(map_send_error(&e));
        }
    };
    if let Err(e) = check_request_id(
        resp.headers(),
        resp.status(),
        ctx.request_id,
        state.config().upstream.require_request_id_echo,
    ) {
        release(&mut held);
        return Err(e);
    }
    if !resp.status().is_success() {
        release(&mut held);
        return Err(upstream_error(resp).await);
    }
    let is_sse = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));

    if stream && is_sse && endpoint.generates_text() {
        let Held {
            guard,
            permit,
            inflight,
            reservation,
            input_tokens,
            client_usage,
        } = held;
        // The meter settles the quota from the upstream chunks (ING-5) and
        // the in-flight slot is held until the body is done.
        let meter = StreamMeter::new(reservation, input_tokens);
        let inspector = StreamInspector::new(
            state.clone(),
            endpoint,
            Box::pin(resp.bytes_stream()),
            ctx,
            Some(guard),
            Some(permit),
        )
        .with_meter(meter, client_usage);
        let body = inspector.into_body_stream().map(move |item| {
            let _ = &inflight;
            item
        });
        return Ok((
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            )],
            Body::from_stream(body),
        )
            .into_response());
    }
    if is_sse {
        // SSE where none was requested (or for embeddings): refuse rather
        // than forwarding uninspected content.
        release(&mut held);
        return Err(ApiError::upstream(StatusCode::BAD_GATEWAY));
    }

    let bytes = read_limited(resp).await?;
    let mut v: Value =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
    if let Some(r) = held.reservation.take() {
        let actual = usage_total(&v)
            .unwrap_or_else(|| held.input_tokens.saturating_add(estimate_output_tokens(&v)));
        r.settle(actual);
    }
    if endpoint == Endpoint::Embeddings {
        // Rebuilt from the allowlist: no upstream free text (RSP-3).
        match crate::response::rebuild_embeddings(&v, ctx.model.as_deref()) {
            Some(rebuilt) => v = rebuilt,
            None => {
                drop(held);
                return Err(ApiError::upstream(StatusCode::BAD_GATEWAY));
            }
        }
    }
    if endpoint.generates_text()
        && inspect_json_response(state, endpoint, &ctx, &mut v)
            .await
            .is_err()
    {
        drop(held);
        return Err(ApiError::upstream(StatusCode::BAD_GATEWAY));
    }
    drop(held);
    Ok(json_response(StatusCode::OK, &v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::channel::mpsc;
    use futures::SinkExt;
    use std::convert::Infallible;

    type Tx = mpsc::Sender<Result<Bytes, Infallible>>;

    fn channel_body() -> (Tx, Body) {
        let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(16);
        (tx, Body::from_stream(rx))
    }

    const S: Duration = Duration::from_secs(1);
    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn request_id_echo_rules() {
        use reqwest::StatusCode as S;
        let id = Uuid::now_v7();
        let with = |v: &str| {
            let mut m = HeaderMap::new();
            m.insert("x-request-id", HeaderValue::from_str(v).unwrap());
            m
        };
        let ours = with(&id.to_string());
        let other = with(&Uuid::now_v7().to_string());
        let upper = with(&id.to_string().to_uppercase());
        let none = HeaderMap::new();
        let statuses = [
            S::OK,
            S::BAD_REQUEST,
            S::NOT_FOUND,
            S::INTERNAL_SERVER_ERROR,
        ];
        for require in [false, true] {
            for st in statuses {
                assert!(check_request_id(&ours, st, id, require).is_ok());
                // A present but wrong id fails on every status.
                assert!(check_request_id(&other, st, id, require).is_err());
                assert!(check_request_id(&upper, st, id, require).is_err());
            }
        }
        for st in statuses {
            assert!(check_request_id(&none, st, id, false).is_ok());
        }
        // Required: a 2xx without the id fails; an error status without it
        // passes on to the sanitized upstream error.
        let e = check_request_id(&none, S::OK, id, true).unwrap_err();
        assert_eq!(e.status, StatusCode::BAD_GATEWAY);
        for st in &statuses[1..] {
            assert!(check_request_id(&none, *st, id, true).is_ok(), "{st}");
        }
        assert_eq!(
            request_id_echo(&none, id, true, true),
            Err(EchoFailure::Missing)
        );
        assert_eq!(
            request_id_echo(&other, id, false, false),
            Err(EchoFailure::Mismatch)
        );
    }

    #[test]
    fn refused_methods_carry_allow() {
        use axum::http::Version;
        let r = refuse_method(Version::HTTP_11, false);
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(r.headers()[header::ALLOW], "GET, HEAD, POST");
        assert_eq!(r.headers()[header::CONNECTION], "close");
        let r = refuse_method(Version::HTTP_2, true);
        assert_eq!(r.headers()[header::ALLOW], "GET, HEAD, POST, OPTIONS");
        assert!(!r.headers().contains_key(header::CONNECTION));
    }

    #[test]
    fn upgrade_requests_detected() {
        let h = |pairs: &[(&'static str, &'static str)]| {
            let mut m = HeaderMap::new();
            for (k, v) in pairs {
                m.append(*k, HeaderValue::from_static(v));
            }
            m
        };
        assert!(wants_upgrade(&h(&[("upgrade", "h2c")])));
        assert!(wants_upgrade(&h(&[("upgrade", "websocket")])));
        assert!(wants_upgrade(&h(&[("connection", "keep-alive, Upgrade")])));
        assert!(wants_upgrade(&h(&[
            ("connection", "keep-alive"),
            ("connection", " UPGRADE ")
        ])));
        assert!(!wants_upgrade(&h(&[("connection", "keep-alive")])));
        assert!(!wants_upgrade(&h(&[("connection", "upgraded-thing")])));
        assert!(!wants_upgrade(&HeaderMap::new()));
    }

    #[tokio::test]
    async fn body_single_chunk_and_split() {
        let b = read_body(Body::from("hello"), 10, None, S, 0, S).await;
        assert_eq!(b.unwrap(), Bytes::from_static(b"hello"));
        let (mut tx, body) = channel_body();
        tokio::spawn(async move {
            for p in ["ab", "cd", "e"] {
                tx.send(Ok(Bytes::from_static(p.as_bytes()))).await.unwrap();
            }
        });
        let b = read_body(body, 10, Some(5), S, 0, S).await;
        assert_eq!(b.unwrap(), Bytes::from_static(b"abcde"));
        let b = read_body(Body::from("0123456789x"), 10, None, S, 0, S).await;
        assert_eq!(b.unwrap_err(), BodyError::TooLarge);
    }

    #[tokio::test]
    async fn body_total_timeout() {
        let (_tx, body) = channel_body();
        let b = read_body(body, 10, None, 100 * MS, 0, S).await;
        assert_eq!(b.unwrap_err(), BodyError::Timeout);
    }

    /// Below the floor after the grace period: cut while waiting, before
    /// the total timeout.
    #[tokio::test]
    async fn body_below_min_rate_after_grace() {
        let (mut tx, body) = channel_body();
        tokio::spawn(async move {
            tx.send(Ok(Bytes::from_static(b"x"))).await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(tx);
        });
        let t0 = std::time::Instant::now();
        // 1 byte at >= 1000 B/s: below the floor as soon as the grace ends.
        let b = read_body(body, 100, None, 5 * S, 1000, 150 * MS).await;
        assert_eq!(b.unwrap_err(), BodyError::TooSlow);
        assert!(t0.elapsed() < 2 * S, "{:?}", t0.elapsed());
    }

    /// A trickle that keeps the average above the floor completes.
    #[tokio::test]
    async fn body_trickle_above_min_rate_completes() {
        let (mut tx, body) = channel_body();
        tokio::spawn(async move {
            for _ in 0..6 {
                tx.send(Ok(Bytes::from(vec![b'a'; 100]))).await.unwrap();
                tokio::time::sleep(50 * MS).await;
            }
        });
        // 100 B / 50 ms = 2000 B/s against a 500 B/s floor.
        let b = read_body(body, 1000, None, 5 * S, 500, 100 * MS).await;
        assert_eq!(b.unwrap().len(), 600);
    }
}
