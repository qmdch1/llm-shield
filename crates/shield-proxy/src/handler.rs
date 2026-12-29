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
//!    Protocol upgrade requests (`Upgrade:` or `Connection: upgrade`)
//!    get 400, an aggregated event and (HTTP/1) a closed connection (D107;
//!    after the per-IP rate limit). The one exception is an HTTP/1.1
//!    offer to switch to `h2c` (sent by default by the JDK HttpClient on
//!    `http://` URLs): RFC 9110 7.8 lets a server ignore `Upgrade`, so
//!    [`ignore_h2c_offer`] drops `Upgrade: h2c`, `HTTP2-Settings` and
//!    their `Connection` tokens and the request is served as HTTP/1.1
//!    (step 0, before anything else looks at the headers). HTTP/2 never
//!    gets here: connection-specific headers make the stream malformed.
//!    `CONNECT` and `TRACE` get 405 with `Allow`, an aggregated event
//!    (`protocol_connect` / `method_not_allowed`) and (HTTP/1) a closed
//!    connection. Like refused upgrades they are not block-list strikes: a
//!    client with `HTTPS_PROXY` pointed at the API port by mistake must not
//!    lock itself out, and a refused tunnel gains an attacker nothing.
//!    Browser origin control + DNS-rebinding Host check (D106, after the
//!    per-IP rate limit; `/healthz` gets the Host check only); CORS
//!    preflights from allowlisted origins are answered here, the same way
//!    for every path (served or not: the answer does not tell them apart;
//!    a path that is not served raises its step-4 event without a strike).
//!    App origins
//!    (`null`, `file://`, `app://`...) with credentials are decided after
//!    authentication (a valid key or JWT passes).
//! 3. per-client in-flight cap (credentialed requests counted apart,
//!    against `max_inflight_per_client_authenticated`). With
//!    `auth.required: false`, anonymous requests are the normal traffic
//!    and meet the authenticated per-IP ceilings (rate and in-flight);
//!    failed credentials stay on the strict ones.
//!    Then (3a) the Cloudflare Access assertion (`auth.cloudflare_access`:
//!    required on every request but `/healthz` when set; refused like a
//!    wrong key) before the route is looked up, so the answer without a
//!    valid one is the same 401 for every path; a path that is not served
//!    still raises its step-4 event (one strike per request: a probe path
//!    earns its probe strike, not an authentication failure on top). CORS
//!    preflights carry no credentials and are answered at step 2, as
//!    without the section.
//!    Then (3b, `auth.check_before_routing`) step 5 itself, before the
//!    route, with the same rules: without valid credentials every path but
//!    `/healthz` gets the same answer, a path that is not served raises
//!    its step-4 event (a probe path with its one strike)
//! 4. path/method allowlist (probe events). With `upstream.flavor:
//!    ollama | auto`, Ollama's native routes map to the `/v1` endpoint whose
//!    pipeline inspects them (`crate::ollama`; `auto` is confirmed after
//!    authentication). The Responses API routes (`inbound.responses_api`,
//!    see `responses_api`): creation continues through steps 5-11 on a chat
//!    view of the request, the stored-response routes are answered after
//!    step 7
//! 5. API key / JWT auth (or, with `auth.cloudflare_access.key`, a valid
//!    assertion (3a) and no `Authorization` header, that key's policy for
//!    the assertion's identity). A valid key used from a client address outside
//!    its `auth.keys[].allowed_ips` (also the `auth.jwt.key` /
//!    `auth.cloudflare_access.key` policy key of a verified user) is answered and counted exactly like a wrong key (401
//!    `invalid_api_key`, `record_auth_failure`, the per-IP rate limit) and
//!    recorded as `key_ip_not_allowed` with the key id (see
//!    [`RULE_KEY_IP_NOT_ALLOWED`])
//! 6. block list (key/user)
//! 7. per-user (key + user) and per-key rate limits; JWT users each get
//!    a bucket at the policy key's rate (optional `jwt_org_rpm` ceiling)
//! 8. body limits (`inbound.media.max_body_kb` for chat bodies with
//!    images / audio / files), request-body memory budget, strict JSON,
//!    validation, global concurrency (after the body), RBAC
//! 9. cumulative principal risk (D45), media inspection (every image,
//!    audio clip and file is inspected inside Shield: refused when it
//!    cannot be, its text joins the carrying message's segments, hidden
//!    content signals become blocking findings, the body is rewritten to
//!    what was inspected; see `crate::media_inspect`), tool hygiene +
//!    inbound detectors, oracle-probing check (D75) -> policy. A fail-closed block caused by
//!    detector failures alone is 503 `inspection_unavailable` with
//!    `Retry-After` (413 `inspection_budget_exceeded` for the byte
//!    allowance), never a block-list violation. A request that gets no
//!    inspection slot in time (`inbound.inspect_concurrency`) is answered
//!    503 `inspection_busy` whatever `failure_policy` says (see
//!    [`inspection_busy`]).
//!    Then (9b) request-side DLP (`inbound.dlp`, see `crate::prompt_dlp`):
//!    judged `block` matches answer 403 `sensitive_data_blocked` naming the
//!    kinds found, `redact` rewrites the forwarded body, `alert` records.
//!    Never a block-list strike or a risk verdict; an attack block takes
//!    precedence; applies under `inbound.action: off` too (shadow mode and
//!    `inbound.action: alert` only record).
//! 10. token quota reservation
//! 11. forward upstream (cache salt, decoy tool, response inspection)
//!
//! Every response gets `Cache-Control: no-store` (`no-store, no-cache` for
//! event streams) and `Vary` (D105); on a TLS connection with
//! `tls.hsts_max_age_s > 0` also `Strict-Transport-Security` (never on
//! plain HTTP: browsers ignore it there, and it must not suggest that the
//! plaintext listener is protected).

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
use crate::client_ip::{in_nets, resolve_source_checked};
use crate::error::ApiError;
use crate::origin::{BrowserGuard, Rejection};

use crate::inspect_gate::{Admission, Busy};
use crate::pipeline::{
    inbound_raw_text, inbound_text_only, run_inbound_gated, ModelInputs, PassTimeouts, Slots,
};
use crate::quota::{Reservation, StreamMeter};
use crate::ratelimit::CounterGuard;
use crate::request::{prepare_with, Endpoint, Limits};
use crate::response::inspect_json_response;
use crate::sse::StreamInspector;
use crate::state::AppState;
use shield_config::InboundAction;

/// Largest upstream `GET /v1/models` body accepted. Non-streaming
/// generation and embedding responses are limited by
/// `upstream.max_response_mb` instead.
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
/// A valid API key (or the `auth.jwt.key` policy key of a JWT user) used
/// from a client address outside the key's `auth.keys[].allowed_ips`, or
/// from an unknown address. The client gets the wrong-key answer; the
/// event (category `auth_failure`, severity medium, the key id in
/// `source.key_id`) and the access record carry the real reason.
pub const RULE_KEY_IP_NOT_ALLOWED: &str = "key_ip_not_allowed";

/// No inspection slot came free in time (`inbound.inspect_concurrency`).
pub(crate) const RULE_INSPECTION_BUSY: &str = "inspection_busy";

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
    RULE_KEY_IP_NOT_ALLOWED,
    crate::origin::RULE_CROSS_SITE,
    crate::origin::RULE_NULL,
    crate::origin::RULE_HOST,
    RULE_MAX_CONNECTIONS,
    RULE_MAX_CONNECTIONS_PER_IP,
    RULE_H2_STREAM_FLOOD,
    RULE_SLOW_BODY,
    RULE_UPGRADE,
    RULE_CONNECT,
    crate::responses_api::RULE_NOT_FOUND,
    // Media inspection the server cannot do right now (load, models).
    "media_inspection_unavailable",
    "media_inspection_busy",
    "media_inspection_timeout",
    RULE_INSPECTION_BUSY,
];

/// Grace period before `inbound.http.min_body_rate_bps` is enforced.
const BODY_RATE_GRACE: Duration = Duration::from_secs(5);

/// Transport events raised by the listener outside any request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnEvent {
    /// `inbound.http.max_connections` reached: accepting is paused.
    MaxConnections,
    /// `inbound.http.max_connections_per_ip` reached: the connection is
    /// answered with `429 Too Many Requests` (`Retry-After: 1`) and closed
    /// (closed at once only when too many over-cap connections are being
    /// answered already, see `server::OVER_CAP_RESPONDERS`).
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
    // Ollama's native routes answer errors in Ollama's shape.
    let native_errors = crate::ollama::native_error_format(state.config(), req.uri().path());
    let hsts = hsts_value(state.config(), req.extensions().get::<ConnInfo>());
    // The access record of this request, written when the response is
    // finished, or when this future is dropped without one: the client
    // hung up (`crate::access`). Not for the liveness path, and not when
    // nobody records.
    let recorders = &state.registry().recorders;
    let pending = (!recorders.is_empty() && req.uri().path() != HEALTH_PATH).then(|| {
        state.inner.access.begin(
            request_id,
            req.method().as_str(),
            req.uri().path(),
            peer_of(&req),
            recorders.clone(),
        )
    });
    // An app origin (desktop client) accepted after authentication.
    let mut cors_app = None;
    // The error code of a refusal (the access record's verdict).
    let mut refused = None;
    // Kill switch: the request stops wherever it waits once a halt or a
    // block covers it (`crate::halt`).
    let scope = crate::halt::RequestScope::new(&state.inner.halt, request_id, peer_of(&req));
    let handler = handle_inner(&state, request_id, &guard, req, &mut cors_app, &scope);
    let mut resp = match scope.race(handler, &state.config().messages).await {
        Ok(r) => r,
        Err(e) => {
            refused = Some(e.code);
            if native_errors {
                crate::ollama::error_response(e)
            } else {
                e.into_response()
            }
        }
    };
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&request_id.to_string()) {
        h.insert("x-request-id", v);
    }
    // `no-cache` too for event streams: some intermediaries (and EventSource
    // clients) only honour that one for SSE.
    let sse = h
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().starts_with("text/event-stream"));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if sse {
            "no-store, no-cache"
        } else {
            "no-store"
        }),
    );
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
    if let Some(v) = hsts {
        h.insert(header::STRICT_TRANSPORT_SECURITY, v);
    }
    match pending {
        Some(pending) => {
            let status = resp.status().as_u16();
            resp.map(|body| pending.respond(body, status, refused))
        }
        None => resp,
    }
}

/// Most bytes of a request body kept as raw evidence (its beginning).
const RAW_EVIDENCE_MAX_BYTES: usize = 1024 * 1024;

/// Keeps the raw body of a request whose attack detection is about to
/// publish an event, when a recorder stores raw bodies (the history store
/// with `history.store_raw`, encrypted): what was sent, for the review of
/// a block or an alert. Called before the event is published, so the
/// stored event refers to it. At most the first
/// [`RAW_EVIDENCE_MAX_BYTES`]. Never for request-side DLP events: those
/// bodies are the personal data the check exists to keep out.
fn store_raw_evidence(state: &AppState, request_id: Uuid, body: &[u8]) {
    let recorders = &state.registry().recorders;
    if !recorders.iter().any(|r| r.stores_raw()) {
        return;
    }
    let body = &body[..body.len().min(RAW_EVIDENCE_MAX_BYTES)];
    for r in recorders.iter().filter(|r| r.stores_raw()) {
        r.store_raw(request_id, body);
    }
}

/// `Strict-Transport-Security` for a request on `conn`: only when the
/// connection is TLS and `tls.hsts_max_age_s > 0`.
fn hsts_value(cfg: &shield_config::Config, conn: Option<&ConnInfo>) -> Option<HeaderValue> {
    let max_age = cfg.tls.as_ref()?.hsts_max_age_s;
    if max_age == 0 || !conn.is_some_and(|c| c.tls) {
        return None;
    }
    HeaderValue::from_str(&format!("max-age={max_age}")).ok()
}

use crate::client_ip::is_anonymous_unresolved as anonymous_unresolved;

/// The owner of the Responses API state of a request (stored responses,
/// `previous_response_id`): its principal. An [`anonymous_unresolved`]
/// client gets an owner of this request alone, so no other client of the
/// proxy can retrieve, cancel, delete or continue its responses (the
/// client resends its history instead of continuing by id).
fn responses_owner(source: &Source, request_id: Uuid) -> String {
    let p = crate::tenant::principal(source);
    if anonymous_unresolved(source) {
        format!("{p}|unresolved:{request_id}")
    } else {
        p
    }
}

/// The source the prefix-cache salt (D112) is derived from: an
/// [`anonymous_unresolved`] client gets a salt of this request alone, so
/// it shares no upstream prefix cache with the other clients of the proxy
/// (cache hits are visible in response times).
fn salt_source(source: &Source, request_id: Uuid) -> std::borrow::Cow<'_, Source> {
    if anonymous_unresolved(source) {
        let mut s = source.clone();
        s.key_id = Some(format!("unresolved:{request_id}"));
        std::borrow::Cow::Owned(s)
    } else {
        std::borrow::Cow::Borrowed(source)
    }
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

    /// Informational event for a request that is forwarded (e.g. media
    /// that cannot be inspected), aggregated per client address and rule
    /// like [`Ctx::gated_alert`]. Never a strike.
    async fn gated_info(&self, rule_id: &'static str, reason: &str, evidence: String) {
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
        // Score 0: an observation, not evidence of an attack.
        let finding = Finding::new(
            DETECTOR,
            rule_id,
            Category::Other(rule_id.into()),
            DetMethod::Deterministic,
            0.0,
        )
        .with_stage(Stage::RequestPrompt)
        .with_evidence(evidence);
        let ev = self
            .event(
                EventKind::InboundAlert,
                Stage::RequestPrompt,
                Action::AllowWithAlert,
            )
            .with_severity(Severity::Info)
            .with_findings(vec![finding])
            .with_reason(reason);
        self.state.registry().publish(&ev).await;
    }

    /// Alert for medium media signals (suspicious structure that the
    /// re-encoding removed), aggregated per client address like
    /// [`Ctx::gated_alert`]: chat clients resend the same image every turn.
    async fn media_alert(&self, findings: Vec<Finding>, model: Option<String>) {
        let Some(suppressed) = self.gate("media_signal") else {
            return;
        };
        let reason = if suppressed > 0 {
            format!("suspicious media structure (+{suppressed} similar suppressed)")
        } else {
            "suspicious media structure".to_string()
        };
        let ev = self
            .event(
                EventKind::InboundAlert,
                Stage::RequestPrompt,
                Action::AllowWithAlert,
            )
            .with_severity(Severity::Medium)
            .with_model(model)
            .with_findings(findings)
            .with_reason(reason);
        self.state.registry().publish(&ev).await;
    }

    /// Inspection slots for this request, taken for the identity the
    /// per-user / per-key / per-IP limits use (authenticated user, else
    /// key, else client address with the IPv6 prefix of the limits).
    fn inspection_slots(&self) -> Admission<'_> {
        let ib = &self.state.config().inbound;
        let s = &self.source;
        let who = if s.key_id.is_none() && s.user_id.is_none() {
            let ip = crate::ratelimit::ip_key(&s.client_ip, ib.rate_limit.ipv6_prefix);
            format!("ip:{ip}")
        } else {
            crate::tenant::principal(s)
        };
        Admission {
            gate: &self.state.inner.inspect_gate,
            who: who.into(),
            wait: Duration::from_millis(ib.inspect_queue_wait_ms),
        }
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

/// A valid key refused because of the client address (step 5).
struct NetworkRefusal {
    /// The request's source with the key id (and, for a JWT user, the
    /// user id): who the event and the access record name.
    who: Source,
    /// The resolved client address; `None` when unknown.
    client: Option<IpAddr>,
    /// The key is the policy key of a verified user: the setting that
    /// names it (`auth.jwt.key`, `auth.cloudflare_access.key`).
    policy_of: Option<&'static str>,
}

impl NetworkRefusal {
    fn reason(&self) -> String {
        let key = self.who.key_id.as_deref().unwrap_or("-");
        let whose = match self.policy_of {
            Some("auth.jwt.key") => format!("api key {key} (auth.jwt.key policy of a jwt user)"),
            Some(setting) => format!("api key {key} ({setting} policy of a verified user)"),
            None => format!("api key {key}"),
        };
        match self.client {
            Some(ip) => format!(
                "{whose} used from {ip}, outside the networks the key is limited to \
                 (auth.keys[].allowed_ips)"
            ),
            None => format!(
                "{whose} used from an unknown client address; the key is limited to \
                 auth.keys[].allowed_ips"
            ),
        }
    }
}

/// The event of a request to a path Shield does not serve (step 4; step
/// 3a for a request without a valid Cloudflare Access assertion; step 5
/// with `auth.check_before_routing`; a CORS preflight at step 2):
/// `admin_endpoint_probe` (a block-list violation) for paths only an
/// attacker asks for, `path_not_allowed` for the others (see
/// `crate::probe`). Returns whether a strike was recorded.
///
/// A CORS preflight (`preflight`) is sent by a browser for a page, so it
/// earns its address no strike (like an origin rejection): the event is
/// raised, marked.
async fn unserved_path_event(
    cx: &Ctx<'_>,
    method: &Method,
    headers: &HeaderMap,
    tls: Option<bool>,
    auth_required: bool,
    preflight: bool,
) -> bool {
    match crate::probe::classify(&cx.path) {
        crate::probe::ProbeClass::Probe if preflight => {
            cx.transport_event_full(
                DETECTOR,
                Category::AdminEndpointProbe,
                "admin_endpoint_probe",
                Severity::High,
                "admin endpoint probe (CORS preflight from a browser: no strike)",
                Some("(cors preflight, no strike)"),
                false,
                false,
            )
            .await;
            false
        }
        // A request a web page can make a visitor's browser send (plain
        // HTTP, no required authentication, a browser's own shape)
        // earns its address no strike: the event is raised, marked.
        crate::probe::ProbeClass::Probe
            if crate::probe::strike_exempt(tls, auth_required, method, headers) =>
        {
            cx.transport_event_full(
                DETECTOR,
                Category::AdminEndpointProbe,
                "admin_endpoint_probe",
                Severity::High,
                "admin endpoint probe (browser-shaped request on a plain-HTTP listener \
                 without required authentication: no strike)",
                Some("(browser-shaped, no strike)"),
                false,
                false,
            )
            .await;
            false
        }
        crate::probe::ProbeClass::Probe => {
            cx.transport_event(
                Category::AdminEndpointProbe,
                "admin_endpoint_probe",
                Severity::High,
                "admin endpoint probe",
                true,
            )
            .await;
            true
        }
        // Health / discovery polls of chat front-ends: informational.
        crate::probe::ProbeClass::Discovery => {
            cx.transport_event(
                Category::PathNotAllowed,
                "path_not_allowed",
                Severity::Info,
                "path not allowed (health / discovery endpoint)",
                false,
            )
            .await;
            false
        }
        crate::probe::ProbeClass::Other => {
            cx.transport_event(
                Category::PathNotAllowed,
                "path_not_allowed",
                Severity::Low,
                "path not allowed",
                false,
            )
            .await;
            false
        }
    }
}

/// Whether Shield serves `path` (any method): an `inbound.allowed_paths`
/// endpoint, an Ollama native route (`upstream.flavor`) or a Responses API
/// route. A wrong method on a served path is a 405, not a 404.
fn serves_path(path: &str, cfg: &shield_config::Config) -> bool {
    (Endpoint::from_path(path).is_some() && cfg.inbound.allowed_paths.iter().any(|p| p == path))
        || crate::ollama::route(cfg, path).is_some()
        || crate::responses_api::Route::is_served_path(path, cfg)
}

/// The step 5 refusal of presented credentials. A wrong, disabled or
/// expired key, a refused JWT (`network: None`) and a valid key from a
/// forbidden network (`Some`) get the same answer (401 `invalid_api_key`,
/// 429 once the per-IP bucket is empty) and the same accounting
/// (`record_auth_failure`, the per-IP bucket, a resulting block); only the
/// event differs: `auth_failure` (low) or [`RULE_KEY_IP_NOT_ALLOWED`]
/// (medium, the key id, the client address in the reason). Both are
/// aggregated per client address and rule (OPS-1); the rules have gates
/// of their own, so a wrong key sent first does not hide a stolen one.
/// `count: false` leaves the failure off the block list (the event is
/// still raised): the request to a path Shield does not serve already
/// earned its probe strike, and one request earns one strike.
async fn refuse_credentials(
    cx: &Ctx<'_>,
    presents_token: bool,
    network: Option<NetworkRefusal>,
    count: bool,
) -> ApiError {
    let state = cx.state;
    let source = &cx.source;
    let block = if count {
        state.registry().blocklist.record_auth_failure(source).await
    } else {
        None
    };
    // Failed credentials count against the per-IP bucket (before
    // authentication they only met the credentialed ceiling).
    let err = match presents_token.then(|| state.inner.limits.check_ip(&source.client_ip)) {
        Some(Err(retry)) => ApiError::rate_limited(retry),
        _ => ApiError::unauthorized(),
    };
    let rule = if network.is_some() {
        RULE_KEY_IP_NOT_ALLOWED
    } else {
        "auth_failure"
    };
    let admitted = cx.gate(rule);
    if admitted.is_none() && block.is_none() {
        return err;
    }
    let ev = match network {
        None => {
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
                .with_findings(vec![finding]);
            match admitted {
                Some(n) if n > 0 => {
                    ev.with_reason(format!("authentication failed (+{n} similar suppressed)"))
                }
                _ => ev,
            }
        }
        Some(refusal) => {
            let mut reason = refusal.reason();
            let mut evidence = match refusal.client {
                Some(ip) => format!("{} client={ip}", truncate_path(&cx.path)),
                None => format!("{} client=unknown", truncate_path(&cx.path)),
            };
            if let Some(n) = admitted.filter(|&n| n > 0) {
                reason.push_str(&format!(" (+{n} similar suppressed)"));
                evidence.push_str(&format!(" (+{n} similar suppressed)"));
            }
            let finding =
                Finding::deterministic(DETECTOR, RULE_KEY_IP_NOT_ALLOWED, Category::AuthFailure)
                    .with_stage(Stage::Transport)
                    .with_evidence(evidence);
            SecurityEvent::new(
                EventKind::InboundBlocked,
                refusal.who,
                Stage::Transport,
                Action::Block {
                    reason: "api key not allowed from this network".into(),
                },
            )
            .with_request(cx.request_id, cx.path.clone())
            .with_severity(Severity::Medium)
            .with_findings(vec![finding])
            .with_reason(reason)
        }
    };
    let ev = ev.with_block(block.clone());
    state.registry().publish(&ev).await;
    cx.publish_quarantine(block).await;
    err
}

/// The principal step 5 proved: the API key (none for an anonymous request
/// with `auth.required: false`) and the user whose verified identity (JWT
/// or Cloudflare Access) selected a policy key.
struct Authenticated {
    key: Option<crate::auth::KeyEntry>,
    jwt_user: Option<String>,
}

/// Why step 5 refused a request.
enum Refused {
    /// The client address is blocked and the request proved no identity
    /// that could lift it (step 6 judges valid credentials).
    Blocked,
    /// Missing, wrong, disabled or expired credentials, a refused JWT
    /// (`None`), or a valid key from a forbidden network (`Some`).
    Credentials(Option<Box<NetworkRefusal>>),
}

impl Refused {
    /// The answer, with its accounting ([`refuse_credentials`]). `count`:
    /// record the authentication failure on the block list (false when the
    /// request already earned a probe strike for the same path).
    async fn answer(
        self,
        cx: &Ctx<'_>,
        cfg: &shield_config::Config,
        presents_token: bool,
        count: bool,
    ) -> ApiError {
        match self {
            Refused::Blocked => ApiError::blocked(&cfg.messages),
            Refused::Credentials(network) => {
                refuse_credentials(cx, presents_token, network.map(|n| *n), count).await
            }
        }
    }
}

/// Step 5: authenticates the request.
/// JWT bearer tokens (D13) carry the policy of `auth.jwt.key`. A key's
/// `allowed_ips` meet the resolved client address `client` (the peer, or
/// the forwarded address behind a trusted proxy); a request without
/// connection info has no known address (`None`), so a key with networks
/// fails closed there. `cf_user`: the verified Cloudflare Access identity
/// (step 3a).
#[allow(clippy::too_many_arguments)]
async fn authenticate(
    state: &AppState,
    cfg: &shield_config::Config,
    headers: &HeaderMap,
    source: &Source,
    client: Option<IpAddr>,
    cf_user: Option<&String>,
    ip_blocked: bool,
    trace: Option<&Arc<crate::access::Trace>>,
) -> Result<Authenticated, Refused> {
    // `auth.cloudflare_access.key`: a request with a valid assertion and
    // no `Authorization` header is served under that key's policy as the
    // assertion's identity (like a JWT user under `auth.jwt.key`).
    let cf_policy_key = cfg
        .auth
        .cloudflare_access
        .as_ref()
        .and_then(|c| c.key.as_deref())
        .filter(|_| cf_user.is_some() && !headers.contains_key(header::AUTHORIZATION));
    // The user whose verified identity selected the policy key (JWT or
    // Cloudflare Access), and which section named that key.
    let mut jwt_user = None;
    let mut policy_of = "auth.jwt.key";
    let outcome = match (
        &state.inner.jwt,
        crate::auth::Authenticator::bearer(headers),
    ) {
        (Some(jwt), Some(token)) if crate::jwt::looks_like_jwt(token) => {
            match jwt.verify(token).await {
                Ok(user) => {
                    let outcome = cfg.auth.jwt.as_ref().map_or(AuthOutcome::Failed, |j| {
                        state.inner.auth.policy_key(&j.key, client)
                    });
                    if matches!(
                        outcome,
                        AuthOutcome::Ok(_) | AuthOutcome::KeyIpNotAllowed(_)
                    ) {
                        jwt_user = Some(user);
                    }
                    outcome
                }
                Err(e) => {
                    tracing::debug!(error = %e, "JWT rejected");
                    AuthOutcome::Failed
                }
            }
        }
        _ => match (cf_policy_key, cf_user) {
            (Some(k), Some(user)) => {
                let outcome = state.inner.auth.policy_key(k, client);
                if matches!(
                    outcome,
                    AuthOutcome::Ok(_) | AuthOutcome::KeyIpNotAllowed(_)
                ) {
                    jwt_user = Some(user.clone());
                    policy_of = "auth.cloudflare_access.key";
                }
                outcome
            }
            _ => state.inner.auth.authenticate_from(headers, client),
        },
    };
    match outcome {
        AuthOutcome::Ok(idx) => Ok(Authenticated {
            key: Some(state.inner.auth.key(idx).clone()),
            jwt_user,
        }),
        AuthOutcome::Anonymous if ip_blocked => Err(Refused::Blocked),
        AuthOutcome::Anonymous => Ok(Authenticated {
            key: None,
            jwt_user,
        }),
        AuthOutcome::Failed | AuthOutcome::KeyIpNotAllowed(_) if ip_blocked => {
            Err(Refused::Blocked)
        }
        AuthOutcome::Failed => Err(Refused::Credentials(None)),
        // Answered and counted exactly like a wrong key; recorded with the
        // real reason and the key id (the event and the access record).
        AuthOutcome::KeyIpNotAllowed(idx) => {
            let k = state.inner.auth.key(idx);
            let mut who = source.clone();
            who.key_id = Some(k.id.clone());
            who.user_id = jwt_user
                .as_deref()
                .map(crate::auth::escape_principal_id)
                .filter(|u| !u.is_empty());
            if let Some(t) = trace {
                t.set_source(&who);
            }
            Err(Refused::Credentials(Some(Box::new(NetworkRefusal {
                who,
                client,
                policy_of: jwt_user.is_some().then_some(policy_of),
            }))))
        }
    }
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

/// 404 that lists the served routes (`inbound.allowed_paths`, the Responses
/// API routes when served) and points Ollama / Responses API clients at the
/// OpenAI-compatible routes.
fn route_not_found(path: &str, inbound: &shield_config::InboundConfig) -> ApiError {
    let mut routes: Vec<String> = inbound
        .allowed_paths
        .iter()
        .filter_map(|p| Endpoint::from_path(p).map(|e| format!("{} {p}", e.method())))
        .collect();
    routes.extend(crate::responses_api::route_list(inbound));
    let hint = if path.starts_with("/api/") {
        " Ollama clients: use the OpenAI-compatible base URL ending in /v1 \
         (Ollama's native /api/* routes are served only with upstream.flavor: ollama; \
         model management routes never)."
    } else if path.starts_with("/v1/responses") {
        crate::responses_api::not_found_hint(inbound)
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

/// No inspection slot came free within `inbound.inspect_queue_wait_ms`, so
/// the request was not inspected. Flow control, not a detector failure: it
/// is refused whatever `failure_policy` says, without a strike or a risk
/// score. With `shadow` nothing is refused: `Ok`, and a `system.degraded`
/// event says that the inspection was skipped. Both events are aggregated
/// per client address like the other load refusals ([`AGGREGATED_RULES`]).
async fn inspection_busy(
    cx: &Ctx<'_>,
    model: Option<String>,
    shadow: bool,
) -> Result<(), ApiError> {
    let category = Category::Other(RULE_INSPECTION_BUSY.into());
    if !shadow {
        cx.transport_event(
            category,
            RULE_INSPECTION_BUSY,
            Severity::Low,
            RULE_INSPECTION_BUSY,
            false,
        )
        .await;
        return Err(ApiError::inspection_busy());
    }
    let Some(suppressed) = cx.gate(RULE_INSPECTION_BUSY) else {
        return Ok(());
    };
    let mut reason = "inspection skipped: no inspection slot came free in time \
                      (inbound.inspect_concurrency, inbound.inspect_queue_wait_ms)"
        .to_string();
    if suppressed > 0 {
        reason.push_str(&format!(" (+{suppressed} similar suppressed)"));
    }
    let finding = Finding::deterministic(DETECTOR, RULE_INSPECTION_BUSY, category)
        .with_stage(Stage::RequestPrompt)
        .with_evidence(reason.clone());
    let ev = cx
        .event(
            EventKind::SystemDegraded,
            Stage::RequestPrompt,
            Action::Allow,
        )
        .with_severity(Severity::High)
        .with_model(model)
        .with_findings(vec![finding])
        .with_shadow(true)
        .with_reason(reason);
    cx.state.registry().publish(&ev).await;
    Ok(())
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
    scope: &crate::halt::RequestScope,
) -> Result<Response, ApiError> {
    let mut req = req;
    ignore_h2c_offer(req.version(), req.headers_mut());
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
    let (mut source, unresolved) =
        resolve_source_checked(peer, req.headers(), &cfg.auto_block.trusted_proxies);
    if unresolved {
        if let Some(n) = FORWARDED_LOG.admit() {
            tracing::warn!(
                suppressed = n,
                proxy = %source.peer_ip,
                "a trusted proxy sent an X-Forwarded-For entry that is not an address \
                 (such as `unknown`): the client is unknown, so the request does not pass \
                 inbound.ip_allow or a key's allowed_ips on the proxy's behalf; configure the \
                 proxy to send the client address (Squid: forwarded_for on)"
            );
        }
    }
    let mut cx = Ctx {
        state,
        request_id,
        path: path.clone(),
        source: source.clone(),
    };
    // The access record's identity: the addresses now, key and user once
    // they are authenticated.
    let trace = state.inner.access.get(&request_id);
    if let Some(t) = &trace {
        t.set_source(&source);
    }

    // 2. Static IP allow/deny lists (D3), the block list (IP only), the
    // per-IP rate limit.
    // Addresses are canonical and nets in IPv4-mapped form match their
    // IPv4 addresses (`client_ip::net_contains`).
    let ib = &cfg.inbound;
    let denied = in_nets(&source.client_ip, &ib.ip_deny) || in_nets(&source.peer_ip, &ib.ip_deny);
    // Both the (XFF-derived) client and the peer must be allowed: a client
    // behind a trusted proxy cannot choose an allowlisted address, and a
    // direct peer cannot pass on a forged client address alone.
    // A client a trusted proxy could not name (an unreadable
    // `X-Forwarded-For` entry) is not inside the list on the proxy's
    // behalf.
    let not_allowed = !ib.ip_allow.is_empty()
        && (unresolved
            || !(in_nets(&source.client_ip, &ib.ip_allow)
                && in_nets(&source.peer_ip, &ib.ip_allow)));
    if denied || not_allowed {
        cx.transport_event(
            Category::Other("ip_denied".into()),
            "ip_denied",
            Severity::Low,
            "client ip not allowed",
            false,
        )
        .await;
        return Err(ApiError::blocked(&cfg.messages));
    }
    // Pre-auth block list check (IP principal) for every request. A
    // request that presents credentials may continue only to prove them:
    // a VALID credential is then checked against its own identity (step 6),
    // so blocks earned by unauthenticated traffic from a shared IP (NAT,
    // proxy) never lock out valid keys. Any invalid credential (bogus key,
    // `Basic ...`) on a blocked IP ends in 403 at step 5.
    // A Cloudflare Access assertion is a credential too (when the section
    // is set): it is proven at step 5.
    let presents_token = req
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION)
        || (state.inner.cf_access.is_some()
            && req
                .headers()
                .contains_key(shield_config::CF_ACCESS_ASSERTION_HEADER));
    let ip_blocked = state
        .registry()
        .blocklist
        .is_blocked(&source)
        .await
        .is_some();
    if ip_blocked && !presents_token {
        return Err(ApiError::blocked(&cfg.messages));
    }

    // Per-IP rate limit, before anything that can emit an event, so an
    // unauthenticated flood is throttled before it reaches the event
    // pipeline (OPS-1). Requests that present credentials only meet the
    // much higher per-IP ceiling here (a whole organisation behind one
    // NAT / proxy address); their keys and users have buckets of their
    // own (step 7), and failed credentials are charged to the per-IP
    // bucket after authentication (step 5). With `auth.required: false`,
    // requests without credentials are the normal traffic (one front-end
    // backend may serve a whole office) and meet the same ceilings; only
    // failed credentials stay on the strict per-IP limits.
    let anonymous_normal = !cfg.auth.required;
    let ip_check = if presents_token || anonymous_normal {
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
        // Every path: the answer must not tell served paths from others.
        let preflight = crate::origin::is_preflight(&method, req.headers());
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
        // CORS preflight (carries no credentials): answered before auth,
        // the same way for every path (a served one, an unknown one), so
        // the answer does not tell which paths exist; the request that
        // follows meets the route and authentication. A path Shield does
        // not serve still raises its step-4 event (no strike: a browser
        // sends preflights for a page). Without an allowlisted origin
        // (alert mode) the answer has no CORS headers, so the browser
        // fails it.
        if preflight {
            if !serves_path(&path, cfg) {
                let tls = req.extensions().get::<ConnInfo>().map(|c| c.tls);
                unserved_path_event(&cx, &method, req.headers(), tls, cfg.auth.required, true)
                    .await;
            }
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
    // (many users behind one address); so are anonymous requests when
    // authentication is not required.
    let inflight = if presents_token || anonymous_normal {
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

    // 3a. Cloudflare Access (`auth.cloudflare_access`): every request
    // needs a valid assertion, before the route is looked up and in
    // addition to the credentials of step 5. A missing or invalid one is
    // answered and counted like a wrong key, whatever else the request
    // carries (fail closed: no keys, a key fetch that failed, an unknown
    // `kid`, a bad claim), and whether or not Shield serves the path: a
    // client without an assertion gets the same 401 for every path, so it
    // learns nothing about which ones exist. A path that is not served
    // still raises its step-4 event (`admin_endpoint_probe` for paths only
    // an attacker asks for). `/healthz` is never asked for an assertion
    // (load balancers; step 0 answers `GET` / `HEAD`, other methods get
    // the step-4 404).
    let mut cf_user = None;
    if let Some(cf) = state
        .inner
        .cf_access
        .as_ref()
        .filter(|_| path != HEALTH_PATH)
    {
        if let Some(token) = cf_access_assertion(req.headers()) {
            match cf.verify(token).await {
                Ok(user) => cf_user = Some(user),
                Err(e) => tracing::debug!(error = %e, "Cloudflare Access assertion rejected"),
            }
        }
        if cf_user.is_none() {
            // One strike per request: a probe path earns its probe strike
            // and the refusal is not counted as an authentication failure
            // on top of it (the `auth_failure` event is still raised).
            let struck = !serves_path(&path, cfg) && {
                let tls = req.extensions().get::<ConnInfo>().map(|c| c.tls);
                unserved_path_event(&cx, &method, req.headers(), tls, cfg.auth.required, false)
                    .await
            };
            if ip_blocked {
                return Err(ApiError::blocked(&cfg.messages));
            }
            return Err(refuse_credentials(&cx, presents_token, None, !struck).await);
        }
    }

    // A key's `allowed_ips` meet the resolved client address (the peer, or
    // the forwarded address behind a trusted proxy); a request without
    // connection info has no known address, so a key with networks fails
    // closed (step 5).
    let client = (!source.peer_ip.is_unspecified() && !unresolved).then_some(source.client_ip);
    // `auth.check_before_routing`: step 5 runs here, before the route is
    // looked up, like the assertion check of step 3a: without valid
    // credentials every path but `/healthz` gets the same answer (a
    // served path, a wrong method on it, an unknown path), and a path
    // that is not served still raises its step-4 event, a probe path
    // with its one strike instead of an authentication failure.
    let early = if cfg.auth.check_before_routing && path != HEALTH_PATH {
        match authenticate(
            state,
            cfg,
            req.headers(),
            &source,
            client,
            cf_user.as_ref(),
            ip_blocked,
            trace.as_ref(),
        )
        .await
        {
            Ok(a) => Some(a),
            Err(refused) => {
                let struck = !serves_path(&path, cfg) && {
                    let tls = req.extensions().get::<ConnInfo>().map(|c| c.tls);
                    unserved_path_event(&cx, &method, req.headers(), tls, cfg.auth.required, false)
                        .await
                };
                return Err(refused.answer(&cx, cfg, presents_token, !struck).await);
            }
        }
    } else {
        None
    };

    // Responses API routes (`inbound.responses_api`): creation runs the chat
    // pipeline below on a chat view of the request (`responses_api`); the
    // stored-response routes are answered after step 7.
    let responses = match crate::responses_api::Route::parse(&path, &method, cfg) {
        Some(Ok(route)) => Some(route),
        Some(Err(allow)) => {
            cx.transport_event(
                Category::ProtocolViolation,
                RULE_METHOD_NOT_ALLOWED,
                Severity::Low,
                "method not allowed",
                false,
            )
            .await;
            let allow = if guard.enabled() {
                format!("{allow}, OPTIONS")
            } else {
                allow.to_string()
            };
            let mut resp = ApiError::method_not_allowed().into_response();
            if let Ok(v) = HeaderValue::from_str(&allow) {
                resp.headers_mut().insert(header::ALLOW, v);
            }
            return Ok(resp);
        }
        None => None,
    };

    // 4. Path / method allowlist. Ollama's native routes
    // (`upstream.flavor: ollama | auto`) map to the `/v1` endpoint whose
    // pipeline inspects them (`crate::ollama`).
    let native = crate::ollama::route(cfg, &path);
    let endpoint = Endpoint::from_path(&path)
        .filter(|_| cfg.inbound.allowed_paths.contains(&path))
        .or_else(|| native.map(crate::ollama::Route::endpoint))
        .or(responses.as_ref().map(|_| Endpoint::ChatCompletions));
    let Some(endpoint) = endpoint else {
        let tls = req.extensions().get::<ConnInfo>().map(|c| c.tls);
        unserved_path_event(&cx, &method, req.headers(), tls, cfg.auth.required, false).await;
        return Err(route_not_found(&path, &cfg.inbound));
    };
    let route_method = native.map_or_else(|| endpoint.method(), crate::ollama::Route::method);
    if responses.is_none() && method != route_method {
        cx.transport_event(
            Category::ProtocolViolation,
            RULE_METHOD_NOT_ALLOWED,
            Severity::Low,
            "method not allowed",
            false,
        )
        .await;
        // RFC 9110 15.5.6: a 405 carries the methods the target accepts.
        let allow = match (route_method == Method::GET, guard.enabled()) {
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

    // 5. Authentication (already done before the route with
    // `auth.check_before_routing`).
    let Authenticated { key, jwt_user } = match early {
        Some(a) => a,
        None => match authenticate(
            state,
            cfg,
            req.headers(),
            &source,
            client,
            cf_user.as_ref(),
            ip_blocked,
            trace.as_ref(),
        )
        .await
        {
            Ok(a) => a,
            Err(refused) => return Err(refused.answer(&cx, cfg, presents_token, true).await),
        },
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
    // End-user identity: JWT claim (or the Cloudflare Access identity
    // that selected `auth.cloudflare_access.key`) > Cloudflare Access
    // identity > mTLS certificate > signed header. Externally verified
    // identities are escaped into unambiguous principal ids; the signed
    // header must already be one.
    let via_jwt = jwt_user.is_some();
    let verified_user = jwt_user
        .or(cf_user)
        .or(cert_user)
        .map(|u| crate::auth::escape_principal_id(&u))
        .filter(|u| !u.is_empty());
    let jwt_identity = via_jwt && verified_user.is_some();
    source.user_id = verified_user.or_else(|| signed_user(state, req.headers(), &source));
    cx.source = source.clone();
    if let Some(t) = &trace {
        t.set_source(&source);
    }

    // 6. Kill switch (scope `all`; agent traffic is checked once the body
    // is parsed), then the block list with identity.
    scope.identify(&source);
    if let Some(e) = crate::halt::check(&*state.registry().halts, &source, false, &cfg.messages) {
        return Err(e);
    }
    if (source.key_id.is_some() || source.user_id.is_some())
        && state
            .registry()
            .blocklist
            .is_blocked(&source)
            .await
            .is_some()
    {
        return Err(ApiError::blocked(&cfg.messages));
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
            started_at: shield_core::datetime::UtcDateTime::now(),
            client_ip: source.client_ip,
            key_id: source.key_id.clone(),
            user_id: source.user_id.clone(),
            path: path.clone(),
            model,
        })
    };

    // Ollama native routes: `auto` is confirmed only now (authenticated),
    // discovery routes are answered like `/v1/models`.
    if let Some(r) = native {
        if !crate::ollama::served(state).await {
            return Err(route_not_found(&path, &cfg.inbound));
        }
        if r.is_meta() {
            let _permit = global_permit(state)?;
            let _guard = register(None);
            return crate::ollama::forward_meta(state, request_id, r, req, key.as_ref()).await;
        }
    }

    if endpoint == Endpoint::Models {
        let _permit = global_permit(state)?;
        let _guard = register(None);
        return forward_models(state, request_id, key.as_ref()).await;
    }
    if let Some(route) = responses
        .clone()
        .filter(|r| *r != crate::responses_api::Route::Create)
    {
        let _permit = global_permit(state)?;
        let _guard = register(None);
        let query = req.uri().query().map(str::to_string);
        return forward_responses_stored(&cx, route, query.as_deref()).await;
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
    // Chat requests may carry images / audio (`inbound.media`): their body
    // limit is applied once the body shows whether it carries media.
    let accepts_media = endpoint == Endpoint::ChatCompletions;
    let limit = crate::media::read_limit(&cfg.inbound, accepts_media);
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > limit) {
        return Err(crate::media::body_too_large(&cfg.inbound, accepts_media));
    }
    // Request bodies held in memory share `inbound.max_buffered_request_mb`:
    // charged as their bytes arrive, released when this request returns. A
    // declared length only waits for room (it holds none: a client cannot
    // take the budget by declaring bodies it never sends).
    let body_budget = crate::media::BodyBudget::new(
        state
            .inner
            .limits
            .request_budget(cfg.inbound.max_buffered_request_mb),
    );
    if let Some(n) = declared {
        body_budget
            .admit(n, cfg.inbound.max_buffered_request_mb)
            .await?;
    }
    // Total timeout plus a minimum average rate after a grace period, so
    // a slow POST cannot hold a connection and an in-flight slot for the
    // whole timeout (D5).
    let http = &cfg.inbound.http;
    let bytes = match read_body(
        body_budget.wrap(req.into_body()),
        limit,
        declared,
        Duration::from_secs(http.body_read_timeout_s),
        http.min_body_rate_bps,
        BODY_RATE_GRACE,
    )
    .await
    {
        Ok(b) => b,
        Err(BodyError::TooLarge) if body_budget.exhausted() => {
            return Err(crate::media::budget_exhausted())
        }
        Err(BodyError::TooLarge) => {
            return Err(crate::media::body_too_large(&cfg.inbound, accepts_media))
        }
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
    // The parsed tree costs a fixed slot per value (far more than the
    // value's bytes in the body): capped, and charged to the request-body
    // budget while it is built.
    let parsed = match crate::strict_json::parse_metered(
        &bytes,
        depth,
        crate::strict_json::MAX_REQUEST_VALUES,
        &mut |n| body_budget.charge(n),
    ) {
        Ok(v) => v,
        Err(crate::strict_json::StrictJsonError::Budget) => {
            return Err(crate::media::budget_exhausted())
        }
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
    // A text-only body over `inbound.max_body_kb` (read up to the media
    // limit) is refused before it is prepared.
    if bytes.len() > cfg.inbound.max_body_kb.saturating_mul(1024)
        && !crate::media::may_carry_media(&parsed)
    {
        return Err(crate::media::body_too_large(&cfg.inbound, false));
    }
    let limits = Limits::for_key(&cfg.inbound, key.as_ref());
    let max_input_tokens = limits.max_input_tokens;
    // `client_system_role: replace`: Shield's own system prompt is message
    // 0 of the chat body (also of the Ollama / Responses views), the native
    // `/api/chat` body, Ollama's `system` and Responses `instructions`. It
    // is trusted, never neutralized below.
    let system_replaced = limits.client_system_role == shield_config::SystemRolePolicy::Replace;
    let trusted_messages = usize::from(endpoint == Endpoint::ChatCompletions && system_replaced);
    // Responses API: validated and inspected through a chat view of the
    // request; the native body is what gets forwarded.
    let (parsed, mut resp_native) = match &responses {
        Some(_) => {
            let owner = responses_owner(&source, request_id);
            let store = &state.inner.responses;
            match crate::responses_api::translate(
                store,
                parsed,
                &cfg.inbound,
                &limits,
                owner,
                request_id,
            ) {
                Ok((view, n)) => (view, Some(n)),
                Err(e) => return Err(responses_refused(&cx, e).await),
            }
        }
        None => (parsed, None),
    };
    let prepared = match native {
        Some(r) => crate::ollama::prepare(r, parsed, &cfg.inbound, limits),
        None => prepare_with(endpoint, parsed, &cfg.inbound, limits),
    };
    let mut prepared = match prepared {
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
    // The access record: model, streaming, and Shield's input estimate
    // until the upstream reports its own count.
    if let Some(t) = &trace {
        t.set_model(prepared.model.as_deref());
        t.set_stream(prepared.stream);
        t.set_usage(Some(prepared.input_tokens), None);
    }
    // Media: the body limit with media (they are inspected below, once the
    // cheaper checks passed).
    crate::media::check_body_size(bytes.len(), &prepared.media, &cfg.inbound)?;
    if let Some(n) = resp_native.as_mut() {
        if let Err(rej) = n.complete(&mut prepared) {
            let e = crate::responses_api::Refusal::Invalid(rej);
            return Err(responses_refused(&cx, e).await);
        }
    }
    // Kill switch, scope `agents`: tools declared (built-in ones listed in
    // `tool_names` by now), or tool calls or results in the conversation.
    let agent_traffic = crate::halt::agentic(
        &prepared.body,
        &prepared.tool_names,
        resp_native
            .as_ref()
            .and_then(|n| n.prior_tools())
            .is_some_and(|p| crate::halt::prior_tool_use(p)),
    );
    scope.set_agentic(agent_traffic);
    if agent_traffic {
        if let Some(e) = crate::halt::check(&*state.registry().halts, &source, true, &cfg.messages)
        {
            return Err(e);
        }
        // Autonomy budget (`halt.budget`): while it has no room, agent
        // requests wait.
        if let Some((rule, e)) = state.inner.budget.refusal(&source) {
            cx.transport_event(
                Category::RateLimit,
                rule,
                Severity::Low,
                "tool-call budget used up",
                false,
            )
            .await;
            return Err(e);
        }
    }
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
        // Ollama: `m` and `m:latest` are the same model.
        let allowed = match native {
            Some(_) => crate::ollama::allows_model(k, m),
            None => k.allows_model(m),
        };
        if !allowed {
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
        // First-seen definitions are pinned per principal: a client a
        // trusted proxy did not name has none of its own.
        let principal = crate::tenant::principal(&source);
        // A conversation continued by id carries only its new turn: the
        // rounds before it are in the stored context.
        let earlier_rounds = resp_native
            .as_ref()
            .and_then(|n| n.prior_tools())
            .map_or(0, |p| p.rounds as usize);
        crate::tool_hygiene::check_for(
            tool_guard,
            &prepared.body,
            (!anonymous_unresolved(&source)).then_some(principal.as_str()),
            &state.inner.tool_pins,
            earlier_rounds,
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
    // Signed user, else key + client IP, else client IP; `None` for
    // exempt principals (never_block_ip / trusted_proxies / never_block_*).
    let risk = &state.inner.risk;
    let principal = risk.principal(cfg, &source);
    let risk_on = inbound_on && risk.enabled() && principal.is_some();
    let principal = principal.unwrap_or_default();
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
    // 9a. Media (images, audio, files) are inspected inside Shield: their
    // text joins the segments of the message that carried them (detected
    // like typed text), signals of hidden content become findings, and the
    // body keeps only what was inspected. A principal that is blocked
    // anyway is not worth the CPU.
    let media = if skip_detectors {
        MediaOutcome::default()
    } else {
        inspect_media(&cx, &mut prepared, resp_native.as_mut(), max_input_tokens).await?
    };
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
    // Shadow mode only: forwarded without inspection (no free slot).
    let mut uninspected = false;
    let result = if skip_detectors {
        Default::default()
    } else if inbound_on {
        let mut timeouts = PassTimeouts::from((
            timeout,
            cfg.guard.timeout.0,
            budget_bytes,
            cfg.guard.failure_policy,
        ))
        .with_failure(cfg.failure_policy);
        if let Some(c) = state.classifier() {
            // Embeddings inputs are text to index: judged only when asked,
            // as documents.
            let inputs = match endpoint {
                Endpoint::Embeddings if c.embeddings => ModelInputs::AsDocuments,
                Endpoint::Embeddings => ModelInputs::Skip,
                _ => ModelInputs::AsSent,
            };
            timeouts = timeouts
                .with_model(c.timeout.0)
                .with_model_work(c.per_window(), c.max_request_windows)
                .with_over_limit(c.over_limit())
                .with_model_inputs(inputs);
        }
        let slots = Slots {
            inspect: cx.inspection_slots(),
            model: Some(&state.inner.classifier_gate),
        };
        // Findings that join the detectors' below: when they already block,
        // the model passes are not started.
        let known: Vec<Finding> = hygiene
            .block
            .iter()
            .chain(&media.findings)
            .cloned()
            .collect();
        let inspected = run_inbound_gated(
            state.registry(),
            &ictx,
            &prepared.segments,
            timeouts,
            Some(&slots),
            &known,
        )
        .await;
        match inspected {
            Ok(r) => r,
            Err(Busy) => {
                inspection_busy(&cx, prepared.model.clone(), shadow).await?;
                uninspected = true;
                inbound_raw_text(&prepared.segments)
            }
        }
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
    findings.extend(media.findings.iter().cloned());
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
    // Fail-closed detector failures alone: Shield could not inspect the
    // request, the client did not attack. Still not forwarded, but no
    // block-list violation, no risk score and a retryable status.
    let inspection_failed =
        action.is_blocking() && failure_only_block(state, &ictx, &findings, &result.failures);
    // Only content new in this request counts (never system / tool
    // definitions / re-sent history); fingerprints only for prompts blocked
    // for their own latest user text.
    if risk_on && !inspection_failed {
        risk.record_verdict(
            &principal,
            crate::risk::RequestVerdict {
                action: &action,
                sketch,
                fresh: &result.fresh,
                policy: state.registry().policy.as_ref(),
                ctx: &ictx,
                skip_stages: &cfg.auto_block.no_auto_block_stages,
            },
        );
    }
    if action.is_blocking() {
        let enforced = !shadow;
        let block = if inspection_failed {
            None
        } else {
            cx.record_violation(Stage::RequestPrompt, findings.clone(), enforced)
                .await
        };
        let severity = severity_for(&findings, &action);
        let media_rules: Vec<String> = findings
            .iter()
            .filter(|f| f.detector == MEDIA_DETECTOR)
            .map(|f| f.rule_id.clone())
            .collect();
        let classifier_limits = classifier_limit_rules(&findings);
        findings.extend(tool_alerts);
        findings.extend(media.sources_for(&result.finding_segments));
        if !inspection_failed {
            store_raw_evidence(state, request_id, &bytes);
        }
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
            } else if let Some(rules) = classifier_limits {
                classifier_limit_exceeded(&rules)
            } else {
                media_blocked(&cfg.messages, &media_rules)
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
        findings.extend(media.sources_for(&result.finding_segments));
        store_raw_evidence(state, request_id, &bytes);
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

    // 9b. Request-side DLP (`inbound.dlp`): personal data, credentials and
    // keywords. Not attack detection (no strike, no risk score); an attack
    // block above takes precedence. Its own switch: it applies under
    // `inbound.action: off` too, while shadow mode and `inbound.action:
    // alert` only record.
    if !uninspected {
        prompt_dlp(
            &cx,
            &mut prepared,
            resp_native.as_mut(),
            &media.opaque,
            timeout,
            shadow,
            (trusted_messages, system_replaced),
        )
        .await?;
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

    // Special tokens (`inbound.detectors.special_token.action: neutralize`,
    // the default): rewrite chat-template control tokens in client text so
    // the model server cannot parse them as control tokens. Detection above
    // ran on the original text; shadow mode / `inbound.action: alert` only
    // observe. The body that is forwarded is rewritten: the OpenAI body, or
    // the native body of an Ollama route / the Responses API (their chat
    // view too: Ollama forwards the view's tool definitions when they
    // changed, and the tool guard reads the view).
    if inbound_on && !shadow && shield_detect::neutralize_enabled(cfg) {
        if shield_detect::neutralize_request(&mut prepared.body, trusted_messages) > 0 {
            prepared.modified = true;
        }
        // Extra fields kept by `params.allow_extra` / `unknown_fields:
        // allow` are forwarded too.
        if crate::request::neutralize_extra_fields(endpoint, &mut prepared.body) {
            prepared.modified = true;
        }
        if let Some(n) = prepared.native.as_mut() {
            n.neutralize(system_replaced);
        }
        if let Some(n) = resp_native.as_mut() {
            n.neutralize(system_replaced);
        }
    }

    // 11. Forward.
    // Only the tool guard reads these (declared tools, session facts and
    // the D91 write history, which scans the whole conversation).
    // A Responses API continuation brings the stored context of its
    // earlier turns (the model server holds them, the request does not).
    let prior_tools = resp_native.as_ref().and_then(|n| n.prior_tools().cloned());
    let mut request_tools = if tool_guard.enabled {
        crate::toolguard::request_tools_with(&prepared.body, prior_tools.as_deref())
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
        if let Some(salt) = state
            .inner
            .cache_salt
            .salt(&salt_source(&source, request_id))
        {
            prepared.add_field(crate::tenant::CACHE_SALT_FIELD, Value::String(salt));
        }
    }
    // Unchanged bodies are forwarded as received (no re-serialization).
    // Responses API: the native body with the view's additions.
    let (body, responses_fwd) = match resp_native.take() {
        Some(n) => {
            let (b, mut f) = n.finish(&prepared, request_tools.as_ref())?;
            if tool_guard.enabled {
                let mut ctx = crate::toolguard::context_after(
                    request_tools.as_deref(),
                    &prepared.body,
                    prior_tools.as_deref(),
                );
                // Tool rounds so far: a later continuation counts on.
                let rounds = crate::tool_hygiene::tool_rounds(&prepared.body);
                ctx.rounds = prior_tools
                    .as_deref()
                    .map_or(0, |p| p.rounds)
                    .saturating_add(u32::try_from(rounds).unwrap_or(u32::MAX));
                f.tools = Some(std::sync::Arc::new(ctx));
            }
            (b, Some(f))
        }
        None => (
            prepared
                .body_bytes(&bytes)
                .map_err(|_| ApiError::internal())?,
            None,
        ),
    };
    drop(prepared.body);
    drop(prepared.native.take());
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
    let held = Held {
        guard,
        permit,
        inflight,
        reservation,
        input_tokens: prepared.input_tokens,
        client_usage: prepared.client_usage,
    };
    if let Some(r) = native {
        let hold = crate::ollama::Hold {
            guard: held.guard,
            permit: held.permit,
            inflight: held.inflight,
            reservation: held.reservation,
            input_tokens: held.input_tokens,
        };
        return crate::ollama::forward(state, r, body, prepared.stream, rctx, hold).await;
    }
    if let Some(fwd) = responses_fwd {
        return forward_responses(state, &path, body, prepared.stream, rctx, held, fwd).await;
    }
    forward_generation(state, endpoint, &path, body, prepared.stream, rctx, held).await
}

// ------------------------------------------------------------- prompt DLP

/// Rule id of the request-side DLP's inspection failures.
const RULE_PROMPT_DLP_FAILURE: &str = "prompt_dlp_failure";

/// The forwarded bodies of a request for the request-side DLP rewrite: the
/// native body of an Ollama route / the Responses API, else the OpenAI
/// body.
fn dlp_bodies<'a>(
    body: &'a mut serde_json::Map<String, Value>,
    native: Option<&'a mut crate::ollama::NativeRequest>,
    resp: Option<&'a mut crate::responses_api::Native>,
    (trusted_messages, system_replaced): (usize, bool),
) -> crate::prompt_dlp::BodyRef<'a> {
    use crate::prompt_dlp::BodyRef;
    if let Some(n) = native {
        let (body, trusted_messages, trusted_fields) = n.dlp_target(system_replaced);
        return BodyRef {
            body,
            trusted_messages,
            trusted_fields,
        };
    }
    if let Some(n) = resp {
        let (body, trusted_fields) = n.dlp_target(system_replaced);
        return BodyRef {
            body,
            trusted_messages: 0,
            trusted_fields,
        };
    }
    BodyRef {
        body,
        trusted_messages,
        trusted_fields: &[],
    }
}

/// Step 9b: request-side DLP (see `crate::prompt_dlp`). Refuses the
/// request (403 `sensitive_data_blocked`) for judged `block` matches,
/// rewrites the forwarded body for `redact` matches, publishes one event
/// per request; never records a block-list violation or a risk verdict.
/// `shadow`: record only. An inspection failure follows `failure_policy`
/// like a detector failure (closed: 503 `inspection_unavailable`, no
/// strike; open: forwarded unchanged); a large request that gets no
/// inspection slot in time is refused under either ([`inspection_busy`]).
async fn prompt_dlp(
    cx: &Ctx<'_>,
    prepared: &mut crate::request::Prepared,
    mut resp: Option<&mut crate::responses_api::Native>,
    opaque: &[usize],
    deadline: Duration,
    shadow: bool,
    trust: (usize, bool),
) -> Result<(), ApiError> {
    use crate::prompt_dlp::{self as dlp, Job};
    let state = cx.state;
    let cfg = state.config();
    let dcfg = &cfg.inbound.dlp;
    let inspectors = &state.registry().prompt_inspectors;
    if !dcfg.active() || inspectors.is_empty() {
        return Ok(());
    }
    let rewrite = dcfg.redacts() && !shadow;
    let mut job = Job::new(dcfg, &prepared.segments, rewrite);
    if rewrite {
        let mut b = [dlp_bodies(
            &mut prepared.body,
            prepared.native.as_mut(),
            resp.as_deref_mut(),
            trust,
        )];
        job.set_body_texts(dlp::collect(&mut b, &dcfg.roles));
    }
    if job.is_empty() {
        return Ok(());
    }
    let slot = if job.needs_slot() {
        match cx.inspection_slots().slot().await {
            Ok(s) => Some(s),
            Err(Busy) => return inspection_busy(cx, prepared.model.clone(), shadow).await,
        }
    } else {
        None
    };
    let scanned = match dlp::scan(inspectors, job, slot, deadline).await {
        Ok(s) => s,
        Err(failure) => {
            let closed = state.fail_closed();
            let finding = Finding::new(
                dlp::FAILURE_ID,
                RULE_PROMPT_DLP_FAILURE,
                Category::DetectorFailure,
                DetMethod::Deterministic,
                1.0,
            )
            .with_stage(Stage::RequestPrompt)
            .with_evidence(failure.error().to_string());
            let ev = cx
                .event(
                    EventKind::SystemDegraded,
                    Stage::RequestPrompt,
                    if closed {
                        Action::Block {
                            reason: "detector_failure".into(),
                        }
                    } else {
                        Action::Allow
                    },
                )
                .with_severity(Severity::High)
                .with_model(prepared.model.clone())
                .with_findings(vec![finding])
                .with_shadow(shadow)
                .with_reason(if closed {
                    "prompt DLP failure (fail-closed)"
                } else {
                    "prompt DLP failure (fail-open)"
                });
            state.registry().publish(&ev).await;
            if closed && !shadow {
                return Err(inspection_error(&[(dlp::FAILURE_ID, failure.error())]));
            }
            return Ok(());
        }
    };
    let verdict = dlp::verdict(&scanned, &prepared.segments, opaque);
    if verdict.blocks() {
        let mut findings = verdict.block.clone();
        findings.extend(verdict.alert.iter().cloned());
        let more = dlp::cap(&mut findings);
        let kinds: Vec<String> = verdict
            .block_kinds
            .iter()
            .map(|(k, n)| format!("{k}={n}"))
            .collect();
        let mut reason = format!("sensitive data in request ({})", kinds.join(", "));
        if more > 0 {
            reason.push_str(&format!(" (+{more} more findings)"));
        }
        let ev = cx
            .event(
                EventKind::InboundBlocked,
                Stage::RequestPrompt,
                Action::Block {
                    reason: "sensitive_data".into(),
                },
            )
            .with_severity(Severity::Medium)
            .with_model(prepared.model.clone())
            .with_findings(findings)
            .with_shadow(shadow)
            .with_reason(reason);
        state.registry().publish(&ev).await;
        if shadow {
            return Ok(());
        }
        return Err(ApiError::sensitive_data(&cfg.messages, &verdict.kinds()));
    }
    if rewrite {
        let native = prepared.native.is_some();
        let openai = !native && resp.is_none();
        let changed = {
            let mut b = [dlp_bodies(
                &mut prepared.body,
                prepared.native.as_mut(),
                resp,
                trust,
            )];
            dlp::rewrite(&mut b, &dcfg.roles, &scanned)
        };
        if changed.first() == Some(&true) {
            if native {
                if let Some(n) = prepared.native.as_mut() {
                    n.mark_modified();
                }
            } else if openai {
                prepared.modified = true;
            }
            // What is forwarded is not what the client sent: the access
            // record says so, also when this request brought nothing new
            // (values of earlier turns are masked again every time and,
            // under `scope: new`, not reported again).
            if let Some(trace) = state.inner.access.get(&cx.request_id) {
                trace.note(shield_core::AccessVerdict::Redact);
            }
        }
        dlp::redact_segments(&scanned, &mut prepared.segments, opaque);
    }
    if !verdict.alert.is_empty() {
        let mut findings = verdict.alert;
        let total = findings.len();
        let more = dlp::cap(&mut findings);
        let mut reason = format!(
            "sensitive data in request ({} redacted, {} alert)",
            verdict.redacted,
            total - verdict.redacted
        );
        if more > 0 {
            reason.push_str(&format!(" (+{more} more findings)"));
        }
        // `redact` when values were masked (in shadow mode: would have
        // been), `alert` when the request was only recorded.
        let action = if verdict.redacted > 0 {
            Action::Redact(Vec::new())
        } else {
            Action::AllowWithAlert
        };
        let ev = cx
            .event(EventKind::InboundAlert, Stage::RequestPrompt, action)
            .with_severity(Severity::Low)
            .with_model(prepared.model.clone())
            .with_findings(findings)
            .with_shadow(shadow)
            .with_reason(reason);
        state.registry().publish(&ev).await;
    }
    Ok(())
}

// ------------------------------------------------------------------ media

/// Detector id of media findings (signals and item sources).
const MEDIA_DETECTOR: &str = "shield.media";

/// What the media inspection adds to the request's verdict.
#[derive(Default)]
struct MediaOutcome {
    /// High-severity signals (hidden text, active content, ...): findings
    /// for the policy (deterministic, they block like special tokens).
    findings: Vec<Finding>,
    /// `(segment index, source finding)` for every item whose text was
    /// added as a segment.
    sources: Vec<(usize, Finding)>,
    /// Segment indices (ascending) of text from items forwarded as media
    /// (images re-encoded, not replaced by text): the request-side DLP
    /// cannot rewrite them.
    opaque: Vec<usize>,
}

impl MediaOutcome {
    /// Source findings (score 0, informational) of the items whose text
    /// segments produced findings: events say which image / page / pass the
    /// detected text came from.
    fn sources_for(&self, finding_segments: &[usize]) -> Vec<Finding> {
        self.sources
            .iter()
            .filter(|(si, _)| finding_segments.binary_search(si).is_ok())
            .map(|(_, f)| f.clone())
            .collect()
    }
}

/// The classifier size limits (`over_limit.*` rules) of `findings` when
/// they are the only findings, i.e. the request was refused only because
/// it is too large for the classifier to judge (`over_limit: refuse`).
fn classifier_limit_rules(findings: &[Finding]) -> Option<Vec<&'static str>> {
    if findings.is_empty() {
        return None;
    }
    let mut rules = Vec::new();
    for f in findings {
        let rule = match (f.detector == shield_config::CLASSIFIER_KEY).then_some(f.rule_id.as_str())
        {
            Some("over_limit.max_windows") => "inbound.detectors.classifier.max_windows",
            Some("over_limit.max_request_windows") => {
                "inbound.detectors.classifier.max_request_windows"
            }
            Some("over_limit.deadline") => "the classifier's longest deadline",
            _ => return None,
        };
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    Some(rules)
}

/// 413 for a request refused only because it is larger than the
/// prompt-injection classifier may judge (`over_limit: refuse`): the
/// client did nothing wrong but must send less text; retrying the same
/// request cannot help.
fn classifier_limit_exceeded(rules: &[&str]) -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request_error",
        "classifier_limit_exceeded",
        format!(
            "The request has more text than the security classifier may judge (limit reached: \
             {}). Send less text, for example fewer or shorter messages or documents.",
            rules.join(", ")
        ),
    )
}

/// 403 for a request blocked by the policy: `media_attack_detected` naming
/// the media rules when media signals are among the reasons.
fn media_blocked(messages: &shield_config::MessagesConfig, rules: &[String]) -> ApiError {
    if rules.is_empty() {
        return ApiError::blocked(messages);
    }
    let mut rules: Vec<&str> = rules.iter().map(String::as_str).collect();
    rules.sort_unstable();
    rules.dedup();
    ApiError::new(
        StatusCode::FORBIDDEN,
        "invalid_request_error",
        "media_attack_detected",
        format!(
            "The request was blocked by the security policy: an attached image, audio clip or \
             file carries hidden or active content ({}).",
            rules.join(", ")
        ),
    )
}

/// The JSON value of a collected media item (see `crate::media::Loc`).
fn media_slot<'a>(
    prepared: &'a mut crate::request::Prepared,
    resp: Option<&'a mut crate::responses_api::Native>,
    loc: crate::media::Loc,
) -> Option<&'a mut Value> {
    use crate::media::Loc;
    match loc {
        Loc::Chat { msg, part } => prepared
            .body
            .get_mut("messages")?
            .get_mut(msg)?
            .get_mut("content")?
            .get_mut(part),
        Loc::Responses(n) => resp?.media_part_mut(n),
        Loc::Ollama { msg, idx } => prepared.native.as_mut()?.image_mut(msg, idx),
    }
}

/// "Image 2 (message 3)".
fn media_label(item: &crate::media::MediaItem, n: usize) -> String {
    let kind = item.kind.as_str();
    let mut k = kind[..1].to_ascii_uppercase();
    k.push_str(&kind[1..]);
    format!("{k} {} (message {})", n + 1, item.carrier.index)
}

/// Compact list of where an item's text came from (`ocr:base,contrast`,
/// `pages 1-3`, `metadata`, `transcript`, ...).
fn text_sources(i: &shield_media::Inspected) -> String {
    use shield_media::TextSource;
    let mut passes: Vec<&'static str> = Vec::new();
    let mut kinds: Vec<&'static str> = Vec::new();
    let mut pages: Vec<u32> = Vec::new();
    for c in &i.extracted_text {
        let (kind, page) = match &c.source {
            TextSource::Ocr { pass, page, .. } => {
                if !passes.contains(&pass.as_str()) {
                    passes.push(pass.as_str());
                }
                ("ocr", *page)
            }
            TextSource::Metadata { .. } => ("metadata", None),
            TextSource::Trailer => ("trailer", None),
            TextSource::Embedded { page, .. } => ("embedded", *page),
            TextSource::Transcript { .. } => ("transcript", None),
            _ => ("other", None),
        };
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
        if let Some(p) = page {
            pages.push(p);
        }
    }
    let mut out: Vec<String> = kinds
        .iter()
        .map(|k| match *k {
            "ocr" => format!("ocr:{}", passes.join(",")),
            k => k.to_string(),
        })
        .collect();
    if let (Some(lo), Some(hi)) = (pages.iter().min(), pages.iter().max()) {
        out.push(if lo == hi {
            format!("page {lo}")
        } else {
            format!("pages {lo}-{hi}")
        });
    }
    out.join(" ")
}

/// One-line description of an inspected item for events and logs.
fn media_describe(
    item: &crate::media::MediaItem,
    n: usize,
    v: &crate::media_inspect::Verdict,
) -> String {
    let i = &v.inspected;
    let mut d = format!(
        "{} #{} (message {}, sha256 {}",
        item.kind,
        n + 1,
        item.carrier.index,
        v.sha_prefix()
    );
    if let Some(name) = &item.filename {
        d.push_str(", ");
        d.extend(name.chars().take(40));
    }
    let (w, h) = i.stats.output_size;
    if w > 0 && h > 0 {
        d.push_str(&format!(", {w}x{h}"));
    }
    if !i.extracted_text.is_empty() {
        d.push_str(&format!(
            ", {} text chunk(s): {}",
            i.extracted_text.len(),
            text_sources(i)
        ));
    }
    if v.cached {
        d.push_str(", cached");
    }
    d.push(')');
    d
}

/// The answer to a media item that could not be inspected (fail-closed):
/// an event (never a strike) and the status of the failure.
async fn media_refused(
    cx: &Ctx<'_>,
    item: &crate::media::MediaItem,
    n: usize,
    failure: &crate::media_inspect::Failure,
) -> ApiError {
    use crate::media_inspect::Failure;
    let code = failure.code();
    let status =
        StatusCode::from_u16(failure.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let category = match status.as_u16() {
        413 => Category::ResourceAbuse,
        415 | 422 => Category::ProtocolViolation,
        _ => Category::Other("media_inspection".into()),
    };
    cx.transport_event(category, code, Severity::Low, code, false)
        .await;
    match failure {
        Failure::Unavailable(why) => {
            tracing::debug!(target: "shield::media", reason = %why, "media refused: inspection unavailable")
        }
        Failure::Internal(why) => {
            tracing::error!(target: "shield::media", error = %why, "media inspection task failed")
        }
        _ => {}
    }
    let message = match code {
        "media_inspection_unavailable" => failure.message(item.kind),
        _ => format!(
            "{} was not forwarded because it could not be inspected: {}",
            media_label(item, n),
            failure.message(item.kind)
        ),
    };
    let kind = if status.is_server_error() {
        "server_error"
    } else {
        "invalid_request_error"
    };
    let mut e = ApiError::new(status, kind, code, message);
    e.retry_after_s = failure.retry_after();
    e
}

/// Inspects every media item of the request (`crate::media_inspect`):
/// refuses what cannot be inspected, adds the text found in each item as a
/// segment of the message that carried it, turns signals into findings
/// (high: policy findings that block; medium: an alert event; low / info:
/// the aggregated `media_inspected` event), and replaces each item in the
/// forwarded body (chat body, Responses or Ollama native body) with what
/// was inspected. Documents forwarded as text count toward the input-token
/// limit.
async fn inspect_media(
    cx: &Ctx<'_>,
    prepared: &mut crate::request::Prepared,
    mut resp: Option<&mut crate::responses_api::Native>,
    max_input_tokens: usize,
) -> Result<MediaOutcome, ApiError> {
    use crate::media::Loc;
    use shield_media::{Forward, MediaInput, Severity as MediaSeverity};
    let items = std::mem::take(&mut prepared.media.items);
    if items.is_empty() {
        return Ok(MediaOutcome::default());
    }
    let total_kib = prepared.media.bytes.div_ceil(1024);
    let service = &cx.state.inner.media;
    if !service.available() {
        let why = crate::media_inspect::Failure::Unavailable(String::new());
        return Err(media_refused(cx, &items[0], 0, &why).await);
    }
    let mut inputs = Vec::with_capacity(items.len());
    for it in &items {
        let bytes = media_slot(prepared, resp.as_deref_mut(), it.loc)
            .and_then(|v| crate::media::payload(v))
            .and_then(crate::media::decode)
            .ok_or_else(|| {
                tracing::error!(target: "shield::media", loc = ?it.loc, "collected media item not found in the body");
                ApiError::internal()
            })?;
        inputs.push(MediaInput {
            kind: it.kind,
            declared_mime: it.declared_mime.clone(),
            filename: it.filename.clone(),
            bytes,
        });
    }
    let verdicts = match service.inspect_all(inputs, &cx.source).await {
        Ok(v) => v,
        Err((n, failure)) => return Err(media_refused(cx, &items[n], n, &failure).await),
    };

    let mut out = MediaOutcome::default();
    let mut medium = Vec::new();
    let mut minor: Vec<String> = Vec::new();
    let mut summary: Vec<String> = Vec::new();
    let mut extra_tokens = 0usize;
    for (n, (it, v)) in items.iter().zip(&verdicts).enumerate() {
        let insp = &v.inspected;
        let desc = media_describe(it, n, v);
        let source = || {
            Finding::new(
                MEDIA_DETECTOR,
                "media_source",
                Category::Other("media".into()),
                DetMethod::Deterministic,
                0.0,
            )
            .with_stage(it.carrier.stage)
            .with_evidence(desc.clone())
        };
        let mut texts = vec![insp.text_for_detection()];
        if let Forward::Text(t) = &insp.forward {
            extra_tokens = extra_tokens.saturating_add(crate::request::estimate_tokens(t));
            // What is forwarded is inspected, whatever the chunks say.
            if *t != texts[0] {
                texts.push(t.clone());
            }
        }
        for text in texts.into_iter().filter(|t| !t.trim().is_empty()) {
            if matches!(insp.forward, Forward::Bytes { .. }) {
                out.opaque.push(prepared.segments.len());
            }
            out.sources.push((prepared.segments.len(), source()));
            prepared.segments.push(crate::request::Segment {
                stage: it.carrier.stage,
                role: Some(it.carrier.role.clone()),
                index: it.carrier.index,
                text,
            });
        }
        for sig in &insp.signals {
            let evidence = format!("{}: {}", desc, sig.detail);
            match sig.severity {
                MediaSeverity::High => out.findings.push(
                    Finding::deterministic(
                        MEDIA_DETECTOR,
                        sig.rule_id,
                        Category::Other("media_attack".into()),
                    )
                    .with_stage(it.carrier.stage)
                    .with_evidence(evidence),
                ),
                MediaSeverity::Medium => medium.push(
                    Finding::new(
                        MEDIA_DETECTOR,
                        sig.rule_id,
                        Category::Other("media_signal".into()),
                        DetMethod::Deterministic,
                        0.5,
                    )
                    .with_stage(it.carrier.stage)
                    .with_evidence(evidence),
                ),
                _ => {
                    let s = format!("{}({})", sig.rule_id, sig.severity.as_str());
                    if !minor.contains(&s) {
                        minor.push(s);
                    }
                }
            }
        }
        tracing::debug!(
            target: "shield::media",
            item = %desc,
            input_bytes = insp.stats.input_bytes,
            output_bytes = insp.stats.output_bytes,
            ms = insp.stats.total.as_millis() as u64,
            signals = insp.signals.len(),
            "media inspected"
        );
        // Forward only what was inspected.
        let text_type = if matches!(it.loc, Loc::Responses(_)) {
            "input_text"
        } else {
            "text"
        };
        let slot =
            media_slot(prepared, resp.as_deref_mut(), it.loc).ok_or_else(ApiError::internal)?;
        if let Err(why) = crate::media::replace(slot, &insp.forward, text_type) {
            return Err(ApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "invalid_request_error",
                "media_unsupported_format",
                format!(
                    "{} cannot be forwarded on this route after inspection: {why}.",
                    media_label(it, n)
                ),
            ));
        }
        if matches!(it.loc, Loc::Chat { .. }) {
            prepared.modified = true;
        }
        summary.push(desc);
    }

    if extra_tokens > 0 {
        let total = prepared.input_tokens.saturating_add(extra_tokens as u64);
        if total > max_input_tokens as u64 {
            cx.transport_event(
                Category::ResourceAbuse,
                "max_input_tokens",
                Severity::Low,
                "max_input_tokens",
                false,
            )
            .await;
            return Err(crate::request::reject(
                "context_length_exceeded",
                "max_input_tokens",
                Category::ResourceAbuse,
                format!(
                    "Input is too long: about {total} tokens (estimated, including the text \
                     extracted from attached files); the limit is {max_input_tokens} \
                     (inbound.max_input_tokens)."
                ),
            )
            .into_error());
        }
        prepared.input_tokens = total;
    }
    if !medium.is_empty() {
        cx.media_alert(medium, prepared.model.clone()).await;
    }
    let mut evidence = format!(
        "{} item(s), {total_kib} KiB: {}",
        items.len(),
        summary.join("; ")
    );
    if !minor.is_empty() {
        evidence.push_str(&format!("; signals: {}", minor.join(", ")));
    }
    cx.gated_info("media_inspected", "media inspected", evidence)
        .await;
    Ok(out)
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
    let deadline = crate::clock::after(start, timeout);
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
            crate::clock::after(start, grace.max(needed))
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
                                // The declared size is only a hint: never
                                // allocate more than twice what arrived
                                // (the memory budget charges arrived bytes).
                                let have = f.len() + c.len();
                                let want = size_hint.unwrap_or(0).min(have.saturating_mul(2));
                                buf.reserve(want.max(have).min(limit));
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

/// The Cloudflare Access assertion: exactly one `Cf-Access-Jwt-Assertion`
/// header with a non-empty value (several are refused).
fn cf_access_assertion(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers
        .get_all(shield_config::CF_ACCESS_ASSERTION_HEADER)
        .iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok().map(str::trim).filter(|t| !t.is_empty())
}

/// Drops an HTTP/1.1 offer to switch to `h2c` so the request is served as
/// plain HTTP/1.1 (RFC 9110 7.8: a server may ignore `Upgrade`). Applies
/// only when every protocol the `Upgrade` header(s) name is `h2c` (any
/// case): `Upgrade`, `HTTP2-Settings` and the `upgrade` /
/// `http2-settings` tokens of `Connection` are removed, other `Connection`
/// tokens stay. Anything else (another protocol, `h2c` together with
/// another one, HTTP/1.0, HTTP/2) is left alone and refused by
/// [`wants_upgrade`] as before. Returns whether the offer was dropped.
fn ignore_h2c_offer(version: axum::http::Version, headers: &mut HeaderMap) -> bool {
    if version != axum::http::Version::HTTP_11 || !headers.contains_key(header::UPGRADE) {
        return false;
    }
    let mut protocols = headers
        .get_all(header::UPGRADE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|t| !t.is_empty())
        .peekable();
    if protocols.peek().is_none() || !protocols.all(|t| t.eq_ignore_ascii_case(b"h2c")) {
        return false;
    }
    headers.remove(header::UPGRADE);
    headers.remove("http2-settings");
    let kept: Vec<Vec<u8>> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|t| {
            !t.is_empty()
                && !t.eq_ignore_ascii_case(b"upgrade")
                && !t.eq_ignore_ascii_case(b"http2-settings")
        })
        .map(<[u8]>::to_vec)
        .collect();
    headers.remove(header::CONNECTION);
    if !kept.is_empty() {
        if let Ok(v) = HeaderValue::from_bytes(&kept.join(&b", "[..])) {
            headers.insert(header::CONNECTION, v);
        }
    }
    true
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
    let now = shield_core::datetime::UtcDateTime::now().unix_timestamp();
    match auth.verify_user_signature(user, source.key_id.as_deref(), sig, now) {
        Some(true) => Some(user.to_string()),
        _ => {
            tracing::warn!(peer = %source.peer_ip, "invalid signed user header");
            None
        }
    }
}

pub(crate) fn upstream_request(
    state: &AppState,
    method: Method,
    path: &str,
    request_id: Uuid,
) -> reqwest::RequestBuilder {
    // Shield's `x-request-id` and credential. No total timeout here: a
    // total timer also covers the response body and would cut long streams
    // (see `forward_generation` for the limits). With
    // `upstream.url_replaces_v1` the client path's `/v1` is replaced by the
    // path of `upstream.url` instead of appended to it.
    let path = state.config().upstream.upstream_path(path);
    let url = format!("{}{}", state.inner.upstream_base, path);
    let mut rb = state
        .inner
        .client
        .request(method, url)
        .header("x-request-id", request_id.to_string())
        // Ask for no content coding; one gzip / deflate layer added by a
        // hop is still decoded (`crate::decode`), anything else refused.
        .header(reqwest::header::ACCEPT_ENCODING, "identity");
    if let Some(k) = &state.config().upstream.api_key {
        rb = rb.bearer_auth(k);
    }
    // `upstream.headers` (names Shield sets itself are refused at load).
    for (name, value) in state.inner.upstream_headers.iter() {
        rb = rb.header(name.clone(), value.clone());
    }
    rb
}

pub(crate) fn map_send_error(e: &reqwest::Error) -> ApiError {
    tracing::warn!(error = %e, "upstream request failed");
    if e.is_timeout() {
        upstream_timeout()
    } else {
        ApiError::upstream(StatusCode::BAD_GATEWAY)
    }
}

/// 504: no upstream response (headers or body) in time.
fn upstream_timeout() -> ApiError {
    ApiError::new(
        StatusCode::GATEWAY_TIMEOUT,
        "server_error",
        "upstream_timeout",
        "The model server did not respond in time.",
    )
}

/// `Some(d)` for a positive number of seconds (`0` = off).
pub(crate) fn secs(s: u64) -> Option<Duration> {
    (s > 0).then(|| Duration::from_secs(s))
}

/// The deadlines of an upstream request started at `started`: (response
/// headers, body). A stream waits `upstream.timeout_s` for its headers and
/// `max_stream_s` in all; a buffered answer `max_response_s` (at least
/// `timeout_s`) for both. Configured values too large to add are "never"
/// ([`crate::clock::after`]).
pub(crate) fn upstream_deadlines(
    up: &shield_config::UpstreamConfig,
    started: tokio::time::Instant,
    stream: bool,
) -> (Option<tokio::time::Instant>, Option<tokio::time::Instant>) {
    let at = |d: Duration| crate::clock::after(started, d);
    if stream {
        (
            Some(at(Duration::from_secs(up.timeout_s))),
            secs(up.max_stream_s).map(at),
        )
    } else {
        let total = secs(up.max_response_s).map(|d| d.max(Duration::from_secs(up.timeout_s)));
        let deadline = total.map(at);
        (deadline, deadline)
    }
}

/// Sends `rb`, waiting for the response headers until `deadline`.
pub(crate) async fn send_until(
    rb: reqwest::RequestBuilder,
    deadline: Option<tokio::time::Instant>,
) -> Result<reqwest::Response, ApiError> {
    let sent = match deadline {
        Some(d) => match tokio::time::timeout_at(d, rb.send()).await {
            Ok(r) => r,
            Err(_) => {
                tracing::warn!("upstream response headers timed out");
                return Err(upstream_timeout());
            }
        },
        None => rb.send().await,
    };
    sent.map_err(|e| map_send_error(&e))
}

/// A buffered upstream body and its share of the response memory budget
/// (released when this is dropped).
pub(crate) struct BufferedBody {
    pub bytes: Bytes,
    pub budget: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// Budget units are KiB (permits are `u32` per acquisition).
const BUDGET_UNIT: usize = 1024;
/// How long a response waits for budget before getting 503.
const BUDGET_WAIT: Duration = Duration::from_secs(10);

/// How often a response waiting for budget looks for room.
const BUDGET_POLL: Duration = Duration::from_millis(20);

/// Grows `held` to cover `bytes` buffered bytes, waiting at most
/// [`BUDGET_WAIT`]. The room is polled for, not queued for on the
/// semaphore: a queued acquisition takes the free permits at once and
/// keeps them while it waits for the rest, so a large response that cannot
/// fit would hold the free room (and stall the smaller responses queued
/// behind it) for the whole wait.
async fn charge_budget(
    budget: &Arc<tokio::sync::Semaphore>,
    held: &mut Option<tokio::sync::OwnedSemaphorePermit>,
    bytes: usize,
) -> Result<(), ApiError> {
    let need = bytes.div_ceil(BUDGET_UNIT);
    let have = held.as_ref().map_or(0, |p| p.num_permits());
    if need <= have {
        return Ok(());
    }
    let more = u32::try_from(need - have).unwrap_or(u32::MAX);
    let deadline = tokio::time::Instant::now() + BUDGET_WAIT;
    let got = loop {
        match budget.clone().try_acquire_many_owned(more) {
            Ok(p) => break Some(p),
            Err(tokio::sync::TryAcquireError::Closed) => break None,
            Err(tokio::sync::TryAcquireError::NoPermits) => {}
        }
        if tokio::time::Instant::now() >= deadline {
            break None;
        }
        tokio::time::sleep(BUDGET_POLL).await;
    };
    match got {
        Some(p) => {
            match held {
                Some(h) => h.merge(p),
                None => *held = Some(p),
            }
            Ok(())
        }
        None => {
            if let Some(n) = UPSTREAM_LOG.admit() {
                tracing::warn!(
                    suppressed = n,
                    "upstream.max_buffered_response_mb exhausted: refusing a non-streaming \
                     response with 503"
                );
            }
            let mut e = ApiError::overloaded();
            e.retry_after_s = Some(2);
            Err(e)
        }
    }
}

fn too_large() -> ApiError {
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "server_error",
        "upstream_response_too_large",
        "The model server response is too large.",
    )
}

/// The client error for a failed upstream body read.
fn body_error(e: &crate::sse::UpstreamFailure) -> ApiError {
    use crate::decode::DecodeError;
    use crate::sse::UpstreamFailure;
    match e {
        UpstreamFailure::Transport(e) => map_send_error(e),
        UpstreamFailure::Idle(_) | UpstreamFailure::MaxDuration(_) => upstream_timeout(),
        UpstreamFailure::Decode(e) => {
            if let Some(n) = UPSTREAM_LOG.admit() {
                tracing::warn!(error = %e, suppressed = n, "upstream response body refused");
            }
            match e {
                DecodeError::TooLarge { .. } => too_large(),
                DecodeError::Corrupt(..) | DecodeError::Trailing(_) => ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "server_error",
                    "upstream_encoding",
                    "The model server sent a compressed response that could not be decoded.",
                ),
            }
        }
    }
}

/// Reads a non-streaming upstream body of at most `limit` bytes (and at
/// most the whole response budget), charging it to the budget as it
/// arrives. `deadline` bounds the whole read, `idle` each wait for data.
/// A gzip / deflate body is decoded on the way ([`crate::decode`]): the
/// limit and the budget apply to the decoded bytes.
pub(crate) async fn read_limited(
    state: &AppState,
    resp: reqwest::Response,
    limit: usize,
    deadline: Option<tokio::time::Instant>,
    idle: Option<Duration>,
) -> Result<BufferedBody, ApiError> {
    // `upstream.max_buffered_response_mb` (KiB permits; None: unlimited).
    let budget = state.inner.response_budget.clone();
    let limit = match &budget {
        // A body that needs more than the whole budget could never get it.
        Some(_) => limit.min(
            usize::try_from(state.config().upstream.max_buffered_response_mb)
                .unwrap_or(usize::MAX)
                .saturating_mul(1024 * 1024),
        ),
        None => limit,
    };
    // Of the compressed body when it is encoded (it decodes to more).
    let declared = resp
        .content_length()
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    if declared.is_some_and(|n| n > limit) {
        return Err(too_large());
    }
    let mut stream = crate::decode::body(state, resp)?;
    let mut held = None;
    if let (Some(b), Some(n)) = (&budget, declared) {
        charge_budget(b, &mut held, n).await?;
    }
    let mut buf = Vec::with_capacity(declared.unwrap_or(0));
    loop {
        let until = match (idle, deadline) {
            (None, d) => d,
            (Some(i), None) => Some(crate::clock::after(tokio::time::Instant::now(), i)),
            (Some(i), Some(d)) => Some(d.min(crate::clock::after(tokio::time::Instant::now(), i))),
        };
        let item = match until {
            Some(u) => tokio::time::timeout_at(u, stream.next())
                .await
                .map_err(|_| {
                    tracing::warn!("upstream response body timed out");
                    upstream_timeout()
                })?,
            None => stream.next().await,
        };
        let Some(chunk) = item else { break };
        let chunk = chunk.map_err(|e| body_error(&e))?;
        let len = buf.len() + chunk.len();
        if len > limit {
            return Err(too_large());
        }
        if let Some(b) = &budget {
            charge_budget(b, &mut held, len).await?;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(BufferedBody {
        bytes: Bytes::from(buf),
        budget: held,
    })
}

/// A JSON response; the value is released once serialized.
pub(crate) fn json_response(status: StatusCode, v: Value) -> Response {
    let body = v.to_string();
    drop(v);
    json_bytes_response(status, body.into_bytes())
}

pub(crate) fn json_bytes_response(status: StatusCode, body: Vec<u8>) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        body,
    )
        .into_response()
}

/// Bytes of an upstream error body read to classify it (and to log); the
/// rest is not read.
const MAX_UPSTREAM_ERROR_BODY: usize = 16 * 1024;
/// Bytes of an upstream error body written to the log.
const MAX_LOGGED_ERROR_BODY: usize = 512;

/// At most [`LogLimiter::BURST`] log lines per [`LogLimiter::WINDOW`];
/// the next admitted line reports how many were suppressed.
pub(crate) struct LogLimiter {
    /// Window start, seconds since `EPOCH` (process start).
    window: std::sync::atomic::AtomicU64,
    count: std::sync::atomic::AtomicU64,
    suppressed: std::sync::atomic::AtomicU64,
}

impl LogLimiter {
    const BURST: u64 = 10;
    const WINDOW: u64 = 60;

    const fn new() -> Self {
        Self {
            window: std::sync::atomic::AtomicU64::new(0),
            count: std::sync::atomic::AtomicU64::new(0),
            suppressed: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// `Some(suppressed since the last admitted line)` or `None`.
    pub(crate) fn admit(&self) -> Option<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let now = EPOCH
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_secs()
            / Self::WINDOW;
        let w = self.window.load(Relaxed);
        if w != now
            && self
                .window
                .compare_exchange(w, now, Relaxed, Relaxed)
                .is_ok()
        {
            self.count.store(0, Relaxed);
        }
        if self.count.fetch_add(1, Relaxed) < Self::BURST {
            Some(self.suppressed.swap(0, Relaxed))
        } else {
            self.suppressed.fetch_add(1, Relaxed);
            None
        }
    }
}

/// Rate limit of upstream failure log lines (error bodies, encodings, the
/// response budget). Process-wide: it only shapes the log.
pub(crate) static UPSTREAM_LOG: LogLimiter = LogLimiter::new();
/// Warnings about unreadable `X-Forwarded-For` entries of trusted proxies.
static FORWARDED_LOG: LogLimiter = LogLimiter::new();

/// `b` as one short log-safe line: invalid UTF-8 and control characters
/// replaced, whitespace collapsed, cut at `max` bytes.
pub(crate) fn log_text(b: &[u8], max: usize) -> String {
    let text = String::from_utf8_lossy(&b[..b.len().min(max)]);
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if !(c == ' ' && out.ends_with(' ')) {
            out.push(c);
        }
    }
    if b.len() > max {
        out.push_str(" [...]");
    }
    out
}

/// Retry-After of an upstream reply in seconds (1..=300), when numeric.
fn upstream_retry_after(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| s.clamp(1, 300))
}

/// Maps a non-2xx upstream response to a client error (D111): Shield's own
/// error type and code, and the upstream message only where it is useful
/// and safe ([`crate::response::upstream_message_for_client`]). The status
/// and a short, log-safe excerpt of the body are logged (rate-limited).
pub(crate) async fn upstream_error(
    state: &AppState,
    ctx: &InspectCtx,
    path: &str,
    resp: reqwest::Response,
) -> ApiError {
    let status = resp.status().as_u16();
    let retry_after = upstream_retry_after(resp.headers());
    // A gzip / deflate error body is decoded like any other; one in a
    // coding Shield does not decode is not read.
    let (encoded, body) = match crate::decode::body(state, resp) {
        Ok(b) => (false, read_prefix(b, MAX_UPSTREAM_ERROR_BODY).await),
        Err(_) => (true, Vec::new()),
    };
    if let Some(n) = UPSTREAM_LOG.admit() {
        // Error bodies can quote the request; log nothing the response DLP
        // would not let through to a client.
        let excerpt = if encoded {
            "[compressed body]".to_string()
        } else {
            let t = log_text(&body, MAX_LOGGED_ERROR_BODY);
            if crate::response::passes_response_dlp(state, ctx, &t) {
                t
            } else {
                "[withheld: matched response DLP]".to_string()
            }
        };
        tracing::warn!(
            request_id = %ctx.request_id,
            status,
            path,
            body = %excerpt,
            suppressed = n,
            "upstream error response"
        );
    }
    let info = if encoded {
        crate::response::UpstreamErrorBody::default()
    } else {
        crate::response::UpstreamErrorBody::from_bytes(&body)
    };
    let message = if matches!(status, 400 | 404 | 413 | 422 | 429 | 503) {
        crate::response::upstream_message_for_client(state, ctx, info.message.as_deref())
    } else {
        None
    };
    sanitized_client_error(status, &info, message, retry_after)
}

/// Up to `max` bytes of a body (5 s at most; the rest is not read).
async fn read_prefix(mut stream: crate::decode::Body, max: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let read = async {
        while let Some(Ok(chunk)) = stream.next().await {
            let room = max - buf.len();
            buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if buf.len() >= max {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), read).await;
    buf
}

/// The client error for an upstream status (D111). `message` replaces the
/// fixed text of the classes that pass one through (400, 404 for a model,
/// 413, 422, 429, 503).
fn sanitized_client_error(
    status: u16,
    info: &crate::response::UpstreamErrorBody,
    message: Option<String>,
    retry_after: Option<u64>,
) -> ApiError {
    let msg = |fixed: &str| message.clone().unwrap_or_else(|| fixed.to_string());
    match status {
        // Credential / routing problems between Shield and the backend are
        // not the client's business.
        401 | 403 | 405 | 407 => ApiError::upstream(StatusCode::BAD_GATEWAY),
        408 => upstream_timeout(),
        429 => {
            let mut e = ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_error",
                "upstream_busy",
                msg("The model server is busy, retry later."),
            );
            e.retry_after_s = Some(retry_after.unwrap_or(1));
            e
        }
        503 => {
            let mut e = ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_error",
                "upstream_unavailable",
                msg("The model server is unavailable, retry later."),
            );
            e.retry_after_s = Some(retry_after.unwrap_or(1));
            e
        }
        // Tracebacks and internals: never passed on.
        500.. => ApiError::upstream(StatusCode::BAD_GATEWAY),
        _ if status == 413 || info.context_length() => ApiError::bad_request(
            "context_length_exceeded",
            msg("The request exceeds the model's context length."),
        ),
        // The text heuristic only on a 404 (a 400 can mention a model
        // path); an explicit code on any status.
        _ if info.code.as_deref() == Some("model_not_found")
            || (status == 404 && info.names_model()) =>
        {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "invalid_request_error",
                "model_not_found",
                msg("The requested model is not available."),
            )
        }
        // The backend does not serve this route (e.g. no embeddings model).
        404 => ApiError::new(
            StatusCode::NOT_FOUND,
            "invalid_request_error",
            "endpoint_not_supported",
            "The model server does not serve this endpoint.",
        ),
        400 | 422 => ApiError::bad_request(
            "upstream_rejected",
            msg("The model server rejected the request."),
        ),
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

/// [`request_id_echo`] as the strict proxy verdict: a failure is a 502.
/// [`verify_request_id`] applies it.
fn check_request_id(
    headers: &HeaderMap,
    status: reqwest::StatusCode,
    request_id: Uuid,
    require: bool,
) -> Result<(), ApiError> {
    request_id_echo(headers, request_id, require, status.is_success())
        .map_err(|_| ApiError::upstream(StatusCode::BAD_GATEWAY))
}

/// Rule of the (rate-limited) event for a tolerated `x-request-id` mismatch.
const RULE_REQUEST_ID_MISMATCH: &str = "upstream_request_id_mismatch";

/// The echo check of a proxied request (before the status check, on every
/// forwarded path). Enforced (502) only with
/// `upstream.require_request_id_echo`: otherwise a mismatch, e.g. from a
/// gateway between Shield and the model server that sets its own
/// `x-request-id`, is logged and reported as a `system.degraded` event at
/// most once per minute, and the response is used.
pub(crate) async fn verify_request_id(
    state: &AppState,
    headers: &HeaderMap,
    status: reqwest::StatusCode,
    request_id: Uuid,
    source: &Source,
    path: &str,
) -> Result<(), ApiError> {
    let require = state.config().upstream.require_request_id_echo;
    let Err(e) = check_request_id(headers, status, request_id, require) else {
        return Ok(());
    };
    if require {
        let why = match request_id_echo(headers, request_id, require, status.is_success()) {
            Err(EchoFailure::Missing) => "missing (require_request_id_echo)",
            _ => "mismatch",
        };
        tracing::warn!(%request_id, "upstream x-request-id {why}");
        return Err(e);
    }
    let Some(suppressed) = state
        .inner
        .event_gate
        .admit(IpAddr::V4(Ipv4Addr::UNSPECIFIED), RULE_REQUEST_ID_MISMATCH)
    else {
        return Ok(());
    };
    let reason = format!(
        "upstream x-request-id does not match Shield's (not enforced: \
         upstream.require_request_id_echo is false){}",
        if suppressed > 0 {
            format!(" (+{suppressed} similar suppressed)")
        } else {
            String::new()
        }
    );
    tracing::warn!(%request_id, suppressed, "{reason}");
    let finding = Finding::deterministic(
        DETECTOR,
        RULE_REQUEST_ID_MISMATCH,
        Category::ProtocolViolation,
    )
    .with_stage(Stage::ResponseFinal);
    let ev = SecurityEvent::new(
        EventKind::SystemDegraded,
        source.clone(),
        Stage::ResponseFinal,
        Action::Allow,
    )
    .with_severity(Severity::Medium)
    .with_request(request_id, path)
    .with_findings(vec![finding])
    .with_reason(reason);
    state.registry().publish(&ev).await;
    Ok(())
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
    let path = "/v1/models";
    let timeout = Duration::from_secs(state.config().upstream.timeout_s);
    // Small and not generated: one total timeout for headers and body.
    let resp = upstream_request(state, Method::GET, path, request_id)
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| map_send_error(&e))?;
    let source = Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    verify_request_id(
        state,
        resp.headers(),
        resp.status(),
        request_id,
        &source,
        path,
    )
    .await?;
    if !resp.status().is_success() {
        let ctx = InspectCtx::new(request_id, source, Stage::ResponseFinal, path);
        return Err(upstream_error(state, &ctx, path, resp).await);
    }
    let body = read_limited(state, resp, MAX_UPSTREAM_BODY, None, None).await?;
    let v: Value = serde_json::from_slice(&body.bytes)
        .map_err(|_| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
    drop(body);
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
    Ok(json_response(StatusCode::OK, v))
}

/// Forwards a generation request and inspects the response.
///
/// Upstream limits (`upstream.*`):
/// - streaming: the response headers must arrive within `timeout_s`; then
///   only a gap of `idle_timeout_s` between chunks (and, if set, the total
///   `max_stream_s`) ends the stream, with an error event
///   ([`crate::sse::watch`]);
/// - non-streaming: servers send the headers only when the whole answer is
///   generated, so headers and body together get `max_response_s` (at
///   least `timeout_s`; `0` = unbounded), and `idle_timeout_s` applies
///   between body chunks. Bodies over `max_response_mb` get 502, and they
///   count toward `max_buffered_response_mb` while held.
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
    let up = &state.config().upstream;
    let started = tokio::time::Instant::now();
    let idle = secs(up.idle_timeout_s);
    let (header_deadline, body_deadline) = upstream_deadlines(up, started, stream);
    let rb = upstream_request(state, Method::POST, path, ctx.request_id)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::ACCEPT,
            if stream {
                "text/event-stream"
            } else {
                "application/json"
            },
        )
        .body(body);
    let resp = match send_until(rb, header_deadline).await {
        Ok(r) => r,
        Err(e) => {
            release(&mut held);
            return Err(e);
        }
    };
    if let Err(e) = verify_request_id(
        state,
        resp.headers(),
        resp.status(),
        ctx.request_id,
        &ctx.source,
        path,
    )
    .await
    {
        release(&mut held);
        return Err(e);
    }
    if !resp.status().is_success() {
        release(&mut held);
        return Err(upstream_error(state, &ctx, path, resp).await);
    }
    if let Err(e) = crate::decode::coding(resp.headers()) {
        release(&mut held);
        return Err(e);
    }
    let is_sse = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));

    if stream && is_sse && endpoint.generates_text() {
        let body = match crate::decode::body(state, resp) {
            Ok(b) => b,
            Err(e) => {
                release(&mut held);
                return Err(e);
            }
        };
        let Held {
            guard,
            permit,
            inflight,
            reservation,
            input_tokens,
            client_usage,
        } = held;
        // The meter settles the quota from the upstream chunks (ING-5).
        let meter = StreamMeter::new(reservation, input_tokens)
            .traced(state.inner.access.get(&ctx.request_id));
        let upstream = crate::sse::watch(
            body,
            idle,
            body_deadline.map(|d| (d, Duration::from_secs(up.max_stream_s))),
        );
        let inspector = StreamInspector::new(
            state.clone(),
            endpoint,
            upstream,
            ctx,
            Some(guard),
            Some(permit),
        )
        .with_meter(meter, client_usage);
        // The in-flight slot is held until the stream task ends (done,
        // client gone or stalled).
        let body = inspector.into_client_body(inflight);
        let mut r = (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            )],
            body,
        )
            .into_response();
        // Reverse proxies (nginx) must not buffer the stream.
        r.headers_mut()
            .insert("x-accel-buffering", HeaderValue::from_static("no"));
        return Ok(r);
    }
    if is_sse {
        // SSE where none was requested (or for embeddings): refuse rather
        // than forwarding uninspected content.
        release(&mut held);
        return Err(ApiError::upstream(StatusCode::BAD_GATEWAY));
    }

    let limit = usize::try_from(up.max_response_mb.max(1))
        .unwrap_or(usize::MAX)
        .saturating_mul(1024 * 1024);
    let BufferedBody { bytes, budget } =
        match read_limited(state, resp, limit, body_deadline, idle).await {
            Ok(b) => b,
            Err(e) => {
                // Out of response budget: the client is told to retry, so
                // this attempt is not charged. (Other failures after the
                // headers are charged in full, as before.)
                if e.status == StatusCode::SERVICE_UNAVAILABLE {
                    release(&mut held);
                }
                return Err(e);
            }
        };
    if endpoint == Endpoint::Embeddings {
        // Rebuilt from the allowlist: no upstream free text (RSP-3).
        let rebuilt = crate::response::rebuild_embeddings(bytes, ctx.model.as_deref());
        if let (Some(t), Some((_, Some(used)))) =
            (state.inner.access.get(&ctx.request_id), rebuilt.as_ref())
        {
            t.set_usage(Some(*used), None);
        }
        if let Some(r) = held.reservation.take() {
            r.settle(
                rebuilt
                    .as_ref()
                    .and_then(|(_, usage)| *usage)
                    .unwrap_or(held.input_tokens),
            );
        }
        drop(held);
        let Some((out, _)) = rebuilt else {
            return Err(ApiError::upstream(StatusCode::BAD_GATEWAY));
        };
        let resp = json_bytes_response(StatusCode::OK, out);
        drop(budget);
        return Ok(resp);
    }
    let parsed = serde_json::from_slice::<Value>(&bytes);
    drop(bytes);
    let mut v = parsed.map_err(|_| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
    if let (Some(t), Some(usage)) = (state.inner.access.get(&ctx.request_id), v.get("usage")) {
        t.set_usage_from(usage);
    }
    if let Some(r) = held.reservation.take() {
        let actual = usage_total(&v)
            .unwrap_or_else(|| held.input_tokens.saturating_add(estimate_output_tokens(&v)));
        r.settle(actual);
    }
    // Autonomy budget (`halt.budget`): the tool calls of this answer.
    if let Err(e) = crate::autonomy::charge_answer(state, &ctx, crate::autonomy::chat_calls(&v)) {
        drop(held);
        return Err(e);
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
    let resp = json_response(StatusCode::OK, v);
    drop(budget);
    Ok(resp)
}

// ------------------------------------------------------------- Responses API

/// Answers a refused Responses API request: a validation failure gets the
/// same event and 400 as on the chat route; an unknown or foreign
/// `previous_response_id` an aggregated event and 404.
async fn responses_refused(cx: &Ctx<'_>, e: crate::responses_api::Refusal) -> ApiError {
    match e {
        crate::responses_api::Refusal::Invalid(rej) => {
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
            rej.into_error()
        }
        crate::responses_api::Refusal::NotFound { id, foreign } => {
            response_not_found(cx, foreign).await;
            crate::responses_api::not_found(&id, true)
        }
    }
}

/// Event for a response id the principal does not own (aggregated per
/// address; never a strike: a stale id after a restart is not an attack).
async fn response_not_found(cx: &Ctx<'_>, foreign: bool) {
    cx.transport_event(
        Category::Other("response_not_found".into()),
        crate::responses_api::RULE_NOT_FOUND,
        if foreign {
            Severity::Medium
        } else {
            Severity::Low
        },
        if foreign {
            "response id of another principal"
        } else {
            "unknown response id"
        },
        false,
    )
    .await;
}

/// Forwards a Responses API creation (`POST /v1/responses`, the native
/// body) and inspects the answer through the chat response path
/// (`responses_out` for JSON, `responses_sse` for streams). Upstream
/// limits as in [`forward_generation`].
async fn forward_responses(
    state: &AppState,
    path: &str,
    body: Bytes,
    stream: bool,
    ctx: InspectCtx,
    mut held: Held,
    fwd: crate::responses_api::Fwd,
) -> Result<Response, ApiError> {
    let release = |held: &mut Held| {
        if let Some(r) = held.reservation.take() {
            r.release();
        }
    };
    let up = &state.config().upstream;
    let started = tokio::time::Instant::now();
    let idle = secs(up.idle_timeout_s);
    let (header_deadline, body_deadline) = upstream_deadlines(up, started, stream);
    let rb = upstream_request(state, Method::POST, path, ctx.request_id)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::ACCEPT,
            if stream {
                "text/event-stream"
            } else {
                "application/json"
            },
        )
        .body(body);
    let resp = match send_until(rb, header_deadline).await {
        Ok(r) => r,
        Err(e) => {
            release(&mut held);
            return Err(e);
        }
    };
    if let Err(e) = verify_request_id(
        state,
        resp.headers(),
        resp.status(),
        ctx.request_id,
        &ctx.source,
        path,
    )
    .await
    {
        release(&mut held);
        return Err(e);
    }
    if !resp.status().is_success() {
        release(&mut held);
        // Upstream response ids quoted in a passed-on message never reach
        // the client (Shield shows only its own ids).
        let e = upstream_error(state, &ctx, path, resp).await;
        return Err(crate::responses_api::scrub_upstream_ids(e, "", ""));
    }
    if let Err(e) = crate::decode::coding(resp.headers()) {
        release(&mut held);
        return Err(e);
    }
    let is_sse = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));
    if stream && is_sse {
        let body = match crate::decode::body(state, resp) {
            Ok(b) => b,
            Err(e) => {
                release(&mut held);
                return Err(e);
            }
        };
        let Held {
            guard,
            permit,
            inflight,
            reservation,
            input_tokens,
            ..
        } = held;
        let meter = StreamMeter::new(reservation, input_tokens)
            .traced(state.inner.access.get(&ctx.request_id));
        let upstream = crate::sse::watch(
            body,
            idle,
            body_deadline.map(|d| (d, Duration::from_secs(up.max_stream_s))),
        );
        let body = crate::responses_sse::stream_body(
            state, upstream, ctx, fwd, guard, permit, meter, inflight,
        );
        let mut r = (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            )],
            body,
        )
            .into_response();
        r.headers_mut()
            .insert("x-accel-buffering", HeaderValue::from_static("no"));
        return Ok(r);
    }
    if is_sse {
        // An event stream nobody asked for: refused, never forwarded.
        release(&mut held);
        return Err(ApiError::upstream(StatusCode::BAD_GATEWAY));
    }
    let limit = usize::try_from(up.max_response_mb.max(1))
        .unwrap_or(usize::MAX)
        .saturating_mul(1024 * 1024);
    let BufferedBody { bytes, budget } =
        match read_limited(state, resp, limit, body_deadline, idle).await {
            Ok(b) => b,
            Err(e) => {
                if e.status == StatusCode::SERVICE_UNAVAILABLE {
                    release(&mut held);
                }
                return Err(e);
            }
        };
    let parsed = serde_json::from_slice::<Value>(&bytes);
    drop(bytes);
    let v = parsed.map_err(|_| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
    if let (Some(t), Some(usage)) = (state.inner.access.get(&ctx.request_id), v.get("usage")) {
        t.set_usage_from(usage);
    }
    if let Some(r) = held.reservation.take() {
        let actual = crate::responses_out::usage_total(&v).unwrap_or_else(|| {
            held.input_tokens
                .saturating_add(crate::responses_out::estimate_output_tokens(&v))
        });
        r.settle(actual);
    }
    if let Err(e) =
        crate::autonomy::charge_answer(state, &ctx, crate::autonomy::responses_calls(&v))
    {
        drop(held);
        return Err(e);
    }
    let out = crate::responses_out::finish_created(state, &ctx, &fwd, v).await;
    drop(held);
    let resp = json_response(StatusCode::OK, out?);
    drop(budget);
    Ok(resp)
}

/// The stored-response routes. The id must be a response this principal
/// created (anything else is 404, the same for unknown and foreign ids);
/// the upstream answer passes the response DLP like a created response.
async fn forward_responses_stored(
    cx: &Ctx<'_>,
    route: crate::responses_api::Route,
    query: Option<&str>,
) -> Result<Response, ApiError> {
    use crate::responses_api::Route;
    use crate::responses_store::Lookup;
    let state = cx.state;
    let id = route.id().unwrap_or_default().to_string();
    let owner = responses_owner(&cx.source, cx.request_id);
    let store = &state.inner.responses;
    let binding = match store.lookup(&id, &owner) {
        Lookup::Owned(b) => b,
        Lookup::NotFound { foreign } => {
            response_not_found(cx, foreign).await;
            return Err(crate::responses_api::not_found(&id, false));
        }
    };
    // A stored response is judged with the tool context its conversation
    // had before it. Without it (a binding of an older state file, or one
    // created while the tool guard was off) the response is not shown
    // judged without it: unknown, as an expired id (the client creates it
    // again).
    if matches!(route, Route::Get(_) | Route::Cancel(_))
        && state.config().tool_guard.enabled
        && binding.before.is_none()
    {
        response_not_found(cx, false).await;
        return Err(crate::responses_api::not_found(&id, false));
    }
    let up = &binding.upstream;
    let (method, upstream_path) = match &route {
        Route::Create => return Err(ApiError::internal()),
        Route::Cancel(_) => (Method::POST, format!("/v1/responses/{up}/cancel")),
        Route::Get(_) => {
            if query.is_some_and(|q| q.split('&').any(|p| p == "stream=true")) {
                return Err(ApiError::bad_request(
                    "stream_not_supported",
                    "Streaming retrieval is not supported by this gateway (background \
                     responses are not served); retrieve the response without 'stream'.",
                ));
            }
            (Method::GET, format!("/v1/responses/{up}"))
        }
        Route::Delete(_) => (Method::DELETE, format!("/v1/responses/{up}")),
        Route::InputItems(_) => (
            Method::GET,
            format!("/v1/responses/{up}/input_items{}", input_items_query(query)),
        ),
    };
    let timeout = Duration::from_secs(state.config().upstream.timeout_s);
    let resp = upstream_request(state, method, &upstream_path, cx.request_id)
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| map_send_error(&e))?;
    verify_request_id(
        state,
        resp.headers(),
        resp.status(),
        cx.request_id,
        &cx.source,
        &cx.path,
    )
    .await?;
    let mut ctx = InspectCtx::new(
        cx.request_id,
        cx.source.clone(),
        Stage::ResponseFinal,
        cx.path.clone(),
    );
    ctx.shadow = state.shadow();
    ctx.model = binding.model.clone();
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        // Gone upstream (deleted, expired, or never stored). A cancel 404
        // may only mean the server has no cancel route: kept.
        if !matches!(route, Route::Cancel(_)) {
            store.remove(&id);
        }
        return Err(crate::responses_api::not_found(&id, false));
    }
    if !resp.status().is_success() {
        let e = upstream_error(state, &ctx, &cx.path, resp).await;
        return Err(crate::responses_api::scrub_upstream_ids(e, up, &id));
    }
    if matches!(route, Route::Delete(_)) {
        store.remove(&id);
        return Ok(json_response(
            StatusCode::OK,
            serde_json::json!({"id": id, "object": "response.deleted", "deleted": true}),
        ));
    }
    let limit = usize::try_from(state.config().upstream.max_response_mb.max(1))
        .unwrap_or(usize::MAX)
        .saturating_mul(1024 * 1024);
    let body = read_limited(state, resp, limit, None, None).await?;
    let v: Value = serde_json::from_slice(&body.bytes)
        .map_err(|_| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
    let out = match route {
        Route::Get(_) | Route::Cancel(_) => {
            crate::responses_out::finish_retrieved(state, &ctx, &id, &binding, v).await?
        }
        _ => crate::responses_out::finish_input_items(state, &ctx, &v).await?,
    };
    drop(body);
    Ok(json_response(StatusCode::OK, out))
}

/// The `input_items` query passed upstream: validated `after` / `before`
/// (ids), `limit` (1..=100) and `order`; anything else is dropped.
fn input_items_query(query: Option<&str>) -> String {
    let mut out: Vec<(&str, &str)> = Vec::new();
    for pair in query.unwrap_or_default().split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let ok = match k {
            "after" | "before" => crate::responses_store::valid_id(v),
            "limit" => v.parse::<u32>().is_ok_and(|n| (1..=100).contains(&n)),
            "order" => matches!(v, "asc" | "desc"),
            _ => false,
        };
        if ok && !out.iter().any(|(seen, _)| *seen == k) {
            out.push((k, v));
        }
    }
    if out.is_empty() {
        return String::new();
    }
    let q: Vec<String> = out.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!("?{}", q.join("&"))
}

/// Upstream error mapping, log limiting and the response budget.
#[cfg(test)]
mod upstream_tests {
    use super::*;
    use crate::response::UpstreamErrorBody;

    fn info(message: &str) -> UpstreamErrorBody {
        UpstreamErrorBody {
            message: Some(message.into()),
            ..Default::default()
        }
    }

    #[test]
    fn status_mapping() {
        let none = UpstreamErrorBody::default();
        let m = |s: &str| Some(s.to_string());
        let cases: &[(u16, UpstreamErrorBody, Option<String>, u16, &str)] = &[
            (400, none.clone(), None, 400, "upstream_rejected"),
            (422, none.clone(), m("bad field"), 400, "upstream_rejected"),
            (
                400,
                info("maximum context length is 4096 tokens"),
                None,
                400,
                "context_length_exceeded",
            ),
            (413, none.clone(), None, 400, "context_length_exceeded"),
            (
                404,
                info("The model `x` does not exist."),
                None,
                404,
                "model_not_found",
            ),
            (404, info("Not Found"), None, 404, "endpoint_not_supported"),
            (404, none.clone(), None, 404, "endpoint_not_supported"),
            // A 400 that mentions a model path is not a missing model.
            (
                400,
                info("weights for model not found"),
                None,
                400,
                "upstream_rejected",
            ),
            (
                400,
                UpstreamErrorBody {
                    code: Some("model_not_found".into()),
                    ..Default::default()
                },
                None,
                404,
                "model_not_found",
            ),
            (429, none.clone(), None, 429, "upstream_busy"),
            (503, none.clone(), None, 503, "upstream_unavailable"),
            (500, info("CUDA error"), None, 502, "upstream_error"),
            (502, none.clone(), None, 502, "upstream_error"),
            (401, none.clone(), None, 502, "upstream_error"),
            (408, none.clone(), None, 504, "upstream_timeout"),
            (409, none.clone(), m("ignored"), 400, "upstream_rejected"),
        ];
        for (status, info, msg, want, code) in cases {
            let e = sanitized_client_error(*status, info, msg.clone(), None);
            assert_eq!(
                (e.status.as_u16(), e.code),
                (*want, *code),
                "{status} {info:?}"
            );
        }
        let e = sanitized_client_error(400, &none, m("passed"), None);
        assert_eq!(e.message, "passed");
        // 409 is not a passthrough class.
        let e = sanitized_client_error(409, &none, m("x"), None);
        assert_eq!(e.message, "The model server rejected the request.");
        let e = sanitized_client_error(429, &none, None, Some(9));
        assert_eq!(e.retry_after_s, Some(9));
        let e = sanitized_client_error(503, &none, None, None);
        assert_eq!(e.retry_after_s, Some(1));
    }

    #[test]
    fn log_limiter_bursts_then_counts() {
        let l = LogLimiter::new();
        for _ in 0..LogLimiter::BURST {
            assert_eq!(l.admit(), Some(0));
        }
        assert_eq!(l.admit(), None);
        assert_eq!(l.admit(), None);
        assert_eq!(l.suppressed.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[test]
    fn log_text_is_one_short_line() {
        assert_eq!(log_text(b"a\n\n  b\x1b[31m", 100), "a b [31m");
        assert_eq!(log_text(b"abcdef", 3), "abc [...]");
    }

    #[test]
    fn encodings() {
        use crate::decode::{coding, Coding};
        let mut h = reqwest::header::HeaderMap::new();
        assert_eq!(coding(&h).unwrap(), Coding::Identity);
        h.insert("content-encoding", "identity".parse().unwrap());
        assert_eq!(coding(&h).unwrap(), Coding::Identity);
        h.insert("content-encoding", "gzip".parse().unwrap());
        assert_eq!(coding(&h).unwrap(), Coding::Gzip);
        h.insert("content-encoding", "deflate".parse().unwrap());
        assert_eq!(coding(&h).unwrap(), Coding::Deflate);
        h.insert("content-encoding", "identity, br".parse().unwrap());
        assert_eq!(coding(&h).unwrap(), Coding::Brotli);
        h.insert("content-encoding", "zstd".parse().unwrap());
        assert_eq!(coding(&h).unwrap(), Coding::Zstd);
        for bad in ["gzip, br", "compress", "zstd, zstd", "gzip, gzip"] {
            h.insert("content-encoding", bad.parse().unwrap());
            assert_eq!(coding(&h).unwrap_err().code, "upstream_encoding", "{bad}");
        }
    }

    /// Budget: grows per chunk, waits for room, then 503 with Retry-After;
    /// released on drop.
    #[tokio::test(start_paused = true)]
    async fn budget_waits_then_refuses() {
        let sem = Arc::new(tokio::sync::Semaphore::new(4));
        let mut a = None;
        charge_budget(&sem, &mut a, 1000).await.unwrap();
        charge_budget(&sem, &mut a, 3 * 1024).await.unwrap();
        assert_eq!(a.as_ref().unwrap().num_permits(), 3);
        let mut b = None;
        let t0 = tokio::time::Instant::now();
        let e = charge_budget(&sem, &mut b, 2 * 1024).await.unwrap_err();
        assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e.retry_after_s, Some(2));
        assert_eq!(t0.elapsed(), BUDGET_WAIT);
        // Room freed while waiting: admitted.
        let sem2 = sem.clone();
        let waiter = tokio::spawn(async move {
            let mut b = None;
            charge_budget(&sem2, &mut b, 2 * 1024).await.map(|()| b)
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(a);
        assert!(waiter.await.unwrap().unwrap().is_some());
        assert_eq!(sem.available_permits(), 4);
    }

    /// A response waiting for more room than is free takes none of it
    /// while it waits: a smaller response that fits in the free room is
    /// served at once, and the large one gets its room once it is free.
    #[tokio::test(start_paused = true)]
    async fn waiting_for_budget_holds_no_room() {
        let sem = Arc::new(tokio::sync::Semaphore::new(4));
        let mut other = None;
        charge_budget(&sem, &mut other, 2 * 1024).await.unwrap();
        let sem2 = sem.clone();
        let big = tokio::spawn(async move {
            let mut a = None;
            charge_budget(&sem2, &mut a, 3 * 1024).await.map(|()| a)
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(sem.available_permits(), 2);
        let t0 = tokio::time::Instant::now();
        let mut small = None;
        charge_budget(&sem, &mut small, 1024).await.unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
        drop(small);
        drop(other);
        let a = big.await.unwrap().unwrap();
        assert_eq!(a.as_ref().unwrap().num_permits(), 3);
    }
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

    #[test]
    fn h2c_offers_are_ignored_other_upgrades_kept() {
        use axum::http::Version;
        let h = |pairs: &[(&'static str, &'static str)]| {
            let mut m = HeaderMap::new();
            for (k, v) in pairs {
                m.append(*k, HeaderValue::from_static(v));
            }
            m
        };
        // The JDK HttpClient's offer.
        let mut m = h(&[
            ("connection", "Upgrade, HTTP2-Settings"),
            ("upgrade", "h2c"),
            ("http2-settings", "AAEAAEAAAAIAAAABAAMAAABkAAQBAAAAAAUAAEAA"),
            ("content-type", "application/json"),
        ]);
        assert!(ignore_h2c_offer(Version::HTTP_11, &mut m));
        assert!(!wants_upgrade(&m));
        assert!(!m.contains_key("http2-settings") && !m.contains_key(header::CONNECTION));
        assert_eq!(m[header::CONTENT_TYPE], "application/json");
        // Other connection tokens stay.
        let mut m = h(&[
            ("connection", "keep-alive"),
            ("connection", "UPGRADE , http2-settings"),
            ("upgrade", "H2C"),
        ]);
        assert!(ignore_h2c_offer(Version::HTTP_11, &mut m));
        assert_eq!(m[header::CONNECTION], "keep-alive");
        assert!(!wants_upgrade(&m));
        // Left alone: other protocols, mixed lists, empty, HTTP/1.0, HTTP/2.
        for (version, pairs) in [
            (
                Version::HTTP_11,
                &[("connection", "upgrade"), ("upgrade", "websocket")][..],
            ),
            (
                Version::HTTP_11,
                &[("connection", "upgrade"), ("upgrade", "h2c, websocket")][..],
            ),
            (
                Version::HTTP_11,
                &[("upgrade", "h2c"), ("upgrade", "websocket")][..],
            ),
            (
                Version::HTTP_11,
                &[("connection", "upgrade"), ("upgrade", "")][..],
            ),
            (Version::HTTP_11, &[("connection", "upgrade")][..]),
            (
                Version::HTTP_10,
                &[("connection", "upgrade"), ("upgrade", "h2c")][..],
            ),
            (Version::HTTP_2, &[("upgrade", "h2c")][..]),
        ] {
            let mut m = h(pairs);
            let before = m.clone();
            assert!(!ignore_h2c_offer(version, &mut m), "{version:?} {pairs:?}");
            assert_eq!(m, before);
            assert!(wants_upgrade(&m), "{version:?} {pairs:?}");
        }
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
