//! The request entry point. Check order:
//!
//! 1. request id, source (peer / trusted XFF)    6. block list (key/user)
//! 2. block list (IP)                            7. per-key rate limit, model RBAC
//! 3. global concurrency                         8. body limits, strict JSON, validation
//! 4. path/method allowlist (probe events)       9. inbound detectors -> policy
//! 5. per-IP rate limit, API key auth            10. forward upstream (+ response inspection)

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
use crate::client_ip::{is_trusted, resolve_source};
use crate::error::ApiError;
use crate::pipeline::run_inbound;
use crate::request::{prepare, Endpoint};
use crate::response::inspect_json_response;
use crate::sse::StreamInspector;
use crate::state::AppState;

/// Upstream non-streaming responses larger than this are rejected.
const MAX_UPSTREAM_BODY: usize = 32 * 1024 * 1024;
const DETECTOR: &str = "shield.proxy";

/// Connection metadata inserted by the server for every request.
#[derive(Debug, Clone, Copy)]
pub struct ConnInfo {
    pub peer: SocketAddr,
    pub tls: bool,
}

pub async fn handle(State(state): State<AppState>, req: Request) -> Response {
    let request_id = Uuid::now_v7();
    let mut resp = match handle_inner(&state, request_id, req).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    };
    if let Ok(v) = HeaderValue::from_str(&request_id.to_string()) {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

fn peer_of(req: &Request) -> IpAddr {
    if let Some(ci) = req.extensions().get::<ConnInfo>() {
        return ci.peer.ip();
    }
    if let Some(ci) = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
    {
        return ci.0.ip();
    }
    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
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

    /// Publishes a transport-level rejection event; optionally records a violation.
    async fn transport_event(
        &self,
        category: Category,
        rule_id: &str,
        severity: Severity,
        reason: &str,
        violation: bool,
    ) {
        let finding = Finding::deterministic(DETECTOR, rule_id, category)
            .with_stage(Stage::Transport)
            .with_evidence(truncate_path(&self.path));
        let block = if violation {
            self.record_violation(Stage::Transport, vec![finding.clone()], true)
                .await
        } else {
            None
        };
        let ev = self
            .event(
                EventKind::InboundBlocked,
                Stage::Transport,
                Action::Block {
                    reason: reason.into(),
                },
            )
            .with_severity(severity)
            .with_findings(vec![finding])
            .with_reason(reason)
            .with_block(block.clone());
        self.state.registry().publish(&ev).await;
        self.publish_quarantine(block).await;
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
        let ev = self
            .event(EventKind::PrincipalQuarantined, Stage::Transport, action)
            .with_severity(Severity::High)
            .with_block(Some(block));
        self.state.registry().publish(&ev).await;
    }
}

fn truncate_path(p: &str) -> String {
    p.chars().take(120).collect()
}

async fn handle_inner(
    state: &AppState,
    request_id: Uuid,
    req: Request,
) -> Result<Response, ApiError> {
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

    // 2. Block list (IP only).
    if state
        .registry()
        .blocklist
        .is_blocked(&source)
        .await
        .is_some()
    {
        return Err(ApiError::blocked());
    }

    // 3. Global concurrency (load shedding).
    let permit = state
        .inner
        .concurrency
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::overloaded())?;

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
        return Err(ApiError::not_found());
    };
    if method != endpoint.method() {
        cx.transport_event(
            Category::ProtocolViolation,
            "method_not_allowed",
            Severity::Low,
            "method not allowed",
            false,
        )
        .await;
        return Err(ApiError::method_not_allowed());
    }

    // 5. Per-IP rate limit, then authentication.
    if let Err(retry) = state.inner.limits.check_ip(&source.client_ip) {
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
    let key = match state.inner.auth.authenticate(req.headers()) {
        AuthOutcome::Ok(idx) => Some(state.inner.auth.key(idx).clone()),
        AuthOutcome::Anonymous => None,
        AuthOutcome::Failed => {
            let block = state
                .registry()
                .blocklist
                .record_auth_failure(&source)
                .await;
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
            state.registry().publish(&ev).await;
            cx.publish_quarantine(block).await;
            return Err(ApiError::unauthorized());
        }
    };
    source.key_id = key.as_ref().map(|k| k.id.clone());
    source.user_id = signed_user(state, req.headers(), &source);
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

    // 7. Per-key rate limit.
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

    let guard = state.active_requests().register(ActiveRequest {
        request_id,
        started_at: chrono::Utc::now(),
        client_ip: source.client_ip,
        key_id: source.key_id.clone(),
        user_id: source.user_id.clone(),
        path: path.clone(),
        model: None,
    });

    if endpoint == Endpoint::Models {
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
        return Err(ApiError::payload_too_large());
    }
    let body_timeout = Duration::from_secs(cfg.inbound.http.body_read_timeout_s);
    let bytes = match tokio::time::timeout(
        body_timeout,
        axum::body::to_bytes(req.into_body(), limit),
    )
    .await
    {
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::REQUEST_TIMEOUT,
                "invalid_request_error",
                "request_timeout",
                "Request body read timed out.",
            ))
        }
        Ok(Err(_)) => return Err(ApiError::payload_too_large()),
        Ok(Ok(b)) => b,
    };

    let parsed = match crate::strict_json::parse(&bytes, cfg.inbound.json_max_depth) {
        Ok(v) => v,
        Err(e) => {
            let rule = match e {
                crate::strict_json::StrictJsonError::DuplicateKey => "json_duplicate_key",
                crate::strict_json::StrictJsonError::TooDeep => "json_too_deep",
                crate::strict_json::StrictJsonError::Syntax(_) => "json_syntax",
            };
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
                "Request body is not valid JSON.",
            ));
        }
    };
    let prepared = match prepare(endpoint, parsed, &cfg.inbound) {
        Ok(p) => p,
        Err(rej) => {
            cx.transport_event(
                rej.category.clone(),
                rej.rule_id,
                Severity::Low,
                rej.rule_id,
                false,
            )
            .await;
            return Err(rej.into_error());
        }
    };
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
    state
        .active_requests()
        .update(&request_id, |r| r.model = prepared.model.clone());

    // 9. Inbound detectors -> policy.
    let shadow = state.shadow();
    let mut ictx = InspectCtx::new(
        request_id,
        source.clone(),
        Stage::RequestPrompt,
        path.clone(),
    );
    ictx.model = prepared.model.clone();
    ictx.shadow = shadow;
    let timeout = Duration::from_millis(cfg.inbound.detector_timeout_ms);
    let result = run_inbound(state.registry(), &ictx, &prepared.segments, timeout).await;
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
        }
    }

    let mut action = state.registry().policy.decide(&ictx, &findings);
    if state.fail_closed() && !result.failures.is_empty() && !action.is_blocking() {
        action = Action::Block {
            reason: "detector_failure".into(),
        };
    }
    if action.is_blocking() {
        let enforced = !shadow;
        let block = cx
            .record_violation(Stage::RequestPrompt, findings.clone(), enforced)
            .await;
        let severity = severity_for(&findings, &action);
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
            return Err(ApiError::blocked());
        }
    } else if matches!(action, Action::AllowWithAlert | Action::Redact(_)) && !findings.is_empty() {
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

    // 10. Forward.
    let body = Bytes::from(
        serde_json::to_vec(&Value::Object(prepared.body)).map_err(|_| ApiError::internal())?,
    );
    let mut rctx = ictx.clone();
    rctx.prompt_text = Some(result.prompt_text.into());
    if !result.system_text.is_empty() {
        rctx.system_prompt = Some(result.system_text.into());
    }
    forward_generation(
        state,
        endpoint,
        &path,
        body,
        prepared.stream,
        rctx,
        guard,
        permit,
    )
    .await
}

/// Resolves the signed end-user id (`X-Shield-User`).
fn signed_user(state: &AppState, headers: &HeaderMap, source: &Source) -> Option<String> {
    let cfg = state.config();
    let name = cfg.auto_block.signed_user_header.as_str();
    let user = headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|u| !u.is_empty() && u.len() <= 128)?;
    let auth = &state.inner.auth;
    if auth.has_user_secret() {
        let sig = headers
            .get(format!("{name}-Signature"))
            .and_then(|v| v.to_str().ok())?;
        match auth.verify_user_signature(user, sig) {
            Some(true) => Some(user.to_string()),
            _ => {
                tracing::warn!(peer = %source.peer_ip, "invalid signed user header");
                None
            }
        }
    } else if is_trusted(&source.peer_ip, &cfg.auto_block.trusted_proxies) {
        Some(user.to_string())
    } else {
        None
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

/// Maps a non-2xx upstream response: 4xx JSON bodies are passed through
/// (re-serialized), everything else becomes a generic error.
async fn upstream_error(resp: reqwest::Response) -> Result<Response, ApiError> {
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    if status.is_client_error() {
        if let Ok(bytes) = read_limited(resp).await {
            if let Ok(v @ Value::Object(_)) = serde_json::from_slice::<Value>(&bytes) {
                return Ok(json_response(status, &v));
            }
        }
        return Err(ApiError::upstream(status));
    }
    Err(ApiError::upstream(StatusCode::BAD_GATEWAY))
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
    if !resp.status().is_success() {
        return upstream_error(resp).await;
    }
    let bytes = read_limited(resp).await?;
    let mut v: Value =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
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

#[allow(clippy::too_many_arguments)]
async fn forward_generation(
    state: &AppState,
    endpoint: Endpoint,
    path: &str,
    body: Bytes,
    stream: bool,
    ctx: InspectCtx,
    guard: ActiveRequestGuard,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<Response, ApiError> {
    let resp = upstream_request(state, Method::POST, path, ctx.request_id)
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
        .await
        .map_err(|e| map_send_error(&e))?;
    if !resp.status().is_success() {
        return upstream_error(resp).await;
    }
    let is_sse = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));

    if stream && is_sse && endpoint.generates_text() {
        let inspector = StreamInspector::new(
            state.clone(),
            endpoint,
            Box::pin(resp.bytes_stream()),
            ctx,
            Some(guard),
            Some(permit),
        );
        let body = Body::from_stream(inspector.into_body_stream());
        return Ok((
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/event-stream"),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
            ],
            body,
        )
            .into_response());
    }
    if is_sse {
        // SSE where none was requested (or for embeddings): refuse rather
        // than forwarding uninspected content.
        return Err(ApiError::upstream(StatusCode::BAD_GATEWAY));
    }

    let bytes = read_limited(resp).await?;
    let mut v: Value =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
    if endpoint.generates_text() {
        inspect_json_response(state, endpoint, &ctx, &mut v).await;
    }
    drop(guard);
    drop(permit);
    Ok(json_response(StatusCode::OK, &v))
}
