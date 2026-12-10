//! Ollama's native API (`upstream.flavor: ollama | auto`).
//!
//! Served routes: `POST /api/chat`, `/api/generate`, `/api/embed`,
//! `/api/embeddings` (inspected), and the read-only `GET /api/tags`,
//! `/api/ps`, `/api/version`, `POST /api/show` (rebuilt from allowlists).
//! Management routes (`/api/pull`, `/api/push`, `/api/delete`,
//! `/api/create`, `/api/copy`, `/api/blobs/*`) are never served and stay
//! `admin_endpoint_probe` triggers (`crate::probe`).
//!
//! No inspection is reimplemented here:
//!
//! * Requests are translated into the OpenAI shape and prepared by
//!   [`crate::request::prepare_with`] ([`prepare`]); the handler then runs
//!   the same pipeline as for `/v1` (authentication, rate limits, quotas,
//!   size limits, detectors, risk, tool hygiene, RBAC) on the translation,
//!   and forwards the native body.
//! * Streamed answers (NDJSON) are translated line by line into OpenAI
//!   chunks, fed through the SSE [`crate::sse::StreamInspector`] (response
//!   DLP, tool guard, hold-back, stream shaping, loop breaker, moderation,
//!   quota meter), and its output is translated back into NDJSON lines.
//!   An upstream error, a block or an incomplete stream ends with an
//!   NDJSON error object (`{"error": "..."}`, the Ollama convention).
//!   NDJSON has no comments, so no keepalive is sent (the upstream idle
//!   timeout still applies).
//! * Non-streamed answers are translated into a chat completion, inspected
//!   by [`crate::response::inspect_json_response`] and translated back.
//!   Embeddings are rebuilt from an allowlist (numbers only).
//!
//! Shield owns `model` / `created_at` of every answer; `context` (token
//! ids of the conversation: they would carry unmasked output) and
//! `logprobs` are never returned. `prompt_eval_count` / `eval_count` settle
//! the token quota. Errors on native routes use Ollama's shape
//! (`{"error": "message", "code": "..."}`).
//!
//! `/api/show` would reveal the operator's Modelfile (system prompt,
//! template, few-shot messages, license): only `details`, `capabilities`,
//! scalar `model_info` entries, `parameters` and `modified_at` pass, which
//! is what clients use it for (context length, tool / vision support).

mod meta;
mod prepare;
mod response;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use serde_json::{json, Value};
use shield_config::{Config, UpstreamFlavor};
use shield_core::{ActiveRequestGuard, InspectCtx};
use tokio::sync::OwnedSemaphorePermit;

pub(crate) use meta::forward_meta;
pub(crate) use prepare::{prepare, NativeRequest};

use crate::error::ApiError;
use crate::quota::Reservation;
use crate::ratelimit::CounterGuard;
use crate::request::Endpoint;
use crate::state::AppState;

/// A native Ollama route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Chat,
    Generate,
    Embed,
    Embeddings,
    Tags,
    Ps,
    Version,
    Show,
}

impl Route {
    pub fn from_path(path: &str) -> Option<Self> {
        Some(match path {
            "/api/chat" => Route::Chat,
            "/api/generate" => Route::Generate,
            "/api/embed" => Route::Embed,
            "/api/embeddings" => Route::Embeddings,
            "/api/tags" => Route::Tags,
            "/api/ps" => Route::Ps,
            "/api/version" => Route::Version,
            "/api/show" => Route::Show,
            _ => return None,
        })
    }

    pub fn path(self) -> &'static str {
        match self {
            Route::Chat => "/api/chat",
            Route::Generate => "/api/generate",
            Route::Embed => "/api/embed",
            Route::Embeddings => "/api/embeddings",
            Route::Tags => "/api/tags",
            Route::Ps => "/api/ps",
            Route::Version => "/api/version",
            Route::Show => "/api/show",
        }
    }

    pub fn method(self) -> Method {
        match self {
            Route::Tags | Route::Ps | Route::Version => Method::GET,
            _ => Method::POST,
        }
    }

    /// The `/v1` endpoint whose pipeline inspects the route (generation
    /// and embeddings). Read-only routes map to `Models` and are
    /// dispatched before anything else uses the endpoint.
    pub fn endpoint(self) -> Endpoint {
        match self {
            Route::Chat | Route::Generate => Endpoint::ChatCompletions,
            Route::Embed | Route::Embeddings => Endpoint::Embeddings,
            _ => Endpoint::Models,
        }
    }

    /// Read-only discovery route (no inspection, rebuilt answer).
    pub fn is_meta(self) -> bool {
        matches!(self, Route::Tags | Route::Ps | Route::Version | Route::Show)
    }

    pub fn generates(self) -> bool {
        matches!(self, Route::Chat | Route::Generate)
    }
}

/// The native route of `path` when the configuration may serve one
/// (`upstream.flavor` is not `openai`; `auto` is confirmed by [`served`]).
pub(crate) fn route(cfg: &Config, path: &str) -> Option<Route> {
    if cfg.upstream.flavor == UpstreamFlavor::Openai {
        return None;
    }
    Route::from_path(path)
}

/// Errors on `/api/*` use Ollama's shape when native routes are enabled.
pub(crate) fn native_error_format(cfg: &Config, path: &str) -> bool {
    cfg.upstream.flavor != UpstreamFlavor::Openai && path.starts_with("/api/")
}

/// An [`ApiError`] in Ollama's shape: `{"error": "message", "code": ...}`.
pub(crate) fn error_response(e: ApiError) -> Response {
    let body = json!({"error": e.message, "code": e.code});
    let mut resp = (e.status, axum::Json(body)).into_response();
    if let Some(s) = e.retry_after_s {
        if let Ok(v) = HeaderValue::from_str(&s.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
    }
    resp
}

/// How long a negative `auto` detection is trusted before probing again.
const AUTO_RETRY: Duration = Duration::from_secs(60);
/// Largest `/api/version` body read by the detection.
const MAX_DETECT_BODY: usize = 64 * 1024;

/// Detection results per upstream base URL (process-wide: the answer
/// depends only on the server; tests run many states in one process).
fn detections() -> &'static Mutex<HashMap<String, (bool, Instant)>> {
    static AUTO: OnceLock<Mutex<HashMap<String, (bool, Instant)>>> = OnceLock::new();
    AUTO.get_or_init(Default::default)
}

/// Whether native routes are served: `ollama`, or `auto` with an upstream
/// that answers `GET /api/version` like Ollama (cached: a positive answer
/// for the process lifetime, a negative one for [`AUTO_RETRY`]). Called
/// only after authentication, so anonymous requests never cause probes.
pub(crate) async fn served(state: &AppState) -> bool {
    match state.config().upstream.flavor {
        UpstreamFlavor::Openai => false,
        UpstreamFlavor::Ollama => true,
        UpstreamFlavor::Auto => detect(state).await,
    }
}

async fn detect(state: &AppState) -> bool {
    let base = state.inner.upstream_base.clone();
    if let Some(&(ok, at)) = detections()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&base)
    {
        if ok || at.elapsed() < AUTO_RETRY {
            return ok;
        }
    }
    let timeout = Duration::from_secs(state.config().upstream.timeout_s.clamp(1, 10));
    let probe = async {
        let resp = crate::handler::upstream_request(
            state,
            Method::GET,
            "/api/version",
            uuid::Uuid::now_v7(),
        )
        .send()
        .await
        .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let mut buf = Vec::new();
        let mut body = crate::decode::body(state, resp).ok()?;
        while let Some(chunk) = body.next().await {
            buf.extend_from_slice(&chunk.ok()?);
            if buf.len() > MAX_DETECT_BODY {
                return None;
            }
        }
        let v: Value = serde_json::from_slice(&buf).ok()?;
        v.get("version")?.as_str().filter(|s| !s.is_empty())?;
        Some(())
    };
    let ok = tokio::time::timeout(timeout, probe)
        .await
        .ok()
        .flatten()
        .is_some();
    if !ok {
        tracing::info!(
            upstream = %base,
            "upstream.flavor auto: the upstream does not answer like Ollama; native /api routes \
             are not served"
        );
    }
    detections()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(base, (ok, Instant::now()));
    ok
}

/// Whether a key may see / use an Ollama model: `llama3.2` and
/// `llama3.2:latest` name the same model, so a key listing either may use
/// both (other tags are other models).
pub(crate) fn allows_model(k: &crate::auth::KeyEntry, name: &str) -> bool {
    k.allows_model(name)
        || name
            .strip_suffix(":latest")
            .is_some_and(|base| k.allows_model(base))
        || (!name.contains(':') && k.allows_model(&format!("{name}:latest")))
}

/// Appends every string under `v` (one per line).
pub(crate) fn collect_text(v: &Value, out: &mut String) {
    match v {
        Value::String(s) if !s.is_empty() => {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(s);
        }
        Value::Array(a) => a.iter().for_each(|x| collect_text(x, out)),
        Value::Object(o) => o.values().for_each(|x| collect_text(x, out)),
        _ => {}
    }
}

/// Resources a forwarded request holds until its answer is finished.
pub(crate) struct Hold {
    pub guard: ActiveRequestGuard,
    pub permit: OwnedSemaphorePermit,
    pub inflight: CounterGuard,
    pub reservation: Option<Reservation>,
    pub input_tokens: u64,
}

/// Forwards an inspected native generation / embeddings request and
/// inspects the answer. Upstream limits are those of the `/v1` path:
/// streaming waits `timeout_s` for headers, then `idle_timeout_s` between
/// chunks (and `max_stream_s` in total); a non-streaming answer gets
/// `max_response_s` (at least `timeout_s`), `max_response_mb` and the
/// response memory budget.
pub(crate) async fn forward(
    state: &AppState,
    route: Route,
    body: Bytes,
    stream: bool,
    ctx: InspectCtx,
    mut hold: Hold,
) -> Result<Response, ApiError> {
    use crate::handler as h;
    // Upstream failures before any output: charge nothing.
    let release = |hold: &mut Hold| {
        if let Some(r) = hold.reservation.take() {
            r.release();
        }
    };
    let up = &state.config().upstream;
    let started = tokio::time::Instant::now();
    let idle = h::secs(up.idle_timeout_s);
    let (header_deadline, body_deadline) = if stream {
        (
            Some(started + Duration::from_secs(up.timeout_s)),
            h::secs(up.max_stream_s).map(|d| started + d),
        )
    } else {
        let total = h::secs(up.max_response_s).map(|d| d.max(Duration::from_secs(up.timeout_s)));
        let deadline = total.map(|d| started + d);
        (deadline, deadline)
    };
    let path = route.path();
    let rb = h::upstream_request(state, Method::POST, path, ctx.request_id)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::ACCEPT,
            if stream {
                "application/x-ndjson"
            } else {
                "application/json"
            },
        )
        .body(body);
    let resp = match h::send_until(rb, header_deadline).await {
        Ok(r) => r,
        Err(e) => {
            release(&mut hold);
            return Err(e);
        }
    };
    let checked = async {
        h::verify_request_id(
            state,
            resp.headers(),
            resp.status(),
            ctx.request_id,
            &ctx.source,
            path,
        )
        .await?;
        crate::decode::coding(resp.headers()).map(drop)
    };
    if let Err(e) = checked.await {
        release(&mut hold);
        return Err(e);
    }
    if !resp.status().is_success() {
        release(&mut hold);
        return Err(h::upstream_error(state, &ctx, path, resp).await);
    }
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let ndjson = content_type.starts_with("application/x-ndjson");
    if ndjson && stream && route.generates() {
        let body = match crate::decode::body(state, resp) {
            Ok(b) => b,
            Err(e) => {
                release(&mut hold);
                return Err(e);
            }
        };
        return Ok(response::stream(
            state,
            route,
            body,
            ctx,
            hold,
            idle,
            body_deadline.map(|d| (d, Duration::from_secs(up.max_stream_s))),
        ));
    }
    if ndjson || content_type.starts_with("text/event-stream") {
        // A stream where none was requested (or an SSE stream from a
        // server that is not Ollama): refused rather than forwarded
        // uninspected.
        release(&mut hold);
        return Err(ApiError::upstream(StatusCode::BAD_GATEWAY));
    }
    let limit = usize::try_from(up.max_response_mb.max(1))
        .unwrap_or(usize::MAX)
        .saturating_mul(1024 * 1024);
    let buffered = match h::read_limited(state, resp, limit, body_deadline, idle).await {
        Ok(b) => b,
        Err(e) => {
            // Out of response budget: the client retries, nothing charged.
            if e.status == StatusCode::SERVICE_UNAVAILABLE {
                release(&mut hold);
            }
            return Err(e);
        }
    };
    let h::BufferedBody { bytes, budget } = buffered;
    let out = match route {
        Route::Embed | Route::Embeddings => {
            let rebuilt = response::rebuild_embeddings(route, bytes, ctx.model.as_deref());
            if let (Some(t), Some((_, Some(used)))) =
                (state.inner.access.get(&ctx.request_id), rebuilt.as_ref())
            {
                t.set_usage(Some(*used), None);
            }
            if let Some(r) = hold.reservation.take() {
                r.settle(
                    rebuilt
                        .as_ref()
                        .and_then(|(_, n)| *n)
                        .unwrap_or(hold.input_tokens),
                );
            }
            rebuilt.map(|(b, _)| b)
        }
        _ => response::inspect_json(state, route, bytes, &ctx, &mut hold).await,
    };
    drop(hold);
    let out = out.ok_or_else(|| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
    let resp = h::json_bytes_response(StatusCode::OK, out);
    drop(budget);
    Ok(resp)
}

/// A source for upstream calls not tied to a client (discovery routes).
fn upstream_source() -> shield_core::Source {
    shield_core::Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}
