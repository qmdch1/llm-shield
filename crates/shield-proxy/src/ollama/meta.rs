//! Read-only discovery routes: `GET /api/tags`, `/api/ps`, `/api/version`
//! and `POST /api/show`. Answers are rebuilt from allowlists (like
//! `/v1/models`, RSP-4); model lists are filtered by the key's `models`.
//!
//! `/api/show` is passed with the Modelfile removed: `modelfile`,
//! `template`, `system`, `messages` (few-shot examples) and `license` are
//! the operator's prompt engineering and may carry the system prompt the
//! response DLP protects; `tensors` / `projector_info` and tokenizer
//! arrays are large and useless to clients. What clients read it for
//! (context length in `model_info`, `capabilities` for tools / vision /
//! thinking, `details`, `parameters` for stop words) passes. The client's
//! `verbose` flag is not forwarded.

use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, Method, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{json, Map, Value};
use shield_core::{InspectCtx, Stage};
use uuid::Uuid;

use super::{allows_model as model_allowed, upstream_source, Route};
use crate::auth::KeyEntry;
use crate::error::ApiError;
use crate::handler as h;
use crate::state::AppState;

/// Largest upstream discovery answer accepted.
const MAX_BODY: usize = 32 * 1024 * 1024;
/// Largest `/api/show` request body.
const MAX_SHOW_REQUEST: usize = 64 * 1024;
/// Longest `parameters` text of `/api/show`.
const MAX_PARAMETERS: usize = 16 * 1024;
/// Longest string value of a `model_info` entry.
const MAX_INFO_STRING: usize = 256;

/// Answers a discovery route (after authentication and rate limits).
pub(crate) async fn forward_meta(
    state: &AppState,
    request_id: Uuid,
    route: Route,
    req: Request,
    key: Option<&KeyEntry>,
) -> Result<Response, ApiError> {
    let v = match route {
        Route::Show => {
            let json_ct = req_is_json(&req_headers_ct(&req));
            let model = show_model(state, req.into_body(), json_ct, key).await?;
            let body = json!({ "model": model });
            let v = call(state, request_id, Method::POST, route.path(), Some(body)).await?;
            rebuild_show(&v)
        }
        Route::Version => {
            let v = call(state, request_id, Method::GET, route.path(), None).await?;
            rebuild_version(&v)
        }
        _ => {
            let v = call(state, request_id, Method::GET, route.path(), None).await?;
            rebuild_models(&v, route == Route::Ps, key)
        }
    };
    let v = v.ok_or_else(|| ApiError::upstream(StatusCode::BAD_GATEWAY))?;
    Ok(h::json_response(StatusCode::OK, v))
}

fn req_headers_ct(req: &Request) -> Option<String> {
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn req_is_json(ct: &Option<String>) -> bool {
    ct.as_deref().is_some_and(|v| {
        v.split(';')
            .next()
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
    })
}

/// The model named by a `/api/show` request (`model`, or the older
/// `name`), checked against the key.
async fn show_model(
    state: &AppState,
    body: Body,
    json_ct: bool,
    key: Option<&KeyEntry>,
) -> Result<String, ApiError> {
    if !json_ct {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_request_error",
            "unsupported_media_type",
            "Content-Type must be application/json.",
        ));
    }
    let cfg = state.config();
    let timeout = Duration::from_secs(cfg.inbound.http.body_read_timeout_s);
    let bytes = tokio::time::timeout(
        timeout,
        http_body_util::Limited::new(body, MAX_SHOW_REQUEST).collect(),
    )
    .await
    .map_err(|_| ApiError::request_timeout())?
    .map_err(|_| {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request_error",
            "payload_too_large",
            format!(
                "Request body too large: the limit is {} KiB.",
                MAX_SHOW_REQUEST / 1024
            ),
        )
    })?
    .to_bytes();
    let depth = cfg.inbound.json_max_depth;
    let v = crate::strict_json::parse(&bytes, depth)
        .map_err(|e| ApiError::bad_request("invalid_json", e.client_message(depth)))?;
    let model = v
        .get("model")
        .filter(|m| !m.is_null())
        .or_else(|| v.get("name"))
        .and_then(Value::as_str)
        .filter(|m| (1..=256).contains(&m.len()))
        .ok_or_else(|| {
            ApiError::bad_request("invalid_request", "'model' must be a non-empty string.")
        })?;
    if key.is_some_and(|k| !model_allowed(k, model)) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_request_error",
            "model_not_allowed",
            "The API key is not allowed to use this model.",
        ));
    }
    Ok(model.to_string())
}

/// One upstream discovery call (headers and body within `timeout_s`).
async fn call(
    state: &AppState,
    request_id: Uuid,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, ApiError> {
    let timeout = Duration::from_secs(state.config().upstream.timeout_s);
    let mut rb = h::upstream_request(state, method, path, request_id).timeout(timeout);
    if let Some(b) = body {
        rb = rb
            .header(header::CONTENT_TYPE, "application/json")
            .body(b.to_string());
    }
    let resp = rb.send().await.map_err(|e| h::map_send_error(&e))?;
    let source = upstream_source();
    h::verify_request_id(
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
        return Err(h::upstream_error(state, &ctx, path, resp).await);
    }
    let body = h::read_limited(state, resp, MAX_BODY, None, None).await?;
    serde_json::from_slice(&body.bytes).map_err(|_| ApiError::upstream(StatusCode::BAD_GATEWAY))
}

/// Model names / ids: `[A-Za-z0-9._:/@+-]{1,256}`.
fn name_token(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'+' | b'-')
        })
}

/// Short labels (`gguf`, `3.2B`, `Q4_K_M`, `llama`): same charset plus
/// space, up to 128 bytes, possibly empty.
fn label(s: &str) -> bool {
    s.len() <= 128
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'+' | b'-' | b' ')
        })
}

/// RFC 3339 timestamps.
fn timestamp(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'+' | b'-'))
}

fn copy_if(
    out: &mut Map<String, Value>,
    src: &Map<String, Value>,
    key: &str,
    ok: impl Fn(&str) -> bool,
) {
    if let Some(s) = src.get(key).and_then(Value::as_str).filter(|s| ok(s)) {
        out.insert(key.into(), Value::from(s));
    }
}

fn copy_count(out: &mut Map<String, Value>, src: &Map<String, Value>, key: &str) {
    if let Some(n) = src.get(key).and_then(Value::as_u64) {
        out.insert(key.into(), Value::from(n));
    }
}

fn rebuild_details(v: Option<&Value>) -> Option<Value> {
    let o = v?.as_object()?;
    let mut out = Map::new();
    for k in [
        "parent_model",
        "format",
        "family",
        "parameter_size",
        "quantization_level",
    ] {
        copy_if(&mut out, o, k, label);
    }
    if let Some(Value::Array(f)) = o.get("families") {
        let fams: Vec<Value> = f
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| label(s))
            .take(16)
            .map(Value::from)
            .collect();
        out.insert("families".into(), Value::Array(fams));
    }
    Some(Value::Object(out))
}

/// `/api/tags` / `/api/ps`: `{models: [...]}` with allowlisted entries,
/// filtered by the key's models. `None` when the body is not a list.
fn rebuild_models(v: &Value, ps: bool, key: Option<&KeyEntry>) -> Option<Value> {
    let models = v.as_object()?.get("models")?;
    let models = match models {
        Value::Null => &[][..],
        Value::Array(a) => a.as_slice(),
        _ => return None,
    };
    let key = key.filter(|k| !k.allows_all_models());
    let entries: Vec<Value> = models
        .iter()
        .filter_map(|m| {
            let m = m.as_object()?;
            let name = m.get("name")?.as_str().filter(|s| name_token(s))?;
            let model = m
                .get("model")
                .and_then(Value::as_str)
                .filter(|s| name_token(s))
                .unwrap_or(name);
            if key.is_some_and(|k| !model_allowed(k, name) && !model_allowed(k, model)) {
                return None;
            }
            let mut e = Map::new();
            e.insert("name".into(), Value::from(name));
            e.insert("model".into(), Value::from(model));
            copy_if(&mut e, m, "modified_at", timestamp);
            copy_count(&mut e, m, "size");
            copy_if(&mut e, m, "digest", |s| {
                (1..=128).contains(&s.len())
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b':')
            });
            if let Some(d) = rebuild_details(m.get("details")) {
                e.insert("details".into(), d);
            }
            if ps {
                copy_if(&mut e, m, "expires_at", timestamp);
                copy_count(&mut e, m, "size_vram");
                copy_count(&mut e, m, "context_length");
            }
            Some(Value::Object(e))
        })
        .collect();
    Some(json!({ "models": entries }))
}

fn rebuild_version(v: &Value) -> Option<Value> {
    let s = v.get("version")?.as_str()?;
    let ok = (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_'));
    ok.then(|| json!({ "version": s }))
}

/// `/api/show` without the Modelfile (see the module docs).
fn rebuild_show(v: &Value) -> Option<Value> {
    let o = v.as_object()?;
    let mut out = Map::new();
    if let Some(d) = rebuild_details(o.get("details")) {
        out.insert("details".into(), d);
    }
    copy_if(&mut out, o, "modified_at", timestamp);
    if let Some(Value::Array(caps)) = o.get("capabilities") {
        let caps: Vec<Value> = caps
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| (1..=32).contains(&s.len()) && label(s))
            .take(32)
            .map(Value::from)
            .collect();
        out.insert("capabilities".into(), Value::Array(caps));
    }
    if let Some(Value::Object(info)) = o.get("model_info") {
        let info: Map<String, Value> = info
            .iter()
            .filter(|(k, _)| {
                (1..=128).contains(&k.len())
                    && !k.contains("chat_template")
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            })
            .filter_map(|(k, v)| {
                let keep = match v {
                    Value::Number(_) | Value::Bool(_) => true,
                    Value::String(s) => {
                        s.len() <= MAX_INFO_STRING && !s.chars().any(char::is_control)
                    }
                    _ => false,
                };
                keep.then(|| (k.clone(), v.clone()))
            })
            .collect();
        out.insert("model_info".into(), Value::Object(info));
    }
    if let Some(p) = o.get("parameters").and_then(Value::as_str) {
        if p.len() <= MAX_PARAMETERS && !p.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            out.insert("parameters".into(), Value::from(p));
        }
    }
    Some(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_drops_the_modelfile() {
        let v = json!({
            "modelfile": "FROM x\nSYSTEM \"secret operator prompt\"",
            "template": "{{ .System }}", "system": "secret operator prompt",
            "license": "MIT", "messages": [{"role":"user","content":"few-shot"}],
            "parameters": "stop \"<|im_end|>\"\nnum_ctx 8192",
            "details": {"format":"gguf","family":"llama","families":["llama"],
                        "parameter_size":"3.2B","quantization_level":"Q4_K_M","extra":"x"},
            "model_info": {"general.architecture":"llama","llama.context_length":131072,
                           "tokenizer.ggml.tokens":["a","b"],"tokenizer.chat_template":"{{x}}",
                           "general.description":"line\u{1b}[31m"},
            "capabilities": ["completion","tools","vision"],
            "tensors": [{"name":"x"}],
            "modified_at": "2025-01-01T00:00:00Z"
        });
        let out = rebuild_show(&v).unwrap();
        let s = out.to_string();
        assert!(
            !s.contains("secret operator prompt") && !s.contains("few-shot"),
            "{s}"
        );
        assert!(out.get("template").is_none() && out.get("license").is_none());
        assert_eq!(out["model_info"]["llama.context_length"], 131072);
        assert!(out["model_info"].get("tokenizer.ggml.tokens").is_none());
        assert!(out["model_info"].get("tokenizer.chat_template").is_none());
        assert!(out["model_info"].get("general.description").is_none());
        assert_eq!(
            out["capabilities"],
            json!(["completion", "tools", "vision"])
        );
        assert!(out["details"].get("extra").is_none());
        assert!(out["parameters"].as_str().unwrap().contains("num_ctx"));
    }

    #[test]
    fn model_lists_are_rebuilt() {
        let v = json!({"models":[
            {"name":"llama3.2:latest","model":"llama3.2:latest","size":1,"digest":"abc",
             "details":{"format":"gguf"},"secret":"x","expires_at":"2025-01-01T00:00:00Z"},
            {"name":"bad name\n","model":"x"}]});
        let out = rebuild_models(&v, false, None).unwrap();
        assert_eq!(out["models"].as_array().unwrap().len(), 1);
        assert!(out["models"][0].get("secret").is_none());
        assert!(out["models"][0].get("expires_at").is_none());
        let out = rebuild_models(&v, true, None).unwrap();
        assert!(out["models"][0].get("expires_at").is_some());
        assert_eq!(
            rebuild_models(&json!({"models": null}), false, None).unwrap(),
            json!({"models": []})
        );
        assert!(rebuild_models(&json!([]), false, None).is_none());
        assert_eq!(
            rebuild_version(&json!({"version":"0.12.3"})).unwrap(),
            json!({"version":"0.12.3"})
        );
        assert!(rebuild_version(&json!({"version":"<script>"})).is_none());
    }
}
