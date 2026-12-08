//! Mock Ollama server and a Shield in front of it (`upstream.flavor`).
#![allow(dead_code)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{MemorySink, Registry, SecurityEvent};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::common::{base_yaml, CLIENT_KEY, UPSTREAM_KEY};

#[derive(Default)]
pub struct OllamaMock {
    pub requests: Mutex<Vec<(String, HeaderMap, Value)>>,
    /// Text pieces of the answer (one NDJSON line each).
    pub pieces: Mutex<Vec<String>>,
    /// Stream one byte per chunk.
    pub split_bytes: Mutex<bool>,
    /// Emit `{"error": ...}` after this many pieces (no `done` line).
    pub error_after: Mutex<Option<usize>>,
    /// Add a tool call line before the `done` line (chat).
    pub tool_call: Mutex<Option<Value>>,
    /// `eval_count` of the `done` line.
    pub eval_count: Mutex<u64>,
}

impl OllamaMock {
    pub fn hits(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
    pub fn last(&self) -> (String, HeaderMap, Value) {
        self.requests
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("no upstream request")
    }
    pub fn set_pieces(&self, pieces: &[&str]) {
        *self.pieces.lock().unwrap() = pieces.iter().map(|s| s.to_string()).collect();
    }
}

fn record(st: &OllamaMock, path: &str, headers: &HeaderMap, body: &Value) {
    st.requests
        .lock()
        .unwrap()
        .push((path.to_string(), headers.clone(), body.clone()));
}

fn done_line(model: &Value, generate: bool, eval: u64) -> Value {
    let mut v = json!({"model": model, "created_at": "2025-01-01T00:00:00Z", "done": true,
        "done_reason": "stop", "total_duration": 11, "load_duration": 2, "prompt_eval_count": 7,
        "prompt_eval_duration": 3, "eval_count": eval, "eval_duration": 5});
    if generate {
        v["response"] = json!("");
        v["context"] = json!([1, 2, 3]);
    } else {
        v["message"] = json!({"role": "assistant", "content": ""});
    }
    v
}

fn piece_line(model: &Value, generate: bool, p: &str) -> Value {
    if generate {
        json!({"model": model, "created_at": "2025-01-01T00:00:00Z", "response": p, "done": false})
    } else {
        json!({"model": model, "created_at": "2025-01-01T00:00:00Z",
               "message": {"role": "assistant", "content": p}, "done": false})
    }
}

fn answer(st: &OllamaMock, body: &Value, generate: bool) -> Response {
    let model = body["model"].clone();
    let pieces = st.pieces.lock().unwrap().clone();
    let eval = *st.eval_count.lock().unwrap();
    let tool = st.tool_call.lock().unwrap().clone();
    if body.get("stream") != Some(&json!(false)) {
        let mut lines: Vec<String> = Vec::new();
        let error_after = *st.error_after.lock().unwrap();
        for (i, p) in pieces.iter().enumerate() {
            if error_after == Some(i) {
                lines.push(json!({"error": "model runner crashed"}).to_string());
                break;
            }
            lines.push(piece_line(&model, generate, p).to_string());
        }
        if error_after.is_none() {
            if let (Some(t), false) = (&tool, generate) {
                lines.push(
                    json!({"model": model, "created_at": "2025-01-01T00:00:00Z",
                           "message": {"role": "assistant", "content": "", "tool_calls": [t]},
                           "done": false})
                    .to_string(),
                );
            }
            lines.push(done_line(&model, generate, eval).to_string());
        }
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        let body = if *st.split_bytes.lock().unwrap() {
            let bytes = text.into_bytes();
            Body::from_stream(futures::stream::unfold(0usize, move |i| {
                let bytes = bytes.clone();
                async move {
                    if i >= bytes.len() {
                        return None;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    Some((Ok::<_, Infallible>(Bytes::from(vec![bytes[i]])), i + 1))
                }
            }))
        } else {
            Body::from(text)
        };
        return ([("content-type", "application/x-ndjson")], body).into_response();
    }
    let mut v = done_line(&model, generate, eval);
    let text = pieces.concat();
    if generate {
        v["response"] = json!(text);
    } else {
        v["message"] = json!({"role": "assistant", "content": text});
        if let Some(t) = tool {
            v["message"]["tool_calls"] = json!([t]);
        }
    }
    Json(v).into_response()
}

async fn chat(
    State(st): State<Arc<OllamaMock>>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> Response {
    record(&st, "/api/chat", &headers, &b);
    answer(&st, &b, false)
}

async fn generate(
    State(st): State<Arc<OllamaMock>>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> Response {
    record(&st, "/api/generate", &headers, &b);
    answer(&st, &b, true)
}

async fn embed(
    State(st): State<Arc<OllamaMock>>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> Response {
    record(&st, "/api/embed", &headers, &b);
    Json(
        json!({"model": b["model"], "embeddings": [[0.1, -0.2]], "total_duration": 5,
                "prompt_eval_count": 4, "debug": "upstream secret"}),
    )
    .into_response()
}

async fn embeddings(
    State(st): State<Arc<OllamaMock>>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> Response {
    record(&st, "/api/embeddings", &headers, &b);
    Json(json!({"embedding": [0.5, 0.25], "debug": "upstream secret"})).into_response()
}

fn models() -> Value {
    json!({"models": [
        {"name": "m:latest", "model": "m:latest", "modified_at": "2025-01-01T00:00:00Z",
         "size": 123, "digest": "abc123",
         "details": {"format": "gguf", "family": "llama", "families": ["llama"],
                     "parameter_size": "3.2B", "quantization_level": "Q4_K_M"},
         "expires_at": "2025-01-01T00:05:00Z", "size_vram": 100, "extra": "upstream secret"},
        {"name": "secret-model:latest", "model": "secret-model:latest", "size": 1}
    ]})
}

async fn tags(State(st): State<Arc<OllamaMock>>, headers: HeaderMap) -> Response {
    record(&st, "/api/tags", &headers, &Value::Null);
    Json(models()).into_response()
}

async fn ps(State(st): State<Arc<OllamaMock>>, headers: HeaderMap) -> Response {
    record(&st, "/api/ps", &headers, &Value::Null);
    Json(models()).into_response()
}

async fn version(State(st): State<Arc<OllamaMock>>, headers: HeaderMap) -> Response {
    record(&st, "/api/version", &headers, &Value::Null);
    Json(json!({"version": "0.12.3"})).into_response()
}

async fn show(
    State(st): State<Arc<OllamaMock>>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> Response {
    record(&st, "/api/show", &headers, &b);
    Json(json!({
        "modelfile": "FROM m\nSYSTEM \"OPERATOR SECRET PROMPT\"",
        "template": "{{ .System }} {{ .Prompt }}",
        "system": "OPERATOR SECRET PROMPT",
        "license": "LICENSE TEXT",
        "parameters": "stop \"<|im_end|>\"\nnum_ctx 8192",
        "details": {"format": "gguf", "family": "llama"},
        "model_info": {"general.architecture": "llama", "llama.context_length": 131072,
                       "tokenizer.ggml.tokens": ["a", "b"]},
        "capabilities": ["completion", "tools"],
        "modified_at": "2025-01-01T00:00:00Z"
    }))
    .into_response()
}

async fn any_other(State(st): State<Arc<OllamaMock>>, headers: HeaderMap) -> Response {
    record(&st, "other", &headers, &Value::Null);
    (StatusCode::OK, "upstream management endpoint reached").into_response()
}

pub async fn start_ollama_mock() -> (SocketAddr, Arc<OllamaMock>) {
    let st = Arc::new(OllamaMock::default());
    st.set_pieces(&["Hello", ", wor", "ld!"]);
    *st.eval_count.lock().unwrap() = 9;
    let app = Router::new()
        .route("/api/chat", post(chat))
        .route("/api/generate", post(generate))
        .route("/api/embed", post(embed))
        .route("/api/embeddings", post(embeddings))
        .route("/api/tags", get(tags))
        .route("/api/ps", get(ps))
        .route("/api/version", get(version))
        .route("/api/show", post(show))
        .fallback(any_other)
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, st)
}

pub struct OllamaShield {
    pub url: String,
    pub sink: MemorySink,
    pub mock: Arc<OllamaMock>,
    pub client: reqwest::Client,
    _shutdown: oneshot::Sender<()>,
}

/// The common test config with `upstream.flavor: <flavor>`.
pub fn flavor_yaml(upstream: SocketAddr, flavor: &str) -> String {
    base_yaml(upstream).replace(
        &format!("  api_key: \"{UPSTREAM_KEY}\"\n"),
        &format!("  api_key: \"{UPSTREAM_KEY}\"\n  flavor: {flavor}\n"),
    )
}

/// A mock Ollama and a Shield with `upstream.flavor: ollama`; `tweak` edits
/// the YAML, `reg` the registry, `setup` the mock.
pub async fn start(
    tweak: impl FnOnce(String) -> String,
    reg: impl FnOnce(Registry) -> Registry,
    setup: impl FnOnce(&OllamaMock),
) -> OllamaShield {
    let (up, mock) = start_ollama_mock().await;
    setup(&mock);
    let yaml = tweak(flavor_yaml(up, "ollama"));
    serve_with(yaml, reg, mock).await
}

/// Like [`start`] with media inspection available (the shared inspector).
/// `None` when the models are missing (test skipped).
pub async fn start_media(
    tweak: impl FnOnce(String) -> String,
    reg: impl FnOnce(Registry) -> Registry,
) -> Option<OllamaShield> {
    let insp = crate::common::media_inspector()?;
    let (up, mock) = start_ollama_mock().await;
    let yaml = tweak(flavor_yaml(up, "ollama"));
    Some(serve_with_state(yaml, reg, mock, move |s| s.with_media_inspector(insp)).await)
}

pub async fn serve_with(
    yaml: String,
    reg: impl FnOnce(Registry) -> Registry,
    mock: Arc<OllamaMock>,
) -> OllamaShield {
    serve_with_state(yaml, reg, mock, |s| s).await
}

pub async fn serve_with_state(
    yaml: String,
    reg: impl FnOnce(Registry) -> Registry,
    mock: Arc<OllamaMock>,
    state_tweak: impl FnOnce(shield_proxy::AppState) -> shield_proxy::AppState,
) -> OllamaShield {
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("test config"));
    let sink = MemorySink::new();
    let registry = reg(Registry::new()).with_sink(Arc::new(sink.clone()));
    let state = state_tweak(shield_proxy::AppState::new(config, registry).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        shield_proxy::serve(listener, state, None, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    OllamaShield {
        url: format!("http://{addr}"),
        sink,
        mock,
        client: shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap(),
        _shutdown: tx,
    }
}

impl OllamaShield {
    pub fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}{}", self.url, path))
            .bearer_auth(CLIENT_KEY)
    }

    pub fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .get(format!("{}{}", self.url, path))
            .bearer_auth(CLIENT_KEY)
    }

    /// POST JSON; returns (status, body text).
    pub async fn send(&self, path: &str, body: Value) -> (u16, String) {
        let r = self.post(path).json(&body).send().await.unwrap();
        let status = r.status().as_u16();
        (status, r.text().await.unwrap())
    }

    pub async fn events_where(&self, f: impl Fn(&SecurityEvent) -> bool) -> Vec<SecurityEvent> {
        for _ in 0..50 {
            let evs: Vec<_> = self.sink.events().into_iter().filter(|e| f(e)).collect();
            if !evs.is_empty() {
                return evs;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Vec::new()
    }
}

/// NDJSON body -> JSON lines.
pub fn ndjson(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad line {l:?}: {e}")))
        .collect()
}

/// Concatenated `message.content` (chat) or `response` (generate).
pub fn ndjson_text(lines: &[Value]) -> String {
    lines
        .iter()
        .filter_map(|l| {
            l.pointer("/message/content")
                .or_else(|| l.get("response"))
                .and_then(Value::as_str)
        })
        .collect()
}
