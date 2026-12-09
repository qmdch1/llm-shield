//! Responses API test harness: a mock `/v1/responses` upstream (create,
//! stream, retrieve, delete, input items, cancel) and a shield in front of
//! it.
#![allow(dead_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{MemorySink, Registry, SecurityEvent};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::common::{base_yaml, CLIENT_KEY};

pub const OTHER_KEY: &str = "limited-key-456";

/// How a streamed reply ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The events as given.
    Normal,
    /// A transport error after the events (connection cut).
    Cut,
}

/// How the mock answers `POST /v1/responses/{id}/cancel` for a stored id
/// (an unknown id is 404).
#[derive(Clone, Debug)]
pub enum Cancel {
    /// Like vLLM / OpenAI: only background responses can be cancelled
    /// (400 otherwise).
    Synchronous,
    /// The stored response becomes `cancelled` and is returned.
    Cancelled,
    /// This status and JSON body.
    Fail(u16, Value),
}

pub struct Upstream {
    /// (method + path, body) of every request.
    pub requests: Mutex<Vec<(String, Value)>>,
    /// Output items of replies (default: one message saying "Hello world").
    pub output: Mutex<Value>,
    pub status: Mutex<Value>,
    /// Raw events of streamed replies; `None`: generated from the reply.
    pub events: Mutex<Option<Vec<String>>>,
    /// Streamed replies are cut into chunks of this many bytes.
    pub chunk: Mutex<usize>,
    pub end: Mutex<End>,
    pub stored: Mutex<HashMap<String, Value>>,
    pub inputs: Mutex<HashMap<String, Value>>,
    pub counter: AtomicU64,
    pub cancel: Mutex<Cancel>,
    /// Request headers of cancel calls.
    pub cancel_headers: Mutex<Vec<HeaderMap>>,
    /// When set, `POST /v1/responses` answers this status and JSON body.
    pub create_fail: Mutex<Option<(u16, Value)>>,
}

impl Default for Upstream {
    fn default() -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            output: Mutex::new(json!([{"type":"message","id":"msg_up","status":"completed",
                "role":"assistant","content":[{"type":"output_text","text":"Hello world","annotations":[]}]}])),
            status: Mutex::new(json!("completed")),
            events: Mutex::new(None),
            chunk: Mutex::new(1 << 20),
            end: Mutex::new(End::Normal),
            stored: Mutex::new(HashMap::new()),
            inputs: Mutex::new(HashMap::new()),
            counter: AtomicU64::new(0),
            cancel: Mutex::new(Cancel::Synchronous),
            cancel_headers: Mutex::new(Vec::new()),
            create_fail: Mutex::new(None),
        }
    }
}

impl Upstream {
    pub fn hits(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
    pub fn last(&self) -> (String, Value) {
        self.requests
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("no request")
    }
    pub fn set_output(&self, v: Value) {
        *self.output.lock().unwrap() = v;
    }
    pub fn set_events(&self, events: Vec<Value>) {
        *self.events.lock().unwrap() = Some(events.iter().map(sse).collect());
    }
}

/// `event: <type>\ndata: <json>\n\n`.
pub fn sse(v: &Value) -> String {
    format!(
        "event: {}\ndata: {v}\n\n",
        v["type"].as_str().unwrap_or("message")
    )
}

/// A realistic event sequence for a finished response object.
pub fn events_for(resp: &Value) -> Vec<Value> {
    let mut seq = 0;
    let mut ev = |mut v: Value| {
        v["sequence_number"] = json!(seq);
        seq += 1;
        v
    };
    let mut start = resp.clone();
    start["status"] = json!("in_progress");
    start["output"] = json!([]);
    start["usage"] = Value::Null;
    let mut out = vec![
        ev(json!({"type":"response.created","response":start.clone()})),
        ev(json!({"type":"response.in_progress","response":start})),
    ];
    let pieces = |s: &str| -> Vec<String> {
        s.chars()
            .collect::<Vec<_>>()
            .chunks(3)
            .map(|c| c.iter().collect())
            .collect()
    };
    for (i, item) in resp["output"].as_array().unwrap().iter().enumerate() {
        let id = item["id"].clone();
        let mut added = item.clone();
        match item["type"].as_str().unwrap() {
            "message" => {
                added["content"] = json!([]);
                added["status"] = json!("in_progress");
                out.push(ev(
                    json!({"type":"response.output_item.added","output_index":i,"item":added}),
                ));
                for (ci, part) in item["content"].as_array().unwrap().iter().enumerate() {
                    let text = part["text"].as_str().unwrap_or_default();
                    out.push(ev(json!({"type":"response.content_part.added","item_id":id,"output_index":i,
                        "content_index":ci,"part":{"type":"output_text","text":"","annotations":[]}})));
                    for p in pieces(text) {
                        out.push(ev(json!({"type":"response.output_text.delta","item_id":id,"output_index":i,
                            "content_index":ci,"delta":p,"logprobs":[]})));
                    }
                    out.push(ev(
                        json!({"type":"response.output_text.done","item_id":id,"output_index":i,
                        "content_index":ci,"text":text,"logprobs":[]}),
                    ));
                    out.push(ev(
                        json!({"type":"response.content_part.done","item_id":id,"output_index":i,
                        "content_index":ci,"part":part}),
                    ));
                }
            }
            "function_call" => {
                added["arguments"] = json!("");
                added["status"] = json!("in_progress");
                out.push(ev(
                    json!({"type":"response.output_item.added","output_index":i,"item":added}),
                ));
                let args = item["arguments"].as_str().unwrap_or_default();
                for p in pieces(args) {
                    out.push(ev(
                        json!({"type":"response.function_call_arguments.delta","item_id":id,
                        "output_index":i,"delta":p}),
                    ));
                }
                out.push(ev(
                    json!({"type":"response.function_call_arguments.done","item_id":id,
                    "output_index":i,"arguments":args}),
                ));
            }
            "reasoning" => {
                added["summary"] = json!([]);
                out.push(ev(
                    json!({"type":"response.output_item.added","output_index":i,"item":added}),
                ));
                for (si, part) in item["summary"].as_array().unwrap().iter().enumerate() {
                    let text = part["text"].as_str().unwrap_or_default();
                    out.push(ev(json!({"type":"response.reasoning_summary_part.added","item_id":id,
                        "output_index":i,"summary_index":si,"part":{"type":"summary_text","text":""}})));
                    for p in pieces(text) {
                        out.push(ev(
                            json!({"type":"response.reasoning_summary_text.delta","item_id":id,
                            "output_index":i,"summary_index":si,"delta":p}),
                        ));
                    }
                    out.push(ev(
                        json!({"type":"response.reasoning_summary_text.done","item_id":id,
                        "output_index":i,"summary_index":si,"text":text}),
                    ));
                }
            }
            _ => {
                out.push(ev(
                    json!({"type":"response.output_item.added","output_index":i,"item":added}),
                ));
            }
        }
        out.push(ev(
            json!({"type":"response.output_item.done","output_index":i,"item":item}),
        ));
    }
    let terminal = match resp["status"].as_str() {
        Some("incomplete") => "response.incomplete",
        Some("failed") => "response.failed",
        _ => "response.completed",
    };
    out.push(ev(json!({"type":terminal,"response":resp})));
    out
}

fn input_items(input: &Value) -> Value {
    match input {
        Value::String(s) => json!([{"type":"message","id":"msg_in0","role":"user",
            "content":[{"type":"input_text","text":s}]}]),
        Value::Array(a) => Value::Array(a.clone()),
        _ => json!([]),
    }
}

async fn create(State(up): State<Arc<Upstream>>, Json(body): Json<Value>) -> Response {
    up.requests
        .lock()
        .unwrap()
        .push(("POST /v1/responses".into(), body.clone()));
    if let Some((status, v)) = up.create_fail.lock().unwrap().clone() {
        return (StatusCode::from_u16(status).unwrap(), Json(v)).into_response();
    }
    let n = up.counter.fetch_add(1, Ordering::Relaxed);
    let id = format!("resp_up{n}");
    let resp = json!({
        "id": id, "object": "response", "created_at": 1_700_000_000, "status": up.status.lock().unwrap().clone(),
        "error": null, "incomplete_details": null, "model": body["model"],
        "instructions": body["instructions"], "tools": body.get("tools").cloned().unwrap_or(json!([])),
        "output": up.output.lock().unwrap().clone(),
        "usage": {"input_tokens": 5, "input_tokens_details": {"cached_tokens": 0},
                  "output_tokens": 7, "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 12},
        "metadata": {"upstream_echo": "UPSTREAM-ECHO"},
    });
    if body["store"] != json!(false) {
        up.stored.lock().unwrap().insert(id.clone(), resp.clone());
        up.inputs
            .lock()
            .unwrap()
            .insert(id.clone(), input_items(&body["input"]));
    }
    if body["stream"] != json!(true) {
        return Json(resp).into_response();
    }
    let events = up
        .events
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| events_for(&resp).iter().map(sse).collect());
    let text: Vec<u8> = events.concat().into_bytes();
    let size = (*up.chunk.lock().unwrap()).max(1);
    let chunks: Vec<Result<Bytes, std::io::Error>> = text
        .chunks(size)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    let cut = *up.end.lock().unwrap() == End::Cut;
    // The cut comes after the data was sent (not before the headers).
    let tail = futures::stream::once(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        Err(std::io::Error::other("cut"))
    })
    .filter(move |_| futures::future::ready(cut));
    (
        [("content-type", "text/event-stream")],
        Body::from_stream(futures::stream::iter(chunks).chain(tail)),
    )
        .into_response()
}

async fn retrieve(State(up): State<Arc<Upstream>>, Path(id): Path<String>) -> Response {
    up.requests
        .lock()
        .unwrap()
        .push((format!("GET /v1/responses/{id}"), Value::Null));
    match up.stored.lock().unwrap().get(&id) {
        Some(v) => Json(v.clone()).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"error":{"message":"not found","code":"not_found"}})),
        )
            .into_response(),
    }
}

async fn delete(State(up): State<Arc<Upstream>>, Path(id): Path<String>) -> Response {
    up.requests
        .lock()
        .unwrap()
        .push((format!("DELETE /v1/responses/{id}"), Value::Null));
    match up.stored.lock().unwrap().remove(&id) {
        Some(_) => {
            Json(json!({"id": id, "object": "response.deleted", "deleted": true, "x": "UPSTREAM"}))
                .into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn items(
    State(up): State<Arc<Upstream>>,
    Path(id): Path<String>,
    uri: axum::http::Uri,
) -> Response {
    up.requests.lock().unwrap().push((
        format!(
            "GET /v1/responses/{id}/input_items{}",
            uri.query().map(|q| format!("?{q}")).unwrap_or_default()
        ),
        Value::Null,
    ));
    match up.inputs.lock().unwrap().get(&id) {
        Some(v) => Json(
            json!({"object":"list","data":v,"first_id":"msg_in0","last_id":"msg_in0",
            "has_more":false}),
        )
        .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn cancel(
    State(up): State<Arc<Upstream>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    up.requests
        .lock()
        .unwrap()
        .push((format!("POST /v1/responses/{id}/cancel"), Value::Null));
    up.cancel_headers.lock().unwrap().push(headers);
    let mode = up.cancel.lock().unwrap().clone();
    let mut stored = up.stored.lock().unwrap();
    let Some(r) = stored.get_mut(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(
                json!({"error":{"message":format!("Response with id '{id}' not found."),
                "type":"invalid_request_error","code":"not_found"}}),
            ),
        )
            .into_response();
    };
    match mode {
        Cancel::Synchronous => (
            StatusCode::BAD_REQUEST,
            Json(
                json!({"error":{"message":"Cannot cancel a synchronous response.",
                "type":"invalid_request_error","code":null}}),
            ),
        )
            .into_response(),
        Cancel::Cancelled => {
            r["status"] = json!("cancelled");
            Json(r.clone()).into_response()
        }
        Cancel::Fail(status, body) => {
            (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
        }
    }
}

async fn other(State(up): State<Arc<Upstream>>, uri: axum::http::Uri) -> Response {
    up.requests
        .lock()
        .unwrap()
        .push((format!("OTHER {}", uri.path()), Value::Null));
    StatusCode::IM_A_TEAPOT.into_response()
}

pub struct H {
    pub url: String,
    pub sink: MemorySink,
    pub up: Arc<Upstream>,
    pub client: reqwest::Client,
    _shutdown: oneshot::Sender<()>,
}

/// A mock upstream and a shield; `inbound` lines are added under
/// `inbound:`, `tweak` edits the whole YAML.
pub async fn start(
    inbound: &str,
    tweak: impl FnOnce(String) -> String,
    reg: impl FnOnce(Registry) -> Registry,
) -> H {
    start_with_state(inbound, tweak, reg, |s| s).await
}

/// Like [`start`] with media inspection available (the shared inspector).
/// `None` when the models are missing (test skipped).
pub async fn start_media(inbound: &str, reg: impl FnOnce(Registry) -> Registry) -> Option<H> {
    let insp = crate::common::media_inspector()?;
    Some(start_with_state(inbound, |y| y, reg, move |s| s.with_media_inspector(insp)).await)
}

pub async fn start_with_state(
    inbound: &str,
    tweak: impl FnOnce(String) -> String,
    reg: impl FnOnce(Registry) -> Registry,
    state_tweak: impl FnOnce(shield_proxy::AppState) -> shield_proxy::AppState,
) -> H {
    let up = Arc::new(Upstream::default());
    let app = Router::new()
        .route("/v1/responses", post(create))
        .route("/v1/responses/{id}", get(retrieve).delete(delete))
        .route("/v1/responses/{id}/input_items", get(items))
        .route("/v1/responses/{id}/cancel", post(cancel))
        .fallback(other)
        .with_state(up.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let yaml = tweak(format!("{}{inbound}", base_yaml(addr)));
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("test config"));
    let sink = MemorySink::new();
    let registry = reg(Registry::new()).with_sink(Arc::new(sink.clone()));
    let state = state_tweak(shield_proxy::AppState::new(config, registry).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        shield_proxy::serve(listener, state, None, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    H {
        url: format!("http://{saddr}"),
        sink,
        up,
        client: shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap(),
        _shutdown: tx,
    }
}

impl H {
    pub async fn create_as(&self, key: &str, body: Value) -> (u16, Value) {
        let r = self
            .client
            .post(format!("{}/v1/responses", self.url))
            .bearer_auth(key)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    pub async fn create(&self, body: Value) -> (u16, Value) {
        self.create_as(CLIENT_KEY, body).await
    }

    pub async fn call(&self, key: &str, method: reqwest::Method, path: &str) -> (u16, Value) {
        let r = self
            .client
            .request(method, format!("{}{path}", self.url))
            .bearer_auth(key)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    /// Streams a creation: (status, typed events, raw body).
    pub async fn stream(&self, key: &str, mut body: Value) -> (u16, Vec<Value>, String) {
        body["stream"] = json!(true);
        let r = self
            .client
            .post(format!("{}/v1/responses", self.url))
            .bearer_auth(key)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let text = r.text().await.unwrap_or_default();
        (status, parse_events(&text), text)
    }

    pub async fn events_where(&self, f: impl Fn(&SecurityEvent) -> bool) -> Vec<SecurityEvent> {
        for _ in 0..50 {
            let evs: Vec<_> = self.sink.events().into_iter().filter(|e| f(e)).collect();
            if !evs.is_empty() {
                return evs;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Vec::new()
    }
}

/// Typed events of a Responses SSE body; checks that each `event:` line
/// names the `type` of its data.
pub fn parse_events(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        let mut name = None;
        let mut data = None;
        for line in block.lines() {
            if let Some(n) = line.strip_prefix("event: ") {
                name = Some(n.to_string());
            } else if let Some(d) = line.strip_prefix("data: ") {
                data = Some(d.to_string());
            }
        }
        let Some(d) = data else { continue };
        let v: Value = serde_json::from_str(&d).expect("event json");
        assert_eq!(
            name.as_deref(),
            v["type"].as_str(),
            "event line matches type"
        );
        out.push(v);
    }
    out
}

pub fn types(events: &[Value]) -> Vec<String> {
    events
        .iter()
        .map(|e| e["type"].as_str().unwrap().to_string())
        .collect()
}

/// Rebuilds the output like openai-python's stream accumulator does
/// (added items, content parts, text and argument deltas by index).
pub fn accumulate(events: &[Value]) -> Vec<Value> {
    let mut output: Vec<Value> = Vec::new();
    for e in events {
        match e["type"].as_str().unwrap() {
            "response.output_item.added" => {
                assert_eq!(e["output_index"].as_u64().unwrap() as usize, output.len());
                output.push(e["item"].clone());
            }
            "response.content_part.added" => {
                let o = &mut output[e["output_index"].as_u64().unwrap() as usize];
                let parts = o["content"].as_array_mut().unwrap();
                assert_eq!(e["content_index"].as_u64().unwrap() as usize, parts.len());
                parts.push(e["part"].clone());
            }
            "response.output_text.delta" => {
                let o = &mut output[e["output_index"].as_u64().unwrap() as usize];
                let p = &mut o["content"][e["content_index"].as_u64().unwrap() as usize];
                let t = format!(
                    "{}{}",
                    p["text"].as_str().unwrap(),
                    e["delta"].as_str().unwrap()
                );
                p["text"] = json!(t);
            }
            "response.function_call_arguments.delta" => {
                let o = &mut output[e["output_index"].as_u64().unwrap() as usize];
                let t = format!(
                    "{}{}",
                    o["arguments"].as_str().unwrap(),
                    e["delta"].as_str().unwrap()
                );
                o["arguments"] = json!(t);
            }
            _ => {}
        }
    }
    output
}

/// Concatenated `response.output_text.delta` text.
pub fn delta_text(events: &[Value]) -> String {
    events
        .iter()
        .filter(|e| e["type"] == "response.output_text.delta")
        .map(|e| e["delta"].as_str().unwrap().to_string())
        .collect()
}

pub fn last(events: &[Value]) -> &Value {
    events.last().expect("no events")
}

pub fn infallible(b: &'static str) -> Result<Bytes, Infallible> {
    Ok(Bytes::from_static(b.as_bytes()))
}
