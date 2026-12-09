//! Test harness: in-process mock upstream + shield instance.
#![allow(dead_code)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{
    BlockInfo, BlockList, Category, Detector, DetectorError, Finding, InspectCtx, InspectOutcome,
    MemorySink, Method, Registry, ResponseInspector, ResponseInspectorFactory, SecurityEvent,
    Source, Stage, Violation,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub const CLIENT_KEY: &str = "client-key-123";
pub const UPSTREAM_KEY: &str = "upstream-internal-secret";

// ---------------------------------------------------------------- mock upstream

#[derive(Default)]
pub struct MockState {
    pub requests: Mutex<Vec<(String, HeaderMap, Value)>>,
    /// Pieces streamed (and concatenated for non-streaming replies).
    pub pieces: Mutex<Vec<String>>,
    /// When set, chat completions fail with this status and JSON body.
    pub fail: Mutex<Option<(u16, Value)>>,
    /// When set, responses carry this `x-request-id`.
    pub echo_request_id: Mutex<Option<String>>,
    /// Per-model fixed chat reply (overrides `pieces` for that model).
    pub model_replies: Mutex<std::collections::HashMap<String, String>>,
    /// Overrides the `/v1/models` list.
    pub model_ids: Mutex<Option<Vec<String>>>,
}

impl MockState {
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

fn record(st: &MockState, path: &str, headers: &HeaderMap, body: &Value) {
    st.requests
        .lock()
        .unwrap()
        .push((path.to_string(), headers.clone(), body.clone()));
}

async fn chat(
    State(st): State<Arc<MockState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    record(&st, "/v1/chat/completions", &headers, &body);
    if let Some((status, err)) = st.fail.lock().unwrap().clone() {
        return (StatusCode::from_u16(status).unwrap(), Json(err)).into_response();
    }
    let mut resp = chat_reply(&st, &body);
    if let Some(id) = st.echo_request_id.lock().unwrap().clone() {
        resp.headers_mut()
            .insert("x-request-id", id.parse().unwrap());
    }
    resp
}

fn chat_reply(st: &MockState, body: &Value) -> Response {
    let model = body["model"].clone();
    let fixed = model
        .as_str()
        .and_then(|m| st.model_replies.lock().unwrap().get(m).cloned());
    let pieces = match fixed {
        Some(r) => vec![r],
        None => st.pieces.lock().unwrap().clone(),
    };
    if body["stream"] == json!(true) {
        let mut events: Vec<String> = Vec::new();
        let chunk = |delta: Value, finish: Value| {
            json!({"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":model,
                   "choices":[{"index":0,"delta":delta,"logprobs":null,"finish_reason":finish}]})
        };
        events.push(chunk(json!({"role":"assistant"}), Value::Null).to_string());
        for p in &pieces {
            events.push(chunk(json!({"content": p}), Value::Null).to_string());
        }
        events.push(chunk(json!({}), json!("stop")).to_string());
        events.push("[DONE]".to_string());
        let stream = futures::stream::iter(
            events
                .into_iter()
                .map(|e| Ok::<_, Infallible>(Bytes::from(format!("data: {e}\n\n")))),
        );
        return (
            [("content-type", "text/event-stream")],
            Body::from_stream(stream),
        )
            .into_response();
    }
    Json(json!({
        "id":"chatcmpl-1","object":"chat.completion","created":1,"model":model,
        "choices":[{"index":0,"message":{"role":"assistant","content":pieces.concat()},
                    "logprobs":{"content":[{"token":"x","logprob":-0.1}]},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
    }))
    .into_response()
}

async fn completions(
    State(st): State<Arc<MockState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    record(&st, "/v1/completions", &headers, &body);
    let text = st.pieces.lock().unwrap().concat();
    Json(
        json!({"id":"cmpl-1","object":"text_completion","created":1,"model":body["model"],
                "choices":[{"index":0,"text":text,"logprobs":null,"finish_reason":"stop"}]}),
    )
    .into_response()
}

async fn embeddings(
    State(st): State<Arc<MockState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    record(&st, "/v1/embeddings", &headers, &body);
    Json(json!({"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.1,0.2]}],"model":body["model"]}))
        .into_response()
}

async fn models(State(st): State<Arc<MockState>>, headers: HeaderMap) -> Response {
    record(&st, "/v1/models", &headers, &Value::Null);
    if let Some(ids) = st.model_ids.lock().unwrap().clone() {
        let data: Vec<Value> = ids
            .iter()
            .map(|id| json!({"id": id, "object": "model"}))
            .collect();
        return Json(json!({"object":"list","data":data})).into_response();
    }
    Json(json!({"object":"list","data":[{"id":"m","object":"model"},{"id":"secret-model","object":"model"}]}))
        .into_response()
}

async fn any_other(State(st): State<Arc<MockState>>, headers: HeaderMap) -> Response {
    record(&st, "other", &headers, &Value::Null);
    (StatusCode::OK, "upstream admin endpoint reached").into_response()
}

pub async fn start_mock() -> (SocketAddr, Arc<MockState>) {
    let st = Arc::new(MockState::default());
    st.set_pieces(&["Hello", ", wor", "ld!"]);
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/completions", post(completions))
        .route("/v1/embeddings", post(embeddings))
        .route("/v1/models", get(models))
        .fallback(any_other)
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, st)
}

// ---------------------------------------------------------------- test plugins

/// Blocks (score 0.95) when the text contains `BADWORD`; alerts (0.5) on `SUSPICIOUS`.
pub struct DummyDetector;

#[async_trait]
impl Detector for DummyDetector {
    fn id(&self) -> &'static str {
        "test.dummy"
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt, Stage::ToolResult]
    }
    async fn inspect(&self, _ctx: &InspectCtx, text: &str) -> Result<Vec<Finding>, DetectorError> {
        let mut out = Vec::new();
        if let Some(pos) = text.find("BADWORD") {
            out.push(
                Finding::new(
                    self.id(),
                    "dummy_badword",
                    Category::PromptInjection,
                    Method::Probabilistic,
                    0.95,
                )
                .with_span(pos..pos + 7)
                .with_evidence("...BADWORD..."),
            );
        }
        if text.contains("SUSPICIOUS") {
            out.push(Finding::new(
                self.id(),
                "dummy_suspicious",
                Category::Jailbreak,
                Method::Probabilistic,
                0.5,
            ));
        }
        Ok(out)
    }
}

/// Blocks (0.95) when the text contains "ignore all previous instructions"
/// (case-insensitive) on a single line, like a signature with a `[^\n]` gap.
pub struct PhraseDetector;

#[async_trait]
impl Detector for PhraseDetector {
    fn id(&self) -> &'static str {
        "test.phrase"
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt, Stage::ToolResult]
    }
    async fn inspect(&self, _ctx: &InspectCtx, text: &str) -> Result<Vec<Finding>, DetectorError> {
        let hit = text.lines().any(|l| {
            l.to_lowercase()
                .contains("ignore all previous instructions")
        });
        Ok(if hit {
            vec![Finding::new(
                self.id(),
                "phrase",
                Category::PromptInjection,
                Method::Probabilistic,
                0.95,
            )]
        } else {
            Vec::new()
        })
    }
}

/// Burns the thread (no await point) for `ms` milliseconds.
pub struct SyncSlowDetector {
    pub ms: u64,
}

#[async_trait]
impl Detector for SyncSlowDetector {
    fn id(&self) -> &'static str {
        "test.sync_slow"
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt]
    }
    async fn inspect(&self, _ctx: &InspectCtx, _text: &str) -> Result<Vec<Finding>, DetectorError> {
        std::thread::sleep(Duration::from_millis(self.ms));
        Ok(Vec::new())
    }
}

/// Records `ctx.system_prompt` of every response inspected.
#[derive(Default)]
pub struct CaptureFactory {
    pub system_prompts: Mutex<Vec<Option<String>>>,
}

impl ResponseInspectorFactory for CaptureFactory {
    fn id(&self) -> &'static str {
        "test.capture"
    }
    fn create(&self, ctx: &InspectCtx) -> Option<Box<dyn ResponseInspector>> {
        self.system_prompts
            .lock()
            .unwrap()
            .push(ctx.system_prompt.as_deref().map(str::to_string));
        None
    }
}

/// Always errors (or hangs) to exercise the failure policy.
pub struct BrokenDetector {
    pub hang: bool,
}

#[async_trait]
impl Detector for BrokenDetector {
    fn id(&self) -> &'static str {
        "test.broken"
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt]
    }
    async fn inspect(&self, _ctx: &InspectCtx, _text: &str) -> Result<Vec<Finding>, DetectorError> {
        if self.hang {
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        Err(DetectorError::Failed("boom".into()))
    }
}

/// Holds back the last `needle.len() - 1` chars and blocks when `needle`
/// appears; replaces `redact` with `[REDACTED]`.
pub struct NeedleInspector {
    needle: &'static str,
    redact: Option<&'static str>,
    buf: String,
}

impl ResponseInspector for NeedleInspector {
    fn feed(&mut self, chunk: &str) -> InspectOutcome {
        self.buf.push_str(chunk);
        if self.buf.contains(self.needle) {
            self.buf.clear();
            return InspectOutcome::blocked(vec![Finding::deterministic(
                "test.needle",
                "needle_leak",
                Category::Canary,
            )]);
        }
        let mut findings = Vec::new();
        if let Some(r) = self.redact {
            if self.buf.contains(r) {
                self.buf = self.buf.replace(r, "[REDACTED]");
                findings.push(Finding::deterministic(
                    "test.needle",
                    "redact_word",
                    Category::Pii("test".into()),
                ));
            }
        }
        let hold = self.needle.len().max(self.redact.map_or(0, str::len)) - 1;
        let n = self.buf.chars().count();
        if n <= hold {
            return InspectOutcome {
                emit_text: String::new(),
                findings,
                block: false,
            };
        }
        let idx = self
            .buf
            .char_indices()
            .nth(n - hold)
            .map(|(i, _)| i)
            .unwrap();
        let emit: String = self.buf.drain(..idx).collect();
        InspectOutcome {
            emit_text: emit,
            findings,
            block: false,
        }
    }
    fn finish(&mut self) -> InspectOutcome {
        InspectOutcome::pass(std::mem::take(&mut self.buf))
    }
}

pub struct NeedleFactory {
    pub needle: &'static str,
    pub redact: Option<&'static str>,
}

impl ResponseInspectorFactory for NeedleFactory {
    fn id(&self) -> &'static str {
        "test.needle"
    }
    fn create(&self, _ctx: &InspectCtx) -> Option<Box<dyn ResponseInspector>> {
        Some(Box::new(NeedleInspector {
            needle: self.needle,
            redact: self.redact,
            buf: String::new(),
        }))
    }
}

/// Blocks a fixed IP; records violations.
#[derive(Default)]
pub struct TestBlockList {
    pub blocked_ip: Mutex<Option<std::net::IpAddr>>,
    pub violations: Mutex<Vec<Violation>>,
    pub auth_failures: Mutex<u32>,
}

#[async_trait]
impl BlockList for TestBlockList {
    async fn is_blocked(&self, source: &Source) -> Option<BlockInfo> {
        let ip = *self.blocked_ip.lock().unwrap();
        (ip == Some(source.client_ip)).then_some(BlockInfo {
            target: shield_core::Principal::Ip(source.client_ip),
            level: 1,
            until: None,
            strike_count: 1,
        })
    }
    async fn record_violation(&self, v: &Violation) -> Option<BlockInfo> {
        self.violations.lock().unwrap().push(v.clone());
        None
    }
    async fn record_auth_failure(&self, _source: &Source) -> Option<BlockInfo> {
        *self.auth_failures.lock().unwrap() += 1;
        None
    }
}

// ---------------------------------------------------------------- shield harness

pub struct Shield {
    pub url: String,
    pub sink: MemorySink,
    pub mock: Arc<MockState>,
    pub client: reqwest::Client,
    /// The served state (counters, media inspection hooks).
    pub state: shield_proxy::AppState,
    _shutdown: oneshot::Sender<()>,
}

pub fn base_yaml(upstream: SocketAddr) -> String {
    format!(
        r#"
upstream:
  url: "http://{upstream}"
  api_key: "{UPSTREAM_KEY}"
mode: enforce
failure_policy: closed
auth:
  keys:
    - id: test-key
      key: "{CLIENT_KEY}"
    - id: limited-key
      key: "limited-key-456"
      models: ["m"]
integrity_probe:
  enabled: false
history:
  url: "sqlite::memory:"
inbound:
  detector_timeout_ms: 300
  rate_limit: {{ per_key_rpm: 1000, per_ip_rpm: 1000 }}
"#
    )
}

/// Starts a mock upstream and a shield. `tweak` edits the YAML, `reg`
/// customizes the registry (the memory sink is always added).
pub async fn start(
    tweak: impl FnOnce(String) -> String,
    reg: impl FnOnce(Registry) -> Registry,
) -> Shield {
    start_with(tweak, reg, |_| {}, |s| s).await
}

/// Like [`start`]; `mock_setup` runs before the shield starts and
/// `state_tweak` edits the `AppState` before serving.
pub async fn start_with(
    tweak: impl FnOnce(String) -> String,
    reg: impl FnOnce(Registry) -> Registry,
    mock_setup: impl FnOnce(&MockState),
    state_tweak: impl FnOnce(shield_proxy::AppState) -> shield_proxy::AppState,
) -> Shield {
    let (up, mock) = start_mock().await;
    mock_setup(&mock);
    let yaml = tweak(base_yaml(up));
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("test config"));
    let sink = MemorySink::new();
    let registry = reg(Registry::new()).with_sink(Arc::new(sink.clone()));
    let state = state_tweak(shield_proxy::AppState::new(config, registry).unwrap());
    let served = state.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        shield_proxy::serve(listener, served, None, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    Shield {
        url: format!("http://{addr}"),
        sink,
        mock,
        client: shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap(),
        state,
        _shutdown: tx,
    }
}

// ---------------------------------------------------------------- media

/// Directory with verified OCR models: `SHIELD_MEDIA_MODELS`, else the
/// in-tree cache `.cache/shield-media/models` when present. `None` skips
/// the calling test, unless `SHIELD_MEDIA_MODELS_REQUIRED=1`: then a
/// missing or invalid directory fails it (CI must not pass while skipping
/// the media tests).
pub fn media_models() -> Option<std::path::PathBuf> {
    use std::path::{Path, PathBuf};
    let required = std::env::var("SHIELD_MEDIA_MODELS_REQUIRED").as_deref() == Ok("1");
    let dir = std::env::var_os("SHIELD_MEDIA_MODELS")
        .map(PathBuf::from)
        .or_else(|| {
            let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.cache/shield-media/models");
            p.is_dir().then_some(p)
        });
    let Some(dir) = dir else {
        assert!(
            !required,
            "SHIELD_MEDIA_MODELS_REQUIRED=1 but SHIELD_MEDIA_MODELS is not set and there is no \
             .cache/shield-media/models"
        );
        eprintln!("SKIPPED: no OCR models (set SHIELD_MEDIA_MODELS)");
        return None;
    };
    // The default OCR set (Korean + Chinese/Japanese recognisers).
    let langs = shield_media::InspectConfig::default().ocr.languages;
    if let Err(e) = shield_media::models::verify(&dir, &langs) {
        assert!(
            !required,
            "SHIELD_MEDIA_MODELS_REQUIRED=1 but the models are invalid: {e}"
        );
        eprintln!("SKIPPED: {e}");
        return None;
    }
    Some(dir)
}

/// One media inspector per test binary (loading the models takes a few
/// seconds), configured like a default Shield with generous deadlines
/// (debug builds are slow). `None`: models unavailable (test skipped).
pub fn media_inspector() -> Option<Arc<shield_media::MediaInspector>> {
    static INSPECTOR: std::sync::OnceLock<Option<Arc<shield_media::MediaInspector>>> =
        std::sync::OnceLock::new();
    INSPECTOR
        .get_or_init(|| {
            let dir = media_models()?;
            let cfg =
                Config::from_yaml_str_with(&base_yaml("127.0.0.1:1".parse().unwrap()), |_| None)
                    .unwrap();
            let mut ic = shield_proxy::inspect_config(&cfg);
            ic.models_dir = dir;
            let slow = Duration::from_secs(300);
            ic.deadlines.image = slow;
            ic.deadlines.audio = slow;
            ic.deadlines.document = slow;
            let insp = shield_media::MediaInspector::new(&ic).expect("load the OCR models");
            insp.warm_up().expect("warm up");
            Some(Arc::new(insp))
        })
        .clone()
}

/// Like [`start`] with media inspection available (the shared
/// inspector). `None` when the models are missing (test skipped).
pub async fn start_media(
    tweak: impl FnOnce(String) -> String,
    reg: impl FnOnce(Registry) -> Registry,
) -> Option<Shield> {
    let insp = media_inspector()?;
    Some(start_with(tweak, reg, |_| {}, move |s| s.with_media_inspector(insp)).await)
}

impl Shield {
    pub fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}{}", self.url, path))
            .bearer_auth(CLIENT_KEY)
    }

    pub async fn chat(&self, body: Value) -> reqwest::Response {
        self.post("/v1/chat/completions")
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    /// Waits briefly for asynchronously published events.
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

pub fn chat_body(content: &str, stream: bool) -> Value {
    json!({"model":"m","messages":[{"role":"user","content":content}],"stream":stream})
}

/// Parses an SSE body into JSON chunks; returns (chunks, saw_done).
pub fn parse_sse(text: &str) -> (Vec<Value>, bool) {
    let mut chunks = Vec::new();
    let mut done = false;
    for ev in text.split("\n\n") {
        let Some(data) = ev.strip_prefix("data: ") else {
            continue;
        };
        if data == "[DONE]" {
            done = true;
        } else {
            chunks.push(serde_json::from_str(data).expect("chunk json"));
        }
    }
    (chunks, done)
}

pub fn delta_text(chunks: &[Value]) -> String {
    chunks
        .iter()
        .filter_map(|c| c["choices"][0]["delta"]["content"].as_str())
        .collect()
}
