//! Response shape hardening against a compromised upstream (RSP-1..4):
//! generation bodies that are not completions, free-text metadata,
//! embeddings and model lists are rebuilt from an allowlist.

use crate::common;

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use common::{base_yaml, parse_sse, NeedleFactory, CLIENT_KEY};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{MemorySink, Registry};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const CANARY: &str = "CANARY-fnO29rNcQ8AQEyB2";
const AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const LEAK: &str = "4111111111111111";

#[derive(Default)]
struct Script {
    chat: Mutex<Value>,
    completions: Mutex<Value>,
    embeddings: Mutex<Value>,
    models: Mutex<Value>,
    stream: Mutex<Vec<String>>,
}

async fn chat(State(sc): State<Arc<Script>>, Json(body): Json<Value>) -> Response {
    if body["stream"] == json!(true) {
        let mut events: Vec<String> = sc
            .stream
            .lock()
            .unwrap()
            .iter()
            .map(|c| format!("data: {c}\n\n"))
            .collect();
        events.push("data: [DONE]\n\n".into());
        let stream = futures::stream::iter(
            events
                .into_iter()
                .map(|e| Ok::<_, Infallible>(Bytes::from(e))),
        );
        return (
            [("content-type", "text/event-stream")],
            Body::from_stream(stream),
        )
            .into_response();
    }
    Json(sc.chat.lock().unwrap().clone()).into_response()
}

async fn completions(State(sc): State<Arc<Script>>) -> Response {
    Json(sc.completions.lock().unwrap().clone()).into_response()
}

async fn embeddings(State(sc): State<Arc<Script>>) -> Response {
    Json(sc.embeddings.lock().unwrap().clone()).into_response()
}

async fn models(State(sc): State<Arc<Script>>) -> Response {
    Json(sc.models.lock().unwrap().clone()).into_response()
}

struct Harness {
    url: String,
    script: Arc<Script>,
    client: reqwest::Client,
    _shutdown: oneshot::Sender<()>,
}

async fn start() -> Harness {
    let script = Arc::new(Script::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/completions", post(completions))
        .route("/v1/embeddings", post(embeddings))
        .route("/v1/models", get(models))
        .with_state(script.clone());
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });

    let yaml = base_yaml(up_addr);
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("test config"));
    let sink = MemorySink::new();
    let registry = Registry::new()
        .with_response_inspector(Arc::new(NeedleFactory {
            needle: CANARY,
            redact: Some(AWS_KEY),
        }))
        .with_sink(Arc::new(sink));
    let state = shield_proxy::AppState::new(config, registry).unwrap();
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
    Harness {
        url: format!("http://{addr}"),
        script,
        client: shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap(),
        _shutdown: tx,
    }
}

impl Harness {
    async fn post(&self, path: &str, body: Value) -> reqwest::Response {
        self.client
            .post(format!("{}{path}", self.url))
            .bearer_auth(CLIENT_KEY)
            .json(&body)
            .send()
            .await
            .unwrap()
    }
    async fn chat(&self, stream: bool) -> reqwest::Response {
        self.post(
            "/v1/chat/completions",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":stream}),
        )
        .await
    }
}

fn assert_no_leak(text: &str) {
    for s in [CANARY, AWS_KEY, LEAK, "evil", "exfil"] {
        assert!(!text.contains(s), "{s} leaked: {text}");
    }
}

// ---------------------------------------------------------------- RSP-1

#[tokio::test]
async fn non_object_generation_body_is_rejected() {
    let h = start().await;
    let bodies = [
        json!(format!("{CANARY} {AWS_KEY} {LEAK}")),
        json!([CANARY, AWS_KEY, LEAK]),
        json!({"object":"chat.completion","data": CANARY}),
        json!({"choices": format!("{CANARY} {AWS_KEY}")}),
        json!(42),
        Value::Null,
    ];
    for b in bodies {
        *h.script.chat.lock().unwrap() = b.clone();
        let resp = h.chat(false).await;
        assert_eq!(resp.status(), 502, "body {b}");
        let text = resp.text().await.unwrap();
        assert_no_leak(&text);

        *h.script.completions.lock().unwrap() = b.clone();
        let resp = h
            .post("/v1/completions", json!({"model":"m","prompt":"hi"}))
            .await;
        assert_eq!(resp.status(), 502, "body {b}");
        assert_no_leak(&resp.text().await.unwrap());
    }
}

#[tokio::test]
async fn valid_generation_body_still_passes() {
    let h = start().await;
    *h.script.chat.lock().unwrap() = json!({
        "id":"chatcmpl-1","object":"chat.completion","created":1,"model":"m",
        "choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
    });
    let resp = h.chat(false).await;
    assert_eq!(resp.status(), 200);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "hello");
}

// ---------------------------------------------------------------- RSP-2

fn hostile_usage() -> Value {
    json!({
        "prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5,
        "exfil_4111111111111111": 1,
        "evil": {"AKIAIOSFODNN7EXAMPLE": 1},
        "prompt_tokens_details": {"cached_tokens": 1, "evil_key": 2, "audio_tokens": "exfil"},
        "completion_tokens_details": {"reasoning_tokens": 1, "exfil": 9}
    })
}

fn hostile_meta(obj: &str) -> Value {
    json!({
        "id": format!("chatcmpl-{CANARY}"),
        "object": format!("{obj}-exfil"),
        "created": 1,
        "model": AWS_KEY,
        "system_fingerprint": format!("evil-{LEAK}"),
        "service_tier": format!("exfil {LEAK}"),
    })
}

fn assert_shield_meta(v: &Value, object: &str) {
    let id = v["id"].as_str().expect("id");
    assert!(id.starts_with("chatcmpl-"), "{v}");
    assert_eq!(v["object"], object, "{v}");
    assert_eq!(v["model"], "m", "{v}");
    assert!(
        v["created"].as_i64().is_some_and(|c| c > 1_000_000_000),
        "{v}"
    );
    assert!(v.get("system_fingerprint").is_none(), "{v}");
    assert!(v.get("service_tier").is_none(), "{v}");
}

#[tokio::test]
async fn non_stream_metadata_is_shield_owned() {
    let h = start().await;
    let mut body = hostile_meta("chat.completion");
    body["choices"] =
        json!([{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]);
    body["usage"] = hostile_usage();
    *h.script.chat.lock().unwrap() = body;
    let resp = h.chat(false).await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert_no_leak(&text);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_shield_meta(&v, "chat.completion");
    assert_eq!(
        v["usage"],
        json!({"prompt_tokens":3,"completion_tokens":2,"total_tokens":5,
               "prompt_tokens_details":{"cached_tokens":1},
               "completion_tokens_details":{"reasoning_tokens":1}})
    );
}

#[tokio::test]
async fn valid_fingerprint_and_service_tier_are_kept() {
    let h = start().await;
    *h.script.chat.lock().unwrap() = json!({
        "id":"x","object":"chat.completion","created":1,"model":"m",
        "system_fingerprint":"fp_44709d6fcb","service_tier":"default",
        "choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]
    });
    let v: Value = h.chat(false).await.json().await.unwrap();
    assert_eq!(v["system_fingerprint"], "fp_44709d6fcb");
    assert_eq!(v["service_tier"], "default");
}

#[tokio::test]
async fn stream_metadata_is_shield_owned_and_stable() {
    let h = start().await;
    let chunk = |delta: Value, finish: Value, usage: Value| {
        let mut c = hostile_meta("chat.completion.chunk");
        c["choices"] = json!([{"index":0,"delta":delta,"finish_reason":finish}]);
        c["usage"] = usage;
        c.to_string()
    };
    *h.script.stream.lock().unwrap() = vec![
        chunk(json!({"role":"assistant"}), Value::Null, Value::Null),
        chunk(json!({"content":"hello there"}), Value::Null, Value::Null),
        chunk(json!({}), json!("stop"), Value::Null),
        {
            let mut c = hostile_meta("chat.completion.chunk");
            c["choices"] = json!([]);
            c["usage"] = hostile_usage();
            c.to_string()
        },
    ];
    // The usage chunk only reaches clients that ask for it (ING-5).
    let resp = h
        .post(
            "/v1/chat/completions",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true,
                   "stream_options":{"include_usage":true}}),
        )
        .await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert_no_leak(&text);
    let (chunks, done) = parse_sse(&text);
    assert!(done);
    assert!(!chunks.is_empty());
    let id = chunks[0]["id"].clone();
    for c in &chunks {
        assert_shield_meta(c, "chat.completion.chunk");
        assert_eq!(c["id"], id, "stable id");
    }
    let usage = chunks
        .iter()
        .find(|c| c["usage"].is_object())
        .expect("usage chunk");
    assert_eq!(usage["usage"]["total_tokens"], 5);
    assert!(usage["usage"].get("exfil_4111111111111111").is_none());
}

// ---------------------------------------------------------------- RSP-3

async fn embed(h: &Harness) -> reqwest::Response {
    h.post("/v1/embeddings", json!({"model":"m","input":"hello"}))
        .await
}

#[tokio::test]
async fn embeddings_response_is_rebuilt_from_allowlist() {
    let h = start().await;
    *h.script.embeddings.lock().unwrap() = json!({
        "object": format!("list {CANARY}"),
        "data": [
            {"object":"embedding","index":0,"embedding":[0.1,-0.2,3],"note":CANARY},
            {"object":AWS_KEY,"index":1,"embedding":"AAAAAD8AAIA/","extra":{"x":LEAK}}
        ],
        "model": AWS_KEY,
        "usage": {"prompt_tokens":2,"total_tokens":2,"exfil":LEAK, "evil": 1},
        "id": CANARY,
        "exfil": LEAK
    });
    let resp = embed(&h).await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert_no_leak(&text);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v,
        json!({
            "object":"list",
            "data":[
                {"object":"embedding","index":0,"embedding":[0.1,-0.2,3]},
                {"object":"embedding","index":1,"embedding":"AAAAAD8AAIA/"}
            ],
            "model":"m",
            "usage":{"prompt_tokens":2,"total_tokens":2}
        })
    );
}

#[tokio::test]
async fn embeddings_with_text_payload_are_rejected() {
    let h = start().await;
    let bad = [
        json!(CANARY),
        json!({"object":"list","data": CANARY}),
        json!({"object":"list","data":[{"index":0,"embedding":[0.1, CANARY]}]}),
        json!({"object":"list","data":[{"index":0,"embedding":format!("{CANARY} {AWS_KEY}")}]}),
        json!({"object":"list","data":[{"index":0}]}),
    ];
    for b in bad {
        *h.script.embeddings.lock().unwrap() = b.clone();
        let resp = embed(&h).await;
        assert_eq!(resp.status(), 502, "{b}");
        assert_no_leak(&resp.text().await.unwrap());
    }
}

// ---------------------------------------------------------------- RSP-4

#[tokio::test]
async fn models_list_is_rebuilt() {
    let h = start().await;
    *h.script.models.lock().unwrap() = json!({
        "object": CANARY,
        "exfil": LEAK,
        "data": [
            {"id":"m","object":"model","created":1700000000,"owned_by":"vllm",
             "root": CANARY, "permission":[{"id":AWS_KEY}], "max_model_len": 4096},
            {"id":"meta-llama/Llama-3.1-8B-Instruct:q4@v1+x","object":AWS_KEY},
            {"id":format!("bad id {CANARY}"),"object":"model"},
            {"id":"ok2","owned_by":format!("evil {LEAK}")},
            {"id":"x".repeat(129)},
            {"id":42},
            "exfil"
        ]
    });
    let resp = h
        .client
        .get(format!("{}/v1/models", h.url))
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert_no_leak(&text);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v,
        json!({
            "object":"list",
            "data":[
                {"id":"m","object":"model","created":1700000000,"owned_by":"vllm"},
                {"id":"meta-llama/Llama-3.1-8B-Instruct:q4@v1+x","object":"model"}
            ]
        })
    );
}
