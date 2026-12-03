//! Response shape hardening against a compromised upstream (RSP-1..4):
//! generation bodies that are not completions, free-text metadata,
//! embeddings and model lists are rebuilt from an allowlist.

mod common;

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
        client: reqwest::Client::builder().no_proxy().build().unwrap(),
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
