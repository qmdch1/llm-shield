//! End to end through the proxy: the response chains for tool-call /
//! function-call arguments carry `ROLE_TOOL_ARGUMENTS`, so with
//! `pii: { phone: redact }` a phone number in the arguments is reported
//! (alert, `redact_in_code` default) and left intact (the arguments stay
//! valid JSON for the agent), while the same number in plain content is
//! still redacted. Streamed and non-streamed.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{MemorySink, Registry, SecurityEvent};
use shield_dlp::DlpFactory;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const CLIENT_KEY: &str = "client-key-123";
const PHONE: &str = "010-1234-5678";
const ARGS: &str = r#"{"name":"Hong Gildong","phone":"010-1234-5678","note":"call after 6pm"}"#;
const CONTENT: &str = "Saved the contact. You can reach Hong at 010-1234-5678 after 6pm.";

/// Scripted upstream: SSE chunks for streamed requests, a JSON body else.
#[derive(Default)]
struct Script {
    stream: Mutex<Vec<Value>>,
    json: Mutex<Value>,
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
    Json(sc.json.lock().unwrap().clone()).into_response()
}

struct Harness {
    url: String,
    sink: MemorySink,
    script: Arc<Script>,
    client: reqwest::Client,
    _shutdown: oneshot::Sender<()>,
}

async fn start() -> Harness {
    let script = Arc::new(Script::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .with_state(script.clone());
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });

    let yaml = format!(
        r#"
upstream:
  url: "http://{up_addr}"
  api_key: "upstream-internal-secret"
mode: enforce
auth:
  keys:
    - id: test-key
      key: "{CLIENT_KEY}"
integrity_probe:
  enabled: false
history:
  url: "sqlite::memory:"
response_dlp:
  pii: {{ phone: redact }}
"#
    );
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("test config"));
    let dlp = DlpFactory::new(&config.response_dlp).expect("dlp");
    let sink = MemorySink::new();
    let registry = Registry::new()
        .with_response_inspector(Arc::new(dlp))
        .with_sink(Arc::new(sink.clone()));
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
        sink,
        script,
        client: shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap(),
        _shutdown: tx,
    }
}

impl Harness {
    async fn call(&self, stream: bool) -> reqwest::Response {
        self.client
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(CLIENT_KEY)
            .json(
                &json!({"model":"m","messages":[{"role":"user","content":"save Hong"}],
                          "stream":stream}),
            )
            .send()
            .await
            .unwrap()
    }

    /// Findings of every published event, waiting briefly for the
    /// asynchronously published response event.
    async fn pii_findings(&self) -> Vec<(String, String)> {
        for _ in 0..50 {
            let found: Vec<(String, String)> = self
                .sink
                .events()
                .iter()
                .flat_map(|e: &SecurityEvent| e.findings.iter())
                .filter(|f| f.rule_id.starts_with("dlp.pii."))
                .map(|f| (f.rule_id.clone(), f.evidence.clone()))
                .collect();
            if !found.is_empty() {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Vec::new()
    }
}

fn chunk(delta: Value, finish: Value) -> Value {
    json!({"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"m",
           "choices":[{"index":0,"delta":delta,"logprobs":null,"finish_reason":finish}]})
}

/// Content in two pieces, then one tool call whose arguments are split in
/// the middle of the phone number.
fn stream_script(function_call: bool) -> Vec<Value> {
    let (c1, c2) = CONTENT.split_at(40);
    let cut = ARGS.find("1234").unwrap() + 2;
    let (a1, a2) = ARGS.split_at(cut);
    let mut v = vec![
        chunk(json!({"role":"assistant","content":""}), Value::Null),
        chunk(json!({"content": c1}), Value::Null),
        chunk(json!({"content": c2}), Value::Null),
    ];
    if function_call {
        v.push(chunk(
            json!({"function_call":{"name":"save_contact","arguments":a1}}),
            Value::Null,
        ));
        v.push(chunk(
            json!({"function_call":{"arguments":a2}}),
            Value::Null,
        ));
        v.push(chunk(json!({}), json!("function_call")));
    } else {
        v.push(chunk(
            json!({"tool_calls":[{"index":0,"id":"call_1","type":"function",
                                  "function":{"name":"save_contact","arguments":a1}}]}),
            Value::Null,
        ));
        v.push(chunk(
            json!({"tool_calls":[{"index":0,"function":{"arguments":a2}}]}),
            Value::Null,
        ));
        v.push(chunk(json!({}), json!("tool_calls")));
    }
    v
}

fn parse_sse(text: &str) -> Vec<Value> {
    text.split("\n\n")
        .filter_map(|ev| ev.strip_prefix("data: "))
        .filter(|d| *d != "[DONE]")
        .map(|d| serde_json::from_str(d).expect("chunk json"))
        .collect()
}

fn joined(chunks: &[Value], pick: impl Fn(&Value) -> Option<&str>) -> String {
    chunks
        .iter()
        .filter_map(|c| pick(&c["choices"][0]["delta"]))
        .collect()
}

fn assert_args_kept(args: &str) {
    assert_eq!(args, ARGS, "tool arguments must reach the client unchanged");
    let v: Value = serde_json::from_str(args).expect("tool arguments are valid JSON");
    assert_eq!(v["phone"], PHONE);
}

fn assert_content_redacted(content: &str) {
    assert!(
        !content.contains("1234-5678"),
        "content not redacted: {content}"
    );
    assert!(content.starts_with("Saved the contact."), "{content}");
    assert!(content.ends_with("after 6pm."), "{content}");
}

async fn assert_alerted_in_code(h: &Harness) {
    let f = h.pii_findings().await;
    assert!(
        f.iter().any(|(_, ev)| ev.contains("inside code")),
        "a phone finding in the tool arguments is reported: {f:?}"
    );
}

#[tokio::test]
async fn tool_call_arguments_are_reported_not_rewritten_non_stream() {
    for function_call in [false, true] {
        let h = start().await;
        let message = if function_call {
            json!({"role":"assistant","content":CONTENT,
                   "function_call":{"name":"save_contact","arguments":ARGS}})
        } else {
            json!({"role":"assistant","content":CONTENT,
                   "tool_calls":[{"id":"call_1","type":"function",
                                  "function":{"name":"save_contact","arguments":ARGS}}]})
        };
        *h.script.json.lock().unwrap() = json!({
            "id":"chatcmpl-1","object":"chat.completion","created":1,"model":"m",
            "choices":[{"index":0,"message":message,"finish_reason":"tool_calls"}],
            "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
        });
        let resp = h.call(false).await;
        assert_eq!(resp.status(), 200);
        let v: Value = resp.json().await.unwrap();
        let msg = &v["choices"][0]["message"];
        assert_content_redacted(msg["content"].as_str().unwrap());
        let args = if function_call {
            &msg["function_call"]["arguments"]
        } else {
            &msg["tool_calls"][0]["function"]["arguments"]
        };
        assert_args_kept(args.as_str().unwrap());
        assert_alerted_in_code(&h).await;
    }
}

#[tokio::test]
async fn tool_call_arguments_are_reported_not_rewritten_stream() {
    for function_call in [false, true] {
        let h = start().await;
        *h.script.stream.lock().unwrap() = stream_script(function_call);
        let resp = h.call(true).await;
        assert_eq!(resp.status(), 200);
        let text = resp.text().await.unwrap();
        let chunks = parse_sse(&text);
        assert_content_redacted(&joined(&chunks, |d| d["content"].as_str()));
        let args = if function_call {
            joined(&chunks, |d| d["function_call"]["arguments"].as_str())
        } else {
            joined(&chunks, |d| {
                d["tool_calls"][0]["function"]["arguments"].as_str()
            })
        };
        assert_args_kept(&args);
        let last = chunks.last().unwrap();
        assert_ne!(
            last["choices"][0]["finish_reason"], "content_filter",
            "{text}"
        );
        assert_alerted_in_code(&h).await;
    }
}
