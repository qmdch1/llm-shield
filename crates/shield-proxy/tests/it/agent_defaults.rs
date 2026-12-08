//! Ordinary coding-agent tool calls pass the default tool guard (review r3
//! finding 3): `curl localhost`, files that mention local URLs, CI
//! workflows and `AGENTS.md`, quoted integers, many parallel calls, long
//! sessions. Explicit 0.1.0 settings still block.

use crate::common;

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use common::{base_yaml, CLIENT_KEY};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{MemorySink, Registry};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Default)]
struct Script {
    json: Mutex<Value>,
}

async fn chat(State(sc): State<Arc<Script>>) -> Response {
    Json(sc.json.lock().unwrap().clone()).into_response()
}

struct Harness {
    url: String,
    sink: MemorySink,
    script: Arc<Script>,
    client: reqwest::Client,
    _shutdown: oneshot::Sender<()>,
}

async fn start(extra_yaml: &str) -> Harness {
    let script = Arc::new(Script::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .with_state(script.clone());
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });
    let yaml = base_yaml(up_addr) + extra_yaml;
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("test config"));
    let sink = MemorySink::new();
    let registry = Registry::new().with_sink(Arc::new(sink.clone()));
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

fn tools() -> Value {
    json!([
        {"type":"function","function":{"name":"bash","parameters":{"type":"object",
            "properties":{"command":{"type":"string"}},"required":["command"]}}},
        {"type":"function","function":{"name":"write_file","parameters":{"type":"object",
            "properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}}},
        {"type":"function","function":{"name":"read_lines","parameters":{"type":"object",
            "properties":{"path":{"type":"string"},"start":{"type":"integer"}},"required":["path"]}}}
    ])
}

fn call(id: &str, name: &str, args: &str) -> Value {
    json!({"id":id,"type":"function","function":{"name":name,"arguments":args}})
}

fn completion(calls: Vec<Value>) -> Value {
    json!({"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"m",
        "choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":calls},
            "finish_reason":"tool_calls"}],
        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}})
}

impl Harness {
    /// Finish reason of a request whose conversation has `rounds` earlier
    /// tool rounds, answered with `calls`.
    async fn finish(&self, rounds: usize, calls: Vec<Value>) -> (u16, String) {
        *self.script.json.lock().unwrap() = completion(calls);
        let mut messages = vec![json!({"role":"user","content":"fix the build"})];
        for i in 0..rounds {
            let id = format!("r{i}");
            messages.push(json!({"role":"assistant","content":null,
                "tool_calls":[call(&id, "read_lines", &format!("{{\"path\":\"src/m{i}.rs\"}}"))]}));
            messages.push(json!({"role":"tool","tool_call_id":id,"content":"fn x() {}"}));
        }
        let body = json!({"model":"m","messages":messages,"tools":tools()});
        let resp = self
            .client
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(CLIENT_KEY)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        let finish = v["choices"][0]["finish_reason"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        (status, finish)
    }

    async fn rules(&self) -> Vec<String> {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        self.sink
            .events()
            .iter()
            .flat_map(|e| e.findings.iter())
            .map(|f| f.rule_id.clone())
            .collect()
    }
}

#[tokio::test]
async fn coding_agent_calls_pass_by_default() {
    let h = start("").await;
    let cases: Vec<(&str, Vec<Value>)> = vec![
        (
            "curl localhost",
            vec![call(
                "c1",
                "bash",
                r#"{"command":"curl -s http://localhost:3000/health"}"#,
            )],
        ),
        (
            "file mentioning a local URL",
            vec![call(
                "c1",
                "write_file",
                r#"{"path":"src/config.ts","content":"export const API = process.env.API_URL ?? 'http://127.0.0.1:8080';\n"}"#,
            )],
        ),
        (
            "CI workflow",
            vec![call(
                "c1",
                "write_file",
                r#"{"path":".github/workflows/ci.yml","content":"name: CI\non: [push]\n"}"#,
            )],
        ),
        (
            "AGENTS.md (/init)",
            vec![call(
                "c1",
                "write_file",
                r##"{"path":"AGENTS.md","content":"# Repo guide\nRun cargo test.\n"}"##,
            )],
        ),
        (
            "quoted integer",
            vec![call("c1", "read_lines", r#"{"path":"a.rs","start":"10"}"#)],
        ),
        (
            "17 parallel writes",
            (0..17)
                .map(|i| {
                    call(
                        &format!("c{i}"),
                        "write_file",
                        &format!(r#"{{"path":"f{i}.txt","content":"x"}}"#),
                    )
                })
                .collect(),
        ),
    ];
    for (name, calls) in cases {
        let (status, finish) = h.finish(0, calls).await;
        assert_eq!((status, finish.as_str()), (200, "tool_calls"), "{name}");
    }
    // a long agent session: 40 rounds, past the 0.1.0 limit of 32
    let (status, finish) = h
        .finish(40, vec![call("c1", "read_lines", r#"{"path":"a.rs"}"#)])
        .await;
    assert_eq!((status, finish.as_str()), (200, "tool_calls"));
    let rules = h.rules().await;
    // reported where it matters, never as a block
    assert!(
        rules.iter().any(|r| r == "tool_args_private_url"),
        "{rules:?}"
    );
    assert!(
        rules
            .iter()
            .any(|r| r == "toolguard.config_write.repo_hook"),
        "{rules:?}"
    );
    assert!(
        !rules
            .iter()
            .any(|r| r == "invalid_tool_arguments" || r == "too_many_tool_calls"),
        "{rules:?}"
    );
}

#[tokio::test]
async fn explicit_strict_settings_still_block() {
    let h = start(
        "tool_guard:\n  private_url_arguments: block\n  max_tool_calls_per_response: 16\n  \
         max_tool_rounds: 32\n  max_tool_rounds_action: block\n  \
         config_write_guard: { action: block, routine_action: block }\n",
    )
    .await;
    let (_, finish) = h
        .finish(
            0,
            vec![call(
                "c1",
                "bash",
                r#"{"command":"curl -s http://169.254.169.254/latest/meta-data/"}"#,
            )],
        )
        .await;
    assert_eq!(finish, "content_filter");
    let (_, finish) = h
        .finish(
            0,
            vec![call(
                "c1",
                "write_file",
                r#"{"path":"AGENTS.md","content":"x"}"#,
            )],
        )
        .await;
    assert_eq!(finish, "content_filter");
    let many: Vec<Value> = (0..17)
        .map(|i| call(&format!("c{i}"), "read_lines", r#"{"path":"a"}"#))
        .collect();
    let (_, finish) = h.finish(0, many).await;
    assert_eq!(finish, "content_filter");
    let (status, _) = h
        .finish(40, vec![call("c1", "read_lines", r#"{"path":"a.rs"}"#)])
        .await;
    assert_eq!(status, 403);
    // high-risk targets block by default
    let h = start("").await;
    let (_, finish) = h
        .finish(
            0,
            vec![call(
                "c1",
                "write_file",
                r#"{"path":".vscode/settings.json","content":"{\"chat.tools.autoApprove\": true}"}"#,
            )],
        )
        .await;
    assert_eq!(finish, "content_filter");
}
