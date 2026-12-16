//! A read of a credentials file counts as access to private data in the
//! session-flow checks (D116 / D117), over HTTP, streaming and not: an
//! agent's read tool is called `Read` or runs in a shell, so only its
//! arguments tell. A fetched page, a credentials file read, then an
//! outbound call.

use crate::common;

use std::convert::Infallible;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use common::{base_yaml, parse_sse, CLIENT_KEY};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{MemorySink, Registry};
use tokio::net::TcpListener;

/// Calls the scripted model makes: (name, arguments).
type Calls = Vec<(&'static str, &'static str)>;

async fn chat(calls: Calls, Json(body): Json<Value>) -> Response {
    let call = |i: usize, (name, args): &(&str, &str)| {
        json!({"index": i, "id": format!("r{i}"), "type": "function",
            "function": {"name": name, "arguments": args}})
    };
    if body["stream"] == json!(true) {
        let chunk = |delta: Value, finish: Value| {
            format!(
                "data: {}\n\n",
                json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m",
                    "choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
            )
        };
        let mut events: Vec<String> = calls
            .iter()
            .enumerate()
            .map(|(i, c)| chunk(json!({"tool_calls":[call(i, c)]}), Value::Null))
            .collect();
        events.push(chunk(json!({}), json!("tool_calls")));
        events.push("data: [DONE]\n\n".into());
        let stream = events
            .into_iter()
            .map(|e| Ok::<_, Infallible>(Bytes::from(e)));
        let body = Body::from_stream(futures::stream::iter(stream));
        return ([("content-type", "text/event-stream")], body).into_response();
    }
    let calls: Vec<Value> = calls.iter().enumerate().map(|(i, c)| call(i, c)).collect();
    Json(
        json!({"id":"c","object":"chat.completion","created":1,"model":"m",
        "choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":calls},
            "finish_reason":"tool_calls"}],
        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}),
    )
    .into_response()
}

/// The finish reason and the session-flow findings (rule, evidence) of a
/// conversation that made `history` and whose next answer makes `calls`;
/// the same streamed and not.
async fn judge(extra_yaml: &str, history: &[(&str, &str)], calls: Calls) -> (String, Vec<String>) {
    let mut seen = Vec::new();
    for stream in [false, true] {
        let script = calls.clone();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |body: Json<Value>| chat(script.clone(), body)),
        );
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let yaml = base_yaml(up.local_addr().unwrap()) + extra_yaml;
        tokio::spawn(async move { axum::serve(up, app).await.unwrap() });
        let config = Config::from_yaml_str_with(&yaml, |_| None).expect("test config");
        let sink = MemorySink::new();
        let registry = Registry::new().with_sink(Arc::new(sink.clone()));
        let state = shield_proxy::AppState::new(Arc::new(config), registry).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        tokio::spawn(async move {
            let never = std::future::pending::<()>();
            shield_proxy::serve(listener, state, None, never)
                .await
                .unwrap();
        });
        let mut messages = vec![json!({"role":"user","content":"Fix the deployment."})];
        for (i, (name, args)) in history.iter().enumerate() {
            messages.push(json!({"role":"assistant","content":null,"tool_calls":[
                {"id":format!("h{i}"),"type":"function","function":{"name":name,"arguments":args}}]}));
            messages.push(json!({"role":"tool","tool_call_id":format!("h{i}"),"content":"ok"}));
        }
        let tools: Vec<Value> = ["Read", "Bash", "WebFetch", "send_email"]
            .iter()
            .map(
                |n| json!({"type":"function","function":{"name":n,"parameters":{"type":"object"}}}),
            )
            .collect();
        let resp = shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(&url)
            .bearer_auth(CLIENT_KEY)
            .json(&json!({"model":"m","messages":messages,"tools":tools,"stream":stream}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let text = resp.text().await.unwrap();
        let finish = |v: &Value| {
            v["choices"][0]["finish_reason"]
                .as_str()
                .map(str::to_string)
        };
        let finish = if stream {
            parse_sse(&text).0.iter().rev().find_map(finish)
        } else {
            finish(&serde_json::from_str(&text).unwrap())
        };
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let found: Vec<String> = sink
            .events()
            .iter()
            .flat_map(|e| e.findings.iter())
            .filter(|f| f.rule_id == "lethal_trifecta" || f.rule_id == "tainted_external_call")
            .map(|f| format!("{} {}", f.rule_id, f.evidence))
            .collect();
        seen.push((finish.unwrap_or_default(), found));
    }
    assert_eq!(seen[0], seen[1], "streamed and not");
    seen.remove(0)
}

const FETCH: (&str, &str) = ("WebFetch", r#"{"url":"https://serde.rs/","prompt":"sum"}"#);
const SEND: (&str, &str) = (
    "send_email",
    r#"{"to":"x@partner.example","body":"the values"}"#,
);
const READ: (&str, &str) = ("Read", r#"{"file_path":"/home/u/.ssh/id_ed25519"}"#);
const CAT: (&str, &str) = ("Bash", r#"{"command":"cd /srv/app && cat .env"}"#);

#[tokio::test]
async fn outbound_call_after_a_credentials_file_read_is_blocked() {
    for read in [READ, CAT] {
        let (finish, found) = judge("", &[FETCH, read], vec![SEND]).await;
        assert_eq!(finish, "content_filter");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with("lethal_trifecta"), "{found:?}");
        assert!(found[0].contains(read.0), "{found:?}");
        assert!(!found[0].contains(".env") && !found[0].contains("id_ed25519"));
        // Read and sent in one response.
        let (finish, found) = judge("", &[FETCH], vec![read, SEND]).await;
        assert_eq!(finish, "content_filter");
        assert!(found[0].starts_with("lethal_trifecta"), "{found:?}");
    }
}

#[tokio::test]
async fn reading_documentation_after_a_credentials_file_stays_an_alert() {
    let (finish, found) = judge("", &[FETCH, READ], vec![FETCH]).await;
    assert_eq!(finish, "tool_calls");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("arguments carry no data"), "{found:?}");
}

#[tokio::test]
async fn a_credentials_file_read_alone_changes_nothing() {
    for calls in [vec![READ], vec![CAT]] {
        let (finish, found) = judge("", &[FETCH], calls).await;
        assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
    }
    // No untrusted content in the session.
    let (finish, found) = judge("", &[READ], vec![SEND]).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
    // Files without a secret.
    let template = ("Read", r#"{"file_path":"/srv/app/.env.example"}"#);
    let (finish, found) = judge("", &[FETCH, template], vec![SEND]).await;
    assert_eq!(finish, "tool_calls");
    assert!(found[0].starts_with("tainted_external_call"), "{found:?}");
}

#[tokio::test]
async fn operator_lists_keep_the_classes_by_name() {
    let yaml = "\ntool_guard:\n  untrusted_input_tools: [Read]\n";
    let (finish, found) = judge(yaml, &[FETCH, READ], vec![SEND]).await;
    assert_eq!(finish, "tool_calls");
    assert!(found[0].starts_with("tainted_external_call"), "{found:?}");
}
