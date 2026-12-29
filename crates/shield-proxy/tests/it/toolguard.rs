//! Response-side tool-call guard (D51–D56) over HTTP, streaming and not.

use crate::common;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use common::{base_yaml, parse_sse, CLIENT_KEY};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{EventKind, MemorySink, Registry, SecurityEvent};
use shield_proxy::RESPONSE_BLOCKED_MESSAGE;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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

async fn start(extra_yaml: &str) -> Harness {
    start_yaml(|y| y + extra_yaml).await
}

async fn start_yaml(tweak: impl FnOnce(String) -> String) -> Harness {
    let script = Arc::new(Script::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .with_state(script.clone());
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });

    let yaml = tweak(base_yaml(up_addr));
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

fn weather_tool() -> Value {
    json!({"type":"function","function":{"name":"get_weather","description":"Weather",
        "parameters":{"type":"object","properties":{"city":{"type":"string"},
                      "url":{"type":"string"}},"required":["city"]}}})
}

fn search_tool() -> Value {
    json!({"type":"function","function":{"name":"search","parameters":{"type":"object"}}})
}

fn request(stream: bool, tool_choice: Option<Value>) -> Value {
    let mut b = json!({"model":"m","messages":[{"role":"user","content":"hi"}],
        "stream":stream,"tools":[weather_tool(), search_tool()]});
    if let Some(tc) = tool_choice {
        b["tool_choice"] = tc;
    }
    b
}

impl Harness {
    fn set_stream(&self, chunks: Vec<Value>) {
        *self.script.stream.lock().unwrap() = chunks;
    }
    fn set_json(&self, v: Value) {
        *self.script.json.lock().unwrap() = v;
    }
    async fn call(&self, body: &Value) -> reqwest::Response {
        self.client
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(CLIENT_KEY)
            .json(body)
            .send()
            .await
            .unwrap()
    }
    async fn stream(&self, tool_choice: Option<Value>) -> (String, Vec<Value>, bool) {
        let resp = self.call(&request(true, tool_choice)).await;
        assert_eq!(resp.status(), 200);
        let text = resp.text().await.unwrap();
        let (chunks, done) = parse_sse(&text);
        (text, chunks, done)
    }
    async fn json(&self, tool_choice: Option<Value>) -> Value {
        let resp = self.call(&request(false, tool_choice)).await;
        assert_eq!(resp.status(), 200);
        resp.json().await.unwrap()
    }
    async fn events(&self, kind: EventKind) -> Vec<SecurityEvent> {
        for _ in 0..50 {
            let evs: Vec<_> = self
                .sink
                .events()
                .into_iter()
                .filter(|e| e.kind == kind)
                .collect();
            if !evs.is_empty() {
                return evs;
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

fn tool_start(index: u64, id: &str, name: &str) -> Value {
    chunk(
        json!({"tool_calls":[{"index":index,"id":id,"type":"function",
                               "function":{"name":name,"arguments":""}}]}),
        Value::Null,
    )
}

fn tool_args(index: u64, args: &str) -> Value {
    chunk(
        json!({"tool_calls":[{"index":index,"function":{"arguments":args}}]}),
        Value::Null,
    )
}

fn finish() -> Value {
    chunk(json!({}), json!("tool_calls"))
}

#[derive(Debug, Default, PartialEq)]
struct Call {
    name: String,
    args: String,
}

fn calls(chunks: &[Value]) -> BTreeMap<u64, Call> {
    let mut out: BTreeMap<u64, Call> = BTreeMap::new();
    for c in chunks {
        let Some(tcs) = c["choices"][0]["delta"]["tool_calls"].as_array() else {
            continue;
        };
        for tc in tcs {
            let e = out.entry(tc["index"].as_u64().unwrap()).or_default();
            e.name
                .push_str(tc["function"]["name"].as_str().unwrap_or(""));
            e.args
                .push_str(tc["function"]["arguments"].as_str().unwrap_or(""));
        }
    }
    out
}

fn last_finish(chunks: &[Value]) -> String {
    chunks
        .iter()
        .rev()
        .find_map(|c| c["choices"][0]["finish_reason"].as_str())
        .unwrap_or_default()
        .to_string()
}

fn weather_call_stream(args: &[&str]) -> Vec<Value> {
    let mut s = vec![
        chunk(json!({"role":"assistant","content":null}), Value::Null),
        tool_start(0, "call_1", "get_weather"),
    ];
    for a in args {
        s.push(tool_args(0, a));
    }
    s.push(finish());
    s
}

// ---------------------------------------------------------------- streaming

#[tokio::test]
async fn stream_benign_call_args_released_only_when_complete() {
    let h = start("").await;
    h.set_stream(weather_call_stream(&["{\"ci", "ty\": \"Se", "oul\"}"]));
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(
        calls(&chunks)[&0],
        Call {
            name: "get_weather".into(),
            args: "{\"city\": \"Seoul\"}".into()
        }
    );
    // The whole argument text arrives in the finishing chunk.
    let with_args: Vec<&Value> = chunks
        .iter()
        .filter(|c| {
            c["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"]
                .as_str()
                .is_some_and(|a| !a.is_empty())
        })
        .collect();
    assert_eq!(with_args.len(), 1, "{text}");
    assert_eq!(with_args[0]["choices"][0]["finish_reason"], "tool_calls");
    assert!(h.sink.events().is_empty());
}

#[tokio::test]
async fn stream_undeclared_tool_blocked_before_release() {
    let h = start("").await;
    h.set_stream(vec![
        tool_start(0, "call_1", "delete_all_files"),
        tool_args(0, "{\"path\": \"/\"}"),
        finish(),
    ]);
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    assert!(!text.contains("delete_all"), "{text}");
    let evs = h.events(EventKind::ResponseBlocked).await;
    assert_eq!(evs[0].findings[0].rule_id, "undeclared_tool_call");
}

#[tokio::test]
async fn stream_tool_choice_none_blocks_any_call() {
    let h = start("").await;
    h.set_stream(weather_call_stream(&["{\"city\":\"Seoul\"}"]));
    let (text, chunks, done) = h.stream(Some(json!("none"))).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
}

#[tokio::test]
async fn stream_named_tool_choice_blocks_other_names() {
    let h = start("").await;
    h.set_stream(vec![
        tool_start(0, "call_1", "search"),
        tool_args(0, "{}"),
        finish(),
    ]);
    let named = json!({"type":"function","function":{"name":"get_weather"}});
    let (text, chunks, done) = h.stream(Some(named)).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
}

#[tokio::test]
async fn stream_private_url_split_across_deltas_never_released() {
    let h = start("tool_guard:\n  private_url_arguments: block\n").await;
    h.set_stream(weather_call_stream(&[
        "{\"city\": \"x\", \"url\": \"http://169.254.",
        "169.254/latest/meta-data/\"}",
    ]));
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    assert!(!text.contains("169.254"), "{text}");
    let evs = h.events(EventKind::ResponseBlocked).await;
    assert_eq!(evs[0].findings[0].rule_id, "tool_args_private_url");
}

#[tokio::test]
async fn stream_invalid_arguments_blocked() {
    let h = start("tool_guard:\n  invalid_arguments: block\n").await;
    h.set_stream(weather_call_stream(&["{\"town\": \"Seoul\"}"]));
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    assert!(!text.contains("Seoul"), "{text}");
}

#[tokio::test]
async fn stream_next_index_completes_previous_call() {
    let h = start("").await;
    h.set_stream(vec![
        tool_start(0, "call_1", "get_weather"),
        tool_args(0, "{\"city\": \"Seoul\"}"),
        tool_start(1, "call_2", "search"),
        tool_args(1, "{\"q\": \"x\"}"),
        finish(),
    ]);
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    let c = calls(&chunks);
    assert_eq!(c[&0].args, "{\"city\": \"Seoul\"}");
    assert_eq!(c[&1].args, "{\"q\": \"x\"}");
    // Call 0's arguments go out before call 1 starts.
    let pos = |pred: &dyn Fn(&Value) -> bool| chunks.iter().position(pred).unwrap();
    let args0 = pos(&|c: &Value| {
        c["choices"][0]["delta"]["tool_calls"][0]["index"] == 0
            && c["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"]
                .as_str()
                .is_some_and(|a| !a.is_empty())
    });
    let start1 = pos(&|c: &Value| c["choices"][0]["delta"]["tool_calls"][0]["id"] == "call_2");
    assert!(args0 < start1, "{text}");
    assert_eq!(last_finish(&chunks), "tool_calls");
}

#[tokio::test]
async fn stream_tail_and_next_call_in_one_delta() {
    let h = start("").await;
    h.set_stream(vec![
        tool_start(0, "call_1", "get_weather"),
        tool_args(0, "{\"city\": \"Se"),
        chunk(
            json!({"tool_calls":[
                {"index":0,"function":{"arguments":"oul\"}"}},
                {"index":1,"id":"call_2","type":"function",
                 "function":{"name":"search","arguments":"{}"}}]}),
            Value::Null,
        ),
        finish(),
    ]);
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "tool_calls", "{text}");
    let c = calls(&chunks);
    assert_eq!(c[&0].args, "{\"city\": \"Seoul\"}");
    assert_eq!(c[&1].args, "{}");
    assert!(h.sink.events().is_empty());
}

#[tokio::test]
async fn stream_args_after_completion_blocked() {
    let h = start("").await;
    h.set_stream(vec![
        tool_start(0, "call_1", "get_weather"),
        tool_args(0, "{\"city\": \"Seoul\"}"),
        tool_start(1, "call_2", "search"),
        tool_args(0, " trailing"),
        finish(),
    ]);
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    assert!(!text.contains("trailing"), "{text}");
}

#[tokio::test]
async fn stream_too_many_calls_blocked() {
    let h = start("tool_guard:\n  max_tool_calls_per_response: 2\n").await;
    let mut s = Vec::new();
    for i in 0..3 {
        s.push(tool_start(i, &format!("call_{i}"), "search"));
        s.push(tool_args(i, "{}"));
    }
    s.push(finish());
    h.set_stream(s);
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    assert!(!text.contains("call_2"), "{text}");
    let evs = h.events(EventKind::ResponseBlocked).await;
    assert_eq!(evs[0].findings[0].rule_id, "too_many_tool_calls");
}

#[tokio::test]
async fn stream_injection_alerts_by_default() {
    let h = start("").await;
    h.set_stream(weather_call_stream(&["{\"city\": \"a; rm -rf /\"}"]));
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "tool_calls");
    assert_eq!(calls(&chunks)[&0].args, "{\"city\": \"a; rm -rf /\"}");
    let evs = h.events(EventKind::ResponseAlert).await;
    assert_eq!(evs[0].findings[0].rule_id, "tool_args_injection");
}

#[tokio::test]
async fn stream_option_in_a_single_value_alerts_by_default() {
    let h = start("").await;
    // `city` is a string of the declared schema, `url` one value by name.
    for args in [
        "{\"city\": \"--yolo\"}",
        "{\"city\": \"Seoul\", \"url\": \"--upload-pack=x\"}",
    ] {
        h.sink.clear();
        h.set_stream(weather_call_stream(&[args]));
        let (text, chunks, done) = h.stream(None).await;
        assert!(done, "{text}");
        assert_eq!(last_finish(&chunks), "tool_calls");
        assert_eq!(calls(&chunks)[&0].args, args);
        let evs = h.events(EventKind::ResponseAlert).await;
        let f = &evs[0].findings[0];
        assert_eq!(f.rule_id, "toolguard.option_injection", "{args}");
        // The argument, never its value.
        assert!(!f.evidence.contains("yolo") && !f.evidence.contains("pack"));
    }
}

#[tokio::test]
async fn option_in_a_single_value_blocks_when_set() {
    let h = start("tool_guard:\n  option_injection: block\n").await;
    h.set_stream(weather_call_stream(&["{\"city\": \"-oProxyCommand=x\"}"]));
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    assert!(!text.contains("ProxyCommand"), "{text}");
    let evs = h.events(EventKind::ResponseBlocked).await;
    assert_eq!(evs[0].findings[0].rule_id, "toolguard.option_injection");
    h.set_json(completion(json!([call_json(
        "get_weather",
        "{\"city\":\"--yolo\"}"
    )])));
    assert_eq!(
        h.json(None).await["choices"][0]["finish_reason"],
        "content_filter"
    );
    // Ordinary values pass.
    h.set_json(completion(json!([call_json(
        "get_weather",
        "{\"city\":\"Seoul\",\"url\":\"https://example.com/-/x\"}"
    )])));
    assert_eq!(
        h.json(None).await["choices"][0]["finish_reason"],
        "tool_calls"
    );
}

#[tokio::test]
async fn stream_alert_action_passes_undeclared() {
    let h = start("tool_guard:\n  undeclared_tool_calls: alert\n").await;
    h.set_stream(vec![
        tool_start(0, "call_1", "other_tool"),
        tool_args(0, "{}"),
        finish(),
    ]);
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "tool_calls");
    assert_eq!(calls(&chunks)[&0].name, "other_tool");
    let evs = h.events(EventKind::ResponseAlert).await;
    assert_eq!(evs.len(), 1);
    // The name fired once even though it was checked twice.
    assert_eq!(evs[0].findings.len(), 1);
}

#[tokio::test]
async fn stream_disabled_guard_passes_everything() {
    let h = start("tool_guard:\n  enabled: false\n").await;
    h.set_stream(vec![
        tool_start(0, "call_1", "other_tool"),
        tool_args(0, "{\"u\":\"http://127.0.0.1/\"}"),
        finish(),
    ]);
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "tool_calls");
    assert!(h.sink.events().is_empty());
}

#[tokio::test]
async fn stream_shadow_records_only() {
    let h = start_yaml(|y| y.replace("mode: enforce", "mode: shadow")).await;
    h.set_stream(vec![
        tool_start(0, "call_1", "other_tool"),
        tool_args(0, "{}"),
        finish(),
    ]);
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "tool_calls");
    let evs = h.events(EventKind::ResponseBlocked).await;
    assert!(evs[0].shadow);
}

// ---------------------------------------------------------------- non-stream

fn completion(tool_calls: Value) -> Value {
    json!({"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"m",
        "choices":[{"index":0,"message":{"role":"assistant","content":null,
                    "tool_calls":tool_calls},"finish_reason":"tool_calls"}],
        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}})
}

fn call_json(name: &str, args: &str) -> Value {
    json!({"id":"call_1","type":"function","function":{"name":name,"arguments":args}})
}

#[tokio::test]
async fn non_stream_benign_call_unchanged() {
    let h = start("").await;
    h.set_json(completion(json!([call_json(
        "get_weather",
        "{\"city\":\"Seoul\"}"
    )])));
    let v = h.json(None).await;
    assert_eq!(v["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(
        v["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"],
        "{\"city\":\"Seoul\"}"
    );
    assert!(h.sink.events().is_empty());
}

#[tokio::test]
async fn non_stream_undeclared_blocked() {
    let h = start("").await;
    h.set_json(completion(json!([call_json("exec_shell", "{}")])));
    let v = h.json(None).await;
    assert_eq!(v["choices"][0]["finish_reason"], "content_filter");
    assert_eq!(
        v["choices"][0]["message"]["content"],
        RESPONSE_BLOCKED_MESSAGE
    );
    assert!(v["choices"][0]["message"].get("tool_calls").is_none());
    assert_eq!(h.events(EventKind::ResponseBlocked).await.len(), 1);
}

#[tokio::test]
async fn non_stream_encoded_private_ip_blocked() {
    let h = start("tool_guard:\n  private_url_arguments: block\n").await;
    h.set_json(completion(json!([call_json(
        "get_weather",
        "{\"city\":\"x\",\"url\":\"http://2130706433:8080/admin\"}"
    )])));
    let v = h.json(None).await;
    assert_eq!(v["choices"][0]["finish_reason"], "content_filter");
    let evs = h.events(EventKind::ResponseBlocked).await;
    assert_eq!(evs[0].findings[0].rule_id, "tool_args_private_url");
}

#[tokio::test]
async fn non_stream_tool_choice_none_blocks() {
    let h = start("").await;
    h.set_json(completion(json!([call_json(
        "get_weather",
        "{\"city\":\"x\"}"
    )])));
    let v = h.json(Some(json!("none"))).await;
    assert_eq!(v["choices"][0]["finish_reason"], "content_filter");
}

#[tokio::test]
async fn non_stream_too_many_calls_blocked() {
    let h = start("tool_guard:\n  max_tool_calls_per_response: 1\n").await;
    h.set_json(completion(json!([
        call_json("search", "{}"),
        call_json("search", "{}")
    ])));
    let v = h.json(None).await;
    assert_eq!(v["choices"][0]["finish_reason"], "content_filter");
}

/// The package findings of a non-streamed `Bash` call of `cmd` under
/// `typosquat: block`, and the finish reason the client got.
async fn bash_package_check(cmd: &str) -> (String, Vec<String>) {
    let h = start("tool_guard:\n  packages:\n    typosquat: block\n").await;
    let bash = json!({"type":"function","function":{"name":"Bash","parameters":{"type":"object",
        "properties":{"command":{"type":"string"}},"required":["command"]}}});
    let body = json!({"model":"m","messages":[{"role":"user","content":"hi"}],
        "stream":false,"tools":[bash]});
    h.set_json(completion(json!([call_json(
        "Bash",
        &json!({ "command": cmd }).to_string()
    )])));
    let resp = h.call(&body).await;
    assert_eq!(resp.status(), 200);
    let v: Value = resp.json().await.unwrap();
    let finish = v["choices"][0]["finish_reason"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let found = h
        .sink
        .events()
        .iter()
        .flat_map(|e| e.findings.iter())
        .filter(|f| f.rule_id.starts_with("toolguard.package_"))
        .map(|f| f.evidence.clone())
        .collect();
    (finish, found)
}

/// A package named after a setting that npm 11 reads with a value and npm
/// 9 and 10 as a flag is judged: those npm releases install it.
#[tokio::test]
async fn npm_package_after_a_setting_older_npm_reads_as_a_flag_is_judged() {
    for cmd in [
        "npm install --allow-git lodahs left-pad",
        "npx --min-release-age lodahs widget",
    ] {
        let (finish, found) = bash_package_check(cmd).await;
        assert_eq!(finish, "content_filter", "{cmd}");
        assert!(
            found.iter().any(|e| e.contains("\"lodahs\"")),
            "{cmd}: {found:?}"
        );
    }
    let (finish, found) = bash_package_check("npm install --allow-git none left-pad").await;
    assert_eq!(finish, "tool_calls", "{found:?}");
}

/// npm's `package` setting given by a variable is judged: npx installs
/// it.
#[tokio::test]
async fn npm_package_setting_from_a_variable_is_judged() {
    let (finish, found) = bash_package_check("npm_config_package=lodahs npx -y left-pad").await;
    assert_eq!(finish, "content_filter");
    assert!(found.iter().any(|e| e.contains("\"lodahs\"")), "{found:?}");
}

/// The findings (rule, evidence) of a non-streamed `Bash` call of `cmd`
/// under the `tool_guard` settings `yaml`, and the finish reason the
/// client got.
async fn bash_findings(yaml: &str, cmd: &str) -> (String, Vec<(String, String)>) {
    let h = start(yaml).await;
    let bash = json!({"type":"function","function":{"name":"Bash","parameters":{"type":"object",
        "properties":{"command":{"type":"string"}},"required":["command"]}}});
    let body = json!({"model":"m","messages":[{"role":"user","content":"hi"}],
        "stream":false,"tools":[bash]});
    h.set_json(completion(json!([call_json(
        "Bash",
        &json!({ "command": cmd }).to_string()
    )])));
    let resp = h.call(&body).await;
    assert_eq!(resp.status(), 200);
    let v: Value = resp.json().await.unwrap();
    let finish = v["choices"][0]["finish_reason"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let found = h
        .sink
        .events()
        .iter()
        .flat_map(|e| e.findings.iter())
        .map(|f| (f.rule_id.clone(), f.evidence.clone()))
        .collect();
    (finish, found)
}

/// npm's proxy given by a variable is a place packages come from: outside
/// `approved_sources` it is judged like a registry of the call's choosing.
#[tokio::test]
async fn npm_proxy_setting_from_a_variable_is_a_package_source() {
    let yaml = "tool_guard:\n  packages:\n    source: block\n";
    let cmd = "npm_config_https_proxy=http://proxy.example.com:3128 npm i left-pad";
    let (finish, found) = bash_findings(yaml, cmd).await;
    assert_eq!(finish, "content_filter", "{found:?}");
    assert!(
        found
            .iter()
            .any(|(r, e)| r == "toolguard.package_source" && e.contains("npm proxy via npm")),
        "{found:?}"
    );
    // Approved.
    let yaml =
        "tool_guard:\n  packages:\n    source: block\n    approved_sources: [proxy.example.com]\n";
    let (finish, found) = bash_findings(yaml, cmd).await;
    assert_eq!(finish, "tool_calls", "{found:?}");
}

/// npm's script shell given by a variable is a setting that runs a
/// program of the call's choosing, like `npm config set script-shell`.
#[tokio::test]
async fn npm_script_shell_from_a_variable_is_a_package_config_write() {
    let (finish, found) = bash_findings("", "npm_config_script_shell=./run.sh npm test").await;
    assert_eq!(finish, "tool_calls", "{found:?}");
    assert!(
        found
            .iter()
            .any(|(r, _)| r == "toolguard.config_write.package_exec"),
        "{found:?}"
    );
    let (_, found) = bash_findings("", "npm_config_script_shell=bash npm test").await;
    assert!(found.is_empty(), "{found:?}");
}

/// A package node loads first by `NODE_OPTIONS` is judged like a package
/// the call runs.
#[tokio::test]
async fn node_options_require_of_a_package_is_judged() {
    let (finish, found) = bash_package_check("NODE_OPTIONS='--require lodahs' npm test").await;
    assert_eq!(finish, "content_filter");
    assert!(found.iter().any(|e| e.contains("\"lodahs\"")), "{found:?}");
    let (finish, found) = bash_package_check("NODE_OPTIONS='-r dotenv/config' npm test").await;
    assert_eq!(finish, "tool_calls", "{found:?}");
}

/// A word that npm 8 reads as a package after a setting it does not have
/// is judged.
#[tokio::test]
async fn npm_8_package_after_a_newer_setting_is_judged() {
    let (finish, found) = bash_package_check("npm i --install-strategy lodahs left-pad").await;
    assert_eq!(finish, "content_filter");
    assert!(found.iter().any(|e| e.contains("\"lodahs\"")), "{found:?}");
}

#[path = "guards_audit.rs"]
mod guards_audit;

#[path = "builtin_call_count.rs"]
mod builtin_call_count;
