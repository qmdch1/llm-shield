//! Autonomy budget (`halt.budget`) over HTTP: the tool calls of buffered
//! and streamed answers counted per client, an answer that does not fit
//! refused (429 with `Retry-After`; a stream ended before the call is
//! passed on), agent requests waiting while plain chat goes on and other
//! clients are served, alerts without refusals, the halt action, counts
//! shared with cluster peers, and the Responses API (function and
//! built-in calls, buffered and streamed) and Ollama's native `/api/chat`
//! without streaming.

use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{
    Action, AutoHalt, Category, EventKind, HaltHit, HaltObserver, HaltScope, HaltSubject,
    HaltSwitch, HaltTarget, MemorySink, Principal, Registry, SecurityEvent, Severity, Source,
};
use shield_proxy::share::{Limiter, SharedRate, SharedUsage};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::common::{parse_sse, CLIENT_KEY};
use crate::{ollama_support, responses_common};

const OTHER_KEY: &str = "limited-key-456";

/// A chat upstream answering with what the test sets.
#[derive(Default)]
struct Script {
    stream: Mutex<Vec<Value>>,
    json: Mutex<Value>,
    hits: AtomicUsize,
}

async fn chat(State(sc): State<Arc<Script>>, Json(body): Json<Value>) -> Response {
    sc.hits.fetch_add(1, Ordering::SeqCst);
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
    state: shield_proxy::AppState,
    _shutdown: oneshot::Sender<()>,
}

/// A shield with `halt.budget: <budget>` in front of a scripted upstream.
async fn start(budget: &str, reg: impl FnOnce(Registry) -> Registry) -> Harness {
    start_as("openai", budget, reg).await
}

/// [`start`] with `upstream.flavor: <flavor>`.
async fn start_as(flavor: &str, budget: &str, reg: impl FnOnce(Registry) -> Registry) -> Harness {
    let script = Arc::new(Script::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/api/chat", post(chat))
        .with_state(script.clone());
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });
    let yaml = format!(
        "{}halt:\n  budget: {budget}\n",
        ollama_support::flavor_yaml(up_addr, flavor)
    );
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("test config"));
    let sink = MemorySink::new();
    let registry = reg(Registry::new()).with_sink(Arc::new(sink.clone()));
    let state = shield_proxy::AppState::new(config, registry).unwrap();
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
    Harness {
        url: format!("http://{addr}"),
        sink,
        script,
        client: shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap(),
        state,
        _shutdown: tx,
    }
}

impl Harness {
    fn set_json(&self, v: Value) {
        *self.script.json.lock().unwrap() = v;
    }

    fn set_stream(&self, chunks: Vec<Value>) {
        *self.script.stream.lock().unwrap() = chunks;
    }

    fn hits(&self) -> usize {
        self.script.hits.load(Ordering::SeqCst)
    }

    async fn call_as(&self, key: &str, body: &Value) -> reqwest::Response {
        self.client
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(key)
            .json(body)
            .send()
            .await
            .unwrap()
    }

    async fn call(&self, body: &Value) -> reqwest::Response {
        self.call_as(CLIENT_KEY, body).await
    }

    /// The budget's events of `rule` (waits briefly for them).
    async fn events(&self, rule: &str) -> Vec<SecurityEvent> {
        let of_rule = |e: &SecurityEvent| {
            e.findings
                .iter()
                .any(|f| f.rule_id == rule && f.category == Category::RateLimit)
        };
        for _ in 0..50 {
            if self.sink.events().iter().any(of_rule) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Later events of the same burst, if any.
        tokio::time::sleep(Duration::from_millis(100)).await;
        self.sink.events().into_iter().filter(of_rule).collect()
    }
}

fn tools_request(stream: bool) -> Value {
    json!({"model": "m", "stream": stream,
        "messages": [{"role": "user", "content": "what is the weather in Seoul"}],
        "tools": [{"type": "function", "function": {"name": "get_weather",
            "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}}}]})
}

fn plain_request() -> Value {
    json!({"model": "m", "messages": [{"role": "user", "content": "hello"}]})
}

fn answer(message: Value) -> Value {
    json!({"id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "m",
        "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10}})
}

/// A buffered answer with `n` tool calls.
fn calls(n: usize) -> Value {
    let calls: Vec<Value> = (0..n)
        .map(|i| {
            json!({"id": format!("call_{i}"), "type": "function",
                "function": {"name": "get_weather", "arguments": "{\"city\":\"Seoul\"}"}})
        })
        .collect();
    answer(json!({"role": "assistant", "content": null, "tool_calls": calls}))
}

fn text() -> Value {
    answer(json!({"role": "assistant", "content": "Hello there."}))
}

fn chunk(delta: Value, finish: Value) -> Value {
    json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1, "model": "m",
        "choices": [{"index": 0, "delta": delta, "logprobs": null, "finish_reason": finish}]})
}

/// A streamed answer with `n` tool calls.
fn call_stream(n: usize) -> Vec<Value> {
    let mut s = vec![chunk(
        json!({"role": "assistant", "content": null}),
        Value::Null,
    )];
    for i in 0..n {
        s.push(chunk(
            json!({"tool_calls": [{"index": i, "id": format!("call_{i}"), "type": "function",
                "function": {"name": "get_weather", "arguments": ""}}]}),
            Value::Null,
        ));
        s.push(chunk(
            json!({"tool_calls": [{"index": i,
                "function": {"arguments": "{\"city\":\"Seoul\"}"}}]}),
            Value::Null,
        ));
    }
    s.push(chunk(json!({}), json!("tool_calls")));
    s
}

async fn eventually(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn an_answer_over_the_budget_is_refused_and_agent_requests_wait() {
    let h = start("{ tool_calls_per_minute: 3 }", |r| r).await;
    h.set_json(calls(2));
    assert_eq!(h.call(&tools_request(false)).await.status(), 200);

    // Two more calls do not fit: the answer is refused and they are not
    // counted.
    let r = h.call(&tools_request(false)).await;
    assert_eq!(r.status(), 429);
    let retry: u64 = r.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "tool_call_budget_exceeded", "{e}");
    assert_eq!(e["error"]["type"], "rate_limit_error");
    assert!(
        !e.to_string().contains("call_0"),
        "no call reaches the client"
    );

    // One more call fits; then the budget is used up and the next agent
    // request is refused before the upstream sees it.
    h.set_json(calls(1));
    assert_eq!(h.call(&tools_request(false)).await.status(), 200);
    let hits = h.hits();
    let r = h.call(&tools_request(true)).await;
    assert_eq!(r.status(), 429);
    assert!(r.headers().contains_key("retry-after"));
    assert_eq!(h.hits(), hits, "not forwarded");

    // Plain chat goes on, and another key has its own budget.
    h.set_json(text());
    assert_eq!(h.call(&plain_request()).await.status(), 200);
    h.set_json(calls(1));
    assert_eq!(
        h.call_as(OTHER_KEY, &tools_request(false)).await.status(),
        200
    );

    let evs = h.events("autonomy.tool_calls_per_minute").await;
    let refused: Vec<_> = evs
        .iter()
        .filter(|e| e.kind == EventKind::ResponseBlocked)
        .collect();
    assert_eq!(refused.len(), 1, "{evs:?}");
    assert_eq!(refused[0].severity, Severity::Medium);
    assert_eq!(
        refused[0].source.key_id.as_deref(),
        Some("test-key"),
        "the client's request"
    );
    let st = h.state.tool_budget_stats();
    assert_eq!((st.calls, st.refused, st.events), (6, 2, 1), "{st:?}");
    assert_eq!(st.clients, 2);
}

#[tokio::test]
async fn a_stream_ends_before_the_call_that_does_not_fit() {
    let h = start("{ tool_calls_per_minute: 3 }", |r| r).await;
    h.set_json(calls(1));
    assert_eq!(h.call(&tools_request(false)).await.status(), 200);
    h.set_stream(call_stream(3));
    let r = h.call(&tools_request(true)).await;
    assert_eq!(r.status(), 200);
    let body = r.text().await.unwrap();
    let (chunks, done) = parse_sse(&body);
    assert!(!done, "an error, not [DONE]: {body}");
    assert_eq!(
        chunks.last().unwrap()["error"]["code"],
        "tool_call_budget_exceeded",
        "{body}"
    );
    assert!(
        !body.contains("call_2"),
        "the call that does not fit is never passed on: {body}"
    );
    // The budget is used up for this client.
    assert_eq!(h.call(&tools_request(true)).await.status(), 429);
    // A stream within the budget is untouched.
    h.set_stream(call_stream(2));
    let r = h.call_as(OTHER_KEY, &tools_request(true)).await;
    let body = r.text().await.unwrap();
    let (chunks, done) = parse_sse(&body);
    assert!(done, "{body}");
    assert!(chunks.iter().all(|c| c.get("error").is_none()), "{body}");
}

/// An answer whose calls alone are more than a cap would never fit,
/// however long the client waits: it is refused with 403
/// `too_many_tool_calls` and no `Retry-After`, buffered or streamed, and
/// its calls are not counted.
#[tokio::test]
async fn an_answer_with_more_calls_than_a_cap_is_refused_without_retry() {
    let h = start("{ tool_calls_per_minute: 2 }", |r| r).await;
    h.set_json(calls(3));
    let r = h.call(&tools_request(false)).await;
    assert_eq!(r.status(), 403);
    assert!(r.headers().get("retry-after").is_none());
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "too_many_tool_calls", "{e}");
    assert!(!e.to_string().contains("call_0"), "{e}");
    h.set_json(calls(2));
    assert_eq!(
        h.call(&tools_request(false)).await.status(),
        200,
        "nothing was counted"
    );

    h.set_stream(call_stream(3));
    let r = h.call_as(OTHER_KEY, &tools_request(true)).await;
    let body = r.text().await.unwrap();
    let (chunks, done) = parse_sse(&body);
    assert!(!done, "{body}");
    assert_eq!(
        chunks.last().unwrap()["error"]["code"],
        "too_many_tool_calls",
        "{body}"
    );
    assert!(!body.contains("call_2"), "{body}");

    let evs = h.events("autonomy.tool_calls_per_minute").await;
    assert!(
        evs.iter().any(|e| e
            .reason_text
            .as_deref()
            .is_some_and(|r| r.contains("with 3 tool calls"))),
        "{evs:?}"
    );
}

#[tokio::test]
async fn alert_records_without_refusing() {
    let h = start("{ tool_calls_per_minute: 1, action: alert }", |r| r).await;
    h.set_json(calls(2));
    for _ in 0..3 {
        assert_eq!(h.call(&tools_request(false)).await.status(), 200);
    }
    let evs = h.events("autonomy.tool_calls_per_minute").await;
    assert_eq!(evs.len(), 1, "at most one per client and minute: {evs:?}");
    assert_eq!(evs[0].kind, EventKind::ResponseAlert);
    assert_eq!(evs[0].action, Action::AllowWithAlert);
    let st = h.state.tool_budget_stats();
    assert_eq!((st.calls, st.refused, st.events), (6, 0, 1), "{st:?}");
}

/// A kill switch that records the automatic halts asked for and halts
/// the keys named in them; keys in `exempt` are never halted
/// automatically (like `never_block_keys`).
#[derive(Default)]
struct RecordingHalts {
    engaged: Mutex<Vec<AutoHalt>>,
    observers: Mutex<Vec<HaltObserver>>,
    generation: AtomicU64,
    exempt: Mutex<Vec<String>>,
}

impl HaltSwitch for RecordingHalts {
    fn check(&self, who: &HaltSubject<'_>, agentic: bool) -> Option<HaltHit> {
        let engaged = self.engaged.lock().unwrap();
        let a = engaged.iter().find(
            |a| matches!(&a.principal, Principal::Key(k) if who.key_id == Some(k.as_str())),
        )?;
        a.scope.stops(agentic).then(|| HaltHit {
            target: HaltTarget::Principal(a.principal.clone()),
            scope: a.scope,
        })
    }
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }
    fn observe(&self, o: HaltObserver) {
        self.observers.lock().unwrap().push(o);
    }
    fn auto_target(&self, source: &Source) -> Option<Principal> {
        let key = source.key_id.clone()?;
        (!self.exempt.lock().unwrap().contains(&key)).then_some(Principal::Key(key))
    }
    fn engage_auto(&self, req: AutoHalt) -> bool {
        self.engaged.lock().unwrap().push(req);
        self.generation.fetch_add(1, Ordering::SeqCst);
        let observers = self.observers.lock().unwrap().clone();
        for o in observers {
            o();
        }
        true
    }
}

#[tokio::test]
async fn the_halt_action_halts_the_clients_agent_traffic() {
    let halts = Arc::new(RecordingHalts::default());
    let reg = halts.clone();
    let h = start(
        "{ tool_calls_per_minute: 1, action: halt, duration: 1h }",
        move |r| r.with_halts(reg),
    )
    .await;
    h.set_json(calls(2));
    let r = h.call(&tools_request(false)).await;
    assert_eq!(r.status(), 403);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "agents_halted", "{e}");
    assert_eq!(e["error"]["message"], shield_config::AGENTS_HALTED_EN);

    eventually("the halt is engaged", || {
        !halts.engaged.lock().unwrap().is_empty()
    })
    .await;
    let a = halts.engaged.lock().unwrap()[0].clone();
    assert_eq!(a.principal, Principal::Key("test-key".into()));
    assert_eq!(a.scope, HaltScope::Agents);
    assert_eq!(a.duration, Some(Duration::from_secs(3600)));
    assert_eq!(a.actor, "autonomy_budget");
    assert!(a.note.contains("1 tool calls per minute"), "{}", a.note);

    // Halted: agent requests are refused, plain chat is served.
    let hits = h.hits();
    assert_eq!(h.call(&tools_request(false)).await.status(), 403);
    assert_eq!(h.hits(), hits);
    h.set_json(text());
    assert_eq!(h.call(&plain_request()).await.status(), 200);

    let evs = h.events("autonomy.tool_calls_per_minute").await;
    assert_eq!(evs.len(), 1, "{evs:?}");
    assert_eq!(
        (evs[0].kind, evs[0].severity),
        (EventKind::ResponseBlocked, Severity::High)
    );
    eventually("the halt is counted", || {
        h.state.tool_budget_stats().halts == 1
    })
    .await;
}

/// A client exempt from automatic action (`never_block_*`) is refused like
/// with `block` and not halted.
#[tokio::test]
async fn the_halt_action_spares_exempt_clients() {
    let halts = Arc::new(RecordingHalts::default());
    halts.exempt.lock().unwrap().push("test-key".into());
    let reg = halts.clone();
    let h = start("{ tool_calls_per_minute: 2, action: halt }", move |r| {
        r.with_halts(reg)
    })
    .await;
    h.set_json(calls(1));
    assert_eq!(h.call(&tools_request(false)).await.status(), 200);
    h.set_json(calls(2));
    let r = h.call(&tools_request(false)).await;
    assert_eq!(r.status(), 429);
    assert!(r.headers().get("retry-after").is_some());
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "tool_call_budget_exceeded", "{e}");
    let evs = h.events("autonomy.tool_calls_per_minute").await;
    assert_eq!(evs.len(), 1, "{evs:?}");
    assert_eq!(evs[0].severity, Severity::Medium, "a refusal, not a halt");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(halts.engaged.lock().unwrap().is_empty(), "not halted");
    assert_eq!(h.state.tool_budget_stats().halts, 0);
}

/// `halt.budget.scope: all`: the halt the budget engages covers every
/// request of the client.
#[tokio::test]
async fn the_halt_action_takes_the_configured_scope() {
    let halts = Arc::new(RecordingHalts::default());
    let reg = halts.clone();
    let h = start(
        "{ tool_calls_per_minute: 1, action: halt, scope: all }",
        move |r| r.with_halts(reg),
    )
    .await;
    h.set_json(calls(2));
    let r = h.call(&tools_request(false)).await;
    assert_eq!(r.status(), 403);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "service_halted", "{e}");
    eventually("the halt is engaged", || {
        !halts.engaged.lock().unwrap().is_empty()
    })
    .await;
    let a = halts.engaged.lock().unwrap()[0].clone();
    assert_eq!(a.scope, HaltScope::All);
    assert_eq!(a.duration, Some(Duration::from_secs(86_400)), "a day");
    h.set_json(text());
    let r = h.call(&plain_request()).await;
    assert_eq!(r.status(), 403, "plain chat is halted too");
    assert_eq!(
        h.call_as(OTHER_KEY, &plain_request()).await.status(),
        200,
        "other clients are served"
    );
}

#[tokio::test]
async fn counts_are_shared_with_cluster_peers() {
    let h = start("{ tool_calls_per_minute: 5 }", |r| r).await;
    h.state
        .share_enable(&shield_config::ClusterShareConfig::default(), 1);
    h.set_json(calls(1));
    assert_eq!(h.call(&tools_request(false)).await.status(), 200);
    let usage = h.state.share_drain();
    let mine = usage
        .rates
        .iter()
        .find(|r| r.limiter == Limiter::ToolCallsMinute)
        .expect("the call is handed to the peers");
    assert_eq!(mine.n, 1);
    assert_eq!(mine.key, ["key:test-key"]);

    // A peer served four more calls of the same client: no room is left
    // here.
    let cell = Duration::from_secs(12);
    let peer = SharedUsage {
        rates: vec![SharedRate {
            limiter: Limiter::ToolCallsMinute,
            key: vec!["key:test-key".into()],
            n: 4,
            v: Instant::now() + 4 * cell,
            cell,
        }],
        ..Default::default()
    };
    assert_eq!(h.state.share_apply(&peer).applied, 1);
    assert_eq!(h.call(&tools_request(false)).await.status(), 429);
    assert_eq!(
        h.call_as(OTHER_KEY, &tools_request(false)).await.status(),
        200
    );
}

// ------------------------------------------------------------ Responses API

const BUILTIN_TOOLS: &str = "  responses_api:\n    allow_builtin_tools: [shell]\n";

fn responses_request() -> Value {
    json!({"model": "m", "input": "run the tests", "tools": [{"type": "shell"},
        {"type": "function", "name": "lookup",
         "parameters": {"type": "object", "properties": {"q": {"type": "string"}}}}]})
}

fn function_call(i: usize) -> Value {
    json!({"type": "function_call", "id": format!("fc_{i}"), "call_id": format!("call_f{i}"),
        "name": "lookup", "arguments": "{\"q\":\"docs\"}", "status": "completed"})
}

fn shell_call(i: usize, cmd: &str) -> Value {
    json!({"type": "shell_call", "id": format!("sh_{i}"), "call_id": format!("call_s{i}"),
        "status": "completed", "action": {"commands": [cmd], "timeout_ms": 10000}})
}

#[tokio::test]
async fn responses_function_and_builtin_calls_count() {
    let h = responses_common::start(
        BUILTIN_TOOLS,
        |y| y + "halt:\n  budget: { tool_calls_per_minute: 2 }\n",
        |r| r,
    )
    .await;
    // A function call and a built-in call fit.
    h.up.set_output(json!([function_call(0), shell_call(1, "cargo build")]));
    let (status, v) = h.create(responses_request()).await;
    assert_eq!(
        (status, v["status"].as_str()),
        (200, Some("completed")),
        "{v}"
    );
    // Used up: the next agent request waits.
    let (status, v) = h.create(responses_request()).await;
    assert_eq!(status, 429, "{v}");
    assert_eq!(v["error"]["code"], "tool_call_budget_exceeded", "{v}");

    // Streamed (another client): the call over the cap ends the stream
    // with the budget's error (three calls: more than it allows at once).
    h.up.set_output(json!([
        function_call(0),
        shell_call(1, "cargo build"),
        shell_call(2, "cargo test --release")
    ]));
    let (status, ev, raw) = h.stream(OTHER_KEY, responses_request()).await;
    assert_eq!(status, 200);
    assert!(
        ev.iter()
            .any(|e| e["type"] == "error" && e["code"] == "too_many_tool_calls"),
        "{raw}"
    );
    assert_eq!(
        responses_common::last(&ev)["type"],
        "response.failed",
        "{raw}"
    );
    assert!(!raw.contains("cargo test --release"), "{raw}");
}

/// Built-in calls alone, counted where the Responses stream is
/// translated: the one that does not fit ends the stream with the
/// budget's error, not as a failure of the model server.
#[tokio::test]
async fn a_responses_stream_ends_at_the_builtin_call_that_does_not_fit() {
    let h = responses_common::start(
        BUILTIN_TOOLS,
        |y| y + "halt:\n  budget: { tool_calls_per_minute: 2 }\n",
        |r| r,
    )
    .await;
    h.up.set_output(json!([
        shell_call(0, "cargo build"),
        shell_call(1, "cargo clippy"),
        shell_call(2, "cargo test --release")
    ]));
    let (status, ev, raw) = h.stream(CLIENT_KEY, responses_request()).await;
    assert_eq!(status, 200);
    let error = ev
        .iter()
        .find(|e| e["type"] == "error")
        .unwrap_or_else(|| panic!("an error event: {raw}"));
    assert_eq!(error["code"], "too_many_tool_calls", "{raw}");
    assert_eq!(
        responses_common::last(&ev)["type"],
        "response.failed",
        "{raw}"
    );
    assert!(!raw.contains("cargo test --release"), "{raw}");
    // Within the budget, a stream of built-in calls completes.
    h.up.set_output(json!([
        shell_call(0, "cargo build"),
        shell_call(1, "cargo clippy")
    ]));
    let (_, ev, raw) = h.stream(OTHER_KEY, responses_request()).await;
    assert_eq!(
        responses_common::last(&ev)["type"],
        "response.completed",
        "{raw}"
    );
}

// ------------------------------------------------------------ Ollama native

/// A non-streamed `/api/chat` answer with `n` tool calls.
fn native_calls(n: usize) -> Value {
    let calls: Vec<Value> = (0..n)
        .map(|_| json!({"function": {"name": "get_weather", "arguments": {"city": "Seoul"}}}))
        .collect();
    json!({"model": "m", "created_at": "2025-01-01T00:00:00Z", "done": true,
        "done_reason": "stop", "prompt_eval_count": 5, "eval_count": 5,
        "message": {"role": "assistant", "content": "", "tool_calls": calls}})
}

impl Harness {
    async fn native_as(&self, key: &str) -> reqwest::Response {
        self.client
            .post(format!("{}/api/chat", self.url))
            .bearer_auth(key)
            .json(&tools_request(false))
            .send()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_native_ollama_answer_over_the_budget_is_refused() {
    let h = start_as("ollama", "{ tool_calls_per_minute: 3 }", |r| r).await;
    h.set_json(native_calls(2));
    assert_eq!(h.native_as(CLIENT_KEY).await.status(), 200);

    let r = h.native_as(CLIENT_KEY).await;
    assert_eq!(r.status(), 429);
    let retry: u64 = r.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    let e: Value = r.json().await.unwrap();
    assert_eq!(
        e["code"], "tool_call_budget_exceeded",
        "Ollama's shape: {e}"
    );
    assert!(
        !e.to_string().contains("get_weather"),
        "no call reaches the client"
    );

    // One more call fits; then agent requests wait, and the count is the
    // client's on every API.
    h.set_json(native_calls(1));
    assert_eq!(h.native_as(CLIENT_KEY).await.status(), 200);
    let hits = h.hits();
    assert_eq!(h.native_as(CLIENT_KEY).await.status(), 429);
    assert_eq!(h.call(&tools_request(false)).await.status(), 429);
    assert_eq!(h.hits(), hits, "not forwarded");
    assert_eq!(h.native_as(OTHER_KEY).await.status(), 200);
    let st = h.state.tool_budget_stats();
    // Calls include the two of the refused answer; one answer and two requests refused.
    assert_eq!((st.calls, st.refused), (6, 3), "{st:?}");
}

#[tokio::test]
async fn a_native_ollama_answer_halts_with_the_halt_action() {
    let halts = Arc::new(RecordingHalts::default());
    let reg = halts.clone();
    let h = start_as(
        "ollama",
        "{ tool_calls_per_minute: 1, action: halt, duration: 1h }",
        move |r| r.with_halts(reg),
    )
    .await;
    h.set_json(native_calls(2));
    let r = h.native_as(CLIENT_KEY).await;
    assert_eq!(r.status(), 403);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["code"], "agents_halted", "{e}");
    eventually("the halt is engaged", || {
        !halts.engaged.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(h.native_as(CLIENT_KEY).await.status(), 403);
}
