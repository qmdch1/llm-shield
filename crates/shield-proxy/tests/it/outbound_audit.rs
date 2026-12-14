//! Outbound audit: upstream-controlled text that must not reach the client
//! without the response inspectors, and Responses API state that must stay
//! bound to the principal that created it.

use crate::common;
use crate::responses_common;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use common::{NeedleFactory, CLIENT_KEY};
use responses_common::{last, start, OTHER_KEY};
use serde_json::{json, Value};
use shield_core::{EventKind, Registry};

const CANARY: &str = "CANARY-7f3a9";

fn needle(needle: &'static str) -> impl FnOnce(Registry) -> Registry {
    move |r: Registry| {
        r.with_response_inspector(Arc::new(NeedleFactory {
            needle,
            redact: None,
        }))
    }
}

// ---------------------------------------------------------------- namespaces

fn namespace_request() -> Value {
    json!({"model":"m","input":"hi","tools":[
        {"type":"namespace","name":"agents","description":"d","tools":[
            {"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}}]}]})
}

fn namespaced_call(namespace: &str) -> Value {
    json!([{"type":"function_call","id":"fc_1","call_id":"call_1","name":"lookup",
            "namespace": namespace, "arguments":"{}","status":"completed"}])
}

/// The `namespace` of a function call is model output the client gets
/// whole: it is inspected like the tool name, on both paths.
#[tokio::test]
async fn responses_call_namespace_is_inspected() {
    let h = start("", |y| y, needle(CANARY)).await;
    h.up.set_output(namespaced_call(CANARY));

    let (status, v) = h.create(namespace_request()).await;
    assert_eq!(status, 200, "{v}");
    assert!(!v.to_string().contains(CANARY), "non-stream: {v}");
    assert_eq!(v["status"], "incomplete", "{v}");
    assert_eq!(v["incomplete_details"]["reason"], "content_filter", "{v}");
    assert!(v["output"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["type"] != "function_call"));
    let evs = h
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert!(!evs.is_empty(), "a blocked response event");

    let (status, events, raw) = h.stream(CLIENT_KEY, namespace_request()).await;
    assert_eq!(status, 200);
    assert!(!raw.contains(CANARY), "stream: {raw}");
    let end = last(&events);
    assert_eq!(end["type"], "response.incomplete", "{raw}");
    assert_eq!(
        end["response"]["incomplete_details"]["reason"], "content_filter",
        "{raw}"
    );
}

/// A namespace that passes the inspectors reaches the client unchanged.
#[tokio::test]
async fn responses_clean_call_namespace_passes() {
    let h = start("", |y| y, needle(CANARY)).await;
    h.up.set_output(namespaced_call("agents"));

    let (status, v) = h.create(namespace_request()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "completed", "{v}");
    assert_eq!(v["output"][0]["type"], "function_call", "{v}");
    assert_eq!(v["output"][0]["namespace"], "agents", "{v}");
    assert_eq!(v["output"][0]["name"], "lookup", "{v}");

    let (status, events, raw) = h.stream(CLIENT_KEY, namespace_request()).await;
    assert_eq!(status, 200);
    assert_eq!(last(&events)["type"], "response.completed", "{raw}");
    let done: Vec<&Value> = events
        .iter()
        .filter(|e| e["type"] == "response.output_item.done")
        .collect();
    assert_eq!(done.len(), 1, "{raw}");
    assert_eq!(done[0]["item"]["namespace"], "agents", "{raw}");
}

// ---------------------------------------------------------------- error codes

/// Stores a failed upstream response with `code` under the binding of a
/// fresh response and retrieves it.
async fn retrieve_failed(h: &responses_common::H, code: &str) -> Value {
    let (status, v) = h.create(json!({"model":"m","input":"hi"})).await;
    assert_eq!(status, 200, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    let up = format!("resp_up{}", h.up.counter.load(Ordering::SeqCst) - 1);
    {
        let mut st = h.up.stored.lock().unwrap();
        let r = st.get_mut(&up).unwrap();
        r["status"] = json!("failed");
        r["error"] = json!({"code": code, "message": "failed"});
    }
    let (status, v) = h
        .call(
            CLIENT_KEY,
            reqwest::Method::GET,
            &format!("/v1/responses/{id}"),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    v
}

/// The `error.code` of a failed response is upstream text: it passes only
/// when the response inspectors find nothing in it.
#[tokio::test]
async fn responses_error_code_is_inspected() {
    let h = start("", |y| y, needle("canary_7f3a9")).await;
    let v = retrieve_failed(&h, "canary_7f3a9").await;
    assert!(!v.to_string().contains("canary_7f3a9"), "{v}");
    assert_eq!(v["status"], "failed", "{v}");
    assert_eq!(v["error"]["code"], "server_error", "{v}");

    // A plain code is passed on.
    let v = retrieve_failed(&h, "rate_limit_exceeded").await;
    assert_eq!(v["error"]["code"], "rate_limit_exceeded", "{v}");
}

// ---------------------------------------------------------------- built-in items

const BUILTIN: &str = "  responses_api:\n    allow_builtin_tools: [web_search]\n";

fn search_call(n: Value) -> Value {
    json!([{"type":"web_search_call","id":"ws_1","status":"completed",
            "action":{"type":"search","query":"weather","n": n}}])
}

/// Numbers inside a passed built-in tool item reach the client as they
/// are, so they are inspected with its strings.
#[tokio::test]
async fn responses_builtin_item_numbers_are_inspected() {
    const CARD: &str = "4111111111111111";
    let h = start(BUILTIN, |y| y, needle(CARD)).await;
    let body = json!({"model":"m","input":"hi","tools":[{"type":"web_search"}]});
    h.up.set_output(search_call(json!(4_111_111_111_111_111u64)));

    let (status, v) = h.create(body.clone()).await;
    assert_eq!(status, 200, "{v}");
    assert!(!v.to_string().contains(CARD), "non-stream: {v}");

    let (status, _, raw) = h.stream(CLIENT_KEY, body.clone()).await;
    assert_eq!(status, 200);
    assert!(!raw.contains(CARD), "stream: {raw}");

    // An item with harmless numbers still passes.
    h.up.set_output(search_call(json!(3)));
    let (status, v) = h.create(body).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["output"][0]["type"], "web_search_call", "{v}");
    assert_eq!(v["output"][0]["action"]["n"], 3, "{v}");
}

// ---------------------------------------------------------------- bindings

fn answer(text: &str) -> Value {
    json!([{"type":"message","id":"m","role":"assistant","status":"completed",
            "content":[{"type":"output_text","text":text}]}])
}

async fn get(h: &responses_common::H, key: &str, id: &str) -> (u16, Value) {
    h.call(key, reqwest::Method::GET, &format!("/v1/responses/{id}"))
        .await
}

/// A model server that reuses a response id (ids that restart, a fixed
/// id) must not let one principal reach another's stored response: both
/// bindings of a reused id are forgotten.
#[tokio::test]
async fn responses_reused_upstream_id_is_never_shared() {
    let h = start("", |y| y, |r| r).await;
    h.up.set_output(answer("A private answer"));
    let (status, a) = h.create(json!({"model":"m","input":"A asks"})).await;
    assert_eq!(status, 200, "{a}");
    let a_id = a["id"].as_str().unwrap().to_string();

    // The model server hands out its first id again, to another key.
    h.up.counter.store(0, Ordering::SeqCst);
    h.up.set_output(answer("B private answer"));
    let (status, b) = h
        .create_as(OTHER_KEY, json!({"model":"m","input":"B asks"}))
        .await;
    assert_eq!(status, 200, "{b}");
    let b_id = b["id"].as_str().unwrap().to_string();

    let (status, v) = get(&h, CLIENT_KEY, &a_id).await;
    assert_eq!(status, 404, "A must not read B's response: {v}");
    assert!(!v.to_string().contains("B private"), "{v}");
    let (status, v) = get(&h, OTHER_KEY, &b_id).await;
    assert_eq!(status, 404, "{v}");
    let (status, v) = h
        .create_as(
            OTHER_KEY,
            json!({"model":"m","input":"more","previous_response_id": b_id}),
        )
        .await;
    assert_eq!(status, 404, "{v}");
}

/// Reuse within one principal keeps the newer binding; distinct ids are
/// unaffected.
#[tokio::test]
async fn responses_upstream_ids_of_one_principal() {
    let h = start("", |y| y, |r| r).await;
    h.up.set_output(answer("first"));
    let (_, first) = h.create(json!({"model":"m","input":"one"})).await;
    h.up.counter.store(0, Ordering::SeqCst);
    h.up.set_output(answer("second"));
    let (_, second) = h.create(json!({"model":"m","input":"two"})).await;
    let (status, _) = get(&h, CLIENT_KEY, first["id"].as_str().unwrap()).await;
    assert_eq!(status, 404);
    let (status, v) = get(&h, CLIENT_KEY, second["id"].as_str().unwrap()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["output"][0]["content"][0]["text"], "second", "{v}");

    // Fresh ids for two principals: each reads its own.
    h.up.set_output(answer("mine"));
    let (_, a) = h.create(json!({"model":"m","input":"a"})).await;
    let (_, b) = h
        .create_as(OTHER_KEY, json!({"model":"m","input":"b"}))
        .await;
    assert_eq!(get(&h, CLIENT_KEY, a["id"].as_str().unwrap()).await.0, 200);
    assert_eq!(get(&h, OTHER_KEY, b["id"].as_str().unwrap()).await.0, 200);
    assert_eq!(get(&h, OTHER_KEY, a["id"].as_str().unwrap()).await.0, 404);
}

// ---------------------------------------------------------------- chat harness

use std::sync::Mutex;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use shield_config::Config;
use shield_core::MemorySink;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// The next answer of the scripted upstream: content type and body.
#[derive(Default)]
struct Raw {
    reply: Mutex<(String, Vec<u8>)>,
}

async fn raw_reply(State(r): State<Arc<Raw>>) -> Response {
    let (ct, body) = r.reply.lock().unwrap().clone();
    ([("content-type", ct)], body).into_response()
}

/// A shield in front of a scripted chat / Ollama upstream.
struct Chat {
    url: String,
    sink: MemorySink,
    raw: Arc<Raw>,
    client: reqwest::Client,
    _tx: oneshot::Sender<()>,
}

async fn chat_shield(tweak: impl FnOnce(String) -> String, reg: Registry) -> Chat {
    let raw = Arc::new(Raw::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(raw_reply))
        .route("/api/chat", post(raw_reply))
        .route("/api/generate", post(raw_reply))
        .with_state(raw.clone());
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });
    let yaml = tweak(common::base_yaml(up_addr));
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("config"));
    let sink = MemorySink::new();
    let state = shield_proxy::AppState::new(config, reg.with_sink(Arc::new(sink.clone()))).unwrap();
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
    Chat {
        url: format!("http://{addr}"),
        sink,
        raw,
        client: shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap(),
        _tx: tx,
    }
}

impl Chat {
    fn script(&self, content_type: &str, body: impl Into<Vec<u8>>) {
        *self.raw.reply.lock().unwrap() = (content_type.to_string(), body.into());
    }

    fn sse(&self, chunks: &[Value]) {
        let mut body: String = chunks.iter().map(|c| format!("data: {c}\n\n")).collect();
        body.push_str("data: [DONE]\n\n");
        self.script("text/event-stream", body);
    }

    async fn post(&self, path: &str, body: Value) -> (u16, String) {
        let r = self
            .client
            .post(format!("{}{path}", self.url))
            .bearer_auth(CLIENT_KEY)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.text().await.unwrap_or_default())
    }

    async fn rules(&self) -> Vec<String> {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        self.sink
            .events()
            .iter()
            .flat_map(|e| e.findings.iter().map(|f| f.rule_id.clone()))
            .collect()
    }
}

fn choice_chunk(index: u64, delta: Value, finish: Value) -> Value {
    json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m",
           "choices":[{"index":index,"delta":delta,"finish_reason":finish}]})
}

fn stream_request() -> Value {
    json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true})
}

/// Distinct choice indices and the last finish reason of a chat stream.
fn stream_shape(text: &str) -> (std::collections::BTreeSet<u64>, Option<String>) {
    let (chunks, _) = common::parse_sse(text);
    let mut seen = std::collections::BTreeSet::new();
    let mut finish = None;
    for c in &chunks {
        for ch in c["choices"].as_array().into_iter().flatten() {
            if let Some(i) = ch["index"].as_u64() {
                seen.insert(i);
            }
            if let Some(f) = ch["finish_reason"].as_str() {
                finish = Some(f.to_string());
            }
        }
    }
    (seen, finish)
}

// ---------------------------------------------------------------- stream state bounds

/// Every choice of a stream has its own inspection state, so the number of
/// choices an upstream may open in one response is bounded: a stream that
/// opens more ends with `content_filter` instead of growing without limit.
#[tokio::test]
async fn stream_choice_count_is_bounded() {
    let c = chat_shield(|y| y, needle(CANARY)(Registry::new())).await;
    let chunks: Vec<Value> = (0..3000)
        .map(|i| choice_chunk(i, json!({"content":"x"}), Value::Null))
        .collect();
    c.sse(&chunks);
    let (status, text) = c.post("/v1/chat/completions", stream_request()).await;
    assert_eq!(status, 200);
    let (seen, finish) = stream_shape(&text);
    assert!(seen.len() <= 1025, "{} choices forwarded", seen.len());
    assert_eq!(finish.as_deref(), Some("content_filter"));
    assert!(c
        .rules()
        .await
        .iter()
        .any(|r| r == "response_too_many_choices"));
}

/// The same bound for the tool calls of one choice, also when the tool
/// guard (whose call limit would end such a stream first) is off.
#[tokio::test]
async fn stream_tool_call_count_is_bounded() {
    let c = chat_shield(
        |y| format!("{y}tool_guard:\n  enabled: false\n"),
        needle(CANARY)(Registry::new()),
    )
    .await;
    let chunks: Vec<Value> = (0..3000)
        .map(|i| {
            choice_chunk(
                0,
                json!({"tool_calls":[{"index":i,"id":format!("call_{i}"),"type":"function",
                    "function":{"name":"f","arguments":"{}"}}]}),
                Value::Null,
            )
        })
        .collect();
    c.sse(&chunks);
    let (status, text) = c.post("/v1/chat/completions", stream_request()).await;
    assert_eq!(status, 200);
    let (chunks, _) = common::parse_sse(&text);
    let calls: std::collections::BTreeSet<u64> = chunks
        .iter()
        .flat_map(|c| {
            c["choices"][0]["delta"]["tool_calls"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|t| t["index"].as_u64())
        .collect();
    assert!(calls.len() <= 1024, "{} tool calls forwarded", calls.len());
    let (_, finish) = stream_shape(&text);
    assert_eq!(finish.as_deref(), Some("content_filter"));
    assert!(c
        .rules()
        .await
        .iter()
        .any(|r| r == "response_too_many_tool_calls"));
}

/// Several choices and many tool calls within the bounds pass unchanged.
#[tokio::test]
async fn stream_choices_and_tool_calls_within_bounds_pass() {
    let c = chat_shield(|y| y, needle(CANARY)(Registry::new())).await;
    let mut chunks: Vec<Value> = (0..8)
        .map(|i| choice_chunk(i, json!({"content":"hello"}), Value::Null))
        .collect();
    chunks.extend((0..64).map(|i| {
        choice_chunk(
            8,
            json!({"tool_calls":[{"index":i,"id":format!("call_{i}"),"type":"function",
                "function":{"name":"f","arguments":"{}"}}]}),
            Value::Null,
        )
    }));
    chunks.extend((0..9).map(|i| choice_chunk(i, json!({}), json!("stop"))));
    c.sse(&chunks);
    let (status, text) = c.post("/v1/chat/completions", stream_request()).await;
    assert_eq!(status, 200);
    let (seen, finish) = stream_shape(&text);
    assert_eq!(seen.len(), 9, "{text}");
    assert_eq!(finish.as_deref(), Some("stop"), "{text}");
    assert!(text.ends_with("data: [DONE]\n\n"), "{text}");
}

/// A non-streamed message is bounded the same way (each tool call holds an
/// inspector chain until the message is inspected).
#[tokio::test]
async fn json_tool_call_count_is_bounded() {
    let c = chat_shield(
        |y| format!("{y}tool_guard:\n  enabled: false\n"),
        needle(CANARY)(Registry::new()),
    )
    .await;
    let calls = |n: u64| -> Vec<Value> {
        (0..n)
            .map(|i| {
                json!({"id":format!("call_{i}"),"type":"function",
                "function":{"name":"f","arguments":"{}"}})
            })
            .collect()
    };
    let body = |n: u64| {
        json!({"id":"c","object":"chat.completion","created":1,"model":"m",
               "choices":[{"index":0,"finish_reason":"tool_calls",
                 "message":{"role":"assistant","content":null,"tool_calls":calls(n)}}]})
        .to_string()
    };
    let request = json!({"model":"m","messages":[{"role":"user","content":"hi"}]});

    c.script("application/json", body(3000));
    let (status, text) = c.post("/v1/chat/completions", request.clone()).await;
    assert_eq!(status, 200, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["choices"][0]["finish_reason"], "content_filter",
        "{text:.300}"
    );
    assert!(v["choices"][0]["message"].get("tool_calls").is_none());

    c.script("application/json", body(64));
    let (status, text) = c.post("/v1/chat/completions", request).await;
    assert_eq!(status, 200, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["choices"][0]["finish_reason"], "tool_calls",
        "{text:.300}"
    );
    assert_eq!(
        v["choices"][0]["message"]["tool_calls"]
            .as_array()
            .unwrap()
            .len(),
        64
    );
}

// ---------------------------------------------------------------- events

/// The response event of a long stream with many findings keeps a bounded
/// list (the first finding of every rule and the earliest others), so
/// neither the stream's memory nor the stored event grows with the
/// answer's length; the event says how many were left out.
#[tokio::test]
async fn response_event_findings_are_bounded() {
    let reg = Registry::new().with_response_inspector(Arc::new(NeedleFactory {
        needle: CANARY,
        redact: Some("sk-live-123"),
    }));
    let c = chat_shield(|y| y, reg).await;
    let mut chunks: Vec<Value> = (0..4000)
        .map(|i| {
            choice_chunk(
                0,
                json!({"content": format!("{i} sk-live-123 ")}),
                Value::Null,
            )
        })
        .collect();
    chunks.push(choice_chunk(0, json!({}), json!("stop")));
    c.sse(&chunks);
    let (status, text) = c.post("/v1/chat/completions", stream_request()).await;
    assert_eq!(status, 200);
    assert!(!text.contains("sk-live-123"));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let evs: Vec<_> = c
        .sink
        .events()
        .into_iter()
        .filter(|e| e.kind == EventKind::ResponseRedacted)
        .collect();
    assert_eq!(evs.len(), 1, "{evs:?}");
    let n = evs[0].findings.len();
    assert!((1..=64).contains(&n), "{n} findings in one event");
    assert!(evs[0].findings.iter().all(|f| f.rule_id == "redact_word"));
    assert!(
        evs[0]
            .reason_text
            .as_deref()
            .is_some_and(|r| r.contains("not listed")),
        "{:?}",
        evs[0].reason_text
    );
}

// ---------------------------------------------------------------- upstream tokens

/// Short upstream tokens a client gets as they are (the request fields of
/// a retrieved response, ids, statuses and call ids of an input listing)
/// pass only when the response inspectors find nothing in them.
#[tokio::test]
async fn responses_upstream_tokens_are_inspected() {
    let h = start("", |y| y, needle(CANARY)).await;
    let (status, v) = h.create(json!({"model":"m","input":"hi"})).await;
    assert_eq!(status, 200, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    let items = |marker: &str| {
        json!([
            {"type":"message","id":marker,"status":marker,"role":"user",
             "content":[{"type":"input_text","text":"hello"},
                        {"type":"input_image","detail":marker}]},
            {"type":"function_call_output","call_id":marker,"output":"ok"}])
    };
    let set = |marker: &str| {
        let mut st = h.up.stored.lock().unwrap();
        let r = st.get_mut("resp_up0").unwrap();
        r["truncation"] = json!(marker);
        r["tool_choice"] = json!(marker);
        r["reasoning"] = json!({"effort": marker, "summary": marker});
        r["text"] = json!({"format": {"type": marker}});
        h.up.inputs
            .lock()
            .unwrap()
            .insert("resp_up0".into(), items(marker));
    };

    set(CANARY);
    let (status, v) = h
        .call(
            CLIENT_KEY,
            reqwest::Method::GET,
            &format!("/v1/responses/{id}"),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert!(!v.to_string().contains(CANARY), "{v}");
    assert_eq!(v["truncation"], "disabled", "{v}");
    assert_eq!(v["tool_choice"], "auto", "{v}");
    let (status, v) = h
        .call(
            CLIENT_KEY,
            reqwest::Method::GET,
            &format!("/v1/responses/{id}/input_items"),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert!(!v.to_string().contains(CANARY), "{v}");
    assert_eq!(v["data"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["data"][0]["content"][0]["text"], "hello", "{v}");

    // Ordinary values pass unchanged.
    set("auto");
    let (_, v) = h
        .call(
            CLIENT_KEY,
            reqwest::Method::GET,
            &format!("/v1/responses/{id}"),
        )
        .await;
    assert_eq!(v["truncation"], "auto", "{v}");
    assert_eq!(v["reasoning"]["effort"], "auto", "{v}");
    let (_, v) = h
        .call(
            CLIENT_KEY,
            reqwest::Method::GET,
            &format!("/v1/responses/{id}/input_items"),
        )
        .await;
    assert_eq!(v["data"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(v["data"][0]["id"], "auto", "{v}");
    assert_eq!(v["data"][0]["status"], "auto", "{v}");
    assert_eq!(v["data"][1]["call_id"], "auto", "{v}");
    assert_eq!(v["first_id"], "msg_in0", "{v}");
}

// ---------------------------------------------------------------- retained output

/// A Responses API stream keeps the text of its items for their `done`
/// events and the final response object, so what it holds is bounded like
/// a buffered answer (`upstream.max_response_mb`): a longer stream ends
/// with `response.failed` instead of growing without limit.
#[tokio::test]
async fn responses_stream_retained_output_is_bounded() {
    let h = start(
        "",
        |y| y.replace("upstream:\n", "upstream:\n  max_response_mb: 1\n"),
        needle(CANARY),
    )
    .await;
    let events = |pieces: usize| -> Vec<Value> {
        let mut v = vec![
            json!({"type":"response.created","response":{"id":"resp_up9","status":"in_progress","output":[]}}),
            json!({"type":"response.output_item.added","output_index":0,
                   "item":{"type":"message","id":"m","role":"assistant","status":"in_progress","content":[]}}),
        ];
        let piece = "abcdefghij".repeat(100);
        v.extend((0..pieces).map(|_| {
            json!({"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":piece})
        }));
        v.push(json!({"type":"response.output_item.done","output_index":0,
            "item":{"type":"message","id":"m","role":"assistant","status":"completed","content":[]}}));
        v.push(json!({"type":"response.completed","response":{"id":"resp_up9","status":"completed","output":[]}}));
        v
    };
    let body = json!({"model":"m","input":"hi"});

    h.up.set_events(events(3000));
    let (status, ev, _) = h.stream(CLIENT_KEY, body.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(last(&ev)["type"], "response.failed");

    // Within the bound: complete.
    h.up.set_events(events(300));
    let (status, ev, _) = h.stream(CLIENT_KEY, body).await;
    assert_eq!(status, 200);
    assert_eq!(last(&ev)["type"], "response.completed");
}

/// The native Ollama stream keeps its tool calls until the final line:
/// bounded the same way.
#[tokio::test]
async fn ollama_stream_retained_calls_are_bounded() {
    let c = chat_shield(
        |y| {
            format!(
                "{}tool_guard:\n  enabled: false\n",
                y.replace(
                    "upstream:\n",
                    "upstream:\n  flavor: ollama\n  max_response_mb: 1\n"
                )
            )
        },
        needle(CANARY)(Registry::new()),
    )
    .await;
    let lines = |calls: usize| -> String {
        let big = "abcdefghij".repeat(10_000);
        let mut out = String::new();
        for _ in 0..calls {
            let l = json!({"model":"m","created_at":"2025-01-01T00:00:00Z",
                "message":{"role":"assistant","content":"",
                  "tool_calls":[{"function":{"name":"f","arguments":{"x": big}}}]},
                "done":false});
            out.push_str(&format!("{l}\n"));
        }
        out.push_str(
            "{\"model\":\"m\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"done_reason\":\"stop\"}\n",
        );
        out
    };
    let request = json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true});

    c.script("application/x-ndjson", lines(30));
    let (status, text) = c.post("/api/chat", request.clone()).await;
    assert_eq!(status, 200);
    let last: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    assert!(
        last.get("error").is_some(),
        "{:.300}",
        text.lines().last().unwrap()
    );
    assert!(text.len() < 1024 * 1024, "{} bytes", text.len());

    c.script("application/x-ndjson", lines(3));
    let (status, text) = c.post("/api/chat", request).await;
    assert_eq!(status, 200);
    let last: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    assert_eq!(last["done"], true, "{:.300}", text.lines().last().unwrap());
}
