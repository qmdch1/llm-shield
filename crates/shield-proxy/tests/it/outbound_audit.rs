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
