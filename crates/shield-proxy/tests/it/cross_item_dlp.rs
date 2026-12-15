//! Responses API: the response DLP judges the output across item
//! boundaries, the strings of allowlisted built-in tool items included, so
//! a value whose parts are in a message and in a built-in item (in either
//! order, or in two built-in items) is never forwarded whole.

use crate::common;
use crate::responses_common;

use std::sync::Arc;

use common::{NeedleFactory, CLIENT_KEY};
use responses_common::{last, start, types};
use serde_json::{json, Value};
use shield_core::Registry;

const BUILTIN: &str = "  responses_api:\n    allow_builtin_tools: [web_search, code_interpreter]\n";

fn dlp(r: Registry) -> Registry {
    r.with_response_inspector(Arc::new(NeedleFactory {
        needle: "CANARY-7f3a9",
        redact: Some("sk-live-123"),
    }))
}

fn body() -> Value {
    json!({"model":"m","input":"hi","tools":[{"type":"web_search"}]})
}

fn msg(text: &str) -> Value {
    json!({"type":"message","id":"m","role":"assistant","status":"completed",
           "content":[{"type":"output_text","text":text,"annotations":[]}]})
}

fn search(query: &str) -> Value {
    json!({"type":"web_search_call","id":"ws","status":"completed",
           "action":{"type":"search","query":query}})
}

/// Neither the non-streamed nor the streamed answer carries both parts.
async fn assert_never_whole(h: &responses_common::H, output: Value, a: &str, b: &str) {
    h.up.set_output(output.clone());
    let (status, v) = h.create(body()).await;
    assert_eq!(status, 200, "{v}");
    let s = v.to_string();
    assert!(
        !(s.contains(a) && s.contains(b)),
        "non-stream {output}: {v}"
    );
    for chunk in [5usize, 1 << 20] {
        *h.up.chunk.lock().unwrap() = chunk;
        let (status, events, raw) = h.stream(CLIENT_KEY, body()).await;
        assert_eq!(status, 200);
        assert!(
            !(raw.contains(a) && raw.contains(b)),
            "stream {output}: {raw}"
        );
        let t = types(&events);
        let end = t.last().unwrap();
        assert!(
            end == "response.incomplete" || end == "response.completed",
            "{t:?}"
        );
    }
}

/// A canary (block action) split between a message and a built-in item,
/// in either order and across two built-in items, blocks the response.
#[tokio::test]
async fn canary_split_across_builtin_item_is_blocked() {
    let h = start(BUILTIN, |y| y, dlp).await;
    // Message, then built-in item.
    assert_never_whole(
        &h,
        json!([msg("leak CANARY-7f"), search("3a9 weather")]),
        "CANARY-7f",
        "3a9 weather",
    )
    .await;
    // Built-in item, then message.
    assert_never_whole(
        &h,
        json!([search("find CANARY-7"), msg("f3a9 now")]),
        "find CANARY-7",
        "f3a9 now",
    )
    .await;
    // Two built-in items.
    assert_never_whole(
        &h,
        json!([search("CANARY-7f"), search("3a9 docs")]),
        "CANARY-7f",
        "3a9 docs",
    )
    .await;

    // Non-streamed: the whole answer is the blocked notice.
    h.up.set_output(json!([msg("leak CANARY-7f"), search("3a9 weather")]));
    let (_, v) = h.create(body()).await;
    assert_eq!(v["status"], "incomplete", "{v}");
    assert_eq!(v["incomplete_details"]["reason"], "content_filter");
    let evs = h
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.rule_id == "response_cross_field_leak")
        })
        .await;
    assert!(!evs.is_empty());
}

/// A value the DLP would mask (redact action) cannot be masked inside a
/// built-in item: the item is withheld, the message is forwarded.
#[tokio::test]
async fn masked_value_split_across_builtin_item_withholds_the_item() {
    let h = start(BUILTIN, |y| y, dlp).await;
    assert_never_whole(
        &h,
        json!([msg("token sk-live-"), search("123 docs")]),
        "sk-live-",
        "123 docs",
    )
    .await;
    assert_never_whole(
        &h,
        json!([search("token sk-live-"), msg("123 docs")]),
        "token sk-live-",
        "123 docs",
    )
    .await;

    h.up.set_output(json!([msg("token sk-live-"), search("123 docs")]));
    let (status, v) = h.create(body()).await;
    assert_eq!(status, 200, "{v}");
    let out = v["output"].as_array().unwrap();
    assert_eq!(out.len(), 1, "{v}");
    assert_eq!(out[0]["content"][0]["text"], "token sk-live-");
    let evs = h
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.rule_id == "responses_item_withheld")
        })
        .await;
    assert!(!evs.is_empty());
}

/// Ordinary conversations with allowlisted web search and code
/// interpreter items pass unchanged, in order, on both paths.
#[tokio::test]
async fn ordinary_builtin_conversations_pass_unchanged() {
    let h = start(BUILTIN, |y| y, dlp).await;
    let code = json!({"type":"code_interpreter_call","id":"ci","status":"completed",
        "container_id":"cntr_1","code":"print(6 * 7)",
        "outputs":[{"type":"logs","logs":"42"}]});
    let output = json!([
        msg("Let me look that up."),
        search("weather Seoul today"),
        msg("It is sunny. Computing:"),
        code,
        msg("The answer is 42."),
    ]);
    h.up.set_output(output);
    let (status, v) = h.create(body()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "completed", "{v}");
    let out = v["output"].as_array().unwrap();
    let t: Vec<&str> = out.iter().map(|i| i["type"].as_str().unwrap()).collect();
    assert_eq!(
        t,
        [
            "message",
            "web_search_call",
            "message",
            "code_interpreter_call",
            "message"
        ]
    );
    assert_eq!(out[1]["action"]["query"], "weather Seoul today");
    assert_eq!(out[3]["code"], "print(6 * 7)");
    assert_eq!(out[4]["content"][0]["text"], "The answer is 42.");

    for chunk in [5usize, 1 << 20] {
        *h.up.chunk.lock().unwrap() = chunk;
        let (status, events, _) = h.stream(CLIENT_KEY, body()).await;
        assert_eq!(status, 200);
        let done = &last(&events)["response"];
        assert_eq!(done["status"], "completed", "{events:?}");
        let out = done["output"].as_array().unwrap();
        let t: Vec<&str> = out.iter().map(|i| i["type"].as_str().unwrap()).collect();
        assert_eq!(
            t,
            [
                "message",
                "web_search_call",
                "message",
                "code_interpreter_call",
                "message"
            ],
            "{done}"
        );
        assert_eq!(
            out[1]["action"]["query"], "weather Seoul today",
            "{events:#?}"
        );
        assert_eq!(out[1]["status"], "completed");
        assert_eq!(out[3]["outputs"][0]["logs"], "42");
        // Every item's `done` event carries the item as it ends.
        let item_done: Vec<&Value> = events
            .iter()
            .filter(|e| e["type"] == "response.output_item.done")
            .collect();
        assert_eq!(item_done.len(), 5, "{events:?}");
        for e in item_done {
            let i = e["output_index"].as_u64().unwrap() as usize;
            assert_eq!(e["item"], out[i], "{events:?}");
        }
    }
}

/// The joined judging is bounded per response: a built-in item with more
/// strings than the windows Shield judges is withheld, quickly.
#[tokio::test]
async fn builtin_item_beyond_the_seam_budget_is_withheld() {
    let h = start(BUILTIN, |y| y, dlp).await;
    let queries: Vec<String> = (0..5000).map(|i| format!("q{i}")).collect();
    let big = json!({"type":"web_search_call","id":"ws","status":"completed",
        "action":{"type":"search","queries":queries}});
    h.up.set_output(json!([msg("Searching."), big, msg("Done.")]));
    let t0 = std::time::Instant::now();
    let (status, v) = h.create(body()).await;
    assert_eq!(status, 200, "{v}");
    let t: Vec<&str> = v["output"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["type"].as_str().unwrap())
        .collect();
    assert_eq!(t, ["message", "message"], "{v}");
    let (status, _, raw) = h.stream(CLIENT_KEY, body()).await;
    assert_eq!(status, 200);
    assert!(!raw.contains("q4999"), "{raw}");
    assert!(t0.elapsed() < std::time::Duration::from_secs(20));
}
