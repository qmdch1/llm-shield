//! Request fields that used to travel uninspected or unbounded: `stop`,
//! `metadata`, `user`, schemas and numeric sampling parameters.
//!
//! (Per-key `deny` / `max_input_tokens` / `client_system_role` are covered
//! by the unit tests of `request.rs`.)
use crate::common;

use std::sync::Arc;

use common::*;
use serde_json::{json, Value};

fn inbound(extra: &'static str) -> impl FnOnce(String) -> String {
    move |y| y.replace("inbound:\n", &format!("inbound:\n{extra}"))
}

async fn status_of(s: &Shield, body: Value) -> u16 {
    s.chat(body).await.status().as_u16()
}

fn with(extra: Value) -> Value {
    let mut b = chat_body("hi", false);
    for (k, v) in extra.as_object().unwrap() {
        b[k] = v.clone();
    }
    b
}

#[tokio::test]
async fn injection_in_stop_user_and_metadata_is_blocked_like_message_text() {
    let s = start(|y| y, |r| r.with_detector(Arc::new(DummyDetector))).await;
    assert_eq!(
        status_of(&s, chat_body("BADWORD", false)).await,
        403,
        "baseline"
    );
    for extra in [
        json!({"stop":"BADWORD"}),
        json!({"stop":["ok","BADWORD"]}),
        json!({"user":"BADWORD"}),
        json!({"metadata":{"k":"BADWORD"}}),
    ] {
        assert_eq!(status_of(&s, with(extra.clone())).await, 403, "{extra}");
    }
    for body in [
        json!({"model":"m","prompt":"hi","stop":["BADWORD"]}),
        json!({"model":"m","prompt":"hi","user":"BADWORD"}),
    ] {
        let r = s.post("/v1/completions").json(&body).send().await.unwrap();
        assert_eq!(r.status(), 403, "{body}");
    }
    assert_eq!(s.mock.hits(), 0);
    assert_eq!(
        status_of(&s, with(json!({"stop":["END"],"user":"u1"}))).await,
        200
    );
}

#[tokio::test]
async fn oversized_stop_and_schemas_are_rejected() {
    let s = start(
        inbound("  params: { max_stop_len: 8, max_schema_bytes: 1024 }\n"),
        |r| r,
    )
    .await;
    assert_eq!(status_of(&s, with(json!({"stop":"12345678"}))).await, 200);
    assert_eq!(status_of(&s, with(json!({"stop":"123456789"}))).await, 400);
    assert_eq!(
        status_of(&s, with(json!({"stop":["a","123456789"]}))).await,
        400
    );
    let big = json!({"type":"object","description":"x".repeat(2000)});
    let rf =
        json!({"response_format":{"type":"json_schema","json_schema":{"name":"n","schema":big}}});
    let tool = json!({"tools":[{"type":"function","function":{"name":"f","parameters":big}}]});
    assert_eq!(status_of(&s, with(rf)).await, 400);
    assert_eq!(status_of(&s, with(tool)).await, 400);
    let hits = s.mock.hits();
    assert_eq!(hits, 1, "only the valid request reached the upstream");
}

#[tokio::test]
async fn out_of_range_sampling_values_are_rejected() {
    let s = start(|y| y, |r| r).await;
    for bad in [
        json!({"temperature":9}),
        json!({"top_p":2}),
        json!({"top_k":-5}),
        json!({"presence_penalty":3}),
        json!({"repetition_penalty":-1}),
        json!({"seed":u64::MAX}),
    ] {
        assert_eq!(status_of(&s, with(bad.clone())).await, 400, "{bad}");
    }
    assert_eq!(
        status_of(&s, with(json!({"temperature":0.7,"top_p":0.9,"seed":42}))).await,
        200
    );
}
