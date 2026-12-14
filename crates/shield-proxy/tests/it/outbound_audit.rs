//! Outbound audit: upstream-controlled text that must not reach the client
//! without the response inspectors, and Responses API state that must stay
//! bound to the principal that created it.

use crate::common;
use crate::responses_common;

use std::sync::atomic::Ordering;

use common::CLIENT_KEY;
use responses_common::{start, OTHER_KEY};
use serde_json::{json, Value};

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
