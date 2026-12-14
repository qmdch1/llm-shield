//! Security round W4: response data that reached the client without the
//! response DLP.

use crate::common;
use crate::responses_common;

use std::sync::Arc;

use common::{NeedleFactory, CLIENT_KEY};
use responses_common::start;
use serde_json::json;
use shield_core::Registry;

fn dlp(r: Registry) -> Registry {
    r.with_response_inspector(Arc::new(NeedleFactory {
        needle: "CANARY-7f3a9",
        redact: Some("sk-live-123"),
    }))
}

const BUILTIN: &str = "  responses_api:\n    allow_builtin_tools: [web_search]\n";

/// Output items of an allowlisted built-in tool are passed on as they are
/// when "all their strings" pass the DLP. Object keys were not among those
/// strings, so a canary or secret written as a key reached the client.
#[tokio::test]
async fn builtin_item_object_keys_pass_the_dlp() {
    let h = start(BUILTIN, |y| y, dlp).await;
    for leak in ["CANARY-7f3a9", "sk-live-123"] {
        h.up.set_output(json!([
            {"type":"web_search_call","id":"ws_1","status":"completed",
             "action":{"type":"search","query":"weather", leak: "x"}},
            {"type":"message","id":"m1","role":"assistant","status":"completed",
             "content":[{"type":"output_text","text":"Sunny."}]}]));
        let body = json!({"model":"m","input":"hi","tools":[{"type":"web_search"}]});

        let (status, v) = h.create(body.clone()).await;
        assert_eq!(status, 200, "{v}");
        assert!(
            !v.to_string().contains(leak),
            "non-stream leaked {leak}: {v}"
        );

        let (status, _, raw) = h.stream(CLIENT_KEY, body).await;
        assert_eq!(status, 200);
        assert!(!raw.contains(leak), "stream leaked {leak}: {raw}");
    }

    // A clean item still passes.
    h.up.set_output(json!([
        {"type":"web_search_call","id":"ws_1","status":"completed",
         "action":{"type":"search","query":"weather"}}]));
    let (status, v) = h
        .create(json!({"model":"m","input":"hi","tools":[{"type":"web_search"}]}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(v["output"][0]["type"], "web_search_call", "{v}");
    assert_eq!(v["output"][0]["action"]["query"], "weather");
}

#[path = "outbound_audit.rs"]
mod outbound_audit;
