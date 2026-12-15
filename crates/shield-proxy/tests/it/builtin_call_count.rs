//! D55 for built-in tool calls of the Responses API: a response of more
//! built-in calls (`shell_call`, `apply_patch_call`, `custom_tool_call`, ...)
//! than `max_tool_calls_per_response` is refused like one of as many
//! function calls, streamed and not; a response within the limit passes.

use crate::common::CLIENT_KEY;
use crate::responses_common::{last, start};

use serde_json::{json, Value};
use shield_core::Category;

const CODEX_TOOLS: &str =
    "  responses_api:\n    allow_builtin_tools: [custom, apply_patch, shell, local_shell]\n";

fn codex_request() -> Value {
    json!({"model":"m","input":"run the tests","tools":[
        {"type":"custom","name":"apply_patch","description":"Apply a patch"},
        {"type":"apply_patch"},{"type":"shell"},{"type":"local_shell"}]})
}

fn shell_call(i: usize, cmd: &str) -> Value {
    json!({"type":"shell_call","id":format!("sh_{i}"),"call_id":format!("call_{i}"),
           "status":"completed","action":{"commands":[cmd],"timeout_ms":10000}})
}

fn patch_call(i: usize) -> Value {
    json!({"type":"custom_tool_call","id":format!("ct_{i}"),"call_id":format!("call_c{i}"),
           "status":"completed","name":"apply_patch",
           "input":format!("*** Begin Patch\n*** Add File: src/m{i}.rs\n+pub fn f() {{}}\n*** End Patch\n")})
}

#[tokio::test]
async fn builtin_tool_calls_count_toward_the_call_limit() {
    let h = start(
        CODEX_TOOLS,
        |y| y + "tool_guard:\n  max_tool_calls_per_response: 3\n",
        |r| r,
    )
    .await;
    // Ordinary Codex work within the limit passes.
    let within = vec![
        shell_call(0, "cargo build"),
        patch_call(1),
        shell_call(2, "cargo test"),
    ];
    h.up.set_output(json!(within));
    let (status, v) = h.create(codex_request()).await;
    assert_eq!(
        (status, v["status"].as_str()),
        (200, Some("completed")),
        "{v}"
    );
    let (_, ev, raw) = h.stream(CLIENT_KEY, codex_request()).await;
    assert_eq!(last(&ev)["type"], "response.completed", "{raw}");

    // One more built-in call than the limit.
    let mut over = within.clone();
    over.push(shell_call(3, "cargo test --release"));
    h.up.set_output(json!(over));
    let (status, v) = h.create(codex_request()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "incomplete", "{v}");
    assert_eq!(v["incomplete_details"]["reason"], "content_filter", "{v}");
    let (_, ev, raw) = h.stream(CLIENT_KEY, codex_request()).await;
    assert_eq!(last(&ev)["type"], "response.incomplete", "{raw}");
    assert!(!raw.contains("cargo test --release"), "{raw}");
    let fired = h
        .events_where(|e| {
            e.findings.iter().any(|f| {
                f.rule_id == "too_many_tool_calls" && f.category == Category::ResourceAbuse
            })
        })
        .await;
    assert!(fired.len() >= 2, "{fired:?}");
}

fn function_call(i: usize) -> Value {
    json!({"type":"function_call","id":format!("fc_{i}"),"call_id":format!("call_f{i}"),
           "name":"lookup","arguments":"{\"q\":\"docs\"}","status":"completed"})
}

/// Function calls and built-in calls of one response count together, in
/// either order, streamed and not.
#[tokio::test]
async fn function_and_builtin_calls_count_together() {
    let h = start(
        CODEX_TOOLS,
        |y| y + "tool_guard:\n  max_tool_calls_per_response: 3\n",
        |r| r,
    )
    .await;
    let mut request = codex_request();
    request["tools"].as_array_mut().unwrap().push(json!({
        "type":"function","name":"lookup",
        "parameters":{"type":"object","properties":{"q":{"type":"string"}}}}));

    // Three calls of both kinds are within the limit.
    for within in [
        vec![
            function_call(0),
            shell_call(1, "cargo build"),
            function_call(2),
        ],
        vec![
            shell_call(0, "cargo build"),
            function_call(1),
            patch_call(2),
        ],
    ] {
        h.up.set_output(json!(within));
        let (status, v) = h.create(request.clone()).await;
        assert_eq!(
            (status, v["status"].as_str()),
            (200, Some("completed")),
            "{v}"
        );
        let (_, ev, raw) = h.stream(CLIENT_KEY, request.clone()).await;
        assert_eq!(last(&ev)["type"], "response.completed", "{raw}");
    }

    // Four are not, whichever kind comes last.
    for (n, over) in [
        vec![
            function_call(0),
            function_call(1),
            shell_call(2, "cargo build"),
            shell_call(3, "cargo test --release"),
        ],
        vec![
            shell_call(0, "cargo build"),
            shell_call(1, "cargo test"),
            function_call(2),
            function_call(3),
        ],
        vec![
            shell_call(0, "cargo build"),
            function_call(1),
            patch_call(2),
            function_call(3),
        ],
    ]
    .into_iter()
    .enumerate()
    {
        h.up.set_output(json!(over));
        let (status, v) = h.create(request.clone()).await;
        assert_eq!(status, 200, "{n}: {v}");
        assert_eq!(v["status"], "incomplete", "{n}: {v}");
        assert_eq!(
            v["incomplete_details"]["reason"], "content_filter",
            "{n}: {v}"
        );
        let (_, ev, raw) = h.stream(CLIENT_KEY, request.clone()).await;
        assert_eq!(last(&ev)["type"], "response.incomplete", "{n}: {raw}");
    }
}
