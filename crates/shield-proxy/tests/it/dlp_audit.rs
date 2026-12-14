//! Request-side DLP rewrite regressions: every string that is judged is
//! also what gets rewritten, so a `redact` value never reaches the model.

use super::*;

/// `messages[].name` is judged with the message (a chat template may render
/// it): under `redact` it is masked like the content.
#[tokio::test]
async fn redact_masks_message_names() {
    let s = start(REDACT, |y| y, |r| r).await;
    let body = json!({"model":"m","messages":[
        {"role":"user","name":RRN,"content":"hello"},
        {"role":"assistant","content":"ok"},
        {"role":"function","name":RRN2,"content":"result"},
        {"role":"user","content":"again"}
    ]});
    let (status, v) = json_of(s.chat(body).await).await;
    assert_eq!(status, 200, "{v}");
    let fwd = s.mock.last().2;
    assert_eq!(fwd["messages"][0]["name"], "900101-1******");
    assert_eq!(fwd["messages"][2]["name"], "850315-2******");
    assert!(!fwd.to_string().contains(RRN) && !fwd.to_string().contains(RRN2));
}

/// Ollama's `tool_name` is the tool message's name: masked as well.
#[tokio::test]
async fn redact_masks_ollama_tool_names() {
    let s = ollama_support::start(
        |y| y.replace("inbound:\n", &format!("inbound:\n{}", dlp_yaml(REDACT))),
        |r| with_dlp(r, REDACT),
        |_| {},
    )
    .await;
    let (status, text) = s
        .send(
            "/api/chat",
            json!({"model":"m","stream":false,"messages":[
                {"role":"user","content":"look it up"},
                {"role":"tool","tool_name":format!("lookup_{PHONE}"),"content":"done"}
            ]}),
        )
        .await;
    assert_eq!(status, 200, "{text}");
    let fwd = s.mock.last().2;
    assert!(!fwd.to_string().contains(PHONE), "{fwd}");
}
