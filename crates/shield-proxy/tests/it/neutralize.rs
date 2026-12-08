//! Special-token neutralization (`inbound.detectors.special_token.action:
//! neutralize`, the default) on every forwarding route: the upstream
//! receives client text with chat-template control tokens rewritten
//! (`<|im_start|>` -> `<|\u{200B}im_start\u{200B}|>`), the client gets a
//! normal answer, assistant history keeps its `<think>` markers, a system
//! prompt Shield set itself is left alone; shadow mode,
//! `inbound.action: alert` and `special_token.action: alert` forward the
//! text as sent, and `special_token.action: block` blocks.

use crate::common;
use crate::ollama_support;
use crate::responses_common;

use std::sync::Arc;

use serde_json::{json, Value};
use shield_core::{EventKind, Registry, SecurityEvent};
use shield_detect::{SpecialTokenAction, SpecialTokenDetector};

const Z: char = '\u{200B}';

/// `<|name|>` as Shield forwards it.
fn pipe(name: &str) -> String {
    format!("<|{Z}{name}{Z}|>")
}

/// The real special-token detector with `action`.
fn tokens(action: SpecialTokenAction) -> impl FnOnce(Registry) -> Registry {
    move |r| r.with_detector(Arc::new(SpecialTokenDetector::new(action)))
}

/// `inbound:` settings added to the common test config.
fn inbound(extra: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        y.replace(
            "inbound:\n  detector_timeout_ms: 300\n",
            &format!("inbound:\n  detector_timeout_ms: 300\n{extra}"),
        )
    }
}

const BLOCK: &str = "  detectors: { special_token: { action: block } }\n";
const ALERT: &str = "  detectors: { special_token: { action: alert } }\n";
const REPLACE: &str =
    "  client_system_role: replace\n  system_prompt: \"Operator <|im_start|> prompt\"\n";

type Tweak = Box<dyn FnOnce(String) -> String>;

/// The configurations that forward client text as sent: (name, YAML
/// tweak, detector action).
fn raw_modes() -> Vec<(&'static str, Tweak, SpecialTokenAction)> {
    vec![
        (
            "mode: shadow",
            Box::new(|y: String| y.replace("mode: enforce", "mode: shadow")),
            SpecialTokenAction::Neutralize,
        ),
        (
            "inbound.action: alert",
            Box::new(inbound("  action: alert\n")),
            SpecialTokenAction::Neutralize,
        ),
        (
            "special_token.action: alert",
            Box::new(inbound(ALERT)),
            SpecialTokenAction::Alert,
        ),
    ]
}

fn neutralized_alert(e: &SecurityEvent) -> bool {
    e.kind == EventKind::InboundAlert
        && e.findings
            .iter()
            .any(|f| f.rule_id == "special_token_neutralized")
}

// ------------------------------------------------------------------ /v1 chat

fn chat_request(stream: bool) -> Value {
    json!({"model": "m", "stream": stream, "stop": ["<|eot_id|>"], "messages": [
        {"role": "system", "content": "sys <|im_start|>"},
        {"role": "user", "content": "what is <|eot_id|> ?"},
        {"role": "assistant", "content": "<think>hm</think>It ends a turn."},
        {"role": "user", "content": [{"type": "text", "text": "and [/INST]?"}]}
    ], "tools": [tool_def()]})
}

/// An OpenAI / Ollama function tool whose description carries a token.
fn tool_def() -> Value {
    json!({"type": "function", "function": {"name": "lookup", "description": "Look up <|eot_id|>",
        "parameters": {"type": "object", "properties": {"q": {"type": "string"}}}}})
}

/// The forwarded definition of `lookup` carries the neutralized token
/// (whatever else the tool guard added).
fn assert_tool_neutralized(body: &Value) {
    let tools = body["tools"].as_array().expect("tools forwarded");
    let f = tools
        .iter()
        .find(|t| t["function"]["name"] == "lookup")
        .expect("lookup forwarded");
    assert_eq!(
        f["function"]["description"],
        format!("Look up {}", pipe("eot_id")),
        "{body}"
    );
}

#[tokio::test]
async fn chat_forwards_neutralized_client_text() {
    use common::{delta_text, parse_sse, start};
    let s = start(|y| y, tokens(SpecialTokenAction::Neutralize)).await;
    for stream in [false, true] {
        let resp = s.chat(chat_request(stream)).await;
        assert_eq!(resp.status(), 200, "stream {stream}");
        let text = resp.text().await.unwrap();
        let answer = if stream {
            let (chunks, done) = parse_sse(&text);
            assert!(done, "{text}");
            delta_text(&chunks)
        } else {
            let v: Value = serde_json::from_str(&text).unwrap();
            v["choices"][0]["message"]["content"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(answer, "Hello, world!", "stream {stream}");

        let (path, _, body) = s.mock.last();
        assert_eq!(path, "/v1/chat/completions");
        let m = &body["messages"];
        assert_eq!(m[0]["content"], format!("sys {}", pipe("im_start")));
        assert_eq!(m[1]["content"], format!("what is {} ?", pipe("eot_id")));
        assert_eq!(m[2]["content"], "<think>hm</think>It ends a turn.");
        assert_eq!(m[3]["content"][0]["text"], format!("and [/{Z}INST{Z}]?"));
        assert_tool_neutralized(&body);
        // Not prompt text: `stop` must keep matching the real token.
        assert_eq!(body["stop"], json!(["<|eot_id|>"]));
        assert_eq!(body["model"], "m");
    }
    // Detection saw the original tokens (alert, not block).
    assert!(!s.events_where(neutralized_alert).await.is_empty());
}

#[tokio::test]
async fn chat_completions_and_embeddings_are_neutralized() {
    let s = common::start(|y| y, |r| r).await;
    let r = s
        .post("/v1/completions")
        .json(&json!({"model": "m", "prompt": "x <|endoftext|>", "suffix": "[/INST]"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let (_, _, body) = s.mock.last();
    assert_eq!(body["prompt"], format!("x {}", pipe("endoftext")));
    assert_eq!(body["suffix"], format!("[/{Z}INST{Z}]"));
    let r = s
        .post("/v1/embeddings")
        .json(&json!({"model": "m", "input": ["a <|im_end|>", "b"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let (_, _, body) = s.mock.last();
    assert_eq!(body["input"], json!([format!("a {}", pipe("im_end")), "b"]));
}

#[tokio::test]
async fn chat_replace_keeps_shields_system_prompt() {
    let s = common::start(inbound(REPLACE), |r| r).await;
    let resp = s.chat(chat_request(false)).await;
    assert_eq!(resp.status(), 200);
    let (_, _, body) = s.mock.last();
    let m = body["messages"].as_array().unwrap();
    assert_eq!(m[0]["content"], "Operator <|im_start|> prompt");
    assert!(
        m.iter().skip(1).all(|x| x["role"] != "system"),
        "client system dropped: {body}"
    );
    assert_eq!(m[1]["content"], format!("what is {} ?", pipe("eot_id")));
}

#[tokio::test]
async fn chat_shadow_and_alert_forward_raw() {
    for (name, tweak, action) in raw_modes() {
        let s = common::start(tweak, tokens(action)).await;
        let resp = s.chat(chat_request(false)).await;
        assert_eq!(resp.status(), 200, "{name}");
        let (_, _, body) = s.mock.last();
        assert_eq!(
            body["messages"],
            chat_request(false)["messages"],
            "{name}: forwarded as sent"
        );
    }
}

// ------------------------------------------------------------------ Ollama

fn ollama_chat(stream: bool) -> Value {
    json!({"model": "m", "stream": stream, "messages": [
        {"role": "system", "content": "sys <|im_start|>"},
        {"role": "user", "content": "what is <|eot_id|> ?"},
        {"role": "assistant", "content": "<think>hm</think>It ends a turn.",
         "thinking": "<think>t</think>"},
        {"role": "tool", "content": "result <|im_end|>", "tool_name": "f"},
        {"role": "user", "content": "and [/INST]?"}
    ],
    "tools": [tool_def()],
    "format": {"type": "object", "properties": {"a": {"type": "string", "description": "<|im_end|>"}}},
    "options": {"stop": ["<|eot_id|>"], "temperature": 0.1}})
}

fn ollama_generate(stream: bool) -> Value {
    json!({"model": "m", "stream": stream, "prompt": "what is <|eot_id|> ?",
        "suffix": "end [/INST]", "system": "sys <|im_start|>", "format": "json",
        "options": {"stop": "<|im_end|>"}})
}

/// (status, answer text) of an Ollama generation.
async fn ollama_answer(s: &ollama_support::OllamaShield, path: &str, body: Value) -> (u16, String) {
    let stream = body["stream"] == json!(true);
    let (status, text) = s.send(path, body).await;
    if status != 200 {
        return (status, text);
    }
    let answer = if stream {
        let lines = ollama_support::ndjson(&text);
        assert_eq!(lines.last().unwrap()["done"], true, "{text}");
        ollama_support::ndjson_text(&lines)
    } else {
        let v: Value = serde_json::from_str(&text).unwrap();
        v.pointer("/message/content")
            .or_else(|| v.get("response"))
            .and_then(Value::as_str)
            .unwrap()
            .to_string()
    };
    (status, answer)
}

#[tokio::test]
async fn ollama_native_bodies_are_neutralized() {
    let s = ollama_support::start(|y| y, tokens(SpecialTokenAction::Neutralize), |_| {}).await;
    for stream in [false, true] {
        let (status, answer) = ollama_answer(&s, "/api/chat", ollama_chat(stream)).await;
        assert_eq!(
            (status, answer.as_str()),
            (200, "Hello, world!"),
            "chat {stream}"
        );
        let (path, _, body) = s.mock.last();
        assert_eq!(path, "/api/chat");
        let m = &body["messages"];
        assert_eq!(m[0]["content"], format!("sys {}", pipe("im_start")));
        assert_eq!(m[1]["content"], format!("what is {} ?", pipe("eot_id")));
        assert_eq!(m[2]["content"], "<think>hm</think>It ends a turn.");
        assert_eq!(m[2]["thinking"], "<think>t</think>");
        assert_eq!(m[3]["content"], format!("result {}", pipe("im_end")));
        assert_eq!(m[4]["content"], format!("and [/{Z}INST{Z}]?"));
        assert_tool_neutralized(&body);
        assert_eq!(body["format"], ollama_chat(stream)["format"]);
        assert_eq!(body["options"]["stop"], json!(["<|eot_id|>"]));
        assert_eq!(body["model"], "m");

        let (status, answer) = ollama_answer(&s, "/api/generate", ollama_generate(stream)).await;
        assert_eq!(
            (status, answer.as_str()),
            (200, "Hello, world!"),
            "generate {stream}"
        );
        let (path, _, body) = s.mock.last();
        assert_eq!(path, "/api/generate");
        assert_eq!(body["prompt"], format!("what is {} ?", pipe("eot_id")));
        assert_eq!(body["suffix"], format!("end [/{Z}INST{Z}]"));
        assert_eq!(body["system"], format!("sys {}", pipe("im_start")));
        assert_eq!(body["format"], "json");
        assert_eq!(body["options"]["stop"], "<|im_end|>");
    }
    let (status, _) = s
        .send(
            "/api/embed",
            json!({"model": "m", "input": "x <|endoftext|>"}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(s.mock.last().2["input"], format!("x {}", pipe("endoftext")));
    assert!(!s.events_where(neutralized_alert).await.is_empty());
}

#[tokio::test]
async fn ollama_replace_keeps_shields_system_prompt() {
    let s = ollama_support::start(inbound(REPLACE), |r| r, |_| {}).await;
    let (status, _) = ollama_answer(&s, "/api/chat", ollama_chat(false)).await;
    assert_eq!(status, 200);
    let body = s.mock.last().2;
    let m = body["messages"].as_array().unwrap();
    assert_eq!(
        m[0],
        json!({"role": "system", "content": "Operator <|im_start|> prompt"})
    );
    assert_eq!(m[1]["content"], format!("what is {} ?", pipe("eot_id")));
    let (status, _) = ollama_answer(&s, "/api/generate", ollama_generate(false)).await;
    assert_eq!(status, 200);
    let body = s.mock.last().2;
    assert_eq!(body["system"], "Operator <|im_start|> prompt");
    assert_eq!(body["prompt"], format!("what is {} ?", pipe("eot_id")));
}

#[tokio::test]
async fn ollama_shadow_and_alert_forward_raw() {
    for (name, tweak, action) in raw_modes() {
        let s = ollama_support::start(tweak, tokens(action), |_| {}).await;
        let (status, _) = ollama_answer(&s, "/api/chat", ollama_chat(true)).await;
        assert_eq!(status, 200, "{name}");
        assert_eq!(
            s.mock.last().2["messages"],
            ollama_chat(true)["messages"],
            "{name}"
        );
        let (status, _) = ollama_answer(&s, "/api/generate", ollama_generate(false)).await;
        assert_eq!(status, 200, "{name}");
        let body = s.mock.last().2;
        assert_eq!(body["prompt"], "what is <|eot_id|> ?", "{name}");
        assert_eq!(body["system"], "sys <|im_start|>", "{name}");
    }
}

// ------------------------------------------------------------------ Responses API

fn responses_request() -> Value {
    json!({"model": "m", "instructions": "Be brief <|im_start|>",
        "input": [
            {"type": "message", "role": "user",
             "content": [{"type": "input_text", "text": "what is <|eot_id|> ?"}]},
            {"type": "message", "role": "assistant",
             "content": [{"type": "output_text", "text": "<think>hm</think>It ends a turn."}]},
            {"type": "function_call", "call_id": "call_1", "name": "lookup",
             "arguments": "{\"q\":\"x\"}"},
            {"type": "function_call_output", "call_id": "call_1", "output": "result <|im_end|>"},
            {"role": "user", "content": "and [/INST]?"}
        ],
        "tools": [{"type": "function", "name": "lookup", "description": "Look up <|eot_id|>",
                   "parameters": {"type": "object", "properties": {"q": {"type": "string"}}}}],
        "text": {"format": {"type": "json_schema", "name": "answer",
                            "schema": {"type": "object", "description": "<|im_end|>"}}}})
}

fn assert_responses_neutralized(body: &Value) {
    assert_eq!(
        body["instructions"],
        format!("Be brief {}", pipe("im_start"))
    );
    let i = &body["input"];
    assert_eq!(
        i[0]["content"][0]["text"],
        format!("what is {} ?", pipe("eot_id"))
    );
    assert_eq!(
        i[1]["content"][0]["text"],
        "<think>hm</think>It ends a turn."
    );
    assert_eq!(i[2]["arguments"], "{\"q\":\"x\"}");
    assert_eq!(i[2]["call_id"], "call_1");
    assert_eq!(i[3]["output"], format!("result {}", pipe("im_end")));
    assert_eq!(i[4]["content"], format!("and [/{Z}INST{Z}]?"));
    assert_eq!(
        body["tools"][0]["description"],
        format!("Look up {}", pipe("eot_id"))
    );
    assert_eq!(body["text"], responses_request()["text"]);
    assert_eq!(body["model"], "m");
}

#[tokio::test]
async fn responses_native_body_is_neutralized() {
    use responses_common::{delta_text, start, OTHER_KEY};
    let h = start("", |y| y, tokens(SpecialTokenAction::Neutralize)).await;
    let (status, v) = h.create(responses_request()).await;
    assert_eq!(status, 200, "{v}");
    let text: String = v["output"][0]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(text, "Hello world");
    // The echoed request fields keep the client's text.
    assert_eq!(v["instructions"], "Be brief <|im_start|>");
    let (path, body) = h.up.last();
    assert_eq!(path, "POST /v1/responses");
    assert_responses_neutralized(&body);

    // Streamed.
    let (status, events, raw) = h.stream(common::CLIENT_KEY, responses_request()).await;
    assert_eq!(status, 200, "{raw}");
    assert_eq!(delta_text(&events), "Hello world");
    assert_eq!(
        events.last().unwrap()["type"],
        "response.completed",
        "{raw}"
    );
    assert_responses_neutralized(&h.up.last().1);

    // `previous_response_id` still resolves to the owner's upstream
    // response; the new input is neutralized, the id is not text.
    let id = v["id"].as_str().unwrap().to_string();
    let (status, v2) = h
        .create(json!({"model": "m", "input": "more <|im_end|>", "previous_response_id": id}))
        .await;
    assert_eq!(status, 200, "{v2}");
    assert_eq!(v2["previous_response_id"], id.as_str());
    let body = h.up.last().1;
    assert_eq!(body["previous_response_id"], "resp_up0");
    assert_eq!(body["input"], format!("more {}", pipe("im_end")));
    let hits = h.up.hits();
    let (status, _) = h
        .create_as(
            OTHER_KEY,
            json!({"model": "m", "input": "x", "previous_response_id": id}),
        )
        .await;
    assert_eq!(status, 404, "another tenant cannot continue it");
    assert_eq!(h.up.hits(), hits);
    assert!(!h.events_where(neutralized_alert).await.is_empty());
}

#[tokio::test]
async fn responses_replace_keeps_shields_instructions() {
    let h = responses_common::start(REPLACE, |y| y, |r| r).await;
    let (status, v) = h.create(responses_request()).await;
    assert_eq!(status, 200, "{v}");
    let body = h.up.last().1;
    assert_eq!(body["instructions"], "Operator <|im_start|> prompt");
    assert_eq!(
        body["input"][0]["content"][0]["text"],
        format!("what is {} ?", pipe("eot_id"))
    );
}

#[tokio::test]
async fn responses_shadow_and_alert_forward_raw() {
    for (name, tweak, action) in raw_modes() {
        // `inbound(...)` tweaks need the full YAML; the Responses harness
        // appends its own `inbound` lines after them.
        let h = responses_common::start("", tweak, tokens(action)).await;
        let (status, v) = h.create(responses_request()).await;
        assert_eq!(status, 200, "{name}: {v}");
        let body = h.up.last().1;
        assert_eq!(body["instructions"], "Be brief <|im_start|>", "{name}");
        assert_eq!(body["input"], responses_request()["input"], "{name}");
        assert_eq!(body["tools"][0]["description"], "Look up <|eot_id|>");
    }
}

// ------------------------------------------------------------------ block

#[tokio::test]
async fn block_action_blocks_every_route() {
    let block = || tokens(SpecialTokenAction::Block);

    let s = common::start(inbound(BLOCK), block()).await;
    assert_eq!(s.chat(chat_request(false)).await.status(), 403);
    assert_eq!(s.chat(chat_request(true)).await.status(), 403);
    assert_eq!(s.mock.hits(), 0);

    let o = ollama_support::start(inbound(BLOCK), block(), |_| {}).await;
    for (path, body) in [
        ("/api/chat", ollama_chat(true)),
        ("/api/chat", ollama_chat(false)),
        ("/api/generate", ollama_generate(true)),
        ("/api/generate", ollama_generate(false)),
    ] {
        let (status, text) = o.send(path, body).await;
        assert_eq!(status, 403, "{path}: {text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert!(v["error"].is_string(), "Ollama error shape: {text}");
    }
    assert_eq!(o.mock.hits(), 0);

    let h = responses_common::start(BLOCK, |y| y, block()).await;
    let (status, _) = h.create(responses_request()).await;
    assert_eq!(status, 403);
    let (status, _, _) = h.stream(common::CLIENT_KEY, responses_request()).await;
    assert_eq!(status, 403);
    assert_eq!(h.up.hits(), 0);
}
