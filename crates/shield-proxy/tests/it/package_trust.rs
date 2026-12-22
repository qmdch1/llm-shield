//! Packages a tool call installs or runs from a registry by name (D97,
//! `tool_guard.packages`), over HTTP, streaming and not: a name that
//! looks like a popular package (`toolguard.package_typosquat`), a place
//! packages come from that is not approved (`toolguard.package_source`),
//! a package that is not known in strict mode
//! (`toolguard.package_unknown`); and install commands in the code of an
//! answer, reported, the same streamed and not on every API that answers
//! with text.

use crate::common::{base_yaml, parse_sse, NeedleFactory, CLIENT_KEY};
use crate::{ollama_support, responses_common};

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use futures::StreamExt;
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{MemorySink, Registry};
use tokio::net::TcpListener;
use tokio::sync::Notify;

/// Calls the scripted model makes: (name, arguments).
type Calls = Vec<(String, String)>;

/// The answer with `calls`; streamed, their arguments come in pieces of
/// seven characters.
async fn chat(calls: Calls, Json(body): Json<Value>) -> Response {
    let call = |i: usize, name: &str, args: &str| {
        json!({"index": i, "id": format!("r{i}"), "type": "function",
            "function": {"name": name, "arguments": args}})
    };
    if body["stream"] != json!(true) {
        let calls: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(i, (n, a))| call(i, n, a))
            .collect();
        return Json(
            json!({"id":"c","object":"chat.completion","created":1,"model":"m",
            "choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":calls},
                "finish_reason":"tool_calls"}],
            "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}),
        )
        .into_response();
    }
    let chunk = |delta: Value, finish: Value| {
        format!(
            "data: {}\n\n",
            json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m",
                "choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
        )
    };
    let mut events = Vec::new();
    for (i, (name, args)) in calls.iter().enumerate() {
        let chars: Vec<char> = args.chars().collect();
        let mut pieces = chars.chunks(7).map(|p| p.iter().collect::<String>());
        let first = pieces.next().unwrap_or_default();
        events.push(chunk(
            json!({"tool_calls":[call(i, name, &first)]}),
            Value::Null,
        ));
        events.extend(pieces.map(|p| {
            let next = json!({"index": i, "function": {"arguments": p}});
            chunk(json!({"tool_calls":[next]}), Value::Null)
        }));
    }
    events.push(chunk(json!({}), json!("tool_calls")));
    events.push("data: [DONE]\n\n".into());
    let stream = events
        .into_iter()
        .map(|e| Ok::<_, Infallible>(Bytes::from(e)));
    let body = Body::from_stream(futures::stream::iter(stream));
    ([("content-type", "text/event-stream")], body).into_response()
}

/// A shield in front of `app`, with `extra_yaml` appended to the
/// configuration: its chat completions URL and its event sink.
async fn shield(app: Router, extra_yaml: &str) -> (String, MemorySink) {
    shield_with(app, extra_yaml, plain).await
}

/// [`shield`] with `reg` applied to the registry.
async fn shield_with(app: Router, extra_yaml: &str, reg: Reg) -> (String, MemorySink) {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let yaml = base_yaml(up.local_addr().unwrap()) + extra_yaml;
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });
    let config = Config::from_yaml_str_with(&yaml, |_| None).expect("test config");
    let sink = MemorySink::new();
    let registry = reg(Registry::new()).with_sink(Arc::new(sink.clone()));
    let state = shield_proxy::AppState::new(Arc::new(config), registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    tokio::spawn(async move {
        let never = std::future::pending::<()>();
        shield_proxy::serve(listener, state, None, never)
            .await
            .unwrap();
    });
    (url, sink)
}

/// The package findings recorded in `sink`, as `rule evidence`.
async fn package_findings(sink: &MemorySink) -> Vec<String> {
    tokio::time::sleep(Duration::from_millis(150)).await;
    sink.events()
        .iter()
        .flat_map(|e| e.findings.iter())
        .filter(|f| f.rule_id.starts_with("toolguard.package_"))
        .map(|f| format!("{} {}", f.rule_id, f.evidence))
        .collect()
}

/// The finish reason and the package findings (`rule evidence`) of an
/// answer that runs `commands` in Bash, with `extra_yaml` appended to the
/// configuration; the same streamed and not.
async fn judge(extra_yaml: &str, commands: &[&str]) -> (String, Vec<String>) {
    let calls: Calls = commands
        .iter()
        .map(|c| ("Bash".to_string(), json!({ "command": c }).to_string()))
        .collect();
    let mut seen = Vec::new();
    for stream in [false, true] {
        let script = calls.clone();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |body: Json<Value>| chat(script.clone(), body)),
        );
        let (url, sink) = shield(app, extra_yaml).await;
        let tools = [json!({"type":"function","function":{"name":"Bash",
            "parameters":{"type":"object"}}})];
        let resp = shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(&url)
            .bearer_auth(CLIENT_KEY)
            .json(&json!({"model":"m","stream":stream,"tools":tools,
                "messages":[{"role":"user","content":"Set up the project."}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let text = resp.text().await.unwrap();
        let finish = |v: &Value| {
            v["choices"][0]["finish_reason"]
                .as_str()
                .map(str::to_string)
        };
        let finish = match stream {
            true => parse_sse(&text).0.iter().rev().find_map(finish),
            false => finish(&serde_json::from_str(&text).unwrap()),
        };
        let found = package_findings(&sink).await;
        seen.push((finish.unwrap_or_default(), found));
    }
    assert_eq!(seen[0], seen[1], "streamed and not");
    seen.remove(0)
}

const BLOCK: &str = "tool_guard:\n  packages:\n    typosquat: block\n";

#[tokio::test]
async fn a_lookalike_of_a_popular_package_is_flagged() {
    for (command, evidence) in [
        (
            "pip install reqeusts==2.32.0",
            r#"Bash: pypi "reqeusts" via pip (typosquat of the popular package "requests")"#,
        ),
        (
            "python3 -m pip install --user python3-dateutil",
            r#"Bash: pypi "python3-dateutil" via pip (typosquat of the popular package "python-dateutil")"#,
        ),
        (
            "cd web && npx --yes expresss",
            r#"Bash: npm "expresss" via npx (typosquat of the popular package "express")"#,
        ),
        (
            "sudo -E yarn add @typess/node",
            r#"Bash: npm "@typess/node" via yarn (typosquat of the popular scope "@types")"#,
        ),
        (
            "bash -c 'cargo add serde_jsn'",
            r#"Bash: crates "serde_jsn" via cargo (typosquat of the popular package "serde_json")"#,
        ),
    ] {
        // Alert by default: the answer goes through.
        let (finish, found) = judge("", &[command]).await;
        assert_eq!(finish, "tool_calls", "{command}");
        assert_eq!(
            found,
            [format!("toolguard.package_typosquat {evidence}")],
            "{command}"
        );
        let (finish, found) = judge(BLOCK, &[command]).await;
        assert_eq!(finish, "content_filter", "{command}");
        assert_eq!(found.len(), 1, "{found:?}");
    }
}

#[tokio::test]
async fn popular_allowed_and_unlisted_packages_pass() {
    let commands = [
        "pip install requests 'fastapi[all]' typing_extensions",
        "npm install --save-dev typescript @types/node",
        "cargo add serde-json tokio --features full",
        "pip install -r requirements.txt && npm ci",
        "npm i acme-widgets",
        "go install example.com/acme/reqeusts@latest",
    ];
    let (finish, found) = judge(BLOCK, &commands).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
    let allowed = "tool_guard:
  packages:
    typosquat: block
    allowed:
      pypi: [Reqeusts]
      npm: ['@typess/*']
";
    let (finish, found) = judge(allowed, &["pip install reqeusts", "npm i @typess/node"]).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
    let off = "tool_guard:\n  packages:\n    typosquat: off\n";
    let (finish, found) = judge(off, &["pip install reqeusts"]).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
}

#[tokio::test]
async fn packages_from_unapproved_places_are_flagged() {
    let extra = "pip install --extra-index-url https://pypi.example.com/simple widget";
    let (finish, found) = judge("", &[extra]).await;
    assert_eq!(finish, "tool_calls");
    assert_eq!(
        found,
        [
            "toolguard.package_source Bash: pypi extra index via pip; a name on both the \
          extra and the main index can come from either (dependency confusion)"
        ]
    );
    let block = "tool_guard:\n  packages:\n    source: block\n";
    for command in [
        extra,
        "npm config set registry https://npm.example.com/ && npm i widget",
        "cat >> ~/.npmrc <<'EOF'\nregistry=https://npm.example.com/\nEOF",
        "pip install git+https://git.example.com/org/widget.git",
        "curl -sLo /tmp/w.tgz https://files.example.net/w.tgz && npm i /tmp/w.tgz",
    ] {
        let (finish, found) = judge(block, &[command]).await;
        assert_eq!(finish, "content_filter", "{command}");
        assert_eq!(found.len(), 1, "{command}: {found:?}");
        assert!(!found[0].contains("example"), "{found:?}");
    }
    let approved = "tool_guard:
  packages:
    source: block
    approved_sources: [pypi.example.com, 'git.example.com/org']
";
    let commands = [
        extra,
        "pip install git+https://git.example.com/org/widget.git",
        "pip install --index-url https://pypi.org/simple widget",
        "npm config set registry https://registry.npmjs.org/",
    ];
    let (finish, found) = judge(approved, &commands).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
}

#[tokio::test]
async fn strict_mode_flags_packages_that_are_not_known() {
    let strict = "tool_guard:
  packages:
    require_known: block
    allowed:
      pypi: [acme-*]
      npm: ['@acme/*']
";
    let (finish, found) = judge(strict, &["pip install widgetry-internal requests"]).await;
    assert_eq!(finish, "content_filter");
    assert_eq!(
        found,
        [
            r#"toolguard.package_unknown Bash: pypi "widgetry-internal" via pip (neither popular nor allowed)"#
        ]
    );
    let known = ["pip install requests Acme_Billing", "npm i @acme/ui react"];
    let (finish, found) = judge(strict, &known).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
    // Off by default.
    let (finish, found) = judge("", &["pip install widgetry-internal"]).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
}

type Reg = fn(Registry) -> Registry;

fn plain(r: Registry) -> Registry {
    r
}

/// A response inspector that holds the last characters of the text back and
/// masks `reqeusts-internal`, so a streamed answer is released late and
/// changed.
fn holding(r: Registry) -> Registry {
    r.with_response_inspector(Arc::new(NeedleFactory {
        needle: "a-needle-that-never-appears",
        redact: Some("reqeusts-internal"),
    }))
}

/// Text in the pieces a model streams it in.
fn pieces(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    chars.chunks(7).map(|p| p.iter().collect()).collect()
}

fn text_chunk(index: usize, delta: Value, finish: Value) -> String {
    format!(
        "data: {}\n\n",
        json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m",
            "choices":[{"index":index,"delta":delta,"finish_reason":finish}]})
    )
}

/// The answer with one choice per text; streamed, the choices interleaved.
fn text_answer(texts: &[String], stream: bool) -> Response {
    if !stream {
        let choices: Vec<Value> = texts
            .iter()
            .enumerate()
            .map(|(i, t)| {
                json!({"index": i, "message": {"role": "assistant", "content": t},
                    "finish_reason": "stop"})
            })
            .collect();
        return Json(
            json!({"id":"c","object":"chat.completion","created":1,"model":"m",
            "choices": choices,
            "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}),
        )
        .into_response();
    }
    let split: Vec<Vec<String>> = texts.iter().map(|t| pieces(t)).collect();
    let longest = split.iter().map(Vec::len).max().unwrap_or(0);
    let mut events = Vec::new();
    for n in 0..longest {
        for (i, p) in split.iter().enumerate() {
            if let Some(p) = p.get(n) {
                events.push(text_chunk(i, json!({ "content": p }), Value::Null));
            }
        }
    }
    events.extend((0..texts.len()).map(|i| text_chunk(i, json!({}), json!("stop"))));
    events.push("data: [DONE]\n\n".into());
    let stream = events
        .into_iter()
        .map(|e| Ok::<_, Infallible>(Bytes::from(e)));
    let body = Body::from_stream(futures::stream::iter(stream));
    ([("content-type", "text/event-stream")], body).into_response()
}

/// What the client got of each choice of a chat answer of `texts`, and the
/// package findings; the same streamed and not.
async fn chat_answer(extra_yaml: &str, reg: Reg, texts: &[&str]) -> (Vec<String>, Vec<String>) {
    let mut seen = Vec::new();
    for stream in [false, true] {
        let script: Vec<String> = texts.iter().map(|t| t.to_string()).collect();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |Json(body): Json<Value>| {
                let script = script.clone();
                async move { text_answer(&script, body["stream"] == json!(true)) }
            }),
        );
        let (url, sink) = shield_with(app, extra_yaml, reg).await;
        let resp = shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(&url)
            .bearer_auth(CLIENT_KEY)
            .json(&json!({"model":"m","stream":stream,
                "messages":[{"role":"user","content":"How do I install the client?"}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.text().await.unwrap();
        let mut got = vec![String::new(); texts.len()];
        let (chunks, key) = match stream {
            true => (parse_sse(&body).0, "delta"),
            false => (vec![serde_json::from_str(&body).unwrap()], "message"),
        };
        for c in chunks.iter().flat_map(|v| v["choices"].as_array().unwrap()) {
            let i = c["index"].as_u64().unwrap() as usize;
            got[i].push_str(c[key]["content"].as_str().unwrap_or_default());
        }
        seen.push((got, package_findings(&sink).await));
    }
    assert_eq!(seen[0], seen[1], "Chat Completions, streamed and not");
    seen.remove(0)
}

/// [`chat_answer`] of the Responses API.
async fn responses_answer(extra_yaml: &str, reg: Reg, text: &str) -> (String, Vec<String>) {
    let mut seen = Vec::new();
    for stream in [false, true] {
        let h = responses_common::start("", |y| y + extra_yaml, reg).await;
        h.up.set_output(json!([{"type":"message","id":"m1","role":"assistant",
            "status":"completed","content":[{"type":"output_text","text":text}]}]));
        let request = json!({"model":"m","input":"How do I install the client?"});
        let got = if stream {
            let (status, events, raw) = h.stream(CLIENT_KEY, request).await;
            assert_eq!(status, 200, "{raw}");
            events
                .iter()
                .filter(|e| e["type"] == "response.output_text.delta")
                .filter_map(|e| e["delta"].as_str())
                .collect()
        } else {
            let (status, v) = h.create(request).await;
            assert_eq!(status, 200, "{v}");
            v["output"][0]["content"][0]["text"]
                .as_str()
                .unwrap()
                .to_string()
        };
        seen.push((got, package_findings(&h.sink).await));
    }
    assert_eq!(seen[0], seen[1], "Responses API, streamed and not");
    seen.remove(0)
}

/// [`chat_answer`] of Ollama's native `route`.
async fn ollama_answer(
    route: &str,
    extra_yaml: &str,
    reg: Reg,
    text: &str,
) -> (String, Vec<String>) {
    let mut seen = Vec::new();
    for stream in [false, true] {
        let script = pieces(text);
        let h = ollama_support::start(
            |y| y + extra_yaml,
            reg,
            |m| *m.pieces.lock().unwrap() = script,
        )
        .await;
        let ask = "How do I install the client?";
        let request = match route {
            "/api/generate" => json!({"model":"m","stream":stream,"prompt":ask}),
            _ => json!({"model":"m","stream":stream,
                "messages":[{"role":"user","content":ask}]}),
        };
        let (status, body) = h.send(route, request).await;
        assert_eq!(status, 200, "{body}");
        let got = ollama_support::ndjson_text(&ollama_support::ndjson(&body));
        seen.push((got, package_findings(&h.sink).await));
    }
    assert_eq!(seen[0], seen[1], "{route}, streamed and not");
    seen.remove(0)
}

/// What the client got and the package findings of an answer of `text`, on
/// every API, streamed and not: all the same.
async fn answered(extra_yaml: &str, reg: Reg, text: &str) -> (String, Vec<String>) {
    let (chat, found) = chat_answer(extra_yaml, reg, &[text]).await;
    let got = (chat[0].clone(), found);
    assert_eq!(responses_answer(extra_yaml, reg, text).await, got);
    for route in ["/api/chat", "/api/generate"] {
        assert_eq!(ollama_answer(route, extra_yaml, reg, text).await, got);
    }
    got
}

const INSTALL: &str = "Install the client:\n\n```bash\npip install reqeusts\n```\n";
const REQEUSTS: &str = r#"toolguard.package_typosquat answer: pypi "reqeusts" via pip (typosquat of the popular package "requests")"#;

#[tokio::test]
async fn install_commands_in_answers_are_reported() {
    // Reported even where calls are blocked; the answer goes through as it
    // is.
    for reg in [plain as Reg, holding] {
        let (got, found) = answered(BLOCK, reg, INSTALL).await;
        assert_eq!((got.as_str(), found), (INSTALL, vec![REQEUSTS.to_string()]));
    }
    // Inline code, and a fence left open to the end of the answer.
    let text = "Run `npm i expresss`, then:\n~~~\n$ pip install reqeusts";
    let (got, found) = answered("", holding, text).await;
    assert_eq!(got, text);
    let express = r#"toolguard.package_typosquat answer: npm "expresss" via npm (typosquat of the popular package "express"); also "reqeusts""#;
    assert_eq!(found, [express]);
    // Judged as the client gets it: a name the response filter masks is not
    // in the answer that is judged, streamed or not.
    let text = "```\npip install reqeusts-internal\n```\n";
    let (got, found) = answered("", holding, text).await;
    assert_eq!(got, "```\npip install [REDACTED]\n```\n");
    assert!(found.iter().all(|f| !f.contains("internal")), "{found:?}");
}

#[tokio::test]
async fn answers_off_judges_no_answer() {
    let off = "tool_guard:\n  packages:\n    typosquat: block\n    answers: off\n";
    let (got, found) = answered(off, plain, INSTALL).await;
    assert_eq!((got.as_str(), found), (INSTALL, vec![]));
}

#[tokio::test]
async fn every_choice_of_an_answer_is_judged() {
    let second = "Or with npm:\n```\nnpm i expresss\n```\n";
    let (got, found) = chat_answer("", holding, &[INSTALL, second]).await;
    assert_eq!(got, [INSTALL, second]);
    let express = r#"toolguard.package_typosquat answer: npm "expresss" via npm (typosquat of the popular package "express")"#;
    assert_eq!(found, [REQEUSTS, express]);
}

/// The check reads a copy: the command is with the client while the answer
/// is still being written, and a client that leaves then does not take the
/// finding with it.
#[tokio::test]
async fn a_streamed_answer_is_not_held_and_judged_even_if_the_client_leaves() {
    for leave in [false, true] {
        let finish = Arc::new(Notify::new());
        let held = finish.clone();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let finish = held.clone();
                async move {
                    let first = text_chunk(0, json!({ "content": INSTALL }), Value::Null);
                    let rest = async move {
                        finish.notified().await;
                        let end = text_chunk(0, json!({}), json!("stop"));
                        Ok::<_, Infallible>(Bytes::from(end + "data: [DONE]\n\n"))
                    };
                    let body = futures::stream::iter([Ok(Bytes::from(first))])
                        .chain(futures::stream::once(rest));
                    (
                        [("content-type", "text/event-stream")],
                        Body::from_stream(body),
                    )
                }
            }),
        );
        let (url, sink) = shield(app, "").await;
        let resp = shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(&url)
            .bearer_auth(CLIENT_KEY)
            .json(&json!({"model":"m","stream":true,
                "messages":[{"role":"user","content":"How do I install the client?"}]}))
            .send()
            .await
            .unwrap();
        let mut body = resp.bytes_stream();
        let mut got = String::new();
        while !got.contains("pip install reqeusts") {
            let chunk = tokio::time::timeout(Duration::from_secs(10), body.next())
                .await
                .expect("the text arrives before the answer is complete");
            got.push_str(std::str::from_utf8(&chunk.unwrap().unwrap()).unwrap());
        }
        assert!(sink.events().is_empty(), "judged when complete");
        if leave {
            drop(body);
        } else {
            finish.notify_one();
            while body.next().await.is_some() {}
        }
        for _ in 0..100 {
            if !sink.events().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(package_findings(&sink).await, [REQEUSTS], "leave: {leave}");
    }
}
