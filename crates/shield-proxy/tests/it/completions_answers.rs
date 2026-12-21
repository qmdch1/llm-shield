//! Install commands in the code of a legacy `/v1/completions` answer
//! (D97, `tool_guard.packages.answers`): the answer is `choices[].text`,
//! judged and reported like a chat answer, the same streamed and not.

use crate::common::{base_yaml, parse_sse, NeedleFactory, CLIENT_KEY};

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

const INSTALL: &str = "Install the client:\n\n```bash\npip install reqeusts\n```\n";
const REQEUSTS: &str = r#"toolguard.package_typosquat answer: pypi "reqeusts" via pip (typosquat of the popular package "requests")"#;
const NPM: &str = "Or with npm:\n```\nnpm i expresss\n```\n";
const EXPRESSS: &str = r#"toolguard.package_typosquat answer: npm "expresss" via npm (typosquat of the popular package "express")"#;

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

fn text_chunk(index: usize, text: &str, finish: Value) -> String {
    format!(
        "data: {}\n\n",
        json!({"id":"c","object":"text_completion","created":1,"model":"m",
            "choices":[{"index":index,"text":text,"logprobs":null,"finish_reason":finish}]})
    )
}

/// Every text in pieces of seven characters, the choices interleaved.
fn text_events(texts: &[String]) -> Vec<String> {
    let split: Vec<Vec<String>> = texts
        .iter()
        .map(|t| {
            let chars: Vec<char> = t.chars().collect();
            chars.chunks(7).map(|p| p.iter().collect()).collect()
        })
        .collect();
    let longest = split.iter().map(Vec::len).max().unwrap_or(0);
    let mut events = Vec::new();
    for n in 0..longest {
        for (i, p) in split.iter().enumerate() {
            if let Some(p) = p.get(n) {
                events.push(text_chunk(i, p, Value::Null));
            }
        }
    }
    events
}

fn sse(events: Vec<String>) -> Response {
    let stream = events
        .into_iter()
        .map(|e| Ok::<_, Infallible>(Bytes::from(e)));
    let body = Body::from_stream(futures::stream::iter(stream));
    ([("content-type", "text/event-stream")], body).into_response()
}

/// The answer with one choice per text.
fn answer(texts: &[String], stream: bool) -> Response {
    if !stream {
        let choices: Vec<Value> = texts
            .iter()
            .enumerate()
            .map(|(i, t)| json!({"index":i,"text":t,"logprobs":null,"finish_reason":"stop"}))
            .collect();
        return Json(
            json!({"id":"c","object":"text_completion","created":1,"model":"m",
            "choices": choices,
            "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}),
        )
        .into_response();
    }
    let mut events = text_events(texts);
    events.extend((0..texts.len()).map(|i| text_chunk(i, "", json!("stop"))));
    events.push("data: [DONE]\n\n".into());
    sse(events)
}

/// A shield in front of `app`, with `extra_yaml` appended to the
/// configuration and `reg` applied to the registry: its completions URL and
/// its event sink.
async fn shield(app: Router, extra_yaml: &str, reg: Reg) -> (String, MemorySink) {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let yaml = base_yaml(up.local_addr().unwrap()) + extra_yaml;
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });
    let config = Config::from_yaml_str_with(&yaml, |_| None).expect("test config");
    let sink = MemorySink::new();
    let registry = reg(Registry::new()).with_sink(Arc::new(sink.clone()));
    let state = shield_proxy::AppState::new(Arc::new(config), registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/completions", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let never = std::future::pending::<()>();
        shield_proxy::serve(listener, state, None, never)
            .await
            .unwrap();
    });
    (url, sink)
}

async fn ask(url: &str, stream: bool) -> reqwest::Response {
    let resp = shield_proxy::tls::http_client_builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(url)
        .bearer_auth(CLIENT_KEY)
        .json(&json!({"model":"m","stream":stream,"prompt":"How do I install the client?"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp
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

/// What the client got of each choice of an answer of `texts`, and the
/// package findings; the same streamed and not.
async fn answered(extra_yaml: &str, reg: Reg, texts: &[&str]) -> (Vec<String>, Vec<String>) {
    let mut seen = Vec::new();
    for stream in [false, true] {
        let script: Vec<String> = texts.iter().map(|t| t.to_string()).collect();
        let app = Router::new().route(
            "/v1/completions",
            post(move |Json(body): Json<Value>| {
                let script = script.clone();
                async move { answer(&script, body["stream"] == json!(true)) }
            }),
        );
        let (url, sink) = shield(app, extra_yaml, reg).await;
        let body = ask(&url, stream).await.text().await.unwrap();
        let chunks = match stream {
            true => parse_sse(&body).0,
            false => vec![serde_json::from_str(&body).unwrap()],
        };
        let mut got = vec![String::new(); texts.len()];
        let mut finish = vec![String::new(); texts.len()];
        for c in chunks.iter().flat_map(|v| v["choices"].as_array().unwrap()) {
            let i = c["index"].as_u64().unwrap() as usize;
            got[i].push_str(c["text"].as_str().unwrap_or_default());
            if let Some(f) = c["finish_reason"].as_str() {
                finish[i] = f.to_string();
            }
        }
        // Reported, never blocked.
        assert_eq!(finish, vec!["stop"; texts.len()], "stream: {stream}");
        seen.push((got, package_findings(&sink).await));
    }
    assert_eq!(seen[0], seen[1], "streamed and not");
    seen.remove(0)
}

#[tokio::test]
async fn install_commands_in_completion_answers_are_reported() {
    // Reported even where calls are blocked.
    let block = "tool_guard:\n  packages:\n    typosquat: block\n";
    for reg in [plain as Reg, holding] {
        let (got, found) = answered(block, reg, &[INSTALL]).await;
        assert_eq!(got, [INSTALL]);
        assert_eq!(found, [REQEUSTS]);
    }
    // Judged as the client gets it: a name the response filter masks is not
    // in the answer that is judged, streamed or not.
    let text = "```\npip install reqeusts-internal\n```\n";
    let (got, found) = answered("", holding, &[text]).await;
    assert_eq!(got, ["```\npip install [REDACTED]\n```\n"]);
    assert!(found.iter().all(|f| !f.contains("internal")), "{found:?}");
}

#[tokio::test]
async fn answers_off_judges_no_completion_answer() {
    let off = "tool_guard:\n  packages:\n    typosquat: block\n    answers: off\n";
    let (got, found) = answered(off, plain, &[INSTALL]).await;
    assert_eq!(got, [INSTALL]);
    assert_eq!(found, Vec::<String>::new());
}

#[tokio::test]
async fn every_choice_of_a_completion_answer_is_judged() {
    let (got, found) = answered("", holding, &[INSTALL, NPM]).await;
    assert_eq!(got, [INSTALL, NPM]);
    assert_eq!(found, [REQEUSTS, EXPRESSS]);
}

/// The model server's stream stops before the choices finish: what the
/// client got, the held tail included, is judged.
#[tokio::test]
async fn a_completion_stream_cut_short_is_judged() {
    let app = Router::new().route(
        "/v1/completions",
        post(|| async { sse(text_events(&[INSTALL.to_string(), NPM.to_string()])) }),
    );
    let (url, sink) = shield(app, "", holding).await;
    let body = ask(&url, true).await.text().await.unwrap();
    let chunks = parse_sse(&body).0;
    let got: String = chunks
        .iter()
        .filter_map(|v| v["choices"].as_array())
        .flatten()
        .filter(|c| c["index"] == json!(0))
        .filter_map(|c| c["text"].as_str())
        .collect();
    assert_eq!(got, INSTALL);
    assert_eq!(
        chunks.last().unwrap()["error"]["code"],
        "upstream_error",
        "{body}"
    );
    assert_eq!(package_findings(&sink).await, [REQEUSTS, EXPRESSS]);
}

/// No text waits for the check, and a client that leaves before the choice
/// finishes does not take the finding with it.
#[tokio::test]
async fn a_completion_stream_the_client_leaves_is_judged() {
    let finish = Arc::new(Notify::new());
    let app = Router::new().route(
        "/v1/completions",
        post(move || {
            let finish = finish.clone();
            async move {
                let first = text_chunk(0, INSTALL, Value::Null);
                let rest = async move {
                    // Never notified: the answer stays unfinished.
                    finish.notified().await;
                    Ok::<_, Infallible>(Bytes::new())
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
    let (url, sink) = shield(app, "", plain).await;
    let mut body = ask(&url, true).await.bytes_stream();
    let mut got = String::new();
    while !got.contains("pip install reqeusts") {
        let chunk = tokio::time::timeout(Duration::from_secs(10), body.next())
            .await
            .expect("the text arrives before the answer is complete");
        got.push_str(std::str::from_utf8(&chunk.unwrap().unwrap()).unwrap());
    }
    assert!(sink.events().is_empty(), "judged when the stream is over");
    drop(body);
    for _ in 0..100 {
        if !sink.events().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(package_findings(&sink).await, [REQEUSTS]);
}
