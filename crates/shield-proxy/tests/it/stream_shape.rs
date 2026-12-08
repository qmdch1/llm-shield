//! Stream shaping (D113): SSE padding and delta coalescing over HTTP.

use crate::common;

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use common::{base_yaml, chat_body, delta_text, parse_sse, start, NeedleFactory, CLIENT_KEY};
use futures::StreamExt;
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{EventKind, Registry};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn stream_text(sh: &common::Shield) -> String {
    let resp = sh.chat(chat_body("hi", true)).await;
    assert_eq!(resp.status(), 200);
    resp.text().await.unwrap()
}

fn content_chunks(chunks: &[Value]) -> Vec<String> {
    chunks
        .iter()
        .filter_map(|c| c["choices"][0]["delta"]["content"].as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[tokio::test]
async fn padding_is_on_by_default_and_quantized() {
    let sh = start(|y| y, |r| r).await;
    let text = stream_text(&sh).await;
    let mut events = 0;
    for ev in text.split_terminator("\n\n") {
        let body = ev.strip_prefix("data: ").expect("data event");
        if body == "[DONE]" {
            continue;
        }
        events += 1;
        assert_eq!(body.len() % 32, 0, "{body}");
        let v: Value = serde_json::from_str(body).unwrap();
        let pad = v["obfuscation"].as_str().unwrap();
        assert!(pad.bytes().all(|b| b.is_ascii_alphanumeric()));
    }
    assert!(events >= 4);
    let (chunks, done) = parse_sse(&text);
    assert!(done);
    assert_eq!(delta_text(&chunks), "Hello, world!");
}

#[tokio::test]
async fn padding_can_be_disabled() {
    let sh = start(|y| format!("{y}stream:\n  padding: false\n"), |r| r).await;
    let text = stream_text(&sh).await;
    assert!(!text.contains("obfuscation"), "{text}");
}

#[tokio::test]
async fn coalescing_merges_deltas_but_not_the_first() {
    let sh = start(
        |y| format!("{y}stream:\n  coalesce_ms: 500\n  coalesce_max_chars: 64\n"),
        |r| r,
    )
    .await;
    let pieces = ["He", "ll", "o", ", ", "wor", "ld", "!"];
    sh.mock.set_pieces(&pieces);
    let text = stream_text(&sh).await;
    let (chunks, done) = parse_sse(&text);
    assert!(done, "{text}");
    assert_eq!(delta_text(&chunks), pieces.concat());
    assert_eq!(content_chunks(&chunks), ["He", "llo, world!"]);
    assert_eq!(
        chunks.last().unwrap()["choices"][0]["finish_reason"],
        "stop"
    );
}

#[tokio::test]
async fn coalescing_flushes_on_size() {
    let sh = start(
        |y| format!("{y}stream:\n  coalesce_ms: 500\n  coalesce_max_chars: 4\n"),
        |r| r,
    )
    .await;
    sh.mock.set_pieces(&["a", "bc", "de", "f", "g", "hi"]);
    let text = stream_text(&sh).await;
    let (chunks, _) = parse_sse(&text);
    assert_eq!(content_chunks(&chunks), ["a", "bcde", "fghi"]);
}

#[tokio::test]
async fn coalesced_secret_is_still_caught() {
    let sh = start(
        |y| format!("{y}stream:\n  coalesce_ms: 50\n"),
        |r| {
            r.with_response_inspector(Arc::new(NeedleFactory {
                needle: "CANARY-7f3a9",
                redact: None,
            }))
        },
    )
    .await;
    sh.mock
        .set_pieces(&["The ", "code ", "is CA", "NARY", "-7f", "3a9 ok"]);
    let text = stream_text(&sh).await;
    let (chunks, done) = parse_sse(&text);
    assert!(done);
    assert!(!text.contains("7f3a9"), "{text}");
    assert_eq!(
        chunks.last().unwrap()["choices"][0]["finish_reason"],
        "content_filter"
    );
    let evs = sh
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert_eq!(evs.len(), 1);
}

// ---------------------------------------------------------------- timer

/// Upstream that sends `(delay_ms, content)` deltas with pauses.
async fn timed_upstream(script: Vec<(u64, &'static str)>) -> std::net::SocketAddr {
    let script = Arc::new(script);
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let script = script.clone();
            async move {
                let chunk = |delta: Value, finish: Value| {
                    format!(
                        "data: {}\n\n",
                        json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m",
                               "choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
                    )
                };
                let mut items: Vec<(u64, String)> = script
                    .iter()
                    .map(|(d, t)| (*d, chunk(json!({"content": t}), Value::Null)))
                    .collect();
                items.push((0, chunk(json!({}), json!("stop"))));
                items.push((0, "data: [DONE]\n\n".into()));
                let s = futures::stream::iter(items).then(|(d, e)| async move {
                    tokio::time::sleep(Duration::from_millis(d)).await;
                    Ok::<_, Infallible>(Bytes::from(e))
                });
                (
                    [("content-type", "text/event-stream")],
                    Body::from_stream(s),
                )
                    .into_response() as Response
            }
        }),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

#[tokio::test]
async fn coalescing_flushes_on_timer() {
    let up = timed_upstream(vec![(0, "a"), (5, "b"), (5, "c"), (400, "d")]).await;
    let yaml = format!(
        "{}stream:\n  coalesce_ms: 50\n  padding: false\n",
        base_yaml(up)
    );
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).unwrap());
    let state = shield_proxy::AppState::new(config, Registry::new()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (_tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        shield_proxy::serve(listener, state, None, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    let client = shield_proxy::tls::http_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let started = Instant::now();
    let resp = client
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(CLIENT_KEY)
        .json(&chat_body("hi", true))
        .send()
        .await
        .unwrap();
    let mut body = resp.bytes_stream();
    let mut text = String::new();
    let mut bc_at = None;
    while let Some(b) = body.next().await {
        text.push_str(std::str::from_utf8(&b.unwrap()).unwrap());
        if bc_at.is_none() && text.contains("\"content\":\"bc\"") {
            bc_at = Some(started.elapsed());
        }
    }
    let (chunks, done) = parse_sse(&text);
    assert!(done, "{text}");
    assert_eq!(content_chunks(&chunks), ["a", "bc", "d"]);
    // "bc" left on the timer, long before "d" arrived upstream.
    assert!(bc_at.unwrap() < Duration::from_millis(300), "{bc_at:?}");
}

#[test]
fn response_snippet_is_valid_config() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/snippets/response.yaml"
    );
    let snippet = std::fs::read_to_string(path).unwrap();
    let yaml = format!("{}{snippet}", base_yaml("127.0.0.1:9".parse().unwrap()));
    let cfg = Config::from_yaml_str_with(&yaml, |_| None).expect("snippet parses");
    assert_eq!(cfg.stream.loop_breaker.min_span_chars, 128);
    assert!(!cfg.tool_guard.require_declared_tools);
}
