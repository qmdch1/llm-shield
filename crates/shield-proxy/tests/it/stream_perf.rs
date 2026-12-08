//! Streaming (SSE) path cost per upstream chunk with token-sized deltas.
//!
//! Run with:
//! `cargo test --release -p shield-proxy --test it -- --ignored --nocapture stream_perf`
//!
//! The upstream sends a long response of 2–6 character content deltas in
//! large buffers; the proxy overhead per chunk is the time through the
//! shield minus the time of reading the same body straight from the
//! upstream, divided by the number of chunks.

use crate::common;

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use common::{base_yaml, NeedleFactory, CLIENT_KEY};
use serde_json::json;
use shield_config::Config;
use shield_core::Registry;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const CHUNKS: usize = 20_000;
const RUNS: usize = 5;

struct Upstream {
    body: Vec<Bytes>,
}

async fn chat(State(up): State<Arc<Upstream>>) -> Response {
    let parts = up.body.clone();
    let stream = futures::stream::iter(parts.into_iter().map(Ok::<_, Infallible>));
    (
        [("content-type", "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response()
}

/// Deterministic token-like deltas of 2..=6 chars.
fn build_body(chunks: usize) -> (Vec<Bytes>, usize) {
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut text = String::new();
    let head = json!({"id":"chatcmpl-p","object":"chat.completion.chunk","created":1,"model":"m",
        "choices":[{"index":0,"delta":{"role":"assistant","content":""},"logprobs":null,"finish_reason":null}]});
    text.push_str(&format!("data: {head}\n\n"));
    let mut chars = 0;
    for _ in 0..chunks {
        let len = 2 + (next() % 5) as usize;
        let mut piece = String::from(" ");
        for _ in 1..len {
            piece.push((b'a' + (next() % 26) as u8) as char);
        }
        chars += piece.len();
        let c = json!({"id":"chatcmpl-p","object":"chat.completion.chunk","created":1,"model":"m",
            "choices":[{"index":0,"delta":{"content":piece},"logprobs":null,"finish_reason":null}]});
        text.push_str(&format!("data: {c}\n\n"));
    }
    let end = json!({"id":"chatcmpl-p","object":"chat.completion.chunk","created":1,"model":"m",
        "choices":[{"index":0,"delta":{},"logprobs":null,"finish_reason":"stop"}]});
    text.push_str(&format!("data: {end}\n\ndata: [DONE]\n\n"));
    let parts = text
        .as_bytes()
        .chunks(16 * 1024)
        .map(Bytes::copy_from_slice)
        .collect();
    (parts, chars)
}

async fn start_upstream(body: Vec<Bytes>) -> std::net::SocketAddr {
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .with_state(Arc::new(Upstream { body }));
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = up.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });
    addr
}

async fn start_shield(
    up: std::net::SocketAddr,
    tweak: &str,
    registry: Registry,
) -> (String, oneshot::Sender<()>) {
    let mut yaml = base_yaml(up);
    yaml.push_str(tweak);
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("config"));
    let state = shield_proxy::AppState::new(config, registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        shield_proxy::serve(listener, state, None, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    (format!("http://{addr}"), tx)
}

async fn time_request(client: &reqwest::Client, url: &str, auth: bool) -> (Duration, usize) {
    let body = json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true});
    let start = Instant::now();
    let mut req = client
        .post(format!("{url}/v1/chat/completions"))
        .json(&body);
    if auth {
        req = req.bearer_auth(CLIENT_KEY);
    }
    let resp = req.send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    let elapsed = start.elapsed();
    assert!(text.ends_with("data: [DONE]\n\n"), "stream did not finish");
    (elapsed, text.len())
}

async fn best_of(client: &reqwest::Client, url: &str, auth: bool) -> (Duration, usize) {
    let mut best = Duration::MAX;
    let mut len = 0;
    for _ in 0..RUNS {
        let (d, l) = time_request(client, url, auth).await;
        best = best.min(d);
        len = l;
    }
    (best, len)
}

/// Lower bound for any proxy that re-serializes chunks: parse each event
/// into a `serde_json::Value` and write it back.
fn serde_floor(parts: &[Bytes]) {
    let body: Vec<u8> = parts.iter().flat_map(|b| b.iter().copied()).collect();
    let text = std::str::from_utf8(&body).unwrap();
    let events: Vec<&str> = text
        .split("\n\n")
        .filter_map(|e| e.strip_prefix("data: "))
        .filter(|e| *e != "[DONE]")
        .collect();
    let mut best = Duration::MAX;
    for _ in 0..RUNS {
        let start = Instant::now();
        let mut out = Vec::with_capacity(body.len());
        for e in &events {
            let v: serde_json::Value = serde_json::from_str(e).unwrap();
            serde_json::to_writer(&mut out, &v).unwrap();
        }
        best = best.min(start.elapsed());
        assert!(!out.is_empty());
    }
    println!(
        "stream_perf: serde parse+serialize floor {:.2} us/chunk",
        best.as_secs_f64() * 1e6 / events.len() as f64
    );
}

fn dlp_registry() -> Registry {
    Registry::new()
        .with_response_inspector(Arc::new(NeedleFactory {
            needle: "CANARY-7f3a9",
            redact: Some("AKIAIOSFODNN7EXAMPLE"),
        }))
        .with_response_inspector(Arc::new(NeedleFactory {
            needle: "](https://evil",
            redact: None,
        }))
        .with_response_inspector(Arc::new(NeedleFactory {
            needle: "-----BEGIN PRIVATE KEY-----",
            redact: None,
        }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "performance measurement; run explicitly with --release"]
async fn stream_per_chunk_cost() {
    let (parts, chars) = build_body(CHUNKS);
    serde_floor(&parts);
    let up = start_upstream(parts).await;
    let client = shield_proxy::tls::http_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let (direct, direct_len) = best_of(&client, &format!("http://{up}"), false).await;
    println!(
        "stream_perf: {CHUNKS} chunks, {chars} chars, upstream body {direct_len} bytes, direct {:.2} ms",
        direct.as_secs_f64() * 1e3
    );

    let scenarios: Vec<(&str, &str, Registry)> = vec![
        ("no inspectors", "", Registry::new()),
        (
            "no inspectors, no padding",
            "stream:\n  padding: false\n",
            Registry::new(),
        ),
        (
            "no inspectors, all shaping/guards off",
            "stream:\n  padding: false\n  loop_breaker:\n    action: off\ntool_guard:\n  enabled: false\n",
            Registry::new(),
        ),
        ("3 DLP-like inspectors", "", dlp_registry()),
        (
            "3 DLP-like inspectors, no padding",
            "stream:\n  padding: false\n",
            dlp_registry(),
        ),
        (
            "3 DLP-like inspectors, coalesce 20ms/64 chars",
            "stream:\n  coalesce_ms: 20\n  coalesce_max_chars: 64\n",
            dlp_registry(),
        ),
    ];
    for (name, tweak, registry) in scenarios {
        // Unknown keys are rejected by older builds: skip such scenarios.
        let mut yaml = base_yaml(up);
        yaml.push_str(tweak);
        if Config::from_yaml_str_with(&yaml, |_| None).is_err() {
            println!("stream_perf: {name:<45} skipped (config not supported)");
            continue;
        }
        let (url, _tx) = start_shield(up, tweak, registry).await;
        let (d, len) = best_of(&client, &url, true).await;
        let per_chunk = d.saturating_sub(direct).as_secs_f64() * 1e6 / CHUNKS as f64;
        println!(
            "stream_perf: {name:<45} total {:>8.2} ms  overhead {:>6.2} us/chunk  out {} bytes",
            d.as_secs_f64() * 1e3,
            per_chunk,
            len
        );
    }
}
