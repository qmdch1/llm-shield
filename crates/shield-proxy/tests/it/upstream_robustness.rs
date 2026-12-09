//! Upstream robustness: stream timing (header / idle / total limits, error
//! events instead of silent truncation), keepalives, stalled and departed
//! clients, upstream error passthrough, content codings and large
//! non-streaming bodies. The mock upstream plays one scripted reply per
//! test.

use crate::common;
use crate::responses_common;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use common::{base_yaml, parse_sse, NeedleFactory, CLIENT_KEY};
use futures::StreamExt;
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{MemorySink, Registry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

// ---------------------------------------------------------------- mock upstream

/// How a scripted SSE body ends after its events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Clean,
    /// Never ends (and sends nothing more).
    Stall,
    /// The connection is cut (body error).
    Abort,
}

#[derive(Clone)]
enum Reply {
    /// Raw SSE pieces, each sent after its delay (ms).
    Sse {
        head_delay_ms: u64,
        pieces: Vec<(u64, String)>,
        end: End,
        headers: Vec<(&'static str, &'static str)>,
    },
    /// A body sent at once after `delay_ms`.
    Raw {
        delay_ms: u64,
        status: u16,
        body: Vec<u8>,
        headers: Vec<(&'static str, &'static str)>,
    },
    /// A binary body in pieces, each sent after its delay (ms).
    Pieces {
        status: u16,
        pieces: Vec<(u64, Vec<u8>)>,
        headers: Vec<(&'static str, &'static str)>,
    },
}

#[derive(Default)]
struct Mock {
    reply: Mutex<Option<Reply>>,
    requests: Mutex<Vec<(HeaderMap, Value)>>,
    /// Upstream bodies dropped by the server (the client went away).
    bodies_dropped: AtomicUsize,
}

/// Sets `flag` when the body stream is dropped.
struct DropFlag(Arc<Mock>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.bodies_dropped.fetch_add(1, Ordering::SeqCst);
    }
}

async fn reply(State(m): State<Arc<Mock>>, headers: HeaderMap, body: Bytes) -> Response {
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    m.requests.lock().unwrap().push((headers, v));
    let script = m.reply.lock().unwrap().clone().expect("no scripted reply");
    match script {
        Reply::Raw {
            delay_ms,
            status,
            body,
            headers,
        } => {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            let mut r = (StatusCode::from_u16(status).unwrap(), body).into_response();
            for (k, v) in headers {
                r.headers_mut().insert(k, v.parse().unwrap());
            }
            r
        }
        Reply::Pieces {
            status,
            pieces,
            headers,
        } => {
            let items = futures::stream::iter(pieces).then(|(d, p)| async move {
                tokio::time::sleep(Duration::from_millis(d)).await;
                Ok::<_, std::io::Error>(Bytes::from(p))
            });
            let mut r = Response::new(Body::from_stream(items));
            *r.status_mut() = StatusCode::from_u16(status).unwrap();
            for (k, v) in headers {
                r.headers_mut().insert(k, v.parse().unwrap());
            }
            r
        }
        Reply::Sse {
            head_delay_ms,
            pieces,
            end,
            headers,
        } => {
            tokio::time::sleep(Duration::from_millis(head_delay_ms)).await;
            let flag = DropFlag(m.clone());
            let items = futures::stream::iter(pieces).then(|(d, p)| async move {
                tokio::time::sleep(Duration::from_millis(d)).await;
                Ok::<_, std::io::Error>(Bytes::from(p))
            });
            let tail = futures::stream::once(async move {
                let _flag = flag;
                match end {
                    End::Clean => None,
                    End::Stall => {
                        futures::future::pending::<()>().await;
                        None
                    }
                    End::Abort => {
                        // Let the pieces before it reach the wire first.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        Some(Err(std::io::Error::other("upstream crashed")))
                    }
                }
            })
            .filter_map(|x| async move { x });
            let mut r = Response::new(Body::from_stream(items.chain(tail)));
            r.headers_mut()
                .insert("content-type", "text/event-stream".parse().unwrap());
            for (k, v) in headers {
                r.headers_mut().insert(k, v.parse().unwrap());
            }
            r
        }
    }
}

async fn start_mock() -> (SocketAddr, Arc<Mock>) {
    let m = Arc::new(Mock::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(reply))
        .route("/v1/embeddings", post(reply))
        .route("/v1/models", get(reply))
        .route("/v1/responses", post(reply))
        .route("/api/chat", post(reply))
        .with_state(m.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (addr, m)
}

// ---------------------------------------------------------------- shield

struct H {
    url: String,
    addr: SocketAddr,
    mock: Arc<Mock>,
    sink: MemorySink,
    client: reqwest::Client,
    _tx: oneshot::Sender<()>,
}

/// A shield in front of `up`; `upstream` / `stream` / `inbound` add keys
/// to those sections. Returns (address, sink, shutdown handle).
async fn shield_for(
    up: SocketAddr,
    upstream: &str,
    stream: &str,
    inbound: &str,
    reg: Registry,
) -> (SocketAddr, MemorySink, oneshot::Sender<()>) {
    let mut yaml = base_yaml(up)
        .replace("upstream:\n", &format!("upstream:\n{upstream}"))
        .replace("inbound:\n", &format!("inbound:\n{inbound}"));
    if !stream.is_empty() {
        yaml.push_str(&format!("stream:\n{stream}"));
    }
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("config"));
    let sink = MemorySink::new();
    let state = shield_proxy::AppState::new(config, reg.with_sink(Arc::new(sink.clone()))).unwrap();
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
    (addr, sink, tx)
}

/// The scripted mock upstream and a shield in front of it.
async fn start(upstream: &str, stream: &str, inbound: &str, reg: Registry) -> H {
    let (up, mock) = start_mock().await;
    let (addr, sink, tx) = shield_for(up, upstream, stream, inbound, reg).await;
    H {
        url: format!("http://{addr}"),
        addr,
        mock,
        sink,
        client: shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap(),
        _tx: tx,
    }
}

impl H {
    fn script(&self, r: Reply) {
        *self.mock.reply.lock().unwrap() = Some(r);
    }

    async fn post(&self, path: &str, body: Value) -> reqwest::Response {
        self.client
            .post(format!("{}{path}", self.url))
            .bearer_auth(CLIENT_KEY)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    async fn chat(&self, stream: bool) -> reqwest::Response {
        self.post(
            "/v1/chat/completions",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":stream}),
        )
        .await
    }

    /// Status and body of a chat request.
    async fn chat_text(&self, stream: bool) -> (u16, HeaderMap, String) {
        let r = self.chat(stream).await;
        let status = r.status().as_u16();
        let headers = r.headers().clone();
        (status, headers, r.text().await.unwrap())
    }
}

fn chunk(delta: Value, finish: Value) -> String {
    format!(
        "data: {}\n\n",
        json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m",
               "choices":[{"index":0,"delta":delta,"logprobs":null,"finish_reason":finish}]})
    )
}

fn content(t: &str) -> String {
    chunk(json!({"content": t}), Value::Null)
}

fn finish() -> String {
    chunk(json!({}), json!("stop"))
}

const DONE: &str = "data: [DONE]\n\n";

fn sse(pieces: Vec<(u64, String)>, end: End) -> Reply {
    Reply::Sse {
        head_delay_ms: 0,
        pieces,
        end,
        headers: Vec::new(),
    }
}

fn raw(status: u16, body: Value) -> Reply {
    Reply::Raw {
        delay_ms: 0,
        status,
        body: body.to_string().into_bytes(),
        headers: vec![("content-type", "application/json")],
    }
}

/// The last event of an SSE body, parsed (`None` for `[DONE]`).
fn last_event(text: &str) -> Option<Value> {
    let ev = text
        .split("\n\n")
        .filter(|e| e.starts_with("data: "))
        .last()
        .expect("an event");
    let data = ev.strip_prefix("data: ").unwrap();
    (data != "[DONE]").then(|| serde_json::from_str(data).unwrap())
}

fn text_of(text: &str) -> String {
    let (chunks, _) = parse_sse(text);
    common::delta_text(&chunks)
}

/// Asserts the stream ended with an error event of `code`, without
/// `[DONE]`, and that no chunk lacks `choices`.
fn assert_error_end(text: &str, code: &str) -> Value {
    let (chunks, done) = parse_sse(text);
    assert!(!done, "no [DONE] after a failure: {text}");
    let last = last_event(text).expect("error event");
    assert_eq!(last["error"]["code"], code, "{text}");
    assert!(last["error"]["message"].is_string(), "{text}");
    for c in &chunks[..chunks.len() - 1] {
        assert!(c["choices"].is_array(), "chunk without choices: {c}");
    }
    last
}

// ---------------------------------------------------------------- 1. timing

/// A stream longer than `timeout_s` (it bounds only the wait for the
/// headers) completes while chunks keep coming.
#[tokio::test]
async fn stream_longer_than_timeout_completes() {
    let h = start(
        "  timeout_s: 1\n  idle_timeout_s: 2\n",
        "",
        "",
        Registry::new(),
    )
    .await;
    let mut pieces = vec![(0, chunk(json!({"role":"assistant"}), Value::Null))];
    for i in 0..6 {
        pieces.push((300, content(&format!("w{i} "))));
    }
    pieces.push((0, finish()));
    pieces.push((0, DONE.into()));
    h.script(sse(pieces, End::Clean));
    let t0 = Instant::now();
    let (status, headers, text) = h.chat_text(true).await;
    assert!(
        t0.elapsed() > Duration::from_millis(1500),
        "{:?}",
        t0.elapsed()
    );
    assert_eq!(status, 200);
    assert_eq!(headers["x-accel-buffering"], "no");
    let (_, done) = parse_sse(&text);
    assert!(done, "{text}");
    assert_eq!(text_of(&text), "w0 w1 w2 w3 w4 w5 ");
    // The usage chunk is still requested upstream (ING-5).
    let (hdrs, body) = h.mock.requests.lock().unwrap()[0].clone();
    assert_eq!(body["stream_options"]["include_usage"], true);
    assert_eq!(hdrs["accept-encoding"], "identity");
}

/// A stream that stalls longer than `idle_timeout_s` ends with an error
/// event after the text already received, and the upstream request is
/// dropped.
#[tokio::test]
async fn stalled_stream_ends_with_error_event() {
    let h = start("  idle_timeout_s: 1\n", "", "", Registry::new()).await;
    h.script(sse(
        vec![
            (0, chunk(json!({"role":"assistant"}), Value::Null)),
            (0, content("Hello")),
        ],
        End::Stall,
    ));
    let t0 = Instant::now();
    let (status, _, text) = h.chat_text(true).await;
    let took = t0.elapsed();
    assert_eq!(status, 200);
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_secs(5),
        "{took:?}"
    );
    assert_eq!(text_of(&text), "Hello");
    assert_error_end(&text, "upstream_timeout");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.mock.bodies_dropped.load(Ordering::SeqCst), 1);
}

/// `max_stream_s` ends a stream that keeps going.
#[tokio::test]
async fn max_stream_duration_ends_with_error_event() {
    let h = start("  max_stream_s: 1\n", "", "", Registry::new()).await;
    let pieces = (0..40).map(|i| (100, content(&format!("{i} ")))).collect();
    h.script(sse(pieces, End::Clean));
    let t0 = Instant::now();
    let (_, _, text) = h.chat_text(true).await;
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
    assert!(!text_of(&text).is_empty());
    assert_error_end(&text, "upstream_timeout");
}

/// A stream whose headers do not arrive within `timeout_s` gets 504.
#[tokio::test]
async fn stream_headers_timeout_is_504() {
    let h = start("  timeout_s: 1\n", "", "", Registry::new()).await;
    h.script(Reply::Sse {
        head_delay_ms: 3000,
        pieces: vec![(0, finish())],
        end: End::Clean,
        headers: Vec::new(),
    });
    let t0 = Instant::now();
    let (status, _, text) = h.chat_text(true).await;
    assert_eq!(status, 504, "{text}");
    assert!(text.contains("upstream_timeout"), "{text}");
    assert!(t0.elapsed() < Duration::from_millis(2500));
}

/// A non-streaming answer may take longer than `timeout_s`
/// (`max_response_s` bounds it); past `max_response_s` it is a 504.
#[tokio::test]
async fn non_stream_answer_slower_than_timeout() {
    let body = json!({"id":"x","object":"chat.completion","created":1,"model":"m",
        "choices":[{"index":0,"message":{"role":"assistant","content":"slow answer"},"finish_reason":"stop"}]});
    let h = start("  timeout_s: 1\n", "", "", Registry::new()).await;
    let mut r = raw(200, body.clone());
    if let Reply::Raw { delay_ms, .. } = &mut r {
        *delay_ms = 1500;
    }
    h.script(r.clone());
    let (status, _, text) = h.chat_text(false).await;
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("slow answer"));

    let h = start(
        "  timeout_s: 1\n  max_response_s: 1\n",
        "",
        "",
        Registry::new(),
    )
    .await;
    h.script(r);
    let (status, _, text) = h.chat_text(false).await;
    assert_eq!(status, 504, "{text}");
}

/// A connection cut mid-stream ends with an error event, not a stream
/// that looks complete.
#[tokio::test]
async fn upstream_crash_mid_stream_ends_with_error_event() {
    let h = start("", "", "", Registry::new()).await;
    h.script(sse(
        vec![(0, content("partial ")), (50, content("answer"))],
        End::Abort,
    ));
    let (status, _, text) = h.chat_text(true).await;
    assert_eq!(status, 200);
    assert_eq!(text_of(&text), "partial answer");
    assert_error_end(&text, "upstream_error");
}

/// A stream that ends without `[DONE]` is complete when its choices
/// finished (`[DONE]` is added, as before), and an error otherwise.
#[tokio::test]
async fn clean_end_without_done() {
    let h = start("", "", "", Registry::new()).await;
    h.script(sse(vec![(0, content("ok")), (0, finish())], End::Clean));
    let (_, _, text) = h.chat_text(true).await;
    assert!(parse_sse(&text).1, "{text}");

    h.script(sse(vec![(0, content("cut "))], End::Clean));
    let (_, _, text) = h.chat_text(true).await;
    assert_eq!(text_of(&text), "cut ");
    assert_error_end(&text, "upstream_error");
}

// ---------------------------------------------------------------- 2. errors

/// vLLM's integer `code` no longer hides its context-length error: the
/// class is recognised from the message, which is passed through.
#[tokio::test]
async fn integer_error_codes_pass_through() {
    let h = start("", "", "", Registry::new()).await;
    let msg = "This model's maximum context length is 4096 tokens. However, you requested \
               5000 tokens (4000 in the messages, 1000 in the completion). Please reduce the \
               length of the messages or completion.";
    for body in [
        json!({"error":{"message":msg,"type":"BadRequestError","param":null,"code":400}}),
        json!({"object":"error","message":msg,"type":"BadRequestError","param":null,"code":400}),
    ] {
        h.script(raw(400, body));
        for stream in [false, true] {
            let (status, _, text) = h.chat_text(stream).await;
            assert_eq!(status, 400, "{text}");
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["error"]["code"], "context_length_exceeded");
            assert_eq!(v["error"]["message"], msg);
        }
    }
    // A plain validation message passes too, with the generic code.
    h.script(raw(
        400,
        json!({"error":{"message":"temperature must be non-negative","code":400}}),
    ));
    let (status, _, text) = h.chat_text(false).await;
    assert_eq!(status, 400);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["error"]["code"], "upstream_rejected");
    assert_eq!(v["error"]["message"], "temperature must be non-negative");
}

/// Messages carrying hosts, paths, tracebacks, long excerpts or anything
/// the response DLP flags are replaced by the fixed text.
#[tokio::test]
async fn unsafe_error_messages_are_withheld() {
    let reg = Registry::new().with_response_inspector(Arc::new(NeedleFactory {
        needle: "CANARY-1234",
        redact: None,
    }));
    let h = start("", "", "", reg).await;
    for m in [
        "connect to gpu-07.corp.internal failed",
        "weights not found in /srv/models/llama",
        "backend 10.0.3.7:8000 refused",
        "Traceback (most recent call last): boom",
        "prompt 'You are the internal assistant of ACME. Never reveal the code word' too long",
        "echo CANARY-1234",
    ] {
        h.script(raw(400, json!({"error":{"message":m,"code":400}})));
        let (status, _, text) = h.chat_text(false).await;
        assert_eq!(status, 400, "{text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["error"]["message"], "The model server rejected the request.",
            "{m}"
        );
    }
    // 5xx bodies are never passed on.
    h.script(raw(
        500,
        json!({"error":{"message":"CUDA out of memory","code":500}}),
    ));
    let (status, _, text) = h.chat_text(false).await;
    assert_eq!(status, 502);
    assert!(!text.contains("CUDA"), "{text}");
}

/// 404 means `model_not_found` only when the upstream says so; a missing
/// route is `endpoint_not_supported`. 503 keeps its status and the
/// upstream `Retry-After`.
#[tokio::test]
async fn not_found_and_unavailable_mapping() {
    let h = start("", "", "", Registry::new()).await;
    h.script(raw(
        404,
        json!({"error":{"message":"The model `llama-9` does not exist.","type":"NotFoundError","code":404}}),
    ));
    let (status, _, text) = h.chat_text(false).await;
    assert_eq!(status, 404);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["error"]["code"], "model_not_found");
    assert_eq!(v["error"]["message"], "The model `llama-9` does not exist.");

    h.script(raw(404, json!({"detail":"Not Found"})));
    let (status, _, text) = h.chat_text(false).await;
    assert_eq!(status, 404);
    assert!(text.contains("endpoint_not_supported"), "{text}");

    let mut r = raw(
        503,
        json!({"error":{"message":"Service is overloaded","code":503}}),
    );
    if let Reply::Raw { headers, .. } = &mut r {
        headers.push(("retry-after", "7"));
    }
    h.script(r);
    let resp = h.chat(false).await;
    assert_eq!(resp.status(), 503);
    assert_eq!(resp.headers()["retry-after"], "7");
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"]["code"], "upstream_unavailable");
    assert_eq!(v["error"]["message"], "Service is overloaded");
}

/// An `error` event sent by the upstream mid-stream reaches the client as
/// an error event (so SDKs raise), not as a chunk without `choices`; its
/// message is DLP-checked.
#[tokio::test]
async fn in_stream_upstream_error_is_forwarded_as_error() {
    let reg = Registry::new().with_response_inspector(Arc::new(NeedleFactory {
        needle: "CANARY-1234",
        redact: None,
    }));
    let h = start("", "", "", reg).await;
    let err = |m: &str| {
        format!(
            "data: {}\n\n",
            json!({"error":{"object":"error","message":m,"type":"BadRequestError","param":null,"code":400}})
        )
    };
    h.script(sse(
        vec![
            (0, content("Hel")),
            (
                0,
                err("Generation failed: request exceeded the context length"),
            ),
            (0, DONE.into()),
        ],
        End::Clean,
    ));
    let (_, _, text) = h.chat_text(true).await;
    let e = assert_error_end(&text, "context_length_exceeded");
    assert_eq!(
        e["error"]["message"],
        "Generation failed: request exceeded the context length"
    );

    h.script(sse(
        vec![(0, content("Hel")), (0, err("leaked CANARY-1234"))],
        End::Clean,
    ));
    let (_, _, text) = h.chat_text(true).await;
    assert!(!text.contains("CANARY"), "{text}");
    let e = assert_error_end(&text, "upstream_rejected");
    assert_eq!(
        e["error"]["message"],
        "The model server rejected the request."
    );
}

// ---------------------------------------------------------------- 3. keepalive

/// SSE comments keep a stream alive during a long silent prefill; the
/// answer itself is unchanged.
#[tokio::test]
async fn keepalive_comments_during_silent_prefill() {
    let h = start("", "  keepalive_s: 1\n", "", Registry::new()).await;
    h.script(sse(
        vec![
            (2500, content("after prefill")),
            (0, finish()),
            (0, DONE.into()),
        ],
        End::Clean,
    ));
    let (status, _, text) = h.chat_text(true).await;
    assert_eq!(status, 200);
    let first_data = text.find("data: ").unwrap();
    let keepalives = text[..first_data].matches(": keepalive\n\n").count();
    assert!(keepalives >= 2, "{text}");
    assert!(parse_sse(&text).1);
    assert_eq!(text_of(&text), "after prefill");
}

/// `keepalive_s: 0` turns them off.
#[tokio::test]
async fn keepalive_can_be_disabled() {
    let h = start("", "  keepalive_s: 0\n", "", Registry::new()).await;
    h.script(sse(
        vec![(1200, content("x")), (0, finish()), (0, DONE.into())],
        End::Clean,
    ));
    let (_, _, text) = h.chat_text(true).await;
    assert!(!text.contains("keepalive"), "{text}");
}

// ---------------------------------------------------------------- 4. clients

/// Raw HTTP/1.1 request for a streamed chat completion.
fn raw_stream_request(addr: SocketAddr) -> String {
    let body =
        json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true}).to_string();
    format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {CLIENT_KEY}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// A large, fast stream (several MB, more than the socket buffers hold).
fn big_stream() -> Reply {
    let piece = "x".repeat(8 * 1024);
    let mut pieces = Vec::new();
    for _ in 0..1500 {
        pieces.push((0, content(&piece)));
    }
    pieces.push((0, finish()));
    pieces.push((0, DONE.into()));
    sse(pieces, End::Clean)
}

/// A client that stops reading is cut off after `client_stall_s`, which
/// releases the global permit and the upstream request; a client that
/// reads slowly but steadily is not affected.
#[tokio::test]
async fn stalled_client_is_cut_and_slow_reader_is_not() {
    let h = start(
        "",
        "  client_stall_s: 1\n  padding: false\n",
        "  http: { max_concurrent_requests: 1 }\n",
        Registry::new(),
    )
    .await;
    h.script(big_stream());
    let mut sock = TcpStream::connect(h.addr).await.unwrap();
    sock.write_all(raw_stream_request(h.addr).as_bytes())
        .await
        .unwrap();
    let mut head = [0u8; 256];
    let n = sock.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));
    // Stop reading. While the stream holds the only permit, others get 503.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let short = sse(vec![(0, content("ok")), (0, finish())], End::Clean);
    h.script(short.clone());
    assert_eq!(h.chat(true).await.status(), 503);
    // After the stall limit the permit and the upstream are released.
    let t0 = Instant::now();
    loop {
        let r = h.chat(true).await;
        if r.status() == 200 {
            assert!(r.text().await.unwrap().contains("[DONE]"));
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "never released");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(h.mock.bodies_dropped.load(Ordering::SeqCst) >= 1);
    drop(sock);
    // The short stream's task releases the permit right after its end.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // A slow but steady reader gets the whole stream.
    h.script(big_stream());
    let mut sock = TcpStream::connect(h.addr).await.unwrap();
    sock.write_all(raw_stream_request(h.addr).as_bytes())
        .await
        .unwrap();
    let mut got = Vec::new();
    let mut buf = vec![0u8; 512 * 1024];
    let t0 = Instant::now();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), sock.read(&mut buf))
            .await
            .expect("read")
            .unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        if got.ends_with(b"data: [DONE]\n\n\r\n0\r\n\r\n") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(t0.elapsed() < Duration::from_secs(60));
    }
    assert!(
        got.ends_with(b"data: [DONE]\n\n\r\n0\r\n\r\n"),
        "{}",
        String::from_utf8_lossy(&got[got.len().saturating_sub(200)..])
    );
}

/// A client that disconnects mid-stream releases the permit, the
/// in-flight slot and the upstream request at once.
#[tokio::test]
async fn disconnect_releases_slots_and_upstream() {
    let h = start(
        "",
        "",
        "  http: { max_concurrent_requests: 1, max_inflight_per_client: 1 }\n",
        Registry::new(),
    )
    .await;
    h.script(sse(vec![(0, content("first"))], End::Stall));
    let resp = h.chat(true).await;
    let mut body = resp.bytes_stream();
    let first = body.next().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first).contains("first"));
    drop(body);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.mock.bodies_dropped.load(Ordering::SeqCst), 1);
    h.script(sse(vec![(0, content("ok")), (0, finish())], End::Clean));
    let (status, _, text) = h.chat_text(true).await;
    assert_eq!(status, 200, "{text}");
}

// ---------------------------------------------------------------- 7. encodings

/// A gzip member header without optional fields.
const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];

/// The CRC-32 / ISIZE trailer of a gzip member holding `data`.
fn gzip_trailer(data: &[u8]) -> Vec<u8> {
    let mut t = crc32fast::hash(data).to_le_bytes().to_vec();
    t.extend((data.len() as u32).to_le_bytes());
    t
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut out = GZIP_HEADER.to_vec();
    out.extend(raw_deflate(data));
    out.extend(gzip_trailer(data));
    out
}

fn zlib(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
}

fn raw_deflate(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec(data, 6)
}

fn br(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let params = brotli::enc::BrotliEncoderParams::default();
    brotli::BrotliCompress(&mut &data[..], &mut out, &params).unwrap();
    out
}

fn zstd(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}

/// Raw deflate of `data` ending with a sync flush (`finish`: the final
/// block), as a compressing hop sends per event.
fn deflate_flush(
    c: &mut miniz_oxide::deflate::core::CompressorOxide,
    mut data: &[u8],
    finish: bool,
) -> Vec<u8> {
    use miniz_oxide::{MZFlush, MZStatus};
    let flush = if finish {
        MZFlush::Finish
    } else {
        MZFlush::Sync
    };
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let r = miniz_oxide::deflate::stream::deflate(c, data, &mut buf, flush);
        let status = r.status.expect("deflate");
        data = &data[r.bytes_consumed..];
        out.extend_from_slice(&buf[..r.bytes_written]);
        let done = if finish {
            status == MZStatus::StreamEnd
        } else {
            data.is_empty() && r.bytes_written < buf.len()
        };
        if done {
            return out;
        }
    }
}

/// A compressed body sent in `piece`-byte chunks, 1 ms apart.
fn encoded(
    status: u16,
    content_type: &'static str,
    coding: &'static str,
    body: Vec<u8>,
    piece: usize,
) -> Reply {
    Reply::Pieces {
        status,
        pieces: body.chunks(piece).map(|c| (1, c.to_vec())).collect(),
        headers: vec![("content-type", content_type), ("content-encoding", coding)],
    }
}

fn completion(text: &str) -> Value {
    json!({"id":"c","object":"chat.completion","created":1,"model":"m",
           "choices":[{"index":0,"message":{"role":"assistant","content":text},
                       "logprobs":null,"finish_reason":"stop"}],
           "usage":{"prompt_tokens":3,"completion_tokens":5,"total_tokens":8}})
}

/// Shield builds the client response: no upstream `Content-Encoding`, and a
/// `Content-Length` (when set) that matches the decoded body.
fn assert_plain(headers: &HeaderMap, body: &str) {
    assert!(headers.get("content-encoding").is_none(), "{headers:?}");
    if let Some(n) = headers.get("content-length") {
        assert_eq!(n.to_str().unwrap(), body.len().to_string());
    }
}

/// A hop that compresses although Shield asks for `identity`: gzip,
/// x-gzip, deflate (zlib-wrapped and raw), br and zstd JSON bodies are
/// decoded for chat, embeddings, models and upstream error bodies.
#[tokio::test]
async fn compressed_json_bodies_are_decoded() {
    let h = start("", "", "", Registry::new()).await;
    let text = "Hello from behind a compressing hop";
    let body = completion(text).to_string().into_bytes();
    for (coding, enc) in [
        ("gzip", gz(&body)),
        ("x-gzip", gz(&body)),
        ("deflate", zlib(&body)),
        ("deflate", raw_deflate(&body)),
        ("identity, gzip", gz(&body)),
        ("br", br(&body)),
        ("zstd", zstd(&body)),
    ] {
        h.script(encoded(200, "application/json", coding, enc, 7));
        let (status, headers, out) = h.chat_text(false).await;
        assert_eq!(status, 200, "{coding}: {out}");
        assert_plain(&headers, &out);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["choices"][0]["message"]["content"], text, "{coding}");
    }
    let (hdrs, _) = h.mock.requests.lock().unwrap()[0].clone();
    assert_eq!(hdrs["accept-encoding"], "identity");

    // Embeddings.
    let emb = embeddings_body(3, 64);
    for (coding, enc) in [("gzip", gz(&emb)), ("br", br(&emb)), ("zstd", zstd(&emb))] {
        h.script(encoded(200, "application/json", coding, enc, 512));
        let r = embed(&h).await;
        assert_eq!(r.status(), 200, "{coding}");
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["data"].as_array().unwrap().len(), 3, "{coding}");
    }

    // Models (GET).
    let models = json!({"object":"list","data":[{"id":"m","object":"model","created":1,
                                                 "owned_by":"me"}]});
    h.script(encoded(
        200,
        "application/json",
        "deflate",
        zlib(models.to_string().as_bytes()),
        5,
    ));
    let r = h
        .client
        .get(format!("{}/v1/models", h.url))
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["data"][0]["id"], "m");

    // An upstream error body: decoded, so its safe message passes (D111).
    let err = json!({"error":{"message":"temperature must be non-negative","code":400}});
    h.script(encoded(
        400,
        "application/json",
        "gzip",
        gz(err.to_string().as_bytes()),
        9,
    ));
    let (status, _, out) = h.chat_text(false).await;
    assert_eq!(status, 400, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["error"]["message"], "temperature must be non-negative");
}

/// A compressed SSE stream is decoded incrementally: events split across
/// compressed chunks reach the client whole, both for a body compressed at
/// once (cut into 5-byte pieces; gzip, br, zstd) and for per-event gzip
/// flushes (each flushed block cut in half).
#[tokio::test]
async fn compressed_stream_with_events_split_across_chunks() {
    let h = start("", "", "", Registry::new()).await;
    let mut events = vec![chunk(json!({"role":"assistant"}), Value::Null)];
    for i in 0..20 {
        events.push(content(&format!("w{i} ")));
    }
    events.push(finish());
    events.push(DONE.into());
    let want: String = (0..20).map(|i| format!("w{i} ")).collect();

    let plain = events.concat();
    for (coding, enc) in [
        ("gzip", gz(plain.as_bytes())),
        ("br", br(plain.as_bytes())),
        ("zstd", zstd(plain.as_bytes())),
    ] {
        h.script(encoded(200, "text/event-stream", coding, enc, 5));
        let (status, headers, text) = h.chat_text(true).await;
        assert_eq!(status, 200, "{coding}: {text}");
        assert!(headers.get("content-encoding").is_none());
        assert_eq!(text_of(&text), want, "{coding}");
        assert!(parse_sse(&text).1, "{coding} [DONE]: {text}");
    }

    let mut e = miniz_oxide::deflate::core::CompressorOxide::new(
        miniz_oxide::deflate::core::create_comp_flags_from_zip_params(6, -15, 0),
    );
    let mut pieces = Vec::new();
    for (i, ev) in events.iter().enumerate() {
        let mut block = deflate_flush(&mut e, ev.as_bytes(), false);
        if i == 0 {
            block.splice(0..0, GZIP_HEADER);
        }
        let (a, b) = block.split_at(block.len() / 2);
        pieces.push((1, a.to_vec()));
        pieces.push((1, b.to_vec()));
    }
    let mut tail = deflate_flush(&mut e, b"", true);
    tail.extend(gzip_trailer(events.concat().as_bytes()));
    pieces.push((1, tail));
    h.script(Reply::Pieces {
        status: 200,
        pieces,
        headers: vec![
            ("content-type", "text/event-stream"),
            ("content-encoding", "gzip"),
        ],
    });
    let (status, _, text) = h.chat_text(true).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(text_of(&text), want);
    assert!(parse_sse(&text).1, "[DONE]: {text}");
}

/// A zstd frame keeps its output in the decoder's window until it ends
/// (here: the whole answer), but every decoded block is progress: a
/// generation that takes longer than `idle_timeout_s` in all, with blocks
/// closer together than that, completes instead of ending with
/// `upstream_timeout`.
#[tokio::test]
async fn slow_zstd_stream_with_held_output_is_not_idle() {
    let h = start("  idle_timeout_s: 1\n", "", "", Registry::new()).await;
    let mut events = vec![chunk(json!({"role":"assistant"}), Value::Null)];
    for i in 0..5 {
        events.push(content(&format!("w{i} ")));
    }
    events.push(finish());
    events.push(DONE.into());
    // Magic, Frame_Header_Descriptor 0 (no size, no checksum), a 1 MiB
    // window; then one raw block per event, 400 ms apart (2.8 s in all).
    let mut header = 0xFD2F_B528u32.to_le_bytes().to_vec();
    header.extend([0, (20 - 10) << 3]);
    let mut pieces = vec![(0, header)];
    for (i, ev) in events.iter().enumerate() {
        let last = u32::from(i + 1 == events.len());
        let mut block = ((ev.len() as u32) << 3 | last).to_le_bytes()[..3].to_vec();
        block.extend_from_slice(ev.as_bytes());
        pieces.push((400, block));
    }
    h.script(Reply::Pieces {
        status: 200,
        pieces,
        headers: vec![
            ("content-type", "text/event-stream"),
            ("content-encoding", "zstd"),
        ],
    });
    let (status, _, text) = h.chat_text(true).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(text_of(&text), "w0 w1 w2 w3 w4 ");
    assert!(parse_sse(&text).1, "[DONE]: {text}");
}

/// Decompression bombs: decoded bytes count against `max_response_mb` for
/// a buffered body (502) and against the ratio-capped allowance for a
/// stream (error event after the text that passed).
#[tokio::test]
async fn decompression_bombs_are_cut() {
    let h = start("  max_response_mb: 1\n", "", "", Registry::new()).await;
    let big = format!("{{\"pad\":\"{}\"}}", "a".repeat(4 << 20));
    let enc = gz(big.as_bytes());
    assert!(enc.len() < 64 * 1024, "{}", enc.len());
    h.script(encoded(200, "application/json", "gzip", enc, 1 << 20));
    let (status, _, text) = h.chat_text(false).await;
    assert_eq!(status, 502, "{text}");
    assert!(text.contains("upstream_response_too_large"), "{text}");

    // One event, then 8 MiB of SSE comments from a few KiB (~1000x): over
    // 1 MiB + 256 x the compressed size.
    let mut body = content("Hello");
    body.push_str(&":\n\n".repeat((8 << 20) / 3));
    h.script(encoded(
        200,
        "text/event-stream",
        "gzip",
        gz(body.as_bytes()),
        1 << 20,
    ));
    let (status, _, text) = h.chat_text(true).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(text_of(&text), "Hello");
    assert_error_end(&text, "upstream_response_too_large");
}

/// Codings Shield does not decode (`compress`, two layers) keep the 502
/// `upstream_encoding`; a corrupt gzip body is a 502 when buffered and an
/// error event once a stream has started.
#[tokio::test]
async fn unsupported_or_corrupt_encodings_are_refused() {
    let h = start("", "", "", Registry::new()).await;
    let body = gz(completion("x").to_string().as_bytes());
    for coding in [
        "gzip, br",
        "zstd, zstd",
        "gzip, gzip",
        "compress",
        "identity, x-compress",
    ] {
        for (stream, ct) in [(false, "application/json"), (true, "text/event-stream")] {
            h.script(encoded(200, ct, coding, body.clone(), 1024));
            let (status, _, text) = h.chat_text(stream).await;
            assert_eq!(status, 502, "{coding} stream={stream}: {text}");
            assert!(text.contains("upstream_encoding"), "{text}");
        }
    }
    let corrupt = vec![
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x02,
    ];
    h.script(encoded(
        200,
        "application/json",
        "gzip",
        corrupt.clone(),
        1024,
    ));
    let (status, _, text) = h.chat_text(false).await;
    assert_eq!(status, 502, "{text}");
    assert!(text.contains("upstream_encoding"), "{text}");
    h.script(encoded(200, "text/event-stream", "gzip", corrupt, 1024));
    let (status, _, text) = h.chat_text(true).await;
    assert_eq!(status, 200);
    assert_error_end(&text, "upstream_encoding");

    // Without the header (stripped by a hop), a stream of no events is an
    // error, not an empty success.
    h.script(sse(vec![(0, "\u{1f}\u{8b} binary".into())], End::Clean));
    let (status, _, text) = h.chat_text(true).await;
    assert_eq!(status, 200);
    assert_error_end(&text, "upstream_error");
}

/// Ollama native routes: a gzip NDJSON stream and a deflate JSON answer.
#[tokio::test]
async fn ollama_native_compressed_bodies_are_decoded() {
    let h = start("  flavor: ollama\n", "", "", Registry::new()).await;
    let line = |content: &str, done: bool| {
        let mut v = json!({"model":"m","created_at":"2025-01-01T00:00:00Z",
                           "message":{"role":"assistant","content":content},"done":done});
        if done {
            for (k, n) in [
                ("total_duration", 11),
                ("load_duration", 2),
                ("prompt_eval_count", 7),
                ("prompt_eval_duration", 3),
                ("eval_count", 2),
                ("eval_duration", 5),
            ] {
                v[k] = json!(n);
            }
            v["done_reason"] = json!("stop");
        }
        v
    };
    let ndjson: String = [line("Hel", false), line("lo", false), line("", true)]
        .iter()
        .map(|l| format!("{l}\n"))
        .collect();
    h.script(encoded(
        200,
        "application/x-ndjson",
        "gzip",
        gz(ndjson.as_bytes()),
        3,
    ));
    let r = h
        .post(
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}]}),
        )
        .await;
    assert_eq!(r.status(), 200);
    let headers = r.headers().clone();
    let text = r.text().await.unwrap();
    assert_plain(&headers, &text);
    let lines: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let said: String = lines
        .iter()
        .filter_map(|l| l["message"]["content"].as_str())
        .collect();
    assert_eq!(said, "Hello", "{text}");
    assert_eq!(lines.last().unwrap()["done"], true, "{text}");

    let mut answer = line("", true);
    answer["message"]["content"] = json!("Hello");
    h.script(encoded(
        200,
        "application/json",
        "deflate",
        zlib(answer.to_string().as_bytes()),
        4,
    ));
    let r = h
        .post(
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":false}),
        )
        .await;
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["message"]["content"], "Hello");
}

/// Responses API: a gzip JSON response and a gzip event stream.
#[tokio::test]
async fn responses_api_compressed_bodies_are_decoded() {
    let h = start("", "", "", Registry::new()).await;
    let resp = json!({
        "id": "resp_up1", "object": "response", "created_at": 1_700_000_000,
        "status": "completed", "error": null, "incomplete_details": null, "model": "m",
        "output": [{"type":"message","id":"msg_up","status":"completed","role":"assistant",
                    "content":[{"type":"output_text","text":"Hello world","annotations":[]}]}],
        "usage": {"input_tokens": 5, "input_tokens_details": {"cached_tokens": 0},
                  "output_tokens": 7, "output_tokens_details": {"reasoning_tokens": 0},
                  "total_tokens": 12},
    });
    h.script(encoded(
        200,
        "application/json",
        "gzip",
        gz(resp.to_string().as_bytes()),
        16,
    ));
    let r = h
        .post("/v1/responses", json!({"model":"m","input":"hi"}))
        .await;
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["output"][0]["content"][0]["text"], "Hello world", "{v}");

    let events: String = responses_common::events_for(&resp)
        .iter()
        .map(responses_common::sse)
        .collect();
    h.script(encoded(
        200,
        "text/event-stream",
        "gzip",
        gz(events.as_bytes()),
        9,
    ));
    let r = h
        .post(
            "/v1/responses",
            json!({"model":"m","input":"hi","stream":true}),
        )
        .await;
    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap();
    let evs = responses_common::parse_events(&text);
    assert_eq!(responses_common::delta_text(&evs), "Hello world", "{text}");
    assert_eq!(
        responses_common::last(&evs)["type"],
        "response.completed",
        "{text}"
    );
}

// ---------------------------------------------------------------- 5. bodies

fn embeddings_body(vectors: usize, dims: usize) -> Vec<u8> {
    let mut s = String::from("{\"object\":\"list\",\"data\":[");
    for i in 0..vectors {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"object\":\"embedding\",\"index\":{i},\"extra\":\"x\",\"embedding\":["
        ));
        for d in 0..dims {
            if d > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{:.9}",
                ((i * 31 + d) % 1000) as f64 / 1000.0 - 0.5
            ));
        }
        s.push_str("]}");
    }
    s.push_str(
        "],\"model\":\"upstream-internal\",\"usage\":{\"prompt_tokens\":5,\"total_tokens\":5}}",
    );
    s.into_bytes()
}

fn embed_reply(body: Vec<u8>) -> Reply {
    Reply::Raw {
        delay_ms: 0,
        status: 200,
        body,
        headers: vec![("content-type", "application/json")],
    }
}

async fn embed(h: &H) -> reqwest::Response {
    h.post("/v1/embeddings", json!({"model":"m","input":"hi"}))
        .await
}

/// An embeddings response over the old fixed 32 MiB limit passes (default
/// `max_response_mb: 64`), rebuilt from the allowlist with the numbers
/// unchanged; a body over `max_response_mb` gets a specific 502.
#[tokio::test]
async fn large_embeddings_response_passes() {
    let h = start("", "", "", Registry::new()).await;
    let body = embeddings_body(700, 4096);
    assert!(body.len() > 32 * 1024 * 1024, "{}", body.len());
    let want: Value = serde_json::from_slice(&body).unwrap();
    h.script(embed_reply(body));
    let resp = embed(&h).await;
    assert_eq!(resp.status(), 200);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["model"], "m");
    assert_eq!(v["data"].as_array().unwrap().len(), 700);
    assert!(v["data"][0].get("extra").is_none());
    assert_eq!(v["data"][699]["embedding"], want["data"][699]["embedding"]);
    assert_eq!(v["usage"]["total_tokens"], 5);

    let h = start("  max_response_mb: 1\n", "", "", Registry::new()).await;
    h.script(embed_reply(embeddings_body(60, 4096)));
    let resp = embed(&h).await;
    assert_eq!(resp.status(), 502);
    assert!(resp
        .text()
        .await
        .unwrap()
        .contains("upstream_response_too_large"));
}

/// Two bodies that do not fit the buffered-response budget together: the
/// second waits, then gets 503 with `Retry-After` (not 502); the budget is
/// released afterwards.
#[tokio::test]
async fn response_budget_exhaustion_is_503() {
    let body = embeddings_body(110, 1024);
    let len = body.len();
    assert!(len > 1024 * 1024 && len < 2 * 1024 * 1024, "{len}");
    // A dedicated upstream with a declared length: the first reply
    // trickles for ~16 s (holding ~1.5 of 2 MiB), later ones are fast.
    let slow = Arc::new(AtomicBool::new(true));
    let app = Router::new().route(
        "/v1/embeddings",
        post(move || {
            let body = body.clone();
            let slow = slow.swap(false, Ordering::SeqCst);
            async move {
                let parts: Vec<Bytes> =
                    body.chunks(96 * 1024).map(Bytes::copy_from_slice).collect();
                let s = futures::stream::iter(parts).then(move |p| async move {
                    if slow {
                        tokio::time::sleep(Duration::from_millis(1000)).await;
                    }
                    Ok::<_, Infallible>(p)
                });
                let mut r = Response::new(Body::from_stream(s));
                r.headers_mut()
                    .insert("content-type", "application/json".parse().unwrap());
                r.headers_mut()
                    .insert("content-length", body.len().to_string().parse().unwrap());
                r
            }
        }),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let (addr, _sink, _tx) = shield_for(
        up,
        "  max_buffered_response_mb: 2\n  idle_timeout_s: 30\n",
        "",
        "",
        Registry::new(),
    )
    .await;
    let client = shield_proxy::tls::http_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let send = || {
        client
            .post(format!("http://{addr}/v1/embeddings"))
            .bearer_auth(CLIENT_KEY)
            .json(&json!({"model":"m","input":"hi"}))
            .send()
    };
    let first = tokio::spawn(send());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t0 = Instant::now();
    let second = send().await.unwrap();
    assert_eq!(second.status(), 503);
    assert!(t0.elapsed() >= Duration::from_secs(9), "{:?}", t0.elapsed());
    assert!(second.headers().contains_key("retry-after"));
    assert!(second.text().await.unwrap().contains("overloaded"));
    let first = first.await.unwrap().unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(send().await.unwrap().status(), 200);
}

/// A plain stream through the harness: unchanged, no events.
#[tokio::test]
async fn plain_stream_is_unchanged() {
    let h = start("", "", "", Registry::new()).await;
    h.script(sse(
        vec![(0, content("hi")), (0, finish()), (0, DONE.into())],
        End::Clean,
    ));
    let (status, _, text) = h.chat_text(true).await;
    assert_eq!(status, 200);
    assert_eq!(text_of(&text), "hi");
    assert!(h.sink.events().is_empty());
}
