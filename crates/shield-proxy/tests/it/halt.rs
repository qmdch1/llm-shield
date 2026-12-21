//! Kill switch in the proxy: new requests refused by scope and target
//! (English and Korean texts), plain chat going on under an `agents`
//! halt, requests waiting for an inspection slot or in inspection
//! refused, streamed and buffered answers in flight ended within about a
//! second with the upstream connection dropped, a new block ending the
//! blocked client's answers the same way, and halts kept across a reload.
//!
//! The halt state here is a test switch behind the same trait as the
//! binary's `HaltBoard` (tested in `shield-block`).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use shield_core::{
    Detector, DetectorError, Finding, HaltHit, HaltObserver, HaltScope, HaltSubject, HaltSwitch,
    HaltTarget, InspectCtx, Principal, Registry, Stage,
};
use tokio::net::TcpListener;

use crate::common::{chat_body, start, start_with, TestBlockList, CLIENT_KEY};

/// A halt switch for tests: at most one halt, of the service or a key.
#[derive(Default)]
struct TestHalts {
    halt: Mutex<Option<(Option<String>, HaltScope)>>,
    observers: Mutex<Vec<HaltObserver>>,
    generation: AtomicU64,
    refused: AtomicU64,
}

impl TestHalts {
    /// Halts `key` (`None`: the service) in `scope`, or nothing.
    fn set(&self, halt: Option<(Option<&str>, HaltScope)>) {
        *self.halt.lock().unwrap() = halt.map(|(k, s)| (k.map(str::to_string), s));
        self.wake();
    }

    /// What the binary does when a block is applied.
    fn wake(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let observers = self.observers.lock().unwrap().clone();
        let gone: Vec<HaltObserver> = observers.into_iter().filter(|o| !o()).collect();
        self.observers
            .lock()
            .unwrap()
            .retain(|o| !gone.iter().any(|g| Arc::ptr_eq(g, o)));
    }
}

impl HaltSwitch for TestHalts {
    fn check(&self, who: &HaltSubject<'_>, agentic: bool) -> Option<HaltHit> {
        let (key, scope) = self.halt.lock().unwrap().clone()?;
        if scope == HaltScope::Agents && !agentic {
            return None;
        }
        let target = match key {
            None => HaltTarget::Global,
            Some(k) if who.key_id == Some(k.as_str()) => HaltTarget::Principal(Principal::Key(k)),
            Some(_) => return None,
        };
        Some(HaltHit { target, scope })
    }
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }
    fn observe(&self, o: HaltObserver) {
        self.observers.lock().unwrap().push(o);
    }
    fn refused(&self, _hit: &HaltHit) {
        self.refused.fetch_add(1, Ordering::SeqCst);
    }
}

fn halts() -> Arc<TestHalts> {
    Arc::new(TestHalts::default())
}

async fn error_of(r: reqwest::Response) -> (u16, Value) {
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

fn tools_body(stream: bool) -> Value {
    json!({"model": "m", "stream": stream,
        "messages": [{"role": "user", "content": "what is the weather"}],
        "tools": [{"type": "function", "function": {"name": "weather", "parameters": {"type": "object"}}}]})
}

#[tokio::test]
async fn new_requests_are_refused_by_scope_and_target() {
    let h = halts();
    let reg = h.clone();
    let s = start(|y| y, move |r: Registry| r.with_halts(reg)).await;

    // The whole service: every request, before the upstream sees it.
    h.set(Some((None, HaltScope::All)));
    let (status, e) = error_of(s.chat(chat_body("hello", false)).await).await;
    assert_eq!(status, 403);
    assert_eq!(e["error"]["code"], "service_halted", "{e}");
    assert_eq!(e["error"]["type"], "invalid_request_error");
    assert_eq!(e["error"]["message"], shield_config::HALTED_EN);
    let models = s
        .client
        .get(format!("{}/v1/models", s.url))
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(models.status().as_u16(), 403, "every API request");
    assert_eq!(s.mock.hits(), 0, "nothing reached the upstream");

    // Agent traffic only: plain chat goes on; tools, tool calls and tool
    // results are refused.
    h.set(Some((None, HaltScope::Agents)));
    assert_eq!(
        s.chat(chat_body("hello", false)).await.status().as_u16(),
        200
    );
    let (status, e) = error_of(s.chat(tools_body(false)).await).await;
    assert_eq!(status, 403);
    assert_eq!(e["error"]["code"], "agents_halted", "{e}");
    assert_eq!(e["error"]["message"], shield_config::AGENTS_HALTED_EN);
    let tool_result = json!({"model": "m", "messages": [
        {"role": "user", "content": "weather?"},
        {"role": "assistant", "content": null, "tool_calls": [{"id": "c1", "type": "function",
            "function": {"name": "weather", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "sunny"}]});
    assert_eq!(error_of(s.chat(tool_result).await).await.0, 403);
    // Tools and calls written into the text (a Hermes-style agent).
    let text_tools = json!({"model": "m", "messages": [
        {"role": "system", "content": "You may call functions. Signatures are within \
            <tools></tools> XML tags."},
        {"role": "user", "content": "weather?"},
        {"role": "assistant", "content": "<tool_call>\n{\"name\": \"weather\", \
            \"arguments\": {}}\n</tool_call>"},
        {"role": "user", "content": "<tool_response>\nsunny\n</tool_response>"}]});
    let (status, e) = error_of(s.chat(text_tools).await).await;
    assert_eq!(
        (status, &e["error"]["code"]),
        (403, &json!("agents_halted")),
        "{e}"
    );
    let hits = s.mock.hits();

    // One key: its requests only.
    h.set(Some((Some("test-key"), HaltScope::All)));
    assert_eq!(
        s.chat(chat_body("hello", false)).await.status().as_u16(),
        403
    );
    let other = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .bearer_auth("limited-key-456")
        .json(&chat_body("hello", false))
        .send()
        .await
        .unwrap();
    assert_eq!(other.status().as_u16(), 200, "another key is served");

    // Released: served again.
    h.set(None);
    assert_eq!(s.chat(tools_body(false)).await.status().as_u16(), 200);
    assert_eq!(s.mock.hits(), hits + 2);
    assert!(
        h.refused.load(Ordering::SeqCst) >= 4,
        "refusals are counted"
    );
}

#[tokio::test]
async fn the_refusal_is_in_the_configured_language() {
    let h = halts();
    let reg = h.clone();
    let s = start(
        |y| format!("{y}messages:\n  language: ko\n  contact: \"보안팀 내선 1234\"\n"),
        move |r: Registry| r.with_halts(reg),
    )
    .await;
    h.set(Some((None, HaltScope::All)));
    let (_, e) = error_of(s.chat(chat_body("hello", false)).await).await;
    let text = e["error"]["message"].as_str().unwrap();
    assert!(text.starts_with(shield_config::HALTED_KO), "{text}");
    assert!(text.contains("보안팀 내선 1234"), "{text}");
    h.set(Some((None, HaltScope::Agents)));
    let (_, e) = error_of(s.chat(tools_body(false)).await).await;
    assert!(e["error"]["message"]
        .as_str()
        .unwrap()
        .starts_with(shield_config::AGENTS_HALTED_KO));
}

// ------------------------------------------------------------ answers in flight

/// An upstream that answers slowly and without end: the first piece at
/// once, then one every 50 ms, until the proxy drops the connection
/// (`dropped` is set when its body is dropped).
#[derive(Default, Clone)]
struct Slow {
    dropped: Arc<AtomicBool>,
    requests: Arc<AtomicU64>,
}

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

async fn slow_chat(State(s): State<Slow>, Json(body): Json<Value>) -> Response {
    s.requests.fetch_add(1, Ordering::SeqCst);
    let stream = body["stream"] == json!(true);
    let chunk = |text: &str| {
        let c = json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1,
            "model": "m", "choices": [{"index": 0, "delta": {"content": text},
            "finish_reason": null}]});
        format!("data: {c}\n\n")
    };
    let first = if stream {
        chunk("Hello")
    } else {
        "{\"id\":\"chatcmpl-1\",\"object\":\"chat.completion\",\"created\":1,\"model\":\"m\",\
         \"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"Hello"
            .to_string()
    };
    let more = if stream { chunk(".") } else { ".".to_string() };
    let guard = DropFlag(s.dropped.clone());
    let body = futures::stream::unfold((0u32, guard), move |(i, g)| {
        let piece = if i == 0 { first.clone() } else { more.clone() };
        async move {
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Some((Ok::<_, Infallible>(Bytes::from(piece)), (i + 1, g)))
        }
    });
    let ct = if stream {
        "text/event-stream"
    } else {
        "application/json"
    };
    ([("content-type", ct)], Body::from_stream(body)).into_response()
}

async fn start_slow() -> (SocketAddr, Slow) {
    let s = Slow::default();
    let app = Router::new()
        .route("/v1/chat/completions", post(slow_chat))
        .with_state(s.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, s)
}

/// Points the configuration at the slow upstream.
fn to(addr: SocketAddr) -> impl FnOnce(String) -> String {
    move |y: String| {
        let start = y.find("url: \"http://").unwrap() + "url: \"".len();
        let end = start + y[start..].find('"').unwrap();
        format!("{}http://{addr}{}", &y[..start], &y[end..])
    }
}

async fn eventually(what: &str, timeout: Duration, f: impl Fn() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Reads a streamed answer until its first content arrived.
async fn first_chunk(r: &mut reqwest::Response) -> String {
    let mut text = String::new();
    while !text.contains("Hello") {
        let c = tokio::time::timeout(Duration::from_secs(5), r.chunk())
            .await
            .expect("first chunk in time")
            .unwrap()
            .expect("a chunk");
        text.push_str(&String::from_utf8_lossy(&c));
    }
    text
}

/// The rest of a streamed answer; panics if it does not end within `limit`.
async fn rest(r: &mut reqwest::Response, limit: Duration) -> String {
    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        match tokio::time::timeout_at(deadline, r.chunk()).await {
            Err(_) => panic!("the stream did not end within {limit:?}: {text}"),
            Ok(Ok(Some(c))) => text.push_str(&String::from_utf8_lossy(&c)),
            Ok(Ok(None)) | Ok(Err(_)) => return text,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_answer_is_ended_and_the_upstream_dropped() {
    let (up, slow) = start_slow().await;
    let h = halts();
    let reg = h.clone();
    let s = start(to(up), move |r: Registry| r.with_halts(reg)).await;

    let mut r = s.chat(chat_body("hello", true)).await;
    assert_eq!(r.status().as_u16(), 200);
    first_chunk(&mut r).await;
    assert!(!slow.dropped.load(Ordering::SeqCst));

    let at = Instant::now();
    h.set(Some((None, HaltScope::All)));
    let tail = rest(&mut r, Duration::from_secs(2)).await;
    assert!(
        at.elapsed() < Duration::from_secs(1),
        "ended at once: {:?}",
        at.elapsed()
    );
    assert!(
        tail.contains("service_halted"),
        "an error event says why: {tail}"
    );
    assert!(tail.contains(shield_config::HALTED_EN), "{tail}");
    eventually(
        "upstream connection dropped",
        Duration::from_secs(2),
        || slow.dropped.load(Ordering::SeqCst),
    )
    .await;
}

/// An upstream that streams as fast as it is read, until the proxy drops
/// the connection (`dropped`); `sent` counts the bytes it produced.
#[derive(Default, Clone)]
struct Fast {
    dropped: Arc<AtomicBool>,
    sent: Arc<AtomicU64>,
}

async fn fast_chat(State(s): State<Fast>) -> Response {
    let guard = DropFlag(s.dropped.clone());
    let words = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliett", "kilo", "lima", "mike", "november", "oscar", "papa",
    ];
    let body = futures::stream::unfold((0u64, guard), move |(i, g)| async move {
        // Text that does not repeat (the loop breaker stays out of it).
        let mut x = i.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let mut text = String::with_capacity(4200);
        while text.len() < 4096 {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            text.push_str(words[(x >> 60) as usize]);
            text.push(' ');
        }
        let c = json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1,
            "model": "m", "choices": [{"index": 0, "delta": {"content": text},
            "finish_reason": null}]});
        let piece = format!("data: {c}\n\n");
        tokio::task::yield_now().await;
        Some((Ok::<_, Infallible>(Bytes::from(piece)), (i + 1, g)))
    });
    let sent = s.sent.clone();
    let body = futures::StreamExt::inspect(body, move |b| {
        if let Ok(b) = b {
            sent.fetch_add(b.len() as u64, Ordering::SeqCst);
        }
    });
    (
        [("content-type", "text/event-stream")],
        Body::from_stream(body),
    )
        .into_response()
}

/// A halt drops the upstream connection of a streamed answer at once,
/// whatever the client does with the stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_halt_drops_the_upstream_without_waiting_for_the_client() {
    let fast = Fast::default();
    let app = Router::new()
        .route("/v1/chat/completions", post(fast_chat))
        .with_state(fast.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let h = halts();
    let reg = h.clone();
    let s = start(
        |y| format!("{}stream:\n  client_stall_s: 120\n", to(up)(y)),
        move |r: Registry| r.with_halts(reg),
    )
    .await;

    // The client reads the head and one chunk, then nothing.
    let mut r = s.chat(chat_body("hello", true)).await;
    assert_eq!(r.status().as_u16(), 200);
    let first = tokio::time::timeout(Duration::from_secs(5), r.chunk())
        .await
        .expect("first chunk in time")
        .unwrap();
    assert!(first.is_some());
    // Wait until every buffer between the upstream and the client is full:
    // the upstream is no longer read.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last = fast.sent.load(Ordering::SeqCst);
    loop {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let now = fast.sent.load(Ordering::SeqCst);
        if now == last {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the upstream is still read: {now} bytes"
        );
        last = now;
    }
    assert!(!fast.dropped.load(Ordering::SeqCst));

    let at = Instant::now();
    h.set(Some((None, HaltScope::All)));
    eventually(
        "upstream connection dropped",
        Duration::from_secs(2),
        || fast.dropped.load(Ordering::SeqCst),
    )
    .await;
    assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
    // The stream ends with the halt's error.
    let tail = rest(&mut r, Duration::from_secs(10)).await;
    assert!(
        tail.contains("service_halted"),
        "{}",
        &tail[tail.len().saturating_sub(400)..]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agents_halt_ends_agent_answers_only() {
    let (up, slow) = start_slow().await;
    let h = halts();
    let reg = h.clone();
    let s = start(to(up), move |r: Registry| r.with_halts(reg)).await;

    let mut plain = s.chat(chat_body("hello", true)).await;
    first_chunk(&mut plain).await;
    let mut agent = s.chat(tools_body(true)).await;
    assert_eq!(agent.status().as_u16(), 200);
    first_chunk(&mut agent).await;

    h.set(Some((None, HaltScope::Agents)));
    let tail = rest(&mut agent, Duration::from_secs(2)).await;
    assert!(tail.contains("agents_halted"), "{tail}");
    // The plain chat goes on.
    let more = tokio::time::timeout(Duration::from_millis(500), plain.chunk())
        .await
        .expect("plain chat still streams")
        .unwrap();
    assert!(more.is_some());
    assert_eq!(slow.requests.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_buffered_answer_is_replaced_by_the_refusal() {
    let (up, slow) = start_slow().await;
    let h = halts();
    let reg = h.clone();
    let s = start(to(up), move |r: Registry| r.with_halts(reg)).await;

    let req = s
        .post("/v1/chat/completions")
        .json(&chat_body("hello", false))
        .send();
    let pending = tokio::spawn(async move { error_of(req.await.unwrap()).await });
    eventually("the upstream answers", Duration::from_secs(5), || {
        slow.requests.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let at = Instant::now();
    h.set(Some((Some("test-key"), HaltScope::All)));
    let (status, e) = tokio::time::timeout(Duration::from_secs(2), pending)
        .await
        .expect("answered at once")
        .unwrap();
    assert!(at.elapsed() < Duration::from_secs(1), "{:?}", at.elapsed());
    assert_eq!(status, 403);
    assert_eq!(e["error"]["code"], "service_halted", "{e}");
    eventually(
        "upstream connection dropped",
        Duration::from_secs(2),
        || slow.dropped.load(Ordering::SeqCst),
    )
    .await;
}

/// Sleeps (without holding a thread) before finding nothing.
struct SlowDetector;

#[async_trait]
impl Detector for SlowDetector {
    fn id(&self) -> &'static str {
        "test.slow_async"
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt]
    }
    async fn inspect(&self, _ctx: &InspectCtx, _text: &str) -> Result<Vec<Finding>, DetectorError> {
        tokio::time::sleep(Duration::from_secs(3)).await;
        Ok(Vec::new())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_in_inspection_or_waiting_for_a_slot_are_refused() {
    let h = halts();
    let reg = h.clone();
    let s = start(
        |y| {
            y.replace("detector_timeout_ms: 300", "detector_timeout_ms: 10000")
                .replace("inbound:\n", "inbound:\n  inspect_concurrency: 1\n")
        },
        move |r: Registry| r.with_halts(reg).with_detector(Arc::new(SlowDetector)),
    )
    .await;
    let spawn = |text: &str| {
        let req = s
            .post("/v1/chat/completions")
            .json(&chat_body(text, false))
            .send();
        tokio::spawn(async move { error_of(req.await.unwrap()).await })
    };
    let first = spawn("first");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let queued = spawn("second");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let at = Instant::now();
    h.set(Some((None, HaltScope::All)));
    for (what, task) in [("in inspection", first), ("waiting for a slot", queued)] {
        let (status, e) = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap_or_else(|_| panic!("{what}: not refused in time"))
            .unwrap();
        assert_eq!(status, 403, "{what}: {e}");
        assert_eq!(e["error"]["code"], "service_halted", "{what}");
    }
    assert!(at.elapsed() < Duration::from_secs(1), "{:?}", at.elapsed());
    assert_eq!(s.mock.hits(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_block_ends_the_clients_answers_in_flight() {
    let (up, slow) = start_slow().await;
    let h = halts();
    let blocks = Arc::new(TestBlockList::default());
    let (reg, bl) = (h.clone(), blocks.clone());
    let s = start(to(up), move |r: Registry| {
        r.with_halts(reg).with_blocklist(bl)
    })
    .await;

    let mut r = s.chat(chat_body("hello", true)).await;
    first_chunk(&mut r).await;
    // The binary wakes the switch when a block is applied.
    *blocks.blocked_ip.lock().unwrap() = Some("127.0.0.1".parse().unwrap());
    h.wake();
    let tail = rest(&mut r, Duration::from_secs(2)).await;
    assert!(tail.contains("request_blocked"), "{tail}");
    assert!(!tail.contains("service_halted"));
    eventually(
        "upstream connection dropped",
        Duration::from_secs(2),
        || slow.dropped.load(Ordering::SeqCst),
    )
    .await;
    // Not blocked: a wake-up changes nothing.
    *blocks.blocked_ip.lock().unwrap() = None;
    let mut r = s.chat(chat_body("hello", true)).await;
    first_chunk(&mut r).await;
    h.wake();
    let more = tokio::time::timeout(Duration::from_millis(500), r.chunk())
        .await
        .expect("still streaming")
        .unwrap();
    assert!(more.is_some());
}

/// With `auth.required: false`, a request without credentials is named by
/// its address: a new block of that address ends its answer in flight,
/// as it refuses the next request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_address_block_ends_anonymous_answers_in_flight() {
    let (up, slow) = start_slow().await;
    let h = halts();
    let blocks = Arc::new(TestBlockList::default());
    let (reg, bl) = (h.clone(), blocks.clone());
    let route = to(up);
    let s = start(
        move |y| route(y).replace("auth:\n  keys:", "auth:\n  required: false\n  keys:"),
        move |r: Registry| r.with_halts(reg).with_blocklist(bl),
    )
    .await;

    let mut r = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .json(&chat_body("hello", true))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    first_chunk(&mut r).await;
    *blocks.blocked_ip.lock().unwrap() = Some("127.0.0.1".parse().unwrap());
    h.wake();
    let tail = rest(&mut r, Duration::from_secs(2)).await;
    assert!(tail.contains("request_blocked"), "{tail}");
    eventually(
        "upstream connection dropped",
        Duration::from_secs(2),
        || slow.dropped.load(Ordering::SeqCst),
    )
    .await;
}

#[tokio::test]
async fn a_halt_stays_across_a_reload() {
    let h = halts();
    let reg = h.clone();
    let s = start_with(|y| y, move |r: Registry| r.with_halts(reg), |_| {}, |st| st).await;
    h.set(Some((None, HaltScope::All)));
    let current = s.state.clone();
    let carried = shield_proxy::reload::carry_registry(current.registry(), Registry::new());
    let next = current
        .reconfigured(Arc::new(current.config().clone()), carried)
        .expect("reconfigured");
    let who = HaltSubject {
        ip: None,
        key_id: Some("test-key"),
        user_id: None,
    };
    assert!(
        next.registry().halts.check(&who, false).is_some(),
        "carried over"
    );
    h.set(None);
    assert!(next.registry().halts.check(&who, false).is_none());
}

/// The autonomy budget (`halt.budget`).
mod autonomy;
