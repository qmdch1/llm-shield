//! Transport-level hardening of the inbound listener: canonical
//! (IPv4-mapped) peer addresses, connection limits, HTTP/2 idle / age /
//! stream-flood handling, slow request bodies, refused protocol upgrades and
//! the upstream request-id echo.
use crate::common;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use common::*;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use shield_config::Config;
use shield_core::{MemorySink, Registry, SecurityEvent};
use shield_proxy::{AppState, ConnInfo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

// ---------------------------------------------------------------- helpers

/// Inserts `inbound` keys (two-space indented lines) and appends top-level
/// YAML (e.g. an `auto_block:` section) to the base test config.
fn yaml(upstream: SocketAddr, inbound: &str, top: &str) -> String {
    base_yaml(upstream).replace("inbound:\n", &format!("inbound:\n{inbound}")) + top
}

/// An `AppState` over a mock upstream, for driving the router directly with
/// an injected peer address (no listener).
async fn app(inbound: &str, top: &str) -> (AppState, MemorySink) {
    let (up, _mock) = start_mock().await;
    let config =
        Arc::new(Config::from_yaml_str_with(&yaml(up, inbound, top), |_| None).expect("config"));
    let sink = MemorySink::new();
    let state = AppState::new(config, Registry::new().with_sink(Arc::new(sink.clone()))).unwrap();
    (state, sink)
}

/// `GET /v1/models` through the router as if it came from `peer`.
async fn models_from(state: &AppState, peer: &str, xff: Option<&str>) -> StatusCode {
    let mut req =
        Request::get("/v1/models").header("authorization", format!("Bearer {CLIENT_KEY}"));
    if let Some(x) = xff {
        req = req.header("x-forwarded-for", x);
    }
    let mut req = req.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnInfo {
        peer: peer.parse().unwrap(),
        tls: false,
    });
    state.router().oneshot(req).await.unwrap().status()
}

fn rule_events(sink: &MemorySink, rule: &str) -> Vec<SecurityEvent> {
    sink.events()
        .into_iter()
        .filter(|e| e.findings.iter().any(|f| f.rule_id == rule))
        .collect()
}

/// Edits the `inbound:` section of the base config.
fn inbound(extra: &'static str) -> impl FnOnce(String) -> String {
    move |y| y.replace("inbound:\n", &format!("inbound:\n{extra}"))
}

fn addr(s: &Shield) -> String {
    s.url.trim_start_matches("http://").to_string()
}

/// Reads until EOF or `wait`; returns what was read and whether the peer
/// closed the connection.
async fn read_until_close(c: &mut TcpStream, wait: Duration) -> (String, bool) {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, c.read(&mut buf)).await {
            Err(_) => return (String::from_utf8_lossy(&out).into_owned(), false),
            Ok(Ok(0)) | Ok(Err(_)) => return (String::from_utf8_lossy(&out).into_owned(), true),
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
}

type H2Body = BoxBody<Bytes, Infallible>;

/// An HTTP/2 prior-knowledge (h2c) client connection. `hyper`'s client
/// half is enabled in this build by `reqwest`'s dependency on it.
async fn h2_connect(
    addr: &str,
) -> (
    hyper::client::conn::http2::SendRequest<H2Body>,
    tokio::task::JoinHandle<Result<(), hyper::Error>>,
) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .expect("h2 handshake");
    (send, tokio::spawn(conn))
}

// ---------------------------------------------------------------- 2. connections

/// At `max_connections` the listener stops accepting; a waiting connection
/// is served once another one closes, and one aggregated event is emitted.
#[tokio::test]
async fn global_connection_cap_pauses_accept() {
    let s = start(inbound("  http: { max_connections: 1 }\n"), |r| r).await;
    let holder = TcpStream::connect(addr(&s)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut waiting = TcpStream::connect(addr(&s)).await.unwrap();
    waiting
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(300), waiting.read(&mut buf))
            .await
            .is_err(),
        "second connection must wait while the first is open"
    );
    drop(holder);
    let n = tokio::time::timeout(Duration::from_secs(2), waiting.read(&mut buf))
        .await
        .expect("served after a slot frees up")
        .unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    let evs = s
        .events_where(|e| e.findings.iter().any(|f| f.rule_id == "max_connections"))
        .await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].stage, shield_core::Stage::Transport);
}

/// Per-IP cap: excess connections are closed; their events are aggregated
/// (one per address per window), not one per connection.
#[tokio::test]
async fn per_ip_cap_event_is_aggregated() {
    let s = start(inbound("  http: { max_connections_per_ip: 1 }\n"), |r| r).await;
    let _holder = TcpStream::connect(addr(&s)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    for _ in 0..5 {
        let mut c = TcpStream::connect(addr(&s)).await.unwrap();
        let (_, closed) = read_until_close(&mut c, Duration::from_secs(2)).await;
        assert!(closed);
    }
    let evs = s
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.rule_id == "max_connections_per_ip")
        })
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        rule_events(&s.sink, "max_connections_per_ip").len(),
        1,
        "{evs:?}"
    );
    assert_eq!(evs[0].source.peer_ip.to_string(), "127.0.0.1");
}

/// HTTP/2: a connection without an open stream is closed after
/// `http2_idle_timeout_s`; a stream that stays open longer is not cut.
#[tokio::test]
async fn h2_idle_connection_is_closed_but_open_stream_is_not() {
    let s = start(
        inbound("  http: { allow_h2c: true, http2_idle_timeout_s: 1 }\n"),
        |r| r,
    )
    .await;
    let a = addr(&s);
    let (mut send, conn) = h2_connect(&a).await;

    // A request whose body stays open for 1.6 s (longer than the idle
    // timeout) completes normally.
    let (mut tx, rx) = futures::channel::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
    let body = serde_json::to_vec(&chat_body("hi", false)).unwrap();
    let req = Request::post(format!("http://{a}/v1/chat/completions"))
        .header("authorization", format!("Bearer {CLIENT_KEY}"))
        .header("content-type", "application/json")
        .body(StreamBody::new(rx).boxed())
        .unwrap();
    let pending = tokio::spawn(send.send_request(req));
    use futures::SinkExt;
    let (head, rest) = body.split_at(5);
    tx.send(Ok(Frame::data(Bytes::copy_from_slice(head))))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1600)).await;
    tx.send(Ok(Frame::data(Bytes::copy_from_slice(rest))))
        .await
        .unwrap();
    drop(tx);
    let resp = pending.await.unwrap().expect("stream not reset");
    assert_eq!(resp.status(), 200);
    let _ = resp.into_body().collect().await.unwrap();

    // Now idle: closed (GOAWAY) after about one timeout.
    let t0 = Instant::now();
    tokio::time::timeout(Duration::from_secs(3), conn)
        .await
        .expect("idle connection closed")
        .unwrap()
        .unwrap();
    let idle = t0.elapsed();
    assert!(
        idle >= Duration::from_millis(700),
        "closed too early: {idle:?}"
    );
}

/// `max_connection_age_s`: the connection is closed gracefully; the request
/// in flight when the age is reached still completes.
#[tokio::test]
async fn max_connection_age_lets_inflight_request_finish() {
    let s = start(
        inbound("  http: { max_connection_age_s: 1, http2_idle_timeout_s: 0 }\n"),
        |r| r,
    )
    .await;
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    let body = serde_json::to_string(&chat_body("hi", false)).unwrap();
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {CLIENT_KEY}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    c.write_all(head.as_bytes()).await.unwrap();
    c.write_all(&body.as_bytes()[..5]).await.unwrap();
    // The age is reached while the body is still being sent.
    tokio::time::sleep(Duration::from_millis(1400)).await;
    c.write_all(&body.as_bytes()[5..]).await.unwrap();
    let (reply, closed) = read_until_close(&mut c, Duration::from_secs(2)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(closed, "connection closed after the in-flight request");

    // A fresh idle keep-alive connection is closed at its age as well.
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    c.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let t0 = Instant::now();
    let (reply, closed) = read_until_close(&mut c, Duration::from_secs(3)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(closed);
    assert!(
        t0.elapsed() >= Duration::from_millis(700),
        "{:?}",
        t0.elapsed()
    );
}

/// Slow POST: a body that falls below `min_body_rate_bps` after the 5 s
/// grace gets 408 and an aggregated transport event, well before
/// `body_read_timeout_s`. (Paused clock: no real waiting.)
#[tokio::test(start_paused = true)]
async fn slow_body_below_min_rate_gets_408() {
    let s = start(
        inbound("  http: { min_body_rate_bps: 100, body_read_timeout_s: 60 }\n"),
        |r| r,
    )
    .await;
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    let head = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {CLIENT_KEY}\r\n\
         Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n{{\"model\""
    );
    c.write_all(head.as_bytes()).await.unwrap();
    let t0 = tokio::time::Instant::now();
    let mut buf = vec![0u8; 1024];
    // The paused clock jumps to the next timer whenever the runtime waits
    // on real socket I/O, so under load the client may only see the reply
    // after virtual time has moved on: no upper bound on `waited` here.
    // `body_rate_too_low` (not a body timeout) proves the rate check cut
    // the request at the grace period, before `body_read_timeout_s`.
    let n = tokio::time::timeout(Duration::from_secs(3600), c.read(&mut buf))
        .await
        .expect("reply")
        .unwrap();
    let reply = String::from_utf8_lossy(&buf[..n]);
    assert!(reply.starts_with("HTTP/1.1 408"), "{reply}");
    assert!(t0.elapsed() >= Duration::from_secs(5), "{:?}", t0.elapsed());
    let evs = rule_events(&s.sink, "body_rate_too_low");
    assert_eq!(evs.len(), 1);
}

// ---------------------------------------------------------------- 1. IPv4-mapped peers

/// `ip_deny` / `ip_allow` with IPv4 nets must hold for an IPv4 client that a
/// dual-stack listener reports as `::ffff:a.b.c.d`, and nets written in
/// mapped form must hold for plain IPv4 peers.
#[tokio::test]
async fn ip_lists_match_ipv4_mapped_peers() {
    const MAPPED: &str = "[::ffff:127.0.0.1]:40000";
    const V4: &str = "127.0.0.1:40000";

    let (s, sink) = app("  ip_deny: [\"127.0.0.0/8\"]\n", "").await;
    assert_eq!(models_from(&s, MAPPED, None).await, StatusCode::FORBIDDEN);
    let ev = &rule_events(&sink, "ip_denied")[0];
    assert_eq!(ev.source.peer_ip.to_string(), "127.0.0.1");
    assert_eq!(ev.source.client_ip.to_string(), "127.0.0.1");

    let (s, _) = app("  ip_deny: [\"::ffff:127.0.0.1/128\"]\n", "").await;
    assert_eq!(models_from(&s, V4, None).await, StatusCode::FORBIDDEN);
    assert_eq!(models_from(&s, MAPPED, None).await, StatusCode::FORBIDDEN);

    let (s, _) = app("  ip_allow: [\"127.0.0.0/8\"]\n", "").await;
    assert_eq!(models_from(&s, MAPPED, None).await, StatusCode::OK);
    assert_eq!(models_from(&s, V4, None).await, StatusCode::OK);
    assert_eq!(
        models_from(&s, "[::ffff:10.0.0.1]:1", None).await,
        StatusCode::FORBIDDEN
    );

    let (s, _) = app("  ip_allow: [\"::ffff:127.0.0.0/104\"]\n", "").await;
    assert_eq!(models_from(&s, V4, None).await, StatusCode::OK);
    assert_eq!(models_from(&s, MAPPED, None).await, StatusCode::OK);
    // `::/0` is IPv6 only; it does not admit IPv4 (mapped or not).
    let (s, _) = app("  ip_allow: [\"::/0\"]\n", "").await;
    assert_eq!(models_from(&s, MAPPED, None).await, StatusCode::FORBIDDEN);
    assert_eq!(models_from(&s, "[::1]:1", None).await, StatusCode::OK);
}

/// A trusted proxy reached over a dual-stack listener still has its
/// `X-Forwarded-For` honoured, and mapped XFF entries are canonical.
#[tokio::test]
async fn trusted_proxy_and_xff_entries_are_canonical() {
    let trusted = "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n";
    let (s, sink) = app("  ip_deny: [\"203.0.113.0/24\"]\n", trusted).await;
    // Mapped proxy peer, IPv4 client entry.
    assert_eq!(
        models_from(&s, "[::ffff:127.0.0.1]:1", Some("203.0.113.7")).await,
        StatusCode::FORBIDDEN
    );
    // IPv4 proxy peer, mapped client entry.
    assert_eq!(
        models_from(&s, "127.0.0.1:1", Some("::ffff:203.0.113.8")).await,
        StatusCode::FORBIDDEN
    );
    let evs = rule_events(&sink, "ip_denied");
    assert!(evs
        .iter()
        .any(|e| e.source.client_ip.to_string() == "203.0.113.7"));
    assert!(evs
        .iter()
        .any(|e| e.source.client_ip.to_string() == "203.0.113.8"));
    // A mapped trusted hop is skipped; the client before it is used.
    assert_eq!(
        models_from(&s, "127.0.0.1:1", Some("203.0.113.9, ::ffff:127.0.0.1")).await,
        StatusCode::FORBIDDEN
    );
    // Trusted proxies written in mapped form.
    let (s, _) = app(
        "  ip_deny: [\"203.0.113.0/24\"]\n",
        "auto_block:\n  trusted_proxies: [\"::ffff:127.0.0.1/128\"]\n",
    )
    .await;
    assert_eq!(
        models_from(&s, "127.0.0.1:1", Some("203.0.113.7")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        models_from(&s, "127.0.0.1:1", Some("198.51.100.1")).await,
        StatusCode::OK
    );
}

/// End to end on a real dual-stack `[::]` listener (skipped where the host
/// has no IPv6 or binds v6-only).
#[tokio::test]
async fn dual_stack_listener_applies_ipv4_lists() {
    let Ok(listener) = TcpListener::bind("[::]:0").await else {
        eprintln!("skipped: cannot bind [::]");
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let (up, _mock) = start_mock().await;
    let cfg = yaml(up, "  ip_deny: [\"127.0.0.0/8\"]\n", "");
    let config = Arc::new(Config::from_yaml_str_with(&cfg, |_| None).unwrap());
    let sink = MemorySink::new();
    let state = AppState::new(config, Registry::new().with_sink(Arc::new(sink.clone()))).unwrap();
    tokio::spawn(shield_proxy::serve(
        listener,
        state,
        None,
        std::future::pending(),
    ));
    let client = shield_proxy::tls::http_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let resp = match client
        .get(format!("http://127.0.0.1:{port}/v1/models"))
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("skipped: listener is not dual-stack ({e})");
            return;
        }
    };
    assert_eq!(resp.status(), 403, "IPv4 ip_deny bypassed via ::ffff: peer");
    let ev = &rule_events(&sink, "ip_denied")[0];
    assert_eq!(ev.source.peer_ip.to_string(), "127.0.0.1");
}

// ---------------------------------------------------------------- 3. HTTP/2 Rapid Reset

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_GOAWAY: u8 = 0x7;
const ENHANCE_YOUR_CALM: u32 = 0xb;

fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut f = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// HEADERS (END_STREAM | END_HEADERS) for `GET /healthz`. HPACK: static
/// `:method GET` (2), `:scheme http` (6), literal `:path` (name index 4).
fn h2_get_healthz(stream: u32) -> Vec<u8> {
    let mut block = vec![0x82, 0x86, 0x04, 8];
    block.extend_from_slice(b"/healthz");
    h2_frame(FRAME_HEADERS, 0x5, stream, &block)
}

/// Client preface + empty SETTINGS, then `streams` GET requests (each
/// followed by RST_STREAM(CANCEL) when `reset`), all in one write.
fn h2_burst(streams: u32, reset: bool) -> Vec<u8> {
    let mut out = H2_PREFACE.to_vec();
    out.extend(h2_frame(FRAME_SETTINGS, 0, 0, &[]));
    for i in 0..streams {
        let id = 2 * i + 1;
        out.extend(h2_get_healthz(id));
        if reset {
            out.extend(h2_frame(FRAME_RST_STREAM, 0, id, &8u32.to_be_bytes()));
        }
    }
    out
}

/// Error code of the first GOAWAY frame in a server byte stream.
fn goaway_code(bytes: &[u8]) -> Option<u32> {
    let mut i = 0;
    while i + 9 <= bytes.len() {
        let len = (usize::from(bytes[i]) << 16)
            | (usize::from(bytes[i + 1]) << 8)
            | usize::from(bytes[i + 2]);
        let kind = bytes[i + 3];
        let payload = bytes.get(i + 9..i + 9 + len)?;
        if kind == FRAME_GOAWAY && payload.len() >= 8 {
            return Some(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
        }
        i += 9 + len;
    }
    None
}

async fn read_all(c: &mut TcpStream, wait: Duration) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, c.read(&mut buf)).await {
            Err(_) => return (out, false),
            Ok(Ok(0)) | Ok(Err(_)) => return (out, true),
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
}

/// More streams per second than `http2_max_streams_per_sec` on one
/// connection: dropped, `h2_stream_flood` event, block-list violation.
#[tokio::test]
async fn h2_stream_flood_drops_connection_and_strikes_peer() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(
        inbound("  http: { allow_h2c: true, http2_max_streams_per_sec: 5 }\n"),
        {
            let bl = bl.clone();
            |r| r.with_blocklist(bl)
        },
    )
    .await;
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    c.write_all(&h2_burst(20, false)).await.unwrap();
    let (_, closed) = read_all(&mut c, Duration::from_secs(3)).await;
    assert!(closed, "flooding connection must be dropped");
    let evs = s
        .events_where(|e| e.findings.iter().any(|f| f.rule_id == "h2_stream_flood"))
        .await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].source.peer_ip.to_string(), "127.0.0.1");
    assert_eq!(evs[0].severity, shield_core::Severity::High);
    let v = bl.violations.lock().unwrap().clone();
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].stage, shield_core::Stage::Transport);
    assert_eq!(v[0].findings[0].rule_id, "h2_stream_flood");
    assert!(v[0].enforced);

    // Under the limit the same burst is served and the connection stays.
    let s = start(
        inbound("  http: { allow_h2c: true, http2_max_streams_per_sec: 50 }\n"),
        |r| r,
    )
    .await;
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    c.write_all(&h2_burst(20, false)).await.unwrap();
    let (bytes, closed) = read_all(&mut c, Duration::from_millis(500)).await;
    assert!(!closed);
    assert_eq!(goaway_code(&bytes), None);
    assert!(rule_events(&s.sink, "h2_stream_flood").is_empty());
}

/// Rapid Reset: streams reset before they are accepted count against
/// `http2_max_pending_accept_reset_streams` (GOAWAY ENHANCE_YOUR_CALM).
#[tokio::test]
async fn h2_rapid_reset_hits_pending_accept_limit() {
    let s = start(
        inbound(
            "  http: { allow_h2c: true, http2_max_streams_per_sec: 0, \
             http2_max_pending_accept_reset_streams: 2 }\n",
        ),
        |r| r,
    )
    .await;
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    c.write_all(&h2_burst(30, true)).await.unwrap();
    let (bytes, closed) = read_all(&mut c, Duration::from_secs(3)).await;
    assert!(closed);
    assert_eq!(goaway_code(&bytes), Some(ENHANCE_YOUR_CALM));

    // With a high limit the same resets are tolerated.
    let s = start(
        inbound(
            "  http: { allow_h2c: true, http2_max_streams_per_sec: 0, \
             http2_max_pending_accept_reset_streams: 1000 }\n",
        ),
        |r| r,
    )
    .await;
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    c.write_all(&h2_burst(30, true)).await.unwrap();
    let (bytes, closed) = read_all(&mut c, Duration::from_millis(500)).await;
    assert!(!closed);
    assert_eq!(goaway_code(&bytes), None);
}

// ---------------------------------------------------------------- 4. protocol upgrades

/// `Upgrade:` or `Connection: upgrade` gets 400 (not 426, which must name
/// a protocol to switch to), an aggregated
/// event and (HTTP/1) a closed connection; nothing reaches the upstream, and
/// a request pipelined behind the refused one is never served. A plain
/// `h2c` offer is ignored instead (tests/it/proxy_compat.rs); `h2c`
/// listed with another protocol is still refused.
#[tokio::test]
async fn upgrade_requests_get_400() {
    let s = start(inbound("  http: { allow_h2c: true }\n"), |r| r).await;
    let requests = [
        "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c, websocket\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n",
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        "upgrade: websocket\r\n",
        "Connection: keep-alive, UPGRADE\r\n",
        "Connection: keep-alive\r\nConnection: upgrade\r\n",
    ];
    for extra in requests {
        let mut c = TcpStream::connect(addr(&s)).await.unwrap();
        let req = format!(
            "GET /v1/models HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {CLIENT_KEY}\r\n{extra}\r\n\
             GET /v1/models HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {CLIENT_KEY}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let (reply, closed) = read_until_close(&mut c, Duration::from_secs(2)).await;
        assert!(reply.starts_with("HTTP/1.1 400"), "{extra:?}: {reply}");
        assert!(
            !reply.to_ascii_lowercase().contains("\r\nupgrade:"),
            "no Upgrade header on the refusal: {reply}"
        );
        assert!(reply.contains("upgrade_not_supported"), "{reply}");
        assert!(
            reply.to_ascii_lowercase().contains("connection: close"),
            "{reply}"
        );
        assert_eq!(reply.matches("HTTP/1.1 ").count(), 1, "pipelined: {reply}");
        assert!(closed, "{extra:?}: connection must be closed");
    }
    assert_eq!(s.mock.hits(), 0);
    let evs = rule_events(&s.sink, "protocol_upgrade");
    assert_eq!(evs.len(), 1, "aggregated per address: {evs:?}");
    assert_eq!(evs[0].stage, shield_core::Stage::Transport);
    assert_eq!(evs[0].source.peer_ip.to_string(), "127.0.0.1");

    // `/healthz` refuses too, without an event (it never emits one).
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    c.write_all(
        b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await
    .unwrap();
    let (reply, closed) = read_until_close(&mut c, Duration::from_secs(2)).await;
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(reply.contains("upgrade_not_supported"), "{reply}");
    assert!(closed);
    assert_eq!(rule_events(&s.sink, "protocol_upgrade").len(), 1);

    // Plain requests on the same listener are unaffected, keep-alive
    // included.
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    let plain = format!(
        "GET /v1/models HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {CLIENT_KEY}\r\nConnection: keep-alive\r\n\r\n"
    );
    c.write_all(format!("{plain}{plain}").as_bytes())
        .await
        .unwrap();
    let (reply, closed) = read_until_close(&mut c, Duration::from_millis(500)).await;
    assert_eq!(reply.matches("HTTP/1.1 200").count(), 2, "{reply}");
    assert!(!closed);
    assert_eq!(s.mock.hits(), 2);
}

/// `CONNECT host:443` (authority-form target, raw over TCP) gets 405 with
/// `Allow`, a closed connection (tunnel bytes sent after it are never parsed
/// as requests) and a `protocol_connect` event, but no block-list strike (a
/// misconfigured `HTTPS_PROXY` client must not lock itself out); nothing
/// reaches the upstream. `TRACE` is refused the same way (rule
/// `method_not_allowed`).
#[tokio::test]
async fn connect_and_trace_get_405() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(|r| r, {
        let bl = bl.clone();
        |r| r.with_blocklist(bl)
    })
    .await;
    for _ in 0..2 {
        let mut c = TcpStream::connect(addr(&s)).await.unwrap();
        let req = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n\
             GET /v1/models HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {CLIENT_KEY}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let (reply, closed) = read_until_close(&mut c, Duration::from_secs(2)).await;
        assert!(reply.starts_with("HTTP/1.1 405"), "{reply}");
        assert!(reply.contains("method_not_allowed"), "{reply}");
        let lower = reply.to_ascii_lowercase();
        assert!(lower.contains("\r\nallow: get, head, post"), "{reply}");
        assert!(lower.contains("connection: close"), "{reply}");
        assert_eq!(
            reply.matches("HTTP/1.1 ").count(),
            1,
            "tunnel bytes: {reply}"
        );
        assert!(closed, "connection must be closed");
    }
    assert_eq!(s.mock.hits(), 0);
    let evs = rule_events(&s.sink, "protocol_connect");
    assert_eq!(evs.len(), 1, "aggregated per address: {evs:?}");
    assert_eq!(evs[0].stage, shield_core::Stage::Transport);
    assert_eq!(evs[0].source.peer_ip.to_string(), "127.0.0.1");
    assert!(
        bl.violations.lock().unwrap().is_empty(),
        "a refused CONNECT is not a strike"
    );

    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    c.write_all(b"TRACE /v1/models HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let (reply, closed) = read_until_close(&mut c, Duration::from_secs(2)).await;
    assert!(reply.starts_with("HTTP/1.1 405"), "{reply}");
    assert!(
        reply.to_ascii_lowercase().contains("\r\nallow: "),
        "{reply}"
    );
    assert!(closed);
    assert_eq!(rule_events(&s.sink, "method_not_allowed").len(), 1);
    assert!(bl.violations.lock().unwrap().is_empty());
    assert_eq!(s.mock.hits(), 0);

    // A plain request is unaffected.
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    let plain =
        format!("GET /v1/models HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {CLIENT_KEY}\r\n\r\n");
    c.write_all(plain.as_bytes()).await.unwrap();
    let (reply, _) = read_until_close(&mut c, Duration::from_millis(500)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
}

/// HEADERS (END_STREAM | END_HEADERS) for `GET /v1/models` with an
/// authorization header and one extra literal header (HPACK literal
/// without indexing, new name).
fn h2_get_models_with(stream: u32, name: &str, value: &str) -> Vec<u8> {
    let mut block = vec![0x82, 0x86, 0x04, 10];
    block.extend_from_slice(b"/v1/models");
    let auth = format!("Bearer {CLIENT_KEY}");
    // `authorization` is static index 23: 4-bit prefix 15, then 8.
    block.extend_from_slice(&[0x0f, 0x08, auth.len() as u8]);
    block.extend_from_slice(auth.as_bytes());
    block.extend_from_slice(&[0x00, name.len() as u8]);
    block.extend_from_slice(name.as_bytes());
    block.push(value.len() as u8);
    block.extend_from_slice(value.as_bytes());
    h2_frame(FRAME_HEADERS, 0x5, stream, &block)
}

/// Frame types (and RST_STREAM codes) the server sent on `stream`.
fn h2_frames_on(bytes: &[u8], stream: u32) -> Vec<(u8, Option<u32>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 9 <= bytes.len() {
        let len = (usize::from(bytes[i]) << 16)
            | (usize::from(bytes[i + 1]) << 8)
            | usize::from(bytes[i + 2]);
        let kind = bytes[i + 3];
        let id = u32::from_be_bytes(bytes[i + 5..i + 9].try_into().unwrap()) & 0x7fff_ffff;
        let Some(payload) = bytes.get(i + 9..i + 9 + len) else {
            break;
        };
        if id == stream {
            let code = (kind == FRAME_RST_STREAM && payload.len() == 4)
                .then(|| u32::from_be_bytes(payload.try_into().unwrap()));
            out.push((kind, code));
        }
        i += 9 + len;
    }
    out
}

/// HTTP/2 forbids connection-specific headers: such a stream is reset
/// (PROTOCOL_ERROR) before it reaches the handler or the upstream.
#[tokio::test]
async fn h2_upgrade_headers_are_malformed() {
    const PROTOCOL_ERROR: u32 = 0x1;
    let s = start(inbound("  http: { allow_h2c: true }\n"), |r| r).await;
    let mut c = TcpStream::connect(addr(&s)).await.unwrap();
    let mut out = H2_PREFACE.to_vec();
    out.extend(h2_frame(FRAME_SETTINGS, 0, 0, &[]));
    out.extend(h2_get_models_with(1, "upgrade", "h2c"));
    out.extend(h2_get_models_with(3, "connection", "upgrade"));
    out.extend(h2_get_models_with(5, "x-plain", "1"));
    c.write_all(&out).await.unwrap();
    let (bytes, _) = read_all(&mut c, Duration::from_millis(800)).await;
    for id in [1, 3] {
        assert_eq!(
            h2_frames_on(&bytes, id),
            vec![(FRAME_RST_STREAM, Some(PROTOCOL_ERROR))],
            "stream {id}"
        );
    }
    assert_eq!(
        h2_frames_on(&bytes, 5).first(),
        Some(&(FRAME_HEADERS, None)),
        "control stream is answered"
    );
    assert_eq!(s.mock.hits(), 1);
    assert!(rule_events(&s.sink, "protocol_upgrade").is_empty());
}

// ---------------------------------------------------------------- 5. upstream request id

/// What the echo upstream puts in `x-request-id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Echo {
    /// The id Shield sent.
    Ours,
    /// Somebody else's id.
    Other,
    /// No header (Ollama, llama.cpp).
    Missing,
}

type EchoMode = Arc<std::sync::Mutex<Echo>>;
/// Status the echo upstream answers with (200: a normal reply; anything
/// else: an OpenAI-style error body with that status).
type EchoStatus = Arc<std::sync::atomic::AtomicU16>;

fn echo_error(status: &EchoStatus) -> Option<axum::response::Response> {
    use axum::response::IntoResponse;
    let code = status.load(std::sync::atomic::Ordering::SeqCst);
    (code != 200).then(|| {
        (
            StatusCode::from_u16(code).unwrap(),
            // Not a client-safe message (a path): never passed on.
            axum::Json(serde_json::json!({"error": {"message": "nope: see /var/log/llm/err.log"}})),
        )
            .into_response()
    })
}

fn with_echo(
    mode: &EchoMode,
    req: &axum::http::HeaderMap,
    mut resp: axum::response::Response,
) -> axum::response::Response {
    let id = match *mode.lock().unwrap() {
        Echo::Ours => req.get("x-request-id").cloned(),
        Echo::Other => Some(axum::http::HeaderValue::from_static(
            "00000000-0000-7000-8000-000000000000",
        )),
        Echo::Missing => None,
    };
    if let Some(id) = id {
        resp.headers_mut().insert("x-request-id", id);
    }
    resp
}

/// A minimal upstream (chat, streaming or not, and models) whose
/// `x-request-id` behaviour is switched through the returned handle.
async fn echo_upstream() -> (
    SocketAddr,
    EchoMode,
    Arc<std::sync::atomic::AtomicUsize>,
    EchoStatus,
) {
    use axum::extract::State;
    use axum::response::IntoResponse;
    use serde_json::{json, Value};
    type St = (EchoMode, Arc<std::sync::atomic::AtomicUsize>, EchoStatus);

    async fn chat(
        State((mode, hits, status)): State<St>,
        headers: axum::http::HeaderMap,
        body: Bytes,
    ) -> axum::response::Response {
        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(e) = echo_error(&status) {
            return with_echo(&mode, &headers, e);
        }
        let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let resp = if body["stream"] == json!(true) {
            let chunk = |delta: Value, finish: Value| {
                json!({"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"m",
                       "choices":[{"index":0,"delta":delta,"logprobs":null,"finish_reason":finish}]})
            };
            let sse = format!(
                "data: {}\n\ndata: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                chunk(json!({"role":"assistant"}), Value::Null),
                chunk(json!({"content":"Hello"}), Value::Null),
                chunk(json!({}), json!("stop")),
            );
            ([("content-type", "text/event-stream")], sse).into_response()
        } else {
            axum::Json(json!({
                "id":"chatcmpl-1","object":"chat.completion","created":1,"model":"m",
                "choices":[{"index":0,"message":{"role":"assistant","content":"Hello"},
                            "logprobs":null,"finish_reason":"stop"}],
                "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
            }))
            .into_response()
        };
        with_echo(&mode, &headers, resp)
    }

    async fn models(
        State((mode, hits, status)): State<St>,
        headers: axum::http::HeaderMap,
    ) -> axum::response::Response {
        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(e) = echo_error(&status) {
            return with_echo(&mode, &headers, e);
        }
        let resp = axum::Json(json!({"object":"list","data":[{"id":"m","object":"model"}]}))
            .into_response();
        with_echo(&mode, &headers, resp)
    }

    let mode: EchoMode = Arc::new(std::sync::Mutex::new(Echo::Ours));
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let status: EchoStatus = Arc::new(std::sync::atomic::AtomicU16::new(200));
    let app = axum::Router::new()
        .route("/v1/chat/completions", axum::routing::post(chat))
        .route("/v1/models", axum::routing::get(models))
        .with_state((mode.clone(), hits.clone(), status.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, mode, hits, status)
}

/// Shield (router only) over the echo upstream, with or without
/// `upstream.require_request_id_echo`.
async fn echo_app(
    require: Option<bool>,
) -> (
    AppState,
    EchoMode,
    Arc<std::sync::atomic::AtomicUsize>,
    MemorySink,
    EchoStatus,
) {
    let (up, mode, hits, status) = echo_upstream().await;
    let mut y = yaml(up, "", "");
    if let Some(r) = require {
        y = y.replace(
            "upstream:\n",
            &format!("upstream:\n  require_request_id_echo: {r}\n"),
        );
    }
    let config = Arc::new(Config::from_yaml_str_with(&y, |_| None).expect("config"));
    assert_eq!(
        config.upstream.require_request_id_echo,
        require.unwrap_or(false)
    );
    let sink = MemorySink::new();
    let state = AppState::new(config, Registry::new().with_sink(Arc::new(sink.clone()))).unwrap();
    (state, mode, hits, sink, status)
}

/// Sends `POST /v1/chat/completions` (or `GET /v1/models` when `stream`
/// is `None`) through the router; returns status, body and the
/// `x-request-id` Shield answered with.
async fn send_echo(state: &AppState, stream: Option<bool>) -> (StatusCode, String, String) {
    let req = match stream {
        Some(stream) => Request::post("/v1/chat/completions")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {CLIENT_KEY}"))
            .body(Body::from(chat_body("hi", stream).to_string())),
        None => Request::get("/v1/models")
            .header("authorization", format!("Bearer {CLIENT_KEY}"))
            .body(Body::empty()),
    };
    let mut req = req.unwrap();
    req.extensions_mut().insert(ConnInfo {
        peer: "127.0.0.1:40000".parse().unwrap(),
        tls: false,
    });
    let resp = state.router().oneshot(req).await.unwrap();
    let status = resp.status();
    let rid = resp.headers()["x-request-id"].to_str().unwrap().to_string();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).into_owned(), rid)
}

/// `require_request_id_echo: true`: a missing echo fails like a mismatch
/// (502 `upstream_error`, no output forwarded), streaming or not and on
/// `/v1/models`; a correct echo passes.
#[tokio::test]
async fn required_request_id_echo_missing_or_mismatched_is_502() {
    let (state, mode, hits, sink, _status) = echo_app(Some(true)).await;
    let paths = [Some(false), Some(true), None];
    for echo in [Echo::Missing, Echo::Other] {
        *mode.lock().unwrap() = echo;
        for stream in paths {
            let before = hits.load(std::sync::atomic::Ordering::SeqCst);
            let (status, body, _) = send_echo(&state, stream).await;
            assert_eq!(status, 502, "{echo:?} stream={stream:?}: {body}");
            assert!(body.contains("upstream_error"), "{body}");
            assert!(!body.contains("Hello"), "{body}");
            assert_eq!(
                hits.load(std::sync::atomic::Ordering::SeqCst),
                before + 1,
                "upstream was asked"
            );
        }
    }
    *mode.lock().unwrap() = Echo::Ours;
    for stream in paths {
        let (status, body, _) = send_echo(&state, stream).await;
        assert_eq!(status, 200, "stream={stream:?}: {body}");
    }
    let (_, body, _) = send_echo(&state, Some(true)).await;
    assert!(body.contains("Hello") && body.contains("[DONE]"), "{body}");
    // Like a mismatch: an upstream failure (logged), not a transport event.
    assert!(sink
        .events()
        .iter()
        .all(|e| e.stage != shield_core::Stage::Transport));
}

/// Default (`false`, unset or explicit): a missing echo is accepted
/// (Ollama, llama.cpp), and so is a mismatch (a gateway in between may set
/// its own id): it is reported by one rate-limited `system.degraded` event
/// instead of failing every request.
#[tokio::test]
async fn request_id_echo_default_off_accepts_missing() {
    for require in [None, Some(false)] {
        let (state, mode, _hits, sink, _status) = echo_app(require).await;
        let paths = [Some(false), Some(true), None];
        *mode.lock().unwrap() = Echo::Missing;
        for stream in paths {
            let (status, body, rid) = send_echo(&state, stream).await;
            assert_eq!(status, 200, "{require:?} stream={stream:?}: {body}");
            assert!(!rid.is_empty());
        }
        *mode.lock().unwrap() = Echo::Other;
        for stream in paths {
            let (status, body, _) = send_echo(&state, stream).await;
            assert_eq!(status, 200, "{require:?} stream={stream:?}: {body}");
            assert!(stream.is_none() || body.contains("Hello"), "{body}");
        }
        let mismatch = sink
            .events()
            .into_iter()
            .filter(|e| {
                e.findings
                    .iter()
                    .any(|f| f.rule_id == "upstream_request_id_mismatch")
            })
            .count();
        assert_eq!(mismatch, 1, "one event per minute");
    }
}

/// `require_request_id_echo: true` relaxes only the missing echo on an
/// upstream error status (its body is replaced by a sanitized error
/// anyway): the client gets the mapped upstream error, not 502. A wrong id
/// is still 502 on every status.
#[tokio::test]
async fn required_echo_tolerates_missing_id_on_upstream_errors() {
    let (state, mode, _hits, _sink, status) = echo_app(Some(true)).await;
    let paths = [Some(false), Some(true), None];
    // 429 -> 429 upstream_busy, 400 -> 400 upstream_rejected (both distinct
    // from the 502 an echo failure produces).
    for (code, want, marker) in [(429, 429, "upstream_busy"), (400, 400, "upstream_rejected")] {
        status.store(code, std::sync::atomic::Ordering::SeqCst);
        *mode.lock().unwrap() = Echo::Missing;
        for stream in paths {
            let (st, body, _) = send_echo(&state, stream).await;
            assert_eq!(st, want, "{code} stream={stream:?}: {body}");
            assert!(body.contains(marker), "{body}");
            assert!(
                !body.contains("nope"),
                "upstream body never forwarded: {body}"
            );
        }
        *mode.lock().unwrap() = Echo::Other;
        for stream in paths {
            let (st, body, _) = send_echo(&state, stream).await;
            assert_eq!(st, 502, "mismatch on {code} stream={stream:?}: {body}");
            assert!(body.contains("upstream_error"), "{body}");
        }
    }
    // A 2xx without the id still fails.
    status.store(200, std::sync::atomic::Ordering::SeqCst);
    *mode.lock().unwrap() = Echo::Missing;
    for stream in paths {
        let (st, body, _) = send_echo(&state, stream).await;
        assert_eq!(st, 502, "stream={stream:?}: {body}");
    }
}

/// The integrity probe applies the same echo rules to its own requests as
/// the proxy path: with `require_request_id_echo` a reply without our id or
/// with someone else's id is a probe failure (`integrity.probe_error`
/// degraded event), not a verdict on the model. Without it both are
/// tolerated (a gateway in between may set its own id).
#[tokio::test]
async fn integrity_probe_checks_request_id_echo() {
    let cases = [
        (Echo::Ours, true, None),
        (Echo::Missing, true, Some("x-request-id missing")),
        (Echo::Other, false, None),
        (Echo::Other, true, Some("x-request-id mismatch")),
        (Echo::Missing, false, None),
    ];
    for (echo, require, want) in cases {
        let (up, mode, hits, _status) = echo_upstream().await;
        *mode.lock().unwrap() = echo;
        let y = yaml(up, "", "")
            .replace(
                "upstream:\n",
                &format!("upstream:\n  require_request_id_echo: {require}\n"),
            )
            .replace(
                "integrity_probe:\n  enabled: false\n",
                "integrity_probe:\n  enabled: true\n  models: [m]\n",
            );
        let config = Arc::new(Config::from_yaml_str_with(&y, |_| None).expect("config"));
        assert!(config.integrity_probe.enabled);
        let sink = MemorySink::new();
        let state = AppState::new(config, Registry::new().with_sink(Arc::new(sink.clone())))
            .unwrap()
            .with_integrity_schedule(Duration::from_millis(100), Duration::ZERO);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(shield_proxy::serve(listener, state, None, async {
            let _ = rx.await;
        }));
        let echo_errors = || -> Vec<String> {
            sink.events()
                .into_iter()
                .filter(|e| e.kind == shield_core::EventKind::SystemDegraded)
                .flat_map(|e| e.findings)
                .filter(|f| f.rule_id == "integrity.probe_error")
                .map(|f| f.evidence)
                .filter(|ev| ev.contains("x-request-id"))
                .collect()
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        match want {
            Some(msg) => {
                while echo_errors().is_empty() && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let errs = echo_errors();
                assert!(
                    !errs.is_empty(),
                    "{echo:?} require={require}: no probe error"
                );
                assert!(
                    errs[0].contains(msg),
                    "{echo:?} require={require}: {errs:?}"
                );
            }
            None => {
                // At least one full batch of probe requests went through.
                while hits.load(std::sync::atomic::Ordering::SeqCst) < 20
                    && Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                assert!(hits.load(std::sync::atomic::Ordering::SeqCst) >= 20);
                assert!(
                    echo_errors().is_empty(),
                    "{echo:?} require={require}: {:?}",
                    echo_errors()
                );
            }
        }
        let _ = tx.send(());
        server.abort();
    }
}
