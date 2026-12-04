//! Transport-level hardening of the inbound listener: canonical
//! (IPv4-mapped) peer addresses, connection limits, HTTP/2 idle / age /
//! stream-flood handling, slow request bodies, refused protocol upgrades and
//! the upstream request-id echo.
mod common;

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
    let n = tokio::time::timeout(Duration::from_secs(30), c.read(&mut buf))
        .await
        .expect("cut before the total timeout")
        .unwrap();
    let reply = String::from_utf8_lossy(&buf[..n]);
    assert!(reply.starts_with("HTTP/1.1 408"), "{reply}");
    let waited = t0.elapsed();
    assert!(
        waited >= Duration::from_secs(5) && waited < Duration::from_secs(7),
        "{waited:?}"
    );
    assert_eq!(rule_events(&s.sink, "body_rate_too_low").len(), 1);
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
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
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
