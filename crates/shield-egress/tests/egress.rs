//! End-to-end tests against local listeners. A test resolver maps every
//! name to 127.0.0.1; positive cases put 127.0.0.1/32 in `allow_private`.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shield_config::EgressConfig;
use shield_core::datetime::UtcDateTime;
use shield_core::{
    ActiveRequest, ActiveRequestGuard, ActiveRequestTable, Category, EventKind, MemorySink,
    Registry, SecurityEvent, Severity, Stage,
};
use shield_egress::{EgressProxy, ResolveFuture, Resolver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::rustls;
use uuid::Uuid;

const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

/// Every name resolves to 127.0.0.1.
struct AllLocal;

impl Resolver for AllLocal {
    fn resolve(&self, _host: &str) -> ResolveFuture {
        Box::pin(async { Ok(vec![LOCAL]) })
    }
}

struct Harness {
    addr: SocketAddr,
    sink: MemorySink,
    table: ActiveRequestTable,
    _stop: oneshot::Sender<()>,
}

impl Harness {
    fn activate(&self) -> ActiveRequestGuard {
        self.table.register(ActiveRequest {
            request_id: Uuid::now_v7(),
            started_at: UtcDateTime::now(),
            client_ip: LOCAL,
            key_id: Some("team-a".into()),
            user_id: None,
            path: "/v1/chat/completions".into(),
            model: Some("llama".into()),
        })
    }

    async fn events(&self, n: usize) -> Vec<SecurityEvent> {
        for _ in 0..300 {
            let ev = self.sink.events();
            if ev.len() >= n {
                return ev;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.sink.events()
    }
}

fn base_cfg() -> EgressConfig {
    EgressConfig {
        allow: vec!["api.test:*".into(), "*.mirror.test:*".into()],
        allow_private: vec!["127.0.0.1/32".parse().unwrap()],
        ..EgressConfig::default()
    }
}

async fn start_with(cfg: EgressConfig, window: Option<Duration>) -> Harness {
    let sink = MemorySink::new();
    let table = ActiveRequestTable::new();
    let registry = Registry::new()
        .with_sink(Arc::new(sink.clone()))
        .with_active_requests(table.clone());
    let mut b = EgressProxy::builder(&cfg, registry).resolver(Arc::new(AllLocal));
    if let Some(w) = window {
        b = b.event_window(w);
    }
    let proxy = b.build().expect("valid config");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(proxy.serve(listener, async move {
        let _ = rx.await;
    }));
    Harness {
        addr,
        sink,
        table,
        _stop: tx,
    }
}

async fn start(cfg: EgressConfig) -> Harness {
    start_with(cfg, None).await
}

/// Echo server; returns its port and an accept counter.
async fn echo_server() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (port, accepted)
}

/// Minimal HTTP server: records the raw request (head + Content-Length
/// body) and answers `200` with the body echoed after "hello:".
async fn http_server() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let cl: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + cl {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body = String::from_utf8_lossy(&buf[head_end..]).to_string();
                log.lock().unwrap().push(format!("{head}{body}"));
                let reply = format!("hello:{body}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

/// Sends a CONNECT and returns the stream plus the response head.
async fn connect(addr: SocketAddr, target: &str, extra: &str) -> (TcpStream, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{extra}\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match s.read(&mut b).await {
            Ok(1) => head.push(b[0]),
            _ => break,
        }
    }
    (s, String::from_utf8_lossy(&head).to_string())
}

fn status(head: &str) -> u16 {
    head.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

async fn read_to_end(s: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    out
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    let provider = shield_tls::shared_crypto_provider();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    )
}

/// A real ClientHello (first flight) produced by rustls.
fn client_hello(sni: &str) -> Vec<u8> {
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(tls_config(), name).unwrap();
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    out
}

fn base64_encode(s: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn rule(ev: &SecurityEvent) -> &str {
    ev.findings[0].rule_id.as_str()
}

fn assert_egress_event(ev: &SecurityEvent, rule_id: &str, severity: Severity) {
    assert_eq!(ev.kind, EventKind::EgressBlocked);
    assert_eq!(ev.stage, Stage::Egress);
    assert_eq!(ev.findings[0].category, Category::EgressViolation);
    assert_eq!(rule(ev), rule_id);
    assert_eq!(ev.severity, severity);
}

#[tokio::test]
async fn deny_without_active_request_is_critical() {
    let (port, accepted) = echo_server().await;
    let h = start(base_cfg()).await;
    let (_s, head) = connect(h.addr, &format!("api.test:{port}"), "").await;
    assert_eq!(status(&head), 403, "{head}");
    let ev = h.events(1).await;
    assert_eq!(ev.len(), 1);
    assert_egress_event(&ev[0], "egress.unsolicited_egress", Severity::Critical);
    assert!(ev[0].findings[0]
        .evidence
        .contains(&format!("api.test:{port}")));
    assert_eq!(ev[0].request_id, None);
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn connect_tunnel_flows_both_ways() {
    let (port, accepted) = echo_server().await;
    let h = start(base_cfg()).await;
    let _req = h.activate();
    let (mut s, head) = connect(h.addr, &format!("API.test.:{port}"), "").await;
    assert_eq!(status(&head), 200, "{head}");
    let mut payload = client_hello("api.test");
    payload.extend_from_slice(b"after-hello payload");
    s.write_all(&payload).await.unwrap();
    let mut back = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, payload);
    s.write_all(b"more").await.unwrap();
    let mut more = [0u8; 4];
    s.read_exact(&mut more).await.unwrap();
    assert_eq!(&more, b"more");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    drop(s);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(h.sink.events().is_empty());
}

#[tokio::test]
async fn plain_http_is_forwarded() {
    let (port, seen) = http_server().await;
    let h = start(base_cfg()).await;
    let req = h.activate();
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let msg = format!(
        "POST http://api.test:{port}/v1/x?q=1 HTTP/1.1\r\nHost: api.test:{port}\r\n\
         Proxy-Authorization: Bearer {}\r\nProxy-Connection: keep-alive\r\nX-Custom: 1\r\n\
         Content-Length: 3\r\n\r\nabc",
        req.id()
    );
    s.write_all(msg.as_bytes()).await.unwrap();
    let resp = String::from_utf8(read_to_end(&mut s).await).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.ends_with("hello:abc"), "{resp}");
    let got = seen.lock().unwrap().pop().unwrap();
    assert!(got.starts_with("POST /v1/x?q=1 HTTP/1.1\r\n"), "{got}");
    assert!(got.contains(&format!("Host: api.test:{port}\r\n")), "{got}");
    assert!(got.contains("X-Custom: 1\r\n"));
    assert!(got.contains("Connection: close\r\n"));
    assert!(!got.to_ascii_lowercase().contains("proxy-"), "{got}");
    assert!(got.ends_with("\r\n\r\nabc"));
    assert!(h.sink.events().is_empty());
}

#[tokio::test]
async fn plain_http_rejects_bad_forms() {
    let (port, seen) = http_server().await;
    let h = start(base_cfg()).await;
    let _req = h.activate();
    for (msg, want) in [
        ("GET / HTTP/1.1\r\nHost: api.test\r\n\r\n".to_string(), 400),
        (
            format!("GET https://api.test:{port}/ HTTP/1.1\r\n\r\n"),
            400,
        ),
        (
            format!("POST http://api.test:{port}/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            411,
        ),
        (
            format!("GET http://api.test:{port}/ HTTP/1.1\r\nHost: evil.test\r\n\r\n"),
            403,
        ),
    ] {
        let mut s = TcpStream::connect(h.addr).await.unwrap();
        s.write_all(msg.as_bytes()).await.unwrap();
        let resp = String::from_utf8(read_to_end(&mut s).await).unwrap();
        assert_eq!(status(&resp), want, "{msg:?} -> {resp}");
    }
    assert!(seen.lock().unwrap().is_empty());
    let ev = h.events(1).await;
    assert_eq!(rule(&ev[0]), "egress.host_header_mismatch");
}

#[tokio::test]
async fn deny_not_allowlisted_and_ip_forms() {
    let (port, accepted) = echo_server().await;
    let h = start(base_cfg()).await;
    let req = h.activate();
    let (_s, head) = connect(h.addr, &format!("other.test:{port}"), "").await;
    assert_eq!(status(&head), 403);
    // literal IP that is not allowlisted
    let (_s, head) = connect(h.addr, &format!("127.0.0.1:{port}"), "").await;
    assert_eq!(status(&head), 403);
    // numeric encodings of 127.0.0.1 (D119)
    let (_s, head) = connect(h.addr, &format!("2130706433:{port}"), "").await;
    assert_eq!(status(&head), 403);
    let (_s, head) = connect(h.addr, &format!("0x7f.1:{port}"), "").await;
    assert_eq!(status(&head), 403);
    // allowlisted host on a port outside default_ports
    let mut cfg = base_cfg();
    cfg.allow = vec!["api.test".into()];
    let h2 = start(cfg).await;
    let _r2 = h2.activate();
    let (_s, head) = connect(h2.addr, &format!("api.test:{port}"), "").await;
    assert_eq!(status(&head), 403);

    let ev = h.events(4).await;
    let rules: Vec<&str> = ev.iter().map(rule).collect();
    assert_eq!(
        rules,
        [
            "egress.not_allowlisted",
            "egress.not_allowlisted",
            "egress.invalid_host",
            "egress.invalid_host"
        ]
    );
    assert_eq!(ev[0].severity, Severity::High);
    assert_eq!(ev[0].request_id, Some(req.id()));
    assert_eq!(ev[0].path.as_deref(), Some("/v1/chat/completions"));
    assert_eq!(rule(&h2.events(1).await[0]), "egress.not_allowlisted");
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn literal_ip_allowed_when_allowlisted() {
    let (port, _) = echo_server().await;
    let mut cfg = base_cfg();
    cfg.allow = vec![format!("127.0.0.0/8:{port}")];
    let h = start(cfg).await;
    let _req = h.activate();
    let (mut s, head) = connect(h.addr, &format!("127.0.0.1:{port}"), "").await;
    assert_eq!(status(&head), 200, "{head}");
    // An SNI on a literal-IP tunnel is fronting.
    s.write_all(&client_hello("api.test")).await.unwrap();
    assert!(read_to_end(&mut s).await.is_empty());
    assert_eq!(rule(&h.events(1).await[0]), "egress.sni_mismatch");
}

#[tokio::test]
async fn deny_private_resolution_without_allow_private() {
    let (port, accepted) = echo_server().await;
    let mut cfg = base_cfg();
    cfg.allow_private.clear();
    let h = start(cfg).await;
    let _req = h.activate();
    let (_s, head) = connect(h.addr, &format!("api.test:{port}"), "").await;
    assert_eq!(status(&head), 403);
    let ev = h.events(1).await;
    assert_egress_event(&ev[0], "egress.private_address", Severity::High);
    assert!(ev[0].findings[0].evidence.contains("127.0.0.1"));
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn deny_sni_mismatch_with_rustls_client() {
    let (port, accepted) = echo_server().await;
    let h = start(base_cfg()).await;
    let _req = h.activate();
    let (s, head) = connect(h.addr, &format!("api.test:{port}"), "").await;
    assert_eq!(status(&head), 200);
    let connector = tokio_rustls::TlsConnector::from(tls_config());
    let name = rustls::pki_types::ServerName::try_from("blocked.example").unwrap();
    let res = tokio::time::timeout(Duration::from_secs(5), connector.connect(name, s))
        .await
        .unwrap();
    assert!(res.is_err(), "handshake must not complete");
    let ev = h.events(1).await;
    assert_egress_event(&ev[0], "egress.sni_mismatch", Severity::High);
    assert!(ev[0].findings[0].evidence.contains("blocked.example"));
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "no upstream dial");
}

#[tokio::test]
async fn deny_non_tls_connect() {
    let (port, accepted) = echo_server().await;
    let h = start(base_cfg()).await;
    let _req = h.activate();
    let (mut s, head) = connect(h.addr, &format!("api.test:{port}"), "").await;
    assert_eq!(status(&head), 200);
    s.write_all(b"GET /exfil HTTP/1.1\r\n\r\n").await.unwrap();
    assert!(read_to_end(&mut s).await.is_empty());
    let ev = h.events(1).await;
    assert_egress_event(&ev[0], "egress.non_tls_tunnel", Severity::High);
    assert_eq!(accepted.load(Ordering::SeqCst), 0);

    // Opt-in: plain tunnels pass.
    let mut cfg = base_cfg();
    cfg.allow_non_tls_connect = true;
    let h2 = start(cfg).await;
    let _r2 = h2.activate();
    let (mut s, head) = connect(h2.addr, &format!("api.test:{port}"), "").await;
    assert_eq!(status(&head), 200);
    s.write_all(b"plain").await.unwrap();
    let mut back = [0u8; 5];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"plain");
}

#[tokio::test]
async fn label_guard() {
    let (port, _) = echo_server().await;
    let h = start(base_cfg()).await;
    let _req = h.activate();
    let long = format!("{}.mirror.test:{port}", "a".repeat(55));
    let (_s, head) = connect(h.addr, &long, "").await;
    assert_eq!(status(&head), 403);
    let encoded = format!("mfrggzdfmztwq2lknnwg23tpobyxe43u.mirror.test:{port}");
    let (_s, head) = connect(h.addr, &encoded, "").await;
    assert_eq!(status(&head), 403);
    let fine = format!("huggingface-models.mirror.test:{port}");
    let (_s, head) = connect(h.addr, &fine, "").await;
    assert_eq!(status(&head), 200);
    let ev = h.events(2).await;
    let rules: Vec<&str> = ev.iter().map(rule).collect();
    assert_eq!(
        rules,
        ["egress.dns_label_too_long", "egress.dns_label_encoded"]
    );
}

#[tokio::test]
async fn upload_cap_closes_tunnel() {
    let (port, _) = echo_server().await;
    let mut cfg = base_cfg();
    cfg.max_upload_bytes = 4096;
    let h = start(cfg).await;
    let req = h.activate();
    let (mut s, head) = connect(h.addr, &format!("api.test:{port}"), "").await;
    assert_eq!(status(&head), 200);
    let hello = client_hello("api.test");
    s.write_all(&hello).await.unwrap();
    let mut back = vec![0u8; hello.len()];
    s.read_exact(&mut back).await.unwrap();
    let big = vec![b'x'; 16 * 1024];
    let _ = s.write_all(&big).await;
    let rest = read_to_end(&mut s).await;
    assert!(
        hello.len() + rest.len() <= 4096,
        "echoed {} bytes",
        rest.len()
    );
    let ev = h.events(1).await;
    assert_egress_event(&ev[0], "egress.upload_cap", Severity::High);
    assert_eq!(ev[0].request_id, Some(req.id()));

    // Plain HTTP with a declared body over the cap is refused up front.
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let msg = format!(
        "POST http://api.test:{port}/ HTTP/1.1\r\nHost: api.test:{port}\r\nContent-Length: 5000\r\n\r\n"
    );
    s.write_all(msg.as_bytes()).await.unwrap();
    let resp = String::from_utf8(read_to_end(&mut s).await).unwrap();
    assert_eq!(status(&resp), 413, "{resp}");
}

#[tokio::test]
async fn token_binding() {
    let (port, _) = echo_server().await;
    let mut cfg = base_cfg();
    cfg.binding = shield_config::EgressBinding::Token;
    let h = start(cfg).await;
    let req = h.activate();
    let target = format!("api.test:{port}");

    let (_s, head) = connect(h.addr, &target, "").await;
    assert_eq!(status(&head), 407, "{head}");
    assert!(head.contains("Proxy-Authenticate: Bearer"));
    let stale = format!("Proxy-Authorization: Bearer {}\r\n", Uuid::now_v7());
    let (_s, head) = connect(h.addr, &target, &stale).await;
    assert_eq!(status(&head), 403);

    let token = h.table.egress_token(&req.id()).unwrap();
    let bearer = format!("Proxy-Authorization: Bearer {token}\r\n");
    let (_s, head) = connect(h.addr, &target, &bearer).await;
    assert_eq!(status(&head), 200);
    let header = format!("X-Shield-Egress-Token: {token}\r\n");
    let (_s, head) = connect(h.addr, &target, &header).await;
    assert_eq!(status(&head), 200);
    let basic = base64_encode(&format!("{token}:"));
    let (_s, head) = connect(
        h.addr,
        &target,
        &format!("Proxy-Authorization: Basic {basic}\r\n"),
    )
    .await;
    assert_eq!(status(&head), 200);

    let ev = h.events(2).await;
    let rules: Vec<&str> = ev.iter().map(rule).collect();
    assert_eq!(
        rules,
        [
            "egress.missing_request_token",
            "egress.unknown_request_token"
        ]
    );
}

/// EGR-2: the request id is forwarded to the LLM host as `x-request-id`, so
/// it must never authorize egress under `binding: token`, in any form.
#[tokio::test]
async fn token_binding_rejects_request_id() {
    let (port, accepted) = echo_server().await;
    let mut cfg = base_cfg();
    cfg.binding = shield_config::EgressBinding::Token;
    let h = start(cfg).await;
    let req = h.activate();
    let target = format!("api.test:{port}");
    let id = req.id();
    let basic = base64_encode(&format!("{id}:"));
    for extra in [
        format!("Proxy-Authorization: Bearer {id}\r\n"),
        format!("Proxy-Authorization: Bearer {}\r\n", id.simple()),
        format!("Proxy-Authorization: Basic {basic}\r\n"),
        format!("X-Shield-Egress-Token: {id}\r\n"),
    ] {
        let (_s, head) = connect(h.addr, &target, &extra).await;
        assert_eq!(status(&head), 403, "{extra:?} -> {head}");
    }
    // The legacy id header is not a credential at all.
    let (_s, head) = connect(h.addr, &target, &format!("X-Shield-Request-Id: {id}\r\n")).await;
    assert_eq!(status(&head), 407, "{head}");
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

#[test]
fn upstream_token_header_follows_token_delivery() {
    let table = ActiveRequestTable::new();
    let id = Uuid::now_v7();
    let _g = table.register(ActiveRequest {
        request_id: id,
        started_at: UtcDateTime::now(),
        client_ip: LOCAL,
        key_id: None,
        user_id: None,
        path: "/v1/chat/completions".into(),
        model: None,
    });
    let mut cfg = EgressConfig::default();
    assert!(shield_egress::upstream_token_header(&cfg, &table, &id).is_none());
    cfg.token_delivery = shield_config::EgressTokenDelivery::UpstreamHeader;
    let (name, value) = shield_egress::upstream_token_header(&cfg, &table, &id).unwrap();
    assert_eq!(name.as_str(), "x-shield-egress-token");
    assert_eq!(value.to_str().unwrap(), table.egress_token(&id).unwrap());
    assert_ne!(value.to_str().unwrap(), id.to_string());
    assert!(value.is_sensitive());
    assert!(shield_egress::upstream_token_header(&cfg, &table, &Uuid::now_v7()).is_none());
}

#[tokio::test]
async fn event_aggregation() {
    let (port, _) = echo_server().await;
    let h = start_with(base_cfg(), Some(Duration::from_millis(300))).await;
    let target = format!("api.test:{port}");
    for _ in 0..5 {
        let (_s, head) = connect(h.addr, &target, "").await;
        assert_eq!(status(&head), 403);
    }
    // A different destination is a separate key.
    let (_s, _) = connect(h.addr, &format!("other.test:{port}"), "").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.sink.events().len(), 2, "first denial per key only");

    let ev = h.events(3).await;
    assert_eq!(ev.len(), 3);
    let summary = &ev[2];
    assert_eq!(rule(summary), "egress.unsolicited_egress");
    let text = summary.reason_text.as_deref().unwrap();
    assert!(text.contains("repeated 4 more"), "{text}");
}

#[tokio::test]
async fn max_tunnels_rejects_excess() {
    let mut cfg = base_cfg();
    cfg.max_tunnels = 1;
    let h = start(cfg).await;
    let _idle = TcpStream::connect(h.addr).await.unwrap(); // holds the only slot
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let resp = String::from_utf8(read_to_end(&mut s).await).unwrap();
    assert_eq!(status(&resp), 503, "{resp}");
    let ev = h.events(1).await;
    assert_eq!(rule(&ev[0]), "egress.max_tunnels");
}

#[tokio::test]
async fn slow_header_times_out() {
    let mut cfg = base_cfg();
    cfg.header_timeout = shield_config::DurationSpec(Duration::from_secs(1));
    let h = start(cfg).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(b"CONNECT api.test:443 HTTP/1.1\r\n")
        .await
        .unwrap();
    let resp = String::from_utf8(read_to_end(&mut s).await).unwrap();
    assert_eq!(status(&resp), 408, "{resp}");
}

#[tokio::test]
async fn tunnel_closes_when_request_ends() {
    let (port, _) = echo_server().await;
    let h = start(base_cfg()).await;
    let req = h.activate();
    let (mut s, head) = connect(h.addr, &format!("api.test:{port}"), "").await;
    assert_eq!(status(&head), 200);
    let hello = client_hello("api.test");
    s.write_all(&hello).await.unwrap();
    let mut back = vec![0u8; hello.len()];
    s.read_exact(&mut back).await.unwrap();
    drop(req); // the user request finished
    let started = std::time::Instant::now();
    assert!(read_to_end(&mut s).await.is_empty());
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// Opens a CONNECT tunnel, sends a ClientHello and waits for its echo.
async fn open_tunnel(addr: SocketAddr, target: &str, extra: &str) -> (TcpStream, u16) {
    let (mut s, head) = connect(addr, target, extra).await;
    let st = status(&head);
    if st == 200 {
        let hello = client_hello("api.test");
        s.write_all(&hello).await.unwrap();
        let mut back = vec![0u8; hello.len()];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut back))
            .await
            .unwrap()
            .unwrap();
    }
    (s, st)
}

fn reason_text(ev: &SecurityEvent) -> &str {
    ev.reason_text.as_deref().unwrap_or("")
}

/// EGR-1: one in-flight request (e.g. a trickled body) must not authorize an
/// unbounded number of tunnels under the default `any_active` binding.
#[tokio::test]
async fn any_active_caps_tunnels_per_request() {
    let (port, accepted) = echo_server().await;
    let h = start(base_cfg()).await;
    let req = h.activate();
    let target = format!("api.test:{port}");
    let mut open = Vec::new();
    for i in 0..4 {
        let (s, st) = open_tunnel(h.addr, &target, "").await;
        assert_eq!(st, 200, "tunnel {i}");
        open.push(s);
    }
    let (_s, st) = open_tunnel(h.addr, &target, "").await;
    assert_eq!(st, 429, "5th tunnel for the same request");
    let ev = h.events(1).await;
    assert_egress_event(&ev[0], "egress.request_tunnel_cap", Severity::High);
    assert!(reason_text(&ev[0]).contains(&format!("candidate_requests=[{}]", req.id())));
    assert_eq!(accepted.load(Ordering::SeqCst), 4);
    // Closing one frees a slot.
    drop(open.pop());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_s, st) = open_tunnel(h.addr, &target, "").await;
    assert_eq!(st, 200);
}

/// EGR-1: the upload budget is shared by every connection of a request.
#[tokio::test]
async fn upload_budget_shared_across_tunnels() {
    let (port, _) = echo_server().await;
    let mut cfg = base_cfg();
    cfg.max_upload_bytes_per_request = 8 * 1024;
    let h = start(cfg).await;
    let req = h.activate();
    let target = format!("api.test:{port}");
    let (mut a, st) = open_tunnel(h.addr, &target, "").await;
    assert_eq!(st, 200);
    let (mut b, st) = open_tunnel(h.addr, &target, "").await;
    assert_eq!(st, 200);
    // Each tunnel alone is far below max_upload_bytes (10 MiB).
    let chunk = vec![b'x'; 3 * 1024];
    a.write_all(&chunk).await.unwrap();
    let mut back = vec![0u8; chunk.len()];
    a.read_exact(&mut back).await.unwrap();
    let _ = b.write_all(&chunk).await;
    let mut back = vec![0u8; chunk.len()];
    let _ = b.read_exact(&mut back).await;
    // Together they now exceed the request budget: the next write is cut.
    let _ = b.write_all(&chunk).await;
    let rest = read_to_end(&mut b).await;
    assert!(rest.len() < chunk.len(), "echoed {} bytes", rest.len());
    let ev = h.events(1).await;
    assert_egress_event(&ev[0], "egress.request_upload_cap", Severity::High);
    assert_eq!(ev[0].request_id, Some(req.id()));
    // Plain HTTP is charged against the same budget: a body that would
    // fit the per-connection cap but not what is left of the request's
    // budget is refused up front.
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let msg = format!(
        "POST http://api.test:{port}/ HTTP/1.1\r\nHost: api.test:{port}\r\nContent-Length: 3072\r\n\r\n"
    );
    s.write_all(msg.as_bytes()).await.unwrap();
    let resp = String::from_utf8(read_to_end(&mut s).await).unwrap();
    assert_eq!(status(&resp), 413, "{resp}");
}

/// EGR-1: with several requests in flight each connection is attributed to
/// one of them (most remaining budget), events list every candidate, and the
/// combined cap is per request, not per host.
#[tokio::test]
async fn any_active_attribution_with_several_requests() {
    let (port, _) = echo_server().await;
    let mut cfg = base_cfg();
    cfg.max_tunnels_per_request = 2;
    let h = start(cfg).await;
    let a = h.activate();
    let b = h.activate();
    let target = format!("api.test:{port}");
    let mut open = Vec::new();
    for _ in 0..4 {
        let (s, st) = open_tunnel(h.addr, &target, "").await;
        assert_eq!(st, 200);
        open.push(s);
    }
    let (_s, st) = open_tunnel(h.addr, &target, "").await;
    assert_eq!(st, 429);
    let ev = h.events(1).await;
    let text = reason_text(&ev[0]);
    assert!(
        text.contains(&a.id().to_string()) && text.contains(&b.id().to_string()),
        "{text}"
    );

    // A tunnel dies when *its* request ends, even though another request is
    // still in flight. The older request (a) took the first tunnel.
    drop(a);
    let started = std::time::Instant::now();
    let mut closed = 0;
    for s in &mut open {
        let mut one = [0u8; 1];
        if let Ok(Ok(0)) = tokio::time::timeout(Duration::from_millis(1500), s.read(&mut one)).await
        {
            closed += 1;
        }
    }
    assert_eq!(closed, 2, "a's two tunnels close, b's stay open");
    assert!(started.elapsed() < Duration::from_secs(5));
    for s in &mut open {
        if s.write_all(b"ping").await.is_ok() {
            let mut back = [0u8; 4];
            if tokio::time::timeout(Duration::from_secs(1), s.read_exact(&mut back))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                assert_eq!(&back, b"ping");
            }
        }
    }
    drop(b);
}

/// Server that records every byte it receives on a connection (until the
/// client is quiet for 300 ms), then answers `200` and closes.
async fn raw_server() -> (u16, Arc<Mutex<Vec<Vec<u8>>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(300), s.read(&mut chunk)).await
                {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                log.lock().unwrap().push(buf);
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (port, seen)
}

/// The `Content-Length` values of a forwarded request head.
fn forwarded_lengths(raw: &[u8]) -> Vec<String> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a complete head");
    String::from_utf8_lossy(&raw[..end])
        .lines()
        .filter_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().to_string())
        })
        .collect()
}

/// The body a plain-HTTP request carries is always forwarded with its
/// length: naming `Content-Length` in `Connection` (a hop-by-hop list) must
/// not strip the framing while the body is still sent, which the upstream
/// would read as a second request that no check has seen.
#[tokio::test]
async fn forwarded_body_always_keeps_its_length() {
    let (port, seen) = raw_server().await;
    let h = start(base_cfg()).await;
    let _req = h.activate();
    let inner = "GET /other HTTP/1.1\r\nHost: evil.test\r\n\r\n";
    for connection in [
        "content-length",
        "Content-Length, keep-alive",
        "close,CONTENT-LENGTH",
    ] {
        let mut s = TcpStream::connect(h.addr).await.unwrap();
        let msg = format!(
            "POST http://api.test:{port}/a HTTP/1.1\r\nHost: api.test:{port}\r\n\
             Connection: {connection}\r\nContent-Length: {}\r\n\r\n{inner}",
            inner.len()
        );
        s.write_all(msg.as_bytes()).await.unwrap();
        let resp = String::from_utf8(read_to_end(&mut s).await).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "{connection}: {resp}");
        let got = seen.lock().unwrap().pop().expect("forwarded");
        assert_eq!(
            forwarded_lengths(&got),
            [inner.len().to_string()],
            "{connection}: {}",
            String::from_utf8_lossy(&got)
        );
        assert!(got.ends_with(inner.as_bytes()));
    }
    // Benign: other names listed in Connection are still dropped, and a
    // repeated identical length is forwarded once.
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let msg = format!(
        "POST http://api.test:{port}/a HTTP/1.1\r\nHost: api.test:{port}\r\n\
         Connection: x-hop\r\nX-Hop: 1\r\nX-End: 2\r\nContent-Length: 3, 3\r\n\
         Content-Length: 3\r\n\r\nabc"
    );
    s.write_all(msg.as_bytes()).await.unwrap();
    let resp = String::from_utf8(read_to_end(&mut s).await).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let got = seen.lock().unwrap().pop().expect("forwarded");
    let text = String::from_utf8_lossy(&got).to_string();
    assert_eq!(forwarded_lengths(&got), ["3"], "{text}");
    assert!(!text.to_ascii_lowercase().contains("x-hop"), "{text}");
    assert!(text.contains("X-End: 2\r\n"), "{text}");
    assert!(text.ends_with("\r\n\r\nabc"), "{text}");
    // A request without a body is forwarded without a length.
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let msg = format!("GET http://api.test:{port}/a HTTP/1.1\r\nHost: api.test:{port}\r\n\r\n");
    s.write_all(msg.as_bytes()).await.unwrap();
    let resp = String::from_utf8(read_to_end(&mut s).await).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let got = seen.lock().unwrap().pop().expect("forwarded");
    assert!(forwarded_lengths(&got).is_empty());
}

/// Server that keeps every byte it receives on a connection until the
/// client closes it (or 5 s pass), and never answers.
async fn sink_server() -> (u16, Arc<Mutex<Vec<u8>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let mut chunk = [0u8; 4096];
                while let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(5), s.read(&mut chunk)).await
                {
                    if n == 0 {
                        break;
                    }
                    log.lock().unwrap().extend_from_slice(&chunk[..n]);
                }
            });
        }
    });
    (port, seen)
}

/// A plain-HTTP request whose body is still arriving is cut when the
/// request it is attributed to ends, like a tunnel: the rest of the body
/// never leaves.
#[tokio::test]
async fn plain_http_body_stops_when_request_ends() {
    let (port, seen) = sink_server().await;
    let h = start(base_cfg()).await;
    let req = h.activate();
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let msg = format!(
        "POST http://api.test:{port}/a HTTP/1.1\r\nHost: api.test:{port}\r\n\
         Content-Length: 10\r\n\r\nab"
    );
    s.write_all(msg.as_bytes()).await.unwrap();
    for _ in 0..200 {
        if seen.lock().unwrap().ends_with(b"\r\n\r\nab") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(seen.lock().unwrap().ends_with(b"\r\n\r\nab"));
    drop(req); // the user request finished
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let _ = s.write_all(b"cdefghij").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let got = seen.lock().unwrap().clone();
    assert!(
        got.ends_with(b"\r\n\r\nab"),
        "{}",
        String::from_utf8_lossy(&got)
    );
    let started = std::time::Instant::now();
    assert!(read_to_end(&mut s).await.is_empty());
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// A tunnel whose request ended before the ClientHello arrived never
/// reaches the destination (nothing of the client is sent after the
/// request ended).
#[tokio::test]
async fn tunnel_is_not_opened_after_request_ends() {
    let (port, accepted) = echo_server().await;
    let h = start(base_cfg()).await;
    let req = h.activate();
    let (mut s, head) = connect(h.addr, &format!("api.test:{port}"), "").await;
    assert_eq!(status(&head), 200);
    drop(req); // the user request finished before the tunnel was used
    tokio::time::sleep(Duration::from_millis(800)).await;
    let _ = s.write_all(&client_hello("api.test")).await;
    let started = std::time::Instant::now();
    assert!(read_to_end(&mut s).await.is_empty());
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "no upstream connection");
}
