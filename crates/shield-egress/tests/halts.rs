//! Kill switch in the egress guard: a halted service or principal gets no
//! new outbound connection, and its open tunnels and forwarded requests
//! are closed at the change, while other principals' connections go on.
//! A test resolver maps every name to 127.0.0.1.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shield_config::EgressConfig;
use shield_core::datetime::UtcDateTime;
use shield_core::{
    ActiveRequest, ActiveRequestGuard, ActiveRequestTable, EventKind, HaltHit, HaltObserver,
    HaltScope, HaltSubject, HaltSwitch, HaltTarget, MemorySink, Principal, Registry, SecurityEvent,
    Severity,
};
use shield_egress::{EgressProxy, ResolveFuture, Resolver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::rustls;
use uuid::Uuid;

const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

struct AllLocal;

impl Resolver for AllLocal {
    fn resolve(&self, _host: &str) -> ResolveFuture {
        Box::pin(async { Ok(vec![LOCAL]) })
    }
}

/// A halt switch for tests: at most one halt, of the service or a key.
/// `tokenless`: `halt.egress_without_token: refuse`.
#[derive(Default)]
struct TestHalts {
    halt: Mutex<Option<(Option<String>, HaltScope)>>,
    observers: Mutex<Vec<HaltObserver>>,
    refused: AtomicUsize,
    tokenless: std::sync::atomic::AtomicBool,
}

impl TestHalts {
    fn set(&self, key: Option<&str>, scope: HaltScope) {
        *self.halt.lock().unwrap() = Some((key.map(str::to_string), scope));
        let observers = self.observers.lock().unwrap().clone();
        for o in observers {
            o();
        }
    }

    fn clear(&self) {
        *self.halt.lock().unwrap() = None;
        let observers = self.observers.lock().unwrap().clone();
        for o in observers {
            o();
        }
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
        0
    }
    fn observe(&self, o: HaltObserver) {
        self.observers.lock().unwrap().push(o);
    }
    fn refused(&self, _hit: &HaltHit) {
        self.refused.fetch_add(1, Ordering::SeqCst);
    }
    fn egress_without_token(&self) -> Option<HaltHit> {
        if !self.tokenless.load(Ordering::SeqCst) {
            return None;
        }
        match self.halt.lock().unwrap().clone()? {
            (Some(k), scope) => Some(HaltHit {
                target: HaltTarget::Principal(Principal::Key(k)),
                scope,
            }),
            (None, _) => None,
        }
    }
}

struct Harness {
    addr: SocketAddr,
    sink: MemorySink,
    table: ActiveRequestTable,
    halts: Arc<TestHalts>,
    _stop: oneshot::Sender<()>,
}

impl Harness {
    async fn start() -> Self {
        Self::start_with(shield_config::EgressBinding::AnyActive).await
    }

    async fn start_with(binding: shield_config::EgressBinding) -> Self {
        let cfg = EgressConfig {
            allow: vec!["api.test:*".into()],
            allow_private: vec!["127.0.0.1/32".parse().unwrap()],
            binding,
            ..EgressConfig::default()
        };
        let sink = MemorySink::new();
        let table = ActiveRequestTable::new();
        let halts = Arc::new(TestHalts::default());
        let registry = Registry::new()
            .with_sink(Arc::new(sink.clone()))
            .with_active_requests(table.clone())
            .with_halts(halts.clone());
        let proxy = EgressProxy::builder(&cfg, registry)
            .resolver(Arc::new(AllLocal))
            .build()
            .expect("valid config");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(proxy.serve(listener, async move {
            let _ = rx.await;
        }));
        Self {
            addr,
            sink,
            table,
            halts,
            _stop: tx,
        }
    }

    /// A request of key `key` in flight.
    fn activate(&self, key: &str) -> ActiveRequestGuard {
        self.table.register(ActiveRequest {
            request_id: Uuid::now_v7(),
            started_at: UtcDateTime::now(),
            client_ip: LOCAL,
            key_id: Some(key.into()),
            user_id: None,
            path: "/v1/chat/completions".into(),
            model: Some("m".into()),
        })
    }

    async fn halted_events(&self, n: usize) -> Vec<SecurityEvent> {
        for _ in 0..300 {
            let ev = self.halted_now();
            if ev.len() >= n {
                return ev;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.halted_now()
    }

    fn halted_now(&self) -> Vec<SecurityEvent> {
        self.sink
            .events()
            .into_iter()
            .filter(|e| e.findings.iter().any(|f| f.rule_id == "egress.halted"))
            .collect()
    }
}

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

/// An HTTP server that answers with an endless trickle (one byte every
/// 20 ms) and counts the connections that are still open.
async fn trickle_server() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let open = Arc::new(AtomicUsize::new(0));
    let count = open.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                count.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n";
                if s.write_all(head).await.is_ok() {
                    while s.write_all(b"x").await.is_ok() {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
                count.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (port, open)
}

async fn connect(addr: SocketAddr, target: &str) -> (TcpStream, u16) {
    connect_with(addr, target, "").await
}

/// `CONNECT` with extra header lines (each ending in CRLF).
async fn connect_with(addr: SocketAddr, target: &str, headers: &str) -> (TcpStream, u16) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{headers}\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match s.read(&mut b).await {
            Ok(1) => head.push(b[0]),
            _ => break,
        }
    }
    let head = String::from_utf8_lossy(&head).to_string();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (s, status)
}

fn client_hello(sni: &str) -> Vec<u8> {
    let provider = shield_tls::shared_crypto_provider();
    let cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(cfg, name).unwrap();
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    out
}

/// A CONNECT tunnel through which a ClientHello went and came back.
async fn open_tunnel(addr: SocketAddr, port: u16) -> TcpStream {
    let (mut s, status) = connect(addr, &format!("api.test:{port}")).await;
    assert_eq!(status, 200);
    let hello = client_hello("api.test");
    s.write_all(&hello).await.unwrap();
    let mut back = vec![0u8; hello.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut back))
        .await
        .expect("echo in time")
        .unwrap();
    s
}

/// Whether the tunnel still carries data both ways.
async fn alive(s: &mut TcpStream) -> bool {
    if s.write_all(b"ping").await.is_err() {
        return false;
    }
    let mut back = [0u8; 4];
    matches!(
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut back)).await,
        Ok(Ok(_))
    ) && &back == b"ping"
}

/// Reads until the proxy closes the connection; the time it took.
async fn closed_within(s: &mut TcpStream, limit: Duration) -> Duration {
    let at = Instant::now();
    let mut sink = [0u8; 4096];
    loop {
        match tokio::time::timeout_at((at + limit).into(), s.read(&mut sink)).await {
            Err(_) => panic!("still open after {limit:?}"),
            Ok(Ok(0)) | Ok(Err(_)) => return at.elapsed(),
            Ok(Ok(_)) => {}
        }
    }
}

#[tokio::test]
async fn a_halted_principal_gets_no_new_connection() {
    let (port, accepted) = echo_server().await;
    let h = Harness::start().await;
    h.halts.set(Some("team-a"), HaltScope::Agents);

    let req = h.activate("team-a");
    let (_s, status) = connect(h.addr, &format!("api.test:{port}")).await;
    assert_eq!(status, 403);
    let ev = h.halted_events(1).await;
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].kind, EventKind::EgressBlocked);
    assert_eq!(ev[0].severity, Severity::High);
    assert_eq!(ev[0].request_id, Some(req.id()));
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "no connection was made");
    assert_eq!(h.halts.refused.load(Ordering::SeqCst), 1);
    drop(req);

    // Another key is not halted.
    let other = h.activate("team-b");
    let mut s = open_tunnel(h.addr, port).await;
    assert!(alive(&mut s).await);
    drop((s, other));

    // Released: team-a connects again.
    h.halts.clear();
    let _req = h.activate("team-a");
    let mut s = open_tunnel(h.addr, port).await;
    assert!(alive(&mut s).await);
}

#[tokio::test]
async fn a_global_halt_refuses_every_principal() {
    let (port, accepted) = echo_server().await;
    let h = Harness::start().await;
    h.halts.set(None, HaltScope::Agents);
    let _req = h.activate("team-b");
    let (_s, status) = connect(h.addr, &format!("api.test:{port}")).await;
    assert_eq!(status, 403);
    assert_eq!(h.halted_events(1).await.len(), 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn open_tunnels_of_a_halted_principal_are_closed() {
    let (port, _) = echo_server().await;
    let h = Harness::start().await;
    let _req = h.activate("team-a");
    let mut s = open_tunnel(h.addr, port).await;
    assert!(alive(&mut s).await);

    h.halts.set(Some("team-a"), HaltScope::Agents);
    let took = closed_within(&mut s, Duration::from_secs(2)).await;
    assert!(took < Duration::from_secs(1), "closed at once: {took:?}");
    let ev = h.halted_events(1).await;
    assert_eq!(ev.len(), 1, "one event for the closed tunnel");
    assert!(
        ev[0].findings[0].evidence.contains("closed after"),
        "{:?}",
        ev[0].findings
    );
}

#[tokio::test]
async fn other_principals_tunnels_stay_open() {
    let (port, _) = echo_server().await;
    let h = Harness::start().await;
    let _req = h.activate("team-b");
    let mut s = open_tunnel(h.addr, port).await;
    h.halts.set(Some("team-a"), HaltScope::Agents);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(alive(&mut s).await, "team-b is not halted");
    assert!(h.halted_now().is_empty());
}

#[tokio::test]
async fn a_forwarded_request_is_cut_and_its_upstream_closed() {
    let (port, open) = trickle_server().await;
    let h = Harness::start().await;
    let req = h.activate("team-a");
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let msg = format!(
        "GET http://api.test:{port}/v1/x HTTP/1.1\r\nHost: api.test:{port}\r\n\
         Proxy-Authorization: Bearer {}\r\n\r\n",
        req.id()
    );
    s.write_all(msg.as_bytes()).await.unwrap();
    let mut first = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut first))
        .await
        .expect("answer in time")
        .unwrap();
    assert!(String::from_utf8_lossy(&first[..n]).starts_with("HTTP/1.1 200"));
    assert_eq!(open.load(Ordering::SeqCst), 1);

    h.halts.set(None, HaltScope::All);
    let took = closed_within(&mut s, Duration::from_secs(2)).await;
    assert!(took < Duration::from_secs(1), "{took:?}");
    let deadline = Instant::now() + Duration::from_secs(2);
    while open.load(Ordering::SeqCst) != 0 {
        assert!(
            Instant::now() < deadline,
            "the upstream connection was not closed"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `halt.egress_without_token: refuse`: while a principal halt is in
/// effect, a connection that presents no egress token is refused whoever
/// has requests in flight, and open ones are closed; released, they work
/// again.
#[tokio::test]
async fn without_a_token_connections_stop_while_a_principal_is_halted() {
    let (port, accepted) = echo_server().await;
    let h = Harness::start().await;
    h.halts.tokenless.store(true, Ordering::SeqCst);
    let other = h.activate("team-b");
    let mut open = open_tunnel(h.addr, port).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    h.halts.set(Some("team-a"), HaltScope::Agents);
    let took = closed_within(&mut open, Duration::from_secs(2)).await;
    assert!(took < Duration::from_secs(1), "{took:?}");
    let (_s, status) = connect(h.addr, &format!("api.test:{port}")).await;
    assert_eq!(status, 403);
    let _a = h.activate("team-a");
    let (_s, status) = connect(h.addr, &format!("api.test:{port}")).await;
    assert_eq!(status, 403);
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "no new connection");
    // Reported (aggregated per destination and reason).
    assert!(!h.halted_events(1).await.is_empty());

    h.halts.clear();
    let mut s = open_tunnel(h.addr, port).await;
    assert!(alive(&mut s).await);
    drop(other);
}

/// `egress.binding: token`: the connection presenting a request's token is
/// that request's, so a principal halt stops its principal's connections
/// and no one else's, whatever else is in flight.
#[tokio::test]
async fn with_token_binding_a_principal_halt_follows_the_token() {
    let (port, accepted) = echo_server().await;
    let h = Harness::start_with(shield_config::EgressBinding::Token).await;
    let a = h.activate("team-a");
    let b = h.activate("team-b");
    let token = |g: &ActiveRequestGuard| {
        let t = h.table.egress_token(&g.id()).expect("a token");
        format!("X-Shield-Egress-Token: {t}\r\n")
    };
    h.halts.set(Some("team-a"), HaltScope::Agents);
    let target = format!("api.test:{port}");
    let (_s, status) = connect_with(h.addr, &target, &token(&a)).await;
    assert_eq!(status, 403, "team-a's connection");
    let (mut s, status) = connect_with(h.addr, &target, &token(&b)).await;
    assert_eq!(status, 200, "team-b's connection");
    let hello = client_hello("api.test");
    s.write_all(&hello).await.unwrap();
    let mut back = vec![0u8; hello.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut back))
        .await
        .expect("echo in time")
        .unwrap();
    assert!(alive(&mut s).await);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    // Without a token there is no connection at all with this binding.
    let (_s, status) = connect(h.addr, &target).await;
    assert_eq!(status, 407);
}
