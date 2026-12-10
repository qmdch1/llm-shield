//! Delivery over real sockets on 127.0.0.1: udp, tcp (both framings), tls,
//! reconnects, shutdown.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use shield_config::SiemConfig;
use shield_core::datetime::UtcDateTime;
use shield_core::{
    AccessRecord, AccessVerdict, Action, AdminAuditOutcome, AdminAuditRecord, EventKind,
    SecurityEvent, Severity, Source, Stage,
};
use shield_siem::{Siem, SiemError, SiemOptions, SiemTargetStats};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

/// Generous: only reached when something is broken.
const PATIENCE: Duration = Duration::from_secs(60);

/// A DNS label this long fails in the resolver without a query.
fn unresolvable() -> String {
    format!("{}:514", "x".repeat(70))
}

fn config(targets: Value) -> SiemConfig {
    serde_json::from_value(json!({ "hostname": "gw01", "targets": targets })).expect("config")
}

fn options() -> SiemOptions {
    SiemOptions {
        node: Some("seoul-1".into()),
        version: "9.9.9".into(),
    }
}

fn start(cfg: &SiemConfig) -> Siem {
    shield_siem::start(cfg, options())
        .expect("start")
        .expect("targets")
}

fn event(marker: &str) -> SecurityEvent {
    SecurityEvent::new(
        EventKind::InboundBlocked,
        Source::from_peer("192.0.2.9".parse().unwrap()),
        Stage::RequestPrompt,
        Action::Block {
            reason: "test".into(),
        },
    )
    .with_severity(Severity::High)
    .with_path("/v1/chat/completions")
    .with_reason(marker)
}

async fn publish(siem: &Siem, marker: &str) {
    siem.event_sink().publish(&event(marker)).await;
}

fn admin_record(endpoint: &str) -> AdminAuditRecord {
    AdminAuditRecord {
        ts: UtcDateTime::now(),
        admin_id: Some("ops".into()),
        role: Some("admin"),
        peer: "192.0.2.10".parse().unwrap(),
        method: "GET".into(),
        endpoint: endpoint.into(),
        query: String::new(),
        status: 200,
        outcome: AdminAuditOutcome::Allowed,
    }
}

async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
    timeout(PATIENCE, f)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"))
}

/// Polls the first target until `ready`.
async fn until(siem: &Siem, what: &str, ready: impl Fn(&SiemTargetStats) -> bool) {
    let wait = async {
        loop {
            if ready(&siem.stats()[0]) {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    };
    if timeout(PATIENCE, wait).await.is_err() {
        panic!("timed out: {what}: {:?}", siem.stats());
    }
}

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    (listener, addr)
}

/// A loopback port nothing listens on.
async fn closed_port() -> SocketAddr {
    listener().await.1
}

async fn accept(listener: &TcpListener) -> TcpStream {
    within("accept", listener.accept()).await.expect("accept").0
}

/// One newline-framed message; `None` at end of stream.
async fn line<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> Option<String> {
    let mut out = String::new();
    let n = within("line", reader.read_line(&mut out))
        .await
        .expect("read");
    if n == 0 {
        return None;
    }
    assert_eq!(out.pop(), Some('\n'), "unterminated: {out:?}");
    Some(out)
}

/// One octet-counted message.
async fn counted<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> String {
    within("octet counted message", async {
        let mut len = Vec::new();
        reader.read_until(b' ', &mut len).await.expect("length");
        assert_eq!(len.pop(), Some(b' '), "no length: {len:?}");
        let len: usize = std::str::from_utf8(&len)
            .expect("utf-8")
            .parse()
            .expect("number");
        let mut message = vec![0; len];
        reader.read_exact(&mut message).await.expect("message");
        String::from_utf8(message).expect("utf-8")
    })
    .await
}

async fn datagram(socket: &UdpSocket) -> String {
    let mut buf = vec![0; 65_536];
    let n = within("datagram", socket.recv(&mut buf))
        .await
        .expect("recv");
    buf.truncate(n);
    String::from_utf8(buf).expect("utf-8")
}

#[tokio::test]
async fn no_target_means_no_forwarder() {
    assert!(shield_siem::start(&SiemConfig::default(), options())
        .expect("start")
        .is_none());
}

#[tokio::test]
async fn only_unfixable_problems_fail_start() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let tls = |tls: Value| {
        shield_siem::start(
            &config(json!([{ "address": "127.0.0.1:6514", "transport": "tls", "tls": tls }])),
            options(),
        )
        .map(|_| ())
    };
    for ca in [dir.path().join("missing.pem"), empty] {
        let e = tls(json!({ "ca": ca })).expect_err("no CA");
        assert!(matches!(e, SiemError::Tls { .. }), "{e}");
    }
    let e = tls(json!({ "server_name": "not a name" })).expect_err("name");
    assert!(matches!(e, SiemError::ServerName { .. }), "{e}");

    // `check` reports the same problems without starting anything.
    let check = |tls: Value| {
        shield_siem::check(&config(
            json!([{ "address": "127.0.0.1:6514", "transport": "tls", "tls": tls }]),
        ))
    };
    let e = check(json!({ "ca": dir.path().join("missing.pem") })).expect_err("no CA");
    assert!(matches!(e, SiemError::Tls { .. }), "{e}");
    let e = check(json!({ "server_name": "not a name" })).expect_err("name");
    assert!(matches!(e, SiemError::ServerName { .. }), "{e}");
    assert!(shield_siem::check(&SiemConfig::default()).is_ok());
    assert!(shield_siem::check(&config(json!([{ "address": unresolvable() }]))).is_ok());

    // An unreachable collector is not an error, nor is an unknown name.
    for address in [closed_port().await.to_string(), unresolvable()] {
        let siem = start(&config(json!([{ "address": address }])));
        until(&siem, "connect failure", |s| s.failed > 0).await;
        let stats = &siem.stats()[0];
        assert!(!stats.connected);
        assert_eq!(stats.name, address);
        assert_eq!(stats.transport, "tcp");
        assert!(stats
            .last_error
            .as_deref()
            .unwrap()
            .starts_with("connect: "));
        siem.shutdown(Duration::ZERO).await;
    }
}

#[tokio::test]
async fn udp_one_datagram_per_message() {
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let siem = start(&config(json!([{
        "name": "legacy",
        "address": receiver.local_addr().unwrap().to_string(),
        "transport": "udp",
        "header": "rfc3164"
    }])));
    publish(&siem, "first").await;
    siem.audit_sink()
        .expect("audit")
        .record(&admin_record("/admin/status"));
    publish(&siem, &"긴 사유 ".repeat(1000)).await;

    let first = datagram(&receiver).await;
    assert!(first.starts_with("<131>"), "{first}");
    assert!(first.contains(" gw01 shield["), "{first}");
    assert!(first.ends_with(" msg=first"), "{first}");
    let audit = datagram(&receiver).await;
    assert!(audit.contains("|admin.audit|allowed|1|"), "{audit}");
    let long = datagram(&receiver).await;
    assert!(
        long.len() <= 1400 && long.len() > 1396,
        "{} bytes",
        long.len()
    );

    until(&siem, "sent", |s| s.sent == 3).await;
    let stats = &siem.stats()[0];
    assert!(stats.connected);
    assert_eq!((stats.name.as_str(), stats.transport), ("legacy", "udp"));
    assert_eq!((stats.queued, stats.dropped, stats.failed), (0, 0, 0));
    siem.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn tcp_newline_framing_keeps_the_order() {
    let (listener, addr) = listener().await;
    let siem = start(&config(json!([{ "address": addr.to_string() }])));
    for i in 0..200 {
        publish(&siem, &format!("message {i}\nsecond line")).await;
    }
    let mut reader = BufReader::new(accept(&listener).await);
    for i in 0..200 {
        let m = line(&mut reader).await.expect("open");
        assert!(m.starts_with("<131>1 "), "{m}");
        assert!(
            m.ends_with(&format!(" msg=message {i}\\nsecond line")),
            "{m}"
        );
    }
    until(&siem, "sent", |s| s.sent == 200).await;
    assert!(siem.stats()[0].connected);
    siem.shutdown(Duration::from_secs(5)).await;
    assert_eq!(line(&mut reader).await, None);
    assert!(!siem.stats()[0].connected);
}

#[tokio::test]
async fn tcp_octet_counting_framing() {
    let (listener, addr) = listener().await;
    let siem = start(&config(json!([{
        "address": addr.to_string(),
        "framing": "octet_counting",
        "format": "json"
    }])));
    for marker in ["하나", "둘", "three"] {
        publish(&siem, marker).await;
    }
    let mut reader = BufReader::new(accept(&listener).await);
    for marker in ["하나", "둘", "three"] {
        let m = counted(&mut reader).await;
        let payload = &m[m.find(" - ").unwrap() + 3..];
        let v: Value = serde_json::from_str(payload).expect("JSON");
        assert_eq!(v["reason"], marker);
        assert_eq!(v["node"], "seoul-1");
    }
    siem.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn admin_audit_records_and_per_target_filters() {
    let (all, all_addr) = listener().await;
    let (critical, critical_addr) = listener().await;
    let (audit, audit_addr) = listener().await;
    let siem = start(&config(json!([
        { "address": all_addr.to_string(), "format": "json" },
        { "address": critical_addr.to_string(), "min_severity": "critical" },
        { "address": audit_addr.to_string(), "types": ["admin.*"] },
    ])));
    publish(&siem, "high").await;
    let mut record = admin_record("/admin/keys");
    record.query = "limit=1".into();
    siem.audit_sink().expect("audit").record(&record);
    siem.event_sink()
        .publish(&event("critical").with_severity(Severity::Critical))
        .await;

    let mut all = BufReader::new(accept(&all).await);
    let mut critical = BufReader::new(accept(&critical).await);
    let mut audit = BufReader::new(accept(&audit).await);
    assert!(line(&mut all)
        .await
        .unwrap()
        .contains("\"reason\":\"high\""));
    let m = line(&mut all).await.unwrap();
    let v: Value = serde_json::from_str(&m[m.find(" - ").unwrap() + 3..]).expect("JSON");
    assert_eq!(v["type"], "admin.audit");
    assert_eq!(v["admin_id"], "ops");
    assert_eq!(v["endpoint"], "/admin/keys");
    assert_eq!(v["query"], "limit=1");
    assert!(line(&mut all)
        .await
        .unwrap()
        .contains("\"reason\":\"critical\""));
    assert!(line(&mut critical)
        .await
        .unwrap()
        .ends_with(" msg=critical"));
    let m = line(&mut audit).await.unwrap();
    assert!(m.contains(" admin.audit - CEF:0|"), "{m}");
    assert!(m.contains(" request=/admin/keys "), "{m}");

    siem.shutdown(Duration::from_secs(5)).await;
    // Nothing else was sent to the filtered targets.
    assert_eq!(line(&mut critical).await, None);
    assert_eq!(line(&mut audit).await, None);
    let sent: Vec<u64> = siem.stats().iter().map(|s| s.sent).collect();
    assert_eq!(sent, [3, 1, 1]);
}

fn access_record(path: &str, verdict: AccessVerdict, status: u16) -> AccessRecord {
    let mut source = Source::from_peer("10.9.8.7".parse().unwrap());
    source.key_id = Some("team-a".into());
    AccessRecord {
        request_id: Uuid::now_v7(),
        ts: UtcDateTime::now(),
        source,
        method: "POST".into(),
        path: path.into(),
        model: Some("llama3".into()),
        status,
        verdict,
        stream: false,
        prompt_tokens: Some(12),
        completion_tokens: Some(34),
        latency_ms: 56,
    }
}

/// `siem.access_log`: off by default; on, every finished request is one
/// `request.log` message, subject to the same per-target filters.
#[tokio::test]
async fn access_records_are_opt_in_and_filtered() {
    let cfg = config(json!([{ "address": closed_port().await.to_string() }]));
    let siem = start(&cfg);
    assert!(siem.recorder().is_none(), "access_log is off by default");
    siem.shutdown(Duration::ZERO).await;

    let (all, all_addr) = listener().await;
    let (blocked, blocked_addr) = listener().await;
    let (events, events_addr) = listener().await;
    let mut cfg = config(json!([
        { "address": all_addr.to_string(), "format": "json" },
        { "address": blocked_addr.to_string(), "types": ["request.*"], "min_severity": "medium" },
        { "address": events_addr.to_string(), "types": ["inbound.*"] },
    ]));
    cfg.access_log = true;
    let siem = start(&cfg);
    let recorder = siem.recorder().expect("recorder");
    assert!(!recorder.stores_raw(), "request bodies never go to syslog");
    recorder.record(&access_record(
        "/v1/chat/completions",
        AccessVerdict::Allow,
        200,
    ));
    recorder.record(&access_record("/v1/embeddings", AccessVerdict::Block, 403));
    publish(&siem, "event").await;

    let mut all = BufReader::new(accept(&all).await);
    let mut blocked = BufReader::new(accept(&blocked).await);
    let mut events = BufReader::new(accept(&events).await);
    let m = line(&mut all).await.unwrap();
    assert!(m.contains(" request.log - {"), "{m}");
    let v: Value = serde_json::from_str(&m[m.find(" - ").unwrap() + 3..]).expect("JSON");
    assert_eq!(v["type"], "request.log");
    assert_eq!(v["path"], "/v1/chat/completions");
    assert_eq!(v["verdict"], "allow");
    assert_eq!(v["key_id"], "team-a");
    assert_eq!(v["client_ip"], "10.9.8.7");
    assert!(line(&mut all)
        .await
        .unwrap()
        .contains("\"verdict\":\"block\""));
    assert!(line(&mut all)
        .await
        .unwrap()
        .contains("\"reason\":\"event\""));
    // Only the refused request is `medium`.
    let m = line(&mut blocked).await.unwrap();
    assert!(m.contains("|request.log|block|5|"), "{m}");
    assert!(m.contains(" request=/v1/embeddings"), "{m}");
    // A target that asks for events only gets no access record.
    assert!(line(&mut events).await.unwrap().ends_with(" msg=event"));

    siem.shutdown(Duration::from_secs(5)).await;
    assert_eq!(line(&mut blocked).await, None);
    assert_eq!(line(&mut events).await, None);
}

#[tokio::test]
async fn admin_audit_can_be_switched_off() {
    let mut cfg = config(json!([{ "address": closed_port().await.to_string() }]));
    cfg.admin_audit = false;
    let siem = start(&cfg);
    assert!(siem.audit_sink().is_none());
    assert_eq!(siem.event_sink().name(), "siem");
    siem.shutdown(Duration::ZERO).await;
}

#[tokio::test]
async fn reconnects_after_the_collector_closes_the_connection() {
    let (listener, addr) = listener().await;
    let siem = start(&config(json!([{ "address": addr.to_string() }])));
    publish(&siem, "before").await;
    let mut reader = BufReader::new(accept(&listener).await);
    assert!(line(&mut reader).await.unwrap().ends_with(" msg=before"));
    drop(reader);

    // The sender notices and comes back by itself.
    let mut reader = BufReader::new(accept(&listener).await);
    publish(&siem, "after").await;
    assert!(line(&mut reader).await.unwrap().ends_with(" msg=after"));
    until(&siem, "sent", |s| s.sent == 2).await;
    assert!(siem.stats()[0].failed >= 1);
    siem.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn messages_queued_while_the_collector_is_down_arrive_after_its_restart() {
    let (first, addr) = listener().await;
    let siem = start(&config(json!([{ "address": addr.to_string() }])));
    publish(&siem, "before").await;
    let mut reader = BufReader::new(accept(&first).await);
    assert!(line(&mut reader).await.unwrap().ends_with(" msg=before"));
    until(&siem, "sent", |s| s.sent == 1).await;
    drop(first);
    drop(reader);
    until(&siem, "disconnect noticed", |s| !s.connected).await;

    for marker in ["one", "two", "three"] {
        publish(&siem, marker).await;
    }
    until(&siem, "connect refused", |s| s.failed >= 2).await;
    assert_eq!(siem.stats()[0].queued, 3);

    let again = TcpListener::bind(addr).await.expect("same port");
    let mut reader = BufReader::new(accept(&again).await);
    for marker in ["one", "two", "three"] {
        let m = line(&mut reader).await.unwrap();
        assert!(m.ends_with(&format!(" msg={marker}")), "{m}");
    }
    until(&siem, "sent", |s| s.sent == 4 && s.queued == 0).await;
    assert!(siem.stats()[0].connected);
    siem.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn a_full_queue_drops_the_oldest() {
    let (first, addr) = listener().await;
    drop(first);
    let mut cfg = config(json!([{ "address": addr.to_string() }]));
    cfg.queue_size = 5;
    let siem = start(&cfg);
    for i in 0..20 {
        publish(&siem, &format!("n{i}")).await;
    }
    let stats = &siem.stats()[0];
    assert_eq!((stats.queued, stats.dropped, stats.sent), (5, 15, 0));

    let collector = TcpListener::bind(addr).await.expect("same port");
    let mut reader = BufReader::new(accept(&collector).await);
    for i in 15..20 {
        let m = line(&mut reader).await.unwrap();
        assert!(m.ends_with(&format!(" msg=n{i}")), "{m}");
    }
    siem.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn shutdown_sends_what_is_queued() {
    let (listener, addr) = listener().await;
    let siem = start(&config(json!([{ "address": addr.to_string() }])));
    for i in 0..2000 {
        publish(&siem, &format!("n{i}")).await;
    }
    let receive = tokio::spawn(async move {
        let mut reader = BufReader::new(accept(&listener).await);
        let mut got = 0;
        while let Some(m) = line(&mut reader).await {
            assert!(m.ends_with(&format!(" msg=n{got}")), "{m}");
            got += 1;
        }
        got
    });
    within("shutdown", siem.shutdown(PATIENCE)).await;
    let stats = &siem.stats()[0];
    assert_eq!((stats.sent, stats.queued, stats.dropped), (2000, 0, 0));
    assert_eq!(within("receiver", receive).await.unwrap(), 2000);
}

#[tokio::test]
async fn shutdown_gives_up_after_the_budget() {
    let addr = closed_port().await;
    let siem = start(&config(json!([
        { "address": addr.to_string() },
        { "name": "udp", "address": unresolvable(), "transport": "udp" },
    ])));
    publish(&siem, "undeliverable").await;
    let started = std::time::Instant::now();
    within("shutdown", siem.shutdown(Duration::from_millis(300))).await;
    assert!(started.elapsed() < Duration::from_secs(20));
    for stats in siem.stats() {
        assert_eq!((stats.queued, stats.sent), (1, 0), "{stats:?}");
        assert!(!stats.connected);
    }
    // Publishing and shutting down again stay harmless.
    publish(&siem, "late").await;
    within("second shutdown", siem.shutdown(Duration::from_secs(1))).await;
}

#[tokio::test]
async fn dropping_every_handle_flushes_and_closes() {
    let (listener, addr) = listener().await;
    let siem = start(&config(json!([{ "address": addr.to_string() }])));
    let sink = siem.event_sink();
    drop(siem);
    sink.publish(&event("last")).await;
    drop(sink);
    let mut reader = BufReader::new(accept(&listener).await);
    assert!(line(&mut reader).await.unwrap().ends_with(" msg=last"));
    assert_eq!(line(&mut reader).await, None);
}

// ------------------------------------------------------------------ TLS

struct Ca(CertifiedIssuer<'static, KeyPair>);

impl Ca {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        Self(CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap())
    }

    /// A certificate and key for `names`.
    fn issue(&self, names: &[&str]) -> (rcgen::Certificate, KeyPair) {
        let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(names)
            .unwrap()
            .signed_by(&key, &self.0)
            .unwrap();
        (cert, key)
    }

    /// A server with a certificate of this CA; with `clients`, one that
    /// requires a client certificate of that CA.
    fn server(&self, names: &[&str], clients: Option<&Ca>) -> TlsAcceptor {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let (cert, key) = self.issue(names);
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = match clients {
            None => builder.with_no_client_auth(),
            Some(ca) => {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(ca.0.der().clone()).unwrap();
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                )
                .build()
                .unwrap();
                builder.with_client_cert_verifier(verifier)
            }
        };
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = builder
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }

    fn write(&self, dir: &tempfile::TempDir) -> std::path::PathBuf {
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, self.0.pem()).unwrap();
        path
    }
}

/// Accepts handshakes until one succeeds, for as long as the test runs.
async fn tls_accept(
    listener: &TcpListener,
    acceptor: &TlsAcceptor,
) -> BufReader<tokio_rustls::server::TlsStream<TcpStream>> {
    let tcp = accept(listener).await;
    BufReader::new(
        within("handshake", acceptor.accept(tcp))
            .await
            .expect("handshake"),
    )
}

#[tokio::test]
async fn tls_with_a_trusted_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new();
    let ca_file = ca.write(&dir);
    // The address is an IP; the second target names the server instead.
    for (names, tls) in [
        ("127.0.0.1", json!({ "ca": ca_file })),
        (
            "siem.corp.example",
            json!({ "ca": ca_file, "server_name": "siem.corp.example" }),
        ),
    ] {
        let acceptor = ca.server(&[names], None);
        let (listener, addr) = listener().await;
        let siem = start(&config(json!([
            { "address": addr.to_string(), "transport": "tls", "tls": tls }
        ])));
        publish(&siem, "하나").await;
        publish(&siem, "둘").await;
        let mut reader = tls_accept(&listener, &acceptor).await;
        // RFC 5425: octet counting by default.
        assert!(counted(&mut reader).await.ends_with(" msg=하나"));
        assert!(counted(&mut reader).await.ends_with(" msg=둘"));
        until(&siem, "sent", |s| s.sent == 2).await;
        assert_eq!(siem.stats()[0].transport, "tls");
        let end = tokio::spawn(async move {
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest).await.map(|_| rest)
        });
        siem.shutdown(Duration::from_secs(5)).await;
        // A clean close_notify, nothing after the two messages.
        assert!(within("close", end).await.unwrap().unwrap().is_empty());
    }
}

/// A target whose certificate check fails: nothing is written.
async fn refused(acceptor: TlsAcceptor, tls: Value, want: &str) {
    let (listener, addr) = listener().await;
    let siem = start(&config(json!([
        { "address": addr.to_string(), "transport": "tls", "tls": tls }
    ])));
    publish(&siem, "secret").await;
    let tcp = accept(&listener).await;
    let server = tokio::spawn(async move {
        let Ok(mut stream) = acceptor.accept(tcp).await else {
            return Vec::new();
        };
        let mut got = Vec::new();
        let _ = stream.read_to_end(&mut got).await;
        got
    });
    until(&siem, "refusal", |s| s.failed > 0).await;
    let stats = &siem.stats()[0];
    assert_eq!((stats.sent, stats.queued), (0, 1), "{stats:?}");
    assert!(!stats.connected);
    let error = stats.last_error.clone().unwrap();
    assert!(error.contains(want), "{error}");
    assert!(within("server", server).await.unwrap().is_empty());
    siem.shutdown(Duration::ZERO).await;
}

#[tokio::test]
async fn tls_refuses_an_untrusted_certificate_and_a_wrong_name() {
    let dir = tempfile::tempdir().unwrap();
    let trusted = Ca::new();
    let ca_file = trusted.write(&dir);
    let other = Ca::new();
    refused(
        other.server(&["127.0.0.1"], None),
        json!({ "ca": ca_file }),
        "certificate",
    )
    .await;
    refused(
        trusted.server(&["other.example"], None),
        json!({ "ca": ca_file }),
        "certificate",
    )
    .await;
    // Without tls.ca the system trust store decides: it does not know the CA.
    refused(
        trusted.server(&["127.0.0.1"], None),
        json!({}),
        "certificate",
    )
    .await;
}

#[tokio::test]
async fn tls_client_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new();
    let ca_file = ca.write(&dir);
    let clients = Ca::new();

    // Without one, the collector's rejection arrives after the handshake:
    // nothing may count as sent.
    refused(
        ca.server(&["127.0.0.1"], Some(&clients)),
        json!({ "ca": ca_file }),
        "connect: ",
    )
    .await;

    let (cert, key) = clients.issue(&["shield"]);
    let cert_file = dir.path().join("client.pem");
    let key_file = dir.path().join("client.key");
    std::fs::write(&cert_file, cert.pem()).unwrap();
    std::fs::write(&key_file, key.serialize_pem()).unwrap();
    let acceptor = ca.server(&["127.0.0.1"], Some(&clients));
    let (listener, addr) = listener().await;
    let siem = start(&config(json!([{
        "address": addr.to_string(),
        "transport": "tls",
        "tls": { "ca": ca_file, "client_cert": cert_file, "client_key": key_file }
    }])));
    publish(&siem, "mutual").await;
    let mut reader = tls_accept(&listener, &acceptor).await;
    assert!(counted(&mut reader).await.ends_with(" msg=mutual"));
    drop(reader);
    siem.shutdown(Duration::from_secs(5)).await;
}
