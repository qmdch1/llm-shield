//! Configuration reload without a restart (`shield_proxy::reload`): a new
//! snapshot applies to new requests, in-flight streams finish with theirs,
//! security state (block list, rate-limit buckets, risk scores) survives,
//! rotated certificates are served to new connections.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{MemorySink, Registry, ThresholdPolicy};
use shield_proxy::{AppState, LiveState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};

use crate::common::{
    base_yaml, chat_body, parse_sse, start_mock, DummyDetector, TestBlockList, CLIENT_KEY,
};

const NEW_KEY: &str = "new-client-key-789";

struct Live {
    url: String,
    live: LiveState,
    client: reqwest::Client,
    _stop: oneshot::Sender<()>,
}

impl Live {
    async fn start(state: AppState) -> Self {
        let live = LiveState::new(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let served = live.clone();
        tokio::spawn(async move {
            shield_proxy::serve_live(listener, served, None, async {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
        Self {
            url: format!("http://{addr}"),
            live,
            client: shield_proxy::tls::http_client_builder()
                .no_proxy()
                .build()
                .unwrap(),
            _stop: tx,
        }
    }

    /// Reloads to `yaml` the way the binary does: planned configuration,
    /// rebuilt registry carrying the old one's block list and sinks.
    fn reload(&self, yaml: &str) -> AppState {
        self.reload_with(yaml, |_| Registry::new())
    }

    /// [`Self::reload`] with the fresh registry built from the planned
    /// configuration (detectors, policy), like the binary does.
    fn reload_with(&self, yaml: &str, fresh: impl FnOnce(&Config) -> Registry) -> AppState {
        let current = self.live.state();
        let loaded = Config::from_yaml_str_with(yaml, |_| None).expect("new config");
        let plan = shield_config::reload::plan(current.config(), &loaded).expect("plan");
        let registry =
            shield_proxy::reload::carry_registry(current.registry(), fresh(&plan.effective));
        let next = current
            .reconfigured(Arc::new(plan.effective), registry)
            .expect("reconfigured");
        assert!(current.shares_security_state_with(&next));
        self.live.install(next.clone());
        next
    }

    async fn chat(&self, key: &str, stream: bool) -> reqwest::Response {
        self.client
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(key)
            .json(&chat_body("hello", stream))
            .send()
            .await
            .unwrap()
    }

    async fn status(&self, key: &str) -> u16 {
        self.chat(key, false).await.status().as_u16()
    }

    async fn send(&self, body: Value) -> u16 {
        self.client
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(CLIENT_KEY)
            .json(&body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
}

fn state(yaml: &str, registry: Registry) -> AppState {
    let cfg = Config::from_yaml_str_with(yaml, |_| None).expect("config");
    AppState::new(Arc::new(cfg), registry).unwrap()
}

/// `base_yaml` with the client keys replaced.
fn with_keys(base: &str, keys: &str) -> String {
    let start = base.find("auth:").unwrap();
    let end = base.find("integrity_probe:").unwrap();
    format!("{}auth:\n  keys:\n{keys}{}", &base[..start], &base[end..])
}

fn key(id: &str, secret: &str) -> String {
    format!("    - id: {id}\n      key: \"{secret}\"\n")
}

#[tokio::test]
async fn a_new_key_works_and_a_removed_key_gets_401_without_restart() {
    let (up, _mock) = start_mock().await;
    let base = base_yaml(up);
    let sink = MemorySink::new();
    let s = Live::start(state(
        &base,
        Registry::new().with_sink(Arc::new(sink.clone())),
    ))
    .await;
    assert_eq!(s.status(CLIENT_KEY).await, 200);
    assert_eq!(s.status(NEW_KEY).await, 401);

    let next = s.reload(&with_keys(&base, &key("new-key", NEW_KEY)));
    assert_eq!(s.status(NEW_KEY).await, 200, "new key works at once");
    assert_eq!(s.status(CLIENT_KEY).await, 401, "removed key refused");
    // The sinks (history first) are carried over.
    assert_eq!(next.registry().sinks.len(), 1);
}

/// A keep-alive connection picks up the new snapshot on its next request.
#[tokio::test]
async fn keep_alive_connections_use_the_new_snapshot() {
    let (up, _mock) = start_mock().await;
    let base = base_yaml(up);
    let s = Live::start(state(&base, Registry::new())).await;
    let addr: SocketAddr = s.url.trim_start_matches("http://").parse().unwrap();
    let mut c = TcpStream::connect(addr).await.unwrap();
    let body = chat_body("hello", false).to_string();
    let req = |key: &str| {
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {key}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    c.write_all(req(CLIENT_KEY).as_bytes()).await.unwrap();
    assert!(read_response(&mut c).await.starts_with("HTTP/1.1 200"));
    s.reload(&with_keys(&base, &key("new-key", NEW_KEY)));
    c.write_all(req(CLIENT_KEY).as_bytes()).await.unwrap();
    let r = read_response(&mut c).await;
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
}

/// Reads one HTTP/1.1 response with a Content-Length body.
async fn read_response(c: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), c.read(&mut chunk))
            .await
            .expect("response in time")
            .unwrap();
        assert!(n > 0, "closed: {}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf).into_owned();
        if let Some(head_end) = text.find("\r\n\r\n") {
            let len = text[..head_end]
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if buf.len() >= head_end + 4 + len {
                return text;
            }
        }
    }
}

// ------------------------------------------------------------ streaming

/// An upstream whose streamed answer waits for `gate` after the first
/// piece; `started` fires when a request arrived.
async fn gated_upstream(started: Arc<Notify>, gate: Arc<Notify>) -> SocketAddr {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |body: axum::Json<Value>| {
            let (started, gate) = (started.clone(), gate.clone());
            async move {
                let model = body["model"].clone();
                let chunk = |delta: Value, finish: Value| {
                    format!(
                        "data: {}\n\n",
                        json!({"id":"c1","object":"chat.completion.chunk","created":1,
                               "model":model,"choices":[{"index":0,"delta":delta,
                               "logprobs":null,"finish_reason":finish}]})
                    )
                };
                let first = vec![
                    chunk(json!({"role":"assistant"}), Value::Null),
                    chunk(json!({"content":"before the reload, "}), Value::Null),
                ];
                let rest = vec![
                    chunk(json!({"content":"after the reload"}), Value::Null),
                    chunk(json!({}), json!("stop")),
                    "data: [DONE]\n\n".to_string(),
                ];
                started.notify_one();
                let stream = futures::stream::unfold(
                    (0u8, first, rest, gate),
                    |(step, first, rest, gate)| async move {
                        match step {
                            0 => Some((first.concat(), (1, first, rest, gate))),
                            1 => {
                                gate.notified().await;
                                Some((rest.concat(), (2, first, rest, gate)))
                            }
                            _ => None,
                        }
                    },
                );
                let stream =
                    futures::StreamExt::map(stream, |s| Ok::<_, Infallible>(Bytes::from(s)));
                (
                    [("content-type", "text/event-stream")],
                    Body::from_stream(stream),
                )
                    .into_response()
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

#[tokio::test]
async fn a_stream_started_before_the_reload_completes() {
    let (started, gate) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let up = gated_upstream(started.clone(), gate.clone()).await;
    let base = base_yaml(up);
    let s = Arc::new(Live::start(state(&base, Registry::new())).await);
    let reader = {
        let s = s.clone();
        tokio::spawn(async move {
            let resp = s.chat(CLIENT_KEY, true).await;
            let status = resp.status().as_u16();
            (status, resp.text().await.unwrap())
        })
    };
    tokio::time::timeout(Duration::from_secs(10), started.notified())
        .await
        .expect("request reached the upstream");
    // The key of the stream in flight is removed.
    s.reload(&with_keys(&base, &key("new-key", NEW_KEY)));
    assert_eq!(s.status(CLIENT_KEY).await, 401, "new requests: new config");
    gate.notify_one();
    let (status, text) = tokio::time::timeout(Duration::from_secs(10), reader)
        .await
        .expect("stream ends")
        .unwrap();
    assert_eq!(status, 200);
    let (chunks, done) = parse_sse(&text);
    assert!(done, "complete stream: {text}");
    let content = crate::common::delta_text(&chunks);
    assert_eq!(content, "before the reload, after the reload", "{text}");
}

// ------------------------------------------------------------ security state

#[tokio::test]
async fn the_block_list_and_rate_limit_buckets_survive() {
    let (up, _mock) = start_mock().await;
    let base = base_yaml(up).replace(
        "rate_limit: { per_key_rpm: 1000, per_ip_rpm: 1000 }",
        "rate_limit: { per_key_rpm: 2, per_ip_rpm: 1000 }",
    );
    let bl = Arc::new(TestBlockList::default());
    let s = Live::start(state(&base, Registry::new().with_blocklist(bl.clone()))).await;
    assert_eq!(s.status(CLIENT_KEY).await, 200);
    assert_eq!(s.status(CLIENT_KEY).await, 200);
    assert_eq!(s.status(CLIENT_KEY).await, 429, "bucket exhausted");

    // An unrelated change: the same buckets.
    let keys = format!("{}{}", key("test-key", CLIENT_KEY), key("new-key", NEW_KEY));
    let next = with_keys(&base, &keys);
    s.reload(&next);
    assert_eq!(s.status(CLIENT_KEY).await, 429, "still limited");
    // A raised limit does not refill the exhausted bucket (both apply
    // until it would have refilled); another key gets the new rate.
    s.reload(&next.replace("per_key_rpm: 2", "per_key_rpm: 1000"));
    assert_eq!(s.status(CLIENT_KEY).await, 429, "no fresh burst");
    assert_eq!(s.status(NEW_KEY).await, 200);

    // The block list is the same object.
    *bl.blocked_ip.lock().unwrap() = Some("127.0.0.1".parse().unwrap());
    s.reload(&next.replace("per_key_rpm: 2", "per_key_rpm: 1000"));
    assert_eq!(s.status(NEW_KEY).await, 403, "still blocked");
    *bl.blocked_ip.lock().unwrap() = None;
    assert_eq!(s.status(NEW_KEY).await, 200);
}

/// Detectors and policy of a snapshot: the test detector (`SUSPICIOUS`
/// alerts at 0.5) and a policy with the configuration's thresholds.
fn risk_registry(cfg: &Config) -> Registry {
    Registry::new()
        .with_detector(Arc::new(DummyDetector))
        .with_policy(Arc::new(ThresholdPolicy::new(cfg.inbound.thresholds)))
}

/// `inbound.thresholds` and `inbound.risk` apply to new requests (policy
/// and risk tracker together) and the cumulative scores are kept.
#[tokio::test]
async fn risk_settings_apply_to_new_requests_and_scores_are_kept() {
    let (up, _mock) = start_mock().await;
    let base = base_yaml(up);
    let cfg0 = Config::from_yaml_str_with(&base, |_| None).unwrap();
    let s = Live::start(state(&base, risk_registry(&cfg0))).await;
    let near_miss = |i: usize| chat_body(&format!("SUSPICIOUS turn {i}"), false);
    let harmless = || chat_body("a perfectly harmless question", false);
    // Two near misses: 2 x 0.667 = 1.33 of the default 2.5.
    for i in 0..2 {
        assert_eq!(s.send(near_miss(i)).await, 200);
    }

    // Alert threshold above the detector's 0.5: the policy and the risk
    // tracker of the new snapshot no longer count these. (With the old
    // thresholds the fourth near miss would trip the principal.)
    let quiet = base.replace(
        "inbound:
",
        "inbound:
  thresholds: { alert: 0.6, block: 0.8, quarantine: 0.9 }
",
    );
    let next = s.reload_with(&quiet, risk_registry);
    assert_eq!(next.config().inbound.thresholds.alert, 0.6);
    for i in 2..6 {
        assert_eq!(s.send(near_miss(i)).await, 200);
    }
    assert_eq!(s.send(harmless()).await, 200, "nothing counted");

    // A lower risk block threshold (default thresholds again). The kept
    // score (1.33) trips nobody at reload time; the next near miss adds
    // 0.667 to it and trips the principal (a fresh score would not).
    let strict = base.replace(
        "inbound:
",
        "inbound:
  risk: { block_threshold: 1.5 }
",
    );
    s.reload_with(&strict, risk_registry);
    assert_eq!(s.send(harmless()).await, 200, "not retroactive");
    assert_eq!(s.send(near_miss(6)).await, 200);
    assert_eq!(s.send(harmless()).await, 403, "tripped with the kept score");
}

/// A restart-required key keeps its running value in the snapshot.
#[tokio::test]
async fn restart_required_keys_keep_their_running_value() {
    let (up, _mock) = start_mock().await;
    let base = base_yaml(up);
    let s = Live::start(state(&base, Registry::new())).await;
    let changed = base.replace("mode: enforce", "mode: shadow");
    let loaded = Config::from_yaml_str_with(&changed, |_| None).unwrap();
    let plan = shield_config::reload::plan(s.live.state().config(), &loaded).unwrap();
    assert_eq!(plan.restart_required, vec!["mode"]);
    let next = s.reload(&changed);
    assert!(!next.shadow(), "mode needs a restart");
}

// ------------------------------------------------------------ certificates

fn write_cert(dir: &std::path::Path, name: &str) -> (shield_config::TlsConfig, Vec<u8>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    p.distinguished_name
        .push(rcgen::DnType::CommonName, name.to_string());
    let cert = p.self_signed(&key).unwrap();
    let (c, k) = (
        dir.join(format!("{name}.pem")),
        dir.join(format!("{name}.key")),
    );
    std::fs::write(&c, cert.pem()).unwrap();
    std::fs::write(&k, key.serialize_pem()).unwrap();
    let cfg = serde_json::from_value(json!({ "cert": c, "key": k })).unwrap();
    (cfg, cert.der().to_vec())
}

/// Records the server's end-entity certificate; trusts anything.
#[derive(Debug, Default)]
struct Capture(Mutex<Option<Vec<u8>>>);

impl rustls::client::danger::ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(end_entity.to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &shield_tls::crypto_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &shield_tls::crypto_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        shield_tls::crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A TLS connection to `addr`; returns it with the certificate it saw.
async fn tls_connect(addr: SocketAddr) -> (tokio_rustls::client::TlsStream<TcpStream>, Vec<u8>) {
    let capture = Arc::new(Capture::default());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(shield_tls::crypto_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .unwrap();
    let leaf = capture.0.lock().unwrap().clone().unwrap();
    (tls, leaf)
}

async fn healthz(c: &mut tokio_rustls::client::TlsStream<TcpStream>) -> String {
    c.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(10), c.read(&mut buf))
        .await
        .expect("answer")
        .unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[tokio::test]
async fn a_rotated_certificate_is_served_to_new_connections() {
    let dir = tempfile_dir("rotate");
    let (cfg_a, der_a) = write_cert(&dir, "a");
    let (acceptor, swap) = shield_proxy::tls::reloadable_acceptor(Some(&cfg_a))
        .unwrap()
        .unwrap();
    let st = state(&base_yaml("127.0.0.1:1".parse().unwrap()), Registry::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (_tx, rx) = oneshot::channel::<()>();
    tokio::spawn(shield_proxy::serve_live(
        listener,
        LiveState::new(st),
        Some(acceptor),
        async {
            let _ = rx.await;
        },
    ));
    let (mut before, leaf) = tls_connect(addr).await;
    assert_eq!(leaf, der_a);
    // The real listener prefers the hybrid post-quantum key exchange.
    assert_eq!(
        before
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    assert!(healthz(&mut before).await.starts_with("HTTP/1.1 200"));

    // Same files, unchanged: nothing to swap.
    assert!(!swap.prepare(&cfg_a).unwrap().changed);
    // Rotation in place (certbot style): new content under the same path.
    let (cfg_b, der_b) = write_cert(&dir, "b");
    std::fs::copy(&cfg_b.cert, &cfg_a.cert).unwrap();
    std::fs::copy(&cfg_b.key, &cfg_a.key).unwrap();
    let prepared = swap.prepare(&cfg_a).unwrap();
    assert!(prepared.changed);
    // Not served before it is installed.
    assert_eq!(tls_connect(addr).await.1, der_a);
    swap.install(prepared);
    assert_eq!(swap.current_leaf().unwrap().to_vec(), der_b);
    let (mut after, leaf) = tls_connect(addr).await;
    assert_eq!(leaf, der_b, "new connections get the new certificate");
    assert!(healthz(&mut after).await.starts_with("HTTP/1.1 200"));
    // The connection established before the rotation keeps working.
    assert!(healthz(&mut before).await.starts_with("HTTP/1.1 200"));

    // A key that does not match the certificate is refused (nothing swapped).
    let (cfg_c, _) = write_cert(&dir, "c");
    let mismatched: shield_config::TlsConfig = serde_json::from_value(json!({
        "cert": cfg_c.cert, "key": cfg_b.key,
    }))
    .unwrap();
    assert!(swap.prepare(&mismatched).is_err());
    let missing: shield_config::TlsConfig = serde_json::from_value(json!({
        "cert": dir.join("nope.pem"), "key": cfg_b.key,
    }))
    .unwrap();
    assert!(swap.prepare(&missing).is_err());
    assert_eq!(tls_connect(addr).await.1, der_b);
    let _ = std::fs::remove_dir_all(dir);
}

fn tempfile_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "shield-reload-{name}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}
