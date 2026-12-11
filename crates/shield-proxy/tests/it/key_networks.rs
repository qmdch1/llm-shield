//! Per-key source networks (`auth.keys[].allowed_ips`): a valid key used
//! from a client address outside its networks is answered and counted
//! exactly like a wrong key, and recorded with the real reason
//! (`key_ip_not_allowed`, the key id) in the event and the access record.
use crate::common;
use crate::ollama_support;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::*;
use http_body_util::BodyExt;
use reqwest::Method;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{
    AccessRecord, AccessVerdict, BlockInfo, BlockList, Category, EventKind, MemorySink, Principal,
    Registry, RequestRecorder, SecurityEvent, Severity, Source, Violation,
};
use shield_proxy::{AppState, ConnInfo, LiveState, RULE_KEY_IP_NOT_ALLOWED};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;

const OTHER_KEY: &str = "limited-key-456";

// ---------------------------------------------------------------- helpers

/// `allowed_ips` for the test key (`CLIENT_KEY`, id `test-key`); `nets` is
/// the inside of a YAML flow list.
fn limit(nets: &'static str) -> impl FnOnce(String) -> String {
    move |y| limit_yaml(&y, CLIENT_KEY, nets)
}

fn limit_yaml(y: &str, secret: &str, nets: &str) -> String {
    let line = format!("      key: \"{secret}\"\n");
    assert!(y.contains(&line), "{y}");
    y.replacen(&line, &format!("{line}      allowed_ips: [{nets}]\n"), 1)
}

/// Appends `auto_block.trusted_proxies: [127.0.0.1/32]`.
fn behind_proxy(y: String) -> String {
    y + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
}

/// What a client sees of an answer: status, headers (without the
/// per-request `x-request-id` and `date`), body.
#[derive(Debug, PartialEq)]
struct Answer {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Bytes,
}

impl Answer {
    async fn of(resp: reqwest::Response) -> Self {
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "x-request-id" | "date"))
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("?").to_string()))
            .collect();
        Self {
            status,
            headers,
            body: resp.bytes().await.unwrap(),
        }
    }

    fn code(&self) -> Value {
        let v: Value = serde_json::from_slice(&self.body).unwrap_or(Value::Null);
        v["error"]["code"].clone()
    }
}

async fn chat_as(s: &Shield, key: &str, xff: Option<&str>) -> Answer {
    let mut rb = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .bearer_auth(key)
        .json(&chat_body("hi", false));
    if let Some(x) = xff {
        rb = rb.header("x-forwarded-for", x);
    }
    Answer::of(rb.send().await.unwrap()).await
}

fn rule_events(sink: &MemorySink, rule: &str) -> Vec<SecurityEvent> {
    sink.events()
        .into_iter()
        .filter(|e| e.findings.iter().any(|f| f.rule_id == rule))
        .collect()
}

/// Waits briefly for an event of `rule` (events are published before the
/// answer, but the sink is read from another task).
async fn wait_rule(sink: &MemorySink, rule: &str) -> Vec<SecurityEvent> {
    for _ in 0..50 {
        let evs = rule_events(sink, rule);
        if !evs.is_empty() {
            return evs;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Vec::new()
}

/// Collects access records.
#[derive(Default)]
struct Rec(Mutex<Vec<AccessRecord>>);

impl RequestRecorder for Rec {
    fn record(&self, r: &AccessRecord) {
        self.0.lock().unwrap().push(r.clone());
    }
}

impl Rec {
    async fn wait(&self, n: usize) -> Vec<AccessRecord> {
        for _ in 0..200 {
            let got = self.0.lock().unwrap().clone();
            if got.len() >= n {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "expected {n} access records, got {:?}",
            self.0.lock().unwrap()
        );
    }
}

/// Records every auth failure with its source; after `threshold` failures
/// of an address it blocks the address's requests without identity, like
/// `shield-block` (`auto_block.auth_failure_threshold`: an anonymous-IP
/// block; a valid key from that address is unaffected).
struct RecordingBlockList {
    threshold: usize,
    failures: Mutex<Vec<Source>>,
    violations: Mutex<Vec<Violation>>,
    blocked: Mutex<Vec<IpAddr>>,
}

impl RecordingBlockList {
    fn new(threshold: usize) -> Arc<Self> {
        Arc::new(Self {
            threshold,
            failures: Mutex::default(),
            violations: Mutex::default(),
            blocked: Mutex::default(),
        })
    }

    fn failures(&self) -> Vec<Source> {
        self.failures.lock().unwrap().clone()
    }
}

#[async_trait]
impl BlockList for RecordingBlockList {
    async fn is_blocked(&self, source: &Source) -> Option<BlockInfo> {
        let anonymous = source.key_id.is_none() && source.user_id.is_none();
        let ip = source.client_ip;
        (anonymous && self.blocked.lock().unwrap().contains(&ip)).then_some(BlockInfo {
            target: Principal::Ip(ip),
            level: 1,
            until: None,
            strike_count: self.threshold as u32,
        })
    }

    async fn record_violation(&self, v: &Violation) -> Option<BlockInfo> {
        self.violations.lock().unwrap().push(v.clone());
        None
    }

    async fn record_auth_failure(&self, source: &Source) -> Option<BlockInfo> {
        let n = {
            let mut f = self.failures.lock().unwrap();
            f.push(source.clone());
            f.iter().filter(|s| s.client_ip == source.client_ip).count()
        };
        if n < self.threshold {
            return None;
        }
        self.blocked.lock().unwrap().push(source.client_ip);
        Some(BlockInfo {
            target: Principal::Ip(source.client_ip),
            level: 1,
            until: None,
            strike_count: n as u32,
        })
    }
}

// ---------------------------------------------------------------- matching

#[tokio::test]
async fn allowed_networks_pass_and_other_addresses_get_401() {
    // The test client is 127.0.0.1.
    for (nets, want) in [
        (r#""127.0.0.0/8""#, 200),
        (r#""127.0.0.1/32""#, 200),
        (r#""10.0.0.0/8", "127.0.0.1/32""#, 200),
        (r#""10.0.0.0/8""#, 401),
        (r#""127.0.0.2/32""#, 401),
        // An IPv6 net never matches an IPv4 client.
        (r#""::1/128", "::/0""#, 401),
    ] {
        let s = start(limit(nets), |r| r).await;
        let a = chat_as(&s, CLIENT_KEY, None).await;
        assert_eq!(a.status, want, "{nets}: {a:?}");
        // The other key has no networks: unchanged.
        assert_eq!(chat_as(&s, OTHER_KEY, None).await.status, 200, "{nets}");
        assert_eq!(s.mock.hits(), if want == 200 { 2 } else { 1 }, "{nets}");
    }
}

/// An `AppState` over a mock upstream, driven through the router with an
/// injected peer address (or none: no connection info).
async fn app(tweak: impl FnOnce(String) -> String) -> (AppState, MemorySink) {
    let (up, _mock) = start_mock().await;
    let config = Arc::new(Config::from_yaml_str_with(&tweak(base_yaml(up)), |_| None).unwrap());
    let sink = MemorySink::new();
    let state = AppState::new(config, Registry::new().with_sink(Arc::new(sink.clone()))).unwrap();
    (state, sink)
}

/// `GET /v1/models` with `key` as if it came from `peer` (`None`: no
/// connection info at all).
async fn models_from(state: &AppState, key: &str, peer: Option<&str>) -> StatusCode {
    let mut req = Request::get("/v1/models")
        .header("authorization", format!("Bearer {key}"))
        .body(Body::empty())
        .unwrap();
    if let Some(p) = peer {
        req.extensions_mut().insert(ConnInfo {
            peer: p.parse::<SocketAddr>().unwrap(),
            tls: false,
        });
    }
    state.router().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn address_forms_ipv6_mapped_and_unknown() {
    let (state, sink) = app(limit(
        r#""10.1.0.0/16", "192.0.2.7/32", "2001:db8:5::/48", "2001:db8::9/128""#,
    ))
    .await;
    for (peer, want) in [
        ("10.1.2.3:5000", 200),
        // An IPv4 client of a dual-stack listener.
        ("[::ffff:10.1.2.3]:5000", 200),
        ("[::ffff:10.2.0.1]:5000", 401),
        ("192.0.2.7:1", 200),
        ("192.0.2.8:1", 401),
        ("[2001:db8:5::7]:1", 200),
        ("[2001:db8:6::7]:1", 401),
        ("[2001:db8::9]:1", 200),
        ("[2001:db8::a]:1", 401),
        ("203.0.113.9:1", 401),
    ] {
        assert_eq!(
            models_from(&state, CLIENT_KEY, Some(peer)).await,
            want,
            "{peer}"
        );
    }
    // No connection info: the address is unknown, a key with networks is
    // refused (fail closed); a key without networks works as before.
    assert_eq!(models_from(&state, CLIENT_KEY, None).await, 401);
    assert_eq!(models_from(&state, OTHER_KEY, None).await, 200);
    let ev = &rule_events(&sink, RULE_KEY_IP_NOT_ALLOWED);
    assert!(
        ev.iter().any(|e| e
            .reason_text
            .as_deref()
            .is_some_and(|r| r.contains("unknown client address"))),
        "{ev:?}"
    );

    // Even a key open to every address needs a known one.
    let (state, _sink) = app(limit(r#""0.0.0.0/0", "::/0""#)).await;
    assert_eq!(
        models_from(&state, CLIENT_KEY, Some("203.0.113.9:1")).await,
        200
    );
    assert_eq!(
        models_from(&state, CLIENT_KEY, Some("[2001:db8::1]:1")).await,
        200
    );
    assert_eq!(models_from(&state, CLIENT_KEY, None).await, 401);
}

/// End to end on a real dual-stack `[::]` listener: an IPv4 client
/// arrives as `::ffff:127.0.0.1` and must match an IPv4 network (skipped
/// where the host has no IPv6 or binds v6-only).
#[tokio::test]
async fn dual_stack_listener_matches_ipv4_networks() {
    for (nets, want) in [(r#""127.0.0.1/32""#, 200), (r#""10.0.0.0/8""#, 401)] {
        let Ok(listener) = TcpListener::bind("[::]:0").await else {
            eprintln!("skipped: cannot bind [::]");
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let (state, _sink) = app(limit(nets)).await;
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
        assert_eq!(resp.status().as_u16(), want, "{nets}");
    }
}

// ---------------------------------------------------------------- the answer

/// A thief testing a stolen key from outside learns nothing: status, body
/// and headers are those of a wrong key, also on a blocked address and
/// once the per-IP bucket is empty.
#[tokio::test]
async fn the_refusal_is_the_wrong_key_answer() {
    let s = start(limit(r#""10.0.0.0/8""#), |r| r).await;
    for path in ["/v1/chat/completions", "/v1/models"] {
        let send = |key: &'static str| {
            let rb = if path == "/v1/models" {
                s.client.get(format!("{}{path}", s.url))
            } else {
                s.client
                    .post(format!("{}{path}", s.url))
                    .json(&chat_body("hi", false))
            };
            rb.bearer_auth(key).send()
        };
        let wrong = Answer::of(send("not-a-key").await.unwrap()).await;
        let stolen = Answer::of(send(CLIENT_KEY).await.unwrap()).await;
        assert_eq!(wrong.status, 401);
        assert_eq!(wrong.code(), "invalid_api_key");
        assert_eq!(stolen, wrong, "{path}");
    }
    // Same for a browser request from an allowlisted origin (CORS headers).
    let s = start(
        |y| {
            limit(r#""10.0.0.0/8""#)(y).replace(
                "inbound:\n",
                "inbound:\n  http:\n    browser:\n      allowed_origins: [\"https://app.example\"]\n",
            )
        },
        |r| r,
    )
    .await;
    let send = |key: &'static str| {
        s.client
            .post(format!("{}/v1/chat/completions", s.url))
            .header("origin", "https://app.example")
            .bearer_auth(key)
            .json(&chat_body("hi", false))
            .send()
    };
    let wrong = Answer::of(send("not-a-key").await.unwrap()).await;
    let stolen = Answer::of(send(CLIENT_KEY).await.unwrap()).await;
    assert_eq!(wrong.status, 401);
    assert!(wrong.headers.contains_key("access-control-allow-origin"));
    assert_eq!(stolen, wrong);

    // A blocked address: 403 for both.
    let bl = Arc::new(TestBlockList::default());
    *bl.blocked_ip.lock().unwrap() = Some("127.0.0.1".parse().unwrap());
    let s = start(limit(r#""10.0.0.0/8""#), {
        let bl = bl.clone();
        |r| r.with_blocklist(bl)
    })
    .await;
    let wrong = chat_as(&s, "not-a-key", None).await;
    let stolen = chat_as(&s, CLIENT_KEY, None).await;
    assert_eq!(wrong.status, 403);
    assert_eq!(stolen, wrong);
    assert_eq!(s.mock.hits(), 0);
}

// ---------------------------------------------------------------- proxies

#[tokio::test]
async fn forwarded_addresses_count_only_from_trusted_proxies() {
    let s = start(|y| behind_proxy(limit(r#""203.0.113.0/24""#)(y)), |r| r).await;
    for (xff, want) in [
        // The client behind the proxy is inside; the proxy (127.0.0.1)
        // itself is not listed and does not have to be.
        (Some("203.0.113.7"), 200),
        (Some("198.51.100.9"), 401),
        // Without a forwarded address the client is the proxy: refused.
        (None, 401),
        // A client-written entry left of the one the proxy appended does
        // not help, in either order.
        (Some("203.0.113.7, 198.51.100.9"), 401),
        (Some("198.51.100.9, 203.0.113.7"), 200),
    ] {
        let a = chat_as(&s, CLIENT_KEY, xff).await;
        assert_eq!(a.status, want, "{xff:?}: {a:?}");
    }
    let ev = &wait_rule(&s.sink, RULE_KEY_IP_NOT_ALLOWED).await[0];
    assert_eq!(ev.source.client_ip.to_string(), "198.51.100.9");
    assert_eq!(ev.source.peer_ip.to_string(), "127.0.0.1");

    // From a peer that is not a trusted proxy, X-Forwarded-For is ignored:
    // a spoofed inside address does not unlock the key.
    let s = start(limit(r#""203.0.113.0/24""#), |r| r).await;
    let a = chat_as(&s, CLIENT_KEY, Some("203.0.113.7")).await;
    assert_eq!(a.status, 401, "{a:?}");
    let ev = &wait_rule(&s.sink, RULE_KEY_IP_NOT_ALLOWED).await[0];
    assert_eq!(ev.source.client_ip.to_string(), "127.0.0.1");
    assert_eq!(s.mock.hits(), 0);
}

// ---------------------------------------------------------------- JWT

struct Signer {
    pair: EcdsaKeyPair,
    spki_pem: String,
}

fn signer() -> Signer {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &kp.serialize_der(),
        &SystemRandom::new(),
    )
    .unwrap();
    Signer {
        pair,
        spki_pem: kp.public_key_pem(),
    }
}

impl Signer {
    fn token(&self, sub: &str) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = json!({"iss":"https://idp.example","aud":"shield","sub":sub,"exp":now + 300});
        let msg = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"alg":"ES256","typ":"JWT"}).to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = self
            .pair
            .sign(&SystemRandom::new(), msg.as_bytes())
            .unwrap();
        format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

/// JWT users get the policy of `limited-key`, whose networks are `nets`.
fn jwt_under_limited_key(pem: &std::path::Path, nets: &str) -> impl FnOnce(String) -> String {
    let pem = pem.display().to_string();
    let nets = nets.to_string();
    move |y| {
        limit_yaml(&y, OTHER_KEY, &nets).replace(
            "auth:\n  keys:\n",
            &format!(
                "auth:\n  jwt:\n    issuer: \"https://idp.example\"\n    audience: [shield]\n    \
                 algorithms: [ES256]\n    key: limited-key\n    public_keys: [\"{pem}\"]\n  keys:\n"
            ),
        )
    }
}

#[tokio::test]
async fn jwt_users_meet_the_networks_of_their_policy_key() {
    let sg = signer();
    let dir = std::env::temp_dir().join(format!("shield-keynet-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let pem = dir.join("idp.pem");
    std::fs::write(&pem, &sg.spki_pem).unwrap();

    let s = start(jwt_under_limited_key(&pem, r#""10.0.0.0/8""#), |r| r).await;
    let refused = chat_as(&s, &sg.token("alice"), None).await;
    // A token of a foreign issuer key: the ordinary refusal.
    let foreign = chat_as(&s, &signer().token("alice"), None).await;
    assert_eq!(foreign.status, 401);
    assert_eq!(refused, foreign);
    // The policy key itself is limited too; the other key is not.
    assert_eq!(chat_as(&s, OTHER_KEY, None).await, foreign);
    assert_eq!(chat_as(&s, CLIENT_KEY, None).await.status, 200);
    let evs = wait_rule(&s.sink, RULE_KEY_IP_NOT_ALLOWED).await;
    let ev = &evs[0];
    assert_eq!(ev.source.key_id.as_deref(), Some("limited-key"));
    assert_eq!(ev.source.user_id.as_deref(), Some("alice"));
    let reason = ev.reason_text.as_deref().unwrap();
    assert!(reason.contains("auth.jwt.key"), "{reason}");
    assert!(reason.contains("127.0.0.1"), "{reason}");

    let s = start(jwt_under_limited_key(&pem, r#""127.0.0.0/8""#), |r| r).await;
    assert_eq!(chat_as(&s, &sg.token("alice"), None).await.status, 200);
    assert!(rule_events(&s.sink, RULE_KEY_IP_NOT_ALLOWED).is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------- reload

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

/// `shield reload` replaces the keys: tightened networks apply to the next
/// request, also on a keep-alive connection opened before; loosened ones
/// as well.
#[tokio::test]
async fn reload_tightens_then_loosens_on_a_kept_alive_connection() {
    let (up, _mock) = start_mock().await;
    let base = base_yaml(up);
    let load = |y: &str| Config::from_yaml_str_with(y, |_| None).expect("config");
    let live = LiveState::new(AppState::new(Arc::new(load(&base)), Registry::new()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (_stop, rx) = oneshot::channel::<()>();
    let served = live.clone();
    tokio::spawn(async move {
        shield_proxy::serve_live(listener, served, None, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    let reload = |yaml: &str| {
        let current = live.state();
        let plan = shield_config::reload::plan(current.config(), &load(yaml)).expect("plan");
        assert!(
            plan.applied.iter().any(|k| k == "auth.keys"),
            "{:?}",
            plan.applied
        );
        assert!(
            plan.restart_required.is_empty(),
            "{:?}",
            plan.restart_required
        );
        let registry = shield_proxy::reload::carry_registry(current.registry(), Registry::new());
        let next = current
            .reconfigured(Arc::new(plan.effective), registry)
            .expect("reconfigured");
        live.install(next);
    };
    let mut c = TcpStream::connect(addr).await.unwrap();
    let body = chat_body("hello", false).to_string();
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {CLIENT_KEY}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut status = async || {
        c.write_all(req.as_bytes()).await.unwrap();
        let r = read_response(&mut c).await;
        r[9..12].to_string()
    };
    assert_eq!(status().await, "200");
    reload(&limit_yaml(&base, CLIENT_KEY, r#""10.0.0.0/8""#));
    assert_eq!(status().await, "401", "tightened networks apply at once");
    reload(&limit_yaml(
        &base,
        CLIENT_KEY,
        r#""10.0.0.0/8", "127.0.0.0/8""#,
    ));
    assert_eq!(status().await, "200", "loosened networks apply at once");
    reload(&base);
    assert_eq!(status().await, "200", "networks removed");
}

// ---------------------------------------------------------------- routes

/// Every route family authenticates at the one step: chat (stream or
/// not), completions, embeddings, `/v1/models`, the Responses API
/// (creation and the stored-response routes). A protocol upgrade is
/// refused before authentication, the same for every credential.
#[tokio::test]
async fn every_openai_route_family_refuses_the_key() {
    let s = start(limit(r#""10.0.0.0/8""#), |r| r).await;
    let routes: Vec<(Method, &str, Option<Value>)> = vec![
        (
            Method::POST,
            "/v1/chat/completions",
            Some(chat_body("hi", false)),
        ),
        (
            Method::POST,
            "/v1/chat/completions",
            Some(chat_body("hi", true)),
        ),
        (
            Method::POST,
            "/v1/completions",
            Some(json!({"model":"m","prompt":"hi"})),
        ),
        (
            Method::POST,
            "/v1/embeddings",
            Some(json!({"model":"m","input":"hi"})),
        ),
        (Method::GET, "/v1/models", None),
        (
            Method::POST,
            "/v1/responses",
            Some(json!({"model":"m","input":"hi"})),
        ),
        (Method::GET, "/v1/responses/resp_0123", None),
        (Method::DELETE, "/v1/responses/resp_0123", None),
        (Method::GET, "/v1/responses/resp_0123/input_items", None),
        (Method::POST, "/v1/responses/resp_0123/cancel", None),
    ];
    for (method, path, body) in &routes {
        let send = |key: &'static str| {
            let mut rb = s
                .client
                .request(method.clone(), format!("{}{path}", s.url))
                .bearer_auth(key);
            if let Some(b) = body {
                rb = rb.json(b);
            }
            rb.send()
        };
        let stolen = Answer::of(send(CLIENT_KEY).await.unwrap()).await;
        let wrong = Answer::of(send("not-a-key").await.unwrap()).await;
        assert_eq!(stolen.status, 401, "{method} {path}: {stolen:?}");
        assert_eq!(stolen, wrong, "{method} {path}");
        // The route is served: a key without networks gets past auth.
        let open = Answer::of(send(OTHER_KEY).await.unwrap()).await;
        assert_ne!(open.status, 401, "{method} {path}: {open:?}");
    }
    let refused = rule_events(&s.sink, RULE_KEY_IP_NOT_ALLOWED);
    assert!(!refused.is_empty());
    assert!(refused
        .iter()
        .all(|e| e.source.key_id.as_deref() == Some("test-key")));

    // A protocol upgrade (websocket) is refused before authentication:
    // the same 400 whatever the credential.
    let upgrade = |key: &'static str| {
        s.client
            .get(format!("{}/v1/models", s.url))
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .bearer_auth(key)
            .send()
    };
    let stolen = Answer::of(upgrade(CLIENT_KEY).await.unwrap()).await;
    let wrong = Answer::of(upgrade("not-a-key").await.unwrap()).await;
    assert_eq!(stolen.status, 400);
    assert_eq!(stolen, wrong);
}

/// Ollama's native routes (`upstream.flavor: ollama`), including the
/// discovery routes answered by Shield itself: the same refusal, in
/// Ollama's error shape, never reaching the upstream.
#[tokio::test]
async fn every_ollama_route_refuses_the_key() {
    let s = ollama_support::start(limit(r#""10.0.0.0/8""#), |r| r, |_| {}).await;
    let chat = json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":false});
    let routes: Vec<(Method, &str, Option<Value>)> = vec![
        (Method::POST, "/api/chat", Some(chat)),
        (
            Method::POST,
            "/api/generate",
            Some(json!({"model":"m","prompt":"hi","stream":false})),
        ),
        (
            Method::POST,
            "/api/embed",
            Some(json!({"model":"m","input":"hi"})),
        ),
        (
            Method::POST,
            "/api/embeddings",
            Some(json!({"model":"m","prompt":"hi"})),
        ),
        (Method::GET, "/api/tags", None),
        (Method::GET, "/api/ps", None),
        (Method::GET, "/api/version", None),
        (Method::POST, "/api/show", Some(json!({"model":"m"}))),
    ];
    for (method, path, body) in &routes {
        let send = |key: &'static str| {
            let mut rb = s
                .client
                .request(method.clone(), format!("{}{path}", s.url))
                .bearer_auth(key);
            if let Some(b) = body {
                rb = rb.json(b);
            }
            rb.send()
        };
        let stolen = Answer::of(send(CLIENT_KEY).await.unwrap()).await;
        let wrong = Answer::of(send("not-a-key").await.unwrap()).await;
        assert_eq!(stolen.status, 401, "{method} {path}: {stolen:?}");
        assert_eq!(stolen, wrong, "{method} {path}");
    }
    assert_eq!(s.mock.hits(), 0, "nothing reached the upstream");
    // A key without networks is served.
    let r = s
        .client
        .get(format!("{}/api/version", s.url))
        .bearer_auth(OTHER_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(!s
        .events_where(|e| e
            .findings
            .iter()
            .any(|f| f.rule_id == RULE_KEY_IP_NOT_ALLOWED))
        .await
        .is_empty());
}

// ---------------------------------------------------------------- records

/// The event and the access record tell a valid key from a forbidden
/// network apart from a wrong key; the history is not flooded by a retry
/// loop (OPS-1), and a wrong key sent first does not hide a stolen one.
#[tokio::test]
async fn the_event_and_the_access_record_name_the_key_and_the_reason() {
    let rec = Arc::new(Rec::default());
    let s = start(limit(r#""10.0.0.0/8""#), {
        let rec = rec.clone();
        |r| r.with_recorder(rec)
    })
    .await;
    let resp = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .bearer_auth(CLIENT_KEY)
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let request_id = resp.headers()["x-request-id"].to_str().unwrap().to_string();
    let _ = resp.bytes().await;

    let evs = wait_rule(&s.sink, RULE_KEY_IP_NOT_ALLOWED).await;
    assert_eq!(evs.len(), 1, "{evs:?}");
    let ev = &evs[0];
    assert_eq!(ev.kind, EventKind::InboundBlocked);
    assert_eq!(ev.severity, Severity::Medium);
    assert_eq!(
        ev.request_id.map(|u| u.to_string()),
        Some(request_id.clone())
    );
    assert_eq!(ev.path.as_deref(), Some("/v1/chat/completions"));
    assert_eq!(ev.findings.len(), 1);
    assert_eq!(ev.findings[0].rule_id, RULE_KEY_IP_NOT_ALLOWED);
    assert_eq!(ev.findings[0].category, Category::AuthFailure);
    assert_eq!(ev.source.key_id.as_deref(), Some("test-key"));
    assert_eq!(ev.source.user_id, None);
    assert_eq!(ev.source.client_ip.to_string(), "127.0.0.1");
    let reason = ev.reason_text.as_deref().unwrap();
    assert!(reason.contains("127.0.0.1"), "{reason}");
    assert!(reason.contains("test-key"), "{reason}");
    assert!(reason.contains("allowed_ips"), "{reason}");
    // Neither the key nor the configured networks leave the host.
    let dump = serde_json::to_string(ev).unwrap();
    assert!(!dump.contains(CLIENT_KEY), "{dump}");
    assert!(!dump.contains("10.0.0.0"), "{dump}");

    let records = rec.wait(1).await;
    let r = &records[0];
    assert_eq!(r.request_id.to_string(), request_id);
    assert_eq!(r.status, 401);
    assert_eq!(r.verdict, AccessVerdict::Error);
    assert_eq!(r.source.key_id.as_deref(), Some("test-key"));
    assert_eq!(r.model, None);
    assert!(!format!("{r:?}").contains(CLIENT_KEY));

    // A wrong key: the ordinary event, low, no key id; no id in its record.
    assert_eq!(chat_as(&s, "not-a-key", None).await.status, 401);
    let plain = wait_rule(&s.sink, "auth_failure").await;
    assert_eq!(plain.len(), 1);
    assert_eq!(plain[0].severity, Severity::Low);
    assert_eq!(plain[0].source.key_id, None);
    let records = rec.wait(2).await;
    assert_eq!(records[1].status, 401);
    assert_eq!(records[1].source.key_id, None);

    // A retry loop: one event per address and rule per minute.
    for _ in 0..5 {
        assert_eq!(chat_as(&s, CLIENT_KEY, None).await.status, 401);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rule_events(&s.sink, RULE_KEY_IP_NOT_ALLOWED).len(), 1);
    assert_eq!(rule_events(&s.sink, "auth_failure").len(), 1);

    // A wrong key first does not hide the stolen key's event.
    let s = start(limit(r#""10.0.0.0/8""#), |r| r).await;
    assert_eq!(chat_as(&s, "not-a-key", None).await.status, 401);
    assert_eq!(chat_as(&s, CLIENT_KEY, None).await.status, 401);
    assert_eq!(wait_rule(&s.sink, "auth_failure").await.len(), 1);
    assert_eq!(wait_rule(&s.sink, RULE_KEY_IP_NOT_ALLOWED).await.len(), 1);
}

// ---------------------------------------------------------------- accounting

/// It is an authentication failure like a wrong key: the same per-IP
/// bucket, the same `record_auth_failure` (with no key identity, so no
/// key-principal strike), never a cheaper path.
#[tokio::test]
async fn it_counts_exactly_like_a_wrong_key() {
    let tight = |y: String| {
        limit(r#""10.0.0.0/8""#)(y).replace(
            "per_key_rpm: 1000, per_ip_rpm: 1000",
            "per_key_rpm: 1000, per_ip_rpm: 3, per_ip_authenticated_rpm: 100",
        )
    };
    let mut runs = Vec::new();
    for key in ["not-a-key", CLIENT_KEY] {
        let bl = RecordingBlockList::new(usize::MAX);
        let s = start(tight, {
            let bl = bl.clone();
            |r| r.with_blocklist(bl)
        })
        .await;
        let mut answers = Vec::new();
        for _ in 0..6 {
            answers.push(chat_as(&s, key, None).await);
        }
        let statuses: Vec<u16> = answers.iter().map(|a| a.status).collect();
        assert_eq!(statuses, [401, 401, 401, 429, 429, 429], "{key}");
        // `Retry-After` counts down; present on every 429.
        for a in &mut answers {
            assert_eq!(a.headers.remove("retry-after").is_some(), a.status == 429);
        }
        let failures = bl.failures();
        assert_eq!(failures.len(), 6, "{key}");
        assert!(failures
            .iter()
            .all(|f| f.key_id.is_none() && f.user_id.is_none()));
        assert!(bl.violations.lock().unwrap().is_empty(), "no strikes");
        runs.push(answers);
    }
    // Answer for answer the same.
    assert_eq!(runs[0], runs[1]);
}

/// An outsider hammering a stolen key harms the key holder no more than
/// the outsider's wrong keys would: the outsider's address is
/// rate-limited and auto-blocked, the key's own bucket and the holder's
/// address are untouched.
#[tokio::test]
async fn an_outsider_does_not_harm_the_key_holder() {
    let bl = RecordingBlockList::new(2);
    let s = start(
        |y| {
            behind_proxy(limit(r#""10.1.0.0/16""#)(y)).replace(
                "per_key_rpm: 1000, per_ip_rpm: 1000",
                "per_key_rpm: 3, per_ip_rpm: 1000",
            )
        },
        {
            let bl = bl.clone();
            |r| r.with_blocklist(bl)
        },
    )
    .await;
    let outsider = Some("203.0.113.9");
    let holder = Some("10.1.0.5");
    let mut statuses = Vec::new();
    for _ in 0..8 {
        statuses.push(chat_as(&s, CLIENT_KEY, outsider).await.status);
    }
    // Two failures reach the threshold: the outsider's address is blocked.
    assert_eq!(statuses, [401, 401, 403, 403, 403, 403, 403, 403]);
    // A wrong key from there gets the same.
    assert_eq!(chat_as(&s, "not-a-key", outsider).await.status, 403);
    assert!(bl
        .failures()
        .iter()
        .all(|f| f.client_ip.to_string() == "203.0.113.9" && f.key_id.is_none()));
    // The holder: the key's full bucket (3 a minute), then its own limit.
    for _ in 0..3 {
        assert_eq!(chat_as(&s, CLIENT_KEY, holder).await.status, 200);
    }
    assert_eq!(chat_as(&s, CLIENT_KEY, holder).await.status, 429);
}

// ---------------------------------------------------------------- config

/// `allowed_ips` survives a serialisation round trip of the key list and
/// is enforced by an authenticator built from the result. (Nothing in
/// Shield rewrites `auth.keys` entries field by field: `shield set` /
/// `shield start` edit the YAML tree in place and keep unknown fields.)
#[tokio::test]
async fn allowed_ips_survive_a_round_trip_of_the_key_list() {
    let yaml = limit_yaml(
        &base_yaml("127.0.0.1:1".parse().unwrap()),
        CLIENT_KEY,
        r#""10.1.0.0/16", "2001:db8::/32", "::ffff:192.0.2.0/120""#,
    );
    let cfg = Config::from_yaml_str_with(&yaml, |_| None).unwrap();
    let text = serde_json::to_string(&cfg.auth).unwrap();
    let back: shield_config::AuthConfig = serde_json::from_str(&text).unwrap();
    let nets = |a: &shield_config::AuthConfig| -> Vec<String> {
        a.keys[0]
            .allowed_ips
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    assert_eq!(
        nets(&back),
        ["10.1.0.0/16", "2001:db8::/32", "::ffff:192.0.2.0/120"]
    );
    assert_eq!(nets(&back), nets(&cfg.auth));
    assert!(back.keys[1].allowed_ips.is_empty());
    let auth = shield_proxy::auth::Authenticator::from_config(&back);
    let mut h = axum::http::HeaderMap::new();
    h.insert(
        "authorization",
        format!("Bearer {CLIENT_KEY}").parse().unwrap(),
    );
    use shield_proxy::auth::AuthOutcome;
    let at = |ip: &str| auth.authenticate_from(&h, Some(ip.parse().unwrap()));
    assert_eq!(at("10.1.9.9"), AuthOutcome::Ok(0));
    assert_eq!(at("192.0.2.5"), AuthOutcome::Ok(0));
    assert_eq!(at("2001:db8::1"), AuthOutcome::Ok(0));
    assert_eq!(at("10.2.0.1"), AuthOutcome::KeyIpNotAllowed(0));
    assert_eq!(auth.key(0).allowed_ips.len(), 3);
}

/// The answer body never differs by more than the request id: compare the
/// raw JSON of a router-driven refusal too (no listener in between).
#[tokio::test]
async fn router_answers_are_byte_identical() {
    let (state, _sink) = app(limit(r#""10.0.0.0/8""#)).await;
    let call = |key: &'static str| {
        let mut req = Request::get("/v1/models")
            .header("authorization", format!("Bearer {key}"))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnInfo {
            peer: "203.0.113.9:1".parse().unwrap(),
            tls: false,
        });
        state.router().oneshot(req)
    };
    let a = call(CLIENT_KEY).await.unwrap();
    let b = call("not-a-key").await.unwrap();
    assert_eq!(a.status(), b.status());
    let strip = |h: &axum::http::HeaderMap| -> Vec<(String, String)> {
        h.iter()
            .filter(|(k, _)| k.as_str() != "x-request-id")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect()
    };
    assert_eq!(strip(a.headers()), strip(b.headers()));
    let a = a.into_body().collect().await.unwrap().to_bytes();
    let b = b.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(a, b);
}
