//! `auth.cloudflare_access`: the `Cf-Access-Jwt-Assertion` header is
//! required on every request and verified against the team's signing keys
//! (a local certs endpoint in Cloudflare's shape stands in for
//! `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`).
use crate::common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::*;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use serde_json::{json, Value};
use shield_core::{Detector, DetectorError, Finding, InspectCtx, Stage};
use tokio::net::TcpListener;

/// Test-only RSA keys (generated for these tests, used nowhere else).
const RSA_K1: &str = include_str!("../fixtures/cf_access_test_rsa_1.pk8.b64");
const RSA_K2: &str = include_str!("../fixtures/cf_access_test_rsa_2.pk8.b64");
const TEAM: &str = "example.cloudflareaccess.com";
const AUD: &str = "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2";

struct Rsa(RsaKeyPair);

impl Rsa {
    fn load(b64: &str) -> Self {
        Self(RsaKeyPair::from_pkcs8(&STANDARD.decode(b64.trim()).unwrap()).unwrap())
    }
    fn jwk(&self, kid: &str) -> Value {
        let c = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(self.0.public());
        json!({"kid":kid,"kty":"RSA","alg":"RS256","use":"sig",
               "e":URL_SAFE_NO_PAD.encode(&c.e),"n":URL_SAFE_NO_PAD.encode(&c.n)})
    }
    fn token(&self, kid: &str, claims: Value) -> String {
        let header = json!({"alg":"RS256","kid":kid,"typ":"JWT"});
        let msg = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let mut sig = vec![0u8; self.0.public().modulus_len()];
        self.0
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                msg.as_bytes(),
                &mut sig,
            )
            .unwrap();
        format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Claims of a Cloudflare Access application token for a user.
fn claims(email: &str) -> Value {
    let t = now();
    json!({"aud":[AUD],"email":email,"exp":t + 300,"iat":t,"nbf":t - 5,
           "iss":format!("https://{TEAM}"),"type":"app","identity_nonce":"6ei69kawdKzMIAPF",
           "sub":"7335d417-61da-459d-899c-0a01c76a2f94","country":"US"})
}

/// The certs endpoint: Cloudflare's JSON shape; `fail` answers 503.
struct Certs {
    addr: SocketAddr,
    keys: Arc<Mutex<Vec<Value>>>,
    fail: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
}

async fn certs(keys: Vec<Value>) -> Certs {
    let keys = Arc::new(Mutex::new(keys));
    let fail = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let (k, f, h) = (keys.clone(), fail.clone(), hits.clone());
    let app = Router::new().route(
        "/cdn-cgi/access/certs",
        get(move || {
            h.fetch_add(1, Ordering::SeqCst);
            let keys = k.lock().unwrap().clone();
            let fail = f.load(Ordering::SeqCst);
            async move {
                if fail {
                    return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({})));
                }
                let pem = json!({"kid":"k1","cert":"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"});
                (
                    StatusCode::OK,
                    Json(json!({"keys": keys, "public_cert": pem, "public_certs": [pem]})),
                )
            }
        }),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    Certs {
        addr,
        keys,
        fail,
        hits,
    }
}

/// The section with a local certs endpoint; the auth-failure block
/// threshold is raised so the many refusals below do not block the test
/// client's address.
fn cf_yaml(certs: SocketAddr, extra: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        y.replace(
            "auth:\n  keys:\n",
            &format!(
                "auth:\n  cloudflare_access:\n    team_domain: {TEAM}\n    audience: [{AUD}]\n    \
                 certs_url: \"http://{certs}/cdn-cgi/access/certs\"\n{extra}  keys:\n"
            ),
        ) + "auto_block:\n  auth_failure_threshold: 1000\n"
    }
}

#[derive(Default)]
struct Capture(Mutex<Vec<(Option<String>, Option<String>)>>);

#[async_trait]
impl Detector for Capture {
    fn id(&self) -> &'static str {
        "test.capture_source"
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt]
    }
    async fn inspect(&self, ctx: &InspectCtx, _t: &str) -> Result<Vec<Finding>, DetectorError> {
        self.0
            .lock()
            .unwrap()
            .push((ctx.source.key_id.clone(), ctx.source.user_id.clone()));
        Ok(Vec::new())
    }
}

/// Sends a chat request with optional API key and assertion headers.
async fn send(s: &Shield, key: Option<&str>, assertions: &[&str], model: &str) -> u16 {
    let mut rb = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .json(&json!({"model":model,"messages":[{"role":"user","content":"hi"}]}));
    if let Some(k) = key {
        rb = rb.bearer_auth(k);
    }
    for a in assertions {
        rb = rb.header("cf-access-jwt-assertion", *a);
    }
    rb.send().await.unwrap().status().as_u16()
}

/// Without `key`: the assertion is required in addition to the API key,
/// its identity becomes the request's user, and every kind of bad
/// assertion is refused like a wrong key.
#[tokio::test]
async fn assertion_required_in_addition_to_api_key() {
    let k1 = Rsa::load(RSA_K1);
    let k2 = Rsa::load(RSA_K2);
    let c = certs(vec![k1.jwk("k1")]).await;
    let capture = Arc::new(Capture::default());
    let cap = capture.clone();
    let s = start(cf_yaml(c.addr, ""), move |r| r.with_detector(cap)).await;
    let good = k1.token("k1", claims("alice@example.com"));

    assert_eq!(send(&s, Some(CLIENT_KEY), &[&good], "m").await, 200);
    assert_eq!(
        capture.0.lock().unwrap().last().cloned().unwrap(),
        (Some("test-key".into()), Some("alice@example.com".into())),
        "the assertion's identity is the user"
    );
    assert_eq!(s.mock.hits(), 1);

    // A valid API key without the assertion, and the assertion without
    // an API key (auth.required): 401.
    assert_eq!(send(&s, Some(CLIENT_KEY), &[], "m").await, 401);
    assert_eq!(send(&s, None, &[&good], "m").await, 401);
    // A wrong API key with a valid assertion.
    assert_eq!(send(&s, Some("wrong-key"), &[&good], "m").await, 401);

    let with = |f: &dyn Fn(&mut Value)| {
        let mut c = claims("alice@example.com");
        f(&mut c);
        k1.token("k1", c)
    };
    let bad = [
        ("bad signature", k2.token("k1", claims("alice@example.com"))),
        ("wrong aud", with(&|c| c["aud"] = json!(["other-app"]))),
        (
            "wrong iss",
            with(&|c| c["iss"] = json!("https://other.cloudflareaccess.com")),
        ),
        ("expired", with(&|c| c["exp"] = json!(now() - 120))),
        ("not yet valid", with(&|c| c["nbf"] = json!(now() + 120))),
        (
            "no identity",
            with(&|c| {
                c.as_object_mut().unwrap().remove("email");
            }),
        ),
        ("unknown kid", k2.token("k2", claims("alice@example.com"))),
        ("not a token", "not-a-token".to_string()),
    ];
    for (what, tok) in &bad {
        assert_eq!(send(&s, Some(CLIENT_KEY), &[tok], "m").await, 401, "{what}");
    }
    // Two assertion headers.
    assert_eq!(send(&s, Some(CLIENT_KEY), &[&good, &good], "m").await, 401);
    assert_eq!(s.mock.hits(), 1, "nothing refused reached the upstream");
    let failures = s
        .sink
        .events()
        .into_iter()
        .filter(|e| e.findings.iter().any(|f| f.rule_id == "auth_failure"))
        .count();
    assert!(failures >= 1, "refusals are recorded as auth failures");
}

/// With `key`: an assertion alone is served under that key's policy as
/// the assertion's identity; a request that also presents `Authorization`
/// is authenticated as usual.
#[tokio::test]
async fn assertion_alone_served_under_the_policy_key() {
    let k1 = Rsa::load(RSA_K1);
    let c = certs(vec![k1.jwk("k1")]).await;
    let capture = Arc::new(Capture::default());
    let cap = capture.clone();
    let s = start(cf_yaml(c.addr, "    key: limited-key\n"), move |r| {
        r.with_detector(cap)
    })
    .await;
    let alice = k1.token("k1", claims("alice@example.com"));
    assert_eq!(send(&s, None, &[&alice], "m").await, 200);
    assert_eq!(
        capture.0.lock().unwrap().last().cloned().unwrap(),
        (Some("limited-key".into()), Some("alice@example.com".into()))
    );
    assert_eq!(
        send(&s, None, &[&alice], "secret-model").await,
        403,
        "limited-key's model allowlist applies"
    );
    // A service token: its client id is the user.
    let mut svc = claims("x");
    svc.as_object_mut().unwrap().remove("email");
    svc["sub"] = json!("");
    svc["common_name"] = json!("0123abcd.access");
    assert_eq!(send(&s, None, &[&k1.token("k1", svc)], "m").await, 200);
    assert_eq!(
        capture.0.lock().unwrap().last().cloned().unwrap(),
        (Some("limited-key".into()), Some("0123abcd.access".into()))
    );
    // Presented credentials are checked as usual.
    assert_eq!(
        send(&s, Some(CLIENT_KEY), &[&alice], "secret-model").await,
        200
    );
    assert_eq!(
        capture.0.lock().unwrap().last().cloned().unwrap(),
        (Some("test-key".into()), Some("alice@example.com".into()))
    );
    assert_eq!(send(&s, Some("wrong-key"), &[&alice], "m").await, 401);
    // No assertion: refused even with the policy key configured.
    assert_eq!(send(&s, None, &[], "m").await, 401);
}

/// The keys cannot be fetched and none are cached: every assertion is
/// refused (fail closed); once the endpoint answers, they pass.
#[tokio::test]
async fn certs_fetch_failure_fails_closed() {
    let k1 = Rsa::load(RSA_K1);
    let c = certs(vec![k1.jwk("k1")]).await;
    c.fail.store(true, Ordering::SeqCst);
    let s = start(cf_yaml(c.addr, "    key: test-key\n"), |r| r).await;
    let alice = k1.token("k1", claims("alice@example.com"));
    assert_eq!(send(&s, None, &[&alice], "m").await, 401);
    assert_eq!(send(&s, Some(CLIENT_KEY), &[&alice], "m").await, 401);
    assert!(c.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(s.mock.hits(), 0);
}

/// A key the endpoint does not list yet is refused, and the endpoint is
/// not asked again for every such request (at most every 30 s).
#[tokio::test]
async fn unknown_kid_refetch_is_rate_limited() {
    let k1 = Rsa::load(RSA_K1);
    let k2 = Rsa::load(RSA_K2);
    let c = certs(vec![k1.jwk("k1")]).await;
    let s = start(cf_yaml(c.addr, "    key: test-key\n"), |r| r).await;
    let t1 = k1.token("k1", claims("alice@example.com"));
    assert_eq!(send(&s, None, &[&t1], "m").await, 200);
    assert_eq!(c.hits.load(Ordering::SeqCst), 1);
    c.keys.lock().unwrap().push(k2.jwk("k2"));
    let t2 = k2.token("k2", claims("bob@example.com"));
    for _ in 0..5 {
        assert_eq!(send(&s, None, &[&t2], "m").await, 401);
    }
    assert_eq!(
        c.hits.load(Ordering::SeqCst),
        1,
        "refetches are rate limited"
    );
    assert_eq!(send(&s, None, &[&t1], "m").await, 200);
}

/// Every path but `/healthz` needs the assertion before the route is
/// looked up: without one, a path Shield does not serve gets the same 401
/// as a served one (so a client without an assertion cannot tell which
/// paths exist), and a probe path still raises `admin_endpoint_probe`
/// with its strike. With a valid assertion the usual 404 / 405 answers
/// and events apply. `/healthz` is unchanged.
#[tokio::test]
async fn assertion_checked_before_the_route() {
    let k1 = Rsa::load(RSA_K1);
    let c = certs(vec![k1.jwk("k1")]).await;
    let bl = Arc::new(TestBlockList::default());
    let b = bl.clone();
    let s = start(cf_yaml(c.addr, "    key: test-key\n"), move |r| {
        r.with_blocklist(b)
    })
    .await;
    let good = k1.token("k1", claims("alice@example.com"));
    let call = |method: reqwest::Method, path: &str, assertion: Option<&str>| {
        let mut rb = s.client.request(method, format!("{}{path}", s.url));
        if let Some(a) = assertion {
            rb = rb.header("cf-access-jwt-assertion", a);
        }
        async move {
            let r = rb.send().await.unwrap();
            (r.status().as_u16(), r.text().await.unwrap())
        }
    };
    let probes = |bl: &TestBlockList| bl.violations.lock().unwrap().len();

    // Without an assertion: one answer for a served path, a wrong method
    // on it, an unknown path and a probe path.
    let (status, served) = call(reqwest::Method::GET, "/v1/models", None).await;
    assert_eq!(status, 401);
    for (method, path) in [
        (reqwest::Method::GET, "/v1/chat/completions"),
        (reqwest::Method::GET, "/v1/no-such-route"),
        (reqwest::Method::POST, "/v2/anything"),
        (reqwest::Method::GET, "/metrics"),
        (reqwest::Method::GET, "/v1/responses/resp_abc"),
    ] {
        assert_eq!(
            call(method.clone(), path, None).await,
            (401, served.clone()),
            "{method} {path}"
        );
    }
    let (status, body) = call(reqwest::Method::GET, "/admin/config", Some("not-a-token")).await;
    assert_eq!((status, body), (401, served.clone()));
    assert_eq!(probes(&bl), 1, "the probe path keeps its strike");
    let probe_events = s
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.rule_id == "admin_endpoint_probe")
        })
        .await;
    assert_eq!(probe_events.len(), 1);
    assert!(
        s.sink
            .events()
            .iter()
            .any(|e| e.findings.iter().any(|f| f.rule_id == "auth_failure")),
        "the refusals are auth failures"
    );
    assert_eq!(s.mock.hits(), 0);

    // `/healthz` needs no assertion (GET / HEAD answered, others 404).
    assert_eq!(
        call(reqwest::Method::GET, "/healthz", None).await,
        (200, "ok\n".to_string())
    );
    assert_eq!(call(reqwest::Method::HEAD, "/healthz", None).await.0, 200);
    assert_eq!(call(reqwest::Method::POST, "/healthz", None).await.0, 404);

    // With a valid assertion: the route answers as without the section.
    assert_eq!(
        call(reqwest::Method::GET, "/v1/no-such-route", Some(&good))
            .await
            .0,
        404
    );
    assert_eq!(
        call(reqwest::Method::GET, "/v1/chat/completions", Some(&good))
            .await
            .0,
        405
    );
    assert_eq!(
        call(reqwest::Method::GET, "/v1/models", Some(&good))
            .await
            .0,
        200
    );
    assert_eq!(
        call(reqwest::Method::GET, "/.env", Some(&good)).await.0,
        404
    );
    assert_eq!(
        probes(&bl),
        2,
        "an authenticated probe keeps its strike too"
    );
}

/// Without an assertion, a request to a probe path earns one strike (the
/// probe), not an authentication failure on top; served and other unknown
/// paths are counted as authentication failures, as before.
#[tokio::test]
async fn probe_without_assertion_earns_one_strike() {
    let k1 = Rsa::load(RSA_K1);
    let c = certs(vec![k1.jwk("k1")]).await;
    let bl = Arc::new(TestBlockList::default());
    let b = bl.clone();
    let s = start(cf_yaml(c.addr, ""), move |r| r.with_blocklist(b)).await;
    let get = |path: &str| s.client.get(format!("{}{path}", s.url)).send();
    let failures = || *bl.auth_failures.lock().unwrap();
    let strikes = || bl.violations.lock().unwrap().len();

    assert_eq!(get("/admin/config").await.unwrap().status(), 401);
    assert_eq!((strikes(), failures()), (1, 0));
    assert!(
        s.sink
            .events()
            .iter()
            .any(|e| e.findings.iter().any(|f| f.rule_id == "auth_failure")),
        "the refusal is still recorded"
    );
    assert_eq!(get("/v1/models").await.unwrap().status(), 401);
    assert_eq!((strikes(), failures()), (1, 1));
    assert_eq!(get("/v1/no-such-route").await.unwrap().status(), 401);
    assert_eq!((strikes(), failures()), (1, 2));
}

/// A CORS preflight needs no assertion and gets the same answer for a
/// served path and an unknown one.
#[tokio::test]
async fn cors_preflight_under_access_does_not_depend_on_the_path() {
    let k1 = Rsa::load(RSA_K1);
    let c = certs(vec![k1.jwk("k1")]).await;
    let origin = "https://chat.example.internal";
    let s = start(
        move |y| {
            cf_yaml(c.addr, "")(y).replace(
                "inbound:\n",
                &format!(
                    "inbound:\n  http:\n    browser:\n      allowed_origins: [\"{origin}\"]\n"
                ),
            )
        },
        |r| r,
    )
    .await;
    let preflight = |path: &'static str| {
        let rb = s
            .client
            .request(reqwest::Method::OPTIONS, format!("{}{path}", s.url))
            .header("origin", origin)
            .header("access-control-request-method", "POST");
        async move {
            let r = rb.send().await.unwrap();
            let mut h: Vec<(String, String)> = r
                .headers()
                .iter()
                .filter(|(n, _)| n.as_str().starts_with("access-control-"))
                .map(|(n, v)| (n.to_string(), v.to_str().unwrap().to_string()))
                .collect();
            h.sort();
            (r.status().as_u16(), h, r.text().await.unwrap())
        }
    };
    let served = preflight("/v1/chat/completions").await;
    assert_eq!(served.0, 204);
    assert!(!served.1.is_empty(), "{served:?}");
    for path in ["/v1/no-such-route", "/v2/anything", "/admin/config"] {
        assert_eq!(preflight(path).await, served, "{path}");
    }
}
