//! D13: JWT bearer authentication (static PEM keys and JWKS).
use crate::common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::*;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use shield_core::{Detector, DetectorError, Finding, InspectCtx, Stage};
use tokio::net::TcpListener;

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

struct Signer {
    pair: EcdsaKeyPair,
    spki_pem: String,
}

fn signer() -> Signer {
    // The algorithm is named: rcgen's default changed from P-256 to P-384
    // in 0.14.12, and the signer below is P-256 (ES256).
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
    fn token(&self, kid: Option<&str>, claims: Value) -> String {
        let mut header = json!({"alg":"ES256","typ":"JWT"});
        if let Some(k) = kid {
            header["kid"] = json!(k);
        }
        let msg = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = self
            .pair
            .sign(&SystemRandom::new(), msg.as_bytes())
            .unwrap();
        format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }

    fn jwk(&self, kid: &str) -> Value {
        let p = self.pair.public_key().as_ref();
        json!({"kty":"EC","crv":"P-256","kid":kid,"use":"sig","alg":"ES256",
               "x":URL_SAFE_NO_PAD.encode(&p[1..33]),"y":URL_SAFE_NO_PAD.encode(&p[33..])})
    }
}

fn claims(sub: &str, exp_offset: i64) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    json!({"iss":"https://idp.example","aud":"shield","sub":sub,"exp":now + exp_offset})
}

fn jwt_yaml(keys_line: String) -> impl FnOnce(String) -> String {
    move |y| {
        y.replace(
            "auth:\n  keys:\n",
            &format!(
                "auth:\n  jwt:\n    issuer: \"https://idp.example\"\n    audience: [shield]\n    algorithms: [ES256]\n    key: limited-key\n{keys_line}  keys:\n"
            ),
        )
    }
}

async fn send(s: &Shield, token: &str, model: &str) -> u16 {
    s.client
        .post(format!("{}/v1/chat/completions", s.url))
        .bearer_auth(token)
        .json(&json!({"model":model,"messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn static_pem_keys() {
    let sg = signer();
    let dir = std::env::temp_dir().join(format!("shield-jwt-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let pem = dir.join("idp.pem");
    std::fs::write(&pem, &sg.spki_pem).unwrap();
    let capture = Arc::new(Capture::default());
    let cap = capture.clone();
    let s = start(
        jwt_yaml(format!("    public_keys: [\"{}\"]\n", pem.display())),
        move |r| r.with_detector(cap),
    )
    .await;

    // Valid: the key policy of `limited-key` applies, sub -> user id.
    assert_eq!(
        send(&s, &sg.token(None, claims("alice", 300)), "m").await,
        200
    );
    assert_eq!(
        capture.0.lock().unwrap().last().cloned().unwrap(),
        (Some("limited-key".into()), Some("alice".into()))
    );
    assert_eq!(
        send(&s, &sg.token(None, claims("alice", 300)), "secret-model").await,
        403,
        "limited-key's model allowlist applies"
    );

    // Expired, foreign key, wrong audience: 401.
    assert_eq!(
        send(&s, &sg.token(None, claims("alice", -3600)), "m").await,
        401
    );
    assert_eq!(
        send(&s, &signer().token(None, claims("alice", 300)), "m").await,
        401
    );
    let mut c = claims("alice", 300);
    c["aud"] = json!("other");
    assert_eq!(send(&s, &sg.token(None, c), "m").await, 401);
    // alg none.
    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
        URL_SAFE_NO_PAD.encode(claims("admin", 300).to_string())
    );
    assert_eq!(send(&s, &none, "m").await, 401);

    // API keys keep working.
    assert_eq!(s.chat(chat_body("hi", false)).await.status(), 200);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn jwks_url_is_fetched_and_cached() {
    let sg = signer();
    let fetches = Arc::new(AtomicUsize::new(0));
    let jwks = json!({"keys":[sg.jwk("k1")]});
    let f = fetches.clone();
    let app = Router::new().route(
        "/jwks.json",
        get(move || {
            f.fetch_add(1, Ordering::SeqCst);
            let jwks = jwks.clone();
            async move { Json(jwks) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let s = start(
        jwt_yaml(format!("    jwks_url: \"http://{addr}/jwks.json\"\n")),
        |r| r,
    )
    .await;
    assert_eq!(
        send(&s, &sg.token(Some("k1"), claims("bob", 300)), "m").await,
        200
    );
    assert_eq!(
        send(&s, &sg.token(Some("k1"), claims("bob", 300)), "m").await,
        200
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 1, "cached");
    // Unknown kid: rejected, and the refetch is rate limited.
    assert_eq!(
        send(&s, &sg.token(Some("k9"), claims("bob", 300)), "m").await,
        401
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
}
