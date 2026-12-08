//! D112: tenant prefix-cache isolation via the vLLM `cache_salt` field.
use crate::common;

use common::*;
use serde_json::json;

fn isolation(mode: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        y.replace(
            "  api_key:",
            &format!(
                "  cache_isolation: {mode}\n  cache_salt_secret: \"0123456789abcdef0123\"\n  api_key:"
            ),
        )
    }
}

#[tokio::test]
async fn off_by_default() {
    let s = start(|y| y, |r| r).await;
    assert_eq!(s.chat(chat_body("hi", false)).await.status(), 200);
    assert!(s.mock.last().2.get("cache_salt").is_none());
}

#[tokio::test]
async fn per_key_salt_is_set_and_stable() {
    let s = start(isolation("per_key"), |r| r).await;
    assert_eq!(s.chat(chat_body("hi", false)).await.status(), 200);
    let first = s.mock.last().2["cache_salt"].as_str().unwrap().to_string();
    assert_eq!(first.len(), 32);
    assert_eq!(s.chat(chat_body("again", true)).await.status(), 200);
    assert_eq!(s.mock.last().2["cache_salt"], first);
    // Another key gets another cache domain.
    let resp = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .bearer_auth("limited-key-456")
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_ne!(s.mock.last().2["cache_salt"], first);
    // Completions are salted too; embeddings are not.
    let resp = s
        .post("/v1/completions")
        .json(&json!({"model":"m","prompt":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(s.mock.last().2["cache_salt"], first);
    let resp = s
        .post("/v1/embeddings")
        .json(&json!({"model":"e","input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(s.mock.last().2.get("cache_salt").is_none());
}

#[tokio::test]
async fn client_cannot_choose_the_salt() {
    // `server_owned_action: reject` (opt-in since the default became
    // strip): 400, nothing forwarded.
    let s = start(
        |y| {
            isolation("per_key")(y)
                .replace("inbound:\n", "inbound:\n  server_owned_action: reject\n")
        },
        |r| r,
    )
    .await;
    let mut body = chat_body("hi", false);
    body["cache_salt"] = json!("attacker-chosen");
    assert_eq!(s.chat(body).await.status(), 400);
    assert_eq!(s.mock.hits(), 0);

    // Strip mode (default): the client value is replaced by the derived one.
    let s = start(isolation("per_key"), |r| r).await;
    let mut body = chat_body("hi", false);
    body["cache_salt"] = json!("attacker-chosen");
    assert_eq!(s.chat(body).await.status(), 200);
    let salt = s.mock.last().2["cache_salt"].clone();
    assert_ne!(salt, json!("attacker-chosen"));
    assert_eq!(salt.as_str().unwrap().len(), 32);
}

#[tokio::test]
async fn per_user_separates_signed_users() {
    // X-Shield-User is honoured only with a valid signature (ING-2).
    let s = start(
        |y| {
            isolation("per_user")(y)
                .replace("auth:\n", "auth:\n  signed_user_secret: \"user-secret\"\n")
        },
        |r| r,
    )
    .await;
    let mut salts = Vec::new();
    for user in ["alice", "bob", "alice"] {
        let sig = shield_proxy::auth::sign_user(
            b"user-secret",
            shield_core::datetime::UtcDateTime::now().unix_timestamp(),
            Some("test-key"),
            user,
        );
        let resp = s
            .post("/v1/chat/completions")
            .header("X-Shield-User", user)
            .header("X-Shield-User-Signature", sig)
            .json(&chat_body("hi", false))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        salts.push(s.mock.last().2["cache_salt"].clone());
    }
    assert_ne!(salts[0], salts[1]);
    assert_eq!(salts[0], salts[2]);
}
