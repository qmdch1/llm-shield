//! Per-(key, user) rate-limit buckets and token quota under the key's ceiling.
use crate::common;

use common::*;
use serde_json::{json, Value};

const USER_SECRET: &str = "user-secret";

fn config(rate: &'static str, quota: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        let y = y
            .replace(
                "auth:\n",
                &format!("auth:\n  signed_user_secret: \"{USER_SECRET}\"\n"),
            )
            .replace("rate_limit: { per_key_rpm: 1000, per_ip_rpm: 1000 }", rate);
        if quota.is_empty() {
            y
        } else {
            y.replace("inbound:\n", &format!("inbound:\n  quota: {quota}\n"))
        }
    }
}

async fn as_user(s: &Shield, user: &str, body: Value) -> u16 {
    let sig = shield_proxy::auth::sign_user(
        USER_SECRET.as_bytes(),
        shield_core::datetime::UtcDateTime::now().unix_timestamp(),
        Some("test-key"),
        user,
    );
    s.post("/v1/chat/completions")
        .header("X-Shield-User", user)
        .header("X-Shield-User-Signature", sig)
        .json(&body)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn one_user_cannot_exhaust_the_key() {
    // Default per-user rate: half of the key's.
    let s = start(
        config("rate_limit: { per_key_rpm: 4, per_ip_rpm: 1000 }", ""),
        |r| r,
    )
    .await;
    let hi = || chat_body("hi", false);
    assert_eq!(as_user(&s, "alice", hi()).await, 200);
    assert_eq!(as_user(&s, "alice", hi()).await, 200);
    assert_eq!(as_user(&s, "alice", hi()).await, 429, "alice's bucket");
    assert_eq!(as_user(&s, "bob", hi()).await, 200, "bob still served");
    let evs = s
        .events_where(|e| e.findings.iter().any(|f| f.rule_id == "rate_limit_user"))
        .await;
    assert_eq!(evs.len(), 1);
}

#[tokio::test]
async fn key_ceiling_still_applies() {
    let s = start(
        config(
            "rate_limit: { per_key_rpm: 3, per_user_rpm: 10, per_ip_rpm: 1000 }",
            "",
        ),
        |r| r,
    )
    .await;
    let hi = || chat_body("hi", false);
    for u in ["a", "b", "c"] {
        assert_eq!(as_user(&s, u, hi()).await, 200);
    }
    assert_eq!(as_user(&s, "d", hi()).await, 429);
}

#[tokio::test]
async fn per_user_daily_tokens() {
    let s = start(
        config(
            "rate_limit: { per_key_rpm: 1000, per_ip_rpm: 1000 }",
            "{ per_key_daily_tokens: 100, per_user_daily_tokens: 40 }",
        ),
        |r| r,
    )
    .await;
    let body = |max: u64| json!({"model":"m","messages":[{"role":"user","content":"hi"}],"max_tokens":max});
    // ~36 reserved, settled at the upstream usage (2 tokens).
    assert_eq!(as_user(&s, "alice", body(35)).await, 200);
    // alice: 2 used + 1 + 38 > 40; bob has his own budget.
    assert_eq!(as_user(&s, "alice", body(38)).await, 429);
    assert_eq!(as_user(&s, "bob", body(38)).await, 200);
}
