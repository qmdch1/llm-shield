//! `GET /healthz`: unauthenticated liveness without upstream calls or events.
use crate::common;

use common::*;

#[tokio::test]
async fn healthz_is_quiet_and_cheap() {
    let s = start(|y| y.replace("per_ip_rpm: 1000", "per_ip_rpm: 2"), |r| r).await;
    for _ in 0..10 {
        let r = s
            .client
            .get(format!("{}{}", s.url, shield_proxy::HEALTH_PATH))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["cache-control"], "no-store");
        assert_eq!(r.text().await.unwrap(), "ok\n");
    }
    let r = s
        .client
        .head(format!("{}/healthz", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(s.mock.hits(), 0, "no upstream call");
    assert!(
        s.sink.events().is_empty(),
        "no events: {:?}",
        s.sink.events()
    );
    // Health checks do not consume the per-IP rate budget.
    assert_eq!(s.chat(chat_body("hi", false)).await.status(), 200);
    // Other methods are not special-cased.
    let r = s
        .client
        .post(format!("{}/healthz", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
}

#[tokio::test]
async fn healthz_ignores_client_allowlist() {
    let s = start(
        |y| y.replace("inbound:\n", "inbound:\n  ip_allow: [\"10.0.0.0/8\"]\n"),
        |r| r,
    )
    .await;
    let get = |p: &str| s.client.get(format!("{}{p}", s.url)).send();
    assert_eq!(get("/healthz").await.unwrap().status(), 200);
    assert_eq!(get("/v1/models").await.unwrap().status(), 403);
}
