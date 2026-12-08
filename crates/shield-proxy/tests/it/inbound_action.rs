//! `inbound.action: block | alert | off`.
use crate::common;

use std::sync::Arc;

use common::*;
use serde_json::json;
use shield_core::EventKind;

fn with_action(action: &'static str) -> impl FnOnce(String) -> String {
    move |y| y.replace("inbound:\n", &format!("inbound:\n  action: {action}\n"))
}

fn registry(r: shield_core::Registry) -> shield_core::Registry {
    r.with_detector(Arc::new(DummyDetector))
        .with_response_inspector(Arc::new(NeedleFactory {
            needle: "SECRET",
            redact: None,
        }))
}

#[tokio::test]
async fn block_is_default() {
    let s = start(|y| y, registry).await;
    assert_eq!(s.chat(chat_body("BADWORD", false)).await.status(), 403);
}

#[tokio::test]
async fn alert_records_but_forwards() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(with_action("alert"), {
        let bl = bl.clone();
        move |r| registry(r).with_blocklist(bl)
    })
    .await;
    let resp = s.chat(chat_body("BADWORD", false)).await;
    assert_eq!(resp.status(), 200, "alert mode forwards the attack");
    assert_eq!(s.mock.hits(), 1);
    let evs = s
        .events_where(|e| e.kind == EventKind::InboundBlocked)
        .await;
    assert_eq!(evs.len(), 1, "detection is still recorded");
    assert!(evs[0].shadow);
    let v = bl.violations.lock().unwrap().clone();
    assert_eq!(v.len(), 1);
    assert!(!v[0].enforced, "no auto-block strike enforcement");

    // The response side keeps the global (enforce) mode.
    s.mock.set_pieces(&["the SEC", "RET is 42"]);
    let text = s.chat(chat_body("hi", true)).await.text().await.unwrap();
    assert!(!text.contains("SECRET"), "response still enforced: {text}");
    let evs = s
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert_eq!(evs.len(), 1);
    assert!(!evs[0].shadow);
}

#[tokio::test]
async fn off_skips_detection_but_keeps_gate_checks() {
    let s = start(with_action("off"), registry).await;
    let resp = s.chat(chat_body("BADWORD SUSPICIOUS", false)).await;
    assert_eq!(resp.status(), 200);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        !s.sink
            .events()
            .iter()
            .any(|e| matches!(e.kind, EventKind::InboundBlocked | EventKind::InboundAlert)),
        "no detection event: {:?}",
        s.sink.events()
    );
    // protocol checks still run (`logprobs` is no longer denied by
    // default: use an out-of-range sampling value)
    let mut body = chat_body("hi", false);
    body["temperature"] = json!("hot");
    assert_eq!(s.chat(body).await.status(), 400);
    // auth still runs
    let resp = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}
