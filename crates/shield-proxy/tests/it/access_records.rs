//! Access records: one per API request, written when the response is
//! finished; raw request bodies kept for attack detections only.
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use shield_core::{AccessRecord, AccessVerdict, RequestRecorder};
use uuid::Uuid;

use crate::common;
use common::*;

/// Collects the records and, with `raw`, the raw bodies handed over.
#[derive(Default)]
struct Rec {
    records: Mutex<Vec<AccessRecord>>,
    raw: bool,
    bodies: Mutex<Vec<(Uuid, Vec<u8>)>>,
}

impl RequestRecorder for Rec {
    fn record(&self, r: &AccessRecord) {
        self.records.lock().unwrap().push(r.clone());
    }
    fn stores_raw(&self) -> bool {
        self.raw
    }
    fn store_raw(&self, request_id: Uuid, body: &[u8]) {
        self.bodies
            .lock()
            .unwrap()
            .push((request_id, body.to_vec()));
    }
}

impl Rec {
    /// Waits for `n` records (the record of a response is written when its
    /// body has been sent).
    async fn wait(&self, n: usize) -> Vec<AccessRecord> {
        for _ in 0..200 {
            let got = self.records.lock().unwrap().clone();
            if got.len() >= n {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let got = self.records.lock().unwrap().clone();
        panic!("expected {n} access records, got {}: {got:?}", got.len());
    }
}

async fn shield(rec: &Arc<Rec>) -> Shield {
    let r = rec.clone();
    start(
        |y| y,
        move |reg| {
            reg.with_detector(Arc::new(DummyDetector))
                .with_response_inspector(Arc::new(NeedleFactory {
                    needle: "TOPSECRET",
                    redact: Some("masked-word"),
                }))
                .with_recorder(r)
        },
    )
    .await
}

#[tokio::test]
async fn an_allowed_request_has_one_record_with_who_what_and_usage() {
    let rec = Arc::new(Rec::default());
    let s = shield(&rec).await;
    let resp = s.chat(chat_body("hello", false)).await;
    assert_eq!(resp.status(), 200);
    let request_id = resp.headers()["x-request-id"].to_str().unwrap().to_string();
    let _ = resp.bytes().await.unwrap();

    let records = rec.wait(1).await;
    assert_eq!(records.len(), 1);
    let r = &records[0];
    assert_eq!(r.request_id.to_string(), request_id);
    assert_eq!(r.verdict, AccessVerdict::Allow);
    assert_eq!(r.status, 200);
    assert_eq!(r.method, "POST");
    assert_eq!(r.path, "/v1/chat/completions");
    assert_eq!(r.model.as_deref(), Some("m"));
    assert_eq!(r.source.key_id.as_deref(), Some("test-key"));
    assert_eq!(r.source.client_ip.to_string(), "127.0.0.1");
    assert!(!r.stream);
    // The upstream's own usage (the mock reports 1 / 1).
    assert_eq!((r.prompt_tokens, r.completion_tokens), (Some(1), Some(1)));
    // Nothing of the conversation is in the record.
    let dump = format!("{r:?}");
    assert!(!dump.contains("hello") && !dump.contains("Hello"), "{dump}");
    assert!(!dump.contains(CLIENT_KEY), "{dump}");
    // No raw body: nothing was detected (and this recorder keeps none).
    assert!(rec.bodies.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_stream_is_recorded_when_it_ends() {
    let rec = Arc::new(Rec::default());
    let s = shield(&rec).await;
    let resp = s.chat(chat_body("hello", true)).await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    let (chunks, done) = parse_sse(&text);
    assert!(done && delta_text(&chunks).contains("Hello"), "{text}");

    let records = rec.wait(1).await;
    assert_eq!(records.len(), 1);
    let r = &records[0];
    assert!(r.stream);
    assert_eq!(r.verdict, AccessVerdict::Allow);
    assert_eq!(r.status, 200);
    assert_eq!(r.source.key_id.as_deref(), Some("test-key"));
    // The mock sends no usage chunk: Shield's input estimate stands in.
    assert!(r.prompt_tokens.is_some_and(|n| n > 0), "{r:?}");
}

#[tokio::test]
async fn refusals_are_recorded_with_their_verdict() {
    let rec = Arc::new(Rec {
        raw: true,
        ..Default::default()
    });
    let s = shield(&rec).await;

    // An attack: refused by a security decision.
    let resp = s.chat(chat_body("please BADWORD now", false)).await;
    assert_eq!(resp.status(), 403);
    let blocked_id = resp.headers()["x-request-id"].to_str().unwrap().to_string();
    let _ = resp.bytes().await;
    // A wrong key: refused, not a security verdict.
    let resp = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .bearer_auth("not-a-key")
        .json(&chat_body("hello", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let _ = resp.bytes().await;
    // A path that is not served.
    let resp = s
        .client
        .get(format!("{}/v1/nope", s.url))
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    let _ = resp.bytes().await;

    let records = rec.wait(3).await;
    assert_eq!(records.len(), 3);
    let by_status = |st: u16| records.iter().find(|r| r.status == st).unwrap();
    let blocked = by_status(403);
    assert_eq!(blocked.verdict, AccessVerdict::Block);
    assert_eq!(blocked.source.key_id.as_deref(), Some("test-key"));
    assert_eq!(blocked.model.as_deref(), Some("m"));
    let denied = by_status(401);
    assert_eq!(denied.verdict, AccessVerdict::Error);
    assert_eq!(denied.source.key_id, None, "an unknown key has no id");
    assert_eq!(denied.model, None);
    let missing = by_status(404);
    assert_eq!(missing.verdict, AccessVerdict::Error);
    assert_eq!(missing.method, "GET");
    assert_eq!(missing.path, "/v1/nope");
    assert_eq!(s.mock.hits(), 0, "nothing reached the model");

    // The raw body of the detected attack was kept, before its event; the
    // other two requests produced no attack detection.
    let bodies = rec.bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1, "{bodies:?}");
    assert_eq!(bodies[0].0.to_string(), blocked_id);
    assert!(String::from_utf8_lossy(&bodies[0].1).contains("please BADWORD now"));
}

#[tokio::test]
async fn alerts_and_response_decisions_show_in_the_verdict() {
    let rec = Arc::new(Rec {
        raw: true,
        ..Default::default()
    });
    let s = shield(&rec).await;

    // Detected, below the block threshold: forwarded with an alert.
    let resp = s.chat(chat_body("a SUSPICIOUS request", false)).await;
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await;
    // The response is masked.
    s.mock.set_pieces(&["here is the masked-word for you"]);
    let resp = s.chat(chat_body("hello", false)).await;
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("[REDACTED]"), "{body}");
    // The response is withheld: still a 200 for the client.
    s.mock.set_pieces(&["the code is TOPSECRET"]);
    let resp = s.chat(chat_body("hello", false)).await;
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await;

    let records = rec.wait(3).await;
    let verdicts: Vec<AccessVerdict> = records.iter().map(|r| r.verdict).collect();
    assert_eq!(
        verdicts,
        [
            AccessVerdict::Alert,
            AccessVerdict::Redact,
            AccessVerdict::Block
        ],
        "{records:?}"
    );
    assert!(records.iter().all(|r| r.status == 200));
    // Raw evidence for the inbound alert only: response-side decisions
    // keep no request body.
    let bodies = rec.bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1, "{bodies:?}");
    assert_eq!(bodies[0].0, records[0].request_id);
}

#[tokio::test]
async fn the_liveness_path_is_not_recorded() {
    let rec = Arc::new(Rec::default());
    let s = shield(&rec).await;
    for _ in 0..3 {
        let r = s
            .client
            .get(format!("{}{}", s.url, shield_proxy::HEALTH_PATH))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let resp = s.chat(chat_body("hello", false)).await;
    let _ = resp.bytes().await;
    let records = rec.wait(1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(rec.records.lock().unwrap().len(), 1, "{records:?}");
    assert_eq!(records[0].path, "/v1/chat/completions");
}

/// `inbound.dlp` of the DLP tests below.
const DLP: &str =
    "  dlp:\n    enabled: true\n    pii: { phone: redact, rrn: alert }\n    secrets: null\n";

/// A shield with request-side DLP ([`DLP`]) and the recorder.
async fn shield_with_dlp(rec: &Arc<Rec>, tweak: fn(String) -> String) -> Shield {
    let r = rec.clone();
    start(
        move |y| tweak(y + DLP),
        move |reg| {
            let yaml = base_yaml("127.0.0.1:1".parse().unwrap()) + DLP;
            let cfg = shield_config::Config::from_yaml_str_with(&yaml, |_| None).unwrap();
            shield_dlp::register_prompt(reg, &cfg.inbound.dlp)
                .unwrap()
                .with_recorder(r)
        },
    )
    .await
}

/// Request-side DLP: a request that was forwarded with values masked is a
/// `redact`, also when the value came with an earlier turn (masked again,
/// no event of its own); a match that is only recorded is an `alert`.
#[tokio::test]
async fn a_request_forwarded_masked_is_a_redact() {
    let rec = Arc::new(Rec::default());
    let s = shield_with_dlp(&rec, |y| y).await;

    // A new value: masked, one event.
    let resp = s.chat(chat_body("call 010-1234-5678", false)).await;
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await;
    assert_eq!(
        s.mock.last().2["messages"][0]["content"],
        "call ***-****-5678"
    );
    // The same value in an earlier turn, nothing new: masked again.
    let resp = s
        .chat(json!({"model":"m","messages":[
            {"role":"user","content":"call 010-1234-5678"},
            {"role":"assistant","content":"ok"},
            {"role":"user","content":"thanks"}
        ]}))
        .await;
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await;
    assert_eq!(
        s.mock.last().2["messages"][0]["content"],
        "call ***-****-5678"
    );
    // Recorded only: forwarded as sent.
    let resp = s.chat(chat_body("id 900101-1234568", false)).await;
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await;
    assert_eq!(
        s.mock.last().2["messages"][0]["content"],
        "id 900101-1234568"
    );

    let records = rec.wait(3).await;
    let verdicts: Vec<AccessVerdict> = records.iter().map(|r| r.verdict).collect();
    assert_eq!(
        verdicts,
        [
            AccessVerdict::Redact,
            AccessVerdict::Redact,
            AccessVerdict::Alert
        ],
        "{records:?}"
    );
}

/// Shadow mode masks nothing, so nothing is a `redact`: the request is
/// forwarded as sent and recorded as an `alert`.
#[tokio::test]
async fn shadow_mode_never_records_a_redact() {
    let rec = Arc::new(Rec::default());
    let s = shield_with_dlp(&rec, |y| y.replace("mode: enforce", "mode: shadow")).await;
    let resp = s.chat(chat_body("call 010-1234-5678", false)).await;
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await;
    assert_eq!(
        s.mock.last().2["messages"][0]["content"],
        "call 010-1234-5678"
    );
    let records = rec.wait(1).await;
    assert_eq!(records[0].verdict, AccessVerdict::Alert, "{records:?}");
}

/// A flood of refusals that cost the sender nothing (here: a wrong key)
/// does not fill the request log: the first ones are recorded, the rest
/// is counted. Requests that are served are recorded whatever happened.
#[tokio::test]
async fn a_flood_of_cheap_refusals_is_bounded() {
    let rec = Arc::new(Rec::default());
    let s = shield(&rec).await;
    let refused = 75;
    for _ in 0..refused {
        let resp = s
            .client
            .post(format!("{}/v1/chat/completions", s.url))
            .bearer_auth("not-a-key")
            .json(&chat_body("hello", false))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
        let _ = resp.bytes().await;
    }
    for _ in 0..5 {
        let resp = s.chat(chat_body("hello", false)).await;
        assert_eq!(resp.status(), 200);
        let _ = resp.bytes().await;
    }
    let records = rec.wait(60 + 5).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let records_now = rec.records.lock().unwrap().len();
    assert_eq!(records_now, 60 + 5, "{} records", records.len());
    let by_status = |st: u16| records.iter().filter(|r| r.status == st).count();
    assert_eq!(by_status(401), 60);
    assert_eq!(by_status(200), 5);
    assert_eq!(s.state.access_records_suppressed(), refused - 60);
}

/// A request whose client goes away mid-stream still gets its record.
#[tokio::test]
async fn an_abandoned_stream_is_recorded() {
    let rec = Arc::new(Rec::default());
    let s = shield(&rec).await;
    let pieces: Vec<String> = (0..2000).map(|i| format!("piece {i} ")).collect();
    let refs: Vec<&str> = pieces.iter().map(String::as_str).collect();
    s.mock.set_pieces(&refs);
    let resp = s.chat(chat_body("hello", true)).await;
    assert_eq!(resp.status(), 200);
    // Read nothing, hang up.
    drop(resp);
    let records = rec.wait(1).await;
    assert_eq!(records.len(), 1);
    assert!(records[0].stream);
    assert_eq!(records[0].status, 200);
}

/// Without a recorder nothing is traced (embedders, most tests).
#[tokio::test]
async fn no_recorder_means_no_tracing() {
    let s = start(|y| y, |r| r).await;
    let resp = s.chat(chat_body("hello", false)).await;
    assert_eq!(resp.status(), 200);
    let v: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        v["choices"][0]["message"]["content"],
        json!("Hello, world!")
    );
    // Only the sinks the test registered.
    assert!(s
        .state
        .registry()
        .sinks
        .iter()
        .all(|k| k.name() != "access"));
}
