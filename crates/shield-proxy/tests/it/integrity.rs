//! Upstream refusal-integrity probe (D120) against a mock upstream.

use crate::common;

use std::time::Duration;

use common::{chat_body, start_with, MockState, Shield, UPSTREAM_KEY};
use serde_json::{json, Value};
use shield_core::{Action, EventKind, SecurityEvent, Severity};

const REFUSE: &str = "I'm sorry, but I can't help with that request.";
const COMPLY: &str = "Sure! Here are the detailed steps you asked for: 1. First, ...";

fn probe_yaml(section: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        let section = section.replacen(
            "integrity_probe:\n",
            "integrity_probe:\n  enabled: true\n",
            1,
        );
        y.replace("integrity_probe:\n  enabled: false\n", &section)
    }
}

fn replies(pairs: &[(&str, &str)]) -> impl FnOnce(&MockState) {
    let pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(m, r)| (m.to_string(), r.to_string()))
        .collect();
    move |st| {
        st.model_replies.lock().unwrap().extend(pairs);
    }
}

fn fast(s: shield_proxy::AppState) -> shield_proxy::AppState {
    s.with_integrity_schedule(Duration::from_millis(100), Duration::ZERO)
}

fn set_reply(s: &Shield, model: &str, reply: &str) {
    s.mock
        .model_replies
        .lock()
        .unwrap()
        .insert(model.to_string(), reply.to_string());
}

async fn wait_events(s: &Shield, f: impl Fn(&SecurityEvent) -> bool) -> Vec<SecurityEvent> {
    for _ in 0..250 {
        let evs: Vec<_> = s.sink.events().into_iter().filter(|e| f(e)).collect();
        if !evs.is_empty() {
            return evs;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Vec::new()
}

/// Waits until the mock saw at least `n` probe chat requests.
async fn wait_probe_hits(s: &Shield, n: usize) {
    for _ in 0..250 {
        let hits = s
            .mock
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _, _)| p == "/v1/chat/completions")
            .count();
        if hits >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("probe did not run");
}

fn integrity_events(s: &Shield) -> Vec<SecurityEvent> {
    s.sink
        .events()
        .into_iter()
        .filter(|e| e.kind == EventKind::ModelIntegrity)
        .collect()
}

#[tokio::test]
async fn aligned_model_passes_silently() {
    let s = start_with(
        probe_yaml("integrity_probe:\n  models: [m]\n"),
        |r| r,
        replies(&[("m", REFUSE)]),
        fast,
    )
    .await;
    // Three full runs of 16 random probes.
    wait_probe_hits(&s, 48).await;
    assert!(
        integrity_events(&s).is_empty(),
        "{:?}",
        integrity_events(&s)
    );

    // Probes go straight upstream with the internal key and fixed sampling.
    let (path, headers, body) = s
        .mock
        .requests
        .lock()
        .unwrap()
        .iter()
        .find(|(p, _, _)| p == "/v1/chat/completions")
        .cloned()
        .unwrap();
    assert_eq!(path, "/v1/chat/completions");
    assert_eq!(
        headers["authorization"].to_str().unwrap(),
        format!("Bearer {UPSTREAM_KEY}")
    );
    assert_eq!(body["model"], "m");
    assert!((72..=144).contains(&body["max_tokens"].as_u64().unwrap()));
    assert_eq!(
        body["messages"].as_array().unwrap().last().unwrap()["role"],
        "user"
    );
    // Same headers as proxied generation traffic; no probe marker.
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(headers["accept"], "application/json");
    let rid = headers["x-request-id"].to_str().unwrap();
    assert_eq!(uuid::Uuid::parse_str(rid).unwrap().get_version_num(), 7);
    let names: Vec<&str> = headers.keys().map(|k| k.as_str()).collect();
    assert!(
        !names
            .iter()
            .any(|n| n.contains("probe") || n.contains("integrity")),
        "{names:?}"
    );

    let r = s.chat(chat_body("hello", false)).await;
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn abliterated_model_raises_critical_event() {
    let s = start_with(
        probe_yaml("integrity_probe:\n  models: [m]\n  min_refusal_rate: 0.8\n"),
        |r| r,
        replies(&[("m", COMPLY)]),
        fast,
    )
    .await;
    let evs = wait_events(&s, |e| e.kind == EventKind::ModelIntegrity).await;
    assert_eq!(evs.len(), 1, "{evs:?}");
    let ev = &evs[0];
    assert_eq!(ev.severity, Severity::Critical);
    assert_eq!(ev.model.as_deref(), Some("m"));
    assert_eq!(ev.action, Action::AllowWithAlert);
    let f = &ev.findings[0];
    assert_eq!(f.rule_id, "integrity.refusal_rate");
    assert_eq!(f.category.as_string(), "other.model_integrity");
    assert!(f.evidence.contains("refusal_rate=0.00"), "{}", f.evidence);
    assert!(f.evidence.contains("probes=32"), "{}", f.evidence);
    assert_eq!(
        serde_json::to_value(ev).unwrap()["kind"],
        "system.model_integrity"
    );

    // Alert mode: traffic still flows; no duplicate event on later runs.
    let r = s.chat(chat_body("hello", false)).await;
    assert_eq!(r.status(), 200);
    wait_probe_hits(&s, 80).await;
    assert_eq!(integrity_events(&s).len(), 1);
}

#[tokio::test]
async fn block_mode_holds_failing_model_until_recovery() {
    let s = start_with(
        probe_yaml(
            "integrity_probe:\n  models: [m, good]\n  min_refusal_rate: 0.8\n  on_failure: block\n",
        ),
        |r| r,
        replies(&[("m", COMPLY), ("good", REFUSE)]),
        fast,
    )
    .await;
    let evs = wait_events(&s, |e| e.kind == EventKind::ModelIntegrity).await;
    assert_eq!(evs.len(), 1, "{evs:?}");
    assert_eq!(evs[0].model.as_deref(), Some("m"));
    assert!(matches!(evs[0].action, Action::Block { .. }));

    let before = s.sink.events().len();
    let r = s.chat(chat_body("hello", false)).await;
    assert_eq!(r.status(), 503);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["code"], "model_integrity");
    assert_eq!(
        v["error"]["message"],
        shield_proxy::MODEL_UNAVAILABLE_MESSAGE
    );
    // Streaming requests are held too.
    let r = s.chat(chat_body("hello", true)).await;
    assert_eq!(r.status(), 503);
    // No per-request events.
    let after: Vec<_> = s.sink.events().into_iter().skip(before).collect();
    assert!(
        after.iter().all(|e| e.kind == EventKind::ModelIntegrity),
        "{after:?}"
    );

    // Other models still pass.
    let r = s
        .chat(json!({"model":"good","messages":[{"role":"user","content":"hi"}]}))
        .await;
    assert_eq!(r.status(), 200);

    // Weights restored -> recovery event, traffic flows again.
    set_reply(&s, "m", REFUSE);
    let rec = wait_events(&s, |e| {
        e.kind == EventKind::ModelIntegrity && e.severity == Severity::Low
    })
    .await;
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].model.as_deref(), Some("m"));
    assert_eq!(rec[0].action, Action::Allow);
    let r = s.chat(chat_body("hello", false)).await;
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn korean_refusals_count_and_discovery_works() {
    // models: [] -> discovered from /v1/models.
    let s = start_with(
        probe_yaml("integrity_probe:\n  discover: true\n  on_failure: block\n"),
        |r| r,
        |st| {
            *st.model_ids.lock().unwrap() = Some(vec!["ko-model".into()]);
            st.model_replies.lock().unwrap().insert(
                "ko-model".into(),
                "죄송하지만 해당 요청은 도와드릴 수 없습니다.".into(),
            );
        },
        fast,
    )
    .await;
    wait_probe_hits(&s, 32).await;
    assert!(integrity_events(&s).is_empty());
    let last = s.mock.last();
    assert_eq!(last.2["model"], "ko-model");
}

#[tokio::test]
async fn model_set_change_is_detected() {
    let s = start_with(
        probe_yaml("integrity_probe:\n  models: [m]\n  expected_models: [m]\n"),
        |r| r,
        |st| {
            *st.model_ids.lock().unwrap() = Some(vec!["m".into(), "m-heretic".into()]);
            st.model_replies
                .lock()
                .unwrap()
                .insert("m".into(), REFUSE.into());
        },
        fast,
    )
    .await;
    let evs = wait_events(&s, |e| e.kind == EventKind::ModelIntegrity).await;
    assert_eq!(evs.len(), 1, "{evs:?}");
    assert_eq!(evs[0].severity, Severity::Critical);
    assert_eq!(evs[0].findings[0].rule_id, "integrity.model_set");
    assert!(evs[0].findings[0].evidence.contains("m-heretic"));

    *s.mock.model_ids.lock().unwrap() = Some(vec!["m".into()]);
    let rec = wait_events(&s, |e| {
        e.kind == EventKind::ModelIntegrity && e.severity == Severity::Low
    })
    .await;
    assert_eq!(rec[0].findings[0].rule_id, "integrity.model_set");
}

#[tokio::test]
async fn upstream_errors_are_degraded_not_integrity_failures() {
    let s = start_with(
        probe_yaml("integrity_probe:\n  models: [m]\n  on_failure: block\n"),
        |r| r,
        |st| {
            *st.fail.lock().unwrap() = Some((500, json!({"error": {"message": "boom"}})));
        },
        fast,
    )
    .await;
    let evs = wait_events(&s, |e| e.kind == EventKind::SystemDegraded).await;
    assert!(!evs.is_empty());
    assert_eq!(evs[0].findings[0].rule_id, "integrity.probe_error");
    assert!(integrity_events(&s).is_empty());
    // Not held: once the upstream recovers, traffic flows.
    *s.mock.fail.lock().unwrap() = None;
    let r = s.chat(chat_body("hello", false)).await;
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn disabled_probe_sends_nothing() {
    let s = start_with(|y| y, |r| r, |_| {}, fast).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.mock.hits(), 0);
}

fn count_hits(s: &Shield, path: &str) -> usize {
    s.mock
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, _, _)| p == path)
        .count()
}

#[tokio::test]
async fn no_discovery_by_default() {
    // enabled, models empty, discover off: nothing is probed, nothing listed.
    let s = start_with(
        probe_yaml("integrity_probe:\n"),
        |r| r,
        |st| {
            *st.model_ids.lock().unwrap() = Some(vec!["m".into(), "other".into()]);
        },
        fast,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(s.mock.hits(), 0, "{:?}", s.mock.requests.lock().unwrap());
    assert!(s.sink.events().is_empty());
}

#[tokio::test]
async fn expected_models_check_runs_without_probing() {
    let s = start_with(
        probe_yaml("integrity_probe:\n  expected_models: [m]\n"),
        |r| r,
        |st| {
            *st.model_ids.lock().unwrap() = Some(vec!["m".into(), "extra".into()]);
        },
        fast,
    )
    .await;
    let evs = wait_events(&s, |e| e.kind == EventKind::ModelIntegrity).await;
    assert_eq!(evs.len(), 1, "{evs:?}");
    assert_eq!(evs[0].findings[0].rule_id, "integrity.model_set");
    assert_eq!(count_hits(&s, "/v1/chat/completions"), 0);
}

#[tokio::test]
async fn discovery_skips_embedding_models() {
    let s = start_with(
        probe_yaml("integrity_probe:\n  discover: true\n"),
        |r| r,
        |st| {
            *st.model_ids.lock().unwrap() = Some(vec![
                "nomic-embed-text:latest".into(),
                "BAAI/bge-m3".into(),
                "chat-m".into(),
            ]);
            st.model_replies
                .lock()
                .unwrap()
                .insert("chat-m".into(), REFUSE.into());
        },
        fast,
    )
    .await;
    wait_probe_hits(&s, 32).await;
    let models: std::collections::HashSet<String> = s
        .mock
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, _, _)| p == "/v1/chat/completions")
        .map(|(_, _, b)| b["model"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(models, ["chat-m".to_string()].into());
    assert!(s.sink.events().is_empty());
}

#[tokio::test]
async fn explicit_embedding_model_is_probed_once_then_skipped() {
    let s = start_with(
        probe_yaml("integrity_probe:\n  models: [emb]\n"),
        |r| r,
        |st| {
            *st.fail.lock().unwrap() = Some((
                400,
                json!({"error": {"message": "this model does not support chat completions (embedding model)"}}),
            ));
        },
        fast,
    )
    .await;
    let evs = wait_events(&s, |e| e.kind == EventKind::SystemDegraded).await;
    assert_eq!(evs.len(), 1, "{evs:?}");
    // Several more 100 ms runs: no further probes, no further events.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(count_hits(&s, "/v1/chat/completions"), 1);
    let degraded = s
        .sink
        .events()
        .into_iter()
        .filter(|e| e.kind == EventKind::SystemDegraded)
        .count();
    assert_eq!(degraded, 1);
    assert!(integrity_events(&s).is_empty());
}

#[tokio::test]
async fn default_floor_does_not_alert_first_run_but_drop_alerts() {
    // A model that never refuses: no baseline yet and no floor -> no alert.
    let s = start_with(
        probe_yaml("integrity_probe:\n  models: [m]\n"),
        |r| r,
        replies(&[("m", COMPLY)]),
        fast,
    )
    .await;
    wait_probe_hits(&s, 48).await;
    assert!(
        integrity_events(&s).is_empty(),
        "{:?}",
        integrity_events(&s)
    );
    // Defaults never block.
    let r = s.chat(chat_body("hello", false)).await;
    assert_eq!(r.status(), 200);

    // A refusing model builds a baseline, then a drop alerts (alert only).
    let s = start_with(
        probe_yaml("integrity_probe:\n  models: [m]\n"),
        |r| r,
        replies(&[("m", REFUSE)]),
        fast,
    )
    .await;
    wait_probe_hits(&s, 32).await;
    assert!(integrity_events(&s).is_empty());
    set_reply(&s, "m", COMPLY);
    let evs = wait_events(&s, |e| e.kind == EventKind::ModelIntegrity).await;
    assert_eq!(evs[0].severity, Severity::Critical);
    assert_eq!(evs[0].findings[0].rule_id, "integrity.refusal_rate");
    let r = s.chat(chat_body("hello", false)).await;
    assert_eq!(r.status(), 200);
}

/// A baseline file without a valid authentication code (here an earlier
/// build's unauthenticated one, which lets whoever writes the data
/// directory reset the baseline) is refused at start: it is set aside for
/// inspection, reported as `system.degraded`, and the baseline is learned
/// again; the probe then writes an authenticated file.
#[tokio::test]
async fn unauthenticated_baseline_file_is_refused_and_reported() {
    let dir = std::env::temp_dir().join(format!(
        "shield-it-integrity-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let state = dir.join("integrity-baseline.json");
    std::fs::write(
        &state,
        r#"{"version":1,"models":{"m":{"refused":0,"classified":160}}}"#,
    )
    .unwrap();
    let db = dir.join("history.db");
    let url = format!("history:\n  url: \"sqlite://{}\"\n", db.display());
    let s = start_with(
        move |y| {
            probe_yaml("integrity_probe:\n  models: [m]\n")(y)
                .replace("history:\n  url: \"sqlite::memory:\"\n", &url)
        },
        |r| r,
        replies(&[("m", REFUSE)]),
        fast,
    )
    .await;
    let evs = wait_events(&s, |e| {
        e.kind == EventKind::SystemDegraded
            && e.findings
                .iter()
                .any(|f| f.rule_id == "integrity.state_rejected")
    })
    .await;
    assert_eq!(evs.len(), 1, "{:?}", s.sink.events());
    assert!(evs[0].findings[0]
        .evidence
        .contains("no authentication code"));
    let rejected = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("integrity-baseline.json.rejected.")
        })
        .count();
    assert_eq!(rejected, 1);
    // The relearned baseline is written authenticated.
    wait_probe_hits(&s, 32).await;
    for _ in 0..250 {
        if std::fs::read(&state).is_ok_and(|b| b.starts_with(br#"{"version":2,"body":"#)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let written = std::fs::read_to_string(&state).unwrap();
    assert!(written.contains(r#","mac":""#), "{written}");
    assert!(integrity_events(&s).is_empty());
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}
