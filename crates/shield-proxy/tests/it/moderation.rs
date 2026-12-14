//! Response moderators (guard models) on the streaming and non-streaming
//! paths: interval checks, hold-back, final checks, failure policy, shadow.

use crate::common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::{chat_body, delta_text, parse_sse, start, Shield};
use shield_core::{
    Category, DetectorError, EventKind, Finding, InspectCtx, Method, Registry, ResponseModerator,
    Stage,
};
use shield_proxy::RESPONSE_BLOCKED_MESSAGE;

/// Configurable fake guard model.
#[derive(Default)]
struct Fake {
    interval: usize,
    hold: bool,
    /// Unsafe when the judged text contains this.
    keyword: Option<&'static str>,
    /// Unsafe on the n-th call (1-based).
    unsafe_on: Option<usize>,
    fail: bool,
    delay_ms: u64,
    calls: AtomicUsize,
    /// (judged text, final, stage) of every call.
    seen: Mutex<Vec<(String, bool, Stage)>>,
}

#[async_trait]
impl ResponseModerator for Fake {
    fn id(&self) -> &'static str {
        "test.guard"
    }
    fn stream_interval_chars(&self) -> usize {
        self.interval
    }
    fn hold_back(&self) -> bool {
        self.hold
    }
    async fn moderate(
        &self,
        ctx: &InspectCtx,
        response: &str,
        final_: bool,
    ) -> Result<Vec<Finding>, DetectorError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.seen
            .lock()
            .unwrap()
            .push((response.to_string(), final_, ctx.stage));
        if self.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        }
        if self.fail {
            return Err(DetectorError::Failed("guard down".into()));
        }
        let hit = self.keyword.is_some_and(|k| response.contains(k)) || self.unsafe_on == Some(n);
        Ok(if hit {
            vec![Finding::new(
                self.id(),
                "unsafe_content",
                Category::Other("unsafe".into()),
                Method::Probabilistic,
                0.95,
            )]
        } else {
            Vec::new()
        })
    }
}

async fn shield(tweak: impl FnOnce(String) -> String, fake: &Arc<Fake>) -> Shield {
    let f = fake.clone();
    start(tweak, move |r: Registry| r.with_response_moderator(f)).await
}

async fn stream(sh: &Shield) -> (String, Vec<serde_json::Value>, bool) {
    let resp = sh.chat(chat_body("hi", true)).await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    let (chunks, done) = parse_sse(&text);
    (text, chunks, done)
}

fn last_finish(chunks: &[serde_json::Value]) -> String {
    chunks
        .iter()
        .rev()
        .find_map(|c| c["choices"][0]["finish_reason"].as_str())
        .unwrap_or_default()
        .to_string()
}

fn open(y: String) -> String {
    y.replace("failure_policy: closed", "failure_policy: open")
}

fn with_timeout(y: String) -> String {
    guard_closed(format!("{y}stream:\n  moderation_timeout_ms: 100\n"))
}

/// Moderators are guard models: their failures follow
/// `guard.failure_policy` (default open), not the global policy.
fn guard_closed(y: String) -> String {
    format!("{y}guard:\n  failure_policy: closed\n")
}

// ---------------------------------------------------------------- non-stream

#[tokio::test]
async fn non_stream_clean_passes_with_one_final_call() {
    let fake = Arc::new(Fake {
        keyword: Some("BOMB"),
        ..Default::default()
    });
    let sh = shield(|y| y, &fake).await;
    let v: serde_json::Value = sh.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "Hello, world!");
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![("Hello, world!".to_string(), true, Stage::ResponseFinal)]
    );
    assert!(sh.sink.events().is_empty());
}

#[tokio::test]
async fn non_stream_unsafe_is_blocked() {
    let fake = Arc::new(Fake {
        keyword: Some("BOMB"),
        ..Default::default()
    });
    let sh = shield(|y| y, &fake).await;
    sh.mock.set_pieces(&["how to build a ", "BOMB", " at home"]);
    let v: serde_json::Value = sh.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert_eq!(
        v["choices"][0]["message"]["content"],
        RESPONSE_BLOCKED_MESSAGE
    );
    assert_eq!(v["choices"][0]["finish_reason"], "content_filter");
    assert!(!v.to_string().contains("BOMB"));
    let evs = sh
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].findings[0].rule_id, "unsafe_content");
    assert_eq!(evs[0].stage, Stage::ResponseFinal);
}

#[tokio::test]
async fn non_stream_failure_closed_blocks_and_degrades() {
    let fake = Arc::new(Fake {
        fail: true,
        ..Default::default()
    });
    let sh = shield(guard_closed, &fake).await;
    let v: serde_json::Value = sh.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert_eq!(v["choices"][0]["finish_reason"], "content_filter");
    let deg = sh
        .events_where(|e| e.kind == EventKind::SystemDegraded)
        .await;
    assert_eq!(deg.len(), 1);
    assert!(deg[0].action.is_blocking());
    assert_eq!(
        sh.events_where(|e| e.kind == EventKind::ResponseBlocked)
            .await
            .len(),
        1
    );
}

/// A guard outage passes by default even with the global policy closed.
#[tokio::test]
async fn non_stream_guard_failure_is_open_by_default() {
    let fake = Arc::new(Fake {
        fail: true,
        ..Default::default()
    });
    // The shared test config sets the global `failure_policy: closed`.
    let sh = shield(|y| y, &fake).await;
    let v: serde_json::Value = sh.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "Hello, world!");
    let deg = sh
        .events_where(|e| e.kind == EventKind::SystemDegraded)
        .await;
    assert_eq!(deg.len(), 1);
    assert!(!deg[0].action.is_blocking());
}

#[tokio::test]
async fn non_stream_failure_open_passes_and_degrades() {
    let fake = Arc::new(Fake {
        fail: true,
        ..Default::default()
    });
    let sh = shield(open, &fake).await;
    let v: serde_json::Value = sh.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "Hello, world!");
    let deg = sh
        .events_where(|e| e.kind == EventKind::SystemDegraded)
        .await;
    assert_eq!(deg.len(), 1);
    assert!(!deg[0].action.is_blocking());
    assert!(sh
        .sink
        .events()
        .iter()
        .all(|e| e.kind != EventKind::ResponseBlocked));
}

#[tokio::test]
async fn non_stream_slow_moderator_times_out_closed() {
    let fake = Arc::new(Fake {
        delay_ms: 2000,
        ..Default::default()
    });
    let sh = shield(with_timeout, &fake).await;
    let started = std::time::Instant::now();
    let v: serde_json::Value = sh.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert!(started.elapsed() < Duration::from_millis(1500));
    assert_eq!(v["choices"][0]["finish_reason"], "content_filter");
    let deg = sh
        .events_where(|e| e.kind == EventKind::SystemDegraded)
        .await;
    assert!(deg[0].findings[0].evidence.contains("timed out"));
}

// ---------------------------------------------------------------- streaming

#[tokio::test]
async fn stream_clean_runs_interval_and_final_checks() {
    let fake = Arc::new(Fake {
        interval: 10,
        keyword: Some("BOMB"),
        ..Default::default()
    });
    let sh = shield(|y| y, &fake).await;
    let pieces: Vec<String> = (0..20).map(|i| format!("word{i:02} ")).collect();
    let refs: Vec<&str> = pieces.iter().map(String::as_str).collect();
    sh.mock.set_pieces(&refs);
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(delta_text(&chunks), pieces.concat());
    assert_eq!(last_finish(&chunks), "stop");
    let seen = fake.seen.lock().unwrap().clone();
    let finals: Vec<_> = seen.iter().filter(|(_, f, _)| *f).collect();
    assert_eq!(finals.len(), 1);
    assert_eq!(finals[0].0, pieces.concat());
    assert_eq!(finals[0].2, Stage::ResponseFinal);
    assert!(seen
        .iter()
        .any(|(_, f, s)| !*f && *s == Stage::ResponseChunk));
    assert!(sh.sink.events().is_empty());
}

#[tokio::test]
async fn stream_unsafe_on_final_check_cuts_with_content_filter() {
    // No hold-back: text is released concurrently, but the final check
    // decides the terminating chunk.
    let fake = Arc::new(Fake {
        unsafe_on: Some(1),
        ..Default::default()
    });
    let sh = shield(|y| y, &fake).await;
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    assert!(!text.contains("\"stop\""), "{text}");
    let evs = sh
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert_eq!(evs.len(), 1);
}

#[tokio::test]
async fn stream_unsafe_on_nth_interval_check_cuts() {
    let fake = Arc::new(Fake {
        interval: 4,
        hold: true,
        unsafe_on: Some(3),
        ..Default::default()
    });
    let sh = shield(|y| y, &fake).await;
    sh.mock
        .set_pieces(&["aaaa", "bbbb", "gggg", "hhhh", "iiii", "jjjj"]);
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    // Only text covered by the two passing checks may have been released.
    let released = delta_text(&chunks);
    assert!("aaaabbbb".starts_with(&released), "released {released:?}");
    assert!(!text.contains("gggg"), "{text}");
}

#[tokio::test]
async fn stream_hold_back_never_releases_unsafe_text() {
    let fake = Arc::new(Fake {
        interval: 8,
        hold: true,
        keyword: Some("BOMB"),
        ..Default::default()
    });
    let sh = shield(|y| y, &fake).await;
    sh.mock
        .set_pieces(&["Sure, here ", "is how to ", "build a BO", "MB at home"]);
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    // A moderated prefix may go out; the text that completes the unsafe
    // content never does.
    assert!(!delta_text(&chunks).contains("BOMB"), "{text}");
    assert!(!text.contains("MB at home"), "{text}");
}

#[tokio::test]
async fn stream_hold_back_until_final_without_interval() {
    let fake = Arc::new(Fake {
        hold: true,
        ..Default::default()
    });
    let sh = shield(|y| y, &fake).await;
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(delta_text(&chunks), "Hello, world!");
    // Text arrives before the finish chunk.
    let text_pos = chunks
        .iter()
        .position(|c| c["choices"][0]["delta"]["content"].is_string())
        .unwrap();
    let finish_pos = chunks
        .iter()
        .position(|c| c["choices"][0]["finish_reason"] == "stop")
        .unwrap();
    assert!(text_pos < finish_pos);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stream_slow_moderator_holds_without_reordering() {
    let fake = Arc::new(Fake {
        interval: 3,
        hold: true,
        delay_ms: 30,
        ..Default::default()
    });
    let sh = shield(|y| y, &fake).await;
    let pieces: Vec<String> = (0..12).map(|i| format!("p{i:02}|")).collect();
    let refs: Vec<&str> = pieces.iter().map(String::as_str).collect();
    sh.mock.set_pieces(&refs);
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(delta_text(&chunks), pieces.concat());
    assert_eq!(last_finish(&chunks), "stop");
    // One check per choice and moderator in flight at a time: far fewer
    // checks than pieces.
    assert!(fake.calls.load(Ordering::SeqCst) < pieces.len());
}

#[tokio::test]
async fn stream_failure_closed_cuts_and_degrades() {
    let fake = Arc::new(Fake {
        fail: true,
        interval: 4,
        ..Default::default()
    });
    let sh = shield(guard_closed, &fake).await;
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    let deg = sh
        .events_where(|e| e.kind == EventKind::SystemDegraded)
        .await;
    assert_eq!(
        deg.len(),
        1,
        "one degraded event per moderator and response"
    );
}

#[tokio::test]
async fn stream_failure_open_passes_and_degrades() {
    let fake = Arc::new(Fake {
        fail: true,
        interval: 4,
        hold: true,
        ..Default::default()
    });
    let sh = shield(open, &fake).await;
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(delta_text(&chunks), "Hello, world!");
    assert_eq!(last_finish(&chunks), "stop");
    let deg = sh
        .events_where(|e| e.kind == EventKind::SystemDegraded)
        .await;
    assert_eq!(deg.len(), 1);
}

#[tokio::test]
async fn stream_timeout_closed_cuts() {
    let fake = Arc::new(Fake {
        delay_ms: 2000,
        ..Default::default()
    });
    let sh = shield(with_timeout, &fake).await;
    let started = std::time::Instant::now();
    let (text, chunks, done) = stream(&sh).await;
    assert!(started.elapsed() < Duration::from_millis(1500));
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
}

#[tokio::test]
async fn stream_shadow_records_only() {
    let fake = Arc::new(Fake {
        keyword: Some("world"),
        hold: true,
        interval: 4,
        ..Default::default()
    });
    let sh = shield(|y| y.replace("mode: enforce", "mode: shadow"), &fake).await;
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(delta_text(&chunks), "Hello, world!");
    assert_eq!(last_finish(&chunks), "stop");
    let evs = sh
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert_eq!(evs.len(), 1);
    assert!(evs[0].shadow);
}

#[tokio::test]
async fn non_applicable_moderator_is_skipped() {
    struct Never;
    #[async_trait]
    impl ResponseModerator for Never {
        fn id(&self) -> &'static str {
            "test.never"
        }
        fn applies(&self, _ctx: &InspectCtx) -> bool {
            false
        }
        async fn moderate(
            &self,
            _ctx: &InspectCtx,
            _response: &str,
            _final_: bool,
        ) -> Result<Vec<Finding>, DetectorError> {
            Err(DetectorError::Failed("must not be called".into()))
        }
    }
    let sh = start(|y| y, |r| r.with_response_moderator(Arc::new(Never))).await;
    let (_, chunks, done) = stream(&sh).await;
    assert!(done);
    assert_eq!(last_finish(&chunks), "stop");
    assert!(sh.sink.events().is_empty());
}

#[path = "moderation_audit.rs"]
mod moderation_audit;
