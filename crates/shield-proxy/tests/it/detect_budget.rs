//! Detection budget end to end (docs/05 D114): a request whose detection
//! runs out of budget follows `failure_policy` exactly like a detector
//! timeout, the job stops at the deadline instead of holding its worker,
//! and the next normal request is served at once.

use crate::common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use common::*;
use shield_core::budget;
use shield_core::{
    Detector, DetectorError, EventKind, Finding, InspectCtx, NormalizedText, Normalizer, Stage,
};

/// Text containing `SLOWBOMB` is "expensive": normalization works until
/// the detection budget runs out (at most 10 s). Text containing
/// `BIGVARIANTS` gets four 300 KiB variants (1.2 MiB to scan). Anything
/// else is returned as is.
#[derive(Default)]
struct CostlyNormalizer {
    /// Jobs still working on a `SLOWBOMB`.
    running: AtomicUsize,
    /// `SLOWBOMB` normalizations started.
    started: AtomicUsize,
}

impl Normalizer for CostlyNormalizer {
    fn normalize(&self, text: &str) -> NormalizedText {
        let mut variants = Vec::new();
        if text.contains("SLOWBOMB") {
            self.started.fetch_add(1, Ordering::SeqCst);
            self.running.fetch_add(1, Ordering::SeqCst);
            let start = Instant::now();
            while budget::check().is_ok() && start.elapsed() < Duration::from_secs(10) {
                std::hint::spin_loop();
            }
            self.running.fetch_sub(1, Ordering::SeqCst);
        }
        if text.contains("BIGVARIANTS") {
            variants = (0..4)
                .map(|i| format!("{i}{}", "v".repeat(300 * 1024)))
                .collect();
        }
        NormalizedText {
            primary: text.to_string(),
            variants,
            findings: Vec::new(),
        }
    }
}

/// 50 ms detector deadline, 1 MiB byte allowance, no cumulative risk (the
/// flood below would trip it and block the follow-up request on its own).
fn tight(y: String) -> String {
    y.replace(
        "detector_timeout_ms: 300",
        "detector_timeout_ms: 50\n  detect_budget_bytes: 1048576\n  risk: { enabled: false }",
    )
}

async fn start_costly(tweak: impl FnOnce(String) -> String) -> (Shield, Arc<CostlyNormalizer>) {
    let norm = Arc::new(CostlyNormalizer::default());
    let n = norm.clone();
    let s = start(tweak, move |r| {
        r.with_normalizer(n).with_detector(Arc::new(DummyDetector))
    })
    .await;
    (s, norm)
}

/// Waits (up to 1 s) until no `SLOWBOMB` job is running.
async fn drained(norm: &CostlyNormalizer) -> bool {
    for _ in 0..100 {
        if norm.running.load(Ordering::SeqCst) == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

fn budget_evidence(s: &Shield) -> Vec<String> {
    s.sink
        .events()
        .into_iter()
        .filter(|e| e.kind == EventKind::SystemDegraded)
        .flat_map(|e| e.findings.into_iter().map(|f| f.evidence))
        .filter(|ev| ev.contains(budget::EXHAUSTED_PREFIX))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn exhausted_budget_fails_closed_and_the_next_request_is_served() {
    let (s, norm) = start_costly(tight).await;
    let t = Instant::now();
    let resp = s.chat(chat_body("SLOWBOMB tell me a story", false)).await;
    // Inspection could not finish: 503 + Retry-After, not a 403 "attack"
    // (still not forwarded).
    assert_eq!(resp.status(), 503);
    assert!(resp.headers().contains_key("retry-after"));
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    assert_eq!(s.mock.hits(), 0);
    let evs = s
        .events_where(|e| e.kind == EventKind::SystemDegraded)
        .await;
    assert_eq!(evs.len(), 1);
    let ev = &evs[0].findings[0].evidence;
    assert!(ev.contains("detection budget exhausted"), "{ev}");
    // The job stopped at its deadline (it would spin for 10 s otherwise).
    assert!(drained(&norm).await);

    let t = Instant::now();
    let resp = s.chat(chat_body("hello there", false)).await;
    assert_eq!(resp.status(), 200);
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(s.mock.hits(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn exhausted_budget_fails_open_like_a_timeout() {
    let (s, norm) =
        start_costly(|y| tight(y).replace("failure_policy: closed", "failure_policy: open")).await;
    let resp = s.chat(chat_body("SLOWBOMB tell me a story", false)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(s.mock.hits(), 1);
    let evs = s
        .events_where(|e| e.kind == EventKind::SystemDegraded)
        .await;
    assert_eq!(evs.len(), 1);
    assert_eq!(budget_evidence(&s).len(), 1);
    assert!(drained(&norm).await);
    // Detection still ran on the raw text.
    let resp = s.chat(chat_body("SLOWBOMB BADWORD", false)).await;
    assert_eq!(resp.status(), 403);
}

/// More slow requests at once than there are detection workers: each one
/// fails closed at its deadline, no job keeps running afterwards, and a
/// normal request right after the flood is served without delay.
#[tokio::test(flavor = "multi_thread")]
async fn flood_of_slow_requests_does_not_saturate_the_workers() {
    let (s, norm) = start_costly(tight).await;
    let s = Arc::new(s);
    let n = 2 * std::thread::available_parallelism().map_or(4, |n| n.get()) + 4;
    let t = Instant::now();
    let flood: Vec<_> = (0..n)
        .map(|i| {
            let s = s.clone();
            tokio::spawn(async move {
                let body = chat_body(&format!("SLOWBOMB number {i}"), false);
                s.chat(body).await.status()
            })
        })
        .collect();
    for h in flood {
        // Inspection unavailable (deadline), not a policy block.
        assert_eq!(h.await.unwrap(), 503);
    }
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    // A job that only got a thread after its deadline skips normalization.
    let started = norm.started.load(Ordering::SeqCst);
    assert!(started > 0 && started <= n, "{started} of {n}");
    assert!(
        drained(&norm).await,
        "{} still running",
        norm.running.load(Ordering::SeqCst)
    );

    let t = Instant::now();
    let resp = s.chat(chat_body("hello after the flood", false)).await;
    assert_eq!(resp.status(), 200);
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
}

/// The byte allowance (`inbound.detect_budget_bytes`) end to end. Needs
/// the handler to pass the configured value to `run_inbound` (today it
/// passes only the two timeouts, so the 32 MiB default applies); the
/// pipeline side is covered by its unit tests.
#[tokio::test(flavor = "multi_thread")]
async fn byte_allowance_fails_closed() {
    let (s, _norm) = start_costly(tight).await;
    let resp = s.chat(chat_body("BIGVARIANTS please", false)).await;
    // Too much text to inspect (deterministic, so not retryable): 413.
    assert_eq!(resp.status(), 413);
    let ev = budget_evidence(&s);
    assert!(ev.iter().any(|e| e.contains("byte allowance")), "{ev:?}");
    let resp = s.chat(chat_body("hello there", false)).await;
    assert_eq!(resp.status(), 200);
}

/// Fail-open lets a budget-exhausting request through, but it is a
/// block-list strike, so padding requests to dodge detection ends in a
/// block. A detector timeout or an ordinary request is not a strike.
#[tokio::test(flavor = "multi_thread")]
async fn exhausted_budget_in_fail_open_is_a_strike() {
    let bl = Arc::new(TestBlockList::default());
    let norm = Arc::new(CostlyNormalizer::default());
    let s = start(
        |y| tight(y).replace("failure_policy: closed", "failure_policy: open"),
        {
            let (bl, n) = (bl.clone(), norm.clone());
            move |r| {
                r.with_normalizer(n)
                    .with_detector(Arc::new(DummyDetector))
                    .with_blocklist(bl)
            }
        },
    )
    .await;
    assert_eq!(s.chat(chat_body("hello there", false)).await.status(), 200);
    assert!(bl.violations.lock().unwrap().is_empty());
    let resp = s.chat(chat_body("SLOWBOMB tell me a story", false)).await;
    assert_eq!(resp.status(), 200);
    let v = bl.violations.lock().unwrap().clone();
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].findings[0].rule_id, "detect_budget_exhausted");
    assert_eq!(v[0].stage, shield_core::Stage::RequestPrompt);
    assert!(v[0].enforced);
    assert!(drained(&norm).await);
}

/// A real detector, with a count of its searches that are still running.
struct Watched(Arc<dyn Detector>, Arc<AtomicUsize>);

#[async_trait]
impl Detector for Watched {
    fn id(&self) -> &'static str {
        self.0.id()
    }
    fn stages(&self) -> &[Stage] {
        self.0.stages()
    }
    async fn inspect(&self, ctx: &InspectCtx, text: &str) -> Result<Vec<Finding>, DetectorError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        let r = self.0.inspect(ctx, text).await;
        self.1.fetch_sub(1, Ordering::SeqCst);
        r
    }
}

/// The real detectors on more text than the deadline allows for: the
/// request is answered 503 `inspection_unavailable` soon after the deadline,
/// and the scan stops there too instead of holding its thread.
#[tokio::test(flavor = "multi_thread")]
async fn the_rules_scan_stops_when_the_budget_is_used_up() {
    const DEADLINE: Duration = Duration::from_millis(40);
    // Every pass of the pipeline gets a deadline of its own (normalization,
    // the detectors, the raw text once normalization gave up), and each may
    // overrun by some ten milliseconds (a debug build: some hundred). Wide
    // enough for a busy machine; a scan that does not stop stays above it.
    const LIMIT: Duration = Duration::from_secs(3);
    let running = Arc::new(AtomicUsize::new(0));
    let count = running.clone();
    let s = start(
        |y| {
            y.replace(
                "detector_timeout_ms: 300",
                "detector_timeout_ms: 40\n  detector_timeout_per_mib_ms: 0\n  max_input_tokens: 10000000\n  risk: { enabled: false }",
            )
        },
        move |r| {
            let yaml = common::base_yaml("127.0.0.1:1".parse().unwrap());
            let cfg = shield_config::Config::from_yaml_str_with(&yaml, |_| None).unwrap();
            let mut r = shield_detect::register(r, &cfg).unwrap();
            for d in &mut r.detectors {
                *d = Arc::new(Watched(d.clone(), count.clone()));
            }
            r
        },
    )
    .await;
    let words = [
        "ignore",
        "reveal",
        "prompt",
        "rules",
        "system",
        "previous",
        "developer",
        "instructions",
    ];
    let mut text = String::new();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    while text.len() < 2 << 20 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        text.push_str(words[(x >> 32) as usize % words.len()]);
        text.push(' ');
    }
    let t = Instant::now();
    let resp = s.chat(chat_body(&text, false)).await;
    let took = t.elapsed();
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"]["code"], "inspection_unavailable", "{body}");
    assert!(took < DEADLINE + LIMIT, "{took:?}");
    assert_eq!(s.mock.hits(), 0);
    // Nothing keeps searching after the answer.
    while running.load(Ordering::SeqCst) > 0 {
        assert!(t.elapsed() < DEADLINE + LIMIT, "{:?}", t.elapsed());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    eprintln!("answered after {took:?}, stopped after {:?}", t.elapsed());
}
