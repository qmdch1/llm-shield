//! The local model pass (the in-process classifier, D40): its place between
//! the cheap and the remote pass, its deadline and its failure policy.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shield_config::FailurePolicy;
use shield_core::{Category, Cost, Detector, DetectorError, Finding, InspectCtx, Method, Registry};

use super::*;

fn base() -> InspectCtx {
    InspectCtx::new(
        uuid::Uuid::nil(),
        shield_core::Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::RequestPrompt,
        "/v1/chat/completions",
    )
}

fn user(text: &str) -> [Segment; 1] {
    [Segment {
        stage: Stage::RequestPrompt,
        role: Some("user".into()),
        index: 0,
        text: text.into(),
    }]
}

/// What a fake detector does with a text.
#[derive(Clone, Copy)]
enum Act {
    /// A finding of this score on texts containing `INJECT`.
    Flag(f32),
    Fail,
    /// Spins until the detection budget runs out, like the classifier
    /// between its windows.
    Spin,
}

/// A detector with a chosen id, cost and behaviour that counts its calls.
struct Fake {
    id: &'static str,
    cost: Cost,
    act: Act,
    calls: AtomicUsize,
}

impl Fake {
    fn new(id: &'static str, cost: Cost, act: Act) -> Arc<Self> {
        Arc::new(Self {
            id,
            cost,
            act,
            calls: AtomicUsize::new(0),
        })
    }

    /// The in-process classifier (its id is its configuration key).
    fn classifier(act: Act) -> Arc<Self> {
        Self::new(shield_config::CLASSIFIER_KEY, Cost::Expensive, act)
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl Detector for Fake {
    fn id(&self) -> &'static str {
        self.id
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt]
    }
    fn cost(&self) -> Cost {
        self.cost
    }
    async fn inspect(&self, ctx: &InspectCtx, text: &str) -> Result<Vec<Finding>, DetectorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.act {
            Act::Flag(score) if text.contains("INJECT") => Ok(vec![Finding::new(
                self.id,
                "test",
                Category::PromptInjection,
                Method::Probabilistic,
                score,
            )
            .with_stage(ctx.stage)]),
            Act::Flag(_) => Ok(Vec::new()),
            Act::Fail => Err(DetectorError::Failed("model failed".into())),
            Act::Spin => {
                while budget::check().is_ok() {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Ok(Vec::new())
            }
        }
    }
}

fn timeouts(guard_policy: FailurePolicy) -> PassTimeouts {
    PassTimeouts::from((
        Duration::from_millis(500),
        Duration::from_secs(10),
        1 << 20,
        guard_policy,
    ))
    .with_model(Duration::from_secs(10))
}

#[test]
fn only_the_classifier_is_a_local_model() {
    let local = Fake::classifier(Act::Fail);
    assert_eq!(pass_of(local.as_ref()), Pass::Local);
    let guard = Fake::new("guard.test", Cost::Expensive, Act::Fail);
    assert_eq!(pass_of(guard.as_ref()), Pass::Remote);
    // A cheap detector of that name is not moved out of the cheap pass.
    let cheap = Fake::new(shield_config::CLASSIFIER_KEY, Cost::Cheap, Act::Fail);
    assert_eq!(pass_of(cheap.as_ref()), Pass::Cheap);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_classifier_runs_after_the_cheap_pass_and_before_the_guard() {
    let rules = Fake::new("rules.test", Cost::Cheap, Act::Flag(0.9));
    let local = Fake::classifier(Act::Flag(0.7));
    let guard = Fake::new("guard.test", Cost::Expensive, Act::Flag(0.7));
    let reg = Registry::new()
        .with_detector(guard.clone())
        .with_detector(local.clone())
        .with_detector(rules.clone());
    let t = timeouts(FailurePolicy::Open);

    // Clean text: every pass runs.
    let r = run_inbound(&reg, &base(), &user("hello"), t).await;
    assert!(r.findings.is_empty() && r.failures.is_empty());
    assert_eq!((rules.calls(), local.calls(), guard.calls()), (1, 1, 1));

    // The cheap pass already blocks: neither model runs.
    let rules_only = Registry::new()
        .with_detector(local.clone())
        .with_detector(Fake::new("rules.block", Cost::Cheap, Act::Flag(0.9)));
    let r = run_inbound(&rules_only, &base(), &user("INJECT"), t).await;
    assert_eq!(r.findings.len(), 1);
    assert_eq!(local.calls(), 1);

    // The classifier blocks: the guard is not asked.
    let models = Registry::new()
        .with_detector(guard.clone())
        .with_detector(local.clone());
    let r = run_inbound(&models, &base(), &user("INJECT"), t).await;
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].detector, shield_config::CLASSIFIER_KEY);
    assert_eq!(r.findings[0].stage, Stage::RequestPrompt);
    assert_eq!((local.calls(), guard.calls()), (2, 1));
}

/// A classifier failure fails the request like any local detector (the
/// global `failure_policy`, applied by the handler), not like the guard
/// (`guard.failure_policy`, here open).
#[tokio::test(flavor = "multi_thread")]
async fn classifier_failures_follow_the_global_policy() {
    let reg = Registry::new().with_detector(Fake::classifier(Act::Fail));
    let r = run_inbound(&reg, &base(), &user("hello"), timeouts(FailurePolicy::Open)).await;
    assert!(r.degraded.is_empty(), "{:?}", r.degraded);
    assert!(
        matches!(&r.failures[..], [(id, DetectorError::Failed(m))] if *id == shield_config::CLASSIFIER_KEY && m == "model failed"),
        "{:?}",
        r.failures
    );
}

/// The classifier pass has its own deadline: the detection budget stops a
/// classifier between windows and the request reports the failure without
/// waiting for the guard's longer timeout.
#[tokio::test(flavor = "multi_thread")]
async fn the_classifier_pass_stops_at_its_deadline() {
    let reg = Registry::new().with_detector(Fake::classifier(Act::Spin));
    let t = timeouts(FailurePolicy::Open).with_model(Duration::from_millis(100));
    let started = Instant::now();
    let r = run_inbound(&reg, &base(), &user("hello"), t).await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(r.failures.len(), 1, "{:?}", r.failures);
    let (id, e) = &r.failures[0];
    assert_eq!(*id, shield_config::CLASSIFIER_KEY);
    assert!(
        budget::is_exhausted_error(e) || matches!(e, DetectorError::Timeout),
        "{e:?}"
    );
}
