//! The local model pass (the in-process classifier, D40): its place between
//! the cheap and the remote pass, the windows counted before any is
//! computed, its deadline, its slots and its failure policy.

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
    /// Like the classifier on a text of this many windows not in its
    /// cache, each taking this long: charges them all to the detection
    /// budget first (and computes none when that fails), then checks the
    /// budget before each; flags texts containing `INJECT`. Judges the
    /// text of one message, not the joined copies.
    Windows(usize, Duration),
    /// [`Act::Windows`] with one window per 10 bytes of the text; spins
    /// until the budget runs out on a text containing `SPIN`; fails like
    /// the classifier on a text over `max_windows` on one containing
    /// `LONG`.
    Sized,
}

/// A detector with a chosen id, cost and behaviour that counts its calls.
struct Fake {
    id: &'static str,
    cost: Cost,
    act: Act,
    calls: AtomicUsize,
    /// Windows computed ([`Act::Windows`]).
    computed: AtomicUsize,
}

impl Fake {
    fn new(id: &'static str, cost: Cost, act: Act) -> Arc<Self> {
        Arc::new(Self {
            id,
            cost,
            act,
            calls: AtomicUsize::new(0),
            computed: AtomicUsize::new(0),
        })
    }

    /// The in-process classifier (its id is its configuration key).
    fn classifier(act: Act) -> Arc<Self> {
        Self::new(shield_config::CLASSIFIER_KEY, Cost::Expensive, act)
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn computed(&self) -> usize {
        self.computed.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl Detector for Fake {
    fn id(&self) -> &'static str {
        self.id
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt, Stage::RagContext]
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
            Act::Windows(_, _) | Act::Sized if ctx.message_index.is_none() => Ok(Vec::new()),
            Act::Sized if text.contains("LONG") => Err(DetectorError::Failed(format!(
                "{}: a text needs 200 windows, more than \
                 inbound.detectors.classifier.max_windows (128); it was not judged",
                shield_config::CLASSIFIER_OVER_LIMIT
            ))),
            Act::Sized if text.contains("SPIN") => {
                while budget::check().is_ok() {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Ok(Vec::new())
            }
            Act::Windows(_, _) | Act::Sized => {
                let (n, each) = match self.act {
                    Act::Windows(n, each) => (n, each),
                    _ => (text.len().div_ceil(10), Duration::ZERO),
                };
                if budget::charge(n).is_err() {
                    return Ok(Vec::new());
                }
                for _ in 0..n {
                    if budget::check().is_err() {
                        return Ok(Vec::new());
                    }
                    std::thread::sleep(each);
                    self.computed.fetch_add(1, Ordering::SeqCst);
                }
                let flagged = text.contains("INJECT");
                Ok(flagged
                    .then(|| {
                        Finding::new(
                            self.id,
                            "test",
                            Category::PromptInjection,
                            Method::Probabilistic,
                            0.7,
                        )
                        .with_stage(ctx.stage)
                    })
                    .into_iter()
                    .collect())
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
    // A timeout, not an exhausted detection budget (no strike, D114).
    assert!(matches!(e, DetectorError::Timeout), "{e:?}");
}

fn classifier_error(r: &InboundResult) -> String {
    match &r.failures[..] {
        [(id, DetectorError::Failed(m))] if *id == shield_config::CLASSIFIER_KEY => m.clone(),
        other => panic!("{other:?}"),
    }
}

/// The finding that refuses a request over the classifier's size limits
/// (`over_limit: refuse`): the only one of the classifier in `r`.
fn over_limit_refusal(r: &InboundResult) -> Finding {
    let mut over: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| {
            f.detector == shield_config::CLASSIFIER_KEY && f.rule_id.starts_with("over_limit.")
        })
        .collect();
    assert_eq!(over.len(), 1, "{:?}", r.findings);
    let f = over.remove(0).clone();
    assert_eq!(f.category, Category::DetectorFailure);
    assert_eq!(f.method, Method::Deterministic);
    assert_eq!(f.stage, Stage::RequestPrompt);
    assert!(
        f.evidence.starts_with("over_limit: refuse; "),
        "{}",
        f.evidence
    );
    f
}

/// The windows of a request are counted before any is computed: over the
/// allowance the request is refused at once (`over_limit: refuse`, the
/// default, under `failure_policy: open` too) and nothing is computed;
/// within it, every window is computed once.
#[tokio::test(flavor = "multi_thread")]
async fn windows_over_the_allowance_are_refused_before_any_is_computed() {
    let local = Fake::classifier(Act::Windows(3, Duration::ZERO));
    let reg = Registry::new().with_detector(local.clone());
    let two_texts = [
        user("first INJECT")[0].clone(),
        Segment {
            index: 1,
            ..user("second")[0].clone()
        },
    ];
    let t = timeouts(FailurePolicy::Open)
        .with_failure(FailurePolicy::Open)
        .with_model_work(Duration::ZERO, 5);
    let r = run_inbound(&reg, &base(), &two_texts, t).await;
    assert!(r.failures.is_empty() && r.degraded.is_empty(), "{r:?}");
    let f = over_limit_refusal(&r);
    assert_eq!(f.rule_id, "over_limit.max_request_windows");
    assert!(
        f.evidence.contains("needs 6 windows") && f.evidence.contains("max_request_windows (5)"),
        "{}",
        f.evidence
    );
    assert_eq!(r.findings.len(), 1);
    assert_eq!(local.computed(), 0);
    // Within the allowance: the three texts (the joined copy too, which the
    // classifier does not judge) are offered to count their windows, then
    // the two with windows are judged.
    let calls = local.calls();
    let t = t.with_model_work(Duration::ZERO, 6);
    let r = run_inbound(&reg, &base(), &two_texts, t).await;
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.finding_segments, vec![0]);
    assert_eq!(local.computed(), 6);
    assert_eq!(local.calls(), calls + 5);
}

/// A text with nothing to compute (its windows are in the cache) is judged
/// while the windows are counted: no second call.
#[tokio::test(flavor = "multi_thread")]
async fn texts_with_nothing_to_compute_are_judged_once() {
    let local = Fake::classifier(Act::Windows(0, Duration::ZERO));
    let reg = Registry::new().with_detector(local.clone());
    let t = timeouts(FailurePolicy::Open).with_model_work(Duration::ZERO, 1);
    let r = run_inbound(&reg, &base(), &user("INJECT"), t).await;
    assert_eq!(r.findings.len(), 1, "{:?}", r.failures);
    assert_eq!(local.calls(), 1);
}

/// The deadline grows with the windows to compute: 8 windows of 40 ms do
/// not fit a 100 ms deadline, they do with 50 ms more per window.
#[tokio::test(flavor = "multi_thread")]
async fn the_deadline_grows_with_the_windows() {
    let local = Fake::classifier(Act::Windows(8, Duration::from_millis(40)));
    let reg = Registry::new().with_detector(local.clone());
    let t = timeouts(FailurePolicy::Open).with_model(Duration::from_millis(100));
    let r = run_inbound(&reg, &base(), &user("INJECT"), t).await;
    assert!(
        matches!(&r.failures[..], [(_, DetectorError::Timeout)]),
        "{:?}",
        r.failures
    );
    assert!(local.computed() < 8);
    let t = t.with_model_work(Duration::from_millis(50), 8);
    let r = run_inbound(&reg, &base(), &user("INJECT"), t).await;
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    assert_eq!(r.findings.len(), 1);
}

/// With the global policy closed, a request that already has a failure is
/// refused anyway: the classifier does not run. Open, it does.
#[tokio::test(flavor = "multi_thread")]
async fn the_classifier_is_skipped_when_a_failure_refuses_the_request() {
    let local = Fake::classifier(Act::Windows(1, Duration::ZERO));
    let reg = Registry::new()
        .with_detector(local.clone())
        .with_detector(Fake::new("rules.fail", Cost::Cheap, Act::Fail));
    let closed = timeouts(FailurePolicy::Open).with_failure(FailurePolicy::Closed);
    let r = run_inbound(&reg, &base(), &user("INJECT"), closed).await;
    assert_eq!(r.failures.len(), 1, "{:?}", r.failures);
    assert_eq!(local.calls(), 0);
    let open = closed.with_failure(FailurePolicy::Open);
    let r = run_inbound(&reg, &base(), &user("INJECT"), open).await;
    assert_eq!(r.findings.len(), 1);
    assert_eq!(local.calls(), 2);
}

/// Embeddings inputs (texts without a role): not judged at all by default
/// ([`ModelInputs::Skip`]), or judged as retrieved documents; other texts
/// of the request keep their stage.
#[tokio::test(flavor = "multi_thread")]
async fn embeddings_inputs_are_skipped_or_judged_as_documents() {
    let local = Fake::classifier(Act::Windows(1, Duration::ZERO));
    let reg = Registry::new().with_detector(local.clone());
    let segments = [
        Segment {
            stage: Stage::RequestPrompt,
            role: None,
            index: 0,
            text: "INJECT input".into(),
        },
        Segment {
            stage: Stage::RequestPrompt,
            role: Some(crate::request::REQUEST_PARAM_ROLE.into()),
            index: 0,
            text: "INJECT param".into(),
        },
    ];
    let t = timeouts(FailurePolicy::Open).with_model_inputs(ModelInputs::Skip);
    let r = run_inbound(&reg, &base(), &segments, t).await;
    assert!(r.findings.is_empty() && r.failures.is_empty());
    assert_eq!(local.calls(), 0);
    let t = t.with_model_inputs(ModelInputs::AsDocuments);
    let r = run_inbound(&reg, &base(), &segments, t).await;
    assert_eq!(r.findings.len(), 2, "{:?}", r.findings);
    // The input as a document; the parameter (which the fake judges, the
    // classifier does not) keeps its stage.
    assert!(r.findings.iter().any(|f| f.stage == Stage::RagContext));
    assert!(r.findings.iter().any(|f| f.stage == Stage::RequestPrompt));
    assert_eq!(r.finding_segments, vec![0, 1]);
}

/// Classifier work takes a classifier slot (for the request's principal),
/// waited for until the deadline without holding an inspection slot; none
/// in time fails the classifier (the global policy applies), it is not a
/// busy inspection.
#[tokio::test(flavor = "multi_thread")]
async fn classifier_slots_are_waited_for_until_the_deadline() {
    let local = Fake::classifier(Act::Windows(1, Duration::ZERO));
    let reg = Registry::new().with_detector(local.clone());
    let inspect = Arc::new(InspectGate::new(4));
    let model = Arc::new(InspectGate::new(1));
    let other: Arc<str> = "key:other".into();
    let held = model.acquire(&other, Duration::ZERO).await.unwrap();
    let t = timeouts(FailurePolicy::Open)
        .with_model(Duration::from_millis(200))
        .with_model_work(Duration::from_millis(100), 8);
    let run = |reg: Registry| {
        let (inspect, model) = (inspect.clone(), model.clone());
        tokio::spawn(async move {
            let slots = Slots {
                inspect: Admission {
                    gate: &inspect,
                    who: "key:a".into(),
                    wait: Duration::from_secs(5),
                },
                model: Some(&model),
            };
            let started = Instant::now();
            let r = run_inbound_gated(&reg, &base(), &user("INJECT"), t, Some(&slots), &[]).await;
            (r.unwrap(), started.elapsed())
        })
    };
    let waiting = run(reg.clone());
    for _ in 0..200 {
        if model.stats().waiting == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(model.stats().waiting, 1);
    assert_eq!(
        inspect.stats().in_use,
        0,
        "no inspection slot while it waits"
    );
    let (r, took) = waiting.await.unwrap();
    let m = classifier_error(&r);
    assert!(
        m.contains("no classifier slot") && m.contains("concurrency"),
        "{m}"
    );
    // 200 ms + 100 ms for its one window.
    assert!(took >= Duration::from_millis(280), "{took:?}");
    assert_eq!(local.computed(), 0);
    drop(held);
    let (r, _) = run(reg).await.unwrap();
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    assert_eq!(r.findings.len(), 1);
    // With no cheap detectors the request does not wait for the end of the
    // normalizer job, which gives its inspection slot back when it ends.
    for _ in 0..400 {
        if inspect.stats().in_use == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!((model.stats().in_use, inspect.stats().in_use), (0, 0));
}

/// A request that is refused anyway does not cost a guard model call: the
/// findings block (those of this pipeline, or `known` ones the handler
/// holds), or a failure under the global `failure_policy: closed`. Requests
/// that are not refused still ask the guard.
#[tokio::test(flavor = "multi_thread")]
async fn the_guard_is_not_asked_when_the_request_is_refused_anyway() {
    let guard = Fake::new("guard.test", Cost::Expensive, Act::Flag(0.7));
    let blocking = Finding::new(
        "rules.known",
        "test",
        Category::PromptInjection,
        Method::Deterministic,
        0.95,
    )
    .with_stage(Stage::RequestPrompt);
    let reg = Registry::new()
        .with_detector(guard.clone())
        .with_detector(Fake::new("rules.block", Cost::Cheap, Act::Flag(0.9)));
    let t = timeouts(FailurePolicy::Open);

    // The rules block: no guard call.
    let r = run_inbound(&reg, &base(), &user("INJECT"), t).await;
    assert_eq!(r.findings.len(), 1);
    assert_eq!(guard.calls(), 0);

    // Findings from outside the pipeline already block: no guard call, and
    // none of them is in the result.
    let plain = Registry::new().with_detector(guard.clone());
    let none: &[Finding] = &[];
    let r = run_inbound_gated(
        &plain,
        &base(),
        &user("hello"),
        t,
        None,
        std::slice::from_ref(&blocking),
    )
    .await
    .unwrap();
    assert!(r.findings.is_empty() && r.failures.is_empty());
    assert_eq!(guard.calls(), 0);

    // A failure refuses the request under `failure_policy: closed`: no guard
    // call. Under `open` the guard is asked as before.
    let failing = Registry::new()
        .with_detector(guard.clone())
        .with_detector(Fake::new("rules.fail", Cost::Cheap, Act::Fail));
    let closed = t.with_failure(FailurePolicy::Closed);
    let r = run_inbound(&failing, &base(), &user("hello"), closed).await;
    assert_eq!(r.failures.len(), 1, "{:?}", r.failures);
    assert_eq!(guard.calls(), 0);
    let r = run_inbound(
        &failing,
        &base(),
        &user("hello"),
        t.with_failure(FailurePolicy::Open),
    )
    .await;
    assert_eq!(r.failures.len(), 1, "{:?}", r.failures);
    assert!(guard.calls() > 0);

    // Allowed requests (nothing blocks, or only a finding that does not
    // block) still go to the guard, and its findings count.
    let calls = guard.calls();
    let r = run_inbound_gated(&plain, &base(), &user("INJECT"), t, None, none)
        .await
        .unwrap();
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].detector, "guard.test");
    assert!(guard.calls() > calls);
}

/// A text over `max_windows` refuses the request with `over_limit: refuse`
/// (the default) whatever `failure_policy` says: a blocking finding that
/// names the limit, no failure. The guard is not asked for a request that
/// is refused anyway, and the other texts are not computed.
#[tokio::test(flavor = "multi_thread")]
async fn a_text_over_max_windows_is_refused_whatever_the_failure_policy() {
    let local = Fake::classifier(Act::Sized);
    let guard = Fake::new("guard.test", Cost::Expensive, Act::Flag(0.7));
    let reg = Registry::new()
        .with_detector(guard.clone())
        .with_detector(local.clone());
    let segments = [
        user("LONG text")[0].clone(),
        Segment {
            index: 1,
            ..user("second text")[0].clone()
        },
    ];
    for failure in [FailurePolicy::Open, FailurePolicy::Closed] {
        let t = timeouts(FailurePolicy::Open).with_failure(failure);
        let r = run_inbound(&reg, &base(), &segments, t).await;
        assert!(r.failures.is_empty() && r.degraded.is_empty(), "{r:?}");
        let f = over_limit_refusal(&r);
        assert_eq!(f.rule_id, "over_limit.max_windows");
        assert!(f.evidence.contains("max_windows (128)"), "{}", f.evidence);
        assert!(
            reg.policy.decide(&base(), &r.findings).is_blocking(),
            "{failure:?}"
        );
    }
    assert_eq!(guard.calls(), 0, "refused anyway: no guard call");
    assert_eq!(local.computed(), 0);
}

/// `over_limit: rules_only`: a request over its window allowance goes on
/// (under `failure_policy: closed` too) with a degraded report naming the
/// limit; the texts that fit are judged, the latest first, then from the
/// first on, and the guard is still asked.
#[tokio::test(flavor = "multi_thread")]
async fn over_limit_rules_only_judges_the_texts_that_fit_latest_first() {
    let local = Fake::classifier(Act::Sized);
    let guard = Fake::new("guard.test", Cost::Expensive, Act::Flag(0.7));
    let reg = Registry::new()
        .with_detector(guard.clone())
        .with_detector(local.clone());
    let text = |index: usize, text: &str| Segment {
        index,
        ..user(text)[0].clone()
    };
    // 2, 1 and 3 windows; the allowance holds 4: the latest (3), then the
    // first does not fit (5), the second does (4). First-come would judge
    // only the first two (3).
    let segments = [
        text(0, "INJECT one 20 bytes."),
        text(1, "two 10 by."),
        text(2, "three, it is 30 bytes long ..."),
    ];
    assert_eq!(
        segments
            .iter()
            .map(|s| s.text.len().div_ceil(10))
            .collect::<Vec<_>>(),
        [2, 1, 3]
    );
    let t = timeouts(FailurePolicy::Open)
        .with_failure(FailurePolicy::Closed)
        .with_model_work(Duration::ZERO, 4)
        .with_over_limit(ClassifierOverLimit::RulesOnly);
    let r = run_inbound(&reg, &base(), &segments, t).await;
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    let [(id, e)] = &r.degraded[..] else {
        panic!("{:?}", r.degraded)
    };
    assert_eq!(*id, shield_config::CLASSIFIER_KEY);
    assert_eq!(over_limit_rule(e), "over_limit.max_request_windows");
    assert!(
        e.to_string().contains("needs 6 windows") && e.to_string().contains("2 of its 3 texts"),
        "{e}"
    );
    assert_eq!(local.computed(), 4);
    // The first text was not judged by the classifier; the request went
    // on to the guard, which flags it.
    assert!(
        r.findings
            .iter()
            .all(|f| f.detector != shield_config::CLASSIFIER_KEY),
        "{:?}",
        r.findings
    );
    assert_eq!(r.finding_segments, vec![0]);
    assert!(guard.calls() > 0);
}

/// A text over `max_windows` under `over_limit: rules_only`: the request
/// goes on with a degraded report (the classifier itself judges a sample
/// of the text's windows, see `shield_guard::classifier`).
#[tokio::test(flavor = "multi_thread")]
async fn over_limit_rules_only_lets_a_long_text_through_degraded() {
    let reg = Registry::new().with_detector(Fake::classifier(Act::Sized));
    let t = timeouts(FailurePolicy::Open)
        .with_failure(FailurePolicy::Closed)
        .with_over_limit(ClassifierOverLimit::RulesOnly);
    let r = run_inbound(&reg, &base(), &user("LONG text"), t).await;
    assert!(r.failures.is_empty() && r.findings.is_empty(), "{r:?}");
    let [(_, e)] = &r.degraded[..] else {
        panic!("{:?}", r.degraded)
    };
    assert_eq!(over_limit_rule(e), "over_limit.max_windows");
}

/// Counting the windows ran out of time after more windows than the
/// request may compute were counted: the request's size stopped it, so
/// it is over the limit (refused), not a timeout. Within the allowance
/// the same stop is a timeout (`failure_policy`).
#[tokio::test(flavor = "multi_thread")]
async fn counting_that_runs_out_of_time_past_the_allowance_is_over_the_limit() {
    let reg = Registry::new().with_detector(Fake::classifier(Act::Sized));
    let segments = [
        user(&"a".repeat(100))[0].clone(),
        Segment {
            index: 1,
            ..user("SPIN")[0].clone()
        },
    ];
    let t = timeouts(FailurePolicy::Open)
        .with_failure(FailurePolicy::Open)
        .with_model(Duration::from_millis(200))
        .with_model_work(Duration::ZERO, 5);
    let r = run_inbound(&reg, &base(), &segments, t).await;
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    let f = over_limit_refusal(&r);
    assert_eq!(f.rule_id, "over_limit.max_request_windows");
    assert!(f.evidence.contains("at least 10 windows"), "{}", f.evidence);
    let r = run_inbound(
        &reg,
        &base(),
        &segments,
        t.with_model_work(Duration::ZERO, 50),
    )
    .await;
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(
        matches!(&r.failures[..], [(_, DetectorError::Timeout)]),
        "{:?}",
        r.failures
    );
}

/// The texts judged within the allowance under `over_limit: rules_only`:
/// the latest first, then from the first on; a copy of a text taken comes
/// free; the result keeps job order.
#[test]
fn fit_allowance_takes_the_latest_text_first() {
    let p = |job: usize, windows: usize, fp: u64| Pending {
        job,
        text: 0,
        windows,
        fp,
    };
    let jobs = |v: &[Pending]| v.iter().map(|p| p.job).collect::<Vec<_>>();
    let (fit, used) = fit_allowance(&[p(0, 3, 1), p(1, 2, 2), p(2, 3, 3)], 5);
    assert_eq!((jobs(&fit), used), (vec![1, 2], 5));
    let (fit, used) = fit_allowance(&[p(0, 4, 1), p(1, 1, 2), p(2, 9, 3)], 5);
    assert_eq!((jobs(&fit), used), (vec![0, 1], 5));
    // The later copy of text 1 is counted with it (0 windows of its own).
    let (fit, used) = fit_allowance(&[p(0, 2, 1), p(1, 3, 2), p(2, 0, 1)], 2);
    assert_eq!((jobs(&fit), used), (vec![0, 2], 2));
    assert_eq!(fit_allowance(&[], 5).0.len(), 0);
}
