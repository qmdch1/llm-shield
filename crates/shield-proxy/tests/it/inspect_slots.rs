//! At most `inbound.inspect_concurrency` requests are inspected at the same
//! time: further ones wait for a slot (`inbound.inspect_queue_wait_ms`),
//! then get 503 `inspection_busy`. The slot is held by a detector that
//! waits for the test, never by a sleep.

use crate::common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{
    Cost, Detector, DetectorError, EventKind, Finding, InspectCtx, NormalizedText, Normalizer,
    PromptInspector, PromptMatch, Registry, Stage,
};
use shield_proxy::{AppState, LiveState};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

/// Waits for the test ([`Hold::release`]) on every text that contains
/// `HOLD`, and counts the inspections running at the same moment.
struct Hold {
    id: &'static str,
    cost: Cost,
    go: Semaphore,
    running: AtomicUsize,
    peak: AtomicUsize,
    /// Texts in the order their inspection started.
    started: Mutex<Vec<String>>,
}

impl Hold {
    fn new(cost: Cost) -> Arc<Self> {
        Self::with_id("test.hold", cost)
    }

    fn with_id(id: &'static str, cost: Cost) -> Arc<Self> {
        Arc::new(Self {
            id,
            cost,
            go: Semaphore::new(0),
            running: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            started: Mutex::default(),
        })
    }

    fn cheap() -> Arc<Self> {
        Self::new(Cost::Cheap)
    }

    /// Lets `n` held inspections finish.
    fn release(&self, n: usize) {
        self.go.add_permits(n);
    }

    fn running(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }

    fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }

    fn started(&self) -> Vec<String> {
        self.started.lock().unwrap().clone()
    }
}

#[async_trait]
impl Detector for Hold {
    fn id(&self) -> &'static str {
        self.id
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt]
    }
    fn cost(&self) -> Cost {
        self.cost
    }
    async fn inspect(&self, _ctx: &InspectCtx, text: &str) -> Result<Vec<Finding>, DetectorError> {
        if text.contains("HOLD") {
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            self.started.lock().unwrap().push(text.to_string());
            self.go.acquire().await.expect("open").forget();
            self.running.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(Vec::new())
    }
}

/// Detection deadlines that never fire here, `slots` slots, and a wait
/// limit of `wait_ms`.
fn slots(y: String, slots: usize, wait_ms: u64) -> String {
    patient(y).replace(
        "inbound:\n",
        &format!("inbound:\n  inspect_concurrency: {slots}\n  inspect_queue_wait_ms: {wait_ms}\n"),
    )
}

fn patient(y: String) -> String {
    y.replace("detector_timeout_ms: 300", "detector_timeout_ms: 120000")
        + "guard: { timeout: 120s }\n"
}

async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..6000 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting: {what}");
}

/// Sends a chat request in the background; its status.
fn send(s: &Shield, key: &str, text: &str) -> JoinHandle<u16> {
    let req = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .bearer_auth(key)
        .json(&chat_body(text, false));
    tokio::spawn(async move { req.send().await.unwrap().status().as_u16() })
}

async fn assert_busy(resp: reqwest::Response) {
    assert_eq!(resp.status(), 503);
    assert_eq!(resp.headers()["retry-after"], "1");
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"]["code"], "inspection_busy", "{v}");
    assert_eq!(v["error"]["type"], "server_error", "{v}");
}

/// By default one request per detection thread (CPUs, 2 to 64) is
/// inspected at the same time, however many arrive.
#[tokio::test(flavor = "multi_thread")]
async fn no_more_requests_than_detection_threads_are_inspected_at_once() {
    let threads = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .clamp(2, 64);
    let hold = Hold::cheap();
    let det = hold.clone();
    let s = start(patient, move |r| r.with_detector(det)).await;
    let sent: Vec<_> = (0..2 * threads)
        .map(|i| send(&s, CLIENT_KEY, &format!("HOLD {i}")))
        .collect();
    until("every slot in use", || hold.running() >= threads).await;
    // Time for a request too many to show up.
    tokio::time::sleep(Duration::from_millis(500)).await;
    hold.release(2 * threads);
    for h in sent {
        let status = h.await.unwrap();
        // On a loaded machine the wait limit may pass.
        assert!(status == 200 || status == 503, "{status}");
    }
    assert_eq!(hold.peak(), threads);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_more_requests_than_slots_are_inspected_at_once() {
    const SLOTS: usize = 3;
    const REQUESTS: usize = 12;
    let hold = Hold::cheap();
    let det = hold.clone();
    let s = start(|y| slots(y, SLOTS, 60_000), move |r| r.with_detector(det)).await;
    let sent: Vec<_> = (0..REQUESTS)
        .map(|i| send(&s, CLIENT_KEY, &format!("HOLD {i}")))
        .collect();
    until("the others wait", || {
        hold.running() == SLOTS && s.state.inspect_slots().waiting == REQUESTS - SLOTS
    })
    .await;
    hold.release(REQUESTS);
    for h in sent {
        assert_eq!(h.await.unwrap(), 200);
    }
    assert_eq!(hold.peak(), SLOTS);
    assert_eq!(s.mock.hits(), REQUESTS);
    let st = s.state.inspect_slots();
    assert_eq!((st.slots, st.in_use, st.waiting), (SLOTS, 0, 0));
    assert_eq!((st.busy, st.waits), (0, (REQUESTS - SLOTS) as u64));
    assert!(st.wait > Duration::ZERO);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_request_waits_for_the_slot_and_is_served() {
    let hold = Hold::cheap();
    let det = hold.clone();
    let s = start(|y| slots(y, 1, 60_000), move |r| r.with_detector(det)).await;
    let first = send(&s, CLIENT_KEY, "HOLD");
    until("the first holds the slot", || hold.running() == 1).await;
    let second = send(&s, CLIENT_KEY, "hello");
    until("the second waits", || s.state.inspect_slots().waiting == 1).await;
    assert_eq!(s.mock.hits(), 0);
    hold.release(1);
    assert_eq!(first.await.unwrap(), 200);
    assert_eq!(second.await.unwrap(), 200);
    assert!(s.sink.events().is_empty(), "{:?}", s.sink.events());
}

/// One API key holds the slot and has requests waiting: the next slot goes
/// to the other key.
#[tokio::test(flavor = "multi_thread")]
async fn another_client_goes_before_the_one_that_holds_the_slots() {
    let hold = Hold::cheap();
    let det = hold.clone();
    let s = start(|y| slots(y, 1, 60_000), move |r| r.with_detector(det)).await;
    let mut sent = vec![send(&s, CLIENT_KEY, "HOLD a0")];
    until("a0 holds the slot", || hold.running() == 1).await;
    for (i, (key, text)) in [
        (CLIENT_KEY, "HOLD a1"),
        (CLIENT_KEY, "HOLD a2"),
        ("limited-key-456", "HOLD b0"),
    ]
    .into_iter()
    .enumerate()
    {
        sent.push(send(&s, key, text));
        until("queued", || s.state.inspect_slots().waiting == i + 1).await;
    }
    hold.release(4);
    for h in sent {
        assert_eq!(h.await.unwrap(), 200);
    }
    assert_eq!(hold.started(), ["HOLD a0", "HOLD b0", "HOLD a1", "HOLD a2"]);
}

/// No slot within the wait limit: 503 `inspection_busy`, under
/// `failure_policy: open` too. Nothing reaches the upstream, no strike, no
/// detector failure, and one event for the refusals of one client.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_slot_in_time_the_request_is_refused_under_either_failure_policy() {
    for policy in ["closed", "open"] {
        for wait_ms in [0, 50] {
            let hold = Hold::cheap();
            let bl = Arc::new(TestBlockList::default());
            let s = start(
                |y| {
                    slots(y, 1, wait_ms).replace(
                        "failure_policy: closed",
                        &format!("failure_policy: {policy}"),
                    )
                },
                {
                    let (det, bl) = (hold.clone(), bl.clone());
                    move |r| {
                        r.with_detector(det)
                            .with_detector(Arc::new(DummyDetector))
                            .with_blocklist(bl)
                    }
                },
            )
            .await;
            let first = send(&s, CLIENT_KEY, "HOLD");
            until("the first holds the slot", || hold.running() == 1).await;
            for text in ["hello", "BADWORD", "hello again"] {
                assert_busy(s.chat(chat_body(text, false)).await).await;
            }
            assert_eq!(s.mock.hits(), 0, "{policy} {wait_ms}");
            let st = s.state.inspect_slots();
            assert_eq!((st.slots, st.in_use, st.waiting), (1, 1, 0));
            assert_eq!(st.busy, 3);
            assert_eq!(st.waits, if wait_ms == 0 { 0 } else { 3 });
            hold.release(1);
            assert_eq!(first.await.unwrap(), 200);
            // Free again: inspected as ever.
            assert_eq!(s.chat(chat_body("hello", false)).await.status(), 200);
            assert!(bl.violations.lock().unwrap().is_empty());
            let evs = s.sink.events();
            assert_eq!(evs.len(), 1, "{policy} {wait_ms}: {evs:?}");
            assert_eq!(evs[0].kind, EventKind::InboundBlocked);
            assert!(!evs[0].shadow);
            assert_eq!(evs[0].findings[0].rule_id, "inspection_busy");
        }
    }
}

/// Shadow mode and `inbound.action: alert` refuse nothing: the request is
/// forwarded and one `system.degraded` event says it was not inspected.
#[tokio::test(flavor = "multi_thread")]
async fn shadow_mode_forwards_and_says_so() {
    for shadow in [
        ("mode: enforce", "mode: shadow"),
        ("inbound:\n", "inbound:\n  action: alert\n"),
    ] {
        let hold = Hold::cheap();
        let det = hold.clone();
        let s = start(
            |y| slots(y, 1, 0).replace(shadow.0, shadow.1),
            move |r| r.with_detector(det).with_detector(Arc::new(DummyDetector)),
        )
        .await;
        let first = send(&s, CLIENT_KEY, "HOLD");
        until("the first holds the slot", || hold.running() == 1).await;
        for n in 1..=2 {
            let resp = s.chat(chat_body("BADWORD", false)).await;
            assert_eq!(resp.status(), 200, "{}", shadow.1);
            assert_eq!(s.mock.hits(), n);
        }
        let evs = s.sink.events();
        assert_eq!(evs.len(), 1, "{evs:?}");
        assert_eq!(evs[0].kind, EventKind::SystemDegraded);
        assert!(evs[0].shadow);
        assert_eq!(evs[0].findings[0].rule_id, "inspection_busy");
        assert_eq!(s.state.inspect_slots().busy, 2);
        hold.release(1);
        assert_eq!(first.await.unwrap(), 200);
    }
}

/// The guard model's pass waits for the network: it holds no slot, so a
/// second request is inspected meanwhile (with no wait allowed at all).
#[tokio::test(flavor = "multi_thread")]
async fn the_expensive_pass_holds_no_slot() {
    let hold = Hold::new(Cost::Expensive);
    let det = hold.clone();
    let s = start(
        |y| slots(y, 1, 0),
        move |r| r.with_detector(Arc::new(DummyDetector)).with_detector(det),
    )
    .await;
    let first = send(&s, CLIENT_KEY, "HOLD");
    until("the first waits for the guard", || hold.running() == 1).await;
    assert_eq!(s.state.inspect_slots().in_use, 0);
    assert_eq!(s.chat(chat_body("hello", false)).await.status(), 200);
    assert_eq!(s.chat(chat_body("BADWORD", false)).await.status(), 403);
    hold.release(1);
    assert_eq!(first.await.unwrap(), 200);
    assert_eq!(s.state.inspect_slots().busy, 0);
}

/// The in-process classifier computes on this host: its pass holds a slot
/// (a second request finds none, with no wait allowed), after the cheap
/// pass gave its own back.
#[tokio::test(flavor = "multi_thread")]
async fn the_classifier_pass_holds_a_slot() {
    let hold = Hold::with_id("classifier", Cost::Expensive);
    let det = hold.clone();
    let s = start(|y| slots(y, 1, 0), move |r| r.with_detector(det)).await;
    let first = send(&s, CLIENT_KEY, "HOLD");
    until("the first runs the classifier", || hold.running() == 1).await;
    assert_eq!(s.state.inspect_slots().in_use, 1);
    assert_busy(s.chat(chat_body("hello", false)).await).await;
    hold.release(1);
    assert_eq!(first.await.unwrap(), 200);
    assert_eq!(s.state.inspect_slots().in_use, 0);
}

/// Its deadline is `inbound.detectors.classifier.timeout` (here 1 s, the
/// guard's is 120 s): a classifier that misses it fails the request like any
/// detector (`failure_policy: closed` here).
#[tokio::test(flavor = "multi_thread")]
async fn the_classifier_pass_has_its_own_deadline() {
    let hold = Hold::with_id("classifier", Cost::Expensive);
    let det = hold.clone();
    let s = start(
        |y| {
            patient(y).replace(
                "inbound:\n",
                "inbound:\n  detectors:\n    classifier: { enabled: true, timeout: 1s }\n",
            )
        },
        move |r| r.with_detector(det),
    )
    .await;
    assert_eq!(s.state.classifier_timeout(), Some(Duration::from_secs(1)));
    let started = std::time::Instant::now();
    let resp = s.chat(chat_body("HOLD", false)).await;
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
    assert_ne!(resp.status(), 200);
    assert_eq!(s.mock.hits(), 0);
    let evs = s.sink.events();
    assert!(
        evs.iter().any(|e| e.kind == EventKind::SystemDegraded
            && e.findings.iter().any(|f| f.detector == "classifier")),
        "{evs:?}"
    );
    hold.release(1);
}

/// A client that goes away while it waits leaves no waiter behind, and the
/// slot goes to the next one.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_hangs_up_leaves_the_queue() {
    let hold = Hold::cheap();
    let det = hold.clone();
    let s = start(|y| slots(y, 1, 60_000), move |r| r.with_detector(det)).await;
    let first = send(&s, CLIENT_KEY, "HOLD first");
    until("the first holds the slot", || hold.running() == 1).await;
    let gone = send(&s, CLIENT_KEY, "HOLD gone");
    until("it waits", || s.state.inspect_slots().waiting == 1).await;
    gone.abort();
    until("it left", || s.state.inspect_slots().waiting == 0).await;
    let next = send(&s, CLIENT_KEY, "HOLD next");
    until("the next waits", || s.state.inspect_slots().waiting == 1).await;
    hold.release(2);
    assert_eq!(first.await.unwrap(), 200);
    assert_eq!(next.await.unwrap(), 200);
    assert_eq!(hold.started(), ["HOLD first", "HOLD next"]);
    assert_eq!(s.state.inspect_slots().in_use, 0);
}

/// The request gave up on its inspection (deadline), the job still runs:
/// its slot comes back only when the job ends.
#[tokio::test(flavor = "multi_thread")]
async fn an_abandoned_inspection_keeps_its_slot_until_it_ends() {
    /// Holds its thread without an await point: no deadline stops it.
    struct Stuck(Mutex<std::sync::mpsc::Receiver<()>>);
    #[async_trait]
    impl Detector for Stuck {
        fn id(&self) -> &'static str {
            "test.stuck"
        }
        fn stages(&self) -> &[Stage] {
            &[Stage::RequestPrompt]
        }
        async fn inspect(&self, _: &InspectCtx, t: &str) -> Result<Vec<Finding>, DetectorError> {
            if t.contains("STUCK") {
                let _ = self.0.lock().unwrap().recv();
            }
            Ok(Vec::new())
        }
    }
    let (go, rx) = std::sync::mpsc::channel();
    let s = start(
        |y| slots(y, 1, 0).replace("detector_timeout_ms: 120000", "detector_timeout_ms: 300"),
        move |r| r.with_detector(Arc::new(Stuck(Mutex::new(rx)))),
    )
    .await;
    let v: Value = s
        .chat(chat_body("STUCK", false))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(v["error"]["code"], "inspection_unavailable", "{v}");
    assert_eq!(s.state.inspect_slots().in_use, 1);
    assert_busy(s.chat(chat_body("hello", false)).await).await;
    go.send(()).unwrap();
    until("the job ended", || s.state.inspect_slots().in_use == 0).await;
    assert_eq!(s.chat(chat_body("hello", false)).await.status(), 200);
}

/// Normalization that fails (`PANIC`) or holds its thread until the test
/// lets it go (`STUCK`).
struct FaultyNormalizer(Mutex<std::sync::mpsc::Receiver<()>>);

impl Normalizer for FaultyNormalizer {
    fn normalize(&self, text: &str) -> NormalizedText {
        assert!(!text.contains("PANIC"), "normalizer bug");
        if text.contains("STUCK") {
            let _ = self.0.lock().unwrap().recv();
        }
        NormalizedText {
            primary: text.to_string(),
            variants: Vec::new(),
            findings: Vec::new(),
        }
    }
}

/// The raw-text pass after a failed normalization takes a slot too. It
/// finds the request's own slot free again when the normalizer ended, and
/// without a slot the request is refused, not forwarded half inspected.
#[tokio::test(flavor = "multi_thread")]
async fn the_raw_text_pass_takes_a_slot() {
    let (go, rx) = std::sync::mpsc::channel();
    let s = start(
        |y| {
            slots(y, 1, 0)
                .replace("detector_timeout_ms: 120000", "detector_timeout_ms: 300")
                .replace("failure_policy: closed", "failure_policy: open")
        },
        move |r| {
            r.with_normalizer(Arc::new(FaultyNormalizer(Mutex::new(rx))))
                .with_detector(Arc::new(DummyDetector))
        },
    )
    .await;
    for _ in 0..50 {
        let resp = s.chat(chat_body("PANIC", false)).await;
        assert_eq!(resp.status(), 200, "failure_policy: open");
    }
    let hits = s.mock.hits();
    assert_busy(s.chat(chat_body("STUCK", false)).await).await;
    assert_eq!(s.mock.hits(), hits);
    assert_eq!(s.state.inspect_slots().in_use, 1);
    go.send(()).unwrap();
    until("the job ended", || s.state.inspect_slots().in_use == 0).await;
}

/// [`Hold`] for the request-side DLP.
struct HoldDlp {
    go: Mutex<std::sync::mpsc::Receiver<()>>,
    running: Arc<AtomicUsize>,
}

impl PromptInspector for HoldDlp {
    fn id(&self) -> &'static str {
        "dlp.prompt"
    }
    fn scan(&self, text: &str) -> Vec<PromptMatch> {
        if text.contains("HOLD") {
            self.running.fetch_add(1, Ordering::SeqCst);
            let _ = self.go.lock().unwrap().recv();
        }
        Vec::new()
    }
}

/// The DLP scan of a large request takes a slot of its own; a small one is
/// scanned in place and needs none.
#[tokio::test(flavor = "multi_thread")]
async fn the_dlp_scan_of_a_large_request_takes_a_slot() {
    let large = "lorem ipsum ".repeat(4000);
    for (mode, refused) in [("enforce", true), ("shadow", false)] {
        let (go, rx) = std::sync::mpsc::channel();
        let running = Arc::new(AtomicUsize::new(0));
        let det = Arc::new(HoldDlp {
            go: Mutex::new(rx),
            running: running.clone(),
        });
        let s = start(
            |y| {
                slots(y, 1, 0)
                    .replace("mode: enforce", &format!("mode: {mode}"))
                    .replace("failure_policy: closed", "failure_policy: open")
                    // No detectors: the DLP scan is the only inspection.
                    .replace(
                        "inbound:\n",
                        "inbound:\n  action: off\n  dlp: { enabled: true, pii: { card: alert } }\n",
                    )
            },
            move |r| r.with_prompt_inspector(det),
        )
        .await;
        let first = send(&s, CLIENT_KEY, &format!("HOLD {large}"));
        until("the first holds the slot", || {
            running.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(s.state.inspect_slots().in_use, 1);
        assert_eq!(s.chat(chat_body("small", false)).await.status(), 200);
        let resp = s.chat(chat_body(&large, false)).await;
        if refused {
            assert_busy(resp).await;
            assert_eq!(s.mock.hits(), 1);
        } else {
            assert_eq!(resp.status(), 200);
            let evs = s.sink.events();
            assert_eq!(evs.len(), 1, "{evs:?}");
            assert_eq!(evs[0].kind, EventKind::SystemDegraded);
        }
        go.send(()).unwrap();
        assert_eq!(first.await.unwrap(), 200);
        assert_eq!(s.state.inspect_slots().in_use, 0);
    }
}

/// A reload changes the number of slots when it is installed (a waiting
/// request gets one at once), not while it is only prepared.
#[tokio::test(flavor = "multi_thread")]
async fn a_reload_changes_the_number_of_slots() {
    let (up, _mock) = start_mock().await;
    let yaml = |n| slots(base_yaml(up), n, 60_000);
    let load = |y: &str| Config::from_yaml_str_with(y, |_| None).expect("config");
    let hold = Hold::cheap();
    let live = LiveState::new(
        AppState::new(
            Arc::new(load(&yaml(1))),
            Registry::new().with_detector(hold.clone()),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let served = live.clone();
    tokio::spawn(async move {
        shield_proxy::serve_live(listener, served, None, std::future::pending()).await
    });
    let client = shield_proxy::tls::http_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let send = || {
        let body = json!({"model":"m","messages":[{"role":"user","content":"HOLD"}]});
        let req = client.post(&url).bearer_auth(CLIENT_KEY).json(&body);
        tokio::spawn(async move { req.send().await.unwrap().status().as_u16() })
    };
    let first = send();
    until("the first holds the slot", || hold.running() == 1).await;
    let second = send();
    until("the second waits", || {
        live.state().inspect_slots().waiting == 1
    })
    .await;

    let current = live.state();
    let plan = shield_config::reload::plan(current.config(), &load(&yaml(2))).unwrap();
    assert_eq!(plan.applied, ["inbound.inspect_concurrency"]);
    let registry = shield_proxy::reload::carry_registry(
        current.registry(),
        Registry::new().with_detector(hold.clone()),
    );
    let next = current
        .reconfigured(Arc::new(plan.effective), registry)
        .unwrap();
    assert!(current.shares_security_state_with(&next));
    let prepared = LiveState::prepare(next);
    assert_eq!(current.inspect_slots().slots, 1, "prepared only");
    live.install_prepared(prepared);
    assert_eq!(live.state().inspect_slots().slots, 2);
    until("both are inspected", || hold.running() == 2).await;
    hold.release(2);
    assert_eq!(first.await.unwrap(), 200);
    assert_eq!(second.await.unwrap(), 200);
}
