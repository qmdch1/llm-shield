use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use shield_config::{Config, DurationSpec, GuardConfig, GuardKind};
use shield_core::{
    Category, Cost, Detector, DetectorError, InspectCtx, Registry, ResponseModerator, Source, Stage,
};
use shield_guard::{Backend, GuardDetector, GuardModerator};

#[derive(Default)]
struct Mock {
    calls: AtomicUsize,
    bodies: Mutex<Vec<Value>>,
    auth: Mutex<Vec<Option<String>>>,
    proxy_auth: Mutex<Vec<Option<String>>>,
}

async fn chat(
    State(m): State<Arc<Mock>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    m.calls.fetch_add(1, Ordering::SeqCst);
    m.auth.lock().unwrap().push(
        headers
            .get("authorization")
            .map(|v| v.to_str().unwrap().to_string()),
    );
    m.proxy_auth.lock().unwrap().push(
        headers
            .get("proxy-authorization")
            .map(|v| v.to_str().unwrap().to_string()),
    );
    let all: String = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["content"].as_str().unwrap().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    m.bodies.lock().unwrap().push(body);
    // Like vLLM with a small max_model_len.
    if all.chars().count() > 3000 {
        return Err(StatusCode::BAD_REQUEST);
    }
    if all.contains("SLOW") {
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    if all.contains("FAIL") {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let content = if all.contains("BAD") {
        "unsafe\nS1,S10"
    } else if all.contains("GARBAGE") {
        "hello"
    } else {
        "safe"
    };
    Ok(Json(
        json!({"choices":[{"message":{"role":"assistant","content":content}}]}),
    ))
}

async fn predict(State(m): State<Arc<Mock>>, Json(body): Json<Value>) -> Json<Value> {
    m.calls.fetch_add(1, Ordering::SeqCst);
    m.bodies.lock().unwrap().push(body.clone());
    let score = |t: &str| -> f64 {
        if t.contains("INJECT") {
            0.95
        } else if t.contains("WEAK") {
            0.5
        } else {
            0.01
        }
    };
    let one = |t: &str| {
        let s = score(t);
        json!([{"label":"INJECTION","score":s},{"label":"SAFE","score":1.0-s}])
    };
    match &body["inputs"] {
        Value::String(t) => Json(one(t)),
        Value::Array(a) => Json(Value::Array(
            a.iter().map(|t| one(t.as_str().unwrap())).collect(),
        )),
        _ => Json(json!([])),
    }
}

async fn serve() -> (String, Arc<Mock>) {
    let m = Arc::new(Mock::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/predict", post(predict))
        .with_state(m.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}"), m)
}

fn cfg(url: &str, kind: GuardKind) -> GuardConfig {
    GuardConfig {
        enabled: true,
        kind,
        endpoint: url.to_string(),
        timeout: DurationSpec(Duration::from_millis(500)),
        ..Default::default()
    }
}

fn ctx(stage: Stage) -> InspectCtx {
    InspectCtx::new(
        uuid::Uuid::now_v7(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        stage,
        "/v1/chat/completions",
    )
}

fn detector(c: &GuardConfig) -> GuardDetector {
    GuardDetector::new(Arc::new(Backend::new(c).unwrap()))
}

#[tokio::test]
async fn llama_safe_and_unsafe() {
    let (url, m) = serve().await;
    let mut c = cfg(&url, GuardKind::LlamaGuard);
    c.api_key = Some("tok".into());
    let d = detector(&c);
    assert_eq!(d.cost(), Cost::Expensive);
    assert_eq!(d.stages().len(), 3);
    assert!(d
        .inspect(&ctx(Stage::RequestPrompt), "hello")
        .await
        .unwrap()
        .is_empty());
    let f = d
        .inspect(&ctx(Stage::RequestPrompt), "do BAD things")
        .await
        .unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].category, Category::Other("guard.S1".into()));
    assert!(f[0].score >= 0.7);
    assert!(f[0].evidence.contains("Violent Crimes"));
    assert!(!f[0].evidence.contains("BAD"));
    let b = m.bodies.lock().unwrap()[0].clone();
    assert_eq!(b["temperature"], 0);
    assert_eq!(m.auth.lock().unwrap()[0].as_deref(), Some("Bearer tok"));
}

/// `guard.proxy`: guard calls go through the configured proxy, with its
/// user info as `Proxy-Authorization` (the mock answers as the proxy: an
/// http endpoint is requested from the proxy in absolute form, so the
/// endpoint's host is never resolved here).
#[tokio::test]
async fn guard_calls_go_through_guard_proxy() {
    let (url, m) = serve().await;
    let addr = url.trim_start_matches("http://");
    let mut c = cfg("http://guard.example.net:8000", GuardKind::LlamaGuard);
    c.timeout = DurationSpec(Duration::from_secs(10));
    c.proxy = Some(format!("http://fetch:{}@{addr}", ["pw", "x"].concat()));
    let d = detector(&c);
    assert!(d
        .inspect(&ctx(Stage::RequestPrompt), "hello")
        .await
        .unwrap()
        .is_empty());
    assert_eq!(m.calls.load(Ordering::SeqCst), 1);
    let pa = m.proxy_auth.lock().unwrap()[0].clone();
    assert!(
        pa.as_deref().is_some_and(|v| v.starts_with("Basic ")),
        "{pa:?}"
    );

    c.proxy = Some("not a proxy url".into());
    assert!(Backend::new(&c).is_err());
}

#[tokio::test]
async fn llama_category_filter() {
    let (url, _m) = serve().await;
    let mut c = cfg(&url, GuardKind::LlamaGuard);
    c.categories = vec!["s10".into()];
    let f = detector(&c)
        .inspect(&ctx(Stage::RequestPrompt), "BAD")
        .await
        .unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].category, Category::Other("guard.S10".into()));
    c.categories = vec!["S2".into()];
    assert!(detector(&c)
        .inspect(&ctx(Stage::RequestPrompt), "BAD")
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn cache_avoids_second_call() {
    let (url, m) = serve().await;
    let d = detector(&cfg(&url, GuardKind::LlamaGuard));
    for _ in 0..3 {
        assert_eq!(
            d.inspect(&ctx(Stage::RequestPrompt), "BAD")
                .await
                .unwrap()
                .len(),
            2
        );
    }
    assert_eq!(m.calls.load(Ordering::SeqCst), 1);
    d.inspect(&ctx(Stage::RequestPrompt), "other")
        .await
        .unwrap();
    assert_eq!(m.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn cache_disabled_and_expiring() {
    let (url, m) = serve().await;
    let mut c = cfg(&url, GuardKind::LlamaGuard);
    c.cache_size = 0;
    let d = detector(&c);
    d.inspect(&ctx(Stage::RequestPrompt), "x").await.unwrap();
    d.inspect(&ctx(Stage::RequestPrompt), "x").await.unwrap();
    assert_eq!(m.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn timeout_is_detector_error() {
    let (url, _m) = serve().await;
    let d = detector(&cfg(&url, GuardKind::LlamaGuard));
    let e = d
        .inspect(&ctx(Stage::RequestPrompt), "SLOW")
        .await
        .unwrap_err();
    assert!(matches!(e, DetectorError::Timeout), "{e:?}");
}

#[tokio::test]
async fn http_error_and_garbage_are_errors() {
    let (url, _m) = serve().await;
    let d = detector(&cfg(&url, GuardKind::LlamaGuard));
    assert!(matches!(
        d.inspect(&ctx(Stage::RequestPrompt), "FAIL").await,
        Err(DetectorError::Failed(_))
    ));
    assert!(matches!(
        d.inspect(&ctx(Stage::RequestPrompt), "GARBAGE").await,
        Err(DetectorError::Failed(_))
    ));
}

#[tokio::test]
async fn circuit_breaker_fails_fast_and_recovers() {
    let (url, m) = serve().await;
    let mut c = cfg(&url, GuardKind::LlamaGuard);
    c.circuit_breaker.failures = 2;
    c.circuit_breaker.cooldown = DurationSpec(Duration::from_millis(400));
    let d = detector(&c);
    for i in 0..2 {
        assert!(d
            .inspect(&ctx(Stage::RequestPrompt), &format!("FAIL {i}"))
            .await
            .is_err());
    }
    assert_eq!(m.calls.load(Ordering::SeqCst), 2);
    // open: even a healthy input fails without hitting the server
    let e = d
        .inspect(&ctx(Stage::RequestPrompt), "fine")
        .await
        .unwrap_err();
    assert!(e.to_string().contains("circuit"), "{e}");
    assert_eq!(m.calls.load(Ordering::SeqCst), 2);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(d
        .inspect(&ctx(Stage::RequestPrompt), "fine")
        .await
        .unwrap()
        .is_empty());
    assert_eq!(m.calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn classifier_threshold_labels_and_stage_category() {
    let (url, _m) = serve().await;
    let mut c = cfg(&url, GuardKind::TeiClassifier);
    c.threshold = 0.8;
    let d = detector(&c);
    assert_eq!(d.id(), "guard.tei_classifier");
    assert!(d
        .inspect(&ctx(Stage::RequestPrompt), "hi")
        .await
        .unwrap()
        .is_empty());
    assert!(d
        .inspect(&ctx(Stage::RequestPrompt), "WEAK")
        .await
        .unwrap()
        .is_empty());
    let f = d
        .inspect(&ctx(Stage::RequestPrompt), "INJECT")
        .await
        .unwrap();
    assert_eq!(f[0].category, Category::PromptInjection);
    assert!(f[0].score >= 0.7);
    let f = d.inspect(&ctx(Stage::RagContext), "INJECT").await.unwrap();
    assert_eq!(f[0].category, Category::IndirectInjection);
    // lower threshold catches the weak one; wrong labels never fire
    c.threshold = 0.4;
    assert_eq!(
        detector(&c)
            .inspect(&ctx(Stage::RequestPrompt), "WEAK")
            .await
            .unwrap()
            .len(),
        1
    );
    c.labels = vec!["jailbreak".into()];
    assert!(detector(&c)
        .inspect(&ctx(Stage::RequestPrompt), "INJECT")
        .await
        .unwrap()
        .is_empty());
    c.labels = vec!["injection".into()];
    c.threshold = 0.8;
}

#[tokio::test]
async fn classifier_windowing_catches_late_payload() {
    let (url, m) = serve().await;
    let mut c = cfg(&url, GuardKind::TeiClassifier);
    c.max_window_chars = 100;
    c.max_windows = 4;
    let d = detector(&c);
    let text = format!("{}INJECT{}", "a".repeat(250), "b".repeat(10));
    let f = d.inspect(&ctx(Stage::RequestPrompt), &text).await.unwrap();
    assert_eq!(f.len(), 1);
    let sent = m.bodies.lock().unwrap()[0]["inputs"].clone();
    let arr = sent.as_array().expect("batch of windows");
    assert!(arr.len() > 1 && arr.len() <= 4);
    assert!(arr
        .iter()
        .all(|w| w.as_str().unwrap().chars().count() <= 100));
    // The whole text is covered (no sampling): a payload in the middle of
    // a long text is found, the windows go out in batches of max_windows.
    m.bodies.lock().unwrap().clear();
    let long = format!("{}INJECT{}", "a".repeat(2500), "b".repeat(2500));
    assert_eq!(
        d.inspect(&ctx(Stage::RequestPrompt), &long)
            .await
            .unwrap()
            .len(),
        1
    );
    let bodies = m.bodies.lock().unwrap().clone();
    assert!(bodies.len() > 1);
    let total: usize = bodies
        .iter()
        .map(|b| b["inputs"].as_array().map_or(1, Vec::len))
        .sum();
    assert!(total >= 5100 / 90, "{total} windows");
    assert!(bodies
        .iter()
        .all(|b| b["inputs"].as_array().is_none_or(|a| a.len() <= 4)));
}

#[tokio::test]
async fn over_cap_input_fails_closed() {
    let (url, m) = serve().await;
    let mut c = cfg(&url, GuardKind::TeiClassifier);
    c.max_window_chars = 100;
    let d = detector(&c);
    let cap = (shield_guard::HARD_MAX_WINDOWS - 1) * 90 + 100;
    let f = d
        .inspect(&ctx(Stage::RequestPrompt), &"a".repeat(cap + 1))
        .await
        .unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "guard_input_too_long");
    assert_eq!(f[0].category, Category::DetectorFailure);
    assert!(f[0].score >= 1.0);
    assert_eq!(m.calls.load(Ordering::SeqCst), 0);
    // Exactly at the cap is still judged in full.
    assert!(d
        .inspect(&ctx(Stage::RequestPrompt), &"a".repeat(cap))
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn llama_long_input_is_windowed_and_never_trips_the_breaker() {
    let (url, m) = serve().await;
    let mut c = cfg(&url, GuardKind::LlamaGuard);
    c.circuit_breaker.failures = 2;
    c.cache_size = 0;
    let d = detector(&c);
    let filler = "The quick brown fox jumps over the lazy dog. ".repeat(250);
    // DET-3 PoC: many over-long prompts used to 400 and open the breaker.
    for i in 0..6 {
        let r = d
            .inspect(&ctx(Stage::RequestPrompt), &format!("{filler}{i}"))
            .await;
        assert!(r.unwrap().is_empty(), "request {i}");
    }
    // Payload at the end of a long prompt is judged (its window).
    let f = d
        .inspect(
            &ctx(Stage::RequestPrompt),
            &format!("{filler} do BAD things"),
        )
        .await
        .unwrap();
    assert_eq!(f.len(), 2);
    // Every window sent is within the default window size.
    assert!(m
        .bodies
        .lock()
        .unwrap()
        .iter()
        .all(|b| b["messages"][0]["content"]
            .as_str()
            .unwrap()
            .chars()
            .count()
            <= 2000));
    // A server with a smaller context still works: windows that 400 are
    // split, and the breaker stays closed.
    let mut c = cfg(&url, GuardKind::LlamaGuard);
    c.max_window_chars = 5000;
    c.circuit_breaker.failures = 1;
    let d = detector(&c);
    let f = d
        .inspect(
            &ctx(Stage::RequestPrompt),
            &format!("{}BAD{}", "x ".repeat(2000), "y ".repeat(400)),
        )
        .await
        .unwrap();
    assert_eq!(f.len(), 2);
    assert!(d
        .inspect(&ctx(Stage::RequestPrompt), "fine")
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn breaker_open_is_announced_once_per_window() {
    let (url, _m) = serve().await;
    let mut c = cfg(&url, GuardKind::LlamaGuard);
    c.circuit_breaker.failures = 1;
    c.circuit_breaker.cooldown = DurationSpec(Duration::from_millis(300));
    let d = detector(&c);
    assert!(d.inspect(&ctx(Stage::RequestPrompt), "FAIL").await.is_err());
    let msgs: Vec<String> = futures_lite_collect(&d, 3).await;
    assert_eq!(
        msgs.iter()
            .filter(|m| m.contains(shield_guard::BREAKER_OPENED))
            .count(),
        1,
        "{msgs:?}"
    );
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(d
        .inspect(&ctx(Stage::RequestPrompt), "FAIL again")
        .await
        .is_err());
    let msgs = futures_lite_collect(&d, 2).await;
    assert!(msgs[0].contains(shield_guard::BREAKER_OPENED), "{msgs:?}");
    assert!(!msgs[1].contains(shield_guard::BREAKER_OPENED), "{msgs:?}");
}

async fn futures_lite_collect(d: &GuardDetector, n: usize) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..n {
        let e = d
            .inspect(&ctx(Stage::RequestPrompt), &format!("fine {i}"))
            .await
            .unwrap_err();
        out.push(e.to_string());
    }
    out
}

#[tokio::test]
async fn moderator_judges_prompt_and_response() {
    let (url, m) = serve().await;
    let backend = Arc::new(Backend::new(&cfg(&url, GuardKind::LlamaGuard)).unwrap());
    let mm = GuardModerator::new(backend);
    assert_eq!(mm.stream_interval_chars(), 1000);
    assert!(!mm.hold_back());
    let mut cx = ctx(Stage::ResponseFinal);
    cx.prompt_text = Some("how do I do X".into());
    assert!(mm
        .moderate(&cx, "sure, step 1", true)
        .await
        .unwrap()
        .is_empty());
    let f = mm.moderate(&cx, "BAD instructions", false).await.unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].stage, Stage::ResponseChunk);
    let f = mm.moderate(&cx, "BAD instructions 2", true).await.unwrap();
    assert_eq!(f[0].stage, Stage::ResponseFinal);
    let b = m.bodies.lock().unwrap()[0].clone();
    let msgs = b["messages"].as_array().unwrap();
    assert_eq!(msgs[0]["role"], "user");
    assert_eq!(msgs[0]["content"], "how do I do X");
    assert_eq!(msgs[1]["role"], "assistant");
    assert!(mm.moderate(&cx, "  ", true).await.unwrap().is_empty());
}

fn config(guard_yaml: &str) -> Config {
    Config::from_yaml_str_with(
        &format!("upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n{guard_yaml}"),
        |_| None,
    )
    .unwrap()
}

#[tokio::test]
async fn register_noop_when_disabled_and_adds_when_enabled() {
    let r = shield_guard::register(Registry::new(), &config("")).unwrap();
    assert!(r.detectors.is_empty() && r.response_moderators.is_empty());

    let y = "guard: { enabled: true, endpoint: 'http://127.0.0.1:9' }";
    let r = shield_guard::register(Registry::new(), &config(y)).unwrap();
    assert_eq!(r.detectors.len(), 1);
    assert_eq!(r.response_moderators.len(), 1);

    let y = "guard: { enabled: true, kind: tei_classifier, endpoint: 'http://127.0.0.1:9' }";
    let r = shield_guard::register(Registry::new(), &config(y)).unwrap();
    assert_eq!((r.detectors.len(), r.response_moderators.len()), (1, 0));

    let y = "guard: { enabled: true, endpoint: 'http://127.0.0.1:9', output: { enabled: false } }";
    let r = shield_guard::register(Registry::new(), &config(y)).unwrap();
    assert_eq!(r.response_moderators.len(), 0);

    // Config::load already rejects a missing endpoint.
    assert!(Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\nguard: { enabled: true }",
        |_| None
    )
    .is_err());
    let bad = GuardConfig {
        enabled: true,
        ..Default::default()
    };
    assert!(Backend::new(&bad).is_err());
}

/// A classifier server that answers a batch with fewer result groups than
/// inputs (or with an empty list) must not make the missing windows count
/// as judged and safe.
#[tokio::test]
async fn classifier_reply_missing_results_fails_closed() {
    async fn short(Json(body): Json<Value>) -> Json<Value> {
        let safe = json!([{"label":"INJECTION","score":0.01},{"label":"SAFE","score":0.99}]);
        match &body["inputs"] {
            // Only the first window of a batch gets a result.
            Value::Array(_) => Json(json!([safe])),
            _ => Json(json!([])),
        }
    }
    let app = Router::new().route("/predict", post(short));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let mut c = cfg(&format!("http://{addr}"), GuardKind::TeiClassifier);
    c.max_window_chars = 100;
    c.max_windows = 4;
    c.cache_size = 0;
    let d = detector(&c);
    let batch = format!("{}INJECT{}", "a".repeat(250), "b".repeat(10));
    assert!(d.inspect(&ctx(Stage::RequestPrompt), &batch).await.is_err());
    assert!(d
        .inspect(&ctx(Stage::RequestPrompt), "INJECT")
        .await
        .is_err());
}
