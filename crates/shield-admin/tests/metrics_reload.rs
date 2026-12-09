//! `GET /admin/metrics` in the Prometheus text format (parsed and checked
//! against the JSON document) and `POST /admin/reload`.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::Value;
use shield_admin::{router, AdminState, Reloader};
use shield_block::AutoBlock;
use shield_config::reload::{ReloadOutcome, ReloadReport, ReloadStats};
use shield_config::{AutoBlockConfig, HistoryConfig, NotifyConfig};
use shield_core::{
    Action, BlockList, Category, EventKind, EventSink, Finding, SecurityEvent, Severity, Source,
    Stage, Violation,
};
use shield_history::HistoryOptions;
use tower::ServiceExt;

const TOKEN: &str = "admintoken";

struct Env {
    _dir: tempfile::TempDir,
    sink: Arc<shield_history::HistorySink>,
    handle: shield_history::HistoryHandle,
    notify: shield_notify::NotifyHandle,
    blocks: Arc<AutoBlock>,
    app: Router,
}

async fn env(reloader: Option<Arc<dyn Reloader>>) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    let (sink, handle) = shield_history::start_with(
        &cfg,
        HistoryOptions {
            retention_interval: None,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let ab: AutoBlockConfig =
        serde_yaml::from_str("instant_triggers: [admin_endpoint_probe]").unwrap();
    let blocks = Arc::new(AutoBlock::new(&ab, Some(sink.clone())));
    let notify = shield_notify::spawn(&NotifyConfig::default(), sink.clone())
        .await
        .unwrap();
    let mut state = AdminState::new(sink.clone())
        .with_blocks(blocks.clone())
        .with_notifier(notify.notifier().clone())
        .with_token("ops", TOKEN);
    if let Some(r) = reloader {
        state = state.with_reloader(r);
    }
    Env {
        _dir: dir,
        sink,
        handle,
        notify,
        blocks,
        app: router(state),
    }
}

async fn get(
    app: &Router,
    uri: &str,
    accept: Option<&str>,
    auth: bool,
) -> (StatusCode, String, String) {
    let mut b = Request::builder().method(Method::GET).uri(uri);
    if auth {
        b = b.header("authorization", format!("Bearer {TOKEN}"));
    }
    if let Some(a) = accept {
        b = b.header("accept", a);
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, ct, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn post(app: &Router, uri: &str, auth: bool) -> (StatusCode, Value) {
    let mut b = Request::builder().method(Method::POST).uri(uri);
    if auth {
        b = b.header("authorization", format!("Bearer {TOKEN}"));
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

// ------------------------------------------------------------ parser

/// One sample: metric name, labels, value.
type Sample = (String, Vec<(String, String)>, f64);

/// One parsed exposition: HELP / TYPE per family and every sample.
#[derive(Default)]
struct Exposition {
    help: HashMap<String, String>,
    types: HashMap<String, String>,
    samples: Vec<Sample>,
}

impl Exposition {
    fn value(&self, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
        self.samples
            .iter()
            .find(|(n, l, _)| {
                n == name
                    && l.len() == labels.len()
                    && labels
                        .iter()
                        .all(|(k, v)| l.iter().any(|(a, b)| a == k && b == v))
            })
            .map(|s| s.2)
    }
}

fn valid_metric_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_' || f == ':')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_' || x == ':')
}

fn valid_label_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
        && !s.starts_with("__")
}

/// Strict parser of the text format 0.0.4 (the subset Shield writes):
/// panics on anything malformed.
fn parse(text: &str) -> Exposition {
    let mut e = Exposition::default();
    assert!(text.ends_with('\n'), "ends with a line feed");
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, help) = rest.split_once(' ').expect("HELP text");
            assert!(valid_metric_name(name), "{name}");
            assert!(!help.is_empty() && !help.contains('\n'));
            assert!(
                e.help.insert(name.into(), help.into()).is_none(),
                "one HELP per family: {name}"
            );
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').expect("TYPE kind");
            assert!(valid_metric_name(name), "{name}");
            assert!(
                matches!(kind, "counter" | "gauge"),
                "{name}: unexpected type {kind}"
            );
            assert!(e.help.contains_key(name), "HELP before TYPE: {name}");
            assert!(
                e.types.insert(name.into(), kind.into()).is_none(),
                "one TYPE per family: {name}"
            );
            continue;
        }
        assert!(!line.starts_with('#') && !line.is_empty(), "{line:?}");
        let (series, value) = line.rsplit_once(' ').expect("value");
        let value: f64 = value.parse().unwrap_or_else(|_| panic!("number: {line}"));
        let (name, labels) = match series.split_once('{') {
            None => (series, Vec::new()),
            Some((name, rest)) => (name, parse_labels(rest.strip_suffix('}').expect("}"))),
        };
        assert!(valid_metric_name(name), "{name}");
        assert!(name.starts_with("shield_"), "{name}");
        assert!(e.types.contains_key(name), "TYPE before samples: {name}");
        e.samples.push((name.to_string(), labels, value));
    }
    e
}

/// `a="x",b="y\"z"` with the format's escapes (`\\`, `\"`, `\n`).
fn parse_labels(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        let mut name = String::new();
        for c in chars.by_ref() {
            if c == '=' {
                break;
            }
            name.push(c);
        }
        assert!(valid_label_name(&name), "label name {name:?}");
        assert_eq!(chars.next(), Some('"'), "quoted value");
        let mut value = String::new();
        loop {
            match chars.next().expect("closing quote") {
                '"' => break,
                '\\' => match chars.next().expect("escape") {
                    '\\' => value.push('\\'),
                    '"' => value.push('"'),
                    'n' => value.push('\n'),
                    c => panic!("invalid escape \\{c}"),
                },
                '\n' => panic!("raw line feed in a label value"),
                c => value.push(c),
            }
        }
        out.push((name, value));
        match chars.next() {
            None => return out,
            Some(',') => continue,
            Some(c) => panic!("unexpected {c:?} after a label"),
        }
    }
}

/// Every number / boolean leaf of `v` as a JSON pointer.
fn leaves(v: &Value, path: String, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                leaves(x, format!("{path}/{k}"), out);
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                leaves(x, format!("{path}/{i}"), out);
            }
        }
        Value::Number(_) | Value::Bool(_) => {
            out.insert(path);
        }
        _ => {}
    }
}

fn num(v: &Value) -> f64 {
    match v {
        Value::Bool(b) => f64::from(u8::from(*b)),
        v => v.as_f64().unwrap_or_else(|| panic!("number: {v}")),
    }
}

// ------------------------------------------------------------ reloader

struct FakeReloader {
    calls: AtomicUsize,
    outcome: ReloadOutcome,
}

impl Reloader for FakeReloader {
    fn reload(&self, trigger: String) -> Pin<Box<dyn Future<Output = ReloadReport> + Send>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let outcome = self.outcome;
        Box::pin(async move {
            ReloadReport {
                outcome,
                trigger,
                config: "/etc/shield/shield.yaml".into(),
                applied: vec!["auth.keys".into()],
                restart_required: vec!["listen.api".into()],
                warnings: vec![],
                error: (outcome == ReloadOutcome::Rejected).then(|| "invalid YAML".into()),
                duration_ms: 3,
            }
        })
    }

    fn stats(&self) -> ReloadStats {
        ReloadStats {
            applied_total: 4,
            rejected_total: 2,
            last_successful: false,
            last_success_unix_s: 1_700_000_000,
        }
    }
}

fn reloader(outcome: ReloadOutcome) -> Arc<FakeReloader> {
    Arc::new(FakeReloader {
        calls: AtomicUsize::new(0),
        outcome,
    })
}

// ------------------------------------------------------------ tests

#[tokio::test]
async fn prometheus_text_is_well_formed_and_matches_the_json() {
    let e = env(Some(reloader(ReloadOutcome::Applied))).await;
    for ip in ["10.0.0.1", "10.0.0.2"] {
        let mut src = Source::from_peer(ip.parse::<IpAddr>().unwrap());
        src.key_id = Some("team-a".into());
        let ev = SecurityEvent::new(
            EventKind::InboundBlocked,
            src.clone(),
            Stage::RequestPrompt,
            Action::Block { reason: "x".into() },
        )
        .with_severity(Severity::High)
        .with_findings(vec![Finding::deterministic(
            "rules",
            "r1",
            Category::PromptInjection,
        )]);
        e.sink.publish(&ev).await;
        e.blocks
            .record_violation(&Violation {
                request_id: None,
                source: src,
                stage: Stage::Transport,
                findings: vec![Finding::deterministic(
                    "t",
                    "admin_endpoint_probe",
                    Category::AdminEndpointProbe,
                )
                .with_stage(Stage::Transport)],
                enforced: true,
            })
            .await;
    }
    e.sink.flush().await.unwrap();

    let (status, ct, json) = get(&e.app, "/admin/metrics", None, true).await;
    assert_eq!(status, StatusCode::OK);
    assert!(ct.starts_with("application/json"), "{ct}");
    let doc: Value = serde_json::from_str(&json).unwrap();
    let (status, ct, text) = get(&e.app, "/admin/metrics?format=prometheus", None, true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct, "text/plain; version=0.0.4; charset=utf-8");
    let x = parse(&text);

    // Families: HELP + TYPE, unit suffixes, stable label sets, no
    // duplicate series.
    let mut label_sets: HashMap<&str, BTreeSet<Vec<String>>> = HashMap::new();
    let mut series = BTreeSet::new();
    for (name, labels, _) in &x.samples {
        let mut keys: Vec<String> = labels.iter().map(|(k, _)| k.clone()).collect();
        keys.sort();
        label_sets.entry(name).or_default().insert(keys);
        let mut l = labels.clone();
        l.sort();
        assert!(series.insert((name.clone(), l)), "duplicate series {name}");
    }
    for (name, sets) in &label_sets {
        assert_eq!(sets.len(), 1, "{name}: one label set per family: {sets:?}");
    }
    for (name, kind) in &x.types {
        assert_eq!(kind == "counter", name.ends_with("_total"), "{name} {kind}");
    }

    // Every number of the JSON document, at its metric.
    let mut checked: BTreeSet<String> = BTreeSet::new();
    let mut expect = |pointer: &str, metric: &str, labels: &[(&str, &str)]| {
        let want = num(doc
            .pointer(pointer)
            .unwrap_or_else(|| panic!("{pointer}: {doc}")));
        let got = x
            .value(metric, labels)
            .unwrap_or_else(|| panic!("no {metric}{labels:?} in\n{text}"));
        assert_eq!(got, want, "{metric}{labels:?} vs {pointer}");
        checked.insert(pointer.to_string());
    };
    expect("/events_total", "shield_history_events", &[]);
    expect("/request_log_total", "shield_history_request_log_rows", &[]);
    for (k, metric) in [
        ("queue_depth", "shield_history_queue_depth"),
        ("enqueued", "shield_history_enqueued_total"),
        ("dropped", "shield_history_dropped_total"),
        ("write_failures", "shield_history_write_failures_total"),
        (
            "request_log_dropped",
            "shield_history_request_log_dropped_total",
        ),
        ("block_queue_depth", "shield_history_block_queue_depth"),
        ("block_dropped", "shield_history_block_dropped_total"),
        ("low_disk_dropped", "shield_history_low_disk_dropped_total"),
    ] {
        expect(&format!("/history_queue/{k}"), metric, &[]);
    }
    expect("/degraded", "shield_degraded", &[]);
    expect("/active_blocks", "shield_active_blocks", &[]);
    expect("/notify_targets", "shield_notify_targets", &[]);
    for (k, metric) in [
        ("backlog_dropped", "shield_notify_backlog_dropped_total"),
        ("given_up", "shield_notify_given_up_total"),
        ("rate_limited", "shield_notify_rate_limited_total"),
        (
            "bookkeeping_failures",
            "shield_notify_bookkeeping_failures_total",
        ),
        (
            "backoff_remaining_s",
            "shield_notify_backoff_remaining_seconds",
        ),
    ] {
        expect(&format!("/notify/{k}"), metric, &[]);
    }
    expect(
        "/config_reload/applied_total",
        "shield_config_reloads_total",
        &[("result", "applied")],
    );
    expect(
        "/config_reload/rejected_total",
        "shield_config_reloads_total",
        &[("result", "rejected")],
    );
    expect(
        "/config_reload/last_successful",
        "shield_config_last_reload_successful",
        &[],
    );
    expect(
        "/config_reload/last_success_unix_s",
        "shield_config_last_reload_success_timestamp_seconds",
        &[],
    );
    if let Some(d) = doc["deliveries"].as_object() {
        for status in d.keys() {
            expect(
                &format!("/deliveries/{status}"),
                "shield_notify_deliveries",
                &[("status", status)],
            );
        }
    }
    for status in shield_history::status::ALL {
        assert!(
            x.value("shield_notify_deliveries", &[("status", status)])
                .is_some(),
            "stable label set: {status}"
        );
    }
    if let Some(c) = doc["circuits"].as_array() {
        for (i, item) in c.iter().enumerate() {
            let id = item["target_id"].as_str().unwrap();
            expect(
                &format!("/circuits/{i}/consecutive_failures"),
                "shield_notify_target_consecutive_failures",
                &[("target_id", id)],
            );
        }
    }
    // The mode is a string: one sample per known mode.
    let mode = doc["history_mode"].as_str().unwrap();
    assert_eq!(x.value("shield_history_mode", &[("mode", mode)]), Some(1.0));
    assert_eq!(
        x.value("shield_history_mode", &[("mode", "memory")]),
        Some(0.0)
    );
    assert_eq!(doc["active_blocks"], 2, "{doc}");
    assert_eq!(doc["events_total"], 2, "{doc}");

    // Nothing numeric in the JSON is left out.
    let mut all = BTreeSet::new();
    leaves(&doc, String::new(), &mut all);
    let missing: Vec<&String> = all.difference(&checked).collect();
    assert!(missing.is_empty(), "not exposed: {missing:?}");

    e.notify.shutdown().await;
    e.handle.shutdown().await;
}

#[tokio::test]
async fn format_negotiation_and_authentication() {
    let e = env(None).await;
    let prom = "application/openmetrics-text;version=1.0.0;q=0.5,\
                application/openmetrics-text;version=0.0.1;q=0.4,\
                text/plain;version=0.0.4;q=0.3,*/*;q=0.2";
    for (uri, accept, text) in [
        ("/admin/metrics", None, false),
        ("/admin/metrics", Some("*/*"), false),
        ("/admin/metrics", Some("application/json"), false),
        ("/admin/metrics", Some("text/plain"), true),
        ("/admin/metrics", Some(prom), true),
        (
            "/admin/metrics?format=prometheus",
            Some("application/json"),
            true,
        ),
        ("/admin/metrics?format=json", Some("text/plain"), false),
    ] {
        let (status, ct, body) = get(&e.app, uri, accept, true).await;
        assert_eq!(status, StatusCode::OK, "{uri} {accept:?}");
        if text {
            assert!(
                ct.starts_with("text/plain; version=0.0.4"),
                "{uri} {accept:?}: {ct}"
            );
            parse(&body);
        } else {
            assert!(ct.starts_with("application/json"), "{uri} {accept:?}: {ct}");
            serde_json::from_str::<Value>(&body).unwrap();
        }
        // Without the reloader there is no config_reload object / sample.
        assert!(!body.contains("config_reload\":{"));
    }
    let (status, _, _) = get(&e.app, "/admin/metrics?format=xml", None, true).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The same bearer token as the rest of the admin API.
    for accept in [None, Some("text/plain")] {
        let (status, _, body) =
            get(&e.app, "/admin/metrics?format=prometheus", accept, false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!body.contains("shield_"), "{body}");
    }
    e.notify.shutdown().await;
    e.handle.shutdown().await;
}

#[tokio::test]
async fn reload_endpoint_reports_and_is_audited() {
    // Not configured: 503.
    let e = env(None).await;
    let (status, v) = post(&e.app, "/admin/reload", true).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    e.notify.shutdown().await;
    e.handle.shutdown().await;

    let r = reloader(ReloadOutcome::Applied);
    let e = env(Some(r.clone())).await;
    let (status, _) = post(&e.app, "/admin/reload", false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        r.calls.load(Ordering::SeqCst),
        0,
        "no reload without a token"
    );
    let (status, v) = post(&e.app, "/admin/reload", true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["outcome"], "applied");
    assert_eq!(v["trigger"], "admin:ops");
    assert_eq!(v["applied"][0], "auth.keys");
    assert_eq!(v["restart_required"][0], "listen.api");
    let report: ReloadReport = serde_json::from_value(v).unwrap();
    assert_eq!(report.outcome, ReloadOutcome::Applied);
    // GET is not a reload.
    let (status, _, _) = get(&e.app, "/admin/reload", None, true).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(r.calls.load(Ordering::SeqCst), 1);
    // Audited (a state-changing request).
    let (_, _, log) = get(&e.app, "/admin/audit/access-log", None, true).await;
    let log: Value = serde_json::from_str(&log).unwrap();
    assert!(
        log["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["endpoint"] == "POST /admin/reload" && row["admin_id"] == "ops"),
        "{log}"
    );
    e.notify.shutdown().await;
    e.handle.shutdown().await;

    let r = reloader(ReloadOutcome::Rejected);
    let e = env(Some(r.clone())).await;
    let (status, v) = post(&e.app, "/admin/reload", true).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(v["outcome"], "rejected");
    assert_eq!(v["error"], "invalid YAML");
    e.notify.shutdown().await;
    e.handle.shutdown().await;
}

// ------------------------------------------------------------ token rotation

/// Rotates the admin tokens and `Host` names the way the binary's reload
/// controller does (prepare, then install), while the reload request is
/// being served.
struct RotatingReloader {
    access: shield_admin::AdminAccessHandle,
    tokens: Vec<(String, String)>,
    hosts: Vec<String>,
}

impl Reloader for RotatingReloader {
    fn reload(&self, trigger: String) -> Pin<Box<dyn Future<Output = ReloadReport> + Send>> {
        let prepared = self
            .access
            .prepare(self.tokens.clone(), &self.hosts)
            .expect("valid tokens");
        self.access.install(prepared);
        Box::pin(async move {
            ReloadReport {
                outcome: ReloadOutcome::Applied,
                trigger,
                config: "/etc/shield/shield.yaml".into(),
                applied: vec!["admin.allowed_hosts".into(), "admin.tokens".into()],
                restart_required: vec![],
                warnings: vec![],
                error: None,
                duration_ms: 1,
            }
        })
    }

    fn stats(&self) -> ReloadStats {
        ReloadStats::default()
    }
}

async fn status_as(app: &Router, method: Method, uri: &str, token: &str, host: &str) -> StatusCode {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", host)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn reload_rotates_admin_tokens_and_allowed_hosts() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    let (sink, handle) = shield_history::start_with(
        &cfg,
        HistoryOptions {
            retention_interval: None,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let h = |t: &str| hex::encode(Sha256::digest(t.as_bytes()));
    let state = AdminState::new(sink.clone())
        .with_hashed_tokens(vec![("alice", h("alice-token").as_str())])
        .unwrap()
        // Added in code (like SHIELD_ADMIN_TOKEN): kept by reloads.
        .with_token("ops", TOKEN);
    let access = state.access();
    assert_eq!(access.token_ids(), vec!["ops", "alice"]);
    let state = state.with_reloader(Arc::new(RotatingReloader {
        access: access.clone(),
        tokens: vec![("bob".into(), h("bob-token"))],
        hosts: vec!["admin.corp.example".into()],
    }));
    let app = router(state);
    let ip = "127.0.0.1";
    let named = "admin.corp.example";
    assert_eq!(
        status_as(&app, Method::GET, "/admin/status", "bob-token", ip).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status_as(&app, Method::GET, "/admin/status", TOKEN, named).await,
        StatusCode::FORBIDDEN,
        "DNS name not allowed yet"
    );

    // Alice's request is authenticated before the swap: it completes.
    assert_eq!(
        status_as(&app, Method::POST, "/admin/reload", "alice-token", ip).await,
        StatusCode::OK
    );
    assert_eq!(
        status_as(&app, Method::GET, "/admin/status", "alice-token", ip).await,
        StatusCode::UNAUTHORIZED,
        "removed token: next request refused"
    );
    assert_eq!(
        status_as(&app, Method::GET, "/admin/status", "bob-token", ip).await,
        StatusCode::OK,
        "new token works at once"
    );
    assert_eq!(
        status_as(&app, Method::GET, "/admin/status", TOKEN, ip).await,
        StatusCode::OK,
        "token added in code kept"
    );
    assert_eq!(
        status_as(&app, Method::GET, "/admin/status", TOKEN, named).await,
        StatusCode::OK,
        "new allowed host"
    );
    assert_eq!(access.token_ids(), vec!["ops", "bob"]);
    // The access log names who reloaded.
    let rows = sink.store().admin_access_log(20).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.admin_id == "alice" && r.endpoint == "POST /admin/reload"));

    // Invalid sets are refused without touching the running one.
    assert!(access.prepare(vec![("x", "zz")], &[]).is_err());
    assert!(access
        .prepare(vec![("a", h("1").as_str()), ("a", h("2").as_str())], &[])
        .is_err());
    let empty = access.prepare(Vec::<(String, String)>::new(), &[]).unwrap();
    assert!(!empty.locks_out(&access), "the code token stays");
    assert_eq!(access.token_ids(), vec!["ops", "bob"]);
    handle.shutdown().await;
}
