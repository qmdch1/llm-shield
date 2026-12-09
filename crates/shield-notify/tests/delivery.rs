use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use shield_config::{HistoryConfig, NotifyConfig, NotifyTarget};
use shield_core::{
    Action, Category, EventKind, EventSink, Finding, SecurityEvent, Severity, Source, Stage,
};
use shield_history::{Clock, HistoryHandle, HistoryOptions, HistorySink, ManualClock};
use shield_notify::{
    verify, vet_target_url, HostLookup, LookupFuture, Notifier, NotifyOptions, UrlPolicy, VetError,
};

#[derive(Clone, Default)]
struct Mock {
    hits: Arc<Mutex<Vec<(HeaderMap, String)>>>,
    /// Number of initial requests answered with 500.
    fail_first: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
    /// Delay before answering (slow receiver), milliseconds.
    delay_ms: Arc<AtomicU64>,
}

async fn hook(State(m): State<Mock>, headers: HeaderMap, body: String) -> StatusCode {
    let d = m.delay_ms.load(Ordering::SeqCst);
    if d > 0 {
        tokio::time::sleep(Duration::from_millis(d)).await;
    }
    let n = m.calls.fetch_add(1, Ordering::SeqCst);
    m.hits.lock().unwrap().push((headers, body));
    if n < m.fail_first.load(Ordering::SeqCst) {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    }
}

async fn mock_server(fail_first: usize) -> (String, Mock) {
    let m = Mock::default();
    m.fail_first.store(fail_first, Ordering::SeqCst);
    let app = Router::new()
        .route("/hook", post(hook))
        .with_state(m.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/hook"), m)
}

struct Env {
    _dir: tempfile::TempDir,
    clock: ManualClock,
    sink: Arc<HistorySink>,
    handle: HistoryHandle,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    let clock = ManualClock::fixed();
    let (sink, handle) = shield_history::start_with(
        &cfg,
        HistoryOptions {
            retention_interval: None,
            clock: Arc::new(clock.clone()),
            node: "n1".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    Env {
        _dir: dir,
        clock,
        sink,
        handle,
    }
}

fn target(url: &str, secret: Option<&str>, types: &[&str]) -> NotifyTarget {
    NotifyTarget {
        url: url.into(),
        min_severity: None,
        types: types.iter().map(|s| s.to_string()).collect(),
        secret: secret.map(Into::into),
        format: None,
    }
}

fn notify_cfg(targets: Vec<NotifyTarget>, dedup: u64) -> NotifyConfig {
    NotifyConfig {
        dedup_window_s: dedup,
        node: Some("n1".into()),
        targets,
        admin_base_url: None,
        ..Default::default()
    }
}

/// The mock receiver listens on loopback over plain HTTP, so the tests
/// explicitly allow-list it (the default policy would refuse it).
fn opts() -> NotifyOptions {
    NotifyOptions {
        timeout: Duration::from_secs(2),
        url_policy: UrlPolicy {
            allow_http: true,
            allowed_nets: vec!["127.0.0.0/8".parse().unwrap()],
            allow_any_ip: false,
        },
        ..Default::default()
    }
}

/// Resolves every name to 127.0.0.1 (simulates a public-looking hostname
/// whose DNS points at loopback / a rebinding attack).
struct LoopbackLookup;

impl HostLookup for LoopbackLookup {
    fn lookup(&self, _host: String) -> LookupFuture {
        Box::pin(async { Ok(vec!["127.0.0.1".parse::<IpAddr>().unwrap()]) })
    }
}

fn event(kind: EventKind, key: &str, cat: Category) -> SecurityEvent {
    let mut src = Source::from_peer("10.1.2.33".parse::<IpAddr>().unwrap());
    src.key_id = Some(key.into());
    SecurityEvent::new(
        kind,
        src,
        Stage::RequestPrompt,
        Action::Block { reason: "x".into() },
    )
    .with_severity(Severity::High)
    .with_findings(vec![Finding::deterministic("rules", "r1", cat)])
}

async fn setup(e: &Env, targets: Vec<NotifyTarget>, dedup: u64, o: NotifyOptions) -> Notifier {
    let cfg = notify_cfg(targets, dedup);
    e.sink
        .store()
        .sync_config_targets(&cfg.targets)
        .await
        .unwrap();
    Notifier::new(&cfg, e.sink.clone(), o).unwrap()
}

async fn status_of(e: &Env) -> Vec<(String, i64)> {
    let page = e
        .sink
        .store()
        .list_deliveries(None, None, None)
        .await
        .unwrap();
    page.items
        .into_iter()
        .map(|d| (d.status, d.attempts))
        .collect()
}

#[tokio::test]
async fn delivers_signed_payload() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let n = setup(&e, vec![target(&url, Some("topsecret"), &[])], 0, opts()).await;
    let ev = event(
        EventKind::InboundBlocked,
        "team-a",
        Category::PromptInjection,
    );
    e.sink.publish(&ev).await;
    e.sink.flush().await.unwrap();
    assert_eq!(n.process_due().await.unwrap(), 1);

    let hits = mock.hits.lock().unwrap().clone();
    assert_eq!(hits.len(), 1);
    let (h, body) = &hits[0];
    let ts: i64 = h["x-shield-timestamp"].to_str().unwrap().parse().unwrap();
    assert_eq!(ts, e.clock.now().unix_timestamp());
    assert_eq!(h["x-shield-event-type"], "inbound.blocked");
    assert_eq!(h["content-type"], "application/json");
    let id = h["x-shield-event-id"].to_str().unwrap();
    assert!(id.starts_with("evt_"));
    let sig = h["x-shield-signature"].to_str().unwrap();
    assert!(verify("topsecret", ts, body.as_bytes(), sig));
    assert!(!verify("wrong", ts, body.as_bytes(), sig));
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["event_id"], id);
    assert_eq!(v["node"], "n1");
    assert_eq!(v["request"]["key_id"], "team-a");
    assert_eq!(status_of(&e).await, vec![("delivered".into(), 1)]);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn retries_with_backoff_then_succeeds() {
    let e = env().await;
    let (url, mock) = mock_server(2).await;
    let n = setup(&e, vec![target(&url, None, &[])], 0, opts()).await;
    e.sink
        .publish(&event(EventKind::InboundBlocked, "k", Category::Jailbreak))
        .await;
    e.sink.flush().await.unwrap();

    assert_eq!(n.process_due().await.unwrap(), 1);
    assert_eq!(status_of(&e).await, vec![("failed".into(), 1)]);
    // Not due before the 1s backoff elapsed.
    assert_eq!(n.process_due().await.unwrap(), 0);
    e.clock.advance(Duration::from_secs(1));
    assert_eq!(n.process_due().await.unwrap(), 1);
    assert_eq!(status_of(&e).await, vec![("failed".into(), 2)]);
    e.clock.advance(Duration::from_secs(4));
    assert_eq!(n.process_due().await.unwrap(), 0);
    e.clock.advance(Duration::from_secs(1));
    assert_eq!(n.process_due().await.unwrap(), 1);
    assert_eq!(status_of(&e).await, vec![("delivered".into(), 3)]);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 3);
    // Same event id on every attempt (receiver dedups by it).
    let hits = mock.hits.lock().unwrap().clone();
    assert!(hits
        .windows(2)
        .all(|w| w[0].0["x-shield-event-id"] == w[1].0["x-shield-event-id"]));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn gives_up_after_budget() {
    let e = env().await;
    let (url, _mock) = mock_server(usize::MAX).await;
    let o = NotifyOptions {
        give_up_after: Duration::from_secs(10),
        breaker_threshold: 100,
        ..opts()
    };
    let n = setup(&e, vec![target(&url, None, &[])], 0, o).await;
    e.sink
        .publish(&event(EventKind::InboundBlocked, "k", Category::Jailbreak))
        .await;
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap(); // +1s
    e.clock.advance(Duration::from_secs(1));
    n.process_due().await.unwrap(); // +5s -> 6s
    e.clock.advance(Duration::from_secs(5));
    n.process_due().await.unwrap(); // +30s -> past budget
    assert_eq!(status_of(&e).await, vec![("dead".into(), 3)]);
    e.clock.advance(Duration::from_secs(3600));
    assert_eq!(n.process_due().await.unwrap(), 0);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn circuit_breaker_postpones_without_attempts() {
    let e = env().await;
    let (url, mock) = mock_server(usize::MAX).await;
    let o = NotifyOptions {
        breaker_threshold: 2,
        breaker_cooldown: Duration::from_secs(60),
        ..opts()
    };
    let n = setup(&e, vec![target(&url, None, &[])], 0, o).await;
    e.sink
        .publish(&event(EventKind::InboundBlocked, "k", Category::Jailbreak))
        .await;
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    e.clock.advance(Duration::from_secs(1));
    n.process_due().await.unwrap();
    assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
    assert!(n.circuits()[0].open_until.is_some());

    // A new event while the circuit is open is postponed, not attempted.
    e.sink
        .publish(&event(EventKind::InboundBlocked, "k2", Category::Secret))
        .await;
    e.sink.flush().await.unwrap();
    e.clock.advance(Duration::from_secs(10));
    n.process_due().await.unwrap();
    assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
    let attempts: Vec<i64> = status_of(&e).await.into_iter().map(|s| s.1).collect();
    assert!(attempts.contains(&0));

    // After the cooldown a probe goes out again.
    e.clock.advance(Duration::from_secs(60));
    n.process_due().await.unwrap();
    assert!(mock.calls.load(Ordering::SeqCst) > 2);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn type_filters_and_dedup_digest() {
    let e = env().await;
    let (url_all, mock_all) = mock_server(0).await;
    let (url_egress, mock_egress) = mock_server(0).await;
    let n = setup(
        &e,
        vec![
            target(&url_all, None, &["inbound.*"]),
            target(&url_egress, None, &["egress.*"]),
        ],
        300,
        opts(),
    )
    .await;
    for _ in 0..3 {
        e.sink
            .publish(&event(
                EventKind::InboundBlocked,
                "team-a",
                Category::PromptInjection,
            ))
            .await;
    }
    e.sink
        .publish(&event(
            EventKind::ResponseBlocked,
            "team-a",
            Category::Secret,
        ))
        .await;
    e.sink.flush().await.unwrap();
    assert_eq!(n.process_due().await.unwrap(), 3);
    assert_eq!(mock_all.calls.load(Ordering::SeqCst), 1, "2 deduplicated");
    assert_eq!(mock_egress.calls.load(Ordering::SeqCst), 0, "type filter");
    let mut st: Vec<String> = status_of(&e).await.into_iter().map(|s| s.0).collect();
    st.sort();
    assert_eq!(st, vec!["delivered", "suppressed", "suppressed"]);

    // Window closes -> one digest with the suppressed count.
    e.clock.advance(Duration::from_secs(301));
    n.process_due().await.unwrap();
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    let hits = mock_all.hits.lock().unwrap().clone();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[1].0["x-shield-event-type"], "digest");
    let v: serde_json::Value = serde_json::from_str(&hits[1].1).unwrap();
    assert_eq!(v["digest"]["suppressed"], 2);
    assert_eq!(v["digest"]["dedup_key"], "key:team-a|prompt_injection");
    // The digest is part of the hash chain too.
    assert!(e.sink.store().verify_chain().await.unwrap().ok);
    e.handle.shutdown().await;
}

fn quarantined(target: &str, level: u8) -> SecurityEvent {
    let src = Source::from_peer("10.1.2.33".parse::<IpAddr>().unwrap());
    let until =
        shield_core::datetime::UtcDateTime::now() + shield_core::datetime::SignedDuration::hours(1);
    let p: shield_core::Principal = target.parse().unwrap();
    SecurityEvent::new(
        EventKind::PrincipalQuarantined,
        src,
        Stage::Transport,
        Action::Quarantine {
            target: p.clone(),
            level,
            until,
        },
    )
    .with_severity(Severity::High)
    .with_block(Some(shield_core::BlockInfo {
        target: p,
        level,
        until: Some(until),
        strike_count: 3,
    }))
}

/// OPS-6: a flood of `principal.quarantined` events for the same block
/// sends one webhook per (principal, level) and window; a level change or
/// another principal still notifies, and the rest is folded into a digest.
#[tokio::test]
async fn principal_events_are_deduplicated_per_block_and_level() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let n = setup(&e, vec![target(&url, None, &[])], 300, opts()).await;
    for _ in 0..50 {
        e.sink.publish(&quarantined("key:default", 1)).await;
    }
    e.sink.publish(&quarantined("key:default", 2)).await;
    e.sink.publish(&quarantined("ip:192.0.2.7", 1)).await;
    e.sink.flush().await.unwrap();
    while n.process_due().await.unwrap() > 0 {}
    assert_eq!(
        mock.calls.load(Ordering::SeqCst),
        3,
        "first block, level change, other principal"
    );
    e.clock.advance(Duration::from_secs(301));
    n.process_due().await.unwrap();
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    let hits = mock.hits.lock().unwrap().clone();
    assert_eq!(hits.len(), 4);
    let v: serde_json::Value = serde_json::from_str(&hits[3].1).unwrap();
    assert_eq!(v["digest"]["suppressed"], 49);
    assert_eq!(
        v["digest"]["dedup_key"],
        "principal.quarantined|key:default|level:1"
    );
    e.handle.shutdown().await;
}

#[tokio::test]
async fn spawned_worker_delivers_on_wake() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let cfg = notify_cfg(vec![target(&url, None, &[])], 0);
    let h = shield_notify::spawn_with(&cfg, e.sink.clone(), opts())
        .await
        .unwrap();
    e.sink
        .publish(&event(
            EventKind::EgressBlocked,
            "k",
            Category::EgressViolation,
        ))
        .await;
    for _ in 0..100 {
        if mock.calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
    let t = e.sink.store().targets()[0].clone();
    let r = h.notifier().send_test(&t).await.unwrap();
    assert!(r.ok);
    h.shutdown().await;
    e.handle.shutdown().await;
}

#[tokio::test]
async fn hostname_resolving_to_loopback_is_rejected_at_send_time() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    // Same mock server, addressed through a hostname that "resolves" to 127.0.0.1.
    let port = url.rsplit(':').next().unwrap().trim_end_matches("/hook");
    let named = format!("http://hooks.example.com:{port}/hook");
    let strict = NotifyOptions {
        timeout: Duration::from_secs(2),
        url_policy: UrlPolicy {
            allow_http: true,
            ..Default::default()
        },
        lookup: Arc::new(LoopbackLookup),
        ..Default::default()
    };
    // Registration-time / startup check.
    let err = vet_target_url(&named, &strict.url_policy, &LoopbackLookup)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, VetError::Rejected(m) if m.contains("127.0.0.1")),
        "{err}"
    );
    // Startup never fails because of a target: it is disabled instead,
    // with a degraded event naming the remedy.
    let cfg = notify_cfg(vec![target(&named, None, &[])], 0);
    let h = shield_notify::spawn_with(&cfg, e.sink.clone(), strict.clone())
        .await
        .unwrap();
    h.shutdown().await;
    let t = e.sink.store().targets()[0].clone();
    assert!(
        t.disabled_reason.as_deref().unwrap().contains("127.0.0.1"),
        "{t:?}"
    );
    e.sink.flush().await.unwrap();
    let degraded = e
        .sink
        .store()
        .list_events(&shield_history::EventFilter {
            kind: Some("system.degraded".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let summary = degraded.items[0].row.summary.clone().unwrap();
    assert!(summary.contains("notify.allowed_nets"), "{summary}");
    assert!(
        !summary.contains("/hook"),
        "no URL path in alerts: {summary}"
    );
    // A disabled target gets no deliveries.
    e.sink
        .publish(&event(EventKind::InboundBlocked, "k0", Category::Jailbreak))
        .await;
    e.sink.flush().await.unwrap();
    assert!(status_of(&e).await.is_empty());
    // An admin update re-enables it.
    e.sink
        .store()
        .update_target(
            &t.id,
            &shield_history::TargetPatch {
                enabled: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Send time: even if the target got into the DB, nothing is sent.
    let n = setup(&e, vec![target(&named, None, &[])], 0, strict.clone()).await;
    e.sink
        .publish(&event(
            EventKind::InboundBlocked,
            "k",
            Category::PromptInjection,
        ))
        .await;
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);
    let page = e
        .sink
        .store()
        .list_deliveries(None, None, None)
        .await
        .unwrap();
    assert_eq!(page.items[0].status, "failed");
    let err = page.items[0].last_error.clone().unwrap();
    assert!(err.contains("not allowed"), "{err}");
    let t = e.sink.store().targets()[0].clone();
    let r = n.send_test(&t).await.unwrap();
    assert!(!r.ok);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);

    // Literal loopback / metadata IPs are refused too.
    let lit = setup(
        &e,
        vec![target("http://169.254.169.254/latest", None, &[])],
        0,
        strict.clone(),
    )
    .await;
    let t = e
        .sink
        .store()
        .targets()
        .into_iter()
        .find(|t| t.url.contains("169.254"))
        .unwrap();
    let r = lit.send_test(&t).await.unwrap();
    assert!(r.error.unwrap().contains("not allowed"));

    // Explicitly allow-listed: the connection goes to the vetted address
    // (the hostname does not exist in real DNS, so this proves pinning).
    let allowed = NotifyOptions {
        url_policy: UrlPolicy {
            allow_http: true,
            allowed_nets: vec!["127.0.0.1/32".parse().unwrap()],
            allow_any_ip: false,
        },
        ..strict
    };
    let n = setup(&e, vec![target(&named, None, &[])], 0, allowed).await;
    let t = e
        .sink
        .store()
        .targets()
        .into_iter()
        .find(|t| t.url == named)
        .unwrap();
    let r = n.send_test(&t).await.unwrap();
    assert!(r.ok, "{r:?}");
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
    e.handle.shutdown().await;
}

#[tokio::test]
async fn slack_format_sends_text_and_keeps_signature() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let mut t = target(&url, Some("topsecret"), &[]);
    t.format = Some(shield_config::NotifyFormat::Slack);
    let n = setup(&e, vec![t], 0, opts()).await;
    e.sink
        .publish(&event(
            EventKind::InboundBlocked,
            "team-a",
            Category::PromptInjection,
        ))
        .await;
    e.sink.flush().await.unwrap();
    assert_eq!(n.process_due().await.unwrap(), 1);

    let hits = mock.hits.lock().unwrap().clone();
    assert_eq!(hits.len(), 1);
    let (h, body) = &hits[0];
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    let obj = v.as_object().unwrap();
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(
        keys,
        ["link_names", "text", "unfurl_links", "unfurl_media"],
        "slack body: {body}"
    );
    assert_eq!(v["link_names"], 0);
    let text = v["text"].as_str().unwrap();
    assert!(text.starts_with("[HIGH] inbound.blocked"), "{text}");
    assert!(
        text.contains("key_id=team-a") && text.contains("rules=r1"),
        "{text}"
    );
    let ts: i64 = h["x-shield-timestamp"].to_str().unwrap().parse().unwrap();
    let sig = h["x-shield-signature"].to_str().unwrap();
    assert!(verify("topsecret", ts, body.as_bytes(), sig));
    e.handle.shutdown().await;
}

#[tokio::test]
async fn standalone_test_event_uses_policy_and_signing() {
    let (url, mock) = mock_server(0).await;
    let t = target(&url, Some("k"), &[]);
    let r = shield_notify::send_test_event(&t, "node-x", &opts()).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.http_status, Some(200));
    let hits = mock.hits.lock().unwrap().clone();
    let (h, body) = &hits[0];
    assert_eq!(h["x-shield-event-type"], "system.test");
    let ts: i64 = h["x-shield-timestamp"].to_str().unwrap().parse().unwrap();
    assert!(verify(
        "k",
        ts,
        body.as_bytes(),
        h["x-shield-signature"].to_str().unwrap()
    ));
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["type"], "system.test");
    assert_eq!(v["node"], "node-x");

    // Default policy: plain-http loopback target is refused before sending.
    let r = shield_notify::send_test_event(&t, "n", &NotifyOptions::default()).await;
    assert!(!r.ok);
    assert!(r.error.unwrap().contains("https required"));
    assert_eq!(mock.hits.lock().unwrap().len(), 1);
}

// ------------------------------------------------------------ robustness

fn cfg_with(targets: Vec<NotifyTarget>, f: impl FnOnce(&mut NotifyConfig)) -> NotifyConfig {
    let mut c = notify_cfg(targets, 0);
    f(&mut c);
    c
}

async fn setup_cfg(e: &Env, cfg: &NotifyConfig, o: NotifyOptions) -> Notifier {
    e.sink
        .store()
        .sync_config_targets(&cfg.targets)
        .await
        .unwrap();
    Notifier::new(cfg, e.sink.clone(), o).unwrap()
}

/// Hits of one event type (degraded alerts go to the same receiver).
fn hits_of(m: &Mock, kind: &str) -> usize {
    m.hits
        .lock()
        .unwrap()
        .iter()
        .filter(|(h, _)| h["x-shield-event-type"] == kind)
        .count()
}

fn distinct(i: usize) -> SecurityEvent {
    event(
        EventKind::InboundBlocked,
        &format!("k{i}"),
        Category::Jailbreak,
    )
}

async fn exec(e: &Env, sql: &str) {
    sqlx::query(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(e.sink.store().pool())
        .await
        .unwrap();
}

/// The POST happened but the outbox update fails: the row was claimed
/// (leased) first, so it is not re-sent every poll; the worker backs off;
/// after the lease it is sent once more (at least once, never a loop).
#[tokio::test]
async fn bookkeeping_failure_after_send_does_not_resend_in_a_loop() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let n = setup(&e, vec![target(&url, None, &[])], 0, opts()).await;
    e.sink.publish(&distinct(1)).await;
    e.sink.flush().await.unwrap();
    exec(
        &e,
        "CREATE TRIGGER fail_status BEFORE UPDATE OF status ON deliveries \
         BEGIN SELECT RAISE(ABORT, 'disk I/O error (test)'); END",
    )
    .await;
    assert_eq!(n.process_due().await.unwrap(), 0);
    assert_eq!(hits_of(&mock, "inbound.blocked"), 1);
    assert!(n.stats().bookkeeping_failures >= 1);
    for _ in 0..5 {
        e.clock.advance(Duration::from_secs(10));
        n.process_due().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1100)).await; // past the back-off
    n.process_due().await.unwrap();
    assert_eq!(hits_of(&mock, "inbound.blocked"), 1, "re-sent while leased");
    exec(&e, "DROP TRIGGER fail_status").await;
    e.clock.advance(Duration::from_secs(120));
    tokio::time::sleep(Duration::from_millis(2100)).await;
    n.process_due().await.unwrap();
    assert_eq!(hits_of(&mock, "inbound.blocked"), 2);
    let st = status_of(&e).await;
    assert!(st.contains(&("delivered".into(), 1)), "{st:?}");
    assert!(st.iter().all(|s| s.0 == "delivered"), "{st:?}");
    e.handle.shutdown().await;
}

/// If the claim cannot be written nothing is sent, and the running worker
/// backs off instead of spinning.
#[tokio::test]
async fn unwritable_outbox_sends_nothing_and_does_not_spin() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let cfg = notify_cfg(vec![target(&url, None, &[])], 0);
    exec(
        &e,
        "CREATE TRIGGER fail_claim BEFORE UPDATE ON deliveries \
         BEGIN SELECT RAISE(ABORT, 'attempt to write a readonly database (test)'); END",
    )
    .await;
    let h = shield_notify::spawn_with(&cfg, e.sink.clone(), opts())
        .await
        .unwrap();
    for i in 0..3 {
        e.sink.publish(&distinct(i)).await;
    }
    e.sink.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);
    let failures = h.notifier().stats().bookkeeping_failures;
    assert!(
        (1..=4).contains(&failures),
        "back-off, not a loop: {failures}"
    );
    assert!(e
        .sink
        .status()
        .degraded
        .iter()
        .any(|d| d.component == "notify_outbox"));
    h.shutdown().await;
    e.handle.shutdown().await;
}

/// A degraded history (database unusable) still yields a working notifier
/// that delivers the system.degraded alert written before targets loaded.
#[tokio::test]
async fn spawn_succeeds_with_degraded_history_and_delivers_the_alert() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("h.db"), vec![0x42u8; 4096]).unwrap();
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
    assert!(!sink.is_persistent());
    let (url, mock) = mock_server(0).await;
    let ncfg = notify_cfg(vec![target(&url, None, &[])], 0);
    let h = shield_notify::spawn_with(&ncfg, sink.clone(), opts())
        .await
        .unwrap();
    assert!(h.is_running());
    for _ in 0..150 {
        if mock.calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let hits = mock.hits.lock().unwrap().clone();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0["x-shield-event-type"], "system.degraded");
    h.shutdown().await;
    handle.shutdown().await;
}

/// Storing config targets fails (DB not writable): startup goes on.
#[tokio::test]
async fn target_sync_failure_does_not_fail_startup() {
    let e = env().await;
    exec(
        &e,
        "CREATE TRIGGER fail_targets BEFORE INSERT ON notify_targets \
         BEGIN SELECT RAISE(ABORT, 'database is locked (test)'); END",
    )
    .await;
    let cfg = notify_cfg(vec![target("http://127.0.0.1:9/x", None, &[])], 0);
    let h = shield_notify::spawn_with(&cfg, e.sink.clone(), opts())
        .await
        .unwrap();
    assert!(h.is_running());
    assert!(e
        .sink
        .status()
        .degraded
        .iter()
        .any(|d| d.component == "notify_targets_sync"));
    h.shutdown().await;
    e.handle.shutdown().await;
}

/// notify.allowed_nets lets an internal receiver through without the
/// environment variable; metadata / catch-all entries are refused.
#[tokio::test]
async fn config_allowed_nets_allow_internal_receivers() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let port = url.rsplit(':').next().unwrap().trim_end_matches("/hook");
    let named = format!("http://alert.corp.local:{port}/hook");
    let strict = NotifyOptions {
        timeout: Duration::from_secs(2),
        url_policy: UrlPolicy {
            allow_http: true,
            ..Default::default()
        },
        lookup: Arc::new(LoopbackLookup),
        ..Default::default()
    };
    let cfg = cfg_with(vec![target(&named, None, &[])], |c| {
        c.allowed_nets = vec![
            "127.0.0.1/32".parse().unwrap(),
            "169.254.0.0/16".parse().unwrap(),
        ];
    });
    let h = shield_notify::spawn_with(&cfg, e.sink.clone(), strict)
        .await
        .unwrap();
    let t = e.sink.store().targets()[0].clone();
    assert!(t.disabled_reason.is_none(), "{t:?}");
    assert!(e
        .sink
        .status()
        .degraded
        .iter()
        .any(|d| d.component == "notify_allowed_nets" && d.reason.contains("169.254")));
    e.sink.publish(&distinct(1)).await;
    for _ in 0..150 {
        if hits_of(&mock, "inbound.blocked") > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(hits_of(&mock, "inbound.blocked"), 1);
    h.shutdown().await;
    e.handle.shutdown().await;
}

#[tokio::test]
async fn backlog_is_capped_per_target() {
    let e = env().await;
    let (url, _mock) = mock_server(usize::MAX).await;
    let cfg = cfg_with(vec![target(&url, None, &[])], |c| {
        c.max_pending_per_target = 5;
        c.rate_per_minute = 0;
    });
    let n = setup_cfg(
        &e,
        &cfg,
        NotifyOptions {
            breaker_threshold: 1,
            ..opts()
        },
    )
    .await;
    for i in 0..20 {
        e.sink.publish(&distinct(i)).await;
    }
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    assert_eq!(n.stats().backlog_dropped, 15);
    let page = e
        .sink
        .store()
        .list_deliveries(Some("dead"), None, Some(100))
        .await
        .unwrap();
    assert_eq!(page.items.len(), 15);
    assert!(page.items[0]
        .last_error
        .as_deref()
        .unwrap()
        .contains("backlog"));
    e.handle.shutdown().await;
}

/// Over the per-target budget, deliveries are folded into one digest per
/// event type.
#[tokio::test]
async fn rate_limit_folds_overflow_into_a_digest() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let cfg = cfg_with(vec![target(&url, None, &[])], |c| {
        c.rate_per_minute = 60;
        c.rate_burst = 3;
    });
    let n = setup_cfg(&e, &cfg, opts()).await;
    for i in 0..10 {
        e.sink.publish(&distinct(i)).await;
    }
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    assert_eq!(mock.calls.load(Ordering::SeqCst), 3);
    assert_eq!(n.stats().rate_limited, 7);
    e.clock.advance(Duration::from_secs(61));
    n.process_due().await.unwrap();
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    let hits = mock.hits.lock().unwrap().clone();
    assert_eq!(hits.len(), 4);
    assert_eq!(hits[3].0["x-shield-event-type"], "digest");
    let v: serde_json::Value = serde_json::from_str(&hits[3].1).unwrap();
    assert_eq!(v["digest"]["suppressed"], 7);
    assert_eq!(v["digest"]["dedup_key"], "rate_limit|inbound.blocked");
    e.handle.shutdown().await;
}

/// When a circuit opens, the target's remaining rows are postponed in one
/// go and its lane stops; other work is not attempted against it.
#[tokio::test]
async fn open_circuit_postpones_the_target_in_one_step() {
    let e = env().await;
    let (url, mock) = mock_server(usize::MAX).await;
    let cfg = cfg_with(vec![target(&url, None, &[])], |c| c.rate_per_minute = 0);
    let n = setup_cfg(
        &e,
        &cfg,
        NotifyOptions {
            breaker_threshold: 1,
            breaker_cooldown: Duration::from_secs(60),
            ..opts()
        },
    )
    .await;
    for i in 0..3 {
        e.sink.publish(&distinct(i)).await;
    }
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
    let open_until = n.circuits()[0].open_until.unwrap();
    let page = e
        .sink
        .store()
        .list_deliveries(None, None, None)
        .await
        .unwrap();
    for d in page.items.iter().filter(|d| d.attempts == 0) {
        let next = shield_core::datetime::parse_rfc3339(&d.next_attempt_at).unwrap();
        assert!(
            next >= open_until - shield_core::datetime::SignedDuration::milliseconds(1),
            "{d:?}"
        );
    }
    e.clock.advance(Duration::from_secs(30));
    assert_eq!(n.process_due().await.unwrap(), 0);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
    e.handle.shutdown().await;
}

/// A slow receiver delays only its own deliveries.
#[tokio::test]
async fn slow_target_does_not_block_other_targets() {
    let e = env().await;
    let (slow_url, slow) = mock_server(0).await;
    slow.delay_ms.store(1500, Ordering::SeqCst);
    let (fast_url, fast) = mock_server(0).await;
    let cfg = notify_cfg(
        vec![target(&slow_url, None, &[]), target(&fast_url, None, &[])],
        0,
    );
    let h = shield_notify::spawn_with(&cfg, e.sink.clone(), opts())
        .await
        .unwrap();
    for i in 0..3 {
        e.sink.publish(&distinct(i)).await;
    }
    let t = std::time::Instant::now();
    while fast.calls.load(Ordering::SeqCst) < 3 && t.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(fast.calls.load(Ordering::SeqCst), 3);
    assert!(
        t.elapsed() < Duration::from_millis(1400),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(
        slow.calls.load(Ordering::SeqCst),
        0,
        "slow one still in flight"
    );
    h.shutdown().await;
    e.handle.shutdown().await;
}

/// Webhook URLs (credentials for Slack-style hooks) never reach
/// `last_error`; an undecryptable signing secret fails the delivery
/// instead of sending it unsigned.
#[tokio::test]
async fn errors_carry_no_url_and_bad_secrets_are_never_sent_unsigned() {
    let e = env().await;
    let secret_url = "http://127.0.0.1:1/services/T0/B0/SECRET-TOKEN";
    let n = setup(&e, vec![target(secret_url, None, &[])], 0, opts()).await;
    e.sink.publish(&distinct(1)).await;
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    let page = e
        .sink
        .store()
        .list_deliveries(None, None, None)
        .await
        .unwrap();
    let err = page.items[0].last_error.clone().unwrap();
    assert!(
        !err.contains("SECRET-TOKEN") && !err.contains("/services"),
        "{err}"
    );
    e.handle.shutdown().await;

    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let n = setup(&e, vec![target(&url, Some("s3cret"), &[])], 0, opts()).await;
    exec(
        &e,
        "UPDATE notify_targets SET secret_enc = 'v1:AAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA=='",
    )
    .await;
    e.sink.store().reload_targets().await.unwrap();
    e.sink.publish(&distinct(2)).await;
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);
    let page = e
        .sink
        .store()
        .list_deliveries(None, None, None)
        .await
        .unwrap();
    assert_eq!(page.items[0].status, "failed");
    assert!(page.items[0]
        .last_error
        .as_deref()
        .unwrap()
        .contains("cannot be decrypted"));
    e.handle.shutdown().await;
}

// ------------------------------------------------------------ reconfigure

/// A reload that lifts the rate limit applies to the deliveries already
/// in the outbox: none of them is folded into a digest any more.
#[tokio::test]
async fn reconfigured_rate_limit_applies_to_the_kept_outbox() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let cfg = cfg_with(vec![target(&url, None, &[])], |c| {
        c.rate_per_minute = 60;
        c.rate_burst = 3;
    });
    let n = setup_cfg(&e, &cfg, opts()).await;
    for i in 0..3 {
        e.sink.publish(&distinct(i)).await;
    }
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    assert_eq!(mock.calls.load(Ordering::SeqCst), 3, "burst used up");
    // Queued before the reload, sent after it.
    for i in 3..7 {
        e.sink.publish(&distinct(i)).await;
    }
    e.sink.flush().await.unwrap();
    let pending = status_of(&e).await;
    assert_eq!(pending.iter().filter(|(s, _)| s == "pending").count(), 4);

    n.reconfigure(&cfg_with(vec![target(&url, None, &[])], |c| {
        c.rate_per_minute = 0;
    }));
    n.process_due().await.unwrap();
    assert_eq!(mock.calls.load(Ordering::SeqCst), 7, "all four delivered");
    assert_eq!(n.stats().rate_limited, 0);
    assert!(status_of(&e).await.iter().all(|(s, _)| s == "delivered"));

    // Rate limit on again: the next burst is the new one.
    n.reconfigure(&cfg_with(vec![target(&url, None, &[])], |c| {
        c.rate_per_minute = 60;
        c.rate_burst = 1;
    }));
    for i in 7..10 {
        e.sink.publish(&distinct(i)).await;
    }
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    assert_eq!(
        n.stats().rate_limited,
        3,
        "no token left in the kept bucket"
    );
    e.handle.shutdown().await;
}

/// A new dedup window and backlog cap apply at the next pass; failed
/// deliveries kept in the outbox are judged by the new cap.
#[tokio::test]
async fn reconfigured_dedup_window_and_backlog_cap_apply_at_once() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let n = setup(&e, vec![target(&url, None, &[])], 0, opts()).await;
    let same = || event(EventKind::InboundBlocked, "k", Category::Jailbreak);
    e.sink.publish(&same()).await;
    e.sink.publish(&same()).await;
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    assert_eq!(hits_of(&mock, "inbound.blocked"), 2, "dedup off");

    n.reconfigure(&notify_cfg(vec![target(&url, None, &[])], 300));
    e.sink.publish(&same()).await;
    e.sink.publish(&same()).await;
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    assert_eq!(hits_of(&mock, "inbound.blocked"), 3, "second one folded");
    e.handle.shutdown().await;

    // Backlog cap: 20 undeliverable rows survive the reload, the new cap
    // keeps 5 of them.
    let e = env().await;
    let (url, _mock) = mock_server(usize::MAX).await;
    let cfg = cfg_with(vec![target(&url, None, &[])], |c| c.rate_per_minute = 0);
    let o = NotifyOptions {
        breaker_threshold: 1,
        ..opts()
    };
    let n = setup_cfg(&e, &cfg, o).await;
    for i in 0..20 {
        e.sink.publish(&distinct(i)).await;
    }
    e.sink.flush().await.unwrap();
    n.process_due().await.unwrap();
    assert_eq!(n.stats().backlog_dropped, 0);
    n.reconfigure(&cfg_with(vec![target(&url, None, &[])], |c| {
        c.rate_per_minute = 0;
        c.max_pending_per_target = 5;
    }));
    n.process_due().await.unwrap();
    assert_eq!(n.stats().backlog_dropped, 15, "new cap, kept rows");
    e.handle.shutdown().await;
}

/// A target added by a reload with an explicit payload format is sent in
/// that format (the format map is part of the reloaded settings).
#[tokio::test]
async fn reconfigured_targets_use_their_payload_format() {
    let e = env().await;
    let (url, mock) = mock_server(0).await;
    let n = setup(&e, vec![], 0, opts()).await;
    let mut t = target(&url, None, &[]);
    t.format = Some(shield_config::NotifyFormat::Slack);
    let cfg = notify_cfg(vec![t], 0);
    e.sink
        .store()
        .sync_config_targets(&cfg.targets)
        .await
        .unwrap();
    n.reconfigure(&cfg);
    e.sink.publish(&distinct(1)).await;
    e.sink.flush().await.unwrap();
    assert_eq!(n.process_due().await.unwrap(), 1);
    let body = mock.hits.lock().unwrap()[0].1.clone();
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["text"].is_string(), "slack body: {body}");
    e.handle.shutdown().await;
}
