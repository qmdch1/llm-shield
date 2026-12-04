use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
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
}

async fn hook(State(m): State<Mock>, headers: HeaderMap, body: String) -> StatusCode {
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
    assert_eq!(ts, e.clock.now().timestamp());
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
    let until = chrono::Utc::now() + chrono::Duration::hours(1);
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
