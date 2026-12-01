use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use shield_block::{AutoBlock, AutoBlockOptions};
use shield_config::{AutoBlockConfig, HistoryConfig};
use shield_core::{BlockList, Category, Finding, Method, Principal, Source, Stage, Violation};
use shield_history::{Clock, HistoryOptions, ManualClock};

fn cfg(yaml: &str) -> AutoBlockConfig {
    serde_yaml::from_str(yaml).unwrap()
}

const BASE: &str = r#"
never_block_ip: ["10.0.1.0/24"]
trusted_proxies: ["10.0.9.5/32"]
instant_triggers: [admin_endpoint_probe, special_token_injection, auth_bruteforce]
escalation: [10m, 1h, 24h, manual]
window: 24h
auth_failure_threshold: 3
"#;

fn ab(c: &AutoBlockConfig, clock: &ManualClock) -> AutoBlock {
    AutoBlock::with_options(
        c,
        None,
        AutoBlockOptions {
            strike_threshold: 3,
            clock: Arc::new(clock.clone()),
        },
    )
}

fn src(ip: &str, key: Option<&str>, user: Option<&str>) -> Source {
    let mut s = Source::from_peer(ip.parse::<IpAddr>().unwrap());
    s.key_id = key.map(Into::into);
    s.user_id = user.map(Into::into);
    s
}

fn instant(stage: Stage) -> Finding {
    Finding::deterministic("t", "admin_endpoint_probe", Category::AdminEndpointProbe)
        .with_stage(stage)
}

fn prob() -> Finding {
    Finding::new(
        "t",
        "instruction_override",
        Category::PromptInjection,
        Method::Probabilistic,
        0.8,
    )
}

fn viol(source: Source, stage: Stage, f: Finding) -> Violation {
    Violation {
        request_id: None,
        source,
        stage,
        findings: vec![f],
        enforced: true,
    }
}

#[tokio::test]
async fn instant_trigger_escalates_through_steps() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock);
    let s = src("192.168.0.7", None, None);
    let mut levels = Vec::new();
    for _ in 0..5 {
        let info = b
            .record_violation(&viol(
                s.clone(),
                Stage::Transport,
                instant(Stage::Transport),
            ))
            .await
            .expect("blocked");
        assert_eq!(info.target, Principal::Ip(s.client_ip));
        levels.push((
            info.level,
            info.until.map(|u| (u - clock.now()).num_minutes()),
        ));
    }
    assert_eq!(
        levels,
        vec![
            (1, Some(10)),
            (2, Some(60)),
            (3, Some(1440)),
            (4, None),
            (5, None)
        ]
    );
    assert!(b.is_blocked(&s).await.is_some());
}

#[tokio::test]
async fn block_expires_and_window_resets_escalation() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock);
    let s = src("192.168.0.8", None, None);
    let v = viol(s.clone(), Stage::Transport, instant(Stage::Transport));
    assert_eq!(b.record_violation(&v).await.unwrap().level, 1);
    clock.advance(Duration::from_secs(11 * 60));
    assert!(b.is_blocked(&s).await.is_none(), "10m block expired");
    assert_eq!(b.record_violation(&v).await.unwrap().level, 2);
    clock.advance(Duration::from_secs(25 * 3600));
    assert_eq!(b.record_violation(&v).await.unwrap().level, 1);
}

#[tokio::test]
async fn probabilistic_findings_accumulate_strikes() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock);
    let s = src("192.168.0.9", Some("team-a"), None);
    let v = viol(s.clone(), Stage::RequestPrompt, prob());
    assert!(b.record_violation(&v).await.is_none());
    assert!(b.record_violation(&v).await.is_none());
    let info = b.record_violation(&v).await.expect("third strike blocks");
    assert_eq!(info.strike_count, 3);
    assert_eq!(info.target, Principal::Key("team-a".into()));
    // Another IP using the same key is blocked too; the IP alone is not.
    assert!(b
        .is_blocked(&src("192.168.0.10", Some("team-a"), None))
        .await
        .is_some());
    assert!(b
        .is_blocked(&src("192.168.0.9", None, None))
        .await
        .is_none());
}

#[tokio::test]
async fn identity_priority_and_never_block() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock);
    // user > key > ip
    assert_eq!(
        b.resolve_target(&src("192.168.0.1", Some("k"), Some("kim"))),
        Some(Principal::User("kim".into()))
    );
    assert_eq!(
        b.resolve_target(&src("192.168.0.1", Some("k"), None)),
        Some(Principal::Key("k".into()))
    );
    // never_block_ip / trusted proxy without user or key: nobody to block.
    assert_eq!(b.resolve_target(&src("10.0.1.20", None, None)), None);
    assert_eq!(b.resolve_target(&src("10.0.9.5", None, None)), None);
    let v = viol(
        src("10.0.1.20", None, None),
        Stage::Transport,
        instant(Stage::Transport),
    );
    assert!(b.record_violation(&v).await.is_none());
    // App server IP with a signed user: the user is blocked, not the IP.
    let s = src("10.0.1.20", None, Some("lee"));
    let info = b
        .record_violation(&viol(s, Stage::Transport, instant(Stage::Transport)))
        .await
        .unwrap();
    assert_eq!(info.target, Principal::User("lee".into()));
    assert!(b.is_blocked(&src("10.0.1.20", None, None)).await.is_none());
    assert!(b
        .is_blocked(&src("10.0.1.20", None, Some("lee")))
        .await
        .is_some());
}

#[tokio::test]
async fn exempt_stages_canary_and_shadow() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock);
    let s = src("192.168.0.20", None, None);
    // Indirect injection from a RAG document / tool result: the requester may be a victim.
    for stage in [Stage::RagContext, Stage::ToolResult] {
        assert!(b
            .record_violation(&viol(s.clone(), stage, instant(stage)))
            .await
            .is_none());
    }
    // Canary leak never auto-blocks.
    let canary =
        Finding::deterministic("dlp", "canary", Category::Canary).with_stage(Stage::ResponseFinal);
    for _ in 0..5 {
        assert!(b
            .record_violation(&viol(s.clone(), Stage::ResponseFinal, canary.clone()))
            .await
            .is_none());
    }
    // Not enforced (shadow request) does not count.
    let mut v = viol(s.clone(), Stage::Transport, instant(Stage::Transport));
    v.enforced = false;
    assert!(b.record_violation(&v).await.is_none());

    // Shadow mode: never blocks.
    let mut c = cfg(BASE);
    c.mode = shield_config::Mode::Shadow;
    let sh = ab(&c, &clock);
    let v = viol(s.clone(), Stage::Transport, instant(Stage::Transport));
    assert!(sh.record_violation(&v).await.is_none());
    assert!(sh.is_blocked(&s).await.is_none());
}

#[tokio::test]
async fn auth_failures_and_release() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock);
    let s = src("192.168.0.30", None, None);
    assert!(b.record_auth_failure(&s).await.is_none());
    assert!(b.record_auth_failure(&s).await.is_none());
    let info = b.record_auth_failure(&s).await.unwrap();
    assert_eq!(info.target, Principal::Ip(s.client_ip));
    assert!(b
        .record_auth_failure(&src("10.0.1.1", None, None))
        .await
        .is_none());
    assert_eq!(b.active().len(), 1);
    let r = b.release(&info.target, "admin", None).unwrap();
    assert_eq!(r.level, 1);
    assert!(b.is_blocked(&s).await.is_none());
    assert!(b.release(&info.target, "admin", None).is_none());
}

#[tokio::test]
async fn blocks_persist_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let hcfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    let clock = ManualClock::fixed();
    let hopts = || HistoryOptions {
        retention_interval: None,
        clock: Arc::new(clock.clone()),
        ..Default::default()
    };
    let c = cfg(BASE);
    let opts = AutoBlockOptions {
        strike_threshold: 3,
        clock: Arc::new(clock.clone()),
    };
    let s = src("192.168.0.40", Some("team-b"), None);
    {
        let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
        let b = AutoBlock::with_options(&c, Some(sink.clone()), opts.clone());
        let v = viol(s.clone(), Stage::Transport, instant(Stage::Transport));
        b.record_violation(&v).await.unwrap();
        sink.flush().await.unwrap();
        let rows = sink.store().active_blocks().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target, "key:team-b");
        handle.shutdown().await;
    }
    let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
    let b = AutoBlock::with_options(&c, Some(sink.clone()), opts);
    assert_eq!(b.restore().await.unwrap(), 1);
    assert!(b.is_blocked(&s).await.is_some());
    // Escalation continues from the restored history.
    clock.advance(Duration::from_secs(15 * 60));
    let v = viol(s.clone(), Stage::Transport, instant(Stage::Transport));
    assert_eq!(b.record_violation(&v).await.unwrap().level, 2);
    b.release(&Principal::Key("team-b".into()), "admin", Some("ok".into()));
    sink.flush().await.unwrap();
    assert!(sink.store().active_blocks().await.unwrap().is_empty());
    let hist = sink
        .store()
        .block_history(Some("key:team-b"), None, None)
        .await
        .unwrap();
    let actions: Vec<_> = hist.items.iter().map(|r| r.action.as_str()).collect();
    assert!(actions.contains(&"released"));
    handle.shutdown().await;
}
