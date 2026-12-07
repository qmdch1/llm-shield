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
            ..Default::default()
        },
    )
}

/// Like [`ab`] with whole-key blocking (`block_shared_keys: true`).
fn ab_keys(c: &AutoBlockConfig, clock: &ManualClock) -> AutoBlock {
    AutoBlock::with_options(
        c,
        None,
        AutoBlockOptions {
            strike_threshold: 3,
            clock: Arc::new(clock.clone()),
            block_shared_keys: true,
            ..Default::default()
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
    let b = ab(&cfg(&BASE.replace("window: 24h", "window: 30d")), &clock);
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
        let mins = info.until.map(|u| (u - clock.now()).whole_minutes());
        levels.push((info.level, mins));
        // Re-offend only after the block ended.
        clock.advance(Duration::from_secs(mins.unwrap_or(0) as u64 * 60 + 1));
    }
    // Automatic escalation stops at the last timed step (24h): the
    // `manual` (indefinite) step needs an admin.
    assert_eq!(
        levels,
        vec![
            (1, Some(10)),
            (2, Some(60)),
            (3, Some(1440)),
            (3, Some(1440)),
            (3, Some(1440))
        ]
    );
    assert!(b.is_blocked(&s).await.is_none(), "last block expired");
}

/// OPS-1: while a principal is blocked, further violations do not
/// re-apply the block (no new block row / `principal.quarantined`), do
/// not escalate, and are counted as suppressed hits on the block.
#[tokio::test]
async fn violations_while_blocked_are_suppressed_not_reapplied() {
    let dir = tempfile::tempdir().unwrap();
    let hcfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    let clock = ManualClock::fixed();
    let (sink, handle) = shield_history::start_with(
        &hcfg,
        HistoryOptions {
            retention_interval: None,
            clock: Arc::new(clock.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let b = AutoBlock::with_options(
        &cfg(BASE),
        Some(sink.clone()),
        AutoBlockOptions {
            clock: Arc::new(clock.clone()),
            ..Default::default()
        },
    );
    let s = src("192.168.0.77", None, None);
    let v = viol(s.clone(), Stage::Transport, instant(Stage::Transport));
    assert_eq!(b.record_violation(&v).await.unwrap().level, 1);
    for _ in 0..500 {
        assert!(b.record_violation(&v).await.is_none());
        assert!(b.record_auth_failure(&s).await.is_none());
    }
    let e = b.active_entries();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].info.level, 1, "no escalation while blocked");
    assert!(e[0].suppressed_hits >= 500, "{}", e[0].suppressed_hits);
    sink.flush().await.unwrap();
    let hist = sink.store().block_history(None, None, None).await.unwrap();
    assert_eq!(hist.items.len(), 1, "one block row, not one per violation");
    // After expiry the next offence escalates by one level.
    clock.advance(Duration::from_secs(11 * 60));
    assert_eq!(b.record_violation(&v).await.unwrap().level, 2);
    handle.shutdown().await;
}

/// OPS-2: one client misusing a shared API key (no signed user) does not
/// get the key blocked for everyone, only that key from that client IP.
#[tokio::test]
async fn shared_key_is_blocked_only_from_the_offending_ip() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock);
    let bad = src("192.168.3.3", Some("default"), None);
    let info = b
        .record_violation(&viol(
            bad.clone(),
            Stage::Transport,
            instant(Stage::Transport),
        ))
        .await
        .expect("blocked");
    assert_eq!(info.target, Principal::Key("default".into()));
    assert!(b.is_blocked(&bad).await.is_some());
    // Everyone else with the key keeps working, and the IP without the key too.
    assert!(b
        .is_blocked(&src("192.168.3.4", Some("default"), None))
        .await
        .is_none());
    assert!(b
        .is_blocked(&src("192.168.3.3", Some("other"), None))
        .await
        .is_none());
    let e = b.active_entries();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].scope, shield_block::BlockScope::KeyFromIp);
    assert_eq!(e[0].ip, Some("192.168.3.3".parse().unwrap()));
    // From a trusted proxy / never-block address only the request is rejected.
    let via_proxy = src("10.0.9.5", Some("default"), None);
    assert!(b
        .record_violation(&viol(
            via_proxy.clone(),
            Stage::Transport,
            instant(Stage::Transport)
        ))
        .await
        .is_none());
    assert!(b.is_blocked(&via_proxy).await.is_none());
    // Releasing the key releases its key-from-IP blocks.
    assert!(b
        .release(&Principal::Key("default".into()), "admin", None)
        .is_some());
    assert!(b.is_blocked(&bad).await.is_none());
    // A signed user behind the key is blocked as the user.
    let u = src("192.168.3.3", Some("default"), Some("kim"));
    let info = b
        .record_violation(&viol(u, Stage::Transport, instant(Stage::Transport)))
        .await
        .unwrap();
    assert_eq!(info.target, Principal::User("kim".into()));
    // Opt-in: whole-key blocking.
    let b = ab_keys(&cfg(BASE), &clock);
    b.record_violation(&viol(bad, Stage::Transport, instant(Stage::Transport)))
        .await
        .unwrap();
    assert!(b
        .is_blocked(&src("192.168.3.4", Some("default"), None))
        .await
        .is_some());
}

/// OPS-2: `max_auto_level` caps automatic escalation; an explicit value
/// may reach the `manual` step.
#[tokio::test]
async fn max_auto_level_is_configurable() {
    let clock = ManualClock::fixed();
    let c = cfg(&BASE.replace("window: 24h", "window: 30d"));
    let mk = |max| {
        AutoBlock::with_options(
            &c,
            None,
            AutoBlockOptions {
                clock: Arc::new(clock.clone()),
                max_auto_level: max,
                ..Default::default()
            },
        )
    };
    let s = src("192.168.4.4", None, None);
    let v = viol(s.clone(), Stage::Transport, instant(Stage::Transport));
    let b = mk(Some(1));
    for _ in 0..3 {
        let i = b.record_violation(&v).await.unwrap();
        assert_eq!(i.level, 1);
        clock.advance(Duration::from_secs(11 * 60));
    }
    let b = mk(Some(4));
    let mut last = None;
    for _ in 0..4 {
        last = b.record_violation(&v).await;
        clock.advance(Duration::from_secs(25 * 3600 - 60));
    }
    let last = last.unwrap();
    assert_eq!((last.level, last.until), (4, None));
    // Only manual steps configured: automatic blocks are still bounded.
    let c = cfg("escalation: [manual]\ninstant_triggers: [admin_endpoint_probe]\n");
    let b = AutoBlock::with_options(
        &c,
        None,
        AutoBlockOptions {
            clock: Arc::new(clock.clone()),
            ..Default::default()
        },
    );
    let i = b.record_violation(&v).await.unwrap();
    assert_eq!(i.level, 1);
    assert!(i.until.is_some());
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
    let b = ab_keys(&cfg(BASE), &clock);
    let s = src("192.168.0.9", Some("team-a"), None);
    let v = viol(s.clone(), Stage::RequestPrompt, prob());
    // Separate attempts (identical repeats within a minute count once).
    assert!(b.record_violation(&v).await.is_none());
    clock.advance(Duration::from_secs(61));
    assert!(b.record_violation(&v).await.is_none());
    clock.advance(Duration::from_secs(61));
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
        block_shared_keys: true,
        ..Default::default()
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

#[tokio::test]
async fn ipv6_rotation_inside_a_64_is_aggregated() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock);
    // Auth failures from three different addresses of one /64.
    for host in [
        "2001:db8:5:6::1",
        "2001:db8:5:6::abcd",
        "2001:db8:5:6:ffff::9",
    ] {
        let _ = b.record_auth_failure(&src(host, None, None)).await;
    }
    let info = b
        .is_blocked(&src("2001:db8:5:6:1234::77", None, None))
        .await
        .expect("whole /64 blocked for unauthenticated requests");
    assert_eq!(
        info.target,
        Principal::Ip("2001:db8:5:6::".parse().unwrap())
    );
    // A neighbouring /64 is not affected.
    assert!(b
        .is_blocked(&src("2001:db8:5:7::1", None, None))
        .await
        .is_none());

    // Strikes aggregate too: probabilistic findings from rotating addresses
    // (legacy IP policy: three strikes; separate attempts).
    let c = cfg("identity_priority: [ip]\nescalation: [10m]\nshared_ip_policy: block\n");
    let b = ab(&c, &clock);
    let mut last = None;
    for host in ["2001:db8:9:9::1", "2001:db8:9:9::2", "2001:db8:9:9::3"] {
        last = b
            .record_violation(&viol(src(host, None, None), Stage::RequestPrompt, prob()))
            .await;
        clock.advance(Duration::from_secs(61));
    }
    assert_eq!(last.expect("third strike blocks").strike_count, 3);

    // Release with any address of the prefix.
    assert!(b
        .release(
            &Principal::Ip("2001:db8:9:9::42".parse().unwrap()),
            "admin",
            None
        )
        .is_some());
    assert!(b
        .is_blocked(&src("2001:db8:9:9::1", None, None))
        .await
        .is_none());
}

#[tokio::test]
async fn unauthenticated_probes_from_shared_nat_do_not_block_valid_keys() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock);
    let nat = "198.51.100.7";
    // Unauthenticated admin-path probe (instant trigger) and brute force.
    let info = b
        .record_violation(&viol(
            src(nat, None, None),
            Stage::Transport,
            instant(Stage::Transport),
        ))
        .await
        .expect("probe blocks unauthenticated traffic");
    assert_eq!(info.target, Principal::Ip(nat.parse().unwrap()));
    for _ in 0..3 {
        let _ = b.record_auth_failure(&src(nat, None, None)).await;
    }
    // Unauthenticated requests from the NAT IP are blocked...
    assert!(b.is_blocked(&src(nat, None, None)).await.is_some());
    // ...but a request that authenticated with a valid key / user is not.
    assert!(b
        .is_blocked(&src(nat, Some("team-a"), None))
        .await
        .is_none());
    assert!(b.is_blocked(&src(nat, None, Some("kim"))).await.is_none());
    let scopes: Vec<_> = b.active_entries().into_iter().map(|e| e.scope).collect();
    assert_eq!(scopes, vec![shield_block::BlockScope::Unauthenticated]);

    // An authenticated key misbehaving is blocked on its own evidence only.
    let info = b
        .record_violation(&viol(
            src(nat, Some("team-b"), None),
            Stage::Transport,
            instant(Stage::Transport),
        ))
        .await
        .unwrap();
    assert_eq!(info.target, Principal::Key("team-b".into()));
    assert!(b
        .is_blocked(&src(nat, Some("team-b"), None))
        .await
        .is_some());
    assert!(b
        .is_blocked(&src(nat, Some("team-a"), None))
        .await
        .is_none());

    // A manual (admin) IP block applies to everyone behind the IP.
    b.block_manual(Principal::Ip(nat.parse().unwrap()), None, "ops", None);
    assert!(b
        .is_blocked(&src(nat, Some("team-a"), None))
        .await
        .is_some());
    let r = b
        .release(&Principal::Ip(nat.parse().unwrap()), "ops", None)
        .unwrap();
    assert!(r.level >= 1);
    assert!(b.is_blocked(&src(nat, None, None)).await.is_none());
    assert!(b
        .is_blocked(&src(nat, Some("team-a"), None))
        .await
        .is_none());
}

#[tokio::test]
async fn state_maps_are_capped() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock).with_max_tracked(100);
    for i in 0..1000u32 {
        let ip = format!("2001:db8:{:x}:{:x}::1", i / 256, i % 256);
        let _ = b.record_auth_failure(&src(&ip, None, None)).await;
        let _ = b
            .record_violation(&viol(
                src(&format!("203.0.{}.{}", i / 256, i % 256), None, None),
                Stage::RequestPrompt,
                prob(),
            ))
            .await;
    }
    let (active, strikes, blocks, auth) = b.tracked();
    assert!(strikes <= 100, "strikes {strikes}");
    assert!(blocks <= 100, "blocks {blocks}");
    assert!(auth <= 100, "auth {auth}");
    assert!(active <= 100, "active {active}");
}

#[tokio::test]
async fn unauthenticated_ip_blocks_restore_with_scope() {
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
        block_shared_keys: true,
        ..Default::default()
    };
    let s = src("192.0.2.50", None, None);
    {
        let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
        let b = AutoBlock::with_options(&c, Some(sink.clone()), opts.clone());
        b.record_violation(&viol(
            s.clone(),
            Stage::Transport,
            instant(Stage::Transport),
        ))
        .await
        .unwrap();
        sink.flush().await.unwrap();
        let rows = sink.store().active_blocks().await.unwrap();
        assert_eq!(rows[0].target, "unauth-ip:192.0.2.50");
        handle.shutdown().await;
    }
    let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
    let b = AutoBlock::with_options(&c, Some(sink.clone()), opts);
    assert_eq!(b.restore().await.unwrap(), 1);
    assert!(b.is_blocked(&s).await.is_some());
    assert!(b
        .is_blocked(&src("192.0.2.50", Some("team-a"), None))
        .await
        .is_none());
    handle.shutdown().await;
}

/// A dual-stack listener reports IPv4 clients as `::ffff:a.b.c.d`:
/// `never_block_ip` / `trusted_proxies` written as IPv4 (or in mapped form)
/// must still exempt them, and blocks land on the IPv4 bucket.
#[tokio::test]
async fn mapped_ipv4_clients_follow_ipv4_lists() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(BASE), &clock);
    assert_eq!(b.resolve_target(&src("::ffff:10.0.1.20", None, None)), None);
    assert_eq!(b.resolve_target(&src("::ffff:10.0.9.5", None, None)), None);
    let v = viol(
        src("::ffff:10.0.1.20", None, None),
        Stage::Transport,
        instant(Stage::Transport),
    );
    assert!(b.record_violation(&v).await.is_none(), "never_block_ip");
    assert!(b
        .record_auth_failure(&src("::ffff:10.0.9.5", None, None))
        .await
        .is_none());

    // Lists written in mapped form exempt plain IPv4 clients.
    let mapped = cfg(r#"
never_block_ip: ["::ffff:10.0.1.0/120"]
trusted_proxies: ["::ffff:10.0.9.5/128"]
instant_triggers: [admin_endpoint_probe]
escalation: [10m, manual]
"#);
    let b = ab(&mapped, &clock);
    assert_eq!(b.resolve_target(&src("10.0.1.20", None, None)), None);
    assert_eq!(b.resolve_target(&src("10.0.9.5", None, None)), None);
    let v = viol(
        src("10.0.1.20", None, None),
        Stage::Transport,
        instant(Stage::Transport),
    );
    assert!(b.record_violation(&v).await.is_none());

    // Not exempt: a mapped client is blocked under its IPv4 address, and
    // the block applies to both spellings.
    let v = viol(
        src("::ffff:192.0.2.9", None, None),
        Stage::Transport,
        instant(Stage::Transport),
    );
    let info = b.record_violation(&v).await.expect("instant block");
    assert_eq!(
        info.target,
        Principal::Ip("192.0.2.9".parse::<IpAddr>().unwrap())
    );
    assert!(b.is_blocked(&src("192.0.2.9", None, None)).await.is_some());
    assert!(b
        .is_blocked(&src("::ffff:192.0.2.9", None, None))
        .await
        .is_some());
}

/// Absurdly long `window` / escalation steps never panic (the chrono based
/// code panicked when `now - window` or `now + step` left its date range):
/// the arithmetic clamps to the supported range. A step above `i64::MAX`
/// milliseconds still counts as zero, as it did with chrono.
#[tokio::test]
async fn huge_window_and_steps_clamp_instead_of_panicking() {
    let clock = ManualClock::fixed();
    let huge = BASE
        .replace("window: 24h", "window: 9999999999999s")
        .replace(
            "escalation: [10m, 1h, 24h, manual]",
            "escalation: [1s, 18446744073709551s, 99999999999999s]",
        );
    let b = ab(&cfg(&huge), &clock);
    let s = src("192.168.0.8", None, None);
    let mut untils = Vec::new();
    for _ in 0..3 {
        let info = b
            .record_violation(&viol(
                s.clone(),
                Stage::Transport,
                instant(Stage::Transport),
            ))
            .await
            .expect("blocked");
        untils.push((info.level, info.until.map(|u| u - clock.now())));
        clock.advance(Duration::from_secs(120));
    }
    assert_eq!(
        untils[0],
        (1, Some(shield_core::datetime::SignedDuration::seconds(1)))
    );
    assert_eq!(
        untils[1],
        (2, Some(shield_core::datetime::SignedDuration::ZERO))
    );
    assert_eq!(untils[2].0, 3);
    let info = b.is_blocked(&s).await.expect("still blocked");
    assert_eq!(info.until, Some(shield_core::datetime::MAX));
}
