//! OPS-3 production robustness: only attacks are strikes, shared-IP
//! caution, operator allowlists, retry de-duplication, release resets
//! escalation, bounded block persistence.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shield_block::{
    counts_as_strike, AutoBlock, AutoBlockOptions, NON_STRIKE_DETECTORS, NON_STRIKE_RULES,
};
use shield_config::{AutoBlockConfig, HistoryConfig};
use shield_core::{BlockList, Category, Finding, Method, Principal, Source, Stage, Violation};
use shield_history::{HistoryOptions, HistorySink, ManualClock};

// ------------------------------------------------------------ fixtures

const BASE: &str = r#"
never_block_ip: ["10.0.1.0/24"]
trusted_proxies: ["10.0.9.5/32"]
instant_triggers: [admin_endpoint_probe, special_token_injection]
escalation: [10m, 1h, 24h, manual]
window: 24h
auth_failure_threshold: 3
"#;

fn cfg(extra: &str) -> AutoBlockConfig {
    serde_yaml::from_str(&format!("{BASE}{extra}")).unwrap()
}

fn ab(c: &AutoBlockConfig, clock: &ManualClock) -> AutoBlock {
    ab_hist(c, clock, None)
}

fn ab_hist(c: &AutoBlockConfig, clock: &ManualClock, h: Option<Arc<HistorySink>>) -> AutoBlock {
    AutoBlock::with_options(
        c,
        h,
        AutoBlockOptions {
            strike_threshold: c.strike_threshold,
            clock: Arc::new(clock.clone()),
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

/// A client address taken from `X-Forwarded-For` of the trusted proxy.
fn via_proxy(client: &str, key: Option<&str>) -> Source {
    let mut s = src("10.0.9.5", key, None);
    s.client_ip = client.parse().unwrap();
    s.forwarded_chain = vec![client.to_string()];
    s
}

fn f(detector: &str, rule: &str, category: Category, stage: Stage) -> Finding {
    Finding::deterministic(detector, rule, category).with_stage(stage)
}

fn injection() -> Finding {
    Finding::new(
        "rules.injection",
        "instruction_override",
        Category::PromptInjection,
        Method::Probabilistic,
        0.9,
    )
}

fn special_token() -> Finding {
    f(
        "rules.injection",
        "special_token_injection",
        Category::SpecialTokenInjection,
        Stage::RequestPrompt,
    )
}

fn probe() -> Finding {
    f(
        "shield.proxy",
        "admin_endpoint_probe",
        Category::AdminEndpointProbe,
        Stage::Transport,
    )
}

fn viol(source: &Source, findings: Vec<Finding>) -> Violation {
    let stage = findings.first().map_or(Stage::RequestPrompt, |f| f.stage);
    Violation {
        request_id: None,
        source: source.clone(),
        stage: if stage == Stage::Transport {
            Stage::Transport
        } else {
            Stage::RequestPrompt
        },
        findings,
        enforced: true,
    }
}

/// Records `n` violations, `gap` apart; returns the first block.
async fn strikes(
    b: &AutoBlock,
    clock: &ManualClock,
    s: &Source,
    findings: &[Finding],
    n: usize,
    gap: Duration,
) -> Option<(usize, shield_core::BlockInfo)> {
    for i in 1..=n {
        if let Some(info) = b.record_violation(&viol(s, findings.to_vec())).await {
            return Some((i, info));
        }
        clock.advance(gap);
    }
    None
}

const MIN: Duration = Duration::from_secs(61);

/// The findings of item 1 that are not attacks, as the proxy builds them.
fn non_attacks() -> Vec<Finding> {
    vec![
        // (a) detector failures: fail-closed timeouts, guard outage, D114.
        Finding::new(
            "guard",
            "detector_failure",
            Category::DetectorFailure,
            Method::Deterministic,
            1.0,
        ),
        f(
            "guard",
            "guard_input_too_long",
            Category::DetectorFailure,
            Stage::RequestPrompt,
        ),
        f(
            "guard",
            "circuit_breaker_open",
            Category::DetectorFailure,
            Stage::RequestPrompt,
        ),
        f(
            "shield.proxy",
            "detect_budget_exhausted",
            Category::ResourceAbuse,
            Stage::RequestPrompt,
        ),
        // (b) risk engine (`risk_finding` in handler.rs).
        f(
            "shield.risk",
            "risk.cumulative",
            Category::Other("risk.cumulative".into()),
            Stage::RequestPrompt,
        ),
        f(
            "shield.risk",
            "risk.oracle",
            Category::Other("risk.oracle".into()),
            Stage::RequestPrompt,
        ),
        // (c) request shape / parameter policy.
        f(
            "shield.proxy",
            "server_owned_field",
            Category::ParamPolicy,
            Stage::Transport,
        ),
        f(
            "shield.proxy",
            "unknown_field",
            Category::ParamPolicy,
            Stage::Transport,
        ),
        f(
            "shield.tool_hygiene",
            "tool_max_rounds",
            Category::ResourceAbuse,
            Stage::RequestPrompt,
        ),
        f(
            "shield.tool_hygiene",
            "tool_max_declared",
            Category::ResourceAbuse,
            Stage::RequestPrompt,
        ),
        f(
            "shield.tool_hygiene",
            "tool_definition_changed",
            Category::Other("tool_definition".into()),
            Stage::RequestPrompt,
        ),
        f(
            "shield.toolguard",
            "tool_args_after_complete",
            Category::ProtocolViolation,
            Stage::ResponseChunk,
        ),
        f(
            "shield.proxy",
            "max_input_tokens",
            Category::ResourceAbuse,
            Stage::Transport,
        ),
        f(
            "shield.proxy",
            "json_syntax",
            Category::ProtocolViolation,
            Stage::Transport,
        ),
        // (d) third-party text: tool results, retrieved documents.
        injection().with_stage(Stage::ToolResult),
        injection().with_stage(Stage::RagContext),
        f(
            "rules.injection",
            "x",
            Category::IndirectInjection,
            Stage::RequestPrompt,
        ),
        // Model output / egress.
        injection().with_stage(Stage::ResponseFinal),
        f("egress", "x", Category::EgressViolation, Stage::Egress),
        // Data the user may handle; canary.
        f(
            "dlp",
            "rrn",
            Category::Pii("rrn".into()),
            Stage::RequestPrompt,
        ),
        f("dlp", "aws", Category::Secret, Stage::RequestPrompt),
        f("canary", "canary", Category::Canary, Stage::ResponseFinal),
    ]
}

// ------------------------------------------------- item 1: strike filter

#[test]
fn built_in_filter_keeps_attacks_and_drops_non_attacks() {
    for x in non_attacks() {
        assert!(!counts_as_strike(&x), "{} / {}", x.rule_id, x.category);
    }
    for x in [
        injection(),
        special_token(),
        probe(),
        f(
            "rules.jailbreak",
            "dan",
            Category::Jailbreak,
            Stage::RequestPrompt,
        ),
        f(
            "rules",
            "x",
            Category::SystemPromptExtraction,
            Stage::RequestPrompt,
        ),
        f(
            "rules",
            "x",
            Category::UnicodeTagSmuggling,
            Stage::RequestPrompt,
        ),
        f("rules", "x", Category::Obfuscation, Stage::RequestPrompt),
        f("proxy", "x", Category::HttpSmuggling, Stage::Transport),
        f("proxy", "x", Category::KnownExploit, Stage::Transport),
        f(
            "shield.proxy",
            "h2_stream_flood",
            Category::ResourceAbuse,
            Stage::Transport,
        ),
        f(
            "guard",
            "guard.S2",
            Category::Other("guard.S2".into()),
            Stage::RequestPrompt,
        ),
        f(
            "rules",
            "corp.codename",
            Category::Other("codename".into()),
            Stage::RequestPrompt,
        ),
    ] {
        assert!(counts_as_strike(&x), "{} / {}", x.rule_id, x.category);
    }
}

/// Every built-in rule id / detector id must still exist in the source
/// tree (outside this crate), so a renamed rule cannot silently start
/// counting as a strike again.
#[test]
fn non_strike_ids_exist_in_the_source_tree() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let mut files = Vec::new();
    collect_rs(&crates, &mut files);
    let sources: Vec<String> = files
        .iter()
        .filter(|p| {
            !p.components().any(|c| c.as_os_str() == "shield-block")
                && !p.components().any(|c| c.as_os_str() == "tests")
        })
        .map(|p| std::fs::read_to_string(p).unwrap())
        .collect();
    assert!(sources.len() > 20, "source tree not found under {crates:?}");
    for id in NON_STRIKE_RULES.iter().chain(NON_STRIKE_DETECTORS) {
        let lit = format!("\"{id}\"");
        assert!(
            sources.iter().any(|s| s.contains(&lit)),
            "{lit} is listed in shield_block::NON_STRIKE_RULES / NON_STRIKE_DETECTORS but no \
             longer appears in crates/: update the list"
        );
    }
    // Category names the filter matches by value.
    for lit in ["Category::Other(\"tool_definition\"", "\"risk.cumulative\""] {
        assert!(sources.iter().any(|s| s.contains(lit)), "{lit}");
    }
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// (a)-(d): none of these ever blocks anyone, however often, while a
/// genuine attack still does.
#[tokio::test]
async fn non_attack_findings_never_block() {
    let clock = ManualClock::fixed();
    // Even with no exempt stages configured.
    let b = ab(&cfg("no_auto_block_stages: []\n"), &clock);
    let principals = [
        src("192.0.2.10", None, None),                // unauthenticated IP
        src("192.0.2.11", Some("shared"), None),      // shared key
        src("192.0.2.12", Some("k"), Some("alice")),  // signed user
        via_proxy("198.51.100.4", Some("other-key")), // key via proxy
    ];
    for s in &principals {
        for x in non_attacks() {
            assert!(
                strikes(&b, &clock, s, std::slice::from_ref(&x), 12, MIN)
                    .await
                    .is_none(),
                "{} blocked {:?}",
                x.rule_id,
                s
            );
        }
    }
    assert!(b.active().is_empty());
    // The guard-outage scenario: every request of a user fails closed.
    let s = src("192.0.2.13", Some("k"), Some("bob"));
    let failure = non_attacks().remove(0);
    for _ in 0..50 {
        assert!(b
            .record_violation(&viol(&s, vec![failure.clone()]))
            .await
            .is_none());
    }
    // A genuine attack still blocks after three strikes; findings mixed
    // with a detector failure count through the attack.
    let (n, info) = strikes(&b, &clock, &s, &[failure, injection()], 5, MIN)
        .await
        .expect("attacks still block");
    assert_eq!(n, 3);
    assert_eq!(info.target, Principal::User("bob".into()));
}

#[tokio::test]
async fn no_strike_rules_extend_the_filter() {
    let clock = ManualClock::fixed();
    let b = ab(
        &cfg("no_strike_rules: [instruction_override, jailbreak]\n"),
        &clock,
    );
    let s = src("192.0.2.20", Some("k"), Some("carol"));
    let jb = f("r", "dan", Category::Jailbreak, Stage::RequestPrompt);
    assert!(strikes(&b, &clock, &s, &[injection()], 6, MIN)
        .await
        .is_none());
    assert!(strikes(&b, &clock, &s, &[jb], 6, MIN).await.is_none());
    assert!(strikes(&b, &clock, &s, &[special_token()], 1, MIN)
        .await
        .is_some());
}

// --------------------------------------------- item 2: shared principals

/// Auth off behind a chat front-end: every user shares one address.
#[tokio::test]
async fn shared_ip_needs_more_strikes_and_content_instants_are_strikes() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(""), &clock);
    let s = src("10.20.0.5", None, None);
    // A content instant trigger is one strike for an IP-only principal.
    assert!(b
        .record_violation(&viol(&s, vec![special_token()]))
        .await
        .is_none());
    clock.advance(MIN);
    let (n, info) = strikes(&b, &clock, &s, &[injection()], 20, MIN)
        .await
        .expect("blocked at ip_strike_threshold");
    assert_eq!(n + 1, 10, "default ip_strike_threshold is 10");
    assert_eq!(info.target, Principal::Ip(s.client_ip));
    // A key principal keeps the normal threshold and instant triggers.
    let k = src("10.20.0.6", Some("k"), Some("dave"));
    assert!(b
        .record_violation(&viol(&k, vec![special_token()]))
        .await
        .is_some());
    // Transport instant triggers (probes) still block an IP at once.
    let p = src("10.20.0.7", None, None);
    assert!(b.record_violation(&viol(&p, vec![probe()])).await.is_some());
    // Configurable.
    let b = ab(&cfg("ip_strike_threshold: 4\n"), &clock);
    let (n, _) = strikes(&b, &clock, &s, &[injection()], 10, MIN)
        .await
        .unwrap();
    assert_eq!(n, 4);
}

#[tokio::test]
async fn shared_ip_alert_only_and_legacy_block() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg("shared_ip_policy: alert_only\n"), &clock);
    let s = src("10.20.1.5", None, None);
    assert!(strikes(&b, &clock, &s, &[injection()], 30, MIN)
        .await
        .is_none());
    assert!(strikes(&b, &clock, &s, &[special_token()], 5, MIN)
        .await
        .is_none());
    // identity_priority resolving to the IP of authenticated requests too.
    let b2 = ab(
        &cfg("shared_ip_policy: alert_only\nidentity_priority: [ip]\n"),
        &clock,
    );
    let k = src("10.20.1.6", Some("k"), None);
    assert!(strikes(&b2, &clock, &k, &[injection()], 30, MIN)
        .await
        .is_none());
    // Probes still block.
    assert!(b.record_violation(&viol(&s, vec![probe()])).await.is_some());

    let b = ab(&cfg("shared_ip_policy: block\n"), &clock);
    let s = src("10.20.1.7", None, None);
    let (n, _) = strikes(&b, &clock, &s, &[injection()], 10, MIN)
        .await
        .unwrap();
    assert_eq!(n, 3, "v0.1.0 behaviour");
    let s = src("10.20.1.8", None, None);
    assert!(b
        .record_violation(&viol(&s, vec![special_token()]))
        .await
        .is_some());
}

/// A client address from X-Forwarded-For (trusted proxy) is never
/// escalated past level 1 automatically; a direct peer is.
#[tokio::test]
async fn forwarded_addresses_never_escalate_past_level_one() {
    let clock = ManualClock::fixed();
    let c: AutoBlockConfig =
        serde_yaml::from_str(&BASE.replace("window: 24h", "window: 30d")).unwrap();
    let b = ab(&c, &clock);
    let fwd = via_proxy("203.0.113.50", None);
    let direct = src("203.0.113.51", None, None);
    let mut lf = Vec::new();
    let mut ld = Vec::new();
    for _ in 0..3 {
        lf.push(
            b.record_violation(&viol(&fwd, vec![probe()]))
                .await
                .unwrap()
                .level,
        );
        ld.push(
            b.record_violation(&viol(&direct, vec![probe()]))
                .await
                .unwrap()
                .level,
        );
        clock.advance(Duration::from_secs(25 * 3600));
    }
    assert_eq!(lf, vec![1, 1, 1]);
    assert_eq!(ld, vec![1, 2, 3]);
}

#[tokio::test]
async fn never_block_keys_and_users_only_alert() {
    let clock = ManualClock::fixed();
    let c = cfg("never_block_keys: [owui-backend]\nnever_block_users: [ops-bot]\n");
    let b = ab(&c, &clock);
    // Exempt key without a user (shared front-end key): nothing blocked.
    let s = src("192.0.2.30", Some("owui-backend"), None);
    assert!(strikes(&b, &clock, &s, &[special_token()], 5, MIN)
        .await
        .is_none());
    // Exempt user: nothing blocked, whatever the key.
    let s = src("192.0.2.31", Some("k"), Some("ops-bot"));
    assert!(strikes(&b, &clock, &s, &[special_token()], 5, MIN)
        .await
        .is_none());
    assert!(b.active().is_empty());
    // A non-exempt signed user behind the exempt key is still blocked.
    let s = src("192.0.2.32", Some("owui-backend"), Some("mallory"));
    let info = b
        .record_violation(&viol(&s, vec![special_token()]))
        .await
        .unwrap();
    assert_eq!(info.target, Principal::User("mallory".into()));
    // identity_priority [ip]: an exempt key is not blocked via its address.
    let b = ab(
        &cfg(
            "never_block_keys: [owui-backend]\nidentity_priority: [ip]\nshared_ip_policy: block\n",
        ),
        &clock,
    );
    let s = src("192.0.2.33", Some("owui-backend"), None);
    assert!(strikes(&b, &clock, &s, &[special_token()], 5, MIN)
        .await
        .is_none());
    // Address blocks (here an admin block) never hit the exempt key; an
    // explicit block of the key itself does.
    b.block_manual(Principal::Ip(s.client_ip), None, "admin", None);
    assert!(b.is_blocked(&s).await.is_none());
    assert!(b
        .is_blocked(&src("192.0.2.33", Some("x"), None))
        .await
        .is_some());
    b.block_manual(Principal::Key("owui-backend".into()), None, "admin", None);
    assert!(b.is_blocked(&s).await.is_some());
}

/// An agent retrying the same rejected request is one strike per window.
#[tokio::test]
async fn retries_within_the_dedup_window_count_once() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(""), &clock);
    let s = src("192.0.2.40", Some("k"), Some("erin"));
    for _ in 0..20 {
        assert!(b
            .record_violation(&viol(&s, vec![injection()]))
            .await
            .is_none());
        clock.advance(Duration::from_secs(2));
    }
    // 40 s later still inside the window of the first strike: one strike.
    clock.advance(Duration::from_secs(25));
    // A different rule is a new strike...
    let jb = f("r", "dan", Category::Jailbreak, Stage::RequestPrompt);
    assert!(b
        .record_violation(&viol(&s, vec![jb.clone()]))
        .await
        .is_none());
    // ...and the same rule after the window is too: third strike.
    let info = b
        .record_violation(&viol(&s, vec![injection()]))
        .await
        .expect("third distinct strike blocks");
    assert_eq!(info.strike_count, 3);

    // `strike_dedup_window: 0s` disables de-duplication.
    let b = ab(&cfg("strike_dedup_window: 0s\n"), &clock);
    let s = src("192.0.2.41", Some("k"), Some("frank"));
    let (n, _) = strikes(&b, &clock, &s, &[injection()], 5, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(n, 3);
}

// ------------------------------------------------ item 4: recovery path

async fn history(
    dir: &Path,
    clock: &ManualClock,
) -> (Arc<HistorySink>, shield_history::HistoryHandle) {
    let hcfg = HistoryConfig {
        url: format!("sqlite://{}", dir.join("h.db").display()),
        ..Default::default()
    };
    shield_history::start_with(
        &hcfg,
        HistoryOptions {
            retention_interval: None,
            clock: Arc::new(clock.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn release_resets_escalation_and_strikes_also_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::fixed();
    let c = cfg("");
    let s = src("192.0.2.50", Some("k"), Some("gina"));
    let user = Principal::User("gina".into());
    {
        let (sink, handle) = history(dir.path(), &clock).await;
        let b = ab_hist(&c, &clock, Some(sink.clone()));
        let hit = || viol(&s, vec![special_token()]);
        assert_eq!(b.record_violation(&hit()).await.unwrap().level, 1);
        clock.advance(Duration::from_secs(11 * 60));
        assert_eq!(b.record_violation(&hit()).await.unwrap().level, 2);
        // Admin release: the next offence starts at level 1 again.
        assert_eq!(b.release(&user, "admin", None).unwrap().level, 2);
        assert!(b.is_blocked(&s).await.is_none());
        clock.advance(MIN);
        assert_eq!(b.record_violation(&hit()).await.unwrap().level, 1);
        clock.advance(MIN);
        assert_eq!(b.release(&user, "admin", None).unwrap().level, 1);
        sink.flush().await.unwrap();
        // The audit trail is kept.
        let hist = sink
            .store()
            .block_history(Some("user:gina"), None, None)
            .await
            .unwrap();
        let actions: Vec<&str> = hist.items.iter().map(|r| r.action.as_str()).collect();
        assert_eq!(
            actions,
            vec!["released", "blocked", "released", "blocked", "expired", "blocked"]
        );
        handle.shutdown().await;
    }
    // After a restart the release is honoured too.
    clock.advance(MIN);
    let (sink, handle) = history(dir.path(), &clock).await;
    let b = ab_hist(&c, &clock, Some(sink.clone()));
    assert_eq!(b.restore().await.unwrap(), 0);
    let info = b
        .record_violation(&viol(&s, vec![special_token()]))
        .await
        .unwrap();
    assert_eq!(info.level, 1, "escalation restarted after the release");
    handle.shutdown().await;
}

#[tokio::test]
async fn forgive_clears_strikes_without_a_block_and_runs_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::fixed();
    let (sink, handle) = history(dir.path(), &clock).await;
    let b = ab_hist(&cfg(""), &clock, Some(sink.clone()));
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let seen = seen.clone();
        let calls = calls.clone();
        b.add_release_hook(Arc::new(move |p: &Principal| {
            seen.lock().unwrap().push(p.to_string());
            calls.fetch_add(1, Ordering::SeqCst);
        }));
    }
    let s = src("192.0.2.60", Some("k"), Some("hank"));
    let user = Principal::User("hank".into());
    assert!(strikes(&b, &clock, &s, &[injection()], 2, MIN)
        .await
        .is_none());
    // No block: forgive resets the strikes and runs the hooks.
    let fg = b.forgive(&user, "admin", Some("client fixed".into()));
    assert!(fg.reset);
    assert_eq!(fg.released_level, None);
    assert_eq!(*seen.lock().unwrap(), vec!["user:hank".to_string()]);
    // Two more strikes do not block: the earlier ones are gone.
    assert!(strikes(&b, &clock, &s, &[injection()], 2, MIN)
        .await
        .is_none());
    let (_, info) = strikes(&b, &clock, &s, &[injection()], 1, MIN)
        .await
        .unwrap();
    assert_eq!(info.level, 1);
    // A release of an active block runs the hooks too; a release that
    // finds nothing (admin 404) does not.
    assert!(b.release(&user, "admin", None).is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(b.release(&user, "admin", None).is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    sink.flush().await.unwrap();
    let hist = sink
        .store()
        .block_history(Some("user:hank"), None, None)
        .await
        .unwrap();
    let actions: Vec<&str> = hist.items.iter().map(|r| r.action.as_str()).collect();
    assert_eq!(actions, vec!["released", "blocked", "forgiven"]);
    handle.shutdown().await;
}

/// Releasing an IP also resets its unauthenticated-IP / key-from-IP
/// escalation.
#[tokio::test]
async fn releasing_an_ip_forgives_its_scoped_keys() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(""), &clock);
    let anon = src("192.0.2.70", None, None);
    assert_eq!(
        b.record_violation(&viol(&anon, vec![probe()]))
            .await
            .unwrap()
            .level,
        1
    );
    clock.advance(Duration::from_secs(11 * 60));
    assert_eq!(
        b.record_violation(&viol(&anon, vec![probe()]))
            .await
            .unwrap()
            .level,
        2
    );
    b.release(&Principal::Ip(anon.client_ip), "admin", None)
        .unwrap();
    clock.advance(MIN);
    assert_eq!(
        b.record_violation(&viol(&anon, vec![probe()]))
            .await
            .unwrap()
            .level,
        1
    );
}

// ----------------------------------------------- item 5: persistence

#[tokio::test]
async fn evicted_blocks_delete_their_rows() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::fixed();
    let (sink, handle) = history(dir.path(), &clock).await;
    let b = ab_hist(&cfg(""), &clock, Some(sink.clone())).with_max_tracked(16);
    for i in 0..60u32 {
        let s = src(&format!("198.18.{}.{}", i / 200, i % 200 + 1), None, None);
        b.record_violation(&viol(&s, vec![probe()])).await.unwrap();
        clock.advance(Duration::from_secs(1));
    }
    let in_memory = b.tracked().0;
    assert!(in_memory <= 16, "{in_memory}");
    sink.flush().await.unwrap();
    let rows = sink.store().active_blocks().await.unwrap();
    assert_eq!(rows.len(), in_memory, "a row per in-memory block, no leak");
    let evicted = sink
        .store()
        .block_history(None, None, Some(500))
        .await
        .unwrap()
        .items
        .iter()
        .filter(|r| r.action == "evicted")
        .count();
    assert_eq!(evicted, 60 - in_memory);
    handle.shutdown().await;
}

#[tokio::test]
async fn restore_deletes_expired_rows_and_keeps_at_most_the_cap() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::fixed();
    let c = cfg("");
    {
        let (sink, handle) = history(dir.path(), &clock).await;
        let b = ab_hist(&c, &clock, Some(sink.clone()));
        // 40 unauthenticated-IP blocks (10 min), then a 2 h admin block
        // and an indefinite key block.
        for i in 0..40u32 {
            let s = src(&format!("198.19.0.{}", i + 1), None, None);
            b.record_violation(&viol(&s, vec![probe()])).await.unwrap();
        }
        clock.advance(Duration::from_secs(5 * 60));
        // 30 more, 5 minutes later.
        for i in 0..30u32 {
            let s = src(&format!("198.19.1.{}", i + 1), None, None);
            b.record_violation(&viol(&s, vec![probe()])).await.unwrap();
        }
        let now = shield_history::Clock::now(&clock);
        b.block_manual(
            Principal::Ip("198.19.9.9".parse().unwrap()),
            Some(now + shield_core::datetime::SignedDuration::hours(2)),
            "admin",
            None,
        );
        b.block_manual(Principal::Key("leaked".into()), None, "admin", None);
        sink.flush().await.unwrap();
        assert_eq!(sink.store().active_blocks().await.unwrap().len(), 72);
        handle.shutdown().await;
    }
    // Stopped for 7 minutes: the first 40 expired meanwhile.
    clock.advance(Duration::from_secs(7 * 60));
    let (sink, handle) = history(dir.path(), &clock).await;
    let b = ab_hist(&c, &clock, Some(sink.clone())).with_max_tracked(16);
    let n = b.restore().await.unwrap();
    assert_eq!(n, 16, "capped at the in-memory cap");
    let active = b.active_entries();
    // Hard blocks always come back.
    assert!(active
        .iter()
        .any(|e| e.info.target == Principal::Key("leaked".into())));
    assert!(active
        .iter()
        .any(|e| e.info.target == Principal::Ip("198.19.9.9".parse().unwrap())));
    sink.flush().await.unwrap();
    let rows = sink.store().active_blocks().await.unwrap();
    assert_eq!(rows.len(), 16, "expired and over-cap rows deleted");
    let hist = sink
        .store()
        .block_history(None, None, Some(1000))
        .await
        .unwrap()
        .items;
    let count = |a: &str| hist.iter().filter(|r| r.action == a).count();
    assert_eq!(count("expired"), 40);
    assert_eq!(count("evicted"), 30 - 14);
    handle.shutdown().await;
}
