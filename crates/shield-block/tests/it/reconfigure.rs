//! `AutoBlock::reconfigure` (configuration reload): new settings judge new
//! evidence; blocks, strikes and escalation history survive, and the
//! reload itself never blocks or releases anyone.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use shield_block::{AutoBlock, AutoBlockOptions};
use shield_config::AutoBlockConfig;
use shield_core::{BlockList, Category, Finding, Method, Principal, Source, Stage, Violation};
use shield_history::{Clock, ManualClock};

const BASE: &str = r#"
never_block_ip: ["10.0.1.0/24"]
instant_triggers: [admin_endpoint_probe]
escalation: [10m, 1h, 24h, manual]
window: 24h
strike_threshold: 3
"#;

fn cfg(extra: &str) -> AutoBlockConfig {
    serde_yaml::from_str(&format!("{BASE}{extra}")).unwrap()
}

/// `BASE` with `key: value` lines replaced (or added).
fn with(lines: &[(&str, &str)]) -> AutoBlockConfig {
    let mut out: Vec<String> = BASE
        .lines()
        .filter(|l| !lines.iter().any(|(k, _)| l.starts_with(&format!("{k}:"))))
        .map(str::to_string)
        .collect();
    for (k, v) in lines {
        out.push(format!("{k}: {v}"));
    }
    serde_yaml::from_str(&out.join("\n")).unwrap()
}

fn ab(c: &AutoBlockConfig, clock: &ManualClock) -> AutoBlock {
    AutoBlock::with_options(
        c,
        None,
        AutoBlockOptions {
            strike_threshold: c.strike_threshold,
            clock: Arc::new(clock.clone()),
            ..Default::default()
        },
    )
}

fn user(name: &str) -> Source {
    let mut s = Source::from_peer("192.0.2.10".parse::<IpAddr>().unwrap());
    s.key_id = Some("app".into());
    s.user_id = Some(name.into());
    s
}

fn injection(rule: &str) -> Finding {
    Finding::new(
        "t",
        rule,
        Category::PromptInjection,
        Method::Probabilistic,
        0.8,
    )
}

fn viol(source: &Source, f: Finding) -> Violation {
    Violation {
        request_id: None,
        source: source.clone(),
        stage: Stage::RequestPrompt,
        findings: vec![f],
        enforced: true,
    }
}

/// One strike (a distinct rule each time, so the de-duplication window
/// never folds two of them).
async fn strike(b: &AutoBlock, s: &Source, n: &mut u32) -> Option<shield_core::BlockInfo> {
    *n += 1;
    b.record_violation(&viol(s, injection(&format!("rule_{n}"))))
        .await
}

#[tokio::test]
async fn a_lowered_threshold_applies_at_the_next_strike_not_at_reload() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(""), &clock);
    let alice = user("alice");
    let mut n = 0;
    assert!(strike(&b, &alice, &mut n).await.is_none());
    assert!(strike(&b, &alice, &mut n).await.is_none());

    b.reconfigure(&with(&[("strike_threshold", "2")]));
    // Not retroactive: two strikes reached the new threshold, but the
    // reload itself blocks nobody.
    assert!(b.is_blocked(&alice).await.is_none());
    assert_eq!(b.tracked().1, 1, "the strikes are kept");
    // The next strike is judged against the new threshold with the kept
    // strikes: 3 >= 2.
    let info = strike(&b, &alice, &mut n).await.expect("blocked");
    assert_eq!(info.target, Principal::User("alice".into()));
    assert_eq!(info.strike_count, 3);
    assert!(b.is_blocked(&alice).await.is_some());
}

#[tokio::test]
async fn a_raised_threshold_keeps_strikes_and_active_blocks() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(""), &clock);
    let (alice, bob) = (user("alice"), user("bob"));
    let mut n = 0;
    for _ in 0..3 {
        strike(&b, &alice, &mut n).await;
    }
    let blocked = b.is_blocked(&alice).await.expect("alice blocked");
    for _ in 0..2 {
        assert!(strike(&b, &bob, &mut n).await.is_none());
    }

    b.reconfigure(&with(&[("strike_threshold", "5")]));
    // The active block is unchanged (level, expiry, strike count).
    assert_eq!(b.is_blocked(&alice).await, Some(blocked.clone()));
    assert_eq!(b.active().len(), 1);
    // Bob's two strikes still count: three more reach 5.
    assert!(strike(&b, &bob, &mut n).await.is_none());
    assert!(strike(&b, &bob, &mut n).await.is_none());
    let info = strike(&b, &bob, &mut n).await.expect("bob blocked at 5");
    assert_eq!(info.strike_count, 5);
}

#[tokio::test]
async fn a_new_escalation_ladder_applies_to_the_next_block_at_the_kept_level() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(""), &clock);
    let alice = user("alice");
    let mut n = 0;
    for _ in 0..3 {
        strike(&b, &alice, &mut n).await;
    }
    let first = b.is_blocked(&alice).await.expect("blocked");
    assert_eq!(first.level, 1);
    assert_eq!(
        (first.until.unwrap() - clock.now()).whole_minutes(),
        10,
        "old ladder"
    );

    b.reconfigure(&with(&[("escalation", "[30m, 2h, 48h, manual]")]));
    assert_eq!(
        b.is_blocked(&alice).await.unwrap().until,
        first.until,
        "the active block keeps its expiry"
    );
    // After it ends, the next strike blocks again at once (the three
    // strikes are kept within the window), at level 2 (escalation history
    // kept) of the new ladder.
    clock.advance(Duration::from_secs(11 * 60));
    assert!(b.is_blocked(&alice).await.is_none());
    let next = strike(&b, &alice, &mut n).await.expect("blocked again");
    assert_eq!(next.level, 2);
    assert_eq!((next.until.unwrap() - clock.now()).whole_minutes(), 120);
}

#[tokio::test]
async fn a_shorter_window_drops_no_strike_before_the_old_window_ran_out() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(""), &clock);
    let alice = user("alice");
    let mut n = 0;
    strike(&b, &alice, &mut n).await;
    strike(&b, &alice, &mut n).await;
    clock.advance(Duration::from_secs(2 * 3600));

    b.reconfigure(&with(&[("window", "1h")]));
    // Both strikes are two hours old, older than the new window, but were
    // recorded under the 24h window: they still count.
    let info = strike(&b, &alice, &mut n)
        .await
        .expect("kept strikes count");
    assert_eq!(info.strike_count, 3);

    // Once the old window has run out (24h after the reload), the new one
    // applies: three strikes two hours apart never add up.
    clock.advance(Duration::from_secs(25 * 3600));
    let bob = user("bob");
    assert!(strike(&b, &bob, &mut n).await.is_none());
    clock.advance(Duration::from_secs(2 * 3600));
    assert!(strike(&b, &bob, &mut n).await.is_none());
    clock.advance(Duration::from_secs(2 * 3600));
    assert!(
        strike(&b, &bob, &mut n).await.is_none(),
        "strikes older than the new 1h window no longer count"
    );
}

#[tokio::test]
async fn a_longer_window_applies_at_once() {
    let clock = ManualClock::fixed();
    let b = ab(&with(&[("window", "1h")]), &clock);
    let alice = user("alice");
    let mut n = 0;
    strike(&b, &alice, &mut n).await;
    strike(&b, &alice, &mut n).await;
    b.reconfigure(&with(&[("window", "24h")]));
    clock.advance(Duration::from_secs(2 * 3600));
    assert!(strike(&b, &alice, &mut n).await.is_some());
}

#[tokio::test]
async fn instant_triggers_and_no_strike_rules_apply_to_new_evidence() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(""), &clock);
    let (alice, bob) = (user("alice"), user("bob"));
    assert!(b
        .record_violation(&viol(&alice, injection("instruction_override")))
        .await
        .is_none());
    b.reconfigure(&with(&[
        (
            "instant_triggers",
            "[admin_endpoint_probe, instruction_override]",
        ),
        ("no_strike_rules", "[noisy_rule]"),
    ]));
    let info = b
        .record_violation(&viol(&bob, injection("instruction_override")))
        .await
        .expect("instant after the reload");
    assert_eq!(info.target, Principal::User("bob".into()));
    let carol = user("carol");
    for _ in 0..5 {
        assert!(b
            .record_violation(&viol(&carol, injection("noisy_rule")))
            .await
            .is_none());
        clock.advance(Duration::from_secs(61));
    }
    assert_eq!(b.active().len(), 1);
}

/// `mode`, the exemptions and the other restart-required settings are
/// ignored: a reload never lifts an active block.
#[tokio::test]
async fn restart_required_settings_never_lift_a_block() {
    let clock = ManualClock::fixed();
    let b = ab(&cfg(""), &clock);
    let alice = user("alice");
    let ip = Source::from_peer("192.0.2.77".parse::<IpAddr>().unwrap());
    let mut n = 0;
    for _ in 0..3 {
        strike(&b, &alice, &mut n).await;
    }
    b.block_manual(Principal::Ip(ip.client_ip), None, "admin", None);
    b.reconfigure(&with(&[
        ("mode", "shadow"),
        ("never_block_ip", "[\"192.0.2.0/24\"]"),
        ("never_block_users", "[alice]"),
        ("strike_threshold", "50"),
    ]));
    assert!(b.is_blocked(&alice).await.is_some(), "user block enforced");
    assert!(b.is_blocked(&ip).await.is_some(), "IP block enforced");
    // Still not in shadow mode: new evidence still blocks.
    let dave = user("dave");
    let info = b
        .record_violation(&viol(
            &dave,
            Finding::deterministic("t", "admin_endpoint_probe", Category::AdminEndpointProbe)
                .with_stage(Stage::RequestPrompt),
        ))
        .await;
    assert!(
        info.is_some(),
        "instant trigger still blocks (enforce mode)"
    );
}

/// Reconfiguring while violations are recorded on other tasks neither
/// deadlocks nor loses the block list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_reconfiguration_is_safe() {
    let clock = ManualClock::fixed();
    let b = Arc::new(ab(&cfg(""), &clock));
    let mut tasks = Vec::new();
    for t in 0..4 {
        let b = b.clone();
        tasks.push(tokio::spawn(async move {
            let s = user(&format!("u{t}"));
            for i in 0..200 {
                let _ = b
                    .record_violation(&viol(&s, injection(&format!("r{t}_{i}"))))
                    .await;
                let _ = b.is_blocked(&s).await;
            }
        }));
    }
    for i in 0..200 {
        let t = if i % 2 == 0 { "3" } else { "4" };
        b.reconfigure(&with(&[("strike_threshold", t)]));
        tokio::task::yield_now().await;
    }
    for t in tasks {
        tokio::time::timeout(Duration::from_secs(30), t)
            .await
            .expect("no deadlock")
            .unwrap();
    }
    assert_eq!(b.active().len(), 4, "every user was blocked once");
}
