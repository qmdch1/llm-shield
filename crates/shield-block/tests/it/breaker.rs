//! Circuit breaker (`shield_block::breaker`): what counts, the window,
//! the client named like an automatic block, the halt it engages, and
//! reconfiguration.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use shield_block::breaker::{Breaker, ACTOR, MAX_TRACKED};
use shield_block::halt::{Engage, HaltBoard, HaltOrigin};
use shield_block::AutoBlock;
use shield_config::{AutoBlockConfig, AutoHaltConfig};
use shield_core::datetime;
use shield_core::{
    Action, Category, EventKind, EventSink, Finding, HaltScope, HaltSubject, HaltSwitch,
    HaltTarget, Principal, SecurityEvent, Severity, Source, Stage,
};

const T0: i64 = 1_900_000_000_000;
const MIN: i64 = 60_000;

struct Rig {
    breaker: Breaker,
    board: Arc<HaltBoard>,
    now: Arc<AtomicI64>,
}

fn rig_with(halt: &str, blocks: &str) -> Rig {
    let now = Arc::new(AtomicI64::new(T0));
    let n = now.clone();
    let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(move || n.load(Ordering::SeqCst));
    let board = Arc::new(HaltBoard::new().with_clock(clock.clone()));
    let cfg: AutoHaltConfig = serde_yaml::from_str(halt).unwrap();
    let blocks: AutoBlockConfig = serde_yaml::from_str(blocks).unwrap();
    let breaker = Breaker::new(&cfg, board.clone(), Arc::new(AutoBlock::new(&blocks, None)))
        .with_clock(clock);
    Rig {
        breaker,
        board,
        now,
    }
}

fn rig() -> Rig {
    rig_with("{ enabled: true, threshold: 3, window: 10m }", "{}")
}

fn source(key: Option<&str>, user: Option<&str>) -> Source {
    let mut s = Source::from_peer("192.0.2.7".parse().unwrap());
    s.key_id = key.map(str::to_string);
    s.user_id = user.map(str::to_string);
    s
}

fn finding(rule: &str) -> Finding {
    Finding::deterministic("toolguard", rule, Category::Other("tool_guard".into()))
}

/// A critical tool finding of key `team-a` (like a lethal trifecta that
/// carried data).
fn critical(rule: &str) -> SecurityEvent {
    event(
        rule,
        Action::AllowWithAlert,
        Severity::Critical,
        Some("team-a"),
    )
}

fn event(rule: &str, action: Action, severity: Severity, key: Option<&str>) -> SecurityEvent {
    SecurityEvent::new(
        EventKind::ResponseBlocked,
        source(key, None),
        Stage::ResponseFinal,
        action,
    )
    .with_severity(severity)
    .with_findings(vec![finding(rule)])
}

fn blocked() -> Action {
    Action::Block { reason: "x".into() }
}

fn agentic(key: &str) -> HaltSubject<'_> {
    HaltSubject {
        ip: Some("192.0.2.7".parse().unwrap()),
        key_id: Some(key),
        user_id: None,
    }
}

impl Rig {
    fn feed(&self, ev: &SecurityEvent) -> Option<Engage> {
        self.breaker.count(ev)
    }

    fn advance(&self, ms: i64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }
}

#[test]
fn off_by_default() {
    let r = rig_with("{}", "{}");
    for _ in 0..10 {
        assert!(r.feed(&critical("lethal_trifecta")).is_none());
    }
    assert!(!r.breaker.stats().enabled);
    assert_eq!(r.breaker.stats().tracked, 0);
}

#[test]
fn the_threshold_within_the_window_halts_agent_traffic() {
    let r = rig();
    assert!(r.feed(&critical("lethal_trifecta")).is_none());
    r.advance(MIN);
    assert!(r.feed(&critical("decoy_tool_called")).is_none());
    r.advance(MIN);
    let req = r
        .feed(&critical("lethal_trifecta"))
        .expect("third finding halts");
    assert_eq!(
        req.target,
        HaltTarget::Principal(Principal::Key("team-a".into()))
    );
    assert_eq!(req.scope, HaltScope::Agents);
    assert_eq!(req.origin, HaltOrigin::Auto);
    assert_eq!(req.actor, ACTOR);
    assert_eq!(
        req.until.map(datetime::unix_millis),
        Some(T0 + 2 * MIN + 24 * 60 * MIN),
        "a day by default"
    );
    let note = req.note.clone().unwrap();
    assert!(
        note.contains("lethal_trifecta") && note.contains("600s"),
        "{note}"
    );

    let e = r.breaker.engage(req).unwrap();
    assert!(e.changed);
    let hit = r.board.check(&agentic("team-a"), true).unwrap();
    assert_eq!(hit.scope, HaltScope::Agents);
    assert!(
        r.board.check(&agentic("team-a"), false).is_none(),
        "plain chat goes on"
    );
    assert!(r.board.check(&agentic("team-b"), true).is_none());
    assert_eq!(r.breaker.stats().halts, 1);
    assert_eq!(r.breaker.stats().tracked, 0, "the count starts again");
    let listed = r.board.list();
    assert_eq!(listed[0].origin, HaltOrigin::Auto);
    assert_eq!(listed[0].actor, ACTOR);
}

#[test]
fn findings_outside_the_window_do_not_add_up() {
    let r = rig();
    r.feed(&critical("lethal_trifecta"));
    r.feed(&critical("lethal_trifecta"));
    r.advance(10 * MIN);
    assert!(
        r.feed(&critical("lethal_trifecta")).is_none(),
        "the first two expired"
    );
    r.advance(MIN);
    assert!(r.feed(&critical("lethal_trifecta")).is_none());
    assert!(r.feed(&critical("lethal_trifecta")).is_some());
}

#[test]
fn stopped_or_critical_findings_of_the_rules_count() {
    let r = rig_with("{ enabled: true, threshold: 1 }", "{}");
    for (rule, action, severity) in [
        (
            "toolguard.config_write.agent_settings",
            blocked(),
            Severity::High,
        ),
        (
            "dlp.exfil.md_image",
            Action::Redact(vec![std::ops::Range { start: 0, end: 4 }]),
            Severity::High,
        ),
        ("decoy_tool_called", blocked(), Severity::Critical),
        (
            "lethal_trifecta",
            Action::AllowWithAlert,
            Severity::Critical,
        ),
    ] {
        let mut ev = event(rule, action, severity, Some(rule));
        ev.kind = EventKind::InboundBlocked;
        assert!(r.feed(&ev).is_some(), "{rule}");
    }
}

#[test]
fn what_does_not_count() {
    let r = rig_with(
        "{ enabled: true, threshold: 1 }",
        "{ never_block_keys: [service], never_block_ip: ['192.0.2.0/24'], \
         identity_priority: [api_key, ip] }",
    );
    // An alert alone (a trifecta whose arguments carried no data).
    assert!(r
        .feed(&event(
            "lethal_trifecta",
            Action::AllowWithAlert,
            Severity::High,
            Some("a")
        ))
        .is_none());
    // A rule not in the list, although blocked.
    assert!(r
        .feed(&event(
            "tool_injection",
            blocked(),
            Severity::High,
            Some("a")
        ))
        .is_none());
    // Recorded in shadow mode.
    assert!(r
        .feed(&critical("lethal_trifecta").with_shadow(true))
        .is_none());
    // A halt's own event.
    let mut ev = critical("lethal_trifecta");
    ev.kind = EventKind::Halted;
    assert!(r.feed(&ev).is_none());
    // An exempt key, and an exempt address without a key.
    assert!(r
        .feed(&event(
            "lethal_trifecta",
            blocked(),
            Severity::Critical,
            Some("service")
        ))
        .is_none());
    assert!(r
        .feed(&event(
            "lethal_trifecta",
            blocked(),
            Severity::Critical,
            None
        ))
        .is_none());
    assert_eq!(r.breaker.stats().tracked, 0);
    // Counted: a key that is not exempt.
    assert!(r
        .feed(&event(
            "lethal_trifecta",
            blocked(),
            Severity::Critical,
            Some("a")
        ))
        .is_some());
}

#[test]
fn the_client_is_named_like_an_automatic_block() {
    let r = rig_with("{ enabled: true, threshold: 1 }", "{}");
    let mut ev = critical("lethal_trifecta");
    ev.source = source(Some("org-key"), Some("kim"));
    let req = r.feed(&ev).unwrap();
    assert_eq!(
        req.target,
        HaltTarget::Principal(Principal::User("kim".into())),
        "the signed user, not the organisation's key"
    );
    let r = rig_with(
        "{ enabled: true, threshold: 1 }",
        "{ identity_priority: [ip] }",
    );
    let req = r.feed(&critical("lethal_trifecta")).unwrap();
    assert_eq!(
        req.target,
        HaltTarget::Principal(Principal::Ip("192.0.2.7".parse().unwrap()))
    );
}

#[test]
fn a_duration_sets_the_end() {
    let r = rig_with("{ enabled: true, threshold: 1, duration: 2h }", "{}");
    let req = r.feed(&critical("lethal_trifecta")).unwrap();
    assert_eq!(
        req.until.map(datetime::unix_millis),
        Some(T0 + 120 * MIN),
        "two hours from now"
    );
    r.breaker.engage(req).unwrap();
    r.board.expire();
    assert!(r.board.check(&agentic("team-a"), true).is_some());
    r.advance(121 * MIN);
    r.board.expire();
    assert!(r.board.check(&agentic("team-a"), true).is_none(), "expired");
}

/// `halt.auto.scope: all`: the halt covers every request of the client,
/// and a reload changes the scope of the next halt.
#[test]
fn the_configured_scope_is_the_halts_scope() {
    let r = rig_with("{ enabled: true, threshold: 1, scope: all }", "{}");
    let req = r.feed(&critical("lethal_trifecta")).unwrap();
    assert_eq!(req.scope, HaltScope::All);
    r.breaker.engage(req).unwrap();
    let hit = r
        .board
        .check(&agentic("team-a"), false)
        .expect("plain chat too");
    assert_eq!(hit.scope, HaltScope::All);
    assert!(r.board.check(&agentic("team-b"), false).is_none());

    let agents: AutoHaltConfig = serde_yaml::from_str("{ enabled: true, threshold: 1 }").unwrap();
    r.breaker.reconfigure(&agents);
    let mut ev = critical("lethal_trifecta");
    ev.source.key_id = Some("team-b".into());
    let req = r.feed(&ev).unwrap();
    assert_eq!(req.scope, HaltScope::Agents);
}

#[test]
fn an_automatic_halt_leaves_a_stricter_one_alone() {
    let r = rig_with("{ enabled: true, threshold: 1 }", "{}");
    r.board
        .engage(Engage {
            target: HaltTarget::Principal(Principal::Key("team-a".into())),
            scope: HaltScope::All,
            until: None,
            origin: HaltOrigin::Manual,
            actor: "ops".into(),
            note: Some("incident".into()),
        })
        .unwrap();
    let e = r
        .breaker
        .engage(r.feed(&critical("lethal_trifecta")).unwrap())
        .unwrap();
    assert!(!e.changed);
    assert_eq!(e.record.scope, HaltScope::All);
    assert_eq!(e.record.origin, HaltOrigin::Manual);
    assert_eq!(r.breaker.stats().halts, 0);
}

#[test]
fn reconfiguring_keeps_or_forgets_the_counts() {
    let r = rig();
    r.feed(&critical("lethal_trifecta"));
    r.feed(&critical("lethal_trifecta"));
    // A lower threshold applies at the next finding.
    let lower: AutoHaltConfig = serde_yaml::from_str("{ enabled: true, threshold: 2 }").unwrap();
    r.breaker.reconfigure(&lower);
    assert_eq!(r.breaker.stats().tracked, 1, "kept");
    assert!(r.feed(&critical("lethal_trifecta")).is_some());
    // Turned off: forgotten, and nothing counts.
    r.feed(&critical("lethal_trifecta"));
    r.breaker.reconfigure(&AutoHaltConfig::default());
    assert_eq!(r.breaker.stats().tracked, 0);
    assert!(r.feed(&critical("lethal_trifecta")).is_none());
    // Back on: from zero.
    r.breaker.reconfigure(&lower);
    assert!(r.feed(&critical("lethal_trifecta")).is_none());
    assert!(r.feed(&critical("lethal_trifecta")).is_some());
}

/// At most `MAX_TRACKED` clients are followed: a new one is followed in
/// the room the clients with the fewest findings make, the longest unseen
/// first, while those closer to the threshold stay followed.
#[test]
fn the_number_of_clients_followed_is_bounded() {
    let r = rig_with("{ enabled: true, threshold: 3 }", "{}");
    let finding = |k: &str| event("lethal_trifecta", blocked(), Severity::Critical, Some(k));
    assert!(r.feed(&finding("close")).is_none());
    assert!(r.feed(&finding("close")).is_none());
    for i in 1..MAX_TRACKED {
        r.advance(1);
        assert!(r.feed(&finding(&format!("k{i}"))).is_none());
    }
    assert_eq!(r.breaker.stats().tracked, MAX_TRACKED);
    assert_eq!(r.breaker.stats().dropped, 0);

    assert!(r.feed(&finding("late")).is_none());
    let st = r.breaker.stats();
    assert_eq!(st.dropped, MAX_TRACKED as u64 / 10);
    assert_eq!(st.tracked, MAX_TRACKED - MAX_TRACKED / 10 + 1);
    assert!(r.feed(&finding("late")).is_none());
    assert!(
        r.feed(&finding("late")).is_some(),
        "the new client is followed"
    );
    assert!(r.feed(&finding("close")).is_some(), "kept: two findings");
    let last = format!("k{}", MAX_TRACKED - 1);
    assert!(r.feed(&finding(&last)).is_none());
    assert!(r.feed(&finding(&last)).is_some(), "kept: seen last");
    assert!(r.feed(&finding("k1")).is_none());
    assert!(r.feed(&finding("k1")).is_none(), "dropped: counted afresh");
    assert!(r.feed(&finding("k1")).is_some());
}

#[tokio::test]
async fn as_an_event_sink_it_halts_at_once() {
    let r = rig_with("{ enabled: true, threshold: 2 }", "{}");
    r.breaker.publish(&critical("lethal_trifecta")).await;
    assert!(r.board.check(&agentic("team-a"), true).is_none());
    r.breaker.publish(&critical("lethal_trifecta")).await;
    assert!(r.board.check(&agentic("team-a"), true).is_some());
    assert_eq!(r.breaker.stats().halts, 1);
}
