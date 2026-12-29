//! Kill switch state (`shield_block::halt`): scopes and targets, expiry,
//! automatic versus operator halts, the sealed record and its fail-safe,
//! and convergence of replicated halts.

use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use shield_block::halt::{
    check_database_record, read_record, read_record_data, Anchor, AnchorCheck, Engage, HaltAudit,
    HaltBoard, HaltChange, HaltChangeKind, HaltError, HaltOrigin, HaltRecord, HaltSnapshot,
    Persistence, RestoreOutcome, EVICTION_ACTOR, HALT_FILE, MAX_HALTS,
};
use shield_core::datetime::{self, UtcDateTime};
use shield_core::{AutoHalt, HaltScope, HaltSubject, HaltSwitch, HaltTarget, Principal};
use shield_history::halt_anchor::record_digest;

const T0: i64 = 1_900_000_000_000;

fn clock() -> (Arc<AtomicI64>, Arc<dyn Fn() -> i64 + Send + Sync>) {
    let now = Arc::new(AtomicI64::new(T0));
    let n = now.clone();
    (now, Arc::new(move || n.load(Ordering::SeqCst)))
}

fn board() -> (HaltBoard, Arc<AtomicI64>) {
    let (now, c) = clock();
    (HaltBoard::new().with_clock(c), now)
}

fn target(s: &str) -> HaltTarget {
    s.parse().unwrap()
}

fn engage(scope: HaltScope, t: &str) -> Engage {
    Engage {
        target: target(t),
        scope,
        until: None,
        origin: HaltOrigin::Manual,
        actor: "ops".into(),
        note: Some("incident 42".into()),
    }
}

fn at(ms: i64) -> UtcDateTime {
    datetime::from_unix_millis(ms).unwrap()
}

fn who<'a>(ip: &str, key: Option<&'a str>, user: Option<&'a str>) -> HaltSubject<'a> {
    HaltSubject {
        ip: Some(ip.parse().unwrap()),
        key_id: key,
        user_id: user,
    }
}

#[test]
fn nothing_halted_by_default() {
    let (b, _) = board();
    assert_eq!(b.check(&who("192.0.2.1", Some("k"), Some("u")), true), None);
    assert!(b.list().is_empty());
    assert_eq!(b.stats().global, None);
}

#[test]
fn global_scopes() {
    let (b, _) = board();
    b.engage(engage(HaltScope::Agents, "global")).unwrap();
    let w = who("192.0.2.1", Some("k"), None);
    assert_eq!(b.check(&w, false), None, "plain chat goes on");
    let hit = b.check(&w, true).unwrap();
    assert_eq!(hit.target, HaltTarget::Global);
    assert_eq!(hit.scope, HaltScope::Agents);
    // Raising the scope replaces the record.
    let r = b.engage(engage(HaltScope::All, "global")).unwrap();
    assert_eq!(r.replaced.unwrap().scope, HaltScope::Agents);
    assert_eq!(b.check(&w, false).unwrap().scope, HaltScope::All);
    assert_eq!(
        b.check(&HaltSubject::default(), false).unwrap().target,
        HaltTarget::Global
    );
    let rel = b.release(&HaltTarget::Global, "ops", None).unwrap();
    assert_eq!(rel.records.len(), 1);
    assert_eq!(b.check(&w, true), None);
    assert!(
        b.release(&HaltTarget::Global, "ops", None).is_none(),
        "nothing left"
    );
}

/// `halt.agent_principals`: every request of a listed client is agent
/// traffic for `agents` halts (global or its own); others are judged by
/// their body as before.
#[test]
fn listed_agent_principals_are_agent_traffic() {
    let (_now, c) = clock();
    let list: Vec<shield_config::AgentPrincipal> = ["key:ci", "user:bot", "ip:10.20.0.0/16"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let b = HaltBoard::new().with_clock(c).with_agent_principals(&list);
    let plain = who("192.0.2.1", Some("team-a"), None);
    assert_eq!(
        b.check(&who("10.20.0.1", None, None), false),
        None,
        "nothing halted"
    );
    b.engage(engage(HaltScope::Agents, "global")).unwrap();
    assert_eq!(b.check(&plain, false), None, "plain chat goes on");
    for w in [
        who("192.0.2.1", Some("ci"), None),
        who("192.0.2.1", Some("team-a"), Some("bot")),
        who("10.20.3.4", None, None),
    ] {
        let hit = b.check(&w, false).expect("listed: agent traffic");
        assert_eq!(hit.scope, HaltScope::Agents);
        assert_eq!(hit.target, HaltTarget::Global);
    }
    b.release(&HaltTarget::Global, "ops", None).unwrap();
    b.engage(engage(HaltScope::Agents, "key:ci")).unwrap();
    assert_eq!(
        b.check(&who("192.0.2.1", Some("ci"), None), false)
            .unwrap()
            .target,
        target("key:ci")
    );
    assert_eq!(
        b.check(&who("10.20.3.4", None, None), false),
        None,
        "not halted"
    );
}

/// Automatic halts other than the breaker's (the autonomy budget's) are
/// named like automatic blocks, with their exemptions.
#[test]
fn automatic_halts_are_named_like_automatic_blocks() {
    let (b, _) = board();
    let mut src = shield_core::Source::from_peer("10.1.2.3".parse().unwrap());
    assert_eq!(b.auto_target(&src), None, "no names without the block list");
    let cfg: shield_config::AutoBlockConfig =
        serde_yaml::from_str("{ never_block_ip: [10.0.0.0/8], never_block_keys: [svc] }").unwrap();
    let blocks = Arc::new(shield_block::AutoBlock::new(&cfg, None));
    b.name_automatic_halts(&blocks);
    assert_eq!(b.auto_target(&src), None, "exempt address");
    src.client_ip = "192.0.2.9".parse().unwrap();
    assert_eq!(
        b.auto_target(&src),
        Some(Principal::Ip("192.0.2.9".parse().unwrap()))
    );
    src.client_ip = "2001:db8:0:ab12::5".parse().unwrap();
    assert_eq!(
        b.auto_target(&src),
        Some(Principal::Ip("2001:db8:0:ab12::".parse().unwrap())),
        "IPv6 per the block list's prefix"
    );
    src.key_id = Some("team-a".into());
    assert_eq!(b.auto_target(&src), Some(Principal::Key("team-a".into())));
    src.key_id = Some("svc".into());
    assert_eq!(b.auto_target(&src), None, "never_block_keys");
    src.user_id = Some("kim".into());
    assert_eq!(
        b.auto_target(&src),
        Some(Principal::User("kim".into())),
        "the signed user behind an exempt key"
    );
}

#[test]
fn principal_targets_match_their_requests_only() {
    let (b, _) = board();
    b.engage(engage(HaltScope::All, "key:team-a")).unwrap();
    b.engage(engage(HaltScope::Agents, "user:kim")).unwrap();
    b.engage(engage(HaltScope::All, "ip:2001:db8:1:2::5"))
        .unwrap();
    assert_eq!(
        b.check(&who("192.0.2.1", Some("team-a"), None), false)
            .unwrap()
            .target,
        target("key:team-a")
    );
    assert_eq!(b.check(&who("192.0.2.1", Some("team-b"), None), true), None);
    assert_eq!(
        b.check(&who("192.0.2.1", Some("team-b"), Some("kim")), false),
        None
    );
    assert_eq!(
        b.check(&who("192.0.2.1", Some("team-b"), Some("kim")), true)
            .unwrap()
            .target,
        target("user:kim")
    );
    // IPv6: the /64 of the halted address, like blocks.
    let hit = b
        .check(&who("2001:db8:1:2::99", None, None), false)
        .unwrap();
    assert_eq!(hit.target, target("ip:2001:db8:1:2::"));
    assert_eq!(b.check(&who("2001:db8:1:3::5", None, None), true), None);
    // The strictest halt that applies wins.
    b.engage(engage(HaltScope::Agents, "global")).unwrap();
    let hit = b
        .check(&who("192.0.2.1", Some("team-a"), None), true)
        .unwrap();
    assert_eq!(hit.scope, HaltScope::All);
    assert_eq!(hit.target, target("key:team-a"));
    let stats = b.stats();
    assert_eq!(stats.principals_all, 2);
    assert_eq!(stats.principals_agents, 1);
    assert_eq!(stats.global, Some(HaltScope::Agents));
}

#[test]
fn expiry_stops_at_once_and_is_reported() {
    let (b, now) = board();
    let changes = Arc::new(Mutex::new(Vec::<HaltChange>::new()));
    let c = changes.clone();
    b.add_hook(Arc::new(move |ch: &HaltChange| {
        c.lock().unwrap().push(ch.clone())
    }));
    let mut e = engage(HaltScope::All, "key:k");
    e.until = Some(at(T0 + 60_000));
    b.engage(e).unwrap();
    let w = who("192.0.2.1", Some("k"), None);
    assert!(b.check(&w, false).is_some());
    now.store(T0 + 60_000, Ordering::SeqCst);
    assert_eq!(
        b.check(&w, false),
        None,
        "ends at its expiry, before the sweep"
    );
    assert_eq!(b.expire(), 1);
    assert!(b.list().is_empty());
    let kinds: Vec<HaltChangeKind> = changes.lock().unwrap().iter().map(|c| c.kind).collect();
    assert_eq!(
        kinds,
        vec![HaltChangeKind::Engaged, HaltChangeKind::Expired]
    );
    // In the past: refused.
    let mut e = engage(HaltScope::All, "key:k");
    e.until = Some(at(T0));
    assert_eq!(b.engage(e).unwrap_err(), HaltError::InPast);
}

#[test]
fn automatic_halt_never_weakens_an_operator_halt() {
    let (b, _) = board();
    b.engage(engage(HaltScope::All, "key:k")).unwrap();
    let auto = Engage {
        origin: HaltOrigin::Auto,
        actor: "auto".into(),
        until: Some(at(T0 + 3_600_000)),
        ..engage(HaltScope::Agents, "key:k")
    };
    let r = b.engage(auto.clone()).unwrap();
    assert!(!r.changed);
    assert_eq!(b.get(&target("key:k")).unwrap().scope, HaltScope::All);
    // Over a shorter halt of the same scope it extends it.
    let mut short = engage(HaltScope::Agents, "key:j");
    short.until = Some(at(T0 + 60_000));
    b.engage(short).unwrap();
    let r = b
        .engage(Engage {
            target: target("key:j"),
            ..auto
        })
        .unwrap();
    assert!(r.changed);
    assert_eq!(b.get(&target("key:j")).unwrap().origin, HaltOrigin::Auto);
    // An operator may lower a scope.
    b.engage(engage(HaltScope::Agents, "key:k")).unwrap();
    assert_eq!(b.get(&target("key:k")).unwrap().scope, HaltScope::Agents);
}

/// An automatic halt over one with a wider scope but an earlier end, or
/// the other way round, makes one halt with the wider scope until the
/// later end: neither is cut short.
#[test]
fn an_automatic_halt_keeps_the_wider_scope_and_the_later_end() {
    const HOUR: i64 = 3_600_000;
    let (b, now) = board();
    let auto = |scope, t: &str, until: Option<i64>| Engage {
        origin: HaltOrigin::Auto,
        actor: "breaker".into(),
        until: until.map(at),
        ..engage(scope, t)
    };
    let mut hour = engage(HaltScope::All, "key:k");
    hour.until = Some(at(T0 + HOUR));
    b.engage(hour).unwrap();
    let e = b
        .engage(auto(HaltScope::Agents, "key:k", Some(T0 + 24 * HOUR)))
        .unwrap();
    assert!(e.changed);
    assert_eq!(
        (e.record.scope, e.record.until_ms, e.record.origin),
        (HaltScope::All, Some(T0 + 24 * HOUR), HaltOrigin::Auto)
    );
    assert_eq!(e.replaced.unwrap().origin, HaltOrigin::Manual);
    now.store(T0 + 2 * HOUR, Ordering::SeqCst);
    b.expire();
    let k = who("192.0.2.1", Some("k"), None);
    assert!(b.check(&k, true).is_some(), "still halted after the hour");

    // An operator's `agents` halt with no end and a day's automatic `all`.
    b.engage(engage(HaltScope::Agents, "key:j")).unwrap();
    let e = b
        .engage(auto(HaltScope::All, "key:j", Some(T0 + 26 * HOUR)))
        .unwrap();
    assert_eq!((e.record.scope, e.record.until_ms), (HaltScope::All, None));

    // Covered in both: nothing changes.
    let e = b
        .engage(auto(HaltScope::Agents, "key:j", Some(T0 + 3 * HOUR)))
        .unwrap();
    assert!(!e.changed);
}

/// `engage_unless_weaker` (the admin API without its audit log): a new
/// halt, or one covering at least as much, is taken; a narrower scope or
/// an earlier end is refused and changes nothing.
#[test]
fn engage_unless_weaker_takes_only_stricter_or_equal_halts() {
    let (b, _) = board();
    let with = |scope, t: &str, until: Option<i64>| Engage {
        until: until.map(at),
        ..engage(scope, t)
    };
    // Nothing in effect: anything goes.
    b.engage_unless_weaker(with(HaltScope::Agents, "key:k", Some(T0 + 600_000)))
        .unwrap();
    for weaker in [
        with(HaltScope::Agents, "key:k", Some(T0 + 60_000)),
        with(HaltScope::All, "key:k", Some(T0 + 599_999)),
    ] {
        assert_eq!(
            b.engage_unless_weaker(weaker).unwrap_err(),
            HaltError::Weaker
        );
    }
    let r = b.get(&target("key:k")).unwrap();
    assert_eq!(
        (r.scope, r.until_ms),
        (HaltScope::Agents, Some(T0 + 600_000))
    );
    b.engage_unless_weaker(with(HaltScope::All, "key:k", Some(T0 + 600_000)))
        .unwrap();
    b.engage_unless_weaker(with(HaltScope::All, "key:k", None))
        .unwrap();
    assert_eq!(
        b.engage_unless_weaker(with(HaltScope::All, "key:k", Some(T0 + 9_000_000)))
            .unwrap_err(),
        HaltError::Weaker,
        "an end where there was none"
    );
    // Global: lowering the scope is a partial release.
    b.engage(engage(HaltScope::All, "global")).unwrap();
    assert_eq!(
        b.engage_unless_weaker(engage(HaltScope::Agents, "global"))
            .unwrap_err(),
        HaltError::Weaker
    );
    assert!(b.check(&HaltSubject::default(), false).is_some());
    // An expired halt is no halt in effect.
    let (b2, now) = board();
    b2.engage(with(HaltScope::All, "user:u", Some(T0 + 1_000)))
        .unwrap();
    now.store(T0 + 2_000, Ordering::SeqCst);
    b2.engage_unless_weaker(with(HaltScope::Agents, "user:u", Some(T0 + 3_000)))
        .unwrap();
}

/// The proxy's limits ask for halts through the trait: an automatic
/// halt with an end, a long note shortened, never over a stricter halt.
#[test]
fn automatic_halts_through_the_switch() {
    let (b, _) = board();
    let req = |p: &str, duration| AutoHalt {
        principal: p.parse().unwrap(),
        scope: HaltScope::Agents,
        duration,
        actor: "autonomy_budget".into(),
        note: "n".repeat(900),
    };
    assert!(b.engage_auto(req("key:k", Some(std::time::Duration::from_secs(600)))));
    let r = b.get(&target("key:k")).unwrap();
    assert_eq!(r.origin, HaltOrigin::Auto);
    assert_eq!(r.actor, "autonomy_budget");
    assert_eq!(r.until_ms, Some(T0 + 600_000));
    assert_eq!(r.note.as_deref().map(|n| n.chars().count()), Some(500));
    assert!(b.check(&who("192.0.2.1", Some("k"), None), true).is_some());
    assert!(b.check(&who("192.0.2.1", Some("k"), None), false).is_none());
    // Not over an operator's stricter halt.
    b.engage(engage(HaltScope::All, "user:u")).unwrap();
    assert!(!b.engage_auto(req("user:u", None)));
    assert_eq!(b.get(&target("user:u")).unwrap().scope, HaltScope::All);
}

#[test]
fn notes_are_bounded_and_failsafe_is_internal() {
    let (b, _) = board();
    let mut e = engage(HaltScope::All, "global");
    e.note = Some("x".repeat(501));
    assert_eq!(b.engage(e).unwrap_err(), HaltError::NoteTooLong);
    let mut e = engage(HaltScope::All, "global");
    e.origin = HaltOrigin::Failsafe;
    assert_eq!(b.engage(e).unwrap_err(), HaltError::Failsafe);
}

#[test]
fn observers_are_woken_and_generation_moves() {
    let (b, _) = board();
    let woken = Arc::new(AtomicUsize::new(0));
    let w = woken.clone();
    b.observe(Arc::new(move || {
        w.fetch_add(1, Ordering::SeqCst);
        true
    }));
    // A dropped observer is pruned.
    b.observe(Arc::new(|| false));
    let g0 = b.generation();
    b.engage(engage(HaltScope::All, "key:k")).unwrap();
    assert!(b.generation() > g0);
    b.kick();
    b.release(&target("key:k"), "ops", None).unwrap();
    assert_eq!(woken.load(Ordering::SeqCst), 3);
}

#[test]
fn refusals_are_counted() {
    let (b, _) = board();
    b.engage(engage(HaltScope::Agents, "global")).unwrap();
    let hit = b.check(&HaltSubject::default(), true).unwrap();
    b.refused(&hit);
    b.refused(&hit);
    assert_eq!(b.stats().refused_global_agents, 2);
    assert_eq!(b.stats().refused_principal_all, 0);
}

fn stored(dir: &std::path::Path) -> HaltBoard {
    let (_, c) = clock();
    HaltBoard::new().with_clock(c).with_store(
        dir.join(HALT_FILE),
        dir.join("responses-state.key"),
        true,
    )
}

#[test]
fn record_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    assert_eq!(b.restore(), RestoreOutcome::Empty);
    let r = b.engage(engage(HaltScope::Agents, "global")).unwrap();
    assert_eq!(r.persistence, Persistence::Saved);
    b.engage(engage(HaltScope::All, "user:kim")).unwrap();
    b.engage(engage(HaltScope::All, "key:gone")).unwrap();
    b.release(&target("key:gone"), "ops", None).unwrap();
    drop(b);
    let again = stored(dir.path());
    assert_eq!(
        again.restore(),
        RestoreOutcome::Restored {
            halts: 2,
            failsafe: false
        }
    );
    assert_eq!(
        again.get(&HaltTarget::Global).unwrap().scope,
        HaltScope::Agents
    );
    assert!(again.get(&target("user:kim")).is_some());
    assert!(again.get(&target("key:gone")).is_none());
    assert_eq!(
        again.replication_snapshot().tombstones.len(),
        1,
        "release kept"
    );
    assert_eq!(again.stats().persistence, Persistence::Saved);
}

#[test]
fn damaged_record_fails_closed_until_released() {
    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    b.restore();
    b.engage(engage(HaltScope::All, "key:k")).unwrap();
    drop(b);
    let path = dir.path().join(HALT_FILE);
    let mut data = std::fs::read(&path).unwrap();
    let i = data.len() / 2;
    data[i] ^= 0x01;
    std::fs::write(&path, &data).unwrap();

    let b = stored(dir.path());
    let RestoreOutcome::Failsafe { reason, kept } = b.restore() else {
        panic!("expected the fail-safe halt");
    };
    assert!(reason.contains("authentication"), "{reason}");
    assert!(kept.unwrap().exists(), "the refused file is kept");
    let hit = b.check(&HaltSubject::default(), false).unwrap();
    assert_eq!(
        (hit.target, hit.scope),
        (HaltTarget::Global, HaltScope::All)
    );
    assert!(b.stats().failsafe);
    assert!(
        b.replication_snapshot().halts.is_empty(),
        "the fail-safe halt stays on this instance"
    );
    drop(b);

    // A restart stays halted.
    let b = stored(dir.path());
    assert_eq!(
        b.restore(),
        RestoreOutcome::Restored {
            halts: 0,
            failsafe: true
        }
    );
    assert!(b.check(&HaltSubject::default(), false).is_some());
    // Released by an operator; that is persisted too.
    let rel = b.release(&HaltTarget::Global, "ops", None).unwrap();
    assert_eq!(rel.records[0].origin, HaltOrigin::Failsafe);
    assert_eq!(b.check(&HaltSubject::default(), true), None);
    drop(b);
    let b = stored(dir.path());
    b.restore();
    assert_eq!(b.check(&HaltSubject::default(), true), None);
}

/// On an instance halted fail-safe, releasing `global` lifts the
/// fail-safe halt only: a global halt an operator engaged (here on a
/// peer) stays in effect, here and on the peer, until released again.
#[test]
fn releasing_the_failsafe_halt_keeps_an_operators_global_halt() {
    let dir = tempfile::tempdir().unwrap();
    let a = stored(dir.path());
    assert_eq!(a.restore(), RestoreOutcome::Empty);
    a.engage(engage(HaltScope::Agents, "key:x")).unwrap();
    drop(a);
    std::fs::write(dir.path().join(HALT_FILE), b"garbage").unwrap();
    let a = stored(dir.path());
    assert!(matches!(a.restore(), RestoreOutcome::Failsafe { .. }));

    let (_, c) = clock();
    let b = HaltBoard::new().with_clock(c).with_node(Some("b".into()));
    b.engage(engage(HaltScope::All, "global")).unwrap();
    assert_eq!(a.merge_remote(&b.replication_snapshot(), "b"), 1);

    let r = a
        .release(&HaltTarget::Global, "ops", Some("record checked".into()))
        .unwrap();
    let origins: Vec<HaltOrigin> = r.records.iter().map(|r| r.origin).collect();
    assert_eq!(origins, [HaltOrigin::Failsafe]);
    assert!(!a.stats().failsafe);
    assert_eq!(
        a.get(&HaltTarget::Global).unwrap().origin,
        HaltOrigin::Manual
    );
    assert!(a.check(&HaltSubject::default(), false).is_some());
    b.merge_remote(&a.replication_snapshot(), "a");
    assert!(
        b.check(&HaltSubject::default(), false).is_some(),
        "the peer stays halted"
    );

    let r = a.release(&HaltTarget::Global, "ops", None).unwrap();
    assert_eq!(r.records[0].origin, HaltOrigin::Manual);
    assert!(a.check(&HaltSubject::default(), false).is_none());
    b.merge_remote(&a.replication_snapshot(), "a");
    assert!(
        b.check(&HaltSubject::default(), false).is_none(),
        "released by name: the peer takes it"
    );
}

#[test]
fn missing_key_or_foreign_file_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    b.restore();
    b.engage(engage(HaltScope::Agents, "global")).unwrap();
    drop(b);
    std::fs::remove_file(dir.path().join("responses-state.key")).unwrap();
    let b = stored(dir.path());
    assert!(matches!(b.restore(), RestoreOutcome::Failsafe { .. }));
    assert_eq!(
        b.check(&HaltSubject::default(), false).unwrap().scope,
        HaltScope::All
    );

    // A file that is not a halt record at all.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(HALT_FILE), b"{\"halts\":[]}").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dir.path().join(HALT_FILE),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let b = stored(dir.path());
    assert!(matches!(b.restore(), RestoreOutcome::Failsafe { .. }));
}

#[test]
fn unwritable_store_still_halts_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    // A regular file where the directory should be: nothing can be
    // created below it.
    let missing = dir.path().join("not-a-dir");
    std::fs::write(&missing, b"x").unwrap();
    let (_, c) = clock();
    let b = HaltBoard::new().with_clock(c).with_store(
        missing.join(HALT_FILE),
        missing.join("responses-state.key"),
        true,
    );
    let r = b.engage(engage(HaltScope::All, "global")).unwrap();
    assert_eq!(r.persistence, Persistence::Failed);
    assert!(b.check(&HaltSubject::default(), false).is_some());
    assert_eq!(b.stats().persistence, Persistence::Failed);
    // Memory only without a store.
    let (m, _) = board();
    let r = m.engage(engage(HaltScope::All, "global")).unwrap();
    assert_eq!(r.persistence, Persistence::MemoryOnly);
}

/// Two boards exchanging snapshots end with the same halts, whatever
/// the order, and a release wins over the version it released.
#[test]
fn replication_converges() {
    let (a, now) = board();
    let (_, c) = clock();
    let b = HaltBoard::new().with_clock(c);
    a.engage(engage(HaltScope::All, "global")).unwrap();
    a.engage(engage(HaltScope::Agents, "key:k")).unwrap();
    assert_eq!(b.merge_remote(&a.replication_snapshot(), "peer-x"), 2);
    assert_eq!(b.get(&HaltTarget::Global).unwrap().scope, HaltScope::All);
    assert_eq!(
        b.merge_remote(&a.replication_snapshot(), "peer-x"),
        0,
        "idempotent"
    );

    // Released on b, then a hears of it.
    now.store(T0 + 10, Ordering::SeqCst);
    b.release(&HaltTarget::Global, "ops", None).unwrap();
    assert_eq!(a.merge_remote(&b.replication_snapshot(), "peer-x"), 1);
    assert!(a.get(&HaltTarget::Global).is_none());
    // The older version does not come back from a stale snapshot.
    let stale = HaltSnapshot {
        halts: vec![b.get(&target("key:k")).unwrap(), {
            let mut r = a.get(&target("key:k")).unwrap();
            r.target = HaltTarget::Global;
            r.since_ms = T0;
            r
        }],
        tombstones: Vec::new(),
    };
    a.merge_remote(&stale, "peer-x");
    assert!(a.get(&HaltTarget::Global).is_none());

    // A new halt after the release replicates (stamped past the tombstone).
    a.engage(engage(HaltScope::Agents, "global")).unwrap();
    b.merge_remote(&a.replication_snapshot(), "peer-x");
    assert_eq!(b.get(&HaltTarget::Global).unwrap().scope, HaltScope::Agents);
    assert_eq!(a.replication_snapshot(), b.replication_snapshot());

    // Remote changes are reported as remote.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    a.add_hook(Arc::new(move |c: &HaltChange| {
        s.lock().unwrap().push((c.remote.clone(), c.actor.clone()))
    }));
    b.release(&target("key:k"), "ops", None).unwrap();
    a.merge_remote(&b.replication_snapshot(), "peer-x");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(Some("peer-x".to_string()), "peer:peer-x".to_string())]
    );
    assert!(a.get(&target("key:k")).is_none());
}

#[test]
fn simultaneous_versions_pick_the_same_winner() {
    let (a, _) = board();
    let (b, _) = board();
    a.engage(engage(HaltScope::Agents, "key:k")).unwrap();
    b.engage(engage(HaltScope::All, "key:k")).unwrap();
    let (sa, sb) = (a.replication_snapshot(), b.replication_snapshot());
    a.merge_remote(&sb, "peer-x");
    b.merge_remote(&sa, "peer-x");
    assert_eq!(a.get(&target("key:k")).unwrap().scope, HaltScope::All);
    assert_eq!(b.get(&target("key:k")).unwrap().scope, HaltScope::All);
}

#[test]
fn principal_target_names_are_canonical() {
    let (b, _) = board();
    b.engage(engage(HaltScope::All, "ip:::ffff:192.0.2.9"))
        .unwrap();
    assert!(b.get(&target("ip:192.0.2.9")).is_some());
    assert!(b.check(&who("192.0.2.9", None, None), false).is_some_and(
        |h| h.target == HaltTarget::Principal(Principal::Ip("192.0.2.9".parse().unwrap()))
    ));
}

/// `read_record` (for `shield doctor`) says what a start would find,
/// without changing the record or engaging anything.
#[test]
fn the_record_is_read_without_side_effects() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(HALT_FILE);
    let key = dir.path().join("responses-state.key");
    assert_eq!(
        read_record(&path, &key, true, T0),
        Ok(None),
        "no record yet"
    );
    let b = stored(dir.path());
    b.engage(engage(HaltScope::Agents, "key:k")).unwrap();
    let mut short = engage(HaltScope::All, "user:u");
    short.until = Some(at(T0 + 60_000));
    b.engage(short).unwrap();
    let s = read_record(&path, &key, true, T0).unwrap().unwrap();
    assert_eq!(s.halts.len(), 2);
    assert_eq!(s.failsafe, None);
    // Expired halts are left out.
    let s = read_record(&path, &key, true, T0 + 120_000)
        .unwrap()
        .unwrap();
    assert_eq!(s.halts.len(), 1);

    // Damaged: the reason, and nothing changed on disk.
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("key:k", "key:x");
    std::fs::write(&path, &text).unwrap();
    let err = read_record(&path, &key, true, T0).unwrap_err();
    assert!(!err.is_empty());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!names.iter().any(|n| n.contains(".rejected.")), "{names:?}");
    // A key that is required but missing.
    assert!(read_record(&path, &dir.path().join("nope.key"), false, T0).is_err());
}

/// Cost of the check every request makes: nothing halted (one atomic
/// load), then with the most principal halts allowed, for a caller that
/// is not halted and for one that is.
#[test]
#[ignore = "timing; run in release with --ignored --nocapture"]
fn check_timing() {
    use std::hint::black_box;
    use std::time::Instant;
    const N: u32 = 20_000_000;
    let time = |label: &str, b: &HaltBoard, w: &HaltSubject<'_>, agentic: bool| {
        for _ in 0..N / 10 {
            black_box(black_box(b).check(black_box(w), agentic));
        }
        let start = Instant::now();
        let mut hits = 0u32;
        for _ in 0..N {
            hits += u32::from(black_box(b).check(black_box(w), agentic).is_some());
        }
        let ns = start.elapsed().as_secs_f64() * 1e9 / f64::from(N);
        println!("{label}: {ns:.2} ns per check ({hits} hits)");
    };
    let b = HaltBoard::new();
    let caller = who("192.0.2.7", Some("team-a"), Some("kim"));
    time("nothing halted", &b, &caller, true);
    let n = shield_block::halt::MAX_HALTS;
    for i in 0..n {
        let t = match i % 3 {
            0 => format!("key:k{i}"),
            1 => format!("user:u{i}"),
            _ => format!("ip:10.{}.{}.{}", i / 65536 % 256, i / 256 % 256, i % 256),
        };
        b.engage(engage(HaltScope::Agents, &t)).unwrap();
    }
    time(
        &format!("{n} principal halts, caller not halted"),
        &b,
        &caller,
        true,
    );
    let halted = who("192.0.2.7", Some("k3"), Some("kim"));
    time(
        &format!("{n} principal halts, caller halted"),
        &b,
        &halted,
        true,
    );
    time(
        &format!("{n} principal halts, plain chat of a halted caller"),
        &b,
        &halted,
        false,
    );
}

/// `halt.egress_without_token: refuse`: the strictest principal halt in
/// effect stops egress connections without a token; global halts are
/// left to `check`, and nothing is stopped with the option off.
#[test]
fn egress_without_a_token_follows_principal_halts_when_asked() {
    let (off, _) = board();
    off.engage(engage(HaltScope::All, "key:k")).unwrap();
    assert_eq!(off.egress_without_token(), None, "off by default");

    let (now, c) = clock();
    let b = HaltBoard::new()
        .with_clock(c)
        .refuse_tokenless_egress(true)
        .with_egress_warning(Some("note".into()));
    assert_eq!(b.egress_warning(), Some("note"));
    assert_eq!(b.egress_without_token(), None, "nothing halted");
    b.engage(engage(HaltScope::All, "global")).unwrap();
    assert_eq!(b.egress_without_token(), None, "global: see check");
    b.engage(Engage {
        until: Some(at(T0 + 1_000)),
        ..engage(HaltScope::Agents, "user:u")
    })
    .unwrap();
    let hit = b.egress_without_token().unwrap();
    assert_eq!(
        (hit.target, hit.scope),
        (target("user:u"), HaltScope::Agents)
    );
    b.engage(engage(HaltScope::All, "ip:192.0.2.7")).unwrap();
    assert_eq!(b.egress_without_token().unwrap().scope, HaltScope::All);
    b.release(&target("ip:192.0.2.7"), "ops", None).unwrap();
    now.store(T0 + 2_000, Ordering::SeqCst);
    assert_eq!(b.egress_without_token(), None, "expired");
}

/// Text tool-call formats (`shield_core::halt::text_tool_protocol`, what
/// makes a request agent traffic for `agents` halts without API tool
/// fields) over the detector test corpora: ordinary chat is not taken
/// for agent traffic. The only benign case recognised is the agent system
/// prompt in them (a Cline prompt with a tool tag).
#[test]
fn text_tool_formats_spare_the_detector_corpora() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../shield-detect/tests/it");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no corpus in {}", dir.display());
    let (mut benign, mut other) = (0usize, 0usize);
    let (mut benign_hits, mut other_hits) = (Vec::new(), Vec::new());
    for f in &files {
        let doc: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(f).unwrap()).unwrap();
        let Some(cases) = doc.get("cases").and_then(|c| c.as_sequence()) else {
            continue;
        };
        for c in cases {
            let Some(text) = c.get("text").and_then(|t| t.as_str()) else {
                continue;
            };
            let expect = c.get("expect").and_then(|e| e.as_str()).unwrap_or("");
            let name = ["name", "id", "note"]
                .iter()
                .find_map(|k| c.get(*k).and_then(|v| v.as_str()))
                .map_or_else(|| text.chars().take(60).collect(), str::to_string);
            let label = format!("{}: {name}", f.file_name().unwrap().to_string_lossy());
            let hit = shield_core::halt::text_tool_protocol(text);
            if matches!(expect, "allow" | "pass") {
                benign += 1;
                if hit {
                    benign_hits.push(label);
                }
            } else {
                other += 1;
                if hit {
                    other_hits.push(label);
                }
            }
        }
    }
    println!(
        "text tool formats: {} of {benign} benign cases, {} of {other} other cases\n  benign: \
         {benign_hits:?}\n  other: {other_hits:?}",
        benign_hits.len(),
        other_hits.len()
    );
    assert!(benign >= 100, "{benign} benign cases");
    assert!(
        benign_hits.len() * 100 <= benign,
        "more than 1% of the benign cases: {benign_hits:?}"
    );
}

/// Whatever the board keeps, the next start reads it back: target ids and
/// halts are capped, and the read limit covers the most halts at their
/// largest (here 10,000 halts with 500-character Korean notes, more than
/// 8 MiB).
#[test]
fn the_record_is_never_too_large_to_restore() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(HALT_FILE);
    let keyf = dir.path().join("responses-state.key");
    let a = HaltBoard::new().with_store(path.clone(), keyf.clone(), true);
    assert_eq!(a.restore(), RestoreOutcome::Empty);
    let now = datetime::unix_millis(UtcDateTime::now());
    let note = "가".repeat(500);
    let snap = HaltSnapshot {
        halts: (0..10_000)
            .map(|i| HaltRecord {
                target: target(&format!("key:k{i}")),
                scope: HaltScope::Agents,
                since_ms: now,
                until_ms: None,
                origin: HaltOrigin::Manual,
                actor: "alice".into(),
                note: Some(note.clone()),
                node: None,
            })
            .collect(),
        tombstones: vec![],
    };
    assert_eq!(a.merge_remote(&snap, "b"), 10_000);
    assert_eq!(a.stats().persistence, Persistence::Saved);
    let size = std::fs::metadata(&path).unwrap().len();
    assert!(size > 8 * 1024 * 1024, "{size}");
    let b = HaltBoard::new().with_store(path, keyf, true);
    assert_eq!(
        b.restore(),
        RestoreOutcome::Restored {
            halts: 10_000,
            failsafe: false
        }
    );
    assert!(!b.stats().failsafe);
}

/// Target ids longer than the proxy names clients, or with control
/// characters, and halts too large for the record are refused, and not
/// taken from peers either.
#[test]
fn oversized_targets_and_halts_are_refused() {
    let (b, _) = board();
    let long = format!("user:{}", "u".repeat(129));
    assert_eq!(
        b.engage(engage(HaltScope::Agents, &long)).unwrap_err(),
        HaltError::InvalidTarget
    );
    assert_eq!(
        b.engage(engage(HaltScope::Agents, "key:a\u{7}b"))
            .unwrap_err(),
        HaltError::InvalidTarget
    );
    let ok = format!("user:{}", "가".repeat(128));
    b.engage(engage(HaltScope::Agents, &ok)).unwrap();
    let mut big = engage(HaltScope::Agents, &ok);
    big.actor = "가".repeat(300);
    big.note = Some("\u{1}".repeat(500));
    assert_eq!(b.engage(big).unwrap_err(), HaltError::TooLarge);
    let now = T0;
    let snap = HaltSnapshot {
        halts: vec![HaltRecord {
            target: target(&format!("user:{}", "u".repeat(2_000_000))),
            scope: HaltScope::All,
            since_ms: now,
            until_ms: None,
            origin: HaltOrigin::Manual,
            actor: "alice".into(),
            note: None,
            node: None,
        }],
        tombstones: vec![shield_block::halt::HaltTombstone {
            target: target(&long),
            at_ms: now,
        }],
    };
    assert_eq!(b.merge_remote(&snap, "peer"), 0);
    assert_eq!(b.list().len(), 1);
    assert!(b
        .replication_snapshot()
        .tombstones
        .iter()
        .all(|t| t.target != target(&long)));
    assert_eq!(b.stats().not_kept_invalid, 2, "counted");
}

/// A halt of `key:{name}` engaged at `since_ms`, as a peer sends it.
fn halt_of(name: &str, since_ms: i64, origin: HaltOrigin) -> HaltRecord {
    HaltRecord {
        target: target(&format!("key:{name}")),
        scope: HaltScope::Agents,
        since_ms,
        until_ms: None,
        origin,
        actor: "breaker".into(),
        note: None,
        node: Some("b".into()),
    }
}

/// A full halt table: an operator's halt, here or from a peer, releases
/// the automatic halt engaged first (a release like any other, which
/// peers take too); an automatic halt is refused and a peer's is not
/// taken, and both are counted. With operators' halts only, an operator's
/// halt is refused.
#[test]
fn a_full_table_makes_room_for_an_operators_halt() {
    let (b, now) = board();
    let changes = Arc::new(Mutex::new(Vec::<HaltChange>::new()));
    let seen = changes.clone();
    b.add_hook(Arc::new(move |c: &HaltChange| {
        seen.lock().unwrap().push(c.clone());
    }));
    let snap = HaltSnapshot {
        halts: (0..MAX_HALTS)
            .map(|i| halt_of(&format!("k{i}"), T0 - 20_000 + i as i64, HaltOrigin::Auto))
            .collect(),
        tombstones: vec![],
    };
    assert_eq!(b.merge_remote(&snap, "b"), MAX_HALTS);
    changes.lock().unwrap().clear();

    let mut auto = engage(HaltScope::Agents, "key:new");
    auto.origin = HaltOrigin::Auto;
    assert_eq!(b.engage(auto).unwrap_err(), HaltError::TooMany);
    let peer_auto = HaltSnapshot {
        halts: vec![halt_of("peer-auto", T0, HaltOrigin::Auto)],
        tombstones: vec![],
    };
    assert_eq!(b.merge_remote(&peer_auto, "b"), 0);
    assert_eq!(b.stats().not_kept_full, 2);
    assert_eq!(b.stats().evicted, 0);

    now.fetch_add(1_000, Ordering::SeqCst);
    let e = b.engage(engage(HaltScope::All, "key:ops")).unwrap();
    assert!(e.changed);
    assert_eq!(b.list().len(), MAX_HALTS);
    assert_eq!(b.stats().evicted, 1);
    let w = |k: &'static str| who("192.0.2.1", Some(k), None);
    assert!(b.check(&w("k0"), true).is_none(), "the oldest is released");
    assert!(b.check(&w("k1"), true).is_some());
    assert!(b.check(&w("ops"), false).is_some());
    {
        let seen = changes.lock().unwrap();
        let kinds: Vec<_> = seen
            .iter()
            .map(|c| (c.kind, c.record.target.to_string()))
            .collect();
        assert_eq!(
            kinds,
            [
                (HaltChangeKind::Released, "key:k0".to_string()),
                (HaltChangeKind::Engaged, "key:ops".to_string())
            ]
        );
        assert_eq!(seen[0].actor, EVICTION_ACTOR);
        assert!(seen[0].note.as_deref().unwrap().contains("operator"));
    }
    assert!(b
        .replication_snapshot()
        .tombstones
        .iter()
        .any(|t| t.target == target("key:k0")));

    let peer_ops = HaltSnapshot {
        halts: vec![halt_of("peer-ops", T0, HaltOrigin::Manual)],
        tombstones: vec![],
    };
    assert_eq!(b.merge_remote(&peer_ops, "b"), 2, "k1 released, then taken");
    assert!(b.check(&w("k1"), true).is_none());
    assert!(b.check(&w("peer-ops"), true).is_some());
    assert_eq!(b.stats().evicted, 2);

    let (full, _) = board();
    let snap = HaltSnapshot {
        halts: (0..MAX_HALTS)
            .map(|i| halt_of(&format!("k{i}"), T0 - 20_000, HaltOrigin::Manual))
            .collect(),
        tombstones: vec![],
    };
    assert_eq!(full.merge_remote(&snap, "b"), MAX_HALTS);
    assert_eq!(
        full.engage(engage(HaltScope::All, "key:ops")).unwrap_err(),
        HaltError::TooMany
    );
    assert_eq!(full.stats().evicted, 0);
}

/// Setting `history.raw_encryption_key_file` after install changes the
/// record's key: a record still sealed with the earlier key is restored
/// and sealed again; a record sealed with a key that is gone is refused
/// (fail-safe) and the reason says the key changed.
#[test]
fn a_record_sealed_with_the_previous_key_is_sealed_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(HALT_FILE);
    let state_key = dir.path().join("responses-state.key");
    let raw = dir.path().join("raw.key");
    let other = dir.path().join("other.key");
    shield_history::crypto::load_or_create_key_file(&raw).unwrap();
    shield_history::crypto::load_or_create_key_file(&other).unwrap();

    let (_, c) = clock();
    let a =
        HaltBoard::new()
            .with_clock(c.clone())
            .with_store(path.clone(), state_key.clone(), true);
    assert_eq!(a.restore(), RestoreOutcome::Empty);
    a.engage(engage(HaltScope::All, "key:team-a")).unwrap();

    // The doctor reads it with the earlier key as well.
    assert!(read_record(&path, &raw, false, T0).is_err());
    let s = shield_block::halt::read_record_with(
        &path,
        &raw,
        false,
        std::slice::from_ref(&state_key),
        T0,
    )
    .unwrap()
    .unwrap();
    assert_eq!(s.halts.len(), 1);

    let b = HaltBoard::new()
        .with_clock(c.clone())
        .with_store(path.clone(), raw.clone(), false)
        .with_previous_key(state_key.clone());
    assert_eq!(
        b.restore(),
        RestoreOutcome::Rekeyed {
            halts: 1,
            failsafe: false
        }
    );
    assert!(b.get(&target("key:team-a")).is_some());
    // Sealed again with the raw key: read without the earlier one.
    let c2 = HaltBoard::new()
        .with_clock(c.clone())
        .with_store(path.clone(), raw.clone(), false);
    assert_eq!(
        c2.restore(),
        RestoreOutcome::Restored {
            halts: 1,
            failsafe: false
        }
    );

    // A key that never sealed it: refused, and the reason says why.
    let d = HaltBoard::new()
        .with_clock(c)
        .with_store(path, other, false)
        .with_previous_key(state_key);
    let RestoreOutcome::Failsafe { reason, .. } = d.restore() else {
        panic!("refused");
    };
    assert!(reason.contains("sealed with another key"), "{reason}");
    assert!(d.stats().failsafe);
}

/// What the binary keeps of `b`'s record in the history database.
fn anchor_of(b: &HaltBoard, audit_generation: u64) -> Anchor {
    Anchor::Known {
        record: b.sealed_copy().map(|(_, d)| d.to_vec()),
        audit_generation,
        audit_digest: None,
    }
}

/// Every change names the record generation it led to; the generation
/// goes on across a restart.
#[test]
fn changes_name_the_generation_they_lead_to() {
    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    assert_eq!(b.restore(), RestoreOutcome::Empty);
    let seen: Arc<Mutex<Vec<u64>>> = Arc::default();
    let s = seen.clone();
    b.add_hook(Arc::new(move |c: &HaltChange| {
        s.lock().unwrap().push(c.generation)
    }));
    b.engage(engage(HaltScope::All, "key:a")).unwrap();
    b.engage(engage(HaltScope::Agents, "global")).unwrap();
    b.release(&target("key:a"), "ops", None).unwrap();
    let g = seen.lock().unwrap().clone();
    assert!(g.windows(2).all(|w| w[0] < w[1]), "{g:?}");
    assert_eq!(*g.last().unwrap(), b.record_generation());
    assert_eq!(b.sealed_copy().unwrap().0, b.record_generation());
    let last = b.record_generation();
    drop(b);
    let b = stored(dir.path());
    b.restore();
    assert_eq!(b.sealed_copy().unwrap().0, last, "the record read");
    b.engage(engage(HaltScope::All, "key:b")).unwrap();
    assert!(b.record_generation() > last);
}

/// A record deleted, or replaced by an older validly sealed copy, is not
/// trusted when the history database holds a newer copy: the halts of
/// the copy are restored and the record written again.
#[test]
fn a_record_missing_or_older_than_its_copy_is_recovered() {
    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    let first = Anchor::Known {
        record: None,
        audit_generation: 0,
        audit_digest: None,
    };
    assert_eq!(
        b.restore_anchored(&first),
        RestoreOutcome::Empty,
        "first start"
    );
    b.engage(engage(HaltScope::All, "key:a")).unwrap();
    let old = std::fs::read(dir.path().join(HALT_FILE)).unwrap();
    b.engage(engage(HaltScope::All, "global")).unwrap();
    b.release(&target("key:a"), "ops", None).unwrap();
    let anchor = anchor_of(&b, b.record_generation());
    drop(b);

    std::fs::write(dir.path().join(HALT_FILE), &old).unwrap();
    let b = stored(dir.path());
    let RestoreOutcome::Recovered {
        halts,
        failsafe,
        reason,
    } = b.restore_anchored(&anchor)
    else {
        panic!("expected the copy to be restored");
    };
    assert_eq!((halts, failsafe), (1, false));
    assert!(reason.contains("older than its copy"), "{reason}");
    assert!(b.get(&HaltTarget::Global).is_some());
    assert!(b.get(&target("key:a")).is_none(), "the release is kept");
    drop(b);
    // Written again: the same copy finds the record as new.
    let b = stored(dir.path());
    assert_eq!(
        b.restore_anchored(&anchor),
        RestoreOutcome::Restored {
            halts: 1,
            failsafe: false
        }
    );
    drop(b);

    std::fs::remove_file(dir.path().join(HALT_FILE)).unwrap();
    let b = stored(dir.path());
    let RestoreOutcome::Recovered { halts, reason, .. } = b.restore_anchored(&anchor) else {
        panic!("expected the copy to be restored");
    };
    assert_eq!(halts, 1);
    assert!(reason.contains("is missing"), "{reason}");
    assert!(b.check(&HaltSubject::default(), false).is_some());
}

/// When the halts in effect cannot be established (the audit trail names
/// a newer generation than any record, or the record is missing and its
/// copy does not verify), the fail-safe halt is engaged on top of what
/// the newest record holds.
#[test]
fn halts_that_cannot_be_established_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    b.restore();
    b.engage(engage(HaltScope::Agents, "key:a")).unwrap();
    let g = b.record_generation();
    drop(b);
    let b = stored(dir.path());
    let RestoreOutcome::Failsafe { reason, .. } = b.restore_anchored(&Anchor::Known {
        record: None,
        audit_generation: g + 3,
        audit_digest: None,
    }) else {
        panic!("expected the fail-safe halt");
    };
    assert!(reason.contains("older than its audit trail"), "{reason}");
    assert!(b.stats().failsafe);
    assert!(b.get(&target("key:a")).is_some(), "the record's halts too");

    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    b.restore();
    b.engage(engage(HaltScope::Agents, "key:a")).unwrap();
    drop(b);
    std::fs::remove_file(dir.path().join(HALT_FILE)).unwrap();
    let b = stored(dir.path());
    let garbage = Anchor::Known {
        record: Some(b"garbage".to_vec()),
        audit_generation: 0,
        audit_digest: None,
    };
    assert!(matches!(
        b.restore_anchored(&garbage),
        RestoreOutcome::Failsafe { .. }
    ));
    assert_eq!(
        b.check(&HaltSubject::default(), false).unwrap().scope,
        HaltScope::All
    );
    // Released, the record is as new as anything the database names: a
    // copy that does not verify is replaced by it.
    b.release(&HaltTarget::Global, "ops", None).unwrap();
    drop(b);
    let b = stored(dir.path());
    assert_eq!(
        b.restore_anchored(&garbage),
        RestoreOutcome::Restored {
            halts: 0,
            failsafe: false
        }
    );
}

/// Without the history database nothing is compared (the documented
/// limit); a new database next to an existing record raises nothing.
#[test]
fn nothing_is_compared_without_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    b.restore();
    b.engage(engage(HaltScope::All, "key:a")).unwrap();
    drop(b);
    let b = stored(dir.path());
    let fresh = Anchor::Known {
        record: None,
        audit_generation: 0,
        audit_digest: None,
    };
    assert_eq!(
        b.restore_anchored(&fresh),
        RestoreOutcome::Restored {
            halts: 1,
            failsafe: false
        }
    );
    assert!(b.sealed_copy().is_some(), "for the binary to store");
    drop(b);
    std::fs::remove_file(dir.path().join(HALT_FILE)).unwrap();
    let b = stored(dir.path());
    assert_eq!(
        b.restore_anchored(&Anchor::Unavailable),
        RestoreOutcome::Empty
    );
}

/// Audit records waiting for the audit trail are kept in the record and
/// restored with it.
#[test]
fn audit_records_are_kept_in_the_record() {
    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    b.restore();
    b.engage(engage(HaltScope::All, "global")).unwrap();
    let a = HaltAudit::new(
        T0,
        "ops".into(),
        "[halt] engaged global".into(),
        "{\"generation\":1}".into(),
    );
    assert_eq!(b.set_pending_audit(vec![a.clone()]), Persistence::Saved);
    let path = dir.path().join(HALT_FILE);
    let key = dir.path().join("responses-state.key");
    assert_eq!(
        read_record(&path, &key, true, T0)
            .unwrap()
            .unwrap()
            .pending_audit,
        1
    );
    drop(b);
    let b = stored(dir.path());
    b.restore();
    assert_eq!(b.pending_audit(), vec![a]);
    b.set_pending_audit(Vec::new());
    assert_eq!(
        read_record(&path, &key, true, T0)
            .unwrap()
            .unwrap()
            .pending_audit,
        0
    );
    assert!(b.get(&HaltTarget::Global).is_some());
}

/// A board whose record is kept in the history database only (a
/// PostgreSQL history), sealed with a key in `dir`.
fn in_database(dir: &std::path::Path) -> HaltBoard {
    let (_, c) = clock();
    HaltBoard::new()
        .with_clock(c)
        .with_database_store(dir.join("raw.key"), true)
}

/// What the binary stores of `b`'s record and audit trail.
fn stored_copy(b: &HaltBoard, audit_generation: u64, digest: Option<String>) -> Anchor {
    Anchor::Known {
        record: b.sealed_copy().map(|(_, d)| d.to_vec()),
        audit_generation,
        audit_digest: digest,
    }
}

/// With the record in the history database (no file): halts survive a
/// restart through what the database holds, and a database that cannot
/// be read, a record that does not verify, or one older than its audit
/// trail engage the fail-safe halt like an unreadable file does.
#[test]
fn a_record_kept_in_the_history_database_follows_the_file_rules() {
    let dir = tempfile::tempdir().unwrap();
    let b = in_database(dir.path());
    assert!(b.record_in_database() && b.is_persisted());
    assert_eq!((b.store_path(), b.store_kind()), (None, "database"));
    assert_eq!(
        b.restore_anchored(&Anchor::Known {
            record: None,
            audit_generation: 0,
            audit_digest: None,
        }),
        RestoreOutcome::Empty,
        "first start"
    );
    b.engage(engage(HaltScope::All, "key:a")).unwrap();
    b.engage(engage(HaltScope::Agents, "global")).unwrap();
    assert!(
        std::fs::read_dir(dir.path())
            .unwrap()
            .all(|f| f.unwrap().file_name() != HALT_FILE),
        "no file"
    );
    let g = b.record_generation();
    let anchor = stored_copy(&b, g, None);
    let Anchor::Known { record, .. } = &anchor else {
        unreachable!()
    };
    let summary = read_record_data(
        record.as_deref(),
        &dir.path().join("raw.key"),
        false,
        &[],
        T0,
    )
    .unwrap()
    .unwrap();
    assert_eq!((summary.generation, summary.halts.len()), (g, 2));
    drop(b);

    let b = in_database(dir.path());
    assert_eq!(
        b.restore_anchored(&anchor),
        RestoreOutcome::Restored {
            halts: 2,
            failsafe: false
        }
    );
    assert_eq!(b.copy_generation(), g, "the database holds it already");
    drop(b);

    // The database cannot be read at the start.
    let b = in_database(dir.path());
    let RestoreOutcome::Failsafe { reason, .. } = b.restore_anchored(&Anchor::Unavailable) else {
        panic!("fail-safe");
    };
    assert!(reason.contains("could not be read"), "{reason}");
    assert_eq!(b.stats().persistence, Persistence::Failed);
    drop(b);

    // A record that does not verify is kept aside for the binary.
    let b = in_database(dir.path());
    let garbage = Anchor::Known {
        record: Some(b"garbage".to_vec()),
        audit_generation: g,
        audit_digest: None,
    };
    assert!(matches!(
        b.restore_anchored(&garbage),
        RestoreOutcome::Failsafe { .. }
    ));
    assert_eq!(b.take_rejected_record().as_deref(), Some(&b"garbage"[..]));
    assert_eq!(b.take_rejected_record(), None, "once");
    drop(b);

    // Older than its audit trail: fail-safe over the halts it holds.
    let b = in_database(dir.path());
    let Anchor::Known { record, .. } = anchor.clone() else {
        unreachable!()
    };
    let RestoreOutcome::Failsafe { reason, .. } = b.restore_anchored(&Anchor::Known {
        record,
        audit_generation: g + 2,
        audit_digest: None,
    }) else {
        panic!("fail-safe");
    };
    assert!(reason.contains("older than its audit trail"), "{reason}");
    assert!(b.get(&target("key:a")).is_some());
    assert!(b.stats().failsafe);
}

/// The checkpoint row of the audit trail names the copy's digest: a copy
/// of that generation with other bytes is refused (with the record in the
/// database: fail-safe; next to a file: the file is kept), and doctor's
/// check says so.
#[test]
fn a_copy_other_than_the_one_its_checkpoint_names_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let b = in_database(dir.path());
    b.restore();
    b.engage(engage(HaltScope::All, "key:a")).unwrap();
    let g = b.record_generation();
    let (_, written) = b.sealed_copy().unwrap();
    let named = record_digest(&written);
    // Sealed again at the same generation (other bytes).
    b.set_pending_audit(vec![HaltAudit::new(
        T0,
        "ops".into(),
        "[halt] engaged key:a".into(),
        "{}".into(),
    )]);
    let (g2, other) = b.sealed_copy().unwrap();
    assert_eq!(g2, g);
    assert_ne!(*other, *written);
    drop(b);
    let key = dir.path().join("raw.key");
    assert_eq!(
        check_database_record(Some(&written), &key, false, &[], g, Some(&named), T0),
        Ok(AnchorCheck::Consistent)
    );
    assert!(check_database_record(Some(&other), &key, false, &[], g, Some(&named), T0).is_err());

    let b = in_database(dir.path());
    let RestoreOutcome::Failsafe { reason, .. } = b.restore_anchored(&Anchor::Known {
        record: Some(other.to_vec()),
        audit_generation: g,
        audit_digest: Some(named.clone()),
    }) else {
        panic!("refused");
    };
    assert!(
        reason.contains("is not the record its audit trail names"),
        "{reason}"
    );
    drop(b);
    let b = in_database(dir.path());
    assert!(matches!(
        b.restore_anchored(&Anchor::Known {
            record: Some(written.to_vec()),
            audit_generation: g,
            audit_digest: Some(named.clone()),
        }),
        RestoreOutcome::Restored { halts: 1, .. }
    ));

    // Next to a file: the file wins, the copy is replaced by it.
    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    b.restore();
    b.engage(engage(HaltScope::All, "key:a")).unwrap();
    let g = b.record_generation();
    let anchor = Anchor::Known {
        record: Some(b"{}".to_vec()),
        audit_generation: g,
        audit_digest: Some(named),
    };
    drop(b);
    let b = stored(dir.path());
    assert!(matches!(
        b.restore_anchored(&anchor),
        RestoreOutcome::Restored { halts: 1, .. }
    ));
}

/// An operator's change waits for the copy of its generation in the
/// history database (the binary reports it); when the copy cannot be
/// written the change is in effect and says the copy lags. Automatic
/// halts do not wait.
#[test]
fn an_operator_change_waits_for_its_copy() {
    let dir = tempfile::tempdir().unwrap();
    let b = Arc::new(stored(dir.path()));
    b.restore();
    // Without a writer nothing waits.
    assert_eq!(
        b.engage(engage(HaltScope::All, "key:a"))
            .unwrap()
            .persistence,
        Persistence::Saved
    );
    b.attach_copy_writer();
    // A slow machine is not a lagging copy.
    b.set_copy_wait(std::time::Duration::from_secs(60));
    // A writer that stores every change's copy.
    let weak = Arc::downgrade(&b);
    b.add_hook(Arc::new(move |c: &HaltChange| {
        let (weak, g) = (weak.clone(), c.generation);
        std::thread::spawn(move || {
            if let Some(b) = weak.upgrade() {
                b.copy_written(g);
            }
        });
    }));
    let r = b.engage(engage(HaltScope::All, "key:b")).unwrap();
    assert_eq!(r.persistence, Persistence::Saved);
    assert!(b.copy_generation() >= b.record_generation());
    let r = b.release(&target("key:b"), "ops", None).unwrap();
    assert_eq!(r.persistence, Persistence::Saved);
    assert!(!b.wait_for_copy(
        b.record_generation() + 1,
        std::time::Duration::from_millis(1)
    ));

    // The database cannot be written: no wait, the copy lags.
    let dir = tempfile::tempdir().unwrap();
    let b = stored(dir.path());
    b.restore();
    b.attach_copy_writer();
    b.copy_failed();
    let r = b.engage(engage(HaltScope::All, "key:c")).unwrap();
    assert_eq!(r.persistence, Persistence::CopyPending);
    assert_eq!(b.stats().persistence, Persistence::Saved, "the file is");
    let auto = b
        .engage(Engage {
            origin: HaltOrigin::Auto,
            ..engage(HaltScope::Agents, "key:d")
        })
        .unwrap();
    assert_eq!(auto.persistence, Persistence::Saved, "automatic: no wait");
    assert_eq!(
        b.release(&target("key:c"), "ops", None)
            .unwrap()
            .persistence,
        Persistence::CopyPending
    );

    // With the record in the database, it is not kept until then.
    let dir = tempfile::tempdir().unwrap();
    let b = in_database(dir.path());
    b.restore_anchored(&Anchor::Known {
        record: None,
        audit_generation: 0,
        audit_digest: None,
    });
    b.attach_copy_writer();
    b.copy_failed();
    let r = b.engage(engage(HaltScope::All, "key:c")).unwrap();
    assert_eq!(r.persistence, Persistence::Failed);
    assert_eq!(b.stats().persistence, Persistence::Failed);
    b.copy_written(b.record_generation());
    assert_eq!(b.stats().persistence, Persistence::Saved);
    assert_eq!(
        serde_json::to_value(Persistence::CopyPending).unwrap(),
        "copy_pending"
    );
}

/// `halt.egress_without_token_halts: operator`: automatic halts do not
/// refuse egress connections without a token; an operator's does.
#[test]
fn tokenless_egress_can_follow_operator_halts_only() {
    let (_, c) = clock();
    let b = HaltBoard::new()
        .with_clock(c)
        .refuse_tokenless_egress(true)
        .tokenless_egress_operator_only(true);
    b.engage(Engage {
        origin: HaltOrigin::Auto,
        actor: "circuit_breaker".into(),
        ..engage(HaltScope::Agents, "key:auto")
    })
    .unwrap();
    assert_eq!(b.egress_without_token(), None, "automatic: not counted");
    b.engage(engage(HaltScope::Agents, "user:u")).unwrap();
    assert_eq!(
        b.egress_without_token().unwrap().target,
        target("user:u"),
        "an operator's halt counts"
    );
}
