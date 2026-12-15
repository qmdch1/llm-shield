//! Cluster replication API: change hooks, `apply_remote`, snapshots and
//! tombstones (the network side is tested in shield-cluster).

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shield_block::{
    AutoBlock, AutoBlockOptions, BlockKey, BlockScope, Change, ChangeKind, RemoteOutcome,
};
use shield_config::{AutoBlockConfig, HistoryConfig};
use shield_core::{BlockList, Category, Finding, Method, Principal, Source, Stage, Violation};
use shield_history::{Clock, HistoryOptions, ManualClock};

const BASE: &str = r#"
instant_triggers: [admin_endpoint_probe]
escalation: [10m, 1h, 24h, manual]
window: 24h
auth_failure_threshold: 3
shared_ip_policy: block
"#;

fn cfg() -> AutoBlockConfig {
    serde_yaml::from_str(BASE).unwrap()
}

fn ab(clock: &ManualClock) -> AutoBlock {
    AutoBlock::with_options(
        &cfg(),
        None,
        AutoBlockOptions {
            strike_threshold: 3,
            clock: Arc::new(clock.clone()),
            ..Default::default()
        },
    )
}

/// A block list whose replicated changes are collected.
fn observed(clock: &ManualClock) -> (AutoBlock, Arc<Mutex<Vec<Change>>>) {
    let b = ab(clock);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    b.add_change_hook(Arc::new(move |c: &Change| {
        s.lock().unwrap().push(c.clone())
    }));
    (b, seen)
}

fn take(seen: &Mutex<Vec<Change>>) -> Vec<Change> {
    std::mem::take(&mut *seen.lock().unwrap())
}

fn src(ip: &str, key: Option<&str>) -> Source {
    let mut s = Source::from_peer(ip.parse::<IpAddr>().unwrap());
    s.key_id = key.map(Into::into);
    s
}

/// A probabilistic injection finding with its own rule id (no
/// de-duplication between different rules).
fn strike(source: Source, rule: &str) -> Violation {
    Violation {
        request_id: None,
        source,
        stage: Stage::RequestPrompt,
        findings: vec![Finding::new(
            "t",
            rule,
            Category::PromptInjection,
            Method::Probabilistic,
            0.9,
        )],
        enforced: true,
    }
}

fn kinds(changes: &[Change]) -> Vec<&'static str> {
    changes
        .iter()
        .map(|c| match c.kind {
            ChangeKind::Strike { .. } => "strike",
            ChangeKind::AuthFailure { .. } => "auth_failure",
            ChangeKind::Block { .. } => "block",
            ChangeKind::Release { .. } => "release",
        })
        .collect()
}

fn apply_all(b: &AutoBlock, changes: &[Change], peer: &str) -> Vec<RemoteOutcome> {
    changes.iter().map(|c| b.apply_remote(c, peer)).collect()
}

#[tokio::test]
async fn hooks_fire_once_per_change_and_never_for_remote_applications() {
    let clock = ManualClock::fixed();
    let (a, from_a) = observed(&clock);
    let (b, from_b) = observed(&clock);
    let s = src("192.0.2.10", Some("team-a"));
    let key = Principal::Key("team-a".into());
    for rule in ["r1", "r2"] {
        assert!(a.record_violation(&strike(s.clone(), rule)).await.is_none());
    }
    let blocked = a.record_violation(&strike(s.clone(), "r3")).await.unwrap();
    let changes = take(&from_a);
    assert_eq!(kinds(&changes), ["strike", "strike", "strike", "block"]);
    let ChangeKind::Block {
        block, actor, note, ..
    } = &changes[3].kind
    else {
        unreachable!()
    };
    // A shared key without a signed user: blocked from this client only.
    assert_eq!(block.key.scope(), BlockScope::KeyFromIp);
    assert_eq!(block.key.principal(), key);
    assert_eq!((block.level, block.until), (1, blocked.until));
    assert_eq!((actor.as_str(), note.as_deref()), ("auto", Some("r3")));
    assert_eq!(changes[3].at, block.since);

    assert!(apply_all(&b, &changes, "a")
        .iter()
        .all(|o| *o == RemoteOutcome::Applied));
    assert!(take(&from_b).is_empty(), "no echo of a remote change");
    let hit = b.is_blocked(&s).await.expect("blocked on b");
    assert_eq!((hit.level, hit.until), (1, blocked.until));
    // The same changes again: nothing happens.
    assert!(apply_all(&b, &changes, "a")
        .iter()
        .all(|o| *o == RemoteOutcome::Duplicate));
    assert_eq!(b.active_entries().len(), 1);
    assert!(take(&from_b).is_empty());

    // A release on b reaches a; neither hook sees the other's change.
    b.release(&key, "alice", Some("false positive".into()));
    let rel = take(&from_b);
    assert_eq!(kinds(&rel), ["release"]);
    assert_eq!(apply_all(&a, &rel, "b"), [RemoteOutcome::Applied]);
    assert!(take(&from_a).is_empty());
    assert!(a.is_blocked(&s).await.is_none());
    assert!(b.is_blocked(&s).await.is_none());
    assert_eq!(apply_all(&a, &rel, "b"), [RemoteOutcome::Duplicate]);

    // Without hooks nothing is collected and no tombstone is kept.
    let single = ab(&clock);
    single.block_manual(key.clone(), None, "alice", None);
    single.release(&key, "alice", None);
    assert!(single.replication_snapshot().tombstones.is_empty());
}

#[tokio::test]
async fn removed_hooks_stop_reporting() {
    let clock = ManualClock::fixed();
    let b = ab(&clock);
    let n = Arc::new(Mutex::new(0usize));
    let c = n.clone();
    let id = b.add_change_hook(Arc::new(move |_: &Change| *c.lock().unwrap() += 1));
    b.block_manual(Principal::User("u1".into()), None, "alice", None);
    assert!(b.remove_change_hook(id));
    assert!(!b.remove_change_hook(id));
    b.block_manual(Principal::User("u2".into()), None, "alice", None);
    assert_eq!(*n.lock().unwrap(), 1);
}

/// Strikes count everywhere, with the same (rule, stage) de-duplication,
/// so the threshold is reached after the same number of violations
/// however they are spread.
#[tokio::test]
async fn strikes_are_shared_and_deduplicated_across_instances() {
    let clock = ManualClock::fixed();
    let (a, from_a) = observed(&clock);
    let (b, from_b) = observed(&clock);
    let s = src("192.0.2.20", None);
    let ip = Principal::Ip(s.client_ip);

    assert!(a.record_violation(&strike(s.clone(), "r1")).await.is_none());
    apply_all(&b, &take(&from_a), "a");
    // The same rule on b within the de-duplication window: a retry.
    assert!(b.record_violation(&strike(s.clone(), "r1")).await.is_none());
    assert!(
        take(&from_b).is_empty(),
        "a de-duplicated retry is not sent"
    );
    assert!(b.record_violation(&strike(s.clone(), "r2")).await.is_none());
    apply_all(&a, &take(&from_b), "b");
    // Third distinct strike, back on a: the threshold (3) is reached.
    let blocked = a.record_violation(&strike(s.clone(), "r3")).await;
    assert_eq!(blocked.map(|i| (i.target, i.strike_count)), Some((ip, 3)));
    let changes = take(&from_a);
    assert_eq!(kinds(&changes), ["strike", "block"]);
    apply_all(&b, &changes, "a");
    assert!(b.is_blocked(&s).await.is_some());

    // A strike received twice (by id) or re-sent with a new id within the
    // window is counted once.
    let c = ab(&clock);
    let one = changes[0].clone();
    assert_eq!(c.apply_remote(&one, "a"), RemoteOutcome::Applied);
    let mut again = one.clone();
    again.id = uuid::Uuid::now_v7();
    assert_eq!(c.apply_remote(&again, "a"), RemoteOutcome::Ignored);
    // A counted strike never blocks by itself on the receiver.
    let c = ab(&clock);
    for rule in ["x1", "x2", "x3", "x4"] {
        a.record_violation(&strike(src("192.0.2.21", None), rule))
            .await;
    }
    let strikes: Vec<Change> = take(&from_a)
        .into_iter()
        .filter(|c| matches!(c.kind, ChangeKind::Strike { .. }))
        .collect();
    assert_eq!(strikes.len(), 4);
    apply_all(&c, &strikes, "a");
    assert!(c.active_entries().is_empty());
}

/// Auth failures are counted on every instance; the block from the
/// threshold resets the counter everywhere.
#[tokio::test]
async fn auth_failures_are_shared() {
    let clock = ManualClock::fixed();
    let (a, from_a) = observed(&clock);
    let (b, from_b) = observed(&clock);
    let s = src("192.0.2.30", None);
    for _ in 0..2 {
        assert!(a.record_auth_failure(&s).await.is_none());
        clock.advance(Duration::from_millis(5));
    }
    apply_all(&b, &take(&from_a), "a");
    let info = b
        .record_auth_failure(&s)
        .await
        .expect("third failure blocks");
    assert_eq!(info.strike_count, 3);
    let changes = take(&from_b);
    assert_eq!(kinds(&changes), ["auth_failure", "block"]);
    apply_all(&a, &changes, "b");
    assert!(a.is_blocked(&s).await.is_some());
    // The counter was reset with the block on a too: after the block one
    // failure does not block again.
    clock.advance(Duration::from_secs(11 * 60));
    assert!(a.record_auth_failure(&s).await.is_none());
}

/// The most recent version of a block wins; a release removes the
/// versions it is not older than; an older version or a stale peer cannot
/// bring a released block back.
#[tokio::test]
async fn releases_win_over_older_versions_and_survive_stale_peers() {
    let clock = ManualClock::fixed();
    let (a, from_a) = observed(&clock);
    let (b, from_b) = observed(&clock);
    let (c, _from_c) = observed(&clock);
    let user = Principal::User("mallory".into());
    let s = {
        let mut s = src("192.0.2.40", None);
        s.user_id = Some("mallory".into());
        s
    };
    a.block_manual(user.clone(), None, "alice", Some("investigation".into()));
    let block = take(&from_a);
    apply_all(&b, &block, "a");
    apply_all(&c, &block, "a");
    // c is down from here on. b releases.
    clock.advance(Duration::from_secs(1));
    b.release(&user, "bob", None);
    apply_all(&a, &take(&from_b), "b");
    assert!(a.is_blocked(&s).await.is_none());
    assert!(c.is_blocked(&s).await.is_some(), "c missed the release");

    // The old block change replayed (new id, same version): stale.
    let mut replay = block[0].clone();
    replay.id = uuid::Uuid::now_v7();
    assert_eq!(a.apply_remote(&replay, "a"), RemoteOutcome::Stale);
    // c comes back: a does not adopt c's stale block, c drops it.
    let from_stale = a.merge_remote_snapshot(&c.replication_snapshot(), "c");
    assert_eq!(from_stale.adopted, 0);
    assert!(a.is_blocked(&s).await.is_none());
    let repaired = c.merge_remote_snapshot(&a.replication_snapshot(), "a");
    assert_eq!(repaired.released, 1);
    assert!(c.is_blocked(&s).await.is_none());
    // Merging again changes nothing.
    assert_eq!(
        c.merge_remote_snapshot(&a.replication_snapshot(), "a"),
        Default::default()
    );

    // A new block after the release replicates (newer than the tombstone).
    clock.advance(Duration::from_secs(1));
    c.block_manual(
        user.clone(),
        Some(clock.now() + time_minutes(5)),
        "carol",
        None,
    );
    let merged = a.merge_remote_snapshot(&c.replication_snapshot(), "c");
    assert_eq!(merged.adopted, 1);
    assert!(a.is_blocked(&s).await.is_some());

    // Concurrent blocks: both converge to the most recent version.
    let k = Principal::Key("k1".into());
    let (x, _) = observed(&clock);
    let (y, _) = observed(&clock);
    x.block_manual(k.clone(), Some(clock.now() + time_minutes(10)), "x", None);
    clock.advance(Duration::from_millis(3));
    y.block_manual(k.clone(), Some(clock.now() + time_minutes(30)), "y", None);
    let (sx, sy) = (x.replication_snapshot(), y.replication_snapshot());
    assert_eq!(x.merge_remote_snapshot(&sy, "y").adopted, 1);
    assert_eq!(y.merge_remote_snapshot(&sx, "x").adopted, 0);
    assert_eq!(
        x.replication_snapshot().blocks,
        y.replication_snapshot().blocks
    );
}

fn time_minutes(m: i64) -> shield_core::datetime::SignedDuration {
    shield_core::datetime::SignedDuration::minutes(m)
}

/// A release stamped by an instance whose clock runs ahead still removes
/// the block, and a later local block still replicates past it.
#[tokio::test]
async fn versions_tolerate_clock_skew() {
    let (ca, cb) = (ManualClock::fixed(), ManualClock::fixed());
    // a's clock runs 20 s ahead of b's.
    ca.advance(Duration::from_secs(20));
    let (a, from_a) = observed(&ca);
    let (b, from_b) = observed(&cb);
    let ip = Principal::Ip("192.0.2.50".parse().unwrap());
    let s = src("192.0.2.50", None);
    a.block_manual(ip.clone(), None, "alice", None);
    apply_all(&b, &take(&from_a), "a");
    // b releases 1 s later by its own clock (19 s before a's block time).
    cb.advance(Duration::from_secs(1));
    b.release(&ip, "bob", None);
    let rel = take(&from_b);
    assert!(rel[0].at >= a.replication_snapshot().blocks[0].since);
    apply_all(&a, &rel, "b");
    assert!(a.is_blocked(&s).await.is_none(), "released on a");
    // b blocks again right away: its version is newer than the release.
    b.block_manual(ip.clone(), None, "bob", None);
    let again = take(&from_b);
    assert!(again[0].at > rel[0].at);
    assert_eq!(apply_all(&a, &again, "b"), [RemoteOutcome::Applied]);
    assert!(a.is_blocked(&s).await.is_some());
}

/// A replicated block is persisted with the actor `peer:<node>`, restored
/// after a restart, and tombstones come back from the release rows.
#[tokio::test]
async fn replicated_blocks_and_releases_are_persisted() {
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
    let opts = || AutoBlockOptions {
        clock: Arc::new(clock.clone()),
        ..Default::default()
    };
    let (origin, from_origin) = observed(&clock);
    let key = Principal::Key("svc".into());
    let user = Principal::User("eve".into());
    origin.block_manual(key.clone(), None, "alice", Some("leaked key".into()));
    origin.block_manual(user.clone(), None, "alice", None);
    let blocks = take(&from_origin);
    {
        let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
        let b = AutoBlock::with_options(&cfg(), Some(sink.clone()), opts());
        b.add_change_hook(Arc::new(|_: &Change| {}));
        apply_all(&b, &blocks, "shield-01");
        clock.advance(Duration::from_secs(1));
        origin.release(&user, "alice", Some("cleared".into()));
        apply_all(&b, &take(&from_origin), "shield-01");
        sink.flush().await.unwrap();
        let rows = sink
            .store()
            .block_history(Some("key:svc"), None, None)
            .await
            .unwrap();
        assert_eq!(rows.items.len(), 1);
        assert_eq!(rows.items[0].action, "blocked");
        assert_eq!(rows.items[0].actor, "peer:shield-01");
        assert_eq!(rows.items[0].note.as_deref(), Some("alice: leaked key"));
        let rows = sink
            .store()
            .block_history(Some("user:eve"), None, None)
            .await
            .unwrap();
        let acts: Vec<(&str, &str)> = rows
            .items
            .iter()
            .map(|r| (r.action.as_str(), r.actor.as_str()))
            .collect();
        assert!(acts.contains(&("released", "peer:shield-01")), "{acts:?}");
        handle.shutdown().await;
    }
    let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
    let b = AutoBlock::with_options(&cfg(), Some(sink.clone()), opts());
    assert_eq!(b.restore().await.unwrap(), 1);
    assert_eq!(b.restore_tombstones().await.unwrap(), 1);
    let snap = b.replication_snapshot();
    assert_eq!(snap.blocks.len(), 1);
    assert_eq!(snap.blocks[0].key, BlockKey::of(key.clone()));
    // The version survives the restart exactly.
    assert_eq!(
        snap.blocks[0].since,
        origin.replication_snapshot().blocks[0].since
    );
    assert_eq!(snap.tombstones[0].key, BlockKey::of(user.clone()));
    // The released user's old block is not adopted again.
    let ChangeKind::Block { .. } = &blocks[1].kind else {
        unreachable!()
    };
    assert_eq!(
        b.apply_remote(&blocks[1], "shield-01"),
        RemoteOutcome::Stale
    );
    handle.shutdown().await;
}

#[test]
fn block_keys_round_trip() {
    for s in [
        "ip:192.0.2.1",
        "user:u",
        "key:team/a",
        "unauth-ip:2001:db8::",
        "key-ip:192.0.2.1/team/a",
    ] {
        let k: BlockKey = s.parse().unwrap();
        assert_eq!(k.to_string(), s);
    }
    assert!("nonsense".parse::<BlockKey>().is_err());
    let k: BlockKey = "key-ip:192.0.2.1/k".parse().unwrap();
    assert_eq!(k.scope(), BlockScope::KeyFromIp);
    assert_eq!(k.ip(), Some("192.0.2.1".parse().unwrap()));
}

/// A full map does not take new unauthenticated-IP blocks from peers (the
/// cap would evict them again at every comparison); other blocks still
/// replicate.
#[tokio::test]
async fn a_full_map_does_not_adopt_soft_blocks() {
    use shield_block::BlockRecord;
    let clock = ManualClock::fixed();
    let b = ab(&clock).with_max_tracked(16);
    let block = |key: &str, i: i64| Change {
        id: uuid::Uuid::now_v7(),
        at: clock.now(),
        kind: ChangeKind::Block {
            block: BlockRecord {
                key: key.parse().unwrap(),
                level: 1,
                until: Some(clock.now() + time_minutes(10 + i)),
                strike_count: 3,
                since: clock.now(),
                kernel: false,
            },
            actor: "auto".into(),
            note: None,
            auth_reset: false,
        },
    };
    for i in 0..16 {
        let c = block(&format!("unauth-ip:198.51.100.{i}"), i);
        assert_eq!(b.apply_remote(&c, "a"), RemoteOutcome::Applied);
    }
    let extra = block("unauth-ip:198.51.100.200", 0);
    assert_eq!(b.apply_remote(&extra, "a"), RemoteOutcome::Ignored);
    let user = block("user:u", 0);
    assert_eq!(b.apply_remote(&user, "a"), RemoteOutcome::Applied);
}

// ------------------------------------------------- same millisecond

/// Strikes and failed authentications recorded after a release or forgive
/// on the same instance, within the same millisecond, reach the peers:
/// they are stamped after the release, so a peer that applied the release
/// counts them like the origin does (a fixed clock makes every change of
/// the test fall into one millisecond).
#[tokio::test]
async fn changes_after_a_release_in_the_same_millisecond_are_counted_by_peers() {
    let clock = ManualClock::fixed();
    let (a, seen) = observed(&clock);
    let b = ab(&clock);
    let user = src("10.0.0.5", Some("team-a"));
    a.forgive(&Principal::Key("team-a".into()), "alice", None);
    for rule in ["r1", "r2"] {
        assert!(a
            .record_violation(&strike(user.clone(), rule))
            .await
            .is_none());
    }
    let brute = src("203.0.113.9", None);
    a.forgive(&Principal::Ip(brute.client_ip), "alice", None);
    for _ in 0..2 {
        assert!(a.record_auth_failure(&brute).await.is_none());
    }
    let changes = take(&seen);
    assert_eq!(
        kinds(&changes),
        [
            "release",
            "strike",
            "strike",
            "release",
            "auth_failure",
            "auth_failure"
        ]
    );
    assert!(
        apply_all(&b, &changes, "a")
            .iter()
            .all(|o| *o == RemoteOutcome::Applied),
        "{changes:?}"
    );
    // The third strike / failure reaches the threshold on b as on a.
    assert!(b.record_violation(&strike(user, "r3")).await.is_some());
    assert!(b.record_auth_failure(&brute).await.is_some());
}

/// A second release in the same millisecond also clears, on the peers,
/// what was recorded after the first one.
#[tokio::test]
async fn a_second_release_in_the_same_millisecond_reaches_the_peers() {
    let clock = ManualClock::fixed();
    let (a, seen) = observed(&clock);
    let b = ab(&clock);
    let user = src("10.0.0.5", Some("team-a"));
    let key = Principal::Key("team-a".into());
    a.forgive(&key, "alice", None);
    assert!(a
        .record_violation(&strike(user.clone(), "r1"))
        .await
        .is_none());
    a.forgive(&key, "alice", None);
    let changes = take(&seen);
    assert_eq!(kinds(&changes), ["release", "strike", "release"]);
    assert!(
        apply_all(&b, &changes, "a")
            .iter()
            .all(|o| *o == RemoteOutcome::Applied),
        "{changes:?}"
    );
    // Both instances start from zero strikes again: two more do not block.
    for rule in ["r2", "r3"] {
        assert!(a
            .record_violation(&strike(user.clone(), rule))
            .await
            .is_none());
        assert!(b
            .record_violation(&strike(user.clone(), rule))
            .await
            .is_none());
    }
}
