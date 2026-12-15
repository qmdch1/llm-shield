//! `auto_block.kernel_drop`: which blocks reach the nft sets, the exact
//! argument vectors, re-sync, queue overflow and failure reporting. The nft
//! backend is replaced by a recorder, so nothing here needs root or nft.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use shield_block::kernel::{
    Element, Family, KernelDrop, KernelDropOptions, NftError, NftRunner, NftTarget, Op,
};
use shield_block::{AutoBlock, AutoBlockOptions};
use shield_config::{AutoBlockConfig, HistoryConfig, KernelDropConfig};
use shield_core::datetime::UtcDateTime;
use shield_core::{
    BlockList, Category, EventKind, Finding, MemorySink, Principal, Source, Stage, Violation,
};
use shield_history::{Clock, HistoryOptions, ManualClock};
use tokio::sync::{Notify, Semaphore};

// ------------------------------------------------------------ fixtures

/// Records every invocation; can fail, or hold each call until permits
/// are added to `gate`.
#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<Vec<String>>>,
    fail: AtomicBool,
    gate: Option<Semaphore>,
    entered: Notify,
}

impl Recorder {
    fn gated() -> Self {
        Self {
            gate: Some(Semaphore::new(0)),
            ..Default::default()
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|a| a.join(" "))
            .collect()
    }

    fn raw(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl NftRunner for Recorder {
    async fn run(&self, args: Vec<String>) -> Result<(), NftError> {
        self.calls.lock().unwrap().push(args);
        self.entered.notify_one();
        if let Some(g) = &self.gate {
            g.acquire().await.unwrap().forget();
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(NftError::Failed {
                status: Some(1),
                stderr: "Error: Could not process rule: Operation not permitted".into(),
            });
        }
        Ok(())
    }
}

const BASE: &str = r#"
never_block_ip: ["10.0.1.0/24", "2001:db8:aa:1::5/128"]
trusted_proxies: ["10.0.9.5/32"]
instant_triggers: [admin_endpoint_probe, special_token_injection]
escalation: [10m, 1h, 24h, manual]
window: 24h
auth_failure_threshold: 3
"#;

/// Automatic all-scope IP blocks (the only automatic blocks that reach
/// the kernel): the IP is the identity even for authenticated requests,
/// with the v0.1.0 IP policy.
fn ip_first() -> String {
    format!("{BASE}identity_priority: [ip]\nshared_ip_policy: block\n")
}

fn kd_cfg(ipset: &str, after_level: u8) -> KernelDropConfig {
    KernelDropConfig {
        enabled: true,
        ipset: ipset.into(),
        after_level,
        ..Default::default()
    }
}

struct Rig {
    b: AutoBlock,
    rec: Arc<Recorder>,
    clock: ManualClock,
}

impl Rig {
    async fn idle(&self) {
        self.b.kernel_drop().unwrap().idle().await;
    }
}

fn rig_with(
    yaml: &str,
    ipset: &str,
    after_level: u8,
    rec: Recorder,
    opts: KernelDropOptions,
) -> Rig {
    let c: AutoBlockConfig = serde_yaml::from_str(yaml).unwrap();
    let rec = Arc::new(rec);
    let clock = ManualClock::fixed();
    let kd = KernelDrop::spawn(&kd_cfg(ipset, after_level), rec.clone(), opts).unwrap();
    let b = AutoBlock::with_options(
        &c,
        None,
        AutoBlockOptions {
            strike_threshold: 3,
            clock: Arc::new(clock.clone()),
            ..Default::default()
        },
    )
    .with_kernel_drop(kd);
    Rig { b, rec, clock }
}

fn rig(after_level: u8) -> Rig {
    rig_with(
        BASE,
        "shield_block",
        after_level,
        Recorder::default(),
        KernelDropOptions::default(),
    )
}

/// [`rig`] with [`ip_first`].
fn rig_ip(after_level: u8) -> Rig {
    rig_with(
        &ip_first(),
        "shield_block",
        after_level,
        Recorder::default(),
        KernelDropOptions::default(),
    )
}

fn src(ip: &str, key: Option<&str>, user: Option<&str>) -> Source {
    let mut s = Source::from_peer(ip.parse::<IpAddr>().unwrap());
    s.key_id = key.map(Into::into);
    s.user_id = user.map(Into::into);
    s
}

/// An attack in the request content (instant trigger).
fn attack(source: Source) -> Violation {
    Violation {
        request_id: None,
        source,
        stage: Stage::RequestPrompt,
        findings: vec![Finding::deterministic(
            "t",
            "special_token_injection",
            Category::SpecialTokenInjection,
        )],
        enforced: true,
    }
}

/// A probe (transport instant trigger).
fn probe(source: Source) -> Violation {
    Violation {
        request_id: None,
        source,
        stage: Stage::Transport,
        findings: vec![Finding::deterministic(
            "t",
            "admin_endpoint_probe",
            Category::AdminEndpointProbe,
        )
        .with_stage(Stage::Transport)],
        enforced: true,
    }
}

fn ip(s: &str) -> Principal {
    Principal::Ip(s.parse().unwrap())
}

fn upsert(set: &str, el: &str, timeout: Option<u64>) -> String {
    let t = timeout.map_or(String::new(), |t| format!(" timeout {t}s"));
    format!(
        "add element inet shield {set} {{ {el} }} ; delete element inet shield {set} {{ {el} }} ; \
         add element inet shield {set} {{ {el}{t} }}"
    )
}

fn remove(set: &str, el: &str) -> String {
    format!(
        "add element inet shield {set} {{ {el} }} ; delete element inet shield {set} {{ {el} }}"
    )
}

// ------------------------------------------------------ name handling

#[test]
fn ipset_parsing_and_validation() {
    let t = NftTarget::parse("shield_block").unwrap();
    assert_eq!(t.family, Family::Inet);
    assert_eq!(t.table, "shield");
    assert_eq!(t.set_v4, "shield_block");
    assert_eq!(t.set_v6, "shield_block6");

    let t = NftTarget::parse("  ip6   filter  blocked ").unwrap();
    assert_eq!(
        (t.family, t.table.as_str(), t.set_v4.as_str()),
        (Family::Ip6, "filter", "blocked")
    );
    assert_eq!(t.managed_sets(), vec![("blocked6", true)]);
    assert_eq!(
        NftTarget::parse("ip t s").unwrap().managed_sets(),
        vec![("s", false)]
    );

    for bad in [
        "",
        "a b",
        "inet t s x",
        "bridge t s",
        "INET t s",
        "inet t s;flush",
        "inet t; s",
        "inet t-1 s",
        "inet t {s}",
        "inet 1t s",
        "shield$(reboot)",
        "set\nflush",
        "ä",
    ] {
        assert!(NftTarget::parse(bad).is_err(), "{bad:?} must be rejected");
    }
    // 64 characters is the limit, and the IPv6 set name `<set>6` must fit.
    assert!(NftTarget::parse(&"s".repeat(63)).is_ok());
    let err = NftTarget::parse(&"s".repeat(64)).unwrap_err();
    assert!(err.to_string().contains("too long"), "{err}");
    assert!(NftTarget::parse(&format!("inet {} s", "t".repeat(65))).is_err());
}

#[test]
fn spawn_rejects_bad_names() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _g = rt.enter();
    let err = KernelDrop::spawn(
        &kd_cfg("inet shield bad-name", 3),
        Arc::new(Recorder::default()),
        KernelDropOptions::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("bad-name"), "{err}");
}

#[test]
fn spawn_outside_a_runtime_is_an_error() {
    let err = KernelDrop::spawn(
        &kd_cfg("shield_block", 3),
        Arc::new(Recorder::default()),
        KernelDropOptions::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("Tokio"), "{err}");
}

#[test]
fn elements_canonicalize_and_refuse_special_addresses() {
    let t = NftTarget::parse("shield_block").unwrap();
    let el = |s: &str, p: u8| t.element(s.parse().unwrap(), p).map(|e| e.to_string());
    assert_eq!(el("192.0.2.7", 64).as_deref(), Some("192.0.2.7"));
    // IPv4-mapped IPv6 is folded to IPv4 (goes to the IPv4 set).
    assert_eq!(el("::ffff:192.0.2.7", 64).as_deref(), Some("192.0.2.7"));
    assert!(matches!(
        t.element("::ffff:192.0.2.7".parse().unwrap(), 64),
        Some(Element::V4(_))
    ));
    // IPv6 becomes the block bucket network.
    assert_eq!(
        el("2001:db8:1:2:aaaa::1", 64).as_deref(),
        Some("2001:db8:1:2::/64")
    );
    assert_eq!(el("2001:db8::1", 128).as_deref(), Some("2001:db8::1"));
    assert_eq!(el("2001:db8::1", 48).as_deref(), Some("2001:db8::/48"));
    for never in [
        "127.0.0.1",
        "127.9.9.9",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "::ffff:0.0.0.0",
        "ff02::1",
        // The /64 of ::1 starts at `::`.
        "::2",
    ] {
        assert_eq!(el(never, 64), None, "{never} must never be dropped");
    }
    // A family only carries its own addresses.
    let v4only = NftTarget::parse("ip filter s").unwrap();
    assert!(v4only.element("2001:db8::1".parse().unwrap(), 64).is_none());
    assert!(v4only.element("192.0.2.1".parse().unwrap(), 64).is_some());
    let v6only = NftTarget::parse("ip6 filter s").unwrap();
    assert!(v6only.element("192.0.2.1".parse().unwrap(), 64).is_none());
    assert!(v6only
        .element("::ffff:192.0.2.1".parse().unwrap(), 64)
        .is_none());
}

#[test]
fn argument_vectors_are_exact() {
    let t = NftTarget::parse("inet shield shield_block").unwrap();
    let v4 = t.element("192.0.2.7".parse().unwrap(), 64).unwrap();
    let v6 = t.element("2001:db8:1:2::9".parse().unwrap(), 64).unwrap();
    let args = t.batch_args(&[
        Op::Add {
            element: v4,
            timeout: Some(Duration::from_secs(600)),
        },
        Op::Remove { element: v6 },
    ]);
    let expect: Vec<&str> = vec![
        "add",
        "element",
        "inet",
        "shield",
        "shield_block",
        "{",
        "192.0.2.7",
        "}",
        ";",
        "delete",
        "element",
        "inet",
        "shield",
        "shield_block",
        "{",
        "192.0.2.7",
        "}",
        ";",
        "add",
        "element",
        "inet",
        "shield",
        "shield_block",
        "{",
        "192.0.2.7",
        "timeout",
        "600s",
        "}",
        ";",
        "add",
        "element",
        "inet",
        "shield",
        "shield_block6",
        "{",
        "2001:db8:1:2::/64",
        "}",
        ";",
        "delete",
        "element",
        "inet",
        "shield",
        "shield_block6",
        "{",
        "2001:db8:1:2::/64",
        "}",
    ];
    assert_eq!(args, expect);
    // No token ever starts with '-' (could be read as an nft option).
    assert!(args.iter().all(|a| !a.starts_with('-')));

    // Indefinite: no timeout token.
    let args = t.batch_args(&[Op::Add {
        element: v4,
        timeout: None,
    }]);
    assert_eq!(args.last().unwrap(), "}");
    assert!(!args.iter().any(|a| a == "timeout"));

    assert_eq!(
        t.list_args("shield_block"),
        vec!["list", "set", "inet", "shield", "shield_block"]
    );
}

#[test]
fn resync_arguments_flush_then_add_in_chunks() {
    let t = NftTarget::parse("shield_block").unwrap();
    let a = t.element("192.0.2.1".parse().unwrap(), 64).unwrap();
    let b = t.element("192.0.2.2".parse().unwrap(), 64).unwrap();
    let c = t.element("2001:db8::1".parse().unwrap(), 64).unwrap();
    let inv = t.resync_args(&[(a, Some(Duration::from_millis(1500))), (b, None), (c, None)]);
    assert_eq!(inv.len(), 1);
    assert_eq!(
        inv[0].join(" "),
        "flush set inet shield shield_block ; flush set inet shield shield_block6 ; \
         add element inet shield shield_block { 192.0.2.1 timeout 2s , 192.0.2.2 } ; \
         add element inet shield shield_block6 { 2001:db8::/64 }"
    );
    // Nothing active: only the flushes.
    assert_eq!(
        t.resync_args(&[])[0].join(" "),
        "flush set inet shield shield_block ; flush set inet shield shield_block6"
    );
    // Family `ip`: the IPv6 set is not touched.
    let t4 = NftTarget::parse("ip filter blk").unwrap();
    assert_eq!(t4.resync_args(&[])[0].join(" "), "flush set ip filter blk");
    // Large sets are split into bounded invocations.
    let many: Vec<_> = (0..1200u32)
        .map(|i| {
            let ip = std::net::Ipv4Addr::from(0x0a64_0000 + i);
            (Element::V4(ip), None)
        })
        .collect();
    let inv = t.resync_args(&many);
    assert_eq!(inv.len(), 3);
    assert!(inv[0][0] == "flush" && inv[1][0] == "add" && inv[2][0] == "add");
    let count = |v: &Vec<String>| v.iter().filter(|a| a.starts_with("10.")).count();
    assert_eq!(inv.iter().map(count).sum::<usize>(), 1200);
}

// ------------------------------------------------- which blocks qualify

#[tokio::test]
async fn ip_blocks_reach_the_kernel_from_after_level() {
    let r = rig_ip(3);
    let s = src("203.0.113.9", Some("k"), None);
    let mut levels = Vec::new();
    for mins in [10u64, 60, 1440] {
        let info = r.b.record_violation(&attack(s.clone())).await.unwrap();
        levels.push(info.level);
        r.idle().await;
        if info.level < 3 {
            assert!(
                r.rec.calls().is_empty(),
                "level {} stays in Shield",
                info.level
            );
        }
        r.clock.advance(Duration::from_secs(mins * 60 + 1));
    }
    assert_eq!(levels, vec![1, 2, 3]);
    // Level 3 = 24h: element timeout matches the block.
    assert_eq!(
        r.rec.calls(),
        vec![upsert("shield_block", "203.0.113.9", Some(86_400))]
    );
    // The level-3 block expired (clock advanced past it): removal is
    // issued when Shield notices, the kernel already expired it.
    assert!(r.b.is_blocked(&s).await.is_none());
    r.idle().await;
    assert_eq!(r.rec.calls().len(), 2);
    assert_eq!(r.rec.calls()[1], remove("shield_block", "203.0.113.9"));
}

#[tokio::test]
async fn key_user_and_key_from_ip_blocks_never_reach_the_kernel() {
    let r = rig(1);
    // Shared key (no signed user): key-from-IP block.
    let info =
        r.b.record_violation(&attack(src("198.51.100.30", Some("team-a"), None)))
            .await
            .unwrap();
    assert_eq!(info.target, Principal::Key("team-a".into()));
    // Signed user: user block.
    let info =
        r.b.record_violation(&attack(src("198.51.100.31", Some("team-b"), Some("alice"))))
            .await
            .unwrap();
    assert_eq!(info.target, Principal::User("alice".into()));
    // Admin blocks of keys and users, even indefinite.
    r.b.block_manual(Principal::Key("k2".into()), None, "admin", None);
    r.b.block_manual(Principal::User("bob".into()), None, "admin", None);
    r.idle().await;
    assert!(r.rec.calls().is_empty(), "{:?}", r.rec.calls());
    r.b.release(&Principal::Key("team-a".into()), "admin", None);
    r.b.release(&Principal::User("bob".into()), "admin", None);
    r.idle().await;
    assert!(r.rec.calls().is_empty(), "{:?}", r.rec.calls());

    // Unauthenticated-IP blocks do not either (OPS-3: they must not cut
    // off authenticated users behind the same NAT).
    let info =
        r.b.record_violation(&probe(src("198.51.100.32", None, None)))
            .await
            .unwrap();
    assert_eq!(info.target, ip("198.51.100.32"));
    r.idle().await;
    assert!(r.rec.calls().is_empty(), "{:?}", r.rec.calls());
    // Control: an admin block of the address does.
    r.b.block_manual(ip("198.51.100.32"), None, "admin", None);
    r.idle().await;
    assert_eq!(
        r.rec.calls(),
        vec![upsert("shield_block", "198.51.100.32", None)]
    );
}

#[tokio::test]
async fn exempt_loopback_and_overlapping_addresses_are_never_dropped() {
    let r = rig(1);
    let later = Some(UtcDateTime::now() + shield_core::datetime::SignedDuration::hours(1));
    for target in [
        "10.0.1.5",        // never_block_ip
        "::ffff:10.0.1.7", // never_block_ip, mapped form
        "10.0.9.5",        // trusted_proxies
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "2001:db8:aa:1::99", // its /64 contains never_block 2001:db8:aa:1::5
    ] {
        r.b.block_manual(ip(target), None, "admin", None);
        r.b.block_manual(ip(target), later, "admin", None);
    }
    // Brute force from an exempt address never blocks at all.
    for _ in 0..5 {
        r.b.record_auth_failure(&src("10.0.1.9", None, None)).await;
    }
    r.idle().await;
    assert!(r.rec.calls().is_empty(), "{:?}", r.rec.calls());
    // Releasing them sends nothing either.
    r.b.release(&ip("10.0.1.5"), "admin", None);
    r.idle().await;
    assert!(r.rec.calls().is_empty());
}

#[tokio::test]
async fn manual_blocks_mapped_addresses_and_ipv6_buckets() {
    let r = rig(3);
    let now = r.clock.now();
    // Manual timed block below after_level: Shield only.
    r.b.block_manual(
        ip("198.51.100.20"),
        Some(now + shield_core::datetime::SignedDuration::hours(1)),
        "admin",
        None,
    );
    r.idle().await;
    assert!(r.rec.calls().is_empty());
    // Indefinite manual block: dropped until released, no timeout.
    r.b.block_manual(ip("::ffff:198.51.100.21"), None, "admin", None);
    r.b.block_manual(ip("2001:db8:1:2::abcd"), None, "admin", None);
    r.idle().await;
    let calls = r.rec.calls();
    let both = calls.join(" ; ");
    assert!(
        both.contains(&upsert("shield_block", "198.51.100.21", None)),
        "{calls:?}"
    );
    assert!(
        both.contains(&upsert("shield_block6", "2001:db8:1:2::/64", None)),
        "{calls:?}"
    );
    assert!(!both.contains("::ffff:"), "mapped form never reaches nft");
    // Changing the indefinite block into a short timed one (level 1 <
    // after_level) takes it out of the kernel.
    let n = calls.len();
    r.b.block_manual(
        ip("198.51.100.21"),
        Some(now + shield_core::datetime::SignedDuration::minutes(5)),
        "admin",
        None,
    );
    r.idle().await;
    assert_eq!(
        r.rec.calls()[n..],
        [remove("shield_block", "198.51.100.21")]
    );
    // Release of the IPv6 block (any address of the /64).
    r.b.release(&ip("2001:db8:1:2::1"), "admin", None);
    r.idle().await;
    assert_eq!(
        r.rec.calls().last().unwrap(),
        &remove("shield_block6", "2001:db8:1:2::/64")
    );
}

#[tokio::test]
async fn release_and_expiry_remove_elements() {
    let r = rig_ip(1);
    r.b.block_manual(ip("198.51.100.8"), None, "admin", None);
    r.idle().await;
    assert_eq!(
        r.rec.calls(),
        vec![upsert("shield_block", "198.51.100.8", None)]
    );
    r.b.release(&ip("198.51.100.8"), "admin", Some("ok".into()));
    r.idle().await;
    assert_eq!(r.rec.calls()[1], remove("shield_block", "198.51.100.8"));

    // Timed: element timeout = remaining block time; expiry removes it.
    let s = src("198.51.100.9", Some("k"), None);
    r.b.record_violation(&attack(s.clone())).await.unwrap();
    r.idle().await;
    assert_eq!(
        r.rec.calls()[2],
        upsert("shield_block", "198.51.100.9", Some(600))
    );
    r.clock.advance(Duration::from_secs(600));
    assert!(r.b.is_blocked(&s).await.is_none());
    r.idle().await;
    assert_eq!(r.rec.calls()[3], remove("shield_block", "198.51.100.9"));
    assert_eq!(r.rec.calls().len(), 4);
}

#[tokio::test]
async fn ip_and_unauthenticated_blocks_of_one_ip_are_merged() {
    let r = rig(1);
    let s = src("198.51.100.40", None, None);
    // Unauthenticated-IP block (10m): never in the kernel. Then an admin
    // block of the same IP for 2h: that one is.
    r.b.record_violation(&probe(s.clone())).await.unwrap();
    r.idle().await;
    assert!(r.rec.calls().is_empty(), "{:?}", r.rec.calls());
    let now = r.clock.now();
    r.b.block_manual(
        ip("198.51.100.40"),
        Some(now + shield_core::datetime::SignedDuration::hours(2)),
        "admin",
        None,
    );
    r.idle().await;
    let calls = r.rec.calls();
    assert_eq!(
        calls,
        vec![upsert("shield_block", "198.51.100.40", Some(7200))]
    );
    // The 10m unauthenticated block expiring leaves the 2h element alone.
    r.clock.advance(Duration::from_secs(11 * 60));
    let _ = r.b.active_entries();
    r.idle().await;
    assert_eq!(r.rec.calls(), calls);
    // Release removes both blocks and the element.
    r.b.release(&ip("198.51.100.40"), "admin", None);
    r.idle().await;
    assert_eq!(
        r.rec.calls().last().unwrap(),
        &remove("shield_block", "198.51.100.40")
    );
    assert!(r.b.active().is_empty());
}

#[tokio::test]
async fn shadow_mode_never_touches_the_kernel() {
    let r = rig_with(
        &format!("{BASE}mode: shadow\n"),
        "shield_block",
        1,
        Recorder::default(),
        KernelDropOptions::default(),
    );
    r.b.block_manual(ip("198.51.100.50"), None, "admin", None);
    assert!(r
        .b
        .record_violation(&attack(src("198.51.100.51", None, None)))
        .await
        .is_none());
    r.idle().await;
    assert!(r.rec.calls().is_empty());
    // A re-sync in shadow mode only empties the sets.
    assert!(r.b.kernel_drop_resync());
    r.idle().await;
    assert_eq!(
        r.rec.calls(),
        vec!["flush set inet shield shield_block ; flush set inet shield shield_block6"]
    );
}

#[tokio::test]
async fn family_ip_ignores_ipv6_blocks() {
    let r = rig_with(
        BASE,
        "ip filter blk",
        1,
        Recorder::default(),
        KernelDropOptions::default(),
    );
    r.b.block_manual(ip("2001:db8:5::1"), None, "admin", None);
    r.idle().await;
    assert!(r.rec.calls().is_empty());
    r.b.block_manual(ip("192.0.2.80"), None, "admin", None);
    r.idle().await;
    assert_eq!(
        r.rec.calls(),
        vec!["add element ip filter blk { 192.0.2.80 } ; delete element ip filter blk { 192.0.2.80 } ; add element ip filter blk { 192.0.2.80 }"]
    );
}

// ------------------------------------------------------------- re-sync

#[tokio::test]
async fn resync_flushes_and_adds_active_qualifying_blocks() {
    let r = rig(1);
    r.b.record_violation(&probe(src("198.51.100.1", None, None)))
        .await
        .unwrap();
    r.b.block_manual(ip("198.51.100.2"), None, "admin", None);
    r.b.block_manual(ip("2001:db8:9:9::1"), None, "admin", None);
    r.b.block_manual(Principal::Key("k".into()), None, "admin", None);
    r.b.block_manual(ip("10.0.1.1"), None, "admin", None); // exempt
    r.idle().await;
    let before = r.rec.calls().len();
    r.clock.advance(Duration::from_secs(120));
    assert!(r.b.kernel_drop_resync());
    r.idle().await;
    // The unauthenticated-IP block of .1 is not dropped in the kernel.
    assert_eq!(
        r.rec.calls()[before..],
        [
            "flush set inet shield shield_block ; flush set inet shield shield_block6 ; \
          add element inet shield shield_block { 198.51.100.2 } ; \
          add element inet shield shield_block6 { 2001:db8:9:9::/64 }"
                .to_string()
        ]
    );
    assert_eq!(r.b.kernel_drop().unwrap().counters().resyncs, 1);
}

/// After a restart the kernel sets are rebuilt from the persisted blocks.
#[tokio::test]
async fn resync_after_restart_matches_persisted_blocks() {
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
    let c: AutoBlockConfig = serde_yaml::from_str(BASE).unwrap();
    let opts = AutoBlockOptions {
        strike_threshold: 3,
        clock: Arc::new(clock.clone()),
        ..Default::default()
    };
    {
        let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
        let b = AutoBlock::with_options(&c, Some(sink.clone()), opts.clone());
        b.record_violation(&probe(src("198.51.100.60", None, None)))
            .await
            .unwrap();
        b.block_manual(ip("198.51.100.61"), None, "admin", None);
        b.block_manual(Principal::Key("k".into()), None, "admin", None);
        sink.flush().await.unwrap();
        handle.shutdown().await;
    }
    clock.advance(Duration::from_secs(60));
    let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
    let rec = Arc::new(Recorder::default());
    let kd = KernelDrop::spawn(
        &kd_cfg("shield_block", 1),
        rec.clone(),
        KernelDropOptions::default(),
    )
    .unwrap();
    let b = AutoBlock::with_options(&c, Some(sink.clone()), opts).with_kernel_drop(kd);
    assert_eq!(b.restore().await.unwrap(), 3);
    assert!(b.kernel_drop_resync());
    b.kernel_drop().unwrap().idle().await;
    // The manual block comes back in the kernel; the unauthenticated-IP
    // block of .60 does not qualify.
    assert_eq!(
        rec.calls(),
        vec![
            "flush set inet shield shield_block ; flush set inet shield shield_block6 ; \
              add element inet shield shield_block { 198.51.100.61 }"
        ]
    );
    handle.shutdown().await;
}

// ------------------------------------------------------ flow control

#[tokio::test]
async fn changes_are_coalesced_per_element() {
    let r = rig_with(
        BASE,
        "shield_block",
        1,
        Recorder::gated(),
        KernelDropOptions::default(),
    );
    // The first change occupies the worker...
    r.b.block_manual(ip("192.0.2.1"), None, "admin", None);
    r.rec.entered.notified().await;
    // ...while these queue up and collapse into one invocation.
    r.b.block_manual(ip("192.0.2.3"), None, "admin", None);
    r.b.block_manual(ip("192.0.2.2"), None, "admin", None);
    r.b.release(&ip("192.0.2.3"), "admin", None);
    r.b.block_manual(ip("192.0.2.2"), None, "admin", None);
    r.rec.gate.as_ref().unwrap().add_permits(100);
    r.idle().await;
    let t = r.b.kernel_drop().unwrap().target().clone();
    let el = |s: &str| t.element(s.parse().unwrap(), 64).unwrap();
    let raw = r.rec.raw();
    assert_eq!(raw.len(), 2, "{:?}", r.rec.calls());
    assert_eq!(
        raw[1],
        t.batch_args(&[
            Op::Add {
                element: el("192.0.2.2"),
                timeout: None
            },
            Op::Remove {
                element: el("192.0.2.3")
            },
        ])
    );
}

#[tokio::test]
async fn queue_overflow_drops_counts_and_resyncs() {
    let r = rig_with(
        BASE,
        "shield_block",
        1,
        Recorder::gated(),
        KernelDropOptions {
            queue_capacity: 2,
            max_batch: 1,
            ..Default::default()
        },
    );
    r.b.block_manual(ip("192.0.2.100"), None, "admin", None);
    r.rec.entered.notified().await;
    // Worker busy, queue holds 2: the remaining 8 are dropped, not spawned.
    for i in 101..=110 {
        r.b.block_manual(ip(&format!("192.0.2.{i}")), None, "admin", None);
    }
    let kd = r.b.kernel_drop().unwrap();
    assert_eq!(kd.counters().dropped, 8);
    assert_eq!(kd.counters().queued, 3);
    r.rec.gate.as_ref().unwrap().add_permits(1000);
    r.idle().await;
    assert_eq!(r.rec.calls().len(), 3, "one invocation per accepted change");
    // The next sweep repairs the kernel state with a full snapshot.
    r.clock.advance(Duration::from_secs(31));
    let _ = r.b.is_blocked(&src("198.51.100.200", None, None)).await;
    r.idle().await;
    let calls = r.rec.calls();
    assert_eq!(calls.len(), 4);
    let last = &calls[3];
    assert!(
        last.starts_with("flush set inet shield shield_block ;"),
        "{last}"
    );
    for i in 100..=110 {
        assert!(last.contains(&format!("192.0.2.{i}")), "{last}");
    }
    assert!(!kd.take_resync_due(), "re-sync no longer due");
    assert_eq!(kd.counters().resyncs, 1);
}

#[tokio::test]
async fn failures_raise_one_event_per_streak() {
    let events = Arc::new(MemorySink::new());
    let rec = Recorder::default();
    rec.fail.store(true, Ordering::SeqCst);
    let r = rig_with(
        BASE,
        "shield_block",
        1,
        rec,
        KernelDropOptions {
            events: Some(events.clone()),
            ..Default::default()
        },
    );
    for i in 1..=3 {
        r.b.block_manual(ip(&format!("192.0.2.{i}")), None, "admin", None);
        r.idle().await;
    }
    let kd = r.b.kernel_drop().unwrap();
    assert_eq!(kd.counters().commands_failed, 3);
    let evs = events.events();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].kind, EventKind::SystemDegraded);
    assert!(evs[0]
        .reason_text
        .as_deref()
        .unwrap()
        .contains("kernel_drop"));
    assert_eq!(evs[0].findings[0].rule_id, "kernel_drop_failure");
    // Recovery, then a new failure streak: one more event.
    r.rec.fail.store(false, Ordering::SeqCst);
    r.b.block_manual(ip("192.0.2.4"), None, "admin", None);
    r.idle().await;
    r.rec.fail.store(true, Ordering::SeqCst);
    r.b.block_manual(ip("192.0.2.5"), None, "admin", None);
    r.b.block_manual(ip("192.0.2.6"), None, "admin", None);
    r.idle().await;
    assert_eq!(kd.counters().commands_ok, 1);
    assert_eq!(events.events().len(), 2);
}

// ------------------------------------------------ real process runner

#[cfg(unix)]
mod command_runner {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    use super::*;
    use shield_block::kernel::CommandRunner;

    /// An executable shell script `name` in `dir`.
    ///
    /// The file is written by a child process, never by this one. A
    /// descriptor that this process holds open for writing is inherited by
    /// every child another test thread forks at that moment (until that
    /// child's `exec` closes it), and executing the script while such a
    /// child exists fails with ETXTBSY, "Text file busy": the runner under
    /// test then reported a spawn error instead of the failure or timeout
    /// the test was about (seen on a loaded CI runner).
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let p = dir.join(name);
        let mut sh = Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(&p)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        sh.stdin
            .take()
            .unwrap()
            .write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
            .unwrap();
        assert!(sh.wait().unwrap().success(), "writing {}", p.display());
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o755
        );
        p
    }

    /// `nft -f -` with the commands on stdin, one per line; the argument
    /// vector is fixed, so a large batch never hits the argv limit.
    #[tokio::test]
    async fn commands_are_written_to_stdin_one_per_line() {
        let dir = tempfile::tempdir().unwrap();
        let argv = dir.path().join("argv");
        let input = dir.path().join("stdin");
        let prog = script(
            dir.path(),
            "nft",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'; /bin/cat > '{}'",
                argv.display(),
                input.display()
            ),
        );
        let t = NftTarget::parse("shield_block").unwrap();
        let v4 = t.element("192.0.2.7".parse().unwrap(), 64).unwrap();
        let v6 = t.element("2001:db8:1:2::9".parse().unwrap(), 64).unwrap();
        let args = t.batch_args(&[
            Op::Add {
                element: v4,
                timeout: Some(Duration::from_secs(600)),
            },
            Op::Remove { element: v6 },
        ]);
        CommandRunner::new(&prog).run(args).await.unwrap();
        assert_eq!(std::fs::read_to_string(&argv).unwrap(), "-f\n-\n");
        assert_eq!(
            std::fs::read_to_string(&input).unwrap(),
            "add element inet shield shield_block { 192.0.2.7 }\n\
             delete element inet shield shield_block { 192.0.2.7 }\n\
             add element inet shield shield_block { 192.0.2.7 timeout 600s }\n\
             add element inet shield shield_block6 { 2001:db8:1:2::/64 }\n\
             delete element inet shield shield_block6 { 2001:db8:1:2::/64 }\n"
        );

        // A re-sync of 20k elements (far beyond what fits comfortably on a
        // command line) goes through stdin in bounded invocations.
        let many: Vec<_> = (0..20_000u32)
            .map(|i| (Element::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i)), None))
            .collect();
        for args in t.resync_args(&many) {
            CommandRunner::new(&prog).run(args).await.unwrap();
        }
        let last = std::fs::read_to_string(&input).unwrap();
        assert!(last.starts_with("add element inet shield shield_block { "));
        assert!(
            last.ends_with("10.0.78.31 }\n"),
            "{}",
            &last[last.len() - 40..]
        );
    }

    /// Tokens outside the nft alphabet never reach the program (no second
    /// command via a newline or `;`, no `#` comment, no shell syntax).
    #[tokio::test]
    async fn unsafe_tokens_are_refused_before_spawning() {
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran");
        let prog = script(dir.path(), "nft", &format!(": > '{}'", ran.display()));
        for bad in [
            "$(id)",
            "*",
            "a b",
            "x\nflush ruleset",
            "x;y",
            "#",
            "'",
            "\"",
            "-f",
            "",
        ] {
            let args = vec!["list".to_string(), "set".to_string(), bad.to_string()];
            let err = CommandRunner::new(&prog).run(args).await.unwrap_err();
            assert!(matches!(err, NftError::Spawn(_)), "{bad:?}: {err}");
        }
        assert!(!ran.exists(), "nft must not run with an unsafe token");
    }

    #[tokio::test]
    async fn failures_timeouts_and_missing_binary() {
        let dir = tempfile::tempdir().unwrap();
        let prog = script(
            dir.path(),
            "fail",
            "echo 'Error: Could not process rule: Operation not permitted' >&2; exit 1",
        );
        let err = CommandRunner::new(&prog).run(vec![]).await.unwrap_err();
        assert!(
            matches!(
                err,
                NftError::Failed {
                    status: Some(1),
                    ..
                }
            ),
            "{err}"
        );
        assert!(err.is_permission());

        let prog = script(dir.path(), "slow", "exec /bin/sleep 10");
        let started = Instant::now();
        let err = CommandRunner::new(&prog)
            .with_timeout(Duration::from_millis(200))
            .run(vec![])
            .await
            .unwrap_err();
        assert_eq!(err, NftError::Timeout);
        assert!(started.elapsed() < Duration::from_secs(5));

        let err = CommandRunner::new(dir.path().join("missing"))
            .run(vec![])
            .await
            .unwrap_err();
        assert!(matches!(err, NftError::Spawn(_)), "{err}");
    }
}

// ------------------------------------------------- cluster replication

/// A block replicated from a peer follows the receiver's kernel-drop
/// rules with the origin's evidence decision: a manual (indefinite) IP
/// block is dropped, an automatic level-1 block is not (below
/// `after_level`), and a replicated release removes the element.
#[tokio::test]
async fn replicated_blocks_follow_the_kernel_drop_rules() {
    use shield_block::{Change, ChangeKind};
    let r = rig(3);
    let origin = AutoBlock::with_options(
        &serde_yaml::from_str::<AutoBlockConfig>(&ip_first()).unwrap(),
        None,
        AutoBlockOptions {
            clock: Arc::new(r.clock.clone()),
            ..Default::default()
        },
    );
    let seen: Arc<Mutex<Vec<Change>>> = Arc::default();
    let s = seen.clone();
    origin.add_change_hook(Arc::new(move |c: &Change| {
        s.lock().unwrap().push(c.clone())
    }));
    let take = || std::mem::take(&mut *seen.lock().unwrap());

    origin.block_manual(ip("192.0.2.80"), None, "alice", None);
    // Automatic, level 1, direct attack: eligible, but below after_level.
    origin
        .record_violation(&attack(src("192.0.2.81", None, None)))
        .await
        .expect("blocked");
    let changes = take();
    assert!(changes.iter().any(
        |c| matches!(&c.kind, ChangeKind::Block { block, .. } if block.kernel && block.level == 1)
    ));
    for c in &changes {
        r.b.apply_remote(c, "shield-01");
    }
    r.idle().await;
    assert_eq!(r.rec.calls(), [upsert("shield_block", "192.0.2.80", None)]);

    origin.release(&ip("192.0.2.80"), "alice", None);
    for c in take() {
        r.b.apply_remote(&c, "shield-01");
    }
    r.idle().await;
    assert_eq!(
        r.rec.calls(),
        [
            upsert("shield_block", "192.0.2.80", None),
            remove("shield_block", "192.0.2.80")
        ]
    );
}

// ------------------------------------------------------------ supervision

/// Panics on its first invocation (standing in for a bug on the worker's
/// path), then records like [`Recorder`].
#[derive(Default)]
struct PanicsOnce {
    panicked: AtomicBool,
    rec: Recorder,
}

#[async_trait]
impl NftRunner for PanicsOnce {
    async fn run(&self, args: Vec<String>) -> Result<(), NftError> {
        if !self.panicked.swap(true, Ordering::SeqCst) {
            panic!("nft runner panic requested by a test");
        }
        self.rec.run(args).await
    }
}

/// The nft worker does not stop for good when it panics: it is restarted
/// (after a bounded back-off), asks for a full re-sync because it lost
/// its view of the sets, executes what comes next, and the panic is
/// reported as a `system.degraded` event.
#[tokio::test]
async fn a_panicking_worker_is_restarted_and_reported() {
    let events = Arc::new(MemorySink::new());
    let health = shield_history::Health::new();
    let runner = Arc::new(PanicsOnce::default());
    let kd = KernelDrop::spawn(
        &kd_cfg("shield_block", 1),
        runner.clone(),
        KernelDropOptions {
            events: Some(events.clone()),
            resync_interval: Some(Duration::ZERO),
            health: Some(health.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let el = |ip: &str| kd.target().element(ip.parse().unwrap(), 64).unwrap();
    kd.submit(Op::Add {
        element: el("203.0.113.7"),
        timeout: None,
    });
    // The restarted worker wants a snapshot (it lost its mirror).
    let mut due = false;
    for _ in 0..100 {
        if kd.take_resync_due() {
            due = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(due, "no re-sync asked for after the panic");
    assert!(kd.try_resync(vec![(el("203.0.113.7"), None)]));
    kd.submit(Op::Add {
        element: el("203.0.113.8"),
        timeout: None,
    });
    tokio::time::timeout(Duration::from_secs(10), kd.idle())
        .await
        .unwrap();
    let calls = runner.rec.calls();
    assert!(
        calls.iter().any(|c| c.contains("203.0.113.7"))
            && calls.iter().any(|c| c.contains("203.0.113.8")),
        "{calls:?}"
    );
    let degraded: Vec<_> = events
        .events()
        .into_iter()
        .filter(|e| e.kind == EventKind::SystemDegraded)
        .collect();
    assert_eq!(degraded.len(), 1, "{degraded:?}");
    let reason = degraded[0].reason_text.clone().unwrap_or_default();
    assert!(
        reason.contains("kernel_drop") && reason.contains("restarted"),
        "{reason}"
    );
    assert!(reason.contains("panic"), "{reason}");
    // The counters and the supervision registry tell the same.
    assert_eq!(kd.counters().restarts, 1);
    let task = health
        .snapshot()
        .tasks
        .into_iter()
        .find(|t| t.name == shield_block::kernel::KERNEL_DROP_TASK)
        .unwrap();
    assert_eq!(task.restarts, 1);
    assert_eq!(task.state, shield_history::TaskState::Running);
    assert!(task.last_error.unwrap().contains("panic"));
}
