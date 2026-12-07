//! OPS-3 kernel drop: only all-scope IP blocks from attack evidence of the
//! TCP peer (or a human) reach the kernel; failures and firewall reloads
//! are repaired by re-syncs.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use shield_block::kernel::{KernelDrop, KernelDropOptions, NftError, NftRunner};
use shield_block::{AutoBlock, AutoBlockOptions};
use shield_config::{AutoBlockConfig, HistoryConfig, KernelDropConfig};
use shield_core::{BlockList, Category, Finding, Principal, Source, Stage, Violation};
use shield_history::{HistoryOptions, ManualClock};

#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<String>>,
    fail: AtomicBool,
    /// Fail only this many more invocations (then succeed).
    fail_next: Mutex<usize>,
}

impl Recorder {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl NftRunner for Recorder {
    async fn run(&self, args: Vec<String>) -> Result<(), NftError> {
        self.calls.lock().unwrap().push(args.join(" "));
        let once = {
            let mut n = self.fail_next.lock().unwrap();
            let fail = *n > 0;
            *n = n.saturating_sub(1);
            fail
        };
        if once || self.fail.load(Ordering::SeqCst) {
            return Err(NftError::Failed {
                status: Some(1),
                stderr: "Error: No such file or directory; table inet shield".into(),
            });
        }
        Ok(())
    }
}

const BASE: &str = r#"
never_block_ip: ["10.0.1.0/24"]
trusted_proxies: ["10.0.9.0/24"]
instant_triggers: [admin_endpoint_probe, special_token_injection]
escalation: [10m, 1h, 24h, manual]
window: 24h
auth_failure_threshold: 3
identity_priority: [ip]
shared_ip_policy: block
"#;

struct Rig {
    b: AutoBlock,
    rec: Arc<Recorder>,
}

impl Rig {
    async fn idle(&self) {
        self.b.kernel_drop().unwrap().idle().await;
    }
}

fn rig(opts: KernelDropOptions) -> Rig {
    rig_with(BASE, opts, None)
}

fn rig_with(yaml: &str, opts: KernelDropOptions, clock: Option<&ManualClock>) -> Rig {
    let c: AutoBlockConfig = serde_yaml::from_str(yaml).unwrap();
    let rec = Arc::new(Recorder::default());
    let kd = KernelDrop::spawn(
        &KernelDropConfig {
            enabled: true,
            after_level: 1,
            ..Default::default()
        },
        rec.clone(),
        opts,
    )
    .unwrap();
    let clock = clock.cloned().unwrap_or_else(ManualClock::fixed);
    let b = AutoBlock::with_options(
        &c,
        None,
        AutoBlockOptions {
            clock: Arc::new(clock),
            ..Default::default()
        },
    )
    .with_kernel_drop(kd);
    Rig { b, rec }
}

fn src(ip: &str, key: Option<&str>) -> Source {
    let mut s = Source::from_peer(ip.parse::<IpAddr>().unwrap());
    s.key_id = key.map(Into::into);
    s
}

fn forwarded(peer: &str, client: &str, key: Option<&str>) -> Source {
    let mut s = src(peer, key);
    s.client_ip = client.parse().unwrap();
    s.forwarded_chain = vec![client.to_string()];
    s
}

fn viol(source: Source, f: Finding) -> Violation {
    Violation {
        request_id: None,
        stage: if f.stage == Stage::Transport {
            Stage::Transport
        } else {
            Stage::RequestPrompt
        },
        source,
        findings: vec![f],
        enforced: true,
    }
}

fn attack() -> Finding {
    Finding::deterministic(
        "rules",
        "special_token_injection",
        Category::SpecialTokenInjection,
    )
}

fn probe() -> Finding {
    Finding::deterministic("p", "admin_endpoint_probe", Category::AdminEndpointProbe)
        .with_stage(Stage::Transport)
}

fn upsert(el: &str, timeout: Option<u64>) -> String {
    let t = timeout.map_or(String::new(), |t| format!(" timeout {t}s"));
    format!(
        "add element inet shield shield_block {{ {el} }} ; delete element inet shield shield_block {{ {el} }} ; \
         add element inet shield shield_block {{ {el}{t} }}"
    )
}

fn fast() -> KernelDropOptions {
    KernelDropOptions {
        retry_backoff: Duration::from_millis(30),
        resync_interval: Some(Duration::ZERO),
        ..Default::default()
    }
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------- which blocks qualify

#[tokio::test]
async fn only_direct_attack_ip_blocks_reach_the_kernel() {
    let r = rig(KernelDropOptions::default());
    // Attack evidence for the TCP peer itself: dropped in the kernel.
    let info =
        r.b.record_violation(&viol(src("203.0.113.1", Some("k")), attack()))
            .await
            .unwrap();
    assert_eq!(info.target, Principal::Ip("203.0.113.1".parse().unwrap()));
    r.idle().await;
    assert_eq!(r.rec.calls(), vec![upsert("203.0.113.1", Some(600))]);

    // The client address came from X-Forwarded-For: Shield blocks it, the
    // kernel (which sees the proxy) does not.
    let s = forwarded("10.0.9.7", "203.0.113.2", Some("k"));
    let info =
        r.b.record_violation(&viol(s.clone(), attack()))
            .await
            .unwrap();
    assert_eq!(info.target, Principal::Ip("203.0.113.2".parse().unwrap()));
    assert!(r.b.is_blocked(&s).await.is_some());
    // Probe-only evidence: Shield only.
    r.b.record_violation(&viol(src("203.0.113.3", Some("k")), probe()))
        .await
        .unwrap();
    // Unauthenticated-IP blocks (probe, attack, brute force): Shield only.
    r.b.record_violation(&viol(src("203.0.113.4", None), attack()))
        .await
        .unwrap();
    for _ in 0..3 {
        r.b.record_auth_failure(&src("203.0.113.5", None)).await;
    }
    assert_eq!(r.b.active().len(), 5);
    r.idle().await;
    assert_eq!(r.rec.calls().len(), 1, "{:?}", r.rec.calls());

    // Even an admin block of a trusted proxy / never_block address is not.
    r.b.block_manual(
        Principal::Ip("10.0.9.7".parse().unwrap()),
        None,
        "admin",
        None,
    );
    r.b.block_manual(
        Principal::Ip("10.0.1.3".parse().unwrap()),
        None,
        "admin",
        None,
    );
    r.idle().await;
    assert_eq!(r.rec.calls().len(), 1, "{:?}", r.rec.calls());
    // A resync only carries the qualifying element.
    assert!(r.b.kernel_drop_resync());
    r.idle().await;
    assert_eq!(
        r.rec.calls().last().unwrap(),
        "flush set inet shield shield_block ; flush set inet shield shield_block6 ; \
         add element inet shield shield_block { 203.0.113.1 timeout 600s }"
    );
}

/// The shared-NAT scenario of item 3: ten bad-auth requests per step
/// would have put a whole office NAT in the kernel at level 3.
#[tokio::test]
async fn brute_force_from_a_nat_never_reaches_the_kernel() {
    let clock = ManualClock::fixed();
    let r = rig_with(BASE, KernelDropOptions::default(), Some(&clock));
    let nat = src("198.51.100.77", None);
    let mut levels = Vec::new();
    for _ in 0..4 {
        let mut last = None;
        for _ in 0..3 {
            last = r.b.record_auth_failure(&nat).await.or(last);
        }
        let info = last.expect("brute force blocks unauthenticated requests");
        levels.push(info.level);
        clock.advance(Duration::from_secs(25 * 3600));
    }
    assert_eq!(levels, vec![1, 1, 1, 1], "window passes between rounds");
    r.idle().await;
    assert!(r.rec.calls().is_empty(), "{:?}", r.rec.calls());
}

// ------------------------------------------------------------ self-repair

#[tokio::test]
async fn a_failed_batch_marks_dirty_and_is_retried_from_the_mirror() {
    let r = rig(fast());
    // First snapshot: the worker's mirror becomes authoritative.
    assert!(r.b.kernel_drop_resync());
    r.idle().await;
    let kd = r.b.kernel_drop().unwrap();
    *r.rec.fail_next.lock().unwrap() = 1;
    r.b.block_manual(
        Principal::Ip("192.0.2.9".parse().unwrap()),
        None,
        "admin",
        None,
    );
    r.idle().await;
    assert_eq!(kd.counters().commands_failed, 1);
    assert!(kd.resync_pending(), "a failed batch marks the handle dirty");
    // The worker retries with a full re-sync after the backoff.
    wait_for("repair", || kd.counters().repairs >= 1).await;
    r.idle().await;
    assert_eq!(
        r.rec.calls().last().unwrap(),
        "flush set inet shield shield_block ; flush set inet shield shield_block6 ; \
         add element inet shield shield_block { 192.0.2.9 }"
    );
    // The sweep may still send a snapshot once the backoff passed.
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(kd.take_resync_due());
    assert!(!kd.take_resync_due());
}

/// A failed removal of an indefinite element after an admin release is
/// repaired (the element would otherwise stay dropped forever).
#[tokio::test]
async fn a_failed_removal_after_release_is_repaired() {
    let r = rig(fast());
    assert!(r.b.kernel_drop_resync());
    let target = Principal::Ip("192.0.2.10".parse().unwrap());
    r.b.block_manual(target.clone(), None, "admin", None);
    r.idle().await;
    let kd = r.b.kernel_drop().unwrap();
    r.rec.fail.store(true, Ordering::SeqCst);
    r.b.release(&target, "admin", None).unwrap();
    r.idle().await;
    assert!(kd.resync_pending());
    // Not before the backoff: no snapshot is requested yet.
    assert!(!kd.take_resync_due());
    // nft works again: the next retry flushes without the element.
    r.rec.fail.store(false, Ordering::SeqCst);
    let before = r.rec.calls().len();
    wait_for("repair", || {
        r.rec.calls()[before..]
            .iter()
            .any(|c| c.starts_with("flush set") && !c.contains("192.0.2.10"))
    })
    .await;
}

/// A firewall reload empties the sets: the periodic re-sync puts the
/// elements back without any traffic.
#[tokio::test]
async fn periodic_resync_restores_the_sets() {
    let r = rig(KernelDropOptions {
        resync_interval: Some(Duration::from_millis(50)),
        ..Default::default()
    });
    r.b.block_manual(
        Principal::Ip("192.0.2.11".parse().unwrap()),
        None,
        "admin",
        None,
    );
    r.idle().await;
    // No snapshot yet: the mirror is not authoritative, nothing periodic.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(r.b.kernel_drop().unwrap().counters().repairs, 0);
    assert!(r.b.kernel_drop_resync());
    let kd = r.b.kernel_drop().unwrap();
    wait_for("periodic re-syncs", || kd.counters().repairs >= 2).await;
    let calls = r.rec.calls();
    assert!(
        calls
            .last()
            .unwrap()
            .ends_with("add element inet shield shield_block { 192.0.2.11 }"),
        "{calls:?}"
    );
}

/// Kernel eligibility is persisted with the block: after a restart the
/// qualifying automatic IP block (direct attack) is dropped in the kernel
/// again, next to the manual one (also when older than the window); the
/// automatic blocks that never qualified (address from X-Forwarded-For,
/// probe-only, unauthenticated-IP) stay out.
#[tokio::test]
async fn restored_ip_blocks_keep_their_kernel_eligibility() {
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
    let c: AutoBlockConfig =
        serde_yaml::from_str(&BASE.replace("window: 24h", "window: 1h")).unwrap();
    let opts = || AutoBlockOptions {
        clock: Arc::new(clock.clone()),
        ..Default::default()
    };
    {
        let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
        let b = AutoBlock::with_options(&c, Some(sink.clone()), opts());
        b.block_manual(
            Principal::Ip("192.0.2.20".parse().unwrap()),
            None,
            "admin",
            None,
        );
        sink.flush().await.unwrap();
        // Later than the window: the manual block's row is out of range.
        clock.advance(Duration::from_secs(2 * 3600));
        b.record_violation(&viol(src("192.0.2.21", Some("k")), attack()))
            .await
            .unwrap();
        b.record_violation(&viol(
            forwarded("10.0.9.7", "192.0.2.22", Some("k")),
            attack(),
        ))
        .await
        .unwrap();
        b.record_violation(&viol(src("192.0.2.23", Some("k")), probe()))
            .await
            .unwrap();
        b.record_violation(&viol(src("192.0.2.24", None), attack()))
            .await
            .unwrap();
        sink.flush().await.unwrap();
        let rows = sink.store().active_blocks().await.unwrap();
        let kd = |t: &str| rows.iter().find(|r| r.target == t).unwrap().kernel_drop;
        assert_eq!(kd("ip:192.0.2.20"), Some(true));
        assert_eq!(kd("ip:192.0.2.21"), Some(true));
        assert_eq!(kd("ip:192.0.2.22"), Some(false));
        assert_eq!(kd("ip:192.0.2.23"), Some(false));
        assert_eq!(kd("unauth-ip:192.0.2.24"), Some(false));
        handle.shutdown().await;
    }
    let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
    let rec = Arc::new(Recorder::default());
    let kd = KernelDrop::spawn(
        &KernelDropConfig {
            enabled: true,
            after_level: 1,
            ..Default::default()
        },
        rec.clone(),
        KernelDropOptions::default(),
    )
    .unwrap();
    let b = AutoBlock::with_options(&c, Some(sink.clone()), opts()).with_kernel_drop(kd);
    assert_eq!(b.restore().await.unwrap(), 5);
    assert!(b.kernel_drop_resync());
    b.kernel_drop().unwrap().idle().await;
    assert_eq!(
        rec.calls(),
        vec![
            "flush set inet shield shield_block ; flush set inet shield shield_block6 ; \
             add element inet shield shield_block { 192.0.2.20 , 192.0.2.21 timeout 600s }"
        ]
    );
    // A release after the restart removes the restored element again.
    b.release(&Principal::Ip("192.0.2.21".parse().unwrap()), "admin", None)
        .unwrap();
    b.kernel_drop().unwrap().idle().await;
    assert_eq!(
        rec.calls().last().unwrap(),
        "add element inet shield shield_block { 192.0.2.21 } ; \
         delete element inet shield shield_block { 192.0.2.21 }"
    );
    handle.shutdown().await;
}

/// Opens a history fixture of shield-history (an older schema without
/// `active_blocks.kernel_drop`) in a temp dir.
async fn open_fixture(
    name: &str,
    clock: &ManualClock,
) -> (
    tempfile::TempDir,
    Arc<shield_history::HistorySink>,
    shield_history::HistoryHandle,
) {
    let src_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../shield-history/tests/fixtures")
        .join(name);
    let dir = tempfile::tempdir().unwrap();
    for f in ["h.db", "chain.key", "chain.key.checkpoint"] {
        std::fs::copy(src_dir.join(f), dir.path().join(f)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path().join(f), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
    }
    let hcfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    let (sink, handle) = shield_history::start_with(
        &hcfg,
        HistoryOptions {
            retention_interval: None,
            checkpoint_interval: None,
            maintenance_interval: None,
            chain_key_file: Some(dir.path().join("chain.key")),
            clock: Arc::new(clock.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(sink.is_persistent(), "{:?}", sink.status());
    (dir, sink, handle)
}

/// Rows written before the eligibility column existed (NULL) fall back to
/// the block_history actor: the admin block `ip:10.9.9.9` of the pre-time
/// fixture keeps kernel drop, the automatic indefinite `ip:10.9.9.9` of the
/// v0.1.0 fixture does not (its evidence was never stored).
#[tokio::test]
async fn legacy_rows_fall_back_to_the_block_actor() {
    for (fixture, expect) in [
        (
            "pre-time",
            "flush set inet shield shield_block ; flush set inet shield shield_block6 ; \
             add element inet shield shield_block { 10.9.9.9 }",
        ),
        (
            "v0.1.0",
            "flush set inet shield shield_block ; flush set inet shield shield_block6",
        ),
    ] {
        let clock = ManualClock::fixed();
        let (_dir, sink, handle) = open_fixture(fixture, &clock).await;
        assert!(
            sink.store()
                .active_blocks()
                .await
                .unwrap()
                .iter()
                .all(|r| r.kernel_drop.is_none()),
            "{fixture}"
        );
        let rec = Arc::new(Recorder::default());
        let kd = KernelDrop::spawn(
            &KernelDropConfig {
                enabled: true,
                after_level: 1,
                ..Default::default()
            },
            rec.clone(),
            KernelDropOptions::default(),
        )
        .unwrap();
        let c: AutoBlockConfig = serde_yaml::from_str(BASE).unwrap();
        let b = AutoBlock::with_options(
            &c,
            Some(sink.clone()),
            AutoBlockOptions {
                clock: Arc::new(clock.clone()),
                ..Default::default()
            },
        )
        .with_kernel_drop(kd);
        assert!(b.restore().await.unwrap() >= 1, "{fixture}");
        assert!(b.kernel_drop_resync());
        b.kernel_drop().unwrap().idle().await;
        assert_eq!(rec.calls(), vec![expect.to_string()], "{fixture}");
        handle.shutdown().await;
    }
}
