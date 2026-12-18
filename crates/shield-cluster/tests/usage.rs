//! Shared usage (`cluster.share`) between two and three in-process
//! instances on loopback, each link through a relay the test can cut: a
//! client's requests spread over the instances are limited by the
//! combined count within the stated bound; a partitioned instance keeps
//! enforcing its own count and converges once the link heals; a retried
//! request is applied once; tokens and risk contributions travel; usage
//! sent before the proxy is attached, or to an instance that shares
//! nothing, is not lost or applied silently.
//!
//! The exchange here is a plain counter (requests per key against a fixed
//! limit) so the tests see the transport; the proxy's GCRA buckets, quota
//! counters and risk scores have their own tests in `shield-proxy` and the
//! two-process test in `bin/shield/tests/cluster_share.rs`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shield_block::AutoBlock;
use shield_cluster::protocol::{
    self, write_signed, Secret, Signer, UsageRequest, UsageResponse, WireRate, USAGE_PATH,
};
use shield_cluster::{
    Cluster, ClusterOptions, RateUsage, RiskUsage, Timing, TokenUsage, Usage, UsageApplied,
    UsageExchange,
};
use shield_config::{ClusterConfig, ClusterPeer, ClusterShareConfig, DurationSpec};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

const SECRET: &str = "4f1c7d1b0e9a6f3c2b5d8e7a9c0f1e2d3b4a5c6d7e8f9a0b1c2d3e4f5a6b7c8d";
const INTERVAL_MS: u64 = 50;
const BUDGET: Duration = Duration::from_millis(500);

fn secret_file(dir: &Path) -> PathBuf {
    let p = dir.join("cluster.key");
    std::fs::write(&p, format!("{SECRET}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    p
}

/// A per-key request counter against one limit: what this instance
/// served (`own`), what it knows in all (`seen`, its own and its peers'),
/// tokens and risk received, and what waits for the next hand-over.
#[derive(Default)]
struct Meter {
    st: Mutex<MeterState>,
}

#[derive(Default)]
struct MeterState {
    pending: HashMap<String, u32>,
    own: HashMap<String, u64>,
    seen: HashMap<String, u64>,
    pending_tokens: Vec<TokenUsage>,
    pending_risk: Vec<RiskUsage>,
    tokens: HashMap<String, u64>,
    risk: HashMap<String, f64>,
}

impl Meter {
    /// One request of `key`: served while the known total is below
    /// `limit` (never waits for a peer).
    fn serve(&self, key: &str, limit: u64) -> bool {
        let mut st = self.st.lock().unwrap();
        if st.seen.get(key).copied().unwrap_or(0) >= limit {
            return false;
        }
        *st.seen.entry(key.into()).or_default() += 1;
        *st.own.entry(key.into()).or_default() += 1;
        *st.pending.entry(key.into()).or_default() += 1;
        true
    }

    fn seen(&self, key: &str) -> u64 {
        self.st.lock().unwrap().seen.get(key).copied().unwrap_or(0)
    }

    fn own(&self, key: &str) -> u64 {
        self.st.lock().unwrap().own.get(key).copied().unwrap_or(0)
    }
}

impl UsageExchange for Meter {
    fn drain(&self) -> Usage {
        let mut st = self.st.lock().unwrap();
        let now = Instant::now();
        Usage {
            rates: st
                .pending
                .drain()
                .map(|(k, n)| RateUsage {
                    limiter: "key".into(),
                    key: vec![k],
                    n,
                    v: now,
                    cell: Duration::from_millis(1),
                })
                .collect(),
            tokens: std::mem::take(&mut st.pending_tokens),
            risk: std::mem::take(&mut st.pending_risk),
        }
    }

    fn apply(&self, _peer: &str, u: Usage) -> UsageApplied {
        let mut st = self.st.lock().unwrap();
        for r in &u.rates {
            *st.seen.entry(r.key[0].clone()).or_default() += u64::from(r.n);
        }
        for t in &u.tokens {
            *st.tokens.entry(t.bucket.clone()).or_default() += t.tokens;
        }
        for r in &u.risk {
            *st.risk.entry(r.principal.clone()).or_default() += r.add;
        }
        UsageApplied {
            applied: u.len() as u32,
            dropped: 0,
        }
    }
}

/// A TCP relay from `listen` to `to` that the test can cut (open
/// connections are closed, new ones are closed at once) and heal.
struct Relay {
    open: Arc<AtomicBool>,
    cut_now: Arc<tokio::sync::Notify>,
}

impl Relay {
    async fn start(to: SocketAddr) -> (Arc<Self>, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let relay = Arc::new(Self {
            open: Arc::new(AtomicBool::new(true)),
            cut_now: Arc::new(tokio::sync::Notify::new()),
        });
        let r = relay.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = l.accept().await else {
                    continue;
                };
                if !r.open.load(Ordering::SeqCst) {
                    let _ = inbound.shutdown().await;
                    continue;
                }
                let cut = r.cut_now.clone();
                tokio::spawn(async move {
                    let Ok(mut out) = TcpStream::connect(to).await else {
                        return;
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut out) => {}
                        _ = cut.notified() => {}
                    }
                });
            }
        });
        (relay, addr)
    }

    fn cut(&self) {
        self.open.store(false, Ordering::SeqCst);
        self.cut_now.notify_waiters();
    }

    fn heal(&self) {
        self.open.store(true, Ordering::SeqCst);
    }
}

struct Node {
    cluster: Cluster,
    meter: Arc<Meter>,
}

/// `n` instances, every link `i -> j` through its own relay
/// (`relays[i][j]`).
struct Net {
    nodes: Vec<Node>,
    relays: Vec<Vec<Option<Arc<Relay>>>>,
    _dir: tempfile::TempDir,
}

fn timing() -> Timing {
    Timing {
        retry_min: Duration::from_millis(20),
        retry_max: Duration::from_millis(100),
        initial_sync: None,
        connect_timeout: Duration::from_millis(500),
        request_timeout: Duration::from_secs(2),
    }
}

impl Net {
    async fn start(n: usize, share: ClusterShareConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let secret = secret_file(dir.path());
        let mut listeners = Vec::new();
        for _ in 0..n {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            listeners.push((l, a));
        }
        let mut relays: Vec<Vec<Option<Arc<Relay>>>> = Vec::new();
        let mut urls: Vec<Vec<Option<String>>> = Vec::new();
        for i in 0..n {
            let mut row = Vec::new();
            let mut url_row = Vec::new();
            for (j, (_, to)) in listeners.iter().enumerate() {
                if i == j {
                    row.push(None);
                    url_row.push(None);
                    continue;
                }
                let (r, addr) = Relay::start(*to).await;
                row.push(Some(r));
                url_row.push(Some(format!("http://{addr}")));
            }
            relays.push(row);
            urls.push(url_row);
        }
        let mut nodes = Vec::new();
        for (i, (l, addr)) in listeners.into_iter().enumerate() {
            let cfg = ClusterConfig {
                node: Some(format!("shield-{i}")),
                listen: Some(addr),
                tls: None,
                secret_file: Some(secret.clone()),
                peers: (0..n)
                    .filter(|j| *j != i)
                    .map(|j| ClusterPeer {
                        name: format!("shield-{j}"),
                        url: urls[i][j].clone().unwrap(),
                    })
                    .collect(),
                sync_interval: DurationSpec(Duration::from_secs(3600)),
                queue_size: 1000,
                share: share.clone(),
            };
            let opts = ClusterOptions {
                node: None,
                version: "test".into(),
                timing: timing(),
            };
            let blocks = Arc::new(AutoBlock::with_options(
                &Default::default(),
                None,
                Default::default(),
            ));
            let cluster = shield_cluster::start_with_listener(&cfg, opts, blocks, l)
                .await
                .unwrap();
            let meter = Arc::new(Meter::default());
            nodes.push(Node { cluster, meter });
        }
        Self {
            nodes,
            relays,
            _dir: dir,
        }
    }

    async fn attach(&self) {
        for n in &self.nodes {
            assert!(n.cluster.share_usage(n.meter.clone()).await);
        }
    }

    /// Cuts (or heals) every link between `i` and the others.
    fn isolate(&self, i: usize, cut: bool) {
        for (a, row) in self.relays.iter().enumerate() {
            for (b, r) in row.iter().enumerate() {
                if let Some(r) = r {
                    if a == i || b == i {
                        if cut {
                            r.cut()
                        } else {
                            r.heal()
                        }
                    }
                }
            }
        }
    }

    async fn shutdown(self) {
        for n in &self.nodes {
            n.cluster.shutdown(BUDGET).await;
        }
    }
}

fn share() -> ClusterShareConfig {
    ClusterShareConfig {
        interval_ms: INTERVAL_MS,
        ..Default::default()
    }
}

/// Polls `f` every 10 ms for up to 10 s.
async fn eventually<F: FnMut() -> bool>(what: &str, mut f: F) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// Spreads `attempts` requests of one key round-robin over the
/// instances, one every `gap`; returns how many were served.
async fn spread(net: &Net, key: &str, limit: u64, attempts: usize, gap: Duration) -> u64 {
    let mut served = 0;
    for i in 0..attempts {
        if net.nodes[i % net.nodes.len()].meter.serve(key, limit) {
            served += 1;
        }
        tokio::time::sleep(gap).await;
    }
    served
}

/// Three instances, one limit: without sharing each would serve the
/// limit (3x in all). With it the combined count stops close to the
/// limit: the overshoot is at most what the other instances served within
/// one hand-over interval plus the link latency, as documented.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_spread_over_three_instances_are_limited_by_the_combined_count() {
    let net = Net::start(3, share()).await;
    net.attach().await;
    let limit = 60;
    let gap = Duration::from_millis(5);
    let served = spread(&net, "k", limit, 600, gap).await;
    // Each instance serves one request per 3 gaps (15 ms); within one
    // interval plus latency (< 100 ms here) that is at most 7 per
    // instance that the others have not heard of.
    let per_instance_lag = 100 / 15 + 1;
    let bound = limit + 2 * per_instance_lag;
    assert!(
        served >= limit && served <= bound,
        "served {served}, limit {limit}, bound {bound}"
    );
    // Once quiet, every instance knows the same total: what was served.
    eventually("every instance knows the combined count", || {
        net.nodes.iter().all(|n| n.meter.seen("k") == served)
    })
    .await;
    let own: u64 = net.nodes.iter().map(|n| n.meter.own("k")).sum();
    assert_eq!(own, served);
    for n in &net.nodes {
        let s = n.cluster.stats();
        assert!(s.sharing);
        for p in &s.peers {
            assert_eq!((p.usage_dropped, p.usage_refused), (0, 0), "{p:?}");
            assert!(p.usage_sent > 0 && p.usage_received > 0, "{p:?}");
        }
    }
    net.shutdown().await;
}

/// c is cut off: a and b keep sharing between them, c keeps enforcing its
/// own count (the limit never stops applying anywhere: no fail-open).
/// When the link heals, the usage each side kept for the other arrives
/// and every instance converges on the combined count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partitioned_instance_keeps_its_limit_and_converges_after_healing() {
    let net = Net::start(3, share()).await;
    net.attach().await;
    let (a, b, c) = (&net.nodes[0], &net.nodes[1], &net.nodes[2]);
    net.isolate(2, true);
    // During the partition: c serves up to the limit on its own count.
    let limit = 20;
    let mut c_served = 0;
    for _ in 0..50 {
        if c.meter.serve("k", limit) {
            c_served += 1;
        }
    }
    assert_eq!(c_served, limit, "c enforces its own count");
    // a and b share between them (c's usage has not reached them).
    let mut ab_served = 0;
    for i in 0..200 {
        let n = if i % 2 == 0 { a } else { b };
        if n.meter.serve("k", limit) {
            ab_served += 1;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        (limit..=limit + 2 * (100 / 10 + 1)).contains(&ab_served),
        "a and b together: {ab_served}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(c.meter.seen("k"), limit, "nothing crossed the partition");
    let backlog: usize = a
        .cluster
        .stats()
        .peers
        .iter()
        .map(|p| p.usage_backlog)
        .sum();
    assert!(backlog > 0, "a keeps c's usage while c is unreachable");
    // Heal: everyone learns everything, nothing is counted twice.
    net.isolate(2, false);
    let total = c_served + ab_served;
    eventually("the instances converge after the partition", || {
        net.nodes.iter().all(|n| n.meter.seen("k") == total)
    })
    .await;
    // And the combined count applies again: nobody serves more.
    for n in &net.nodes {
        assert!(!n.meter.serve("k", limit));
    }
    net.shutdown().await;
}

/// Tokens and risk contributions travel like rate usage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokens_and_risk_contributions_reach_the_peers() {
    let net = Net::start(2, share()).await;
    net.attach().await;
    {
        let mut st = net.nodes[0].meter.st.lock().unwrap();
        st.pending_tokens.push(TokenUsage {
            bucket: "k|alice".into(),
            day: "2026-12-18".into(),
            tokens: 1234,
        });
        st.pending_risk.push(RiskUsage {
            principal: "user:k:alice".into(),
            add: 0.75,
            at: Instant::now(),
            window: Duration::from_secs(600),
            fingerprints: vec![42],
        });
    }
    let b = net.nodes[1].meter.clone();
    eventually("tokens and risk arrive", || {
        let st = b.st.lock().unwrap();
        st.tokens.get("k|alice") == Some(&1234)
            && st
                .risk
                .get("user:k:alice")
                .is_some_and(|r| (r - 0.75).abs() < 0.01)
    })
    .await;
    net.shutdown().await;
}

fn usage_body(boot: uuid::Uuid, seq: u64, n: u32) -> Vec<u8> {
    serde_json::to_vec(&UsageRequest {
        v: protocol::VERSION,
        boot,
        seq,
        rates: vec![WireRate {
            limiter: "key".into(),
            key: vec!["k".into()],
            n,
            v_us: 0,
            cell_us: 1000,
        }],
        tokens: vec![],
        risk: vec![],
    })
    .unwrap()
}

async fn post_usage(addr: SocketAddr, from: &str, body: Vec<u8>) -> (u16, Option<UsageResponse>) {
    let signer = Signer::new(Secret::new(SECRET.as_bytes().to_vec()).unwrap());
    let s = signer.sign_request(from, "POST", USAGE_PATH, &body);
    let mut headers = http::HeaderMap::new();
    write_signed(&mut headers, &s);
    shield_tls::install_crypto_provider();
    let r = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("http://{addr}{USAGE_PATH}"))
        .headers(headers)
        .body(body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let body = r.bytes().await.unwrap();
    (status, serde_json::from_slice(&body).ok())
}

/// A request whose answer was lost is sent again with the same sequence
/// number: applied once. A request of a restarted sender (new boot id) is
/// applied. Before the proxy is attached the listener answers 503 (the
/// sender retries); an instance that shares nothing answers 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retries_are_applied_once_and_unattached_or_off_instances_say_so() {
    let net = Net::start(2, share()).await;
    let addr = net.nodes[0].cluster.stats().listen.unwrap();
    let boot = uuid::Uuid::from_bytes([7; 16]);
    let (status, _) = post_usage(addr, "shield-1", usage_body(boot, 1, 5)).await;
    assert_eq!(status, 503, "not attached yet");
    net.attach().await;
    let (status, r) = post_usage(addr, "shield-1", usage_body(boot, 1, 5)).await;
    assert_eq!(status, 200);
    let r = r.unwrap();
    assert_eq!((r.applied, r.duplicate), (1, false));
    // The same request again (fresh nonce, same boot and seq): a retry.
    let (_, r) = post_usage(addr, "shield-1", usage_body(boot, 1, 5)).await;
    assert!(r.unwrap().duplicate);
    assert_eq!(net.nodes[0].meter.seen("k"), 5);
    // A restarted sender starts its sequence again.
    let (_, r) = post_usage(
        addr,
        "shield-1",
        usage_body(uuid::Uuid::from_bytes([8; 16]), 1, 2),
    )
    .await;
    assert_eq!(r.unwrap().applied, 1);
    assert_eq!(net.nodes[0].meter.seen("k"), 7);
    // Unreadable entries are counted, not applied.
    let mut bad: UsageRequest = serde_json::from_slice(&usage_body(boot, 2, 1)).unwrap();
    bad.rates[0].key = vec![];
    let (_, r) = post_usage(addr, "shield-1", serde_json::to_vec(&bad).unwrap()).await;
    assert_eq!(r.unwrap().invalid, 1);
    assert_eq!(net.nodes[0].meter.seen("k"), 7);
    net.shutdown().await;

    let off = Net::start(
        2,
        ClusterShareConfig {
            rate_limits: false,
            quotas: false,
            risk: false,
            ..share()
        },
    )
    .await;
    assert!(
        !off.nodes[0]
            .cluster
            .share_usage(off.nodes[0].meter.clone())
            .await
    );
    let addr = off.nodes[0].cluster.stats().listen.unwrap();
    let (status, _) = post_usage(addr, "shield-1", usage_body(boot, 1, 1)).await;
    assert_eq!(status, 404);
    off.shutdown().await;
}
