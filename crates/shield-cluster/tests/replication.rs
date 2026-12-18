//! Two and three in-process instances on loopback: blocks, releases,
//! strikes and auth failures replicate; nothing is echoed; a peer that was
//! down catches up (queue, then comparison); a missed release does not
//! come back; forged, stale, replayed, foreign and oversized messages are
//! refused; queue overflow is counted; TLS with a private CA.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use shield_block::{AutoBlock, AutoBlockOptions};
use shield_cluster::protocol::{
    self, write_signed, ChangesRequest, Secret, Signer, WireBlock, WireChange, CHANGES_PATH,
};
use shield_cluster::{Cluster, ClusterError, ClusterOptions, Timing};
use shield_config::{
    AutoBlockConfig, ClusterConfig, ClusterPeer, ClusterTlsConfig, DurationSpec, HistoryConfig,
};
use shield_core::{BlockList, Category, Finding, Method, Principal, Source, Stage, Violation};
use shield_history::{HistoryHandle, HistoryOptions, HistorySink};
use tokio::net::TcpListener;

const AUTO_BLOCK: &str = r#"
instant_triggers: [admin_endpoint_probe]
escalation: [10m, 1h, 24h, manual]
window: 24h
auth_failure_threshold: 3
shared_ip_policy: block
"#;

const SECRET: &str = "4f1c7d1b0e9a6f3c2b5d8e7a9c0f1e2d3b4a5c6d7e8f9a0b1c2d3e4f5a6b7c8d";

fn auto_block_cfg() -> AutoBlockConfig {
    serde_yaml::from_str(AUTO_BLOCK).unwrap()
}

fn block_list(history: Option<Arc<HistorySink>>) -> Arc<AutoBlock> {
    Arc::new(AutoBlock::with_options(
        &auto_block_cfg(),
        history,
        AutoBlockOptions {
            strike_threshold: 3,
            ..Default::default()
        },
    ))
}

fn write_private(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn secret_file(dir: &Path) -> PathBuf {
    let p = dir.join("cluster.key");
    write_private(&p, &format!("{SECRET}\n"));
    p
}

fn timing(initial_sync: Option<Duration>) -> Timing {
    Timing {
        retry_min: Duration::from_millis(20),
        retry_max: Duration::from_millis(100),
        initial_sync,
        connect_timeout: Duration::from_secs(1),
        request_timeout: Duration::from_secs(2),
    }
}

/// Reserves a loopback port per node.
async fn reserve(n: usize) -> Vec<(TcpListener, SocketAddr)> {
    let mut v = Vec::new();
    for _ in 0..n {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        v.push((l, a));
    }
    v
}

#[derive(Clone)]
struct Net {
    names: Vec<String>,
    addrs: Vec<SocketAddr>,
    secret: PathBuf,
    sync: Duration,
    queue: usize,
    /// (cert, key) per node and the CA file every node trusts.
    tls: Option<(Vec<(PathBuf, PathBuf)>, PathBuf)>,
}

impl Net {
    fn new(addrs: &[SocketAddr], secret: PathBuf) -> Self {
        Self {
            names: (0..addrs.len()).map(|i| format!("shield-{i}")).collect(),
            addrs: addrs.to_vec(),
            secret,
            sync: Duration::from_secs(3600),
            queue: 1000,
            tls: None,
        }
    }

    fn config(&self, me: usize) -> ClusterConfig {
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        ClusterConfig {
            node: Some(self.names[me].clone()),
            listen: Some(self.addrs[me]),
            tls: self.tls.as_ref().map(|(certs, ca)| ClusterTlsConfig {
                cert: certs[me].0.clone(),
                key: certs[me].1.clone(),
                ca: Some(ca.clone()),
            }),
            secret_file: Some(self.secret.clone()),
            peers: (0..self.addrs.len())
                .filter(|i| *i != me)
                .map(|i| ClusterPeer {
                    name: self.names[i].clone(),
                    url: format!("{scheme}://localhost:{}", self.addrs[i].port()),
                })
                .collect(),
            sync_interval: DurationSpec(self.sync),
            queue_size: self.queue,
            share: Default::default(),
        }
    }

    async fn start(
        &self,
        me: usize,
        listener: TcpListener,
        blocks: Arc<AutoBlock>,
        initial_sync: Option<Duration>,
    ) -> Cluster {
        let opts = ClusterOptions {
            node: None,
            version: "test".into(),
            timing: timing(initial_sync),
        };
        shield_cluster::start_with_listener(&self.config(me), opts, blocks, listener)
            .await
            .unwrap()
    }

    /// Binds node `me`'s address again (it was down) and starts it.
    async fn restart(
        &self,
        me: usize,
        blocks: Arc<AutoBlock>,
        initial_sync: Option<Duration>,
    ) -> Cluster {
        let l = TcpListener::bind(self.addrs[me]).await.unwrap();
        self.start(me, l, blocks, initial_sync).await
    }
}

/// Polls `f` every 10 ms for up to 5 s.
async fn eventually<F: FnMut() -> bool>(what: &str, mut f: F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for: {what}");
}

fn ip_src(ip: &str) -> Source {
    Source::from_peer(ip.parse::<IpAddr>().unwrap())
}

fn user_src(user: &str) -> Source {
    let mut s = ip_src("192.0.2.200");
    s.user_id = Some(user.into());
    s
}

fn blocked(b: &AutoBlock, s: &Source) -> bool {
    // `is_blocked` only locks a std mutex: safe to poll synchronously.
    futures::executor::block_on(b.is_blocked(s)).is_some()
}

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

fn peer(c: &Cluster, name: &str) -> shield_cluster::PeerStats {
    c.stats()
        .peers
        .into_iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("no peer {name}"))
}

const BUDGET: Duration = Duration::from_millis(500);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocks_and_releases_replicate_to_every_instance_without_echo() {
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(3).await;
    let net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    let lists: Vec<Arc<AutoBlock>> = (0..3).map(|_| block_list(None)).collect();
    let mut nodes = Vec::new();
    for (i, (l, _)) in ports.into_iter().enumerate() {
        nodes.push(net.start(i, l, lists[i].clone(), None).await);
    }
    let (a, b, c) = (&lists[0], &lists[1], &lists[2]);

    // A manual IP block on a reaches b and c at once: pushed by a's
    // senders, not by a comparison (the interval is an hour, and b and c
    // have made no request that would start one), so whatever the load,
    // it arrived as the pushed change.
    let attacker = ip_src("198.51.100.7");
    a.block_manual(
        Principal::Ip(attacker.client_ip),
        None,
        "alice",
        Some("pentest".into()),
    );
    eventually("manual block on b and c", || {
        blocked(b, &attacker) && blocked(c, &attacker)
    })
    .await;
    for n in &nodes[1..] {
        let from_a = peer(n, "shield-0");
        assert_eq!((from_a.received, from_a.adopted), (1, 0), "{from_a:?}");
    }

    // An automatic block (instant trigger) on b reaches a and c.
    let prober = ip_src("198.51.100.8");
    assert!(b.record_violation(&probe(prober.clone())).await.is_some());
    eventually("automatic block on a and c", || {
        blocked(a, &prober) && blocked(c, &prober)
    })
    .await;

    // A release on c releases on a and b.
    c.release(
        &Principal::Ip(attacker.client_ip),
        "carol",
        Some("done".into()),
    );
    eventually("release on a and b", || {
        !blocked(a, &attacker) && !blocked(b, &attacker)
    })
    .await;
    // A forgive replicates too (nothing blocked: strikes reset).
    c.forgive(&Principal::User("u1".into()), "carol", None);

    // Each change went out once from its origin and was never sent back.
    eventually("every queue empty", || {
        nodes
            .iter()
            .all(|n| n.stats().peers.iter().all(|p| p.queued == 0))
    })
    .await;
    let sent = |n: &Cluster| n.stats().peers.iter().map(|p| p.sent).sum::<u64>();
    // a: 1 block x 2 peers; b: strike + block x 2; c: release + forgive x 2.
    assert_eq!(sent(&nodes[0]), 2);
    assert_eq!(sent(&nodes[1]), 4);
    assert_eq!(sent(&nodes[2]), 4);
    // Each pushed change arrived once (an echo would add one). It changed
    // the state there, or a comparison had applied it already: the
    // comparison a starts after its first successful request to a peer
    // can run after b's block or c's release, depending on scheduling.
    let arrived = |n: &Cluster, from: &str| {
        let p = peer(n, from);
        p.received + p.stale
    };
    assert_eq!(arrived(&nodes[1], "shield-0"), 1);
    assert_eq!(arrived(&nodes[0], "shield-1"), 2);
    assert_eq!(arrived(&nodes[0], "shield-2"), 2);
    // Nothing went back to its origin.
    assert_eq!(arrived(&nodes[1], "shield-2"), 2);
    assert_eq!(arrived(&nodes[2], "shield-0"), 1);
    assert_eq!(arrived(&nodes[2], "shield-1"), 2);
    for n in &nodes {
        n.shutdown(BUDGET).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strikes_and_auth_failures_spread_over_instances_reach_the_threshold() {
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(2).await;
    let net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    let lists: Vec<Arc<AutoBlock>> = (0..2).map(|_| block_list(None)).collect();
    let mut nodes = Vec::new();
    for (i, (l, _)) in ports.into_iter().enumerate() {
        nodes.push(net.start(i, l, lists[i].clone(), None).await);
    }
    let (a, b) = (&lists[0], &lists[1]);
    let s = ip_src("203.0.113.5");

    // Threshold 3: strike 1 on a, 2 on b, 3 on a.
    assert!(a.record_violation(&strike(s.clone(), "r1")).await.is_none());
    eventually("b counted a's strike", || {
        peer(&nodes[1], "shield-0").received == 1
    })
    .await;
    assert!(b.record_violation(&strike(s.clone(), "r2")).await.is_none());
    eventually("a counted b's strike", || {
        peer(&nodes[0], "shield-1").received == 1
    })
    .await;
    // The same rule on a within the de-duplication window: a retry.
    assert!(a.record_violation(&strike(s.clone(), "r2")).await.is_none());
    let info = a
        .record_violation(&strike(s.clone(), "r3"))
        .await
        .expect("the third distinct strike blocks");
    assert_eq!(info.strike_count, 3);
    eventually("blocked on b", || blocked(b, &s)).await;

    // Auth failures (threshold 3): two on b, one on a.
    let brute = ip_src("203.0.113.6");
    for _ in 0..2 {
        assert!(b.record_auth_failure(&brute).await.is_none());
    }
    eventually("a counted b's failures", || {
        peer(&nodes[0], "shield-1").received == 3
    })
    .await;
    assert!(a.record_auth_failure(&brute).await.is_some());
    eventually("auth block on b", || blocked(b, &brute)).await;
    for n in &nodes {
        n.shutdown(BUDGET).await;
    }
}

/// b is down while a changes things: the queue delivers once b is back
/// (no comparison involved: its interval is an hour).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_was_down_catches_up_from_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let mut ports = reserve(2).await;
    let net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    drop(ports.pop()); // b is down: its port refuses connections.
    let (la, _) = ports.pop().unwrap();
    let (a, b) = (block_list(None), block_list(None));
    let na = net.start(0, la, a.clone(), None).await;
    let u = user_src("mallory");
    a.block_manual(Principal::User("mallory".into()), None, "alice", None);
    eventually("a's sender failed", || peer(&na, "shield-1").failed > 0).await;
    assert_eq!(peer(&na, "shield-1").queued, 1);
    assert!(!peer(&na, "shield-1").connected);

    let nb = net.restart(1, b.clone(), None).await;
    eventually("b caught up", || blocked(&b, &u)).await;
    eventually("a's queue drained", || peer(&na, "shield-1").queued == 0).await;
    let (to_b, from_a) = (peer(&na, "shield-1"), peer(&nb, "shield-0"));
    assert_eq!((to_b.sent, to_b.connected), (1, true));
    assert_eq!((from_a.received, from_a.adopted), (1, 0));
    na.shutdown(BUDGET).await;
    nb.shutdown(BUDGET).await;
}

/// a blocked while b was down, then restarted with an empty queue: b's
/// comparison adopts the block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_with_an_empty_queue_is_repaired_by_the_comparison() {
    let dir = tempfile::tempdir().unwrap();
    let mut ports = reserve(2).await;
    let mut net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    net.sync = Duration::from_millis(100);
    drop(ports.pop());
    let (la, _) = ports.pop().unwrap();
    let (a, b) = (block_list(None), block_list(None));
    let na = net.start(0, la, a.clone(), None).await;
    let k = Principal::Key("leaked".into());
    let mut s = ip_src("192.0.2.9");
    s.key_id = Some("leaked".into());
    a.block_manual(k, None, "alice", None);
    // a restarts: its queue (holding the block for b) is gone.
    na.shutdown(Duration::ZERO).await;
    let na = net.restart(0, a.clone(), None).await;
    assert_eq!(peer(&na, "shield-1").queued, 0);

    let nb = net
        .restart(1, b.clone(), Some(Duration::from_millis(20)))
        .await;
    eventually("b adopted the block", || blocked(&b, &s)).await;
    // The counters follow the merge (it yields between chunks).
    eventually("b counted the comparison", || {
        let p = peer(&nb, "shield-0");
        p.adopted == 1 && p.last_sync.is_some()
    })
    .await;
    let from_a = peer(&nb, "shield-0");
    assert_eq!((from_a.adopted, from_a.received), (1, 0));
    na.shutdown(BUDGET).await;
    nb.shutdown(BUDGET).await;
}

struct Store {
    sink: Arc<HistorySink>,
    handle: HistoryHandle,
}

async fn store(dir: &Path, name: &str) -> Store {
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.join(format!("{name}.db")).display()),
        ..Default::default()
    };
    let (sink, handle) = shield_history::start_with(
        &cfg,
        HistoryOptions {
            retention_interval: None,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    Store { sink, handle }
}

/// c is stopped (with its persisted block) while b releases; when c comes
/// back its stale block does not reach a or b, and c drops it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missed_release_does_not_resurrect_the_block() {
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(3).await;
    let mut net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    net.sync = Duration::from_millis(100);
    let mut stores = Vec::new();
    let mut lists = Vec::new();
    for i in 0..3 {
        let s = store(dir.path(), &format!("n{i}")).await;
        lists.push(block_list(Some(s.sink.clone())));
        stores.push(s);
    }
    let mut nodes = Vec::new();
    for (i, (l, _)) in ports.into_iter().enumerate() {
        nodes.push(
            net.start(i, l, lists[i].clone(), Some(Duration::from_millis(20)))
                .await,
        );
    }
    let ip = Principal::Ip("198.51.100.20".parse().unwrap());
    let s = ip_src("198.51.100.20");
    lists[0].block_manual(ip.clone(), None, "alice", Some("incident".into()));
    eventually("blocked everywhere", || {
        lists.iter().all(|b| blocked(b, &s))
    })
    .await;

    // c stops; its block is persisted.
    let nc = nodes.pop().unwrap();
    nc.shutdown(BUDGET).await;
    let sc = stores.pop().unwrap();
    sc.sink.flush().await.unwrap();
    sc.handle.shutdown().await;
    lists.pop();

    // b releases while c is down.
    lists[1].release(&ip, "bob", Some("false positive".into()));
    eventually("released on a", || !blocked(&lists[0], &s)).await;

    // c restarts from its history store: the block is back on c only.
    let sc = store(dir.path(), "n2").await;
    let c = block_list(Some(sc.sink.clone()));
    assert_eq!(c.restore().await.unwrap(), 1);
    assert!(blocked(&c, &s), "c restored the stale block");
    let nc = net
        .restart(2, c.clone(), Some(Duration::from_millis(20)))
        .await;
    eventually("c dropped the stale block", || !blocked(&c, &s)).await;
    // Several comparisons later a and b are still not blocked.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!blocked(&lists[0], &s) && !blocked(&lists[1], &s));
    assert!(lists[0].active_entries().is_empty());
    sc.sink.flush().await.unwrap();
    let rows = sc
        .sink
        .store()
        .block_history(Some("ip:198.51.100.20"), None, None)
        .await
        .unwrap();
    assert!(
        rows.items
            .iter()
            .any(|r| r.action == "released" && r.actor.starts_with("peer:")),
        "{:?}",
        rows.items
    );
    // The replicated block on a was recorded with its origin.
    stores[0].sink.flush().await.unwrap();
    let rows = stores[0]
        .sink
        .store()
        .block_history(Some("ip:198.51.100.20"), None, None)
        .await
        .unwrap();
    let acts: Vec<(&str, &str)> = rows
        .items
        .iter()
        .map(|r| (r.action.as_str(), r.actor.as_str()))
        .collect();
    assert!(acts.contains(&("blocked", "alice")), "{acts:?}");
    assert!(acts.contains(&("released", "peer:shield-1")), "{acts:?}");
    nc.shutdown(BUDGET).await;
    for n in &nodes {
        n.shutdown(BUDGET).await;
    }
    sc.handle.shutdown().await;
    for s in stores {
        s.handle.shutdown().await;
    }
}

/// The body of a valid change: a block of `user:<user>` from shield-1.
fn block_body(user: &str) -> Vec<u8> {
    let now = shield_core::datetime::from_unix_millis(protocol::unix_ms_now()).unwrap();
    let change = WireChange::Block {
        id: uuid::Uuid::now_v7(),
        at_ms: protocol::unix_ms_now(),
        block: WireBlock {
            key: format!("user:{user}"),
            level: 1,
            until_ms: None,
            strike_count: 0,
            since_ms: shield_core::datetime::unix_millis(now),
            kernel: false,
        },
        actor: "forger".into(),
        note: None,
        auth_reset: false,
    };
    serde_json::to_vec(&ChangesRequest {
        v: protocol::VERSION,
        changes: vec![change],
    })
    .unwrap()
}

/// The status, or `None` when the server closed the connection first.
async fn try_post(url: &str, signed: Option<&protocol::Signed>, body: Vec<u8>) -> Option<u16> {
    let mut headers = http::HeaderMap::new();
    if let Some(s) = signed {
        write_signed(&mut headers, s);
    }
    shield_tls::install_crypto_provider();
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(url)
        .headers(headers)
        .body(body)
        .send()
        .await
        .ok()
        .map(|r| r.status().as_u16())
}

async fn post(url: &str, signed: Option<&protocol::Signed>, body: Vec<u8>) -> u16 {
    try_post(url, signed, body).await.expect("a response")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_stale_replayed_foreign_and_oversized_messages_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(2).await;
    let net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    let mut it = ports.into_iter();
    let (la, addr) = it.next().unwrap();
    let a = block_list(None);
    let na = net.start(0, la, a.clone(), None).await;
    let url = format!("http://{addr}{CHANGES_PATH}");
    let good = Signer::new(Secret::new(SECRET.as_bytes().to_vec()).unwrap());
    let wrong = Signer::new(Secret::new(vec![9u8; 32]).unwrap());
    let now = protocol::unix_ms_now();

    let body = block_body("forged");
    let cases: Vec<(&str, Option<protocol::Signed>, Vec<u8>, u16)> = vec![
        ("no signature", None, body.clone(), 401),
        (
            "wrong secret",
            Some(wrong.sign_request("shield-1", "POST", CHANGES_PATH, &body)),
            body.clone(),
            401,
        ),
        (
            "unknown sender",
            Some(good.sign_request("mallory", "POST", CHANGES_PATH, &body)),
            body.clone(),
            401,
        ),
        (
            "old timestamp",
            Some(good.sign_request_with(
                "shield-1",
                now - 120_000,
                protocol::new_nonce(),
                "POST",
                CHANGES_PATH,
                &body,
            )),
            body.clone(),
            401,
        ),
        (
            "signed for another path",
            Some(good.sign_request("shield-1", "POST", protocol::BLOCKS_PATH, &body)),
            body.clone(),
            401,
        ),
    ];
    for (what, signed, body, want) in cases {
        assert_eq!(post(&url, signed.as_ref(), body).await, want, "{what}");
    }
    // Oversized: refused before the body is read.
    let big = vec![b' '; protocol::MAX_REQUEST_BODY + 1];
    let s = good.sign_request("shield-1", "POST", CHANGES_PATH, &big);
    // (The server may close the connection before the client finished
    // writing the body.)
    assert!(matches!(
        try_post(&url, Some(&s), big).await,
        Some(413) | None
    ));
    assert!(!blocked(&a, &user_src("forged")), "nothing was applied");

    // A valid message is applied once; replaying it is refused (even after
    // an admin released the block it carried).
    let body = block_body("replayed");
    let s = good.sign_request("shield-1", "POST", CHANGES_PATH, &body);
    assert_eq!(post(&url, Some(&s), body.clone()).await, 200);
    assert!(blocked(&a, &user_src("replayed")));
    a.release(&Principal::User("replayed".into()), "alice", None);
    assert_eq!(post(&url, Some(&s), body).await, 401, "replayed nonce");
    assert!(!blocked(&a, &user_src("replayed")));

    // Anything else is not served.
    assert_eq!(
        reqwest::get(format!("http://{addr}/admin/blocks"))
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    let st = na.stats();
    assert!(st.rejected >= 8, "{st:?}");
    assert!(st.last_rejection.is_some());
    na.shutdown(BUDGET).await;
}

/// A full queue drops its oldest change and counts it; the comparison
/// repairs the dropped blocks.
#[tokio::test]
async fn queue_overflow_drops_the_oldest_and_counts() {
    let dir = tempfile::tempdir().unwrap();
    let mut ports = reserve(2).await;
    let mut net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    net.queue = 3;
    net.sync = Duration::from_millis(100);
    drop(ports.pop());
    let (la, _) = ports.pop().unwrap();
    let (a, b) = (block_list(None), block_list(None));
    let na = net.start(0, la, a.clone(), None).await;
    // No await between the blocks: the sender cannot take any of them.
    for i in 0..5 {
        a.block_manual(Principal::User(format!("u{i}")), None, "alice", None);
    }
    let st = peer(&na, "shield-1");
    assert_eq!((st.queued, st.dropped), (3, 2));

    let nb = net
        .restart(1, b.clone(), Some(Duration::from_millis(20)))
        .await;
    eventually("b has all five blocks", || b.active_entries().len() == 5).await;
    eventually("a delivered what it kept", || {
        peer(&na, "shield-1").sent == 3
    })
    .await;
    assert_eq!(peer(&na, "shield-1").dropped, 2);
    na.shutdown(BUDGET).await;
    nb.shutdown(BUDGET).await;
}

// ------------------------------------------------------------------ TLS

struct Ca(rcgen::CertifiedIssuer<'static, rcgen::KeyPair>);

impl Ca {
    fn new() -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        Self(
            rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate().unwrap())
                .unwrap(),
        )
    }

    /// Certificate and key files for `localhost` / 127.0.0.1.
    fn issue(&self, dir: &Path, name: &str) -> (PathBuf, PathBuf) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap()
            .signed_by(&key, &self.0)
            .unwrap();
        let (c, k) = (
            dir.join(format!("{name}.pem")),
            dir.join(format!("{name}.key")),
        );
        std::fs::write(&c, cert.pem()).unwrap();
        write_private(&k, &key.serialize_pem());
        (c, k)
    }

    fn write(&self, dir: &Path, name: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, self.0.pem()).unwrap();
        p
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_between_peers_and_a_certificate_from_another_ca_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, other) = (Ca::new(), Ca::new());
    let ports = reserve(3).await;
    let mut net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    // c's certificate comes from a CA the others do not trust.
    let certs = vec![
        ca.issue(dir.path(), "n0"),
        ca.issue(dir.path(), "n1"),
        other.issue(dir.path(), "n2"),
    ];
    net.tls = Some((certs, ca.write(dir.path(), "ca.pem")));
    let lists: Vec<Arc<AutoBlock>> = (0..3).map(|_| block_list(None)).collect();
    let mut nodes = Vec::new();
    for (i, (l, _)) in ports.into_iter().enumerate() {
        nodes.push(net.start(i, l, lists[i].clone(), None).await);
    }
    assert!(nodes[0].stats().tls);
    let u = user_src("eve");
    lists[0].block_manual(Principal::User("eve".into()), None, "alice", None);
    eventually("blocked on b over TLS", || blocked(&lists[1], &u)).await;
    eventually("a refused c's certificate", || {
        peer(&nodes[0], "shield-2").failed > 0
    })
    .await;
    let to_c = peer(&nodes[0], "shield-2");
    assert!(!to_c.connected);
    let err = to_c.last_error.unwrap_or_default().to_lowercase();
    assert!(err.contains("certificate"), "{err}");
    assert!(!blocked(&lists[2], &u), "nothing reached c");
    assert_eq!(to_c.queued, 1);
    for n in &nodes {
        n.shutdown(BUDGET).await;
    }
}

#[tokio::test]
async fn check_and_start_report_what_cannot_work() {
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(2).await;
    let net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    let blocks = block_list(None);
    // Off: nothing starts.
    assert!(shield_cluster::check(&ClusterConfig::default()).is_ok());
    assert!(shield_cluster::start(
        &ClusterConfig::default(),
        ClusterOptions::default(),
        blocks.clone()
    )
    .await
    .unwrap()
    .is_none());
    let good = net.config(0);
    shield_cluster::check(&good).unwrap();

    // The port is taken (the reserved listener still holds it).
    let e = shield_cluster::start(&good, ClusterOptions::default(), blocks.clone())
        .await
        .unwrap_err();
    assert!(matches!(e, ClusterError::Bind { .. }), "{e}");

    let mut short = good.clone();
    let p = dir.path().join("short.key");
    write_private(&p, "too short");
    short.secret_file = Some(p);
    let e = shield_cluster::check(&short).unwrap_err().to_string();
    assert!(e.contains("at least 32") && !e.contains("too short"), "{e}");

    let mut missing = good.clone();
    missing.tls = Some(ClusterTlsConfig {
        cert: dir.path().join("none.pem"),
        key: dir.path().join("none.key"),
        ca: None,
    });
    assert!(matches!(
        shield_cluster::check(&missing),
        Err(ClusterError::Tls(_))
    ));

    let mut me_twice = good.clone();
    me_twice.node = Some("shield-1".into());
    assert!(matches!(
        shield_cluster::check(&me_twice),
        Err(ClusterError::Node(_))
    ));

    let mut plain = good;
    plain.peers[0].url = "http://10.0.0.2:9443".into();
    assert!(matches!(
        shield_cluster::check(&plain),
        Err(ClusterError::Peer { .. })
    ));
}

/// Signed `POST /cluster/v1/changes` from `shield-1` with `changes`; the
/// status and the counts of the answer.
async fn push(url: &str, changes: Vec<WireChange>) -> (u16, serde_json::Value) {
    let body = serde_json::to_vec(&ChangesRequest {
        v: protocol::VERSION,
        changes,
    })
    .unwrap();
    let signer = Signer::new(Secret::new(SECRET.as_bytes().to_vec()).unwrap());
    let s = signer.sign_request("shield-1", "POST", CHANGES_PATH, &body);
    let mut headers = http::HeaderMap::new();
    write_signed(&mut headers, &s);
    shield_tls::install_crypto_provider();
    let r = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(url)
        .headers(headers)
        .body(body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or_default())
}

fn wire_block(user: &str, since_ms: i64, until_ms: Option<i64>) -> WireChange {
    WireChange::Block {
        id: uuid::Uuid::now_v7(),
        at_ms: since_ms,
        block: WireBlock {
            key: format!("user:{user}"),
            level: 1,
            until_ms,
            strike_count: 0,
            since_ms,
            kernel: false,
        },
        actor: "auto".into(),
        note: None,
        auth_reset: false,
    }
}

fn wire_release(user: &str, at_ms: i64) -> WireChange {
    WireChange::Release {
        id: uuid::Uuid::now_v7(),
        at_ms,
        target: format!("user:{user}"),
        actor: "alice".into(),
        note: None,
        forgive: false,
    }
}

/// A block or release stamped far ahead of this instance's clock (made by
/// a peer whose clock was wrong at the time) is not adopted: as the most
/// recent version it would outrank every later change of that principal,
/// and a block would last until a time the wrong clock chose. Versions
/// within the clock difference the cluster tolerates are adopted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn versions_far_ahead_of_the_clock_are_not_adopted() {
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(2).await;
    let net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    let mut it = ports.into_iter();
    let (la, addr) = it.next().unwrap();
    let a = block_list(None);
    let na = net.start(0, la, a.clone(), None).await;
    let url = format!("http://{addr}{CHANGES_PATH}");
    let now = protocol::unix_ms_now();
    let year = 365 * 24 * 3600 * 1000;

    // A one-hour block made by a clock a year ahead.
    let (st, out) = push(
        &url,
        vec![wire_block(
            "ahead",
            now + year,
            Some(now + year + 3_600_000),
        )],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(out["applied"], 0, "{out}");
    assert_eq!(out["invalid"], 1, "{out}");
    assert!(!blocked(&a, &user_src("ahead")));

    // A release made by such a clock does not shut out later blocks.
    let (_, out) = push(&url, vec![wire_release("pinned", now + year)]).await;
    assert_eq!(out["invalid"], 1, "{out}");
    let (_, out) = push(&url, vec![wire_block("pinned", now, None)]).await;
    assert_eq!(out["applied"], 1, "{out}");
    assert!(blocked(&a, &user_src("pinned")));

    // Within the tolerated clock difference: adopted.
    let (_, out) = push(
        &url,
        vec![wire_block("skewed", now + 20_000, Some(now + 3_600_000))],
    )
    .await;
    assert_eq!(out["applied"], 1, "{out}");
    assert!(blocked(&a, &user_src("skewed")));
    let (_, out) = push(&url, vec![wire_release("skewed", now + 25_000)]).await;
    assert_eq!(out["applied"], 1, "{out}");
    assert!(!blocked(&a, &user_src("skewed")));
    na.shutdown(BUDGET).await;
}

/// The listener, the senders and the comparisons are supervised: a task
/// that panics is started again (after a back-off of a second), the
/// status counts it and names the panic, and replication goes on.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panicking_tasks_are_restarted_and_reported() {
    use shield_cluster::TestPanic;
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(2).await;
    let mut net = Net::new(
        &ports.iter().map(|p| p.1).collect::<Vec<_>>(),
        secret_file(dir.path()),
    );
    net.sync = Duration::from_millis(100);
    let lists: Vec<Arc<AutoBlock>> = (0..2).map(|_| block_list(None)).collect();
    let mut nodes = Vec::new();
    for (i, (l, _)) in ports.into_iter().enumerate() {
        nodes.push(net.start(i, l, lists[i].clone(), None).await);
    }
    let (a, b) = (&lists[0], &lists[1]);
    // The sender: the restarted sender pushes the block (its `sent`
    // counts only changes the peer acknowledged).
    nodes[0].panic_for_tests(TestPanic::Sender("shield-1".into()));
    let one = ip_src("198.51.100.21");
    a.block_manual(Principal::Ip(one.client_ip), None, "alice", None);
    eventually("the sender restarted", || {
        peer(&nodes[0], "shield-1").restarts == 1
    })
    .await;
    let p = peer(&nodes[0], "shield-1");
    assert!(
        p.last_error
            .as_deref()
            .unwrap()
            .contains("sender task panicked"),
        "{p:?}"
    );
    eventually("pushed by the restarted sender", || {
        let p = peer(&nodes[0], "shield-1");
        p.sent == 1 && p.queued == 0
    })
    .await;
    assert!(blocked(b, &one));

    // The listener of b (a's sender keeps its connection open, so a new
    // connection reaches the listener): restarted, it answers again.
    let rejected = nodes[1].stats().rejected;
    nodes[1].panic_for_tests(TestPanic::Listener);
    let probe = tokio::net::TcpStream::connect(net.addrs[1]).await.unwrap();
    eventually("the listener restarted", || {
        nodes[1].stats().listener_restarts == 1
    })
    .await;
    drop(probe);
    assert!(nodes[1]
        .stats()
        .listener_error
        .unwrap()
        .contains("listener task panicked"));
    let answer = tokio::time::timeout(Duration::from_secs(10), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut c = tokio::net::TcpStream::connect(net.addrs[1]).await.unwrap();
        c.write_all(
            format!(
                "POST {CHANGES_PATH} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).to_string()
    })
    .await
    .expect("the restarted listener does not answer");
    assert!(answer.starts_with("HTTP/1.1 "), "{answer}");
    assert!(nodes[1].stats().rejected > rejected);

    // The comparison of b with a: comparisons go on after the restart.
    nodes[1].panic_for_tests(TestPanic::Comparison("shield-0".into()));
    eventually("the comparison restarted", || {
        peer(&nodes[1], "shield-0").restarts == 1
    })
    .await;
    let before = peer(&nodes[1], "shield-0").last_sync;
    eventually("comparisons go on", || {
        peer(&nodes[1], "shield-0").last_sync > before
    })
    .await;
    for n in &nodes {
        n.shutdown(BUDGET).await;
    }
}
