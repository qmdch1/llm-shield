//! The kill switch across instances on loopback: halts and releases reach
//! every instance at once (not through the periodic comparison), are
//! passed on but never sent back, an instance that starts later takes the
//! halts in effect, a release missed while an instance was down is not
//! undone by it (also when its record was restored from the copy in the
//! history database), and halts a peer must not send (stamped far ahead,
//! a fail-safe halt, an unknown target) are refused.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use shield_block::halt::{Anchor, Engage, HaltBoard, HaltOrigin, RestoreOutcome};
use shield_block::AutoBlock;
use shield_cluster::protocol::{
    self, write_signed, HaltsRequest, HaltsResponse, Secret, Signer, WireHalt, HALTS_PATH,
};
use shield_cluster::{Cluster, ClusterOptions, Timing};
use shield_config::{AutoBlockConfig, ClusterConfig, ClusterPeer, DurationSpec};
use shield_core::{HaltScope, HaltSubject, HaltSwitch, HaltTarget};
use tokio::net::TcpListener;

const SECRET: &str = "4f1c7d1b0e9a6f3c2b5d8e7a9c0f1e2d3b4a5c6d7e8f9a0b1c2d3e4f5a6b7c8d";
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

async fn reserve(n: usize) -> Vec<(TcpListener, SocketAddr)> {
    let mut v = Vec::new();
    for _ in 0..n {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        v.push((l, a));
    }
    v
}

struct Net {
    addrs: Vec<SocketAddr>,
    secret: PathBuf,
}

impl Net {
    fn name(i: usize) -> String {
        format!("shield-{i}")
    }

    fn config(&self, me: usize) -> ClusterConfig {
        ClusterConfig {
            node: Some(Self::name(me)),
            listen: Some(self.addrs[me]),
            tls: None,
            secret_file: Some(self.secret.clone()),
            peers: (0..self.addrs.len())
                .filter(|i| *i != me)
                .map(|i| ClusterPeer {
                    name: Self::name(i),
                    url: format!("http://localhost:{}", self.addrs[i].port()),
                })
                .collect(),
            // An hour: whatever arrives within a test was pushed, unless the
            // test asks for the first comparison after start.
            sync_interval: DurationSpec(Duration::from_secs(3600)),
            queue_size: 1000,
            share: Default::default(),
        }
    }

    /// Starts node `me` with the kill switch `board` attached.
    async fn start(
        &self,
        me: usize,
        listener: TcpListener,
        board: Arc<HaltBoard>,
        initial_sync: Option<Duration>,
    ) -> Cluster {
        let ab: AutoBlockConfig = serde_yaml::from_str("instant_triggers: []").unwrap();
        let opts = ClusterOptions {
            node: None,
            version: "test".into(),
            timing: Timing {
                retry_min: Duration::from_millis(20),
                retry_max: Duration::from_millis(100),
                initial_sync,
                connect_timeout: Duration::from_secs(1),
                request_timeout: Duration::from_secs(2),
            },
        };
        let c = shield_cluster::start_with_listener(
            &self.config(me),
            opts,
            Arc::new(AutoBlock::new(&ab, None)),
            listener,
        )
        .await
        .unwrap();
        assert!(c.share_halts(board.clone()).await);
        assert!(!c.share_halts(board).await, "once");
        c
    }
}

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

fn target(s: &str) -> HaltTarget {
    s.parse().unwrap()
}

fn engage(b: &HaltBoard, scope: HaltScope, t: &str, actor: &str) {
    b.engage(Engage {
        target: target(t),
        scope,
        until: None,
        origin: HaltOrigin::Manual,
        actor: actor.into(),
        note: Some("incident 12".into()),
    })
    .unwrap();
}

/// Agent traffic of key `k` from 192.0.2.1 is halted on `b`.
fn halted(b: &HaltBoard, key: &str) -> bool {
    let who = HaltSubject {
        ip: Some("192.0.2.1".parse::<IpAddr>().unwrap()),
        key_id: Some(key),
        user_id: None,
    };
    b.check(&who, true).is_some()
}

fn received(c: &Cluster, from: &str) -> u64 {
    c.stats()
        .peers
        .into_iter()
        .find(|p| p.name == from)
        .map(|p| p.halts_received)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn halts_and_releases_reach_every_instance_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(3).await;
    let net = Net {
        addrs: ports.iter().map(|p| p.1).collect(),
        secret: secret_file(dir.path()),
    };
    let boards: Vec<Arc<HaltBoard>> = (0..3)
        .map(|i| Arc::new(HaltBoard::new().with_node(Some(Net::name(i)))))
        .collect();
    let mut nodes = Vec::new();
    for (i, (l, _)) in ports.into_iter().enumerate() {
        nodes.push(net.start(i, l, boards[i].clone(), None).await);
    }
    let (a, b, c) = (&boards[0], &boards[1], &boards[2]);

    // The whole service, agent traffic: on b and c within the test's
    // timeout, so pushed (the comparison runs once an hour).
    engage(a, HaltScope::Agents, "global", "alice");
    eventually("global halt on b and c", || {
        halted(b, "any") && halted(c, "any")
    })
    .await;
    let on_c = c.get(&HaltTarget::Global).unwrap();
    assert_eq!(on_c.actor, "alice");
    assert_eq!(
        on_c.node.as_deref(),
        Some("shield-0"),
        "where it was engaged"
    );

    // A principal halt on b, then the global release on c.
    engage(b, HaltScope::All, "key:team-a", "bob");
    eventually("key halt on a and c", || {
        a.get(&target("key:team-a")).is_some() && c.get(&target("key:team-a")).is_some()
    })
    .await;
    c.release(&HaltTarget::Global, "carol", None).unwrap();
    eventually("global release on a and b", || {
        a.get(&HaltTarget::Global).is_none() && b.get(&HaltTarget::Global).is_none()
    })
    .await;
    assert!(halted(a, "team-a") && !halted(a, "team-b"));
    eventually("same lists everywhere", || {
        a.replication_snapshot() == b.replication_snapshot()
            && b.replication_snapshot() == c.replication_snapshot()
    })
    .await;
    // Nothing came back to its origin: a's halt was taken by b and c (from
    // a, or from the other one passing it on), never by a.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        received(&nodes[0], "shield-1") + received(&nodes[0], "shield-2"),
        2,
        "a took b's key halt and c's release, once each"
    );
    for n in &nodes {
        n.shutdown(BUDGET).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_instance_takes_the_halts_and_a_missed_release_stays_released() {
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(2).await;
    let net = Net {
        addrs: ports.iter().map(|p| p.1).collect(),
        secret: secret_file(dir.path()),
    };
    let data = |i: usize| {
        let d = dir.path().join(format!("node-{i}"));
        std::fs::create_dir_all(&d).unwrap();
        HaltBoard::new()
            .with_store(
                d.join("halt-state.json"),
                d.join("responses-state.key"),
                true,
            )
            .with_node(Some(Net::name(i)))
    };
    let mut it = ports.into_iter();
    let (la, _) = it.next().unwrap();
    let (lb, addr_b) = it.next().unwrap();
    drop(lb); // b is not running yet.
    let a = Arc::new(data(0));
    let na = net.start(0, la, a.clone(), None).await;
    engage(&a, HaltScope::All, "global", "alice");
    engage(&a, HaltScope::Agents, "key:team-a", "alice");

    // b starts: its first exchange (shortly after start) brings both.
    let b = Arc::new(data(1));
    assert_eq!(b.restore(), RestoreOutcome::Empty);
    let lb = TcpListener::bind(addr_b).await.unwrap();
    let nb = net
        .start(1, lb, b.clone(), Some(Duration::from_millis(50)))
        .await;
    eventually("b took a's halts and wrote its record", || {
        b.get(&HaltTarget::Global).is_some()
            && b.get(&target("key:team-a")).is_some()
            && b.sealed_copy().map(|c| c.0) == Some(b.record_generation())
    })
    .await;
    nb.shutdown(BUDGET).await;
    drop(nb);

    // While b is down, a releases the key. b restarts from its record,
    // which still holds the key halt: the tombstone from a wins.
    a.release(
        &target("key:team-a"),
        "alice",
        Some("false positive".into()),
    )
    .unwrap();
    let b = Arc::new(data(1));
    assert!(matches!(
        b.restore(),
        RestoreOutcome::Restored {
            halts: 2,
            failsafe: false
        }
    ));
    assert!(halted(&b, "team-a"), "restored from its own record");
    let lb = TcpListener::bind(addr_b).await.unwrap();
    let nb = net
        .start(1, lb, b.clone(), Some(Duration::from_millis(50)))
        .await;
    eventually("the missed release reached b", || {
        b.get(&target("key:team-a")).is_none()
    })
    .await;
    assert!(
        b.get(&HaltTarget::Global).is_some(),
        "the global halt stays"
    );
    // ... and b did not bring the key halt back to a.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(a.get(&target("key:team-a")).is_none());
    nb.shutdown(BUDGET).await;
    na.shutdown(BUDGET).await;
}

/// An instance whose record was missing at its start, restored from the
/// copy in the history database, converges like one restored from its
/// record: a release made on a peer while it was down stays released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_restored_from_its_copy_takes_a_missed_release() {
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(2).await;
    let net = Net {
        addrs: ports.iter().map(|p| p.1).collect(),
        secret: secret_file(dir.path()),
    };
    let data = |i: usize| {
        let d = dir.path().join(format!("node-{i}"));
        std::fs::create_dir_all(&d).unwrap();
        HaltBoard::new()
            .with_store(
                d.join("halt-state.json"),
                d.join("responses-state.key"),
                true,
            )
            .with_node(Some(Net::name(i)))
    };
    let mut it = ports.into_iter();
    let (la, _) = it.next().unwrap();
    let (lb, addr_b) = it.next().unwrap();
    let a = Arc::new(data(0));
    let b = Arc::new(data(1));
    assert_eq!(b.restore(), RestoreOutcome::Empty);
    let na = net.start(0, la, a.clone(), None).await;
    let nb = net.start(1, lb, b.clone(), None).await;
    engage(&a, HaltScope::All, "global", "alice");
    engage(&a, HaltScope::Agents, "key:team-a", "alice");
    eventually("b took a's halts and wrote its record", || {
        b.get(&HaltTarget::Global).is_some()
            && b.get(&target("key:team-a")).is_some()
            && b.sealed_copy().map(|c| c.0) == Some(b.record_generation())
    })
    .await;
    // What the binary keeps of b's record in its history database.
    let copy = Anchor::Known {
        record: b.sealed_copy().map(|(_, d)| d.to_vec()),
        audit_generation: 0,
        audit_digest: None,
    };
    nb.shutdown(BUDGET).await;
    drop(nb);
    drop(b);

    a.release(
        &target("key:team-a"),
        "alice",
        Some("false positive".into()),
    )
    .unwrap();
    std::fs::remove_file(dir.path().join("node-1").join("halt-state.json")).unwrap();
    let b = Arc::new(data(1));
    assert!(matches!(
        b.restore_anchored(&copy),
        RestoreOutcome::Recovered {
            halts: 2,
            failsafe: false,
            ..
        }
    ));
    let lb = TcpListener::bind(addr_b).await.unwrap();
    let nb = net
        .start(1, lb, b.clone(), Some(Duration::from_millis(50)))
        .await;
    eventually("the missed release reached b", || {
        b.get(&target("key:team-a")).is_none()
    })
    .await;
    assert!(
        b.get(&HaltTarget::Global).is_some(),
        "the global halt stays"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(a.get(&target("key:team-a")).is_none(), "not brought back");
    nb.shutdown(BUDGET).await;
    na.shutdown(BUDGET).await;
}

/// Signed `POST /cluster/v1/halts` from `shield-1`: the status and the
/// answer.
async fn post_halts(url: &str, halts: Vec<WireHalt>) -> (u16, Option<HaltsResponse>) {
    let body = serde_json::to_vec(&HaltsRequest {
        v: protocol::VERSION,
        digest: String::new(),
        halts,
        tombstones: Vec::new(),
    })
    .unwrap();
    let signer = Signer::new(Secret::new(SECRET.as_bytes().to_vec()).unwrap());
    let s = signer.sign_request("shield-1", "POST", HALTS_PATH, &body);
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
    (status, r.json().await.ok())
}

fn wire(target: &str, since_ms: i64, origin: &str) -> WireHalt {
    WireHalt {
        target: target.into(),
        scope: "all".into(),
        since_ms,
        until_ms: None,
        origin: origin.into(),
        actor: "mallory".into(),
        note: None,
        node: Some("shield-1".into()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn halts_a_peer_must_not_send_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let ports = reserve(2).await;
    let net = Net {
        addrs: ports.iter().map(|p| p.1).collect(),
        secret: secret_file(dir.path()),
    };
    let mut it = ports.into_iter();
    let (la, addr) = it.next().unwrap();
    let a = Arc::new(HaltBoard::new());
    let ab: AutoBlockConfig = serde_yaml::from_str("instant_triggers: []").unwrap();
    let url = format!("http://{addr}{HALTS_PATH}");

    // Before the kill switch is attached: 503, the peer retries.
    let na = shield_cluster::start_with_listener(
        &net.config(0),
        ClusterOptions {
            node: None,
            version: "test".into(),
            timing: Timing::default(),
        },
        Arc::new(AutoBlock::new(&ab, None)),
        la,
    )
    .await
    .unwrap();
    let (s, _) = post_halts(&url, Vec::new()).await;
    assert_eq!(s, 503);
    assert!(na.share_halts(a.clone()).await);

    let now = protocol::unix_ms_now();
    let (s, resp) = post_halts(
        &url,
        vec![
            // Stamped ten minutes ahead of this clock.
            wire("key:ahead", now + 600_000, "manual"),
            // Fail-safe halts stay where the record was damaged.
            wire("global", now, "failsafe"),
            // A target or scope this version does not know.
            wire("org:acme", now, "manual"),
            WireHalt {
                scope: "everything".into(),
                ..wire("key:odd", now, "manual")
            },
            // Taken: within the clock difference the cluster tolerates.
            wire("key:fine", now + 10_000, "auto"),
        ],
    )
    .await;
    assert_eq!(s, 200);
    let resp = resp.unwrap();
    assert!(!resp.same);
    assert_eq!(resp.node, "shield-0");
    let targets: Vec<String> = resp.halts.iter().map(|h| h.target.clone()).collect();
    assert_eq!(
        targets,
        vec!["key:fine"],
        "only the acceptable one was taken"
    );
    assert!(a.get(&HaltTarget::Global).is_none());
    assert!(halted(&a, "fine"));
    assert_eq!(received(&na, "shield-1"), 1);
    assert_eq!(a.stats().not_kept_unreadable, 4, "counted");

    // The same request again changes nothing; with the right digest the
    // answer is `same`.
    let (_, again) = post_halts(&url, vec![wire("key:fine", now + 10_000, "auto")]).await;
    let again = again.unwrap();
    assert_eq!(received(&na, "shield-1"), 1);
    let body = serde_json::to_vec(&HaltsRequest {
        v: protocol::VERSION,
        digest: again.digest.clone(),
        halts: Vec::new(),
        tombstones: Vec::new(),
    })
    .unwrap();
    let signer = Signer::new(Secret::new(SECRET.as_bytes().to_vec()).unwrap());
    let sig = signer.sign_request("shield-1", "POST", HALTS_PATH, &body);
    let mut headers = http::HeaderMap::new();
    write_signed(&mut headers, &sig);
    let r: HaltsResponse = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(&url)
        .headers(headers)
        .body(body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(r.same && r.halts.is_empty());

    // Unsigned or wrongly signed: refused before the body is used.
    let wrong = Signer::new(Secret::new(vec![9u8; 32]).unwrap());
    let body = serde_json::to_vec(&HaltsRequest {
        v: protocol::VERSION,
        digest: String::new(),
        halts: vec![wire("global", now, "manual")],
        tombstones: Vec::new(),
    })
    .unwrap();
    let sig = wrong.sign_request("shield-1", "POST", HALTS_PATH, &body);
    let mut headers = http::HeaderMap::new();
    write_signed(&mut headers, &sig);
    let st = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(&url)
        .headers(headers)
        .body(body)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(st, 401);
    assert!(a.get(&HaltTarget::Global).is_none());
    na.shutdown(BUDGET).await;
}
