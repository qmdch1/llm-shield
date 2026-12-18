//! Usage shared between two running `shield` processes
//! (`cluster.share`): one client spreading its requests over both
//! instances is limited by the combined count (one bucket, not two), and
//! the sharing shows in `/admin/status`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

static N: AtomicU32 = AtomicU32::new(0);

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shield-cluster-share-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn s(&self, s: &str) -> String {
        self.0.join(s).to_string_lossy().into_owned()
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cmd() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_shield"));
    c.env_remove("SHIELD_API_KEY")
        .env_remove("SHIELD_ADMIN_TOKEN")
        .env_remove("SHIELD_ADMIN_OTP")
        .env_remove("SHIELD_CONFIG")
        .env("NO_COLOR", "1");
    c
}

fn shield(args: &[&str]) -> Output {
    cmd().args(args).output().unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// A free port, never the same one twice in this test binary: once a
/// listener is closed the kernel can give its port to the next caller,
/// in this test or in one running beside it.
fn free_port() -> u16 {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    loop {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut given = GIVEN.lock().unwrap();
        if !given.contains(&port) {
            given.push(port);
            return port;
        }
    }
}

/// One instance: its config, ports and credentials.
struct Node {
    cfg: String,
    api: u16,
    admin: u16,
    cluster: u16,
    key: String,
    token: String,
}

/// A config from `shield init` in `dir` (API and admin on loopback, media
/// off, strikes not de-duplicated so three attacks are three strikes).
fn node(t: &Tmp, dir: &str) -> Node {
    let (api, admin, cluster) = (free_port(), free_port(), free_port());
    std::fs::create_dir_all(t.s(dir)).unwrap();
    let cfg = t.s(&format!("{dir}/shield.yaml"));
    let out = shield(&[
        "init",
        "--upstream",
        "http://127.0.0.1:1",
        "--listen",
        &format!("127.0.0.1:{api}"),
        "--admin",
        &format!("127.0.0.1:{admin}"),
        "--out",
        &cfg,
        "--data-dir",
        &t.s(&format!("{dir}/data")),
        "--json",
        "--force",
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let key = std::fs::read_to_string(v["client_api_key_file"].as_str().unwrap()).unwrap();
    let token = std::fs::read_to_string(v["admin"]["token_file"].as_str().unwrap()).unwrap();
    Node {
        cfg,
        api,
        admin,
        cluster,
        key: key.trim().to_string(),
        token: token.trim().to_string(),
    }
}

/// Rewrites the YAML config through `f`.
fn edit(cfg: &str, f: impl FnOnce(&mut serde_yaml::Mapping)) {
    let mut y: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(cfg).unwrap()).unwrap();
    f(y.as_mapping_mut().unwrap());
    std::fs::write(cfg, serde_yaml::to_string(&y).unwrap()).unwrap();
}

struct Proc {
    child: Child,
    log: Arc<Mutex<String>>,
}

impl Proc {
    fn start(cfg: &str) -> Self {
        let mut child = cmd()
            .args(["--config", cfg])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = Arc::new(Mutex::new(String::new()));
        for pipe in [
            Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
            Box::new(child.stderr.take().unwrap()),
        ] {
            let log = log.clone();
            std::thread::spawn(move || {
                let mut pipe = pipe;
                let mut buf = [0u8; 4096];
                while let Ok(n) = pipe.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    log.lock()
                        .unwrap()
                        .push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            });
        }
        let p = Proc { child, log };
        p.wait_log("admin API listening");
        p.wait_log("LLM Shield listening");
        p
    }

    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    fn wait_log(&self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.log().contains(needle) {
            if Instant::now() > deadline {
                panic!("no {needle:?} in log:\n{}", self.log());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One HTTP/1.1 request; returns (status, body).
fn http(port: u16, req: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let status = out
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = out
        .split_once("\r\n\r\n")
        .map_or("", |(_, b)| b)
        .to_string();
    (status, body)
}

fn say(n: &Node, text: &str) -> (u16, String) {
    let body = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": text}]})
        .to_string();
    http(
        n.api,
        &format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            n.key,
            body.len()
        ),
    )
}

fn admin_json(n: &Node, path: &str) -> Value {
    let (status, body) = http(
        n.admin,
        &format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\
             Connection: close\r\n\r\n",
            n.token
        ),
    );
    assert_eq!(status, 200, "{path}: {body}");
    serde_json::from_str(&body).unwrap()
}

/// Makes `me` a cluster member named `name` with the peer `other`
/// (usage handed over every 50 ms), with the client key of `shared_auth`
/// and a per-key limit of 10 requests per minute.
fn join(me: &Node, name: &str, other: &Node, other_name: &str, secret: &str, shared_auth: &str) {
    let yaml = format!(
        "node: {name}\nlisten: '127.0.0.1:{}'\nsecret_file: '{secret}'\n\
         peers:\n  - {{ name: {other_name}, url: 'http://127.0.0.1:{}' }}\n\
         share: {{ interval_ms: 50 }}\n",
        me.cluster, other.cluster
    );
    let auth: serde_yaml::Value = serde_yaml::from_str(shared_auth).unwrap();
    edit(&me.cfg, |m| {
        m.insert("cluster".into(), serde_yaml::from_str(&yaml).unwrap());
        m.insert("auth".into(), auth);
        m.insert(
            "inbound".into(),
            serde_yaml::from_str("{ media: { max_items: 0 }, rate_limit: { per_key_rpm: 10 } }")
                .unwrap(),
        );
    });
}

fn two_nodes(t: &Tmp) -> (Node, Node) {
    let (a, b) = (node(t, "a"), node(t, "b"));
    let secret = t.s("cluster.key");
    std::fs::write(&secret, "0123456789abcdef0123456789abcdef0123456789abcdef").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    // One client key for both instances (the same file deployed to both).
    let auth = serde_yaml::to_string(
        &serde_yaml::from_str::<serde_yaml::Value>(&std::fs::read_to_string(&a.cfg).unwrap())
            .unwrap()["auth"],
    )
    .unwrap();
    join(&a, "shield-a", &b, "shield-b", &secret, &auth);
    join(&b, "shield-b", &a, "shield-a", &secret, &auth);
    let b = Node {
        key: a.key.clone(),
        ..b
    };
    (a, b)
}

#[test]
fn a_client_spread_over_two_instances_is_limited_by_the_combined_count() {
    let t = Tmp::new();
    let (a, b) = two_nodes(&t);
    for n in [&a, &b] {
        let check = shield(&["--check", "--config", &n.cfg]);
        assert!(
            check.status.success() && !text(&check.stderr).contains("cluster"),
            "{}",
            text(&check.stderr)
        );
    }
    let pa = Proc::start(&a.cfg);
    let pb = Proc::start(&b.cfg);
    pa.wait_log("cluster usage sharing started");
    pb.wait_log("cluster usage sharing started");
    // The model server is unreachable: requests that pass the limit get
    // 502, limited ones 429. Alternate between the instances, slower than
    // the hand-over interval, as a round-robin load balancer would.
    let mut served = 0;
    let mut limited = 0;
    for i in 0..30 {
        let n = if i % 2 == 0 { &a } else { &b };
        match say(n, "hello").0 {
            429 => limited += 1,
            _ => served += 1,
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    // One bucket of 10 (a request may slip through while the other
    // instance's last request is still on its way); two separate buckets
    // would have served 20.
    assert!(
        (10..=12).contains(&served),
        "served {served}, limited {limited}\n--- a:\n{}\n--- b:\n{}",
        pa.log(),
        pb.log()
    );
    for n in [&a, &b] {
        let s = admin_json(n, "/admin/status");
        let c = &s["cluster"];
        assert_eq!(c["share"]["running"], true, "{c}");
        assert_eq!(c["share"]["rate_limits"], true, "{c}");
        let p = &c["peers"][0];
        assert!(p["usage_sent"].as_u64().unwrap() > 0, "{c}");
        assert!(p["usage_received"].as_u64().unwrap() > 0, "{c}");
        assert_eq!(p["usage_dropped"], 0, "{c}");
    }
}
