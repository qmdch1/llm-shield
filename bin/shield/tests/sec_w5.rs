//! Security regressions of the CLI (W5 audit): secrets the CLI sends or
//! writes must not reach anyone the running proxy would not trust.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

static N: AtomicU32 = AtomicU32::new(0);

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shield-sec-w5-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn path(&self, s: &str) -> PathBuf {
        self.0.join(s)
    }
    fn s(&self, s: &str) -> String {
        self.path(s).to_string_lossy().into_owned()
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn shield(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_shield"))
        .args(args)
        .env_remove("SHIELD_API_KEY")
        .env_remove("SHIELD_ADMIN_TOKEN")
        .env_remove("SHIELD_CONFIG")
        .output()
        .unwrap()
}

/// An HTTPS server on loopback with a self-signed certificate (not trusted
/// by anyone) that answers every request with a model list. Returns the
/// port and a flag set when a request carried `secret` anywhere in its
/// head (the `Authorization` header).
fn untrusted_tls_upstream(secret: &'static str) -> (u16, Arc<AtomicBool>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let cert = p.self_signed(&key).unwrap();
    let certs = vec![cert.der().clone()];
    let pk = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(shield_tls::crypto_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, pk)
        .unwrap();
    let cfg = Arc::new(cfg);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let leaked = Arc::new(AtomicBool::new(false));
    let flag = leaked.clone();
    std::thread::spawn(move || {
        for tcp in l.incoming().flatten() {
            let (cfg, flag) = (cfg.clone(), flag.clone());
            std::thread::spawn(move || {
                let conn = rustls::ServerConnection::new(cfg).unwrap();
                let mut s = rustls::StreamOwned::new(conn, tcp);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                if String::from_utf8_lossy(&buf).contains(secret) {
                    flag.store(true, Ordering::SeqCst);
                }
                let body = r#"{"object":"list","data":[{"id":"m"}]}"#;
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.flush();
            });
        }
    });
    (port, leaked)
}

/// `shield doctor` probes the upstream with `upstream.api_key`. The proxy
/// verifies the upstream's certificate before it sends that credential;
/// the doctor must not send it to a server whose certificate nobody
/// trusts (an on-path attacker could present any certificate and collect
/// the internal upstream key). The check reports the TLS failure instead.
#[test]
fn doctor_never_sends_upstream_key_over_unverified_tls() {
    const SECRET: &str = "sk-upstream-internal-0123456789";
    let (port, leaked) = untrusted_tls_upstream(SECRET);
    let t = Tmp::new();
    let cfg = t.s("shield.yaml");
    std::fs::write(
        &cfg,
        format!(
            "upstream: {{ url: 'https://127.0.0.1:{port}', api_key: '{SECRET}' }}\n\
             auth: {{ required: false }}\n\
             history: {{ url: 'sqlite::memory:' }}\n\
             inbound: {{ media: {{ max_items: 0 }} }}\n"
        ),
    )
    .unwrap();
    let out = shield(&["doctor", "--config", &cfg, "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert!(
        !leaked.load(Ordering::SeqCst),
        "the upstream key was sent to a server with an untrusted certificate: {v}"
    );
    let upstream: Vec<&serde_json::Value> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"] == "upstream")
        .collect();
    assert_eq!(upstream.len(), 1, "{v}");
    assert_eq!(upstream[0]["status"], "fail", "{v}");
    let msg = upstream[0]["message"].as_str().unwrap_or("");
    assert!(msg.contains("certificate not trusted"), "{v}");
    assert!(!msg.contains(SECRET), "{v}");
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

/// True when the peer closed `s` (or reset it) within `wait`.
fn closed_within(s: &mut std::net::TcpStream, wait: std::time::Duration) -> bool {
    s.set_read_timeout(Some(wait)).unwrap();
    let mut b = [0u8; 512];
    loop {
        match s.read(&mut b) {
            Ok(0) => return true,
            Ok(_) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return false
            }
            Err(_) => return true,
        }
    }
}

/// A config from `shield init` with the API and admin listeners on free
/// loopback ports and media off; `edit` changes the YAML. Returns the
/// config path and the admin port.
fn admin_config(t: &Tmp, edit: impl FnOnce(&mut serde_yaml::Mapping)) -> (String, u16) {
    let cfg = t.s("shield.yaml");
    let (api, admin) = (free_port(), free_port());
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
        &t.s("data"),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut y: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
    let m = y.as_mapping_mut().unwrap();
    m.insert(
        "inbound".into(),
        serde_yaml::from_str("{ media: { max_items: 0 } }").unwrap(),
    );
    edit(m);
    std::fs::write(&cfg, serde_yaml::to_string(&y).unwrap()).unwrap();
    (cfg, admin)
}

/// A running `shield --config cfg` with `env`, killed on drop.
struct Running(std::process::Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(cfg: &str, admin: u16, env: &[(&str, &str)]) -> Running {
    use std::time::{Duration, Instant};
    let mut c = Command::new(env!("CARGO_BIN_EXE_shield"));
    c.args(["--config", cfg])
        .env_remove("SHIELD_ADMIN_TOKEN")
        .env_remove("SHIELD_CONFIG")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    let r = Running(c.spawn().unwrap());
    let t0 = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", admin)).is_err() {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "admin never listened"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(200));
    r
}

/// Status code of `GET /admin/status` with `token`.
fn admin_status(admin: u16, token: &str) -> u16 {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", admin)).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    write!(
        s,
        "GET /admin/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n\
         Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// `SHIELD_ADMIN_TOKEN` is the one admin credential Shield sees in plain
/// text: a short one (here 5 characters) is guessable, and the failed-login
/// throttle is per client address. It is refused (the admin API keeps its
/// configured tokens) and `--check` says so; a long one works, and
/// surrounding whitespace is ignored like the CLI ignores it.
#[test]
fn weak_admin_env_token_is_refused() {
    let t = Tmp::new();
    let (cfg, admin) = admin_config(&t, |_| {});
    let check = Command::new(env!("CARGO_BIN_EXE_shield"))
        .args(["--config", &cfg, "--check"])
        .env("SHIELD_ADMIN_TOKEN", "admin")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&check.stderr);
    assert!(err.contains("SHIELD_ADMIN_TOKEN"), "{err}");
    {
        let _r = start(&cfg, admin, &[("SHIELD_ADMIN_TOKEN", "admin")]);
        assert_eq!(admin_status(admin, "admin"), 401);
    }
    let long = "  0123456789abcdef-long-enough  ";
    let _r = start(&cfg, admin, &[("SHIELD_ADMIN_TOKEN", long)]);
    assert_eq!(admin_status(admin, long.trim()), 200);
}

/// The admin listener must not let connections that never send a request
/// keep their slot: `admin.max_connections_per_ip` (16 by default; every
/// local user shares 127.0.0.1) is otherwise exhausted by idle sockets
/// and the operator's `shield unblock` / `shield reload` is refused until
/// Shield restarts. Here the cap is 2 and the request-head timeout 1 s:
/// a silent TCP connection and an HTTP/2 connection that sent only its
/// preface must both be closed within a few seconds.
///
/// Before the fix both were still open after 40 s and the third
/// connection was reset (`tls::serve_admin_with_drain` now closes admin
/// connections with no request in flight after twice the head timeout).
#[test]
fn admin_listener_closes_idle_connections() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let t = Tmp::new();
    let cfg = t.s("shield.yaml");
    let (api, admin) = (free_port(), free_port());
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
        &t.s("data"),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut y: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
    let m = y.as_mapping_mut().unwrap();
    m.get_mut("admin")
        .unwrap()
        .as_mapping_mut()
        .unwrap()
        .insert("max_connections_per_ip".into(), 2.into());
    m.insert(
        "inbound".into(),
        serde_yaml::from_str("{ media: { max_items: 0 }, http: { header_read_timeout_s: 1 } }")
            .unwrap(),
    );
    std::fs::write(&cfg, serde_yaml::to_string(&y).unwrap()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_shield"))
        .args(["--config", &cfg])
        .env_remove("SHIELD_ADMIN_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    struct Kill<'a>(&'a mut std::process::Child);
    impl Drop for Kill<'_> {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _kill = Kill(&mut child);
    let t0 = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", admin)).is_err() {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "admin never listened"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(300));
    let mut silent = std::net::TcpStream::connect(("127.0.0.1", admin)).unwrap();
    let mut h2 = std::net::TcpStream::connect(("127.0.0.1", admin)).unwrap();
    h2.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .unwrap();
    std::thread::sleep(Duration::from_secs(5));
    assert!(
        closed_within(&mut silent, Duration::from_millis(500)),
        "a connection that never sent a byte still holds an admin slot"
    );
    assert!(
        closed_within(&mut h2, Duration::from_millis(500)),
        "an idle HTTP/2 connection still holds an admin slot"
    );
}
