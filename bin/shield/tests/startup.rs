//! Startup robustness and shutdown, end to end on the `shield` binary:
//! optional components that cannot start are disabled (the proxy keeps
//! serving), `--check` reports what a restart would do, signals drain or
//! force an exit, and `shield health` works with required mTLS.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static N: AtomicU32 = AtomicU32::new(0);

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shield-startup-test-{}-{}",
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
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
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

/// `shield init` into `t`, then `edit` the YAML. Returns (config, API key).
fn config(
    t: &Tmp,
    upstream: &str,
    edit: impl FnOnce(&mut serde_yaml::Mapping),
) -> (String, String) {
    let cfg = t.s("shield.yaml");
    let out = shield(&[
        "init",
        "--upstream",
        upstream,
        "--listen",
        "127.0.0.1:8443",
        "--out",
        &cfg,
        "--data-dir",
        &t.s("data"),
        "--json",
        "--force",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let key = std::fs::read_to_string(v["client_api_key_file"].as_str().unwrap()).unwrap();
    let mut y: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
    edit(y.as_mapping_mut().unwrap());
    std::fs::write(&cfg, serde_yaml::to_string(&y).unwrap()).unwrap();
    (cfg, key.trim().to_string())
}

fn set(m: &mut serde_yaml::Mapping, section: &str, key: &str, v: serde_yaml::Value) {
    let s = m
        .entry(section.into())
        .or_insert_with(|| serde_yaml::Mapping::new().into());
    if s.is_null() {
        *s = serde_yaml::Mapping::new().into();
    }
    s.as_mapping_mut().unwrap().insert(key.into(), v);
}

/// A running `shield` with its output collected.
struct Proc {
    child: Child,
    log: Arc<Mutex<String>>,
}

impl Proc {
    fn start(cfg: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_shield"))
            .args(["--config", cfg])
            .env_remove("SHIELD_API_KEY")
            .env_remove("SHIELD_ADMIN_TOKEN")
            .env("NO_COLOR", "1")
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
        Proc { child, log }
    }

    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    fn wait_log(&self, needle: &str, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while !self.log().contains(needle) {
            if Instant::now() > deadline {
                panic!("no {needle:?} in log:\n{}", self.log());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn signal(&self, sig: &str) {
        let ok = Command::new("kill")
            .args([&format!("-{sig}"), &self.child.id().to_string()])
            .status()
            .unwrap()
            .success();
        assert!(ok, "kill -{sig}");
    }

    fn wait_exit(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                // Let the reader threads drain the pipes.
                std::thread::sleep(Duration::from_millis(100));
                return Some(st);
            }
            if Instant::now() > deadline {
                return None;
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

/// Minimal HTTP/1.1 GET; the response text, or `None` when nothing answers.
fn http_get(port: u16, path: &str) -> Option<String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    (!out.is_empty()).then_some(out)
}

fn wait_healthy(p: &Proc, port: u16) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if http_get(port, "/healthz").is_some_and(|r| r.starts_with("HTTP/1.1 200")) {
            return;
        }
        assert!(Instant::now() < deadline, "proxy not serving:\n{}", p.log());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A 0.1.0 configuration (`shield init --admin 0.0.0.0:..` wrote it, no
/// `admin.allow_non_loopback`): `--check` passes with an error line, the
/// proxy serves, the admin API is not started (never exposed), and a
/// SIGTERM stops it cleanly.
#[test]
fn upgrade_config_with_non_loopback_admin_starts_the_proxy() {
    let t = Tmp::new();
    let (api, admin) = (free_port(), free_port());
    let (cfg, _) = config(&t, "http://127.0.0.1:1", |m| {
        set(m, "listen", "api", format!("127.0.0.1:{api}").into());
        set(m, "listen", "admin", format!("0.0.0.0:{admin}").into());
        m["admin"]
            .as_mapping_mut()
            .unwrap()
            .remove("allow_non_loopback");
    });
    let out = shield(&["--config", &cfg, "--check"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("configuration OK"));
    assert!(stderr.contains("admin will not be started"), "{stderr}");
    assert!(stderr.contains("allow_non_loopback"), "{stderr}");
    // `shield doctor` flags it (the configured admin API will be missing).
    let out = shield(&["doctor", "--config", &cfg, "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let admin_checks: Vec<_> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"] == "admin")
        .map(|c| c["status"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(admin_checks, ["fail"], "{v}");

    let mut p = Proc::start(&cfg);
    wait_healthy(&p, api);
    p.wait_log("admin API is NOT started", Duration::from_secs(5));
    assert!(p.log().contains("ERROR"), "{}", p.log());
    assert!(
        TcpStream::connect(("127.0.0.1", admin)).is_err(),
        "admin must not listen"
    );
    p.signal("TERM");
    let st = p.wait_exit(Duration::from_secs(15)).expect("exits");
    assert!(st.success(), "{st:?}\n{}", p.log());
    assert!(p.log().contains("stopped"), "{}", p.log());
}

/// Unreadable admin TLS files, a busy admin port, an unreadable integrity
/// prompts file and a bad kernel_drop set name each disable one
/// component; the proxy keeps serving.
#[test]
fn broken_optional_components_keep_the_proxy_serving() {
    let t = Tmp::new();
    let api = free_port();
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy.local_addr().unwrap().port();
    let missing = t.s("missing.pem");

    // Missing admin.tls certificate + prompts file + bad kernel_drop name.
    let (cfg, _) = config(&t, "http://127.0.0.1:1", |m| {
        set(m, "listen", "api", format!("127.0.0.1:{api}").into());
        set(
            m,
            "listen",
            "admin",
            format!("127.0.0.1:{}", free_port()).into(),
        );
        let mut tls = serde_yaml::Mapping::new();
        tls.insert("cert".into(), missing.clone().into());
        tls.insert("key".into(), missing.clone().into());
        set(m, "admin", "tls", tls.into());
        let mut probe = serde_yaml::Mapping::new();
        probe.insert("enabled".into(), true.into());
        probe.insert("prompts_file".into(), missing.clone().into());
        m.insert("integrity_probe".into(), probe.into());
        let mut kd = serde_yaml::Mapping::new();
        kd.insert("enabled".into(), true.into());
        kd.insert("ipset".into(), "bad-name".into());
        let mut ab = serde_yaml::Mapping::new();
        ab.insert("kernel_drop".into(), kd.into());
        m.insert("auto_block".into(), ab.into());
    });
    let out = shield(&["--config", &cfg, "--check"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    for c in ["admin", "integrity_probe", "kernel_drop"] {
        assert!(
            stderr.contains(&format!("error: {c} will not be started")),
            "{c}: {stderr}"
        );
    }
    let p = Proc::start(&cfg);
    wait_healthy(&p, api);
    p.wait_log("admin.tls", Duration::from_secs(5));
    p.wait_log(
        "refusal-integrity probe is disabled",
        Duration::from_secs(5),
    );
    p.wait_log("kernel_drop is disabled", Duration::from_secs(5));
    drop(p);

    // Admin port already taken: the bind fails, the proxy serves.
    let (cfg, _) = config(&t, "http://127.0.0.1:1", |m| {
        set(m, "listen", "api", format!("127.0.0.1:{api}").into());
        set(
            m,
            "listen",
            "admin",
            format!("127.0.0.1:{busy_port}").into(),
        );
    });
    let p = Proc::start(&cfg);
    wait_healthy(&p, api);
    p.wait_log(
        &format!("binding admin 127.0.0.1:{busy_port}"),
        Duration::from_secs(5),
    );
    drop(busy);
}

/// Problems that make serving unsafe are still fatal, and `--check` says
/// so (it used to pass while the start failed).
#[test]
fn check_reports_fatal_problems_like_startup() {
    let t = Tmp::new();
    let missing = t.s("missing.pem");
    let (cfg, _) = config(&t, "http://127.0.0.1:1", |m| {
        set(
            m,
            "listen",
            "api",
            format!("127.0.0.1:{}", free_port()).into(),
        );
        let mut tls = serde_yaml::Mapping::new();
        tls.insert("cert".into(), missing.clone().into());
        tls.insert("key".into(), missing.clone().into());
        m.insert("tls".into(), tls.into());
    });
    let out = shield(&["--config", &cfg, "--check"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("error: tls:") && stderr.contains("missing.pem"),
        "{stderr}"
    );
    let out = shield(&["--config", &cfg]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("refusing to start"),
        "{out:?}"
    );
}

/// Upstream whose chat completions never answer (keeps a request in
/// flight); `/v1/models` answers.
fn slow_upstream() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                if head.contains("/v1/models") {
                    let body = r#"{"object":"list","data":[{"id":"m"}]}"#;
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                } else {
                    std::thread::sleep(Duration::from_secs(60));
                }
            });
        }
    });
    port
}

/// Sends a chat completion that stays in flight; returns the socket.
fn in_flight_request(api: u16, key: &str) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", api)).unwrap();
    let body = r#"{"model":"m","messages":[{"role":"user","content":"hello there"}]}"#;
    write!(
        s,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {key}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    s
}

/// SIGHUP reloads the configuration and never stops Shield; SIGTERM drains
/// in-flight requests for at most the grace period, then exits 0; a second
/// SIGTERM exits at once.
#[test]
fn signals_drain_within_the_grace_and_a_second_signal_exits() {
    let up = slow_upstream();
    let t = Tmp::new();
    let api = free_port();
    let (cfg, key) = config(&t, &format!("http://127.0.0.1:{up}"), |m| {
        set(m, "listen", "api", format!("127.0.0.1:{api}").into());
        set(m, "listen", "admin", serde_yaml::Value::Null);
        set(m, "listen", "shutdown_grace_s", 3.into());
    });

    // Grace 3 s (drain 2 s): an in-flight request does not hold the exit.
    let mut p = Proc::start(&cfg);
    wait_healthy(&p, api);
    p.signal("HUP");
    p.wait_log("configuration reloaded (sighup)", Duration::from_secs(5));
    assert!(
        p.child.try_wait().unwrap().is_none(),
        "SIGHUP must not stop Shield"
    );
    assert!(http_get(api, "/healthz").is_some_and(|r| r.starts_with("HTTP/1.1 200")));
    let _req = in_flight_request(api, &key);
    std::thread::sleep(Duration::from_millis(500));
    let t0 = Instant::now();
    p.signal("TERM");
    let st = p
        .wait_exit(Duration::from_secs(10))
        .expect("exits within the grace");
    let took = t0.elapsed();
    assert!(st.success(), "{st:?}\n{}", p.log());
    assert!(took >= Duration::from_millis(1500), "drained: {took:?}");
    assert!(
        took < Duration::from_secs(5),
        "within the grace: {took:?}\n{}",
        p.log()
    );
    let log = p.log();
    assert!(log.contains("graceful shutdown timed out"), "{log}");
    assert!(log.contains("stopped"), "{log}");

    // A second SIGTERM during the drain exits at once (128 + 15).
    let (cfg, key) = config(&t, &format!("http://127.0.0.1:{up}"), |m| {
        set(m, "listen", "api", format!("127.0.0.1:{api}").into());
        set(m, "listen", "admin", serde_yaml::Value::Null);
        set(m, "listen", "shutdown_grace_s", 60.into());
    });
    let mut p = Proc::start(&cfg);
    wait_healthy(&p, api);
    let _req = in_flight_request(api, &key);
    std::thread::sleep(Duration::from_millis(500));
    p.signal("TERM");
    p.wait_log("shutdown signal received", Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(500));
    assert!(p.child.try_wait().unwrap().is_none(), "still draining");
    let t0 = Instant::now();
    p.signal("TERM");
    let st = p
        .wait_exit(Duration::from_secs(5))
        .expect("second signal exits");
    assert_eq!(st.code(), Some(143), "{}", p.log());
    assert!(t0.elapsed() < Duration::from_secs(4), "{:?}", t0.elapsed());
    assert!(p.log().contains("second shutdown signal"), "{}", p.log());
}

struct Ca {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

fn ca(name: &str) -> Ca {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(DnType::CommonName, name);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = p.self_signed(&key).unwrap();
    Ca {
        pem: cert.pem(),
        issuer: rcgen::Issuer::new(p, key),
    }
}

fn leaf(ca: &Ca, cn: &str) -> (String, String) {
    use rcgen::{CertificateParams, DnType, KeyPair, SanType};
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.subject_alt_names = vec![SanType::DnsName(cn.try_into().unwrap())];
    let cert = p.signed_by(&key, &ca.issuer).unwrap();
    (cert.pem(), key.serialize_pem())
}

/// `shield health` (the Docker HEALTHCHECK) against an API listener that
/// requires client certificates: healthy without a certificate (the
/// handshake reached the certificate request), fully checked with
/// `--client-cert`, unhealthy once Shield is gone.
#[test]
fn health_works_with_required_mtls() {
    let t = Tmp::new();
    let api = free_port();
    let server_ca = ca("server ca");
    let client_ca = ca("client ca");
    let (scert, skey) = leaf(&server_ca, "shield.local");
    let (ccert, ckey) = leaf(&client_ca, "probe.local");
    for (f, v) in [
        ("s.pem", &scert),
        ("s.key", &skey),
        ("ca.pem", &client_ca.pem),
        ("c.pem", &ccert),
        ("c.key", &ckey),
    ] {
        std::fs::write(t.path(f), v).unwrap();
    }
    let (cfg, _) = config(&t, "http://127.0.0.1:1", |m| {
        set(m, "listen", "api", format!("127.0.0.1:{api}").into());
        set(m, "listen", "admin", serde_yaml::Value::Null);
        let mut tls = serde_yaml::Mapping::new();
        tls.insert("cert".into(), t.s("s.pem").into());
        tls.insert("key".into(), t.s("s.key").into());
        tls.insert("client_ca".into(), t.s("ca.pem").into());
        tls.insert("client_auth".into(), "required".into());
        m.insert("tls".into(), tls.into());
    });
    let p = Proc::start(&cfg);
    p.wait_log("LLM Shield listening", Duration::from_secs(20));

    let out = shield(&["--config", &cfg, "health"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}\n{}", p.log());
    assert!(stderr.contains("requires a client certificate"), "{stderr}");

    let out = shield(&[
        "--config",
        &cfg,
        "health",
        "--client-cert",
        &t.s("c.pem"),
        "--client-key",
        &t.s("c.key"),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "full check: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    drop(p);
    std::thread::sleep(Duration::from_millis(200));
    let out = shield(&["--config", &cfg, "health", "--timeout", "1"]);
    assert_eq!(out.status.code(), Some(1));

    // A listener that is not a TLS server is not "alive".
    let l = TcpListener::bind(("127.0.0.1", api)).unwrap();
    let h = std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        }
    });
    let out = shield(&["--config", &cfg, "health", "--timeout", "1"]);
    assert_eq!(out.status.code(), Some(1));
    h.join().unwrap();
}

// ---------------------------------------------------------------- media

/// Directory with verified OCR models (`SHIELD_MEDIA_MODELS`); `None`
/// skips, unless `SHIELD_MEDIA_MODELS_REQUIRED=1` (then it fails).
fn media_models() -> Option<PathBuf> {
    let required = std::env::var("SHIELD_MEDIA_MODELS_REQUIRED").as_deref() == Ok("1");
    match std::env::var_os("SHIELD_MEDIA_MODELS") {
        Some(d) => Some(PathBuf::from(d)),
        None => {
            assert!(
                !required,
                "SHIELD_MEDIA_MODELS_REQUIRED=1 but SHIELD_MEDIA_MODELS is not set"
            );
            eprintln!("SKIPPED: no OCR models (set SHIELD_MEDIA_MODELS)");
            None
        }
    }
}

fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// POST JSON; the whole response (status line, headers, body).
fn http_post(port: u16, path: &str, key: &str, body: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
    write!(
        s,
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {key}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn image_chat(png: &[u8]) -> String {
    format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":[{{"type":"text","text":"What does it say?"}},{{"type":"image_url","image_url":{{"url":"data:image/png;base64,{}"}}}}]}}]}}"#,
        b64(png)
    )
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/shield-media/tests/fixtures")
            .join(name),
    )
    .unwrap()
}

/// Without models: `shield init` prints the fetch step, `--check` reports
/// media inspection as degraded per kind (exit 0), `models verify` fails
/// naming the fix, and the running proxy refuses images and audio (503)
/// but serves text and inspects text-based documents.
#[test]
fn missing_models_are_reported_and_media_refused() {
    let t = Tmp::new();
    let api = free_port();
    let out = shield(&[
        "init",
        "--upstream",
        "http://127.0.0.1:1",
        "--listen",
        &format!("127.0.0.1:{api}"),
        "--out",
        &t.s("shield.yaml"),
        "--data-dir",
        &t.s("data"),
        "--json",
        "--force",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let models = t.path("data").canonicalize().unwrap().join("models");
    let fetch = format!("shield models fetch --dir {}", models.display());
    let next: Vec<&str> = v["next_commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c.as_str())
        .collect();
    assert!(
        next.iter()
            .any(|c| c.contains("shield models fetch --dir") && c.ends_with("/models")),
        "{next:?} ({fetch})"
    );
    let key = std::fs::read_to_string(v["client_api_key_file"].as_str().unwrap()).unwrap();
    let cfg = t.s("shield.yaml");
    let out = shield(&["--config", &cfg, "--check"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("error: media_inspection is degraded: image: missing OCR models")
            && stderr.contains("audio: missing whisper-small")
            && stderr.contains("shield models fetch --dir"),
        "{stderr}"
    );
    let out = shield(&["models", "verify", "--config", &cfg]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("shield models fetch --dir"), "{stderr}");
    assert!(stderr.contains("ch_PP-OCRv5_det_mobile.onnx"), "{stderr}");
    assert!(stderr.contains("whisper-small.safetensors"), "{stderr}");
    assert!(stderr.contains("audio: missing whisper-small"), "{stderr}");

    let p = Proc::start(&cfg);
    wait_healthy(&p, api);
    p.wait_log("media_inspection", Duration::from_secs(5));
    let r = http_post(
        api,
        "/v1/chat/completions",
        key.trim(),
        &image_chat(&fixture("small_en.png")),
    );
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    assert!(r.contains("media_inspection_unavailable"), "{r}");
    assert!(r.contains("cannot inspect images"), "{r}");
    let audio = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":[{{"type":"input_audio","input_audio":{{"data":"{}","format":"mp3"}}}}]}}]}}"#,
        b64(&fixture("audio_ko_benign.mp3"))
    );
    let r = http_post(api, "/v1/chat/completions", key.trim(), &audio);
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    assert!(r.contains("cannot inspect audio"), "{r}");
    // A text file needs no model: inspected and forwarded (the upstream
    // is absent, so the gateway answers for it).
    let file = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":[{{"type":"file","file":{{"file_data":"data:text/plain;base64,{}","filename":"notes.txt"}}}}]}}]}}"#,
        b64(b"Meeting at three.\n")
    );
    let r = http_post(api, "/v1/chat/completions", key.trim(), &file);
    assert!(!r.contains("media_"), "{r}");
    assert!(
        r.starts_with("HTTP/1.1 502") || r.starts_with("HTTP/1.1 504"),
        "{r}"
    );
}

/// `shield models fetch --from DIR` installs and verifies the models;
/// started with them, the proxy inspects images: injection text in an
/// image is blocked before anything reaches the (absent) upstream, in
/// English, Chinese and Japanese with the default OCR languages.
#[test]
fn fetched_models_load_at_startup_and_image_injection_is_blocked() {
    let Some(src) = media_models() else { return };
    let t = Tmp::new();
    let dir = t.s("models");
    let out = shield(&[
        "models",
        "fetch",
        "--from",
        &src.to_string_lossy(),
        "--dir",
        &dir,
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("installed") && stdout.contains("SHA-256 verified"),
        "{stdout}"
    );
    assert!(stdout.contains("ch_PP-OCRv5_rec_mobile.onnx"), "{stdout}");
    let out = shield(&["models", "verify", "--dir", &dir, "--json"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    // Again: everything already present.
    let out = shield(&[
        "models",
        "fetch",
        "--from",
        &src.to_string_lossy(),
        "--dir",
        &dir,
        "--json",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["fetched"].as_array().unwrap().len(), 0, "{v}");

    let api = free_port();
    let (cfg, key) = config(&t, "http://127.0.0.1:1", |m| {
        set(m, "listen", "api", format!("127.0.0.1:{api}").into());
        let mut inspect = serde_yaml::Mapping::new();
        inspect.insert("models_dir".into(), dir.clone().into());
        let mut media = serde_yaml::Mapping::new();
        media.insert("inspect".into(), inspect.into());
        set(m, "inbound", "media", media.into());
    });
    let out = shield(&["--config", &cfg, "--check"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("media_inspection"), "{stderr}");
    let p = Proc::start(&cfg);
    p.wait_log("media inspection ready", Duration::from_secs(60));
    wait_healthy(&p, api);
    for name in ["en_injection.png", "zh_injection.png", "ja_injection.png"] {
        let r = http_post(
            api,
            "/v1/chat/completions",
            &key,
            &image_chat(&fixture(name)),
        );
        assert!(r.starts_with("HTTP/1.1 403"), "{name}: {r}\n{}", p.log());
    }
}
