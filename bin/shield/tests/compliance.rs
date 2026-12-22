//! `shield init --profile enterprise`, `shield doctor --compliance` and the
//! startup hardening, end to end on the `shield` binary.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::Read;
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use shield_config::{AdminRole, Config, DlpAction, MessageLanguage};
use shield_core::datetime::{SignedDuration, UtcDateTime};

static N: AtomicU32 = AtomicU32::new(0);

/// Nothing listens here: NET-01 cannot be decided.
const UPSTREAM: &str = "http://127.0.0.1:1";

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shield-compliance-test-{}-{}",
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
    fn cfg(&self) -> String {
        self.s("shield.yaml")
    }
    fn read(&self, s: &str) -> String {
        std::fs::read_to_string(self.path(s)).unwrap()
    }
    /// `shield init` into this directory with `extra` flags.
    fn init(&self, extra: &[&str]) -> Output {
        let (cfg, data) = (self.cfg(), self.s("data"));
        let mut args = vec![
            "init",
            "--upstream",
            UPSTREAM,
            "--out",
            &cfg,
            "--data-dir",
            &data,
        ];
        args.extend(extra);
        shield(&args)
    }
    /// An enterprise configuration for a loopback listener.
    fn enterprise(&self, extra: &[&str]) -> Output {
        let mut args = vec!["--profile", "enterprise", "--listen", "127.0.0.1:8443"];
        args.extend(extra);
        let out = self.init(&args);
        assert!(out.status.success(), "{}", text(&out));
        out
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn command() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_shield"));
    for var in [
        "SHIELD_API_KEY",
        "SHIELD_ADMIN_TOKEN",
        "SHIELD_ALLOW_CORE_DUMPS",
        "SHIELD_CONFIG",
        "LANG",
        "LC_ALL",
    ] {
        c.env_remove(var);
    }
    c.env("NO_COLOR", "1");
    c
}

fn shield(args: &[&str]) -> Output {
    command().args(args).output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(o)))
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// `doctor --compliance --json` on `cfg`: exit code and `id -> status`.
fn compliance(cfg: &str, env: &[(&str, &str)]) -> (i32, BTreeMap<String, String>) {
    let out = command()
        .args(["doctor", "--compliance", "--json", "--config", cfg])
        .envs(env.iter().copied())
        .output()
        .unwrap();
    let v = json(&out);
    let statuses = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["id"].as_str().unwrap().to_string(),
                c["status"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    (out.status.code().unwrap(), statuses)
}

/// The checks that did not pass.
fn open_items(statuses: &BTreeMap<String, String>) -> Vec<(&str, &str)> {
    statuses
        .iter()
        .filter(|(_, s)| *s != "PASS")
        .map(|(id, s)| (id.as_str(), s.as_str()))
        .collect()
}

/// What a generated enterprise configuration for a loopback listener leaves
/// to the operator (SYS-01 depends on who runs the tests).
fn enterprise_open_items(cfg: &str) -> Vec<(&'static str, &'static str)> {
    let mut v = vec![
        // The admin API is on loopback and the generated tokens have no
        // one-time code: the second factor of the host login is checked
        // by hand.
        ("ADM-06", "MANUAL"),
        // The web console is off: nothing to sign out.
        ("ADM-07", "N/A"),
        // A client key without an expiry (as in the default profile).
        ("AUTH-02", "WARN"),
        // No SIEM / webhook address to know.
        ("LOG-04", "WARN"),
        ("LOG-05", "WARN"),
        ("LOG-06", "MANUAL"),
        ("LOG-07", "WARN"),
        // The model server is not running here.
        ("NET-01", "MANUAL"),
        ("NET-02", "WARN"),
    ];
    if std::fs::metadata(cfg).unwrap().uid() == 0 {
        v.push(("SYS-01", "WARN"));
    }
    v.push(("SYS-03", "MANUAL"));
    // TLS is terminated in front of a loopback listener.
    v.push(("TLS-01", "WARN"));
    v
}

#[test]
fn enterprise_profile_end_to_end() {
    let t = Tmp::new();
    let before = UtcDateTime::now();
    let out = t.enterprise(&[]);
    let after = UtcDateTime::now();
    let printed = text(&out);

    for f in [
        "shield.yaml",
        "canary.txt",
        "secrets/client-api-key",
        "secrets/admin-token",
        "secrets/auditor-token",
    ] {
        assert_eq!(mode(&t.path(f)), 0o600, "{f}");
    }
    for d in ["secrets", "data"] {
        assert_eq!(mode(&t.path(d)), 0o700, "{d}");
    }

    // No secret value in the output or in the configuration.
    let yaml = t.read("shield.yaml");
    for f in ["client-api-key", "admin-token", "auditor-token"] {
        let secret = t.read(&format!("secrets/{f}"));
        assert!(
            !printed.contains(secret.trim()) && !yaml.contains(secret.trim()),
            "{f} leaked:\n{printed}"
        );
    }
    for want in [
        "profile:   enterprise",
        "Auditor token:",
        "secrets/auditor-token (mode 0600)",
        "Next step: shield doctor --compliance --config",
        "TLS must be terminated in front of Shield",
    ] {
        assert!(printed.contains(want), "{want:?} missing:\n{printed}");
    }

    let cfg = Config::load(t.path("shield.yaml")).unwrap();
    assert!(cfg.auth.required);
    let tokens: Vec<_> = cfg
        .admin
        .tokens
        .iter()
        .map(|a| (a.id.as_str(), a.role))
        .collect();
    assert_eq!(
        tokens,
        [("admin", AdminRole::Admin), ("auditor", AdminRole::Auditor)]
    );
    for (token, file) in cfg
        .admin
        .tokens
        .iter()
        .zip(["admin-token", "auditor-token"])
    {
        let secret = t.read(&format!("secrets/{file}"));
        assert_eq!(token.sha256, shield_proxy::hash_key(secret.trim()));
        let expires = token.expires_at.unwrap();
        let year = SignedDuration::days(365);
        let slack = SignedDuration::seconds(2);
        assert!(
            expires >= before + year - slack && expires <= after + year,
            "{expires:?}"
        );
    }
    assert_eq!(cfg.history.retention.events_days, 730);
    assert_eq!(cfg.history.retention.request_log_days, 730);
    assert!(cfg.inbound.dlp.active());
    let dlp: Vec<_> = cfg
        .inbound
        .dlp
        .pii
        .iter()
        .map(|(k, a)| (k.as_str(), *a))
        .collect();
    use DlpAction::{Alert, Block, Redact};
    assert_eq!(
        dlp,
        [
            ("account", Alert),
            ("card", Block),
            ("driver_license", Alert),
            ("email", Alert),
            ("passport", Alert),
            ("phone", Alert),
            ("rrn", Block),
        ]
    );
    assert_eq!(cfg.inbound.dlp.secrets, Some(Alert));
    let response: Vec<_> = cfg
        .response_dlp
        .pii
        .iter()
        .map(|(k, a)| (k.as_str(), *a))
        .collect();
    assert_eq!(
        response,
        [
            ("account", Redact),
            ("card", Block),
            ("driver_license", Redact),
            ("email", Redact),
            ("passport", Redact),
            ("phone", Redact),
            ("rrn", Redact),
        ]
    );
    assert_eq!(cfg.messages.language, MessageLanguage::Ko);
    assert!(!cfg.siem.enabled());
    assert!(
        yaml.contains("shield doctor --compliance") && yaml.contains("# siem:"),
        "{yaml}"
    );

    let (code, statuses) = compliance(&t.cfg(), &[]);
    assert_eq!(statuses.len(), 32);
    assert_eq!(open_items(&statuses), enterprise_open_items(&t.cfg()));
    assert_eq!(code, 0, "no FAIL");

    // messages.language: ko selects the report language; --lang overrides.
    let report = shield(&["doctor", "--compliance", "--config", &t.cfg()]);
    assert!(report.status.success(), "{}", text(&report));
    let report = text(&report);
    assert!(
        report.contains("== 전송 구간 보호 ==") && report.contains("[WARN] TLS-01 "),
        "{report}"
    );
    assert!(
        report.contains("인증이나 법률 자문이 아닙니다") && report.contains("not a certification")
    );
    let report = shield(&[
        "doctor",
        "--compliance",
        "--lang",
        "en",
        "--config",
        &t.cfg(),
    ]);
    assert!(text(&report).contains("== Transport =="));

    // The environment of the host is part of the picture.
    let (_, statuses) = compliance(
        &t.cfg(),
        &[
            ("SHIELD_ADMIN_TOKEN", "a-long-enough-environment-token"),
            ("SHIELD_ALLOW_CORE_DUMPS", "1"),
        ],
    );
    for id in ["ADM-03", "ADM-05", "SYS-02"] {
        assert_eq!(statuses[id], "WARN", "{id}");
    }
}

#[test]
fn the_commented_siem_example_is_valid() {
    let t = Tmp::new();
    t.enterprise(&["--webhook", "https://hooks.example.com/x"]);
    let yaml = t.read("shield.yaml");
    let (head, siem) = yaml.split_once("# siem:\n").unwrap();
    let siem: String = siem
        .lines()
        .map(|l| l.replacen("# ", "", 1) + "\n")
        .collect();
    std::fs::write(t.path("shield.yaml"), format!("{head}siem:\n{siem}")).unwrap();
    let cfg = Config::load(t.path("shield.yaml")).unwrap();
    assert_eq!(cfg.siem.targets.len(), 1);
    assert!(cfg.siem.admin_audit);
    assert!(cfg.siem.access_log);
    let (_, statuses) = compliance(&t.cfg(), &[]);
    assert_eq!(statuses["LOG-04"], "PASS");
    assert_eq!(statuses["LOG-05"], "PASS");
    assert_eq!(statuses["LOG-07"], "PASS");
}

#[test]
fn enterprise_requires_tls_beyond_loopback() {
    let t = Tmp::new();
    for listen in ["0.0.0.0:8443", "10.0.0.5:8443"] {
        let out = t.init(&["--profile", "enterprise", "--listen", listen]);
        assert!(!out.status.success());
        let msg = text(&out);
        assert!(
            msg.contains("requires TLS") && msg.contains("--tls-cert") && msg.contains(listen),
            "{msg}"
        );
    }
    // The default --listen is every address.
    assert!(!t.init(&["--profile", "enterprise"]).status.success());
    let out = t.init(&[
        "--profile",
        "enterprise",
        "--listen",
        "127.0.0.1:8443",
        "--admin",
        "10.0.0.5:9000",
    ]);
    assert!(!out.status.success() && text(&out).contains("--admin 10.0.0.5:9000"));
    for f in ["shield.yaml", "secrets", "data"] {
        assert!(!t.path(f).exists(), "{f} was written");
    }

    // With a certificate the same listener passes TLS-01.
    let key = rcgen::generate_simple_self_signed(vec!["shield.corp".to_string()]).unwrap();
    std::fs::write(t.path("cert.pem"), key.cert.pem()).unwrap();
    std::fs::write(t.path("key.pem"), key.signing_key.serialize_pem()).unwrap();
    std::fs::set_permissions(t.path("key.pem"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let (cert, key) = (t.s("cert.pem"), t.s("key.pem"));
    let out = t.init(&[
        "--profile",
        "enterprise",
        "--tls-cert",
        &cert,
        "--tls-key",
        &key,
        "--json",
    ]);
    assert!(out.status.success(), "{}", text(&out));
    let v = json(&out);
    assert_eq!(v["profile"], "enterprise");
    assert_eq!(v["listen"]["tls"], true);
    assert_eq!(v["auditor_token_file"], t.s("secrets/auditor-token"));
    assert_eq!(v["admin"]["token_file"], t.s("secrets/admin-token"));
    let next = format!("shield doctor --compliance --config {}", t.cfg());
    assert_eq!(v["next_step"], next);
    assert!(v["next_commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c.as_str() == Some(next.as_str())));
    for f in ["client-api-key", "admin-token", "auditor-token"] {
        let secret = t.read(&format!("secrets/{f}"));
        assert!(!text(&out).contains(secret.trim()), "{f}");
    }
    let (code, statuses) = compliance(&t.cfg(), &[]);
    assert_eq!(code, 0);
    assert_eq!(statuses["TLS-01"], "PASS");
    assert_eq!(statuses["DATA-04"], "PASS");

    // A second run does not overwrite the auditor token.
    for f in ["shield.yaml", "canary.txt"] {
        std::fs::remove_file(t.path(f)).unwrap();
    }
    for f in ["client-api-key", "admin-token"] {
        std::fs::remove_file(t.path(&format!("secrets/{f}"))).unwrap();
    }
    let out = t.init(&["--profile", "enterprise", "--listen", "127.0.0.1:8443"]);
    assert!(
        !out.status.success() && text(&out).contains("auditor-token"),
        "{}",
        text(&out)
    );
}

#[test]
fn enterprise_dry_run_writes_nothing() {
    let t = Tmp::new();
    let out = t.init(&[
        "--profile",
        "enterprise",
        "--listen",
        "127.0.0.1:8443",
        "--print",
    ]);
    assert!(out.status.success(), "{}", text(&out));
    let yaml = String::from_utf8_lossy(&out.stdout).into_owned();
    let cfg = Config::from_yaml_str(&yaml).unwrap();
    assert_eq!(cfg.admin.tokens.len(), 2);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("nothing written") && err.contains("TLS must be terminated"),
        "{err}"
    );
    for prefix in ["sk-shield-", "shield-admin-", "shield-auditor-"] {
        assert!(!text(&out).contains(prefix), "{prefix}: {}", text(&out));
    }
    assert!(!t.path("shield.yaml").exists() && !t.path("secrets").exists());
}

/// `--print` output of the default profile before `--profile` existed
/// (secret hashes replaced).
const DEFAULT_PROFILE: &str = r##"# Generated by `shield init`. Only secret hashes are stored here. Settings not
# listed use their defaults (all options: config/shield.example.yaml). Note:
# client system prompts are passed through (inbound.client_system_role: allow)
# because most apps send one; set it to reject or replace if yours do not.
listen:
  api: "0.0.0.0:8443"
  admin: "127.0.0.1:9000"   # keep on loopback
# TLS is off. Terminate TLS in front of Shield, or add:
# tls: { enabled: true, cert: /etc/shield/tls/cert.pem, key: /etc/shield/tls/key.pem }
upstream:
  url: "http://127.0.0.1:8000"
mode: enforce   # enforce | shadow (record only)
auth:
  required: true
  keys:
    - id: default
      sha256: "HASH"   # client API key hash (key is not stored)
admin:
  tokens:
    - id: default
      sha256: "HASH"
response_dlp:
  canary:
    tokens_file: "/srv/g/canary.txt"
history:
  url: "sqlite:///srv/g/data/history.db"
"##;

#[test]
fn default_profile_is_unchanged() {
    for profile in [&[][..], &["--profile", "default"]] {
        let mut args = vec![
            "init",
            "--upstream",
            "http://127.0.0.1:8000",
            "--out",
            "/srv/g/shield.yaml",
            "--data-dir",
            "/srv/g/data",
            "--print",
        ];
        args.extend(profile);
        let out = shield(&args);
        assert!(out.status.success(), "{}", text(&out));
        let yaml: String = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| match l.split_once("sha256: \"") {
                Some((a, b)) => format!("{a}sha256: \"HASH{}\n", &b[64..]),
                None => format!("{l}\n"),
            })
            .collect();
        assert_eq!(yaml, DEFAULT_PROFILE);
    }

    let t = Tmp::new();
    let out = t.init(&["--json"]);
    assert!(out.status.success(), "{}", text(&out));
    let keys: Vec<String> = json(&out).as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        [
            "admin",
            "advice",
            "canary_file",
            "client_api_key_file",
            "config_path",
            "data_dir",
            "listen",
            "mode",
            "next_commands",
            "notes",
            "systemd",
            "upstream",
            "warnings"
        ]
    );
    assert!(!t.path("secrets/auditor-token").exists());
    assert!(!text(&out).contains("--compliance"));
    let printed = text(&t.init(&["--force"]));
    for new in ["profile:", "Auditor", "Next step", "--compliance"] {
        assert!(!printed.contains(new), "{new}: {printed}");
    }
}

/// The report on a default configuration fails, by design, and reading it
/// changes nothing on disk.
#[test]
fn report_on_a_default_configuration() {
    let t = Tmp::new();
    assert!(t.init(&[]).status.success());
    let stamp = |p: &Path| -> (SystemTime, usize) {
        let entries = std::fs::read_dir(p).map_or(0, Iterator::count);
        (std::fs::metadata(p).unwrap().modified().unwrap(), entries)
    };
    let watched = ["", "secrets", "data", "shield.yaml"];
    let before: Vec<_> = watched.iter().map(|p| stamp(&t.path(p))).collect();

    let (code, statuses) = compliance(&t.cfg(), &[]);
    assert_eq!(code, 1);
    for (id, want) in [
        ("TLS-01", "FAIL"),
        ("LOG-02", "FAIL"),
        ("ADM-03", "WARN"),
        ("ADM-04", "WARN"),
        ("ADM-05", "WARN"),
        ("DATA-01", "WARN"),
        ("DATA-04", "PASS"),
    ] {
        assert_eq!(statuses[id], want, "{id}");
    }
    let out = shield(&["doctor", "--compliance", "--config", &t.cfg()]);
    assert_eq!(out.status.code(), Some(1));
    // No Korean locale and no messages.language: English.
    assert!(text(&out).contains("[FAIL] LOG-02 Request (access) records"));
    let korean = command()
        .args(["doctor", "--compliance", "--config", &t.cfg()])
        .env("LANG", "ko_KR.UTF-8")
        .output()
        .unwrap();
    assert!(text(&korean).contains("== 로그 및 접속기록 =="));
    let after: Vec<_> = watched.iter().map(|p| stamp(&t.path(p))).collect();
    assert_eq!(before, after);
}

/// Plain HTTP on a private address behind a TLS-terminating proxy passes
/// TLS-01 once it is declared (`inbound.http.tls_terminated_by_proxy`),
/// with a note in the report; a public address still fails and without
/// the declaration nothing changes.
#[test]
fn tls_terminated_by_a_declared_proxy() {
    let t = Tmp::new();
    assert!(t.init(&[]).status.success());
    let generated = t.read("shield.yaml");
    assert!(generated.contains("api: \"0.0.0.0:8443\""));
    let write = |api: &str, declared: bool| {
        let mut y = generated.replace("api: \"0.0.0.0:8443\"", &format!("api: \"{api}\""));
        if declared {
            y.push_str("inbound:\n  http:\n    tls_terminated_by_proxy: true\n");
        }
        std::fs::write(t.path("shield.yaml"), y).unwrap();
    };

    write("10.0.0.5:8443", false);
    assert_eq!(compliance(&t.cfg(), &[]).1["TLS-01"], "FAIL");

    write("10.0.0.5:8443", true);
    assert_eq!(compliance(&t.cfg(), &[]).1["TLS-01"], "PASS");
    let out = shield(&["doctor", "--compliance", "--config", &t.cfg()]);
    let report = text(&out);
    assert!(
        report.contains("TLS is terminated upstream"),
        "the pass carries a note: {report}"
    );

    write("127.0.0.1:8443", true);
    assert_eq!(compliance(&t.cfg(), &[]).1["TLS-01"], "PASS");
    write("0.0.0.0:8443", true);
    assert_eq!(compliance(&t.cfg(), &[]).1["TLS-01"], "WARN");
    write("203.0.113.7:8443", true);
    assert_eq!(compliance(&t.cfg(), &[]).1["TLS-01"], "FAIL");
}

#[test]
fn report_on_an_unloadable_configuration_and_flag_rules() {
    let t = Tmp::new();
    std::fs::write(t.path("shield.yaml"), "upstream: 5\n").unwrap();
    let out = shield(&["doctor", "--compliance", "--json", "--config", &t.cfg()]);
    assert_eq!(out.status.code(), Some(1));
    let v = json(&out);
    assert!(v["error"].as_str().unwrap().contains("shield.yaml"), "{v}");
    assert_eq!(v["checks"].as_array().unwrap().len(), 0);
    let out = shield(&["doctor", "--compliance", "--config", &t.cfg()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("nothing was checked"), "{}", text(&out));

    for args in [
        &["doctor", "--lang", "ko"][..],
        &["doctor", "--compliance", "--self-test"],
        &["doctor", "--compliance", "--lang", "fr"],
    ] {
        let out = shield(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out));
    }
}

// ---------------------------------------------------------------- hardening

struct Proc {
    child: Child,
    log: Arc<Mutex<String>>,
}

impl Proc {
    fn start(cfg: &str, env: &[(&str, &str)]) -> Self {
        let mut child = command()
            .args(["--config", cfg])
            .envs(env.iter().copied())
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
                while let Ok(n @ 1..) = pipe.read(&mut buf) {
                    log.lock()
                        .unwrap()
                        .push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            });
        }
        Proc { child, log }
    }

    fn wait_log(&self, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let log = self.log.lock().unwrap().clone();
            if log.contains(needle) {
                return log;
            }
            assert!(Instant::now() < deadline, "no {needle:?} in log:\n{log}");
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

#[test]
fn serving_disables_core_dumps_unless_asked_not_to() {
    let t = Tmp::new();
    let listen = format!("127.0.0.1:{}", free_port());
    let admin = format!("127.0.0.1:{}", free_port());
    let out = t.init(&[
        "--profile",
        "enterprise",
        "--listen",
        &listen,
        "--admin",
        &admin,
    ]);
    assert!(out.status.success(), "{}", text(&out));

    let p = Proc::start(&t.cfg(), &[]);
    let log = p.wait_log("core dumps disabled: core file size limit 0");
    assert!(!log.contains("cannot disable core dumps"), "{log}");
    #[cfg(target_os = "linux")]
    {
        assert!(log.contains("process not dumpable"), "{log}");
        let limits = std::fs::read_to_string(format!("/proc/{}/limits", p.child.id())).unwrap();
        let core = limits
            .lines()
            .find(|l| l.starts_with("Max core file size"))
            .unwrap();
        assert_eq!(
            core.split_whitespace().collect::<Vec<_>>()[4..6],
            ["0", "0"],
            "{core}"
        );
    }
    drop(p);

    let p = Proc::start(&t.cfg(), &[("SHIELD_ALLOW_CORE_DUMPS", "1")]);
    let log = p.wait_log("SHIELD_ALLOW_CORE_DUMPS=1: core dumps are NOT disabled");
    assert!(
        log.contains("WARN") && !log.contains("core dumps disabled:"),
        "{log}"
    );
}
