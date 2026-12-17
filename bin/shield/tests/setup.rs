//! CLI tests for `shield start / set / unset / status / test alert`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use shield_config::{Config, DlpAction, InboundAction, Mode, NotifyFormat};

static N: AtomicU32 = AtomicU32::new(0);

/// True (with a note) when the tests run as root. Two tests check the
/// defaults of an unprivileged user: the data directory next to the
/// configuration. As root those defaults are `/etc/shield` and
/// `/var/lib/shield`, which a test neither asserts on nor writes to.
/// Container build pipelines often run as root; CI does not.
#[cfg(unix)]
fn running_as_root(test: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let t = Tmp::new();
    let root = std::fs::metadata(&t.0).is_ok_and(|m| m.uid() == 0);
    if root {
        eprintln!(
            "SKIPPED {test}: it checks the defaults of an unprivileged user (running as root)"
        );
    }
    root
}
#[cfg(not(unix))]
fn running_as_root(_: &str) -> bool {
    false
}

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shield-setup-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn cfg(&self) -> PathBuf {
        self.0.join("shield.yaml")
    }
    /// Runs `shield` in this directory with SHIELD_CONFIG pointing at ./shield.yaml.
    fn run(&self, args: &[&str]) -> Output {
        self.run_env(args, &[])
    }
    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_shield"));
        c.args(args)
            .current_dir(&self.0)
            .env("SHIELD_CONFIG", self.cfg())
            .env_remove("SHIELD_NOTIFY_ALLOW_HTTP")
            .env_remove("SHIELD_NOTIFY_ALLOWED_NETS");
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(
            o.status.success(),
            "{args:?} failed: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }
    fn text(&self) -> String {
        std::fs::read_to_string(self.cfg()).unwrap()
    }
    fn load(&self) -> Config {
        Config::load(self.cfg()).unwrap()
    }
    fn init(&self) -> String {
        self.ok(&["start", "--upstream", "http://127.0.0.1:9/", "--no-run"])
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn mode(p: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn start_creates_minimal_config() {
    if running_as_root("start_creates_minimal_config") {
        return;
    }
    let t = Tmp::new();
    let out = t.init();
    assert!(out.contains("base_url to http://"), "{out}");
    assert!(out.contains(":8443/v1"), "{out}");
    // Not a TTY: the admin token is only in secrets/admin-token (0600).
    assert!(!out.contains("shield-admin-"), "{out}");
    let token_file = t.0.join("secrets/admin-token");
    assert!(out.contains(&*token_file.to_string_lossy()), "{out}");
    let token = std::fs::read_to_string(&token_file).unwrap();
    let token = token.trim();
    #[cfg(unix)]
    assert_eq!(mode(&token_file), 0o600);
    let text = t.text();
    assert!(!text.contains(token), "only the token hash is stored");

    let cfg = t.load();
    assert_eq!(cfg.upstream.url, "http://127.0.0.1:9");
    assert_eq!(cfg.listen.api.to_string(), "0.0.0.0:8443");
    assert_eq!(cfg.listen.admin.unwrap().to_string(), "127.0.0.1:9000");
    assert!(!cfg.auth.required);
    // LAN only by default: not an open relay.
    let allow: Vec<String> = cfg.inbound.ip_allow.iter().map(|n| n.to_string()).collect();
    for net in [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ] {
        assert!(allow.contains(&net.to_string()), "{net}: {allow:?}");
    }
    assert_eq!(allow.len(), 8, "{allow:?}");
    assert!(
        out.contains("LAN only") && out.contains("shield set allow"),
        "{out}"
    );
    assert_eq!(cfg.mode, Mode::Enforce);
    assert_eq!(cfg.admin.tokens.len(), 1);
    assert_eq!(cfg.admin.tokens[0].sha256, shield_proxy::hash_key(token));
    let data = t.0.join("shield-data");
    assert!(cfg.history.url.contains(&*data.to_string_lossy()));
    #[cfg(unix)]
    {
        assert_eq!(mode(&t.cfg()), 0o600);
        assert_eq!(mode(&data), 0o700);
    }

    // Later runs keep the config; --upstream updates it.
    let before = t.text();
    t.ok(&["start", "--no-run"]);
    assert_eq!(t.text(), before);
    t.ok(&["start", "--upstream", "http://10.0.0.7:8000", "--no-run"]);
    assert_eq!(t.load().upstream.url, "http://10.0.0.7:8000");
    assert_eq!(
        t.load().admin.tokens[0].sha256,
        shield_proxy::hash_key(token)
    );
}

#[test]
fn start_without_upstream_or_detection_explains() {
    let t = Tmp::new();
    let o = t.run(&["start", "--no-run", "--detect-ports", "ollama:1"]);
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("shield start --upstream"), "{err}");
    assert!(!t.cfg().exists());
}

#[test]
fn config_flag_and_env_resolution() {
    let t = Tmp::new();
    // --config beats SHIELD_CONFIG
    let other = t.0.join("other.yaml");
    t.ok(&[
        "start",
        "--config",
        &other.to_string_lossy(),
        "--upstream",
        "http://127.0.0.1:9",
        "--no-run",
    ]);
    assert!(other.exists() && !t.cfg().exists());
    // existing run path honours SHIELD_CONFIG
    t.init();
    let out = t.ok(&["--check"]);
    assert!(out.contains("configuration OK"));
    // top-level --config also applies to subcommands
    t.ok(&[
        "--config",
        &other.to_string_lossy(),
        "set",
        "mode",
        "shadow",
    ]);
    assert_eq!(Config::load(&other).unwrap().mode, Mode::Shadow);
    assert_eq!(t.load().mode, Mode::Enforce);
}

#[test]
fn set_input_output_mode_and_status() {
    let t = Tmp::new();
    t.init();
    let status = t.ok(&["status"]);
    for want in [
        "input     block",
        "output    custom",
        "mode      enforce",
        "alerts    none",
    ] {
        assert!(status.contains(want), "{want}: {status}");
    }

    let out = t.ok(&["set", "input", "alert"]);
    assert!(
        out.contains("input set to alert") && out.contains("restart"),
        "{out}"
    );
    assert_eq!(t.load().inbound.action, InboundAction::Alert);
    t.ok(&["set", "input", "off"]);
    assert_eq!(t.load().inbound.action, InboundAction::Off);

    for (v, action) in [
        ("block", Some(DlpAction::Block)),
        ("mask", Some(DlpAction::Redact)),
        ("alert", Some(DlpAction::Alert)),
        ("off", None),
    ] {
        t.ok(&["set", "output", v]);
        let cfg = t.load();
        assert_eq!(cfg.response_dlp.enabled, action.is_some(), "{v}");
        if let Some(a) = action {
            assert_eq!(cfg.response_dlp.pii.len(), 8);
            assert!(cfg.response_dlp.pii.values().all(|x| *x == a));
            assert_eq!(cfg.response_dlp.secrets, Some(a));
            assert!(cfg.response_dlp.canary.is_some(), "canary kept");
        }
        let status = t.ok(&["status"]);
        assert!(
            status.contains(&format!("output    {v}\n")),
            "{v}: {status}"
        );
    }

    t.ok(&["set", "mode", "shadow"]);
    assert_eq!(t.load().mode, Mode::Shadow);
    t.ok(&["set", "upstream", "http://10.0.0.7:8000/"]);
    let cfg = t.load();
    assert_eq!(cfg.upstream.url, "http://10.0.0.7:8000");
    // unrelated keys survive the rewrite; header comment kept
    assert!(!cfg.auth.required);
    assert_eq!(cfg.admin.tokens.len(), 1);
    assert!(t.text().starts_with("# Generated by `shield start`"));
    #[cfg(unix)]
    assert_eq!(mode(&t.cfg()), 0o600);

    let status = t.ok(&["status"]);
    for want in [
        "input     off",
        "output    off",
        "mode      shadow",
        "upstream  http://10.0.0.7:8000",
    ] {
        assert!(status.contains(want), "{want}: {status}");
    }
}

#[test]
fn invalid_values_leave_file_untouched() {
    let t = Tmp::new();
    t.init();
    let before = t.text();
    for args in [
        &["set", "input", "maybe"][..],
        &["set", "output", "redact-all"],
        &["set", "mode", "loud"],
        &["set", "upstream", "ftp://x"],
        &["set", "alert", "http://hooks.example.com/x"],
        &["set", "alert", "https://127.0.0.1/x"],
        &[
            "set",
            "alert",
            "https://hooks.example.com/x",
            "--min-severity",
            "huge",
        ],
        &["unset", "alert", "https://nope.example/x"],
    ] {
        let o = t.run(args);
        assert!(!o.status.success(), "{args:?} must fail");
        assert_eq!(t.text(), before, "{args:?} must not touch the file");
    }
    let o = t.run(&["set", "alert", "http://hooks.example.com/x"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("https required") && err.contains("SHIELD_NOTIFY_ALLOW_HTTP=1"),
        "{err}"
    );
    let o = t.run(&["set", "upstream", "ftp://x"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("upstream") && err.contains("http://"), "{err}");
}

#[test]
fn alert_set_unset_round_trip() {
    let t = Tmp::new();
    t.init();
    let out = t.ok(&[
        "set",
        "alert",
        "https://hooks.example.com/shield",
        "--secret",
        "s$cret",
        "--min-severity",
        "high",
    ]);
    assert!(out.contains("alert target added"), "{out}");
    // The flag still works, with a warning about shell history.
    let o = t.run(&[
        "set",
        "alert",
        "https://hooks.example.com/shield",
        "--secret",
        "s$cret",
        "--min-severity",
        "high",
    ]);
    assert!(o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("shell history") && err.contains("secret: ${"),
        "{err}"
    );
    let o = t.run(&["set", "alert", "https://hooks.slack.com/services/T0/B0/xyz"]);
    assert!(o.status.success());
    assert!(!String::from_utf8_lossy(&o.stderr).contains("shell history"));
    // same URL again updates instead of duplicating
    t.ok(&[
        "set",
        "alert",
        "https://hooks.example.com/shield",
        "--min-severity",
        "critical",
    ]);
    let cfg = t.load();
    let ts = &cfg.notify.targets;
    assert_eq!(ts.len(), 2);
    assert_eq!(ts[0].url, "https://hooks.example.com/shield");
    assert_eq!(ts[0].secret.as_deref(), Some("s$cret"));
    assert_eq!(ts[0].min_severity, Some(shield_core::Severity::Critical));
    assert_eq!(ts[0].effective_format(), NotifyFormat::Generic);
    assert_eq!(ts[1].format, Some(NotifyFormat::Slack));
    let status = t.ok(&["status"]);
    assert!(
        status.contains("hooks.slack.com") && status.contains("slack"),
        "{status}"
    );

    t.ok(&["unset", "alert", "https://hooks.example.com/shield"]);
    assert_eq!(t.load().notify.targets.len(), 1);
    t.ok(&["set", "alert", "https://hooks.example.com/b"]);
    t.ok(&["unset", "alert", "all"]);
    assert!(t.load().notify.targets.is_empty());
}

/// Records each request (head, body) and answers 200.
/// Received (path, body) pairs.
type Received = Arc<Mutex<Vec<(String, String)>>>;

fn receiver() -> (u16, Received) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let h = hits.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                    let cl = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if buf.len() >= i + 4 + cl {
                        let body = String::from_utf8_lossy(&buf[i + 4..i + 4 + cl]).into_owned();
                        h.lock().unwrap().push((head, body));
                        break;
                    }
                }
            }
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    (port, hits)
}

#[test]
fn test_alert_reports_per_target() {
    let t = Tmp::new();
    t.init();
    let o = t.run(&["test", "alert"]);
    assert!(!o.status.success(), "no targets -> failure");

    let (port, hits) = receiver();
    let env = [
        ("SHIELD_NOTIFY_ALLOW_HTTP", "1"),
        ("SHIELD_NOTIFY_ALLOWED_NETS", "127.0.0.0/8"),
    ];
    let url = format!("http://127.0.0.1:{port}/hook");
    let o = t.run_env(&["set", "alert", &url, "--secret", "k"], &env);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));

    let o = t.run_env(&["test", "alert"], &env);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.contains(&format!("OK    {url} (HTTP 200)")), "{out}");
    let hits = hits.lock().unwrap().clone();
    assert_eq!(hits.len(), 1);
    assert!(hits[0].0.contains("x-shield-event-type: system.test"));
    assert!(hits[0].0.contains("x-shield-signature:"));
    assert!(hits[0].1.contains("\"system.test\""));

    // Without the env allowance the same vetting as the notifier refuses it.
    let o = t.run(&["test", "alert"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(!o.status.success());
    assert!(
        out.contains("FAIL") && out.contains("https required"),
        "{out}"
    );
}

/// `shield set alert` and `shield test alert` vet URLs with the config's
/// `notify.allowed_nets` too (like the running notifier), not only the
/// environment.
#[test]
fn alert_commands_honour_config_allowed_nets() {
    let t = Tmp::new();
    t.init();
    let o = t.run(&["set", "alert", "https://127.0.0.1:1/x"]);
    assert!(!o.status.success(), "loopback refused without an allowance");
    let mut doc: serde_yaml::Value = serde_yaml::from_str(&t.text()).unwrap();
    let notify = doc
        .as_mapping_mut()
        .unwrap()
        .entry("notify".into())
        .or_insert_with(|| serde_yaml::Value::Mapping(Default::default()));
    if notify.is_null() {
        *notify = serde_yaml::Value::Mapping(Default::default());
    }
    notify.as_mapping_mut().unwrap().insert(
        "allowed_nets".into(),
        serde_yaml::from_str("[127.0.0.0/8]").unwrap(),
    );
    std::fs::write(t.cfg(), serde_yaml::to_string(&doc).unwrap()).unwrap();
    t.ok(&["set", "alert", "https://127.0.0.1:1/x"]);
    t.ok(&["unset", "alert", "all"]);

    let (port, hits) = receiver();
    let env = [("SHIELD_NOTIFY_ALLOW_HTTP", "1")];
    let url = format!("http://127.0.0.1:{port}/hook");
    let o = t.run_env(&["set", "alert", &url], &env);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = t.run_env(&["test", "alert"], &env);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(hits.lock().unwrap().len(), 1);
}

/// Minimal OpenAI-compatible server answering `GET /v1/models`.
fn models_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let body = r#"{"object":"list","data":[{"id":"m","object":"model"}]}"#;
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

#[test]
fn start_finds_llm_on_non_default_port() {
    let t = Tmp::new();
    let port = models_server();
    let o = t.run(&["start", "--no-run"]);
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
    );
    if o.status.success() {
        // Our server was the only LLM on this machine.
        assert!(out.contains("Detected"), "{out}");
        assert_eq!(t.load().upstream.url, format!("http://127.0.0.1:{port}"));
    } else {
        // Other LLM servers run on this machine: never pick one silently.
        assert!(
            err.contains("several LLM servers") && err.contains(&format!(":{port}")),
            "{err}"
        );
        assert!(!t.cfg().exists());
    }
}

#[test]
fn start_detecting_ollama_serves_its_native_routes() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let body = r#"{"version":"0.5.1"}"#;
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let t = Tmp::new();
    t.ok(&[
        "start",
        "--no-run",
        "--detect-ports",
        &format!("ollama:{port}"),
    ]);
    let cfg = t.load();
    assert_eq!(cfg.upstream.url, format!("http://127.0.0.1:{port}"));
    assert_eq!(cfg.upstream.flavor, shield_config::UpstreamFlavor::Ollama);
    // An explicit upstream keeps the default flavor.
    let t = Tmp::new();
    t.init();
    assert_eq!(
        t.load().upstream.flavor,
        shield_config::UpstreamFlavor::Openai
    );
}

#[test]
fn set_before_start_creates_config() {
    let t = Tmp::new();
    t.ok(&["set", "upstream", "http://127.0.0.1:9/"]);
    assert_eq!(t.load().upstream.url, "http://127.0.0.1:9");
    t.ok(&["set", "input", "alert"]);
    assert_eq!(t.load().inbound.action, InboundAction::Alert);
}

#[cfg(unix)]
#[test]
fn refuses_symlinks_and_world_writable_dirs() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    if running_as_root("refuses_symlinks_and_world_writable_dirs") {
        return;
    }
    // config path is a dangling symlink planted by someone else: never
    // written through.
    let t = Tmp::new();
    let victim = t.0.join("victim.txt");
    symlink(&victim, t.cfg()).unwrap();
    let o = t.run(&["start", "--upstream", "http://127.0.0.1:9", "--no-run"]);
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("symbolic link"), "{err}");
    assert!(!victim.exists());

    // data dir is a symlink.
    let t = Tmp::new();
    let elsewhere = t.0.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    symlink(&elsewhere, t.0.join("shield-data")).unwrap();
    let o = t.run(&["start", "--upstream", "http://127.0.0.1:9", "--no-run"]);
    assert!(!o.status.success());
    assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());

    // set on an existing config: a symlinked config is refused, target kept.
    let t = Tmp::new();
    t.init();
    let real = t.0.join("real.yaml");
    std::fs::rename(t.cfg(), &real).unwrap();
    symlink(&real, t.cfg()).unwrap();
    let before = std::fs::read_to_string(&real).unwrap();
    let o = t.run(&["set", "mode", "shadow"]);
    assert!(!o.status.success());
    assert_eq!(std::fs::read_to_string(&real).unwrap(), before);
    assert!(std::fs::symlink_metadata(t.cfg())
        .unwrap()
        .file_type()
        .is_symlink());

    // world-writable config directory.
    let t = Tmp::new();
    std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(0o777)).unwrap();
    let o = t.run(&["start", "--upstream", "http://127.0.0.1:9", "--no-run"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("writable by every user"));
    assert!(!t.cfg().exists());
}

/// The directories Shield creates for its files are not writable by the
/// group or by others, whatever umask the command was started with (the
/// `exec` of some container engines runs commands with umask 000).
#[cfg(unix)]
#[test]
fn new_directories_are_private_under_any_umask() {
    use std::os::unix::fs::PermissionsExt;
    if running_as_root("new_directories_are_private_under_any_umask") {
        return;
    }
    let t = Tmp::new();
    let cfg = t.0.join("etc/shield/shield.yaml");
    let o = Command::new("sh")
        .args(["-c", "umask 000 && exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_shield"))
        .args(["start", "--upstream", "http://127.0.0.1:9", "--no-run"])
        .current_dir(&t.0)
        .env("SHIELD_CONFIG", &cfg)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&t.0.join("etc")), 0o755);
    assert_eq!(mode(&t.0.join("etc/shield")), 0o755);
    assert_eq!(mode(&t.0.join("etc/shield/secrets")), 0o700);
    assert_eq!(mode(&cfg), 0o600);
}

#[test]
fn rewrites_leave_no_temp_files() {
    let t = Tmp::new();
    t.init();
    t.ok(&["set", "mode", "shadow"]);
    t.ok(&["set", "input", "alert"]);
    let names: Vec<String> = std::fs::read_dir(&t.0)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.contains(".tmp")), "{names:?}");
}

fn doctor_exposure(t: &Tmp) -> String {
    let o = t.run(&["doctor", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "exposure")
        .map(|c| c["status"].as_str().unwrap().to_string())
        .expect("exposure check")
}

#[test]
fn allow_list_set_unset_and_doctor_exposure() {
    let t = Tmp::new();
    t.init();
    assert_eq!(doctor_exposure(&t), "ok");

    let out = t.ok(&["set", "allow", "198.51.100.7"]);
    assert!(
        out.contains("198.51.100.7/32") && out.contains("public"),
        "{out}"
    );
    assert!(t
        .load()
        .inbound
        .ip_allow
        .iter()
        .any(|n| n.to_string() == "198.51.100.7/32"));
    assert_eq!(doctor_exposure(&t), "fail", "public range without auth");
    // idempotent
    t.ok(&["set", "allow", "198.51.100.7/32"]);
    assert_eq!(t.load().inbound.ip_allow.len(), 9);
    t.ok(&["unset", "allow", "198.51.100.7"]);
    assert_eq!(t.load().inbound.ip_allow.len(), 8);
    assert_eq!(doctor_exposure(&t), "ok");

    let before = t.text();
    for bad in [
        &["set", "allow", "nope"][..],
        &["unset", "allow", "203.0.113.0/24"],
    ] {
        assert!(!t.run(bad).status.success(), "{bad:?}");
        assert_eq!(t.text(), before);
    }

    // removing entries one by one never silently opens the list
    let nets: Vec<String> = t
        .load()
        .inbound
        .ip_allow
        .iter()
        .map(|n| n.to_string())
        .collect();
    for n in &nets[..nets.len() - 1] {
        t.ok(&["unset", "allow", n]);
    }
    let o = t.run(&["unset", "allow", &nets[nets.len() - 1]]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("unset allow all"));
    assert_eq!(t.load().inbound.ip_allow.len(), 1);

    let o = t.run(&["unset", "allow", "all"]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("open relay"));
    assert!(t.load().inbound.ip_allow.is_empty());
    assert_eq!(doctor_exposure(&t), "fail", "open to every address");
    // start warns about it every time
    let o = t.run(&["start", "--no-run"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("every client address"));
}

#[test]
fn start_listen_loopback_and_require_key() {
    let t = Tmp::new();
    let out = t.ok(&[
        "start",
        "--upstream",
        "http://127.0.0.1:9",
        "--listen",
        "127.0.0.1:8443",
        "--no-run",
    ]);
    assert!(out.contains("this machine only"), "{out}");
    let cfg = t.load();
    assert_eq!(cfg.listen.api.to_string(), "127.0.0.1:8443");
    assert!(cfg.inbound.ip_allow.is_empty());
    assert_eq!(doctor_exposure(&t), "ok");

    // --require-key on a new config
    let t = Tmp::new();
    let out = t.ok(&[
        "start",
        "--upstream",
        "http://127.0.0.1:9",
        "--require-key",
        "--no-run",
    ]);
    let key_file = t.0.join("secrets/client-api-key");
    assert!(out.contains(&*key_file.to_string_lossy()), "{out}");
    let key = std::fs::read_to_string(&key_file)
        .unwrap()
        .trim()
        .to_string();
    assert!(key.starts_with("sk-shield-"));
    assert!(!out.contains(&key), "key value not printed: {out}");
    assert!(!t.text().contains(&key));
    let cfg = t.load();
    assert!(cfg.auth.required);
    assert_eq!(cfg.auth.keys[0].sha256, Some(shield_proxy::hash_key(&key)));
    #[cfg(unix)]
    {
        assert_eq!(mode(&key_file), 0o600);
        assert_eq!(mode(&t.0.join("secrets")), 0o700);
    }

    // --require-key and --listen on an existing config
    let t = Tmp::new();
    t.init();
    t.ok(&[
        "start",
        "--require-key",
        "--listen",
        "0.0.0.0:9443",
        "--no-run",
    ]);
    let cfg = t.load();
    assert!(cfg.auth.required && cfg.auth.keys.len() == 1);
    assert_eq!(cfg.listen.api.port(), 9443);
    let key = std::fs::read_to_string(t.0.join("secrets/client-api-key")).unwrap();
    assert_eq!(
        cfg.auth.keys[0].sha256,
        Some(shield_proxy::hash_key(key.trim()))
    );
    // again: no rotation
    t.ok(&["start", "--require-key", "--no-run"]);
    assert_eq!(
        std::fs::read_to_string(t.0.join("secrets/client-api-key")).unwrap(),
        key
    );

    // --require-key on a configuration that has keys but does not require
    // them yet: the keys stay as they are (ids, models, networks) and no
    // new one is made.
    let t = Tmp::new();
    std::fs::write(
        t.0.join("shield.yaml"),
        format!(
            "upstream: {{ url: 'http://127.0.0.1:9' }}\nauth:\n  required: false\n  keys:\n    \
             - {{ id: team-a, sha256: '{}', models: [m1], allowed_ips: [10.1.0.0/16] }}\n    \
             - {{ id: team-b, sha256: '{}' }}\n",
            shield_proxy::hash_key("key-of-team-a"),
            shield_proxy::hash_key("key-of-team-b"),
        ),
    )
    .unwrap();
    let out = t.ok(&["start", "--require-key", "--no-run"]);
    assert!(out.contains("the 2 configured key(s) are kept"), "{out}");
    let cfg = t.load();
    assert!(cfg.auth.required);
    let ids: Vec<&str> = cfg.auth.keys.iter().map(|k| k.id.as_str()).collect();
    assert_eq!(ids, ["team-a", "team-b"]);
    assert_eq!(
        cfg.auth.keys[0].sha256,
        Some(shield_proxy::hash_key("key-of-team-a"))
    );
    assert_eq!(cfg.auth.keys[0].models, ["m1"]);
    assert_eq!(cfg.auth.keys[0].allowed_ips.len(), 1);
    assert!(!t.0.join("secrets/client-api-key").exists());
}
