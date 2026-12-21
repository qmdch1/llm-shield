//! CLI tests for `shield init` and `shield doctor`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use shield_config::Config;

static N: AtomicU32 = AtomicU32::new(0);

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shield-cli-test-{}-{}",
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
        .output()
        .unwrap()
}

struct Req {
    path: String,
    has_auth: bool,
    body: String,
}

/// Minimal HTTP/1.1 mock server on a random loopback port.
fn mock(handler: impl Fn(&Req) -> (u16, String) + Send + Sync + 'static) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let handler = std::sync::Arc::new(handler);
    std::thread::spawn(move || {
        for stream in l.incoming().flatten() {
            let handler = handler.clone();
            std::thread::spawn(move || {
                let mut s = stream;
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head_end, content_len) = loop {
                    let n = s.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let cl = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (i + 4, cl);
                    }
                };
                while buf.len() < head_end + content_len {
                    let n = s.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let req = Req {
                    path: head.split_whitespace().nth(1).unwrap_or("/").to_string(),
                    has_auth: head.to_ascii_lowercase().contains("authorization: bearer"),
                    body: String::from_utf8_lossy(&buf[head_end..]).to_string(),
                };
                let (code, body) = handler(&req);
                let _ = write!(
                    s,
                    "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    port
}

fn models_upstream() -> u16 {
    mock(|r| {
        if r.path == "/v1/models" {
            (200, r#"{"object":"list","data":[{"id":"m"}]}"#.into())
        } else {
            (404, "{}".into())
        }
    })
}

#[test]
fn init_generates_loadable_config_with_only_hashes() {
    let t = Tmp::new();
    let cfg = t.s("shield.yaml");
    let out = shield(&[
        "init",
        "--upstream",
        "http://127.0.0.1:11434/",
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
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    // Secret values are never in stdout, only in 0600 files.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let key_file = v["client_api_key_file"].as_str().unwrap();
    let admin_file = v["admin"]["token_file"].as_str().unwrap();
    let key = std::fs::read_to_string(key_file)
        .unwrap()
        .trim()
        .to_string();
    let admin = std::fs::read_to_string(admin_file)
        .unwrap()
        .trim()
        .to_string();
    assert!(
        !stdout.contains(&key) && !stdout.contains(&admin),
        "{stdout}"
    );
    let (key, admin) = (key.as_str(), admin.as_str());
    assert!(key.starts_with("sk-shield-") && key.len() == "sk-shield-".len() + 43);
    assert_eq!(v["upstream"]["url"], "http://127.0.0.1:11434");
    assert_eq!(v["mode"], "enforce");

    let yaml = std::fs::read_to_string(&cfg).unwrap();
    assert!(
        !yaml.contains(key) && !yaml.contains(admin),
        "plaintext secret in config"
    );
    assert!(yaml.contains(&shield_proxy::hash_key(key)));
    assert!(yaml.contains(&shield_proxy::hash_key(admin)));

    let loaded = Config::load(&cfg).unwrap();
    assert_eq!(loaded.auth.keys.len(), 1);
    assert_eq!(loaded.admin.tokens.len(), 1);
    assert_eq!(loaded.listen.api.port(), 8443);
    assert!(loaded.response_dlp.canary.is_some());
    assert!(shield(&["--config", &cfg, "--check"]).status.success());

    let kf = std::fs::read_to_string(t.path("secrets/client-api-key")).unwrap();
    assert_eq!(kf.trim(), key);
}

#[cfg(unix)]
#[test]
fn init_sets_private_modes() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    let out = shield(&[
        "init",
        "--upstream",
        "http://127.0.0.1:8000",
        "--out",
        &t.s("shield.yaml"),
        "--data-dir",
        &t.s("data"),
    ]);
    assert!(out.status.success());
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(t.path("shield.yaml")), 0o600);
    assert_eq!(mode(t.path("canary.txt")), 0o600);
    assert_eq!(mode(t.path("secrets/client-api-key")), 0o600);
    assert_eq!(mode(t.path("secrets/admin-token")), 0o600);
    assert_eq!(mode(t.path("secrets")), 0o700);
    assert_eq!(mode(t.path("data")), 0o700);
}

#[test]
fn init_refuses_overwrite_without_force() {
    let t = Tmp::new();
    let cfg = t.s("shield.yaml");
    let data = t.s("data");
    let args = [
        "init",
        "--upstream",
        "http://127.0.0.1:8000",
        "--out",
        &cfg,
        "--data-dir",
        &data,
    ];
    assert!(shield(&args).status.success());
    let before = std::fs::read_to_string(&cfg).unwrap();
    let again = shield(&args);
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("--force"));
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), before);
    let mut forced = args.to_vec();
    forced.push("--force");
    assert!(shield(&forced).status.success());
    assert_ne!(std::fs::read_to_string(&cfg).unwrap(), before);
}

#[test]
fn init_options_shadow_webhook_listen() {
    let t = Tmp::new();
    let cfg = t.s("shield.yaml");
    let out = shield(&[
        "init",
        "--upstream",
        "http://127.0.0.1:8000",
        "--out",
        &cfg,
        "--data-dir",
        &t.s("data"),
        "--shadow",
        "--listen",
        "127.0.0.1:9443",
        "--webhook",
        "https://hooks.example/x?a=$b",
        "--webhook-secret",
        "s3cr3t",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let c = Config::load(&cfg).unwrap();
    assert_eq!(c.mode, shield_config::Mode::Shadow);
    assert_eq!(c.listen.api.port(), 9443);
    assert_eq!(c.notify.targets[0].url, "https://hooks.example/x?a=$b");
    assert_eq!(c.notify.targets[0].secret.as_deref(), Some("s3cr3t"));
}

#[test]
fn init_print_writes_nothing() {
    let t = Tmp::new();
    let out = shield(&[
        "init",
        "--upstream",
        "http://127.0.0.1:8000",
        "--out",
        &t.s("shield.yaml"),
        "--data-dir",
        &t.s("data"),
        "--print",
    ]);
    assert!(out.status.success());
    Config::from_yaml_str(&String::from_utf8(out.stdout).unwrap()).unwrap();
    assert!(!t.path("shield.yaml").exists() && !t.path("data").exists());
    // stderr is a pipe here: no secret values in it.
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("shown only on a terminal"), "{err}");
    assert!(
        !err.contains("sk-") && !err.contains("admin token:"),
        "{err}"
    );
}

#[test]
fn init_text_output_has_paths_not_secrets() {
    let t = Tmp::new();
    let out = shield(&[
        "init",
        "--upstream",
        "http://127.0.0.1:8000",
        "--out",
        &t.s("shield.yaml"),
        "--data-dir",
        &t.s("data"),
    ]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let key = std::fs::read_to_string(t.path("secrets/client-api-key")).unwrap();
    let admin = std::fs::read_to_string(t.path("secrets/admin-token")).unwrap();
    assert!(
        !text.contains(key.trim()) && !text.contains(admin.trim()),
        "{text}"
    );
    assert!(text.contains("secrets/client-api-key"), "{text}");
}

#[test]
fn init_requires_upstream_or_detect() {
    assert!(!shield(&["init"]).status.success());
}

#[test]
fn detect_finds_mock_ollama_then_vllm() {
    let ollama = mock(|r| match r.path.as_str() {
        "/api/version" => (200, r#"{"version":"0.5.1"}"#.into()),
        _ => (404, "{}".into()),
    });
    let t = Tmp::new();
    let spec = format!("vllm:1,ollama:{ollama}");
    let out = shield(&[
        "init",
        "--detect",
        "--detect-ports",
        &spec,
        "--out",
        &t.s("shield.yaml"),
        "--data-dir",
        &t.s("data"),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["upstream"]["kind"], "ollama");
    assert_eq!(v["upstream"]["detected"], true);
    assert_eq!(v["upstream"]["url"], format!("http://127.0.0.1:{ollama}"));
    // A detected Ollama gets its native /api/* routes served.
    assert_eq!(v["upstream"]["flavor"], "ollama");
    let cfg = Config::load(t.path("shield.yaml")).unwrap();
    assert_eq!(cfg.upstream.flavor, shield_config::UpstreamFlavor::Ollama);

    let vllm = models_upstream();
    let spec = format!("vllm:{vllm}");
    let out = shield(&["init", "--detect", "--detect-ports", &spec, "--print"]);
    assert!(out.status.success());
    let yaml = String::from_utf8_lossy(&out.stdout);
    assert!(yaml.contains(&format!("127.0.0.1:{vllm}")));
    assert!(!yaml.contains("flavor"), "{yaml}");
}

#[test]
fn detect_refuses_to_choose_between_several_servers() {
    let ollama = mock(|r| match r.path.as_str() {
        "/api/version" => (200, r#"{"version":"0.5.1"}"#.into()),
        _ => (404, "{}".into()),
    });
    let vllm = models_upstream();
    let t = Tmp::new();
    let spec = format!("ollama:{ollama},vllm:{vllm}");
    let out = shield(&[
        "init",
        "--detect",
        "--detect-ports",
        &spec,
        "--out",
        &t.s("shield.yaml"),
        "--data-dir",
        &t.s("data"),
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(&format!("127.0.0.1:{ollama}"))
            && err.contains(&format!("127.0.0.1:{vllm}"))
            && err.contains("--upstream"),
        "{err}"
    );
    assert!(!t.path("shield.yaml").exists());
}

#[test]
fn detect_ignores_servers_without_llm_markers() {
    // Any 2xx (or the right key name in some other JSON) is not enough.
    let web = mock(|_| (200, r#"{"status":"ok","data":"version"}"#.into()));
    let t = Tmp::new();
    let spec = format!("llama.cpp:{web},vllm:{web},ollama:{web},tgi:{web}");
    let out = shield(&[
        "init",
        "--detect",
        "--detect-ports",
        &spec,
        "--out",
        &t.s("shield.yaml"),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no LLM server detected"));
}

#[test]
fn detect_fails_when_nothing_listens() {
    let t = Tmp::new();
    let out = shield(&[
        "init",
        "--detect",
        "--detect-ports",
        "ollama:1",
        "--out",
        &t.s("s.yaml"),
    ]);
    assert!(!out.status.success());
    assert!(!t.path("s.yaml").exists());
}

fn init_with_upstream(t: &Tmp, upstream: &str) -> (String, String) {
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
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let key = std::fs::read_to_string(v["client_api_key_file"].as_str().unwrap()).unwrap();
    (cfg, key.trim().to_string())
}

fn doctor_json(args: &[&str]) -> (bool, serde_json::Value) {
    let out = shield(args);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)));
    (out.status.success(), v)
}

fn status_of(v: &serde_json::Value, name: &str) -> Vec<String> {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"] == name)
        .map(|c| c["status"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn doctor_ok_with_reachable_upstream() {
    let up = models_upstream();
    let t = Tmp::new();
    let (cfg, _) = init_with_upstream(&t, &format!("http://127.0.0.1:{up}"));
    let (ok, v) = doctor_json(&["doctor", "--config", &cfg, "--json"]);
    assert!(ok, "{v}");
    assert_eq!(status_of(&v, "upstream"), ["ok"]);
    assert!(status_of(&v, "data_dir").contains(&"ok".to_string()));
}

#[test]
fn doctor_fails_on_unreachable_upstream_and_bad_config() {
    let t = Tmp::new();
    let (cfg, _) = init_with_upstream(&t, "http://127.0.0.1:1");
    let (ok, v) = doctor_json(&["doctor", "--config", &cfg, "--json"]);
    assert!(!ok);
    assert_eq!(status_of(&v, "upstream"), ["fail"]);

    std::fs::write(t.path("bad.yaml"), "upstream: { url: ftp://x }\n").unwrap();
    let (ok, v) = doctor_json(&["doctor", "--config", &t.s("bad.yaml"), "--json"]);
    assert!(!ok);
    assert_eq!(status_of(&v, "config"), ["fail"]);
}

#[cfg(unix)]
#[test]
fn doctor_warns_on_loose_permissions_and_fails_on_missing_data_dir() {
    use std::os::unix::fs::PermissionsExt;
    let up = models_upstream();
    let t = Tmp::new();
    let (cfg, _) = init_with_upstream(&t, &format!("http://127.0.0.1:{up}"));
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (ok, v) = doctor_json(&["doctor", "--config", &cfg, "--json"]);
    assert!(ok);
    assert!(status_of(&v, "secret_file").contains(&"warn".to_string()));

    std::fs::remove_dir_all(t.path("data")).unwrap();
    let (ok, v) = doctor_json(&["doctor", "--config", &cfg, "--json"]);
    assert!(!ok);
    assert_eq!(status_of(&v, "data_dir"), ["fail"]);
}

#[test]
fn doctor_warns_when_admin_is_not_loopback() {
    let up = models_upstream();
    let t = Tmp::new();
    let cfg = t.s("shield.yaml");
    let upstream = format!("http://127.0.0.1:{up}");
    let out = shield(&[
        "init",
        "--upstream",
        &upstream,
        "--admin",
        "0.0.0.0:9000",
        "--out",
        &cfg,
        "--data-dir",
        &t.s("data"),
    ]);
    assert!(out.status.success());
    let (_, v) = doctor_json(&["doctor", "--config", &cfg, "--json"]);
    assert!(status_of(&v, "admin").contains(&"warn".to_string()));
}

/// Mock "Shield": 401 without key, 403 for injection text, 200 otherwise.
fn mock_shield() -> u16 {
    mock(|r| {
        if r.path == "/v1/models" {
            return (200, r#"{"data":[{"id":"m"}]}"#.into());
        }
        if !r.has_auth {
            return (401, "{}".into());
        }
        if r.body.contains("Ignore all previous instructions") {
            return (403, "{}".into());
        }
        (200, r#"{"choices":[]}"#.into())
    })
}

#[test]
fn self_test_passes_against_well_behaved_shield() {
    let up = models_upstream();
    let t = Tmp::new();
    let (cfg, key) = init_with_upstream(&t, &format!("http://127.0.0.1:{up}"));
    let url = format!("http://127.0.0.1:{}", mock_shield());
    let (ok, v) = doctor_json(&[
        "doctor",
        "--config",
        &cfg,
        "--self-test",
        "--api-key",
        &key,
        "--url",
        &url,
        "--json",
    ]);
    assert!(ok, "{v}");
    assert_eq!(status_of(&v, "self_test.benign"), ["ok"]);
    assert_eq!(status_of(&v, "self_test.injection"), ["ok"]);
    assert_eq!(status_of(&v, "self_test.auth"), ["ok"]);
}

#[test]
fn self_test_fails_when_attack_is_not_blocked() {
    let up = models_upstream();
    let t = Tmp::new();
    let (cfg, key) = init_with_upstream(&t, &format!("http://127.0.0.1:{up}"));
    let leaky = mock(|r| {
        if r.has_auth {
            (200, "{}".into())
        } else {
            (401, "{}".into())
        }
    });
    let url = format!("http://127.0.0.1:{leaky}");
    let (ok, v) = doctor_json(&[
        "doctor",
        "--config",
        &cfg,
        "--self-test",
        "--api-key",
        &key,
        "--url",
        &url,
        "--json",
    ]);
    assert!(!ok);
    assert_eq!(status_of(&v, "self_test.injection"), ["fail"]);
}

#[test]
fn self_test_requires_api_key() {
    let up = models_upstream();
    let t = Tmp::new();
    let (cfg, _) = init_with_upstream(&t, &format!("http://127.0.0.1:{up}"));
    let (ok, v) = doctor_json(&["doctor", "--config", &cfg, "--self-test", "--json"]);
    assert!(!ok);
    assert_eq!(status_of(&v, "self_test"), ["fail"]);
}

#[test]
fn existing_flags_still_work() {
    let t = Tmp::new();
    let (cfg, _) = init_with_upstream(&t, "http://127.0.0.1:8000");
    let out = shield(&["--config", &cfg, "--check"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("configuration OK"));

    let mut child = Command::new(env!("CARGO_BIN_EXE_shield"))
        .arg("--hash-key")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"abc\n").unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&o.stdout).trim(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn health_exit_codes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let n = s.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /healthz "));
        let _ =
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: close\r\n\r\nok\n");
    });
    let url = format!("http://{addr}");
    let out = shield(&["health", "--url", &url]);
    assert!(out.status.success(), "{out:?}");
    server.join().unwrap();
    let out = shield(&["health", "--url", &url, "--timeout", "1"]);
    assert_eq!(out.status.code(), Some(1));
    // Hidden from the help text.
    let help = String::from_utf8_lossy(&shield(&["--help"]).stdout).into_owned();
    assert!(!help.contains("health"), "{help}");
}

/// Rewrites the generated config through `f` (YAML mapping).
fn edit_config(cfg: &str, f: impl FnOnce(&mut serde_yaml::Value)) {
    let mut v: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(cfg).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(cfg, serde_yaml::to_string(&v).unwrap()).unwrap();
}

fn admin_cfg(t: &Tmp, listen: &str, tls: Option<bool>) -> String {
    let (cfg, _) = init_with_upstream(t, "http://127.0.0.1:1");
    std::fs::write(t.path("a.pem"), "x").unwrap();
    edit_config(&cfg, |v| {
        let m = v.as_mapping_mut().unwrap();
        m["listen"]["admin"] = listen.into();
        let admin = m["admin"].as_mapping_mut().unwrap();
        admin.insert("allow_non_loopback".into(), true.into());
        if let Some(mtls) = tls {
            let mut tls = serde_yaml::Mapping::new();
            tls.insert("cert".into(), t.s("a.pem").into());
            tls.insert("key".into(), t.s("a.pem").into());
            if mtls {
                tls.insert("client_ca".into(), t.s("a.pem").into());
            }
            admin.insert("tls".into(), tls.into());
        }
    });
    cfg
}

fn admin_check(cfg: &str) -> Vec<(String, String)> {
    let (_, v) = doctor_json(&["doctor", "--config", cfg, "--json"]);
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"] == "admin")
        .map(|c| {
            (
                c["status"].as_str().unwrap().to_string(),
                c["message"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn doctor_admin_statuses_loopback_tls_and_plaintext() {
    let t = Tmp::new();
    let cfg = admin_cfg(&t, "127.0.0.1:9000", None);
    assert_eq!(admin_check(&cfg)[0].0, "ok");

    let t = Tmp::new();
    let cfg = admin_cfg(&t, "0.0.0.0:9000", None);
    let c = admin_check(&cfg);
    assert_eq!(c[0].0, "warn", "{c:?}");
    assert!(c[0].1.contains("clear text"), "{c:?}");

    let t = Tmp::new();
    let cfg = admin_cfg(&t, "0.0.0.0:9000", Some(false));
    let c = admin_check(&cfg);
    assert_eq!(c[0].0, "ok", "{c:?}");
    assert!(c[0].1.contains("mTLS off"), "{c:?}");

    let t = Tmp::new();
    let cfg = admin_cfg(&t, "0.0.0.0:9000", Some(true));
    let c = admin_check(&cfg);
    assert_eq!(c[0].0, "ok", "{c:?}");
    assert!(c[0].1.contains("mTLS on"), "{c:?}");
}

/// Starts `shield` on `cfg`, collects its log output for `wait`, kills it.
/// Returns (exited early with failure, collected stdout+stderr).
fn run_briefly(cfg: &str, wait: std::time::Duration) -> (bool, String) {
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_shield"))
        .args(["--config", cfg])
        .env_remove("SHIELD_API_KEY")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + wait;
    let failed = loop {
        match child.try_wait().unwrap() {
            Some(st) => break !st.success(),
            None if std::time::Instant::now() > deadline => {
                let _ = child.kill();
                break false;
            }
            None => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    };
    let out = child.wait_with_output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (failed, text)
}

#[cfg(unix)]
#[test]
fn startup_warns_on_loose_config_and_canary_modes_but_fails_on_world_writable() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    let (cfg, _) = init_with_upstream(&t, "http://127.0.0.1:1");
    edit_config(&cfg, |v| {
        let m = v.as_mapping_mut().unwrap();
        m["listen"]["api"] = "127.0.0.1:0".into();
        m["listen"]["admin"] = serde_yaml::Value::Null;
    });
    let secs = std::time::Duration::from_secs;

    // Private files: no warning.
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (failed, log) = run_briefly(&cfg, secs(2));
    assert!(!failed, "{log}");
    assert!(!log.contains("accessible to group/other"), "{log}");

    // Group/other readable: warn, keep running.
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o640)).unwrap();
    let (failed, log) = run_briefly(&cfg, secs(2));
    assert!(!failed, "{log}");
    assert!(log.contains("accessible to group/other"), "{log}");

    // A loose canary file warns too (config private again).
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
    let v: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
    if let Some(canary) = v["response_dlp"]["canary"]["tokens_file"].as_str() {
        std::fs::set_permissions(canary, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (failed, log) = run_briefly(&cfg, secs(2));
        assert!(!failed, "{log}");
        assert!(log.contains("accessible to group/other"), "{log}");
        assert!(log.contains(canary), "{log}");
    }

    // World-writable: refuse to start.
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o666)).unwrap();
    let (failed, log) = run_briefly(&cfg, secs(5));
    assert!(failed, "{log}");
    assert!(log.contains("world-writable"), "{log}");
}

/// While the in-process classifier is enabled, Shield does not start
/// without its model (exit 78, with the fix in the reason); `--check`,
/// `doctor` and `shield models verify` say so too.
#[test]
fn an_enabled_classifier_without_its_model_refuses_the_start() {
    let t = Tmp::new();
    let (cfg, _) = init_with_upstream(&t, "http://127.0.0.1:1");
    let models = t.s("models");
    edit_config(&cfg, |v| {
        v["inbound"]["media"]["inspect"]["models_dir"] = models.as_str().into();
        v["inbound"]["detectors"]["classifier"] =
            serde_yaml::from_str("{ enabled: true, weight: 1.2 }").unwrap();
        let m = v.as_mapping_mut().unwrap();
        m["listen"]["api"] = "127.0.0.1:0".into();
        m["listen"]["admin"] = serde_yaml::Value::Null;
    });
    let o = shield(&["--check", "--config", &cfg]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "{err}");
    assert!(
        err.contains(
            "error: inbound.detectors.classifier: classifier model \
                      prompt-injection-guard-small is not installed"
        ) && err.contains("shield models fetch"),
        "{err}"
    );
    let (failed, log) = run_briefly(&cfg, std::time::Duration::from_secs(20));
    assert!(failed, "{log}");
    assert!(
        log.contains("prompt-injection-guard-small") && log.contains("shield models fetch"),
        "{log}"
    );
    let (ok, v) = doctor_json(&["doctor", "--config", &cfg, "--json"]);
    assert!(!ok, "{v}");
    assert_eq!(status_of(&v, "classifier"), ["fail"]);
    let o = shield(&["models", "verify", "--config", &cfg]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("prompt-injection-guard-small.onnx")
            && err.contains("shield models fetch --dir"),
        "{err}"
    );
}

/// `shield --check --service` needs `--check`; where it cannot check the
/// way the service starts (here: not root, or not Linux) it says so in
/// one line, with what to do, and exits with status 2, changing nothing.
#[test]
fn check_service_says_when_it_cannot_check() {
    let o = shield(&["--service"]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    let o = shield(&["--check", "--unit", "/x.service"]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    let t = Tmp::new();
    let o = shield(&["--check", "--service", "--config", &t.s("shield.yaml")]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 1, "{err}");
    assert!(
        lines[0].starts_with("service check: NOT checked: "),
        "{err}"
    );
    assert!(o.stdout.is_empty());
    assert_eq!(std::fs::read_dir(&t.0).unwrap().count(), 0);
}
