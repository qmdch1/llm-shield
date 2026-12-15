//! Secrets from the environment and a `./shield.yaml` picked up from the
//! current directory: the admin commands send `SHIELD_ADMIN_TOKEN` (and
//! `shield doctor` sends `SHIELD_API_KEY` / `${VAR}` values) to an address
//! taken from that file only when nobody else can change it, and such a
//! file names no certificate to trust for `--url`. Mock servers record
//! every request, so "refused" also means "nothing was sent".
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

const ENV_TOKEN: &str = "env-admin-token-0123456789abcdef";
const FILE_TOKEN: &str = "file-admin-token-0123456789abcdef";
const SECRET: &str = "sk-from-the-environment-0123456789";
const API_KEY: &str = "sk-client-api-key-0123456789";

static N: AtomicU32 = AtomicU32::new(0);

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shield-cwd-config-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        chmod(&p, 0o755);
        Tmp(p)
    }
    fn cfg(&self) -> PathBuf {
        self.0.join("shield.yaml")
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        chmod(&self.0, 0o755);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The implicit `./shield.yaml` is only used when there is no
/// `/etc/shield/shield.yaml` and the user is not root.
fn implicit_fallback_applies() -> bool {
    let root = Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0");
    if root || Path::new("/etc/shield/shield.yaml").exists() {
        eprintln!("skipped: /etc/shield/shield.yaml exists or running as root");
        return false;
    }
    true
}

/// A server that answers every request with `body` (JSON) and records each
/// request head and body.
struct Mock {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

/// Reads one request from `s`, records it in `log` and answers `body`.
fn answer<S: Read + Write>(s: S, log: &Mutex<Vec<String>>, body: &str) {
    let mut r = BufReader::new(s);
    let mut head = String::new();
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    let mut b = vec![0u8; len];
    let _ = r.read_exact(&mut b);
    head.push_str(&String::from_utf8_lossy(&b));
    log.lock().unwrap().push(head);
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = r.get_mut().write_all(resp.as_bytes());
    let _ = r.get_mut().flush();
}

impl Mock {
    fn new(body: &'static str) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let log = log.clone();
                std::thread::spawn(move || answer(s, &log, body));
            }
        });
        Mock { port, seen }
    }

    /// The same server over TLS, presenting `cert` with `key` (PEM). A
    /// client that does not accept the certificate sends no request.
    fn tls(body: &'static str, cert: &str, key: &str) -> Self {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let certs = CertificateDer::pem_slice_iter(cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(shield_tls::shared_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let cfg = Arc::new(cfg);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let (log, cfg) = (log.clone(), cfg.clone());
                std::thread::spawn(move || {
                    let conn = rustls::ServerConnection::new(cfg).unwrap();
                    answer(rustls::StreamOwned::new(conn, s), &log, body);
                });
            }
        });
        Mock { port, seen }
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    /// Requests that carried `secret` (in a header or the body).
    fn carrying(&self, secret: &str) -> usize {
        self.requests()
            .iter()
            .filter(|r| r.contains(secret))
            .count()
    }
}

/// `shield <args>` run in `dir` with only the given variables of ours set.
fn shield_in(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_shield"));
    c.current_dir(dir)
        .env_remove("SHIELD_API_KEY")
        .env_remove("SHIELD_ADMIN_TOKEN")
        .env_remove("SHIELD_CONFIG")
        .env("NO_COLOR", "1");
    for (k, v) in env {
        c.env(k, v);
    }
    c.args(args).output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// A config whose admin listener is the mock on `admin`.
fn write_admin_config(t: &Tmp, admin: u16, mode: u32) {
    std::fs::write(
        t.cfg(),
        format!(
            "upstream: {{ url: 'http://127.0.0.1:1' }}\n\
             auth: {{ required: false }}\n\
             history: {{ url: 'sqlite::memory:' }}\n\
             inbound: {{ media: {{ max_items: 0 }} }}\n\
             listen: {{ admin: '127.0.0.1:{admin}' }}\n"
        ),
    )
    .unwrap();
    chmod(&t.cfg(), mode);
}

const BLOCKS: &str = r#"{"items":[]}"#;

#[test]
fn env_token_is_not_sent_to_a_cwd_config_others_can_change() {
    if !implicit_fallback_applies() {
        return;
    }
    // (file mode, directory mode, expected reason)
    let cases: [(u32, u32, &str); 6] = [
        (
            0o664,
            0o755,
            "it is writable by its group or by others (mode 0664)",
        ),
        (
            0o620,
            0o755,
            "it is writable by its group or by others (mode 0620)",
        ),
        (
            0o666,
            0o755,
            "it is writable by its group or by others (mode 0666)",
        ),
        (
            0o602,
            0o700,
            "it is writable by its group or by others (mode 0602)",
        ),
        (0o644, 0o777, "is writable by all users (mode 0777)"),
        (0o600, 0o1777, "is writable by all users (mode 1777)"),
    ];
    for (file, dir, why) in cases {
        let mock = Mock::new(BLOCKS);
        let t = Tmp::new();
        write_admin_config(&t, mock.port, file);
        chmod(&t.0, dir);
        for args in [
            &["blocks", "--json"][..],
            &["reload"],
            &["unblock", "ip:192.0.2.7", "--note", "x"],
        ] {
            let o = shield_in(&t.0, args, &[("SHIELD_ADMIN_TOKEN", ENV_TOKEN)]);
            let all = text(&o);
            assert_eq!(o.status.code(), Some(1), "{file:o} {dir:o} {args:?}: {all}");
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(
                err.contains(
                    "refusing to send SHIELD_ADMIN_TOKEN: the admin address would come from \
                     ./shield.yaml, which was picked up from the current directory (no --config, \
                     no SHIELD_CONFIG, no /etc/shield/shield.yaml), and "
                ),
                "{all}"
            );
            assert!(err.contains(why), "{why}: {all}");
            assert!(
                err.contains("(--config ./shield.yaml), or give the admin address with --url"),
                "{all}"
            );
            assert!(!err.contains(ENV_TOKEN), "{all}");
        }
        assert!(
            mock.requests().is_empty(),
            "{file:o} {dir:o}: something was sent: {:?}",
            mock.requests()
        );
    }
}

#[test]
fn env_token_is_sent_for_an_own_cwd_config() {
    if !implicit_fallback_applies() {
        return;
    }
    for (file, dir) in [
        (0o600, 0o755),
        (0o644, 0o755),
        (0o400, 0o700),
        (0o644, 0o775),
    ] {
        let mock = Mock::new(BLOCKS);
        let t = Tmp::new();
        write_admin_config(&t, mock.port, file);
        chmod(&t.0, dir);
        let o = shield_in(
            &t.0,
            &["blocks", "--json"],
            &[("SHIELD_ADMIN_TOKEN", ENV_TOKEN)],
        );
        assert!(o.status.success(), "{file:o} {dir:o}: {}", text(&o));
        assert_eq!(
            mock.carrying(&format!("Bearer {ENV_TOKEN}")),
            1,
            "{:?}",
            mock.requests()
        );
    }
}

#[test]
fn explicit_config_url_and_token_file_are_unchanged() {
    if !implicit_fallback_applies() {
        return;
    }
    let mock = Mock::new(BLOCKS);
    let t = Tmp::new();
    write_admin_config(&t, mock.port, 0o664);
    let env = [("SHIELD_ADMIN_TOKEN", ENV_TOKEN)];
    // The same group-writable file, named explicitly.
    let o = shield_in(
        &t.0,
        &["blocks", "--json", "--config", "./shield.yaml"],
        &env,
    );
    assert!(o.status.success(), "{}", text(&o));
    let o = shield_in(&t.0, &["--config", "shield.yaml", "blocks", "--json"], &env);
    assert!(o.status.success(), "{}", text(&o));
    let o = shield_in(
        &t.0,
        &["blocks", "--json"],
        &[
            ("SHIELD_ADMIN_TOKEN", ENV_TOKEN),
            ("SHIELD_CONFIG", "shield.yaml"),
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    // The admin address given with --url.
    let url = format!("http://127.0.0.1:{}", mock.port);
    let o = shield_in(&t.0, &["blocks", "--json", "--url", &url], &env);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        mock.carrying(&format!("Bearer {ENV_TOKEN}")),
        4,
        "{:?}",
        mock.requests()
    );
    // No env token: the token file next to that config is its owner's own.
    std::fs::create_dir_all(t.0.join("secrets")).unwrap();
    std::fs::write(t.0.join("secrets/admin-token"), format!("{FILE_TOKEN}\n")).unwrap();
    let o = shield_in(&t.0, &["blocks", "--json"], &[]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        mock.carrying(&format!("Bearer {FILE_TOKEN}")),
        1,
        "{:?}",
        mock.requests()
    );
}

/// A self-signed certificate for `127.0.0.1` and its key (PEM).
fn self_signed() -> (String, String) {
    use rcgen::{CertificateParams, DnType, KeyPair, SanType};
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "127.0.0.1");
    p.subject_alt_names = vec![SanType::IpAddress([127, 0, 0, 1].into())];
    let cert = p.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

/// `--url https://..` with the implicit `./shield.yaml`: the certificate
/// its `admin.tls` names is the pin only when nobody else can change the
/// file. Otherwise the certificate of the URL must chain to `--ca` or to
/// the system's certificate store, and the token (from the environment or
/// from `secrets/admin-token`) is not sent to a listener that merely
/// presents the certificate the file names.
#[test]
fn url_certificate_is_not_pinned_from_a_cwd_config_others_can_change() {
    if !implicit_fallback_applies() {
        return;
    }
    let (cert, key) = self_signed();
    let write = |t: &Tmp, mode: u32| {
        std::fs::write(t.0.join("admin.pem"), &cert).unwrap();
        std::fs::write(
            t.cfg(),
            format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\n\
                 auth: {{ required: false }}\n\
                 history: {{ url: 'sqlite::memory:' }}\n\
                 inbound: {{ media: {{ max_items: 0 }} }}\n\
                 listen: {{ admin: '127.0.0.1:1' }}\n\
                 admin: {{ tls: {{ cert: '{0}/admin.pem', key: '{0}/admin.key' }} }}\n",
                t.0.display()
            ),
        )
        .unwrap();
        chmod(&t.cfg(), mode);
    };
    // (file mode, directory mode, the reason given)
    let cases: [(u32, u32, &str); 3] = [
        (
            0o664,
            0o755,
            "it is writable by its group or by others (mode 0664)",
        ),
        (
            0o606,
            0o755,
            "it is writable by its group or by others (mode 0606)",
        ),
        (0o600, 0o777, "is writable by all users (mode 0777)"),
    ];
    for (file, dir, why) in cases {
        for from_file in [false, true] {
            let mock = Mock::tls(BLOCKS, &cert, &key);
            let t = Tmp::new();
            write(&t, file);
            let env: &[(&str, &str)] = if from_file {
                std::fs::create_dir_all(t.0.join("secrets")).unwrap();
                std::fs::write(t.0.join("secrets/admin-token"), format!("{FILE_TOKEN}\n")).unwrap();
                &[]
            } else {
                &[("SHIELD_ADMIN_TOKEN", ENV_TOKEN)]
            };
            chmod(&t.0, dir);
            let url = format!("https://127.0.0.1:{}", mock.port);
            let o = shield_in(&t.0, &["blocks", "--json", "--url", &url], env);
            let all = text(&o);
            assert_eq!(o.status.code(), Some(1), "{file:o} {dir:o}: {all}");
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(
                err.contains("is not trusted by this system's certificate store"),
                "{all}"
            );
            assert!(
                err.contains(
                    "The admin.tls.cert named by ./shield.yaml was not used: that file was \
                     picked up from the current directory (no --config, no SHIELD_CONFIG, no \
                     /etc/shield/shield.yaml), and "
                ),
                "{all}"
            );
            assert!(err.contains(why), "{why}: {all}");
            assert!(err.contains("(--config ./shield.yaml)"), "{all}");
            assert!(
                !err.contains(ENV_TOKEN) && !err.contains(FILE_TOKEN),
                "{all}"
            );
            assert!(
                mock.requests().is_empty(),
                "{file:o} {dir:o}: something was sent: {:?}",
                mock.requests()
            );
            // --ca decides instead of the file: the same listener is accepted.
            let ca = t.0.join("admin.pem");
            let o = shield_in(
                &t.0,
                &[
                    "blocks",
                    "--json",
                    "--url",
                    &url,
                    "--ca",
                    ca.to_str().unwrap(),
                ],
                env,
            );
            assert!(o.status.success(), "{file:o} {dir:o}: {}", text(&o));
            assert_eq!(mock.requests().len(), 1, "{:?}", mock.requests());
        }
    }

    // A file nobody else can change, and one named explicitly: its
    // certificate is the pin, as before.
    let mock = Mock::tls(BLOCKS, &cert, &key);
    let url = format!("https://127.0.0.1:{}", mock.port);
    let env = [("SHIELD_ADMIN_TOKEN", ENV_TOKEN)];
    let t = Tmp::new();
    write(&t, 0o600);
    let o = shield_in(&t.0, &["blocks", "--json", "--url", &url], &env);
    assert!(o.status.success(), "{}", text(&o));
    let t = Tmp::new();
    write(&t, 0o664);
    let o = shield_in(
        &t.0,
        &[
            "blocks",
            "--json",
            "--url",
            &url,
            "--config",
            "./shield.yaml",
        ],
        &env,
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        mock.carrying(&format!("Bearer {ENV_TOKEN}")),
        2,
        "{:?}",
        mock.requests()
    );
}

/// `shield doctor` with the implicit `./shield.yaml`: its upstream probe
/// carries `upstream.api_key` (here `${DOCTOR_TEST_SECRET}`) and
/// `--self-test` carries `SHIELD_API_KEY`, both to addresses from that
/// file.
#[test]
fn doctor_sends_no_env_secret_for_a_cwd_config_others_can_change() {
    if !implicit_fallback_applies() {
        return;
    }
    let upstream = Mock::new(r#"{"data":[{"id":"m"}]}"#);
    let api = Mock::new(r#"{"data":[{"id":"m"}]}"#);
    let write = |t: &Tmp, mode: u32| {
        std::fs::write(
            t.cfg(),
            format!(
                "upstream: {{ url: 'http://127.0.0.1:{}', api_key: '${{DOCTOR_TEST_SECRET}}' }}\n\
                 auth: {{ required: false }}\n\
                 history: {{ url: 'sqlite::memory:' }}\n\
                 inbound: {{ media: {{ max_items: 0 }} }}\n\
                 listen: {{ api: '127.0.0.1:{}' }}\n",
                upstream.port, api.port
            ),
        )
        .unwrap();
        chmod(&t.cfg(), mode);
    };
    let env = [("DOCTOR_TEST_SECRET", SECRET), ("SHIELD_API_KEY", API_KEY)];
    let checks = |o: &Output| -> Vec<serde_json::Value> {
        let v: serde_json::Value =
            serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(o)));
        v["checks"].as_array().unwrap().clone()
    };
    let find = |cs: &[serde_json::Value], name: &str| -> serde_json::Value {
        cs.iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("no {name} check: {cs:?}"))
            .clone()
    };

    let t = Tmp::new();
    write(&t, 0o664);
    let o = shield_in(
        &t.0,
        &["doctor", "--json", "--self-test", "--model", "m"],
        &env,
    );
    assert!(upstream.requests().is_empty(), "{:?}", upstream.requests());
    assert!(api.requests().is_empty(), "{:?}", api.requests());
    let cs = checks(&o);
    let up = find(&cs, "upstream");
    assert_eq!(up["status"], "fail", "{up}");
    let msg = up["message"].as_str().unwrap();
    assert!(
        msg.starts_with(
            "not probed: ./shield.yaml was picked up from the current directory (no --config, \
             no SHIELD_CONFIG, no /etc/shield/shield.yaml) and it is writable by its group or \
             by others (mode 0664)"
        ),
        "{msg}"
    );
    assert!(
        msg.contains("shield doctor --config ./shield.yaml"),
        "{msg}"
    );
    let st = find(&cs, "self_test");
    assert_eq!(st["status"], "fail", "{st}");
    let msg = st["message"].as_str().unwrap();
    assert!(
        msg.starts_with(
            "refusing to send the API key: the Shield address would come from ./shield.yaml"
        ),
        "{msg}"
    );
    assert!(!format!("{cs:?}").contains(SECRET) && !format!("{cs:?}").contains(API_KEY));
    // The self-test without a key sends no secret: it runs.
    let o = shield_in(
        &t.0,
        &["doctor", "--json", "--self-test", "--model", "m"],
        &[("DOCTOR_TEST_SECRET", SECRET)],
    );
    assert_eq!(
        find(&checks(&o), "upstream")["status"],
        "fail",
        "{}",
        text(&o)
    );
    assert!(!api.requests().is_empty(), "{}", text(&o));
    assert_eq!(api.carrying(API_KEY) + upstream.requests().len(), 0);

    // Named explicitly, or the file is the user's own: probed as before.
    let o = shield_in(
        &t.0,
        &["doctor", "--json", "--config", "./shield.yaml"],
        &env,
    );
    assert_eq!(
        find(&checks(&o), "upstream")["status"],
        "ok",
        "{}",
        text(&o)
    );
    assert!(upstream.carrying(&format!("Bearer {SECRET}")) >= 1);
    let t2 = Tmp::new();
    write(&t2, 0o644);
    let before = upstream.carrying(SECRET);
    let o = shield_in(
        &t2.0,
        &["doctor", "--json", "--self-test", "--model", "m"],
        &env,
    );
    let cs = checks(&o);
    assert_eq!(find(&cs, "upstream")["status"], "ok", "{}", text(&o));
    assert!(upstream.carrying(SECRET) > before);
    assert!(
        api.carrying(&format!("Bearer {API_KEY}")) >= 1,
        "{:?}",
        api.requests()
    );
    // --url for the self-test with the untrusted file: the key goes there.
    let other = Mock::new(r#"{"data":[{"id":"m"}]}"#);
    let url = format!("http://127.0.0.1:{}", other.port);
    shield_in(
        &t.0,
        &[
            "doctor",
            "--json",
            "--self-test",
            "--model",
            "m",
            "--url",
            &url,
        ],
        &env,
    );
    assert!(
        other.carrying(&format!("Bearer {API_KEY}")) >= 1,
        "{:?}",
        other.requests()
    );
}
