//! The second factor (one-time codes), single sign-on and the web console
//! of the admin API of a running `shield`, through the real commands:
//! `shield totp`, `--otp`, `shield reload`, `shield --check`,
//! `/admin/status`, `/console/`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{KeyPair, SigningKey, PKCS_ED25519};
use serde_json::{json, Value};

static N: AtomicU32 = AtomicU32::new(0);

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shield-mfa-test-{}-{}",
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

/// A config from `shield init` (API and admin on loopback, media off).
/// Returns (config path, admin token).
fn config(t: &Tmp, api: u16, admin: u16) -> (String, String) {
    let cfg = t.s("shield.yaml");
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
        "--force",
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let token = std::fs::read_to_string(v["admin"]["token_file"].as_str().unwrap()).unwrap();
    edit(&cfg, |y| {
        let inbound = y
            .as_mapping_mut()
            .unwrap()
            .entry("inbound".into())
            .or_insert_with(|| serde_yaml::Mapping::new().into());
        if inbound.is_null() {
            *inbound = serde_yaml::Mapping::new().into();
        }
        let mut media = serde_yaml::Mapping::new();
        media.insert("max_items".into(), 0.into());
        inbound
            .as_mapping_mut()
            .unwrap()
            .insert("media".into(), media.into());
    });
    (cfg, token.trim().to_string())
}

/// Rewrites the YAML config through `f`.
fn edit(cfg: &str, f: impl FnOnce(&mut serde_yaml::Value)) {
    let mut y: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(cfg).unwrap()).unwrap();
    f(&mut y);
    std::fs::write(cfg, serde_yaml::to_string(&y).unwrap()).unwrap();
}

/// The `admin` mapping of the config.
fn admin_section(y: &mut serde_yaml::Value) -> &mut serde_yaml::Mapping {
    y.as_mapping_mut()
        .unwrap()
        .get_mut("admin")
        .unwrap()
        .as_mapping_mut()
        .unwrap()
}

/// Sets `totp_secret_file` of the first admin token.
fn require_code(cfg: &str, secret_file: &str) {
    let file = secret_file.to_string();
    edit(cfg, move |y| {
        admin_section(y)
            .get_mut("tokens")
            .unwrap()
            .as_sequence_mut()
            .unwrap()[0]
            .as_mapping_mut()
            .unwrap()
            .insert("totp_secret_file".into(), file.into());
    });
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

/// `GET path` on the admin API with a bearer token and extra header
/// lines; returns (status, JSON body or Null).
fn admin_get(admin: u16, token: &str, path: &str, extra: &str) -> (u16, Value) {
    let mut s = TcpStream::connect(("127.0.0.1", admin)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(
        format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n{extra}\
             Connection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let status = out
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = out.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

/// The current code of a secret file, from `shield totp code`.
fn code(secret_file: &str) -> String {
    let o = shield(&["totp", "code", "--secret-file", secret_file]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let c = text(&o.stdout).trim().to_string();
    assert!(
        c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit()),
        "{c:?}"
    );
    c
}

#[test]
fn a_token_with_a_one_time_code_end_to_end() {
    let t = Tmp::new();
    let (api, admin) = (free_port(), free_port());
    let (cfg, token) = config(&t, api, admin);
    let secret = t.s("default.totp");

    // `shield totp new` writes the secret (0600) and prints what the
    // authenticator app needs; it never replaces a file.
    let o = shield(&["totp", "new", "--id", "default", "--out", &secret]);
    let printed = text(&o.stdout);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(printed.contains("otpauth://totp/"), "{printed}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&secret).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let before = std::fs::read(&secret).unwrap();
    let o = shield(&["totp", "new", "--id", "default", "--out", &secret]);
    assert!(!o.status.success(), "an existing file is never replaced");
    assert_eq!(std::fs::read(&secret).unwrap(), before);

    require_code(&cfg, &secret);
    let check = shield(&["--check", "--config", &cfg]);
    assert!(
        check.status.success() && !text(&check.stderr).contains("admin_mfa"),
        "{}",
        text(&check.stderr)
    );
    let p = Proc::start(&cfg);

    // The token alone is not enough: the command says what is missing and
    // shows neither the token nor a code.
    let o = shield(&["blocks", "--config", &cfg]);
    let err = text(&o.stderr);
    assert!(!o.status.success(), "{}", text(&o.stdout));
    assert!(
        err.contains("otp_required") && err.contains("--otp"),
        "{err}"
    );
    assert!(!err.contains(&token), "{err}");
    let (status, body) = admin_get(admin, &token, "/admin/whoami", "");
    assert_eq!((status, &body["error"]), (401, &json!("otp_required")));

    // A wrong code is refused.
    let o = shield(&["blocks", "--config", &cfg, "--otp", "000000"]);
    assert!(!o.status.success());
    assert!(
        text(&o.stderr).contains("otp_invalid"),
        "{}",
        text(&o.stderr)
    );

    // With the code: served, and the session then carries the next
    // commands from this address without one.
    let c = code(&secret);
    let o = shield(&["blocks", "--config", &cfg, "--otp", &c]);
    assert!(
        o.status.success(),
        "{}{}\n{}",
        text(&o.stdout),
        text(&o.stderr),
        p.log()
    );
    let o = shield(&["blocks", "--config", &cfg]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let (status, me) = admin_get(admin, &token, "/admin/whoami", "");
    assert_eq!(status, 200, "{me}");
    assert_eq!(me["mfa"], json!(true), "{me}");
    assert!(me["mfa_session_expires_at"].is_string(), "{me}");
    // The same code a second time is a replay.
    let (status, body) = admin_get(
        admin,
        &token,
        "/admin/whoami",
        &format!("X-Shield-OTP: {c}\r\n"),
    );
    assert_eq!(
        (status, &body["error"]),
        (401, &json!("otp_invalid")),
        "{body}"
    );

    // The refusals are in the audit trail with the token id.
    let (_, log) = admin_get(admin, &token, "/admin/audit/access-log?limit=50", "");
    let rows = log["items"].as_array().unwrap();
    for want in ["denied otp_required", "denied otp_invalid"] {
        assert!(
            rows.iter().any(|r| r["admin_id"] == "default"
                && r["status"] == 401
                && r["query"].as_str().is_some_and(|q| q.starts_with(want))),
            "{want}: {log}"
        );
    }
    // Neither the token nor a code is in the server log.
    assert!(
        !p.log().contains(&token) && !p.log().contains(&c),
        "{}",
        p.log()
    );

    // Rotation: a new secret file and `shield reload` (within the
    // session). The old session ends with the old secret.
    std::fs::remove_file(&secret).unwrap();
    let o = shield(&["totp", "new", "--id", "default", "--out", &secret]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = shield(&["reload", "--config", &cfg]);
    assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));
    let (status, body) = admin_get(admin, &token, "/admin/whoami", "");
    assert_eq!(
        (status, &body["error"]),
        (401, &json!("otp_required")),
        "{body}"
    );
}

/// `shield signout` ends the second-factor session at once (it does not
/// have to run out), and `whoami` tells an administrator when and from
/// where the token was used before.
#[test]
fn signing_out_ends_the_session_and_whoami_shows_the_previous_access() {
    let t = Tmp::new();
    let (api, admin) = (free_port(), free_port());
    let (cfg, token) = config(&t, api, admin);
    let secret = t.s("default.totp");
    let o = shield(&["totp", "new", "--id", "default", "--out", &secret]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    require_code(&cfg, &secret);
    let p = Proc::start(&cfg);

    // Nothing to end before a code was accepted: the API asks for one.
    let o = shield(&["signout", "--config", &cfg]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(
        text(&o.stdout).contains("had already ended"),
        "{}",
        text(&o.stdout)
    );

    let c = code(&secret);
    let o = shield(&["blocks", "--config", &cfg, "--otp", &c]);
    assert!(o.status.success(), "{}\n{}", text(&o.stderr), p.log());
    // First use of the token since the start: no previous access yet was
    // recorded before that command; now there is one, from this machine.
    let (status, me) = admin_get(admin, &token, "/admin/whoami", "");
    assert_eq!(status, 200, "{me}");
    assert_eq!(
        me["previous_access"]["client_ip"],
        json!("127.0.0.1"),
        "{me}"
    );
    assert!(me["previous_access"]["ts"].is_string(), "{me}");

    let o = shield(&["signout", "--config", &cfg]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(
        text(&o.stdout).contains("Second-factor session ended"),
        "{}",
        text(&o.stdout)
    );
    // The session is gone on the server: the token alone is refused again.
    let (status, body) = admin_get(admin, &token, "/admin/whoami", "");
    assert_eq!(
        (status, &body["error"]),
        (401, &json!("otp_required")),
        "{body}"
    );
    let o = shield(&["blocks", "--config", &cfg]);
    assert!(!o.status.success());
    assert!(
        text(&o.stderr).contains("otp_required"),
        "{}",
        text(&o.stderr)
    );
    // Signing out twice is not an error, and JSON output is the API's answer.
    let o = shield(&["signout", "--config", &cfg, "--json"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(
        text(&o.stdout).contains("otp_required"),
        "{}",
        text(&o.stdout)
    );
    // A wrong token is an error, not "ended".
    let o = cmd()
        .env("SHIELD_ADMIN_TOKEN", "not-the-admin-token-0000000000")
        .args(["signout", "--config", &cfg])
        .output()
        .unwrap();
    assert!(!o.status.success(), "{}", text(&o.stdout));
    assert!(!p.log().contains(&token), "{}", p.log());
}

#[test]
fn an_unusable_secret_never_makes_the_token_single_factor() {
    let t = Tmp::new();
    let (api, admin) = (free_port(), free_port());
    let (cfg, token) = config(&t, api, admin);
    // The first token points at a secret file that does not exist; a
    // second token without a second factor is the way to look.
    let other = "second-admin-token-0123456789abcdef";
    let mut hash = cmd()
        .arg("--hash-key")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    hash.stdin
        .take()
        .unwrap()
        .write_all(other.as_bytes())
        .unwrap();
    let hashed = text(&hash.wait_with_output().unwrap().stdout)
        .trim()
        .to_string();
    require_code(&cfg, &t.s("missing.totp"));
    edit(&cfg, |y| {
        let mut entry = serde_yaml::Mapping::new();
        entry.insert("id".into(), "lee.audit".into());
        entry.insert("sha256".into(), hashed.into());
        entry.insert("role".into(), "auditor".into());
        admin_section(y)
            .get_mut("tokens")
            .unwrap()
            .as_sequence_mut()
            .unwrap()
            .push(entry.into());
    });

    // `--check` names the problem and still passes: the proxy starts.
    let check = shield(&["--check", "--config", &cfg]);
    let err = text(&check.stderr);
    assert!(check.status.success(), "{err}");
    assert!(
        err.contains("admin_mfa is degraded") && err.contains("default"),
        "{err}"
    );

    let p = Proc::start(&cfg);
    // The token with the broken second factor is refused, with or
    // without a code; it is never accepted on the token alone.
    for extra in ["", "X-Shield-OTP: 123456\r\n"] {
        let (status, body) = admin_get(admin, &token, "/admin/whoami", extra);
        assert_eq!(
            (status, &body["error"]),
            (401, &json!("otp_unavailable")),
            "{body}\n{}",
            p.log()
        );
    }
    // The other token works and the status says what is wrong.
    let (status, st) = admin_get(admin, other, "/admin/status", "");
    assert_eq!(status, 200, "{st}");
    assert_eq!(st["ok"], json!(false), "{st}");
    let components = st["components"].as_array().unwrap();
    assert!(
        components.iter().any(|c| c["component"] == "admin_mfa"
            && c["reason"].as_str().is_some_and(|r| r.contains("default"))),
        "{st}"
    );
}

/// RFC 4648 base64url without padding.
fn b64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// A JWT signed by the test identity provider's Ed25519 key.
fn jwt(key: &KeyPair, claims: Value) -> String {
    let msg = format!(
        "{}.{}",
        b64url(json!({"alg": "EdDSA", "typ": "JWT"}).to_string().as_bytes()),
        b64url(claims.to_string().as_bytes())
    );
    let sig = key.sign(msg.as_bytes()).unwrap();
    format!("{msg}.{}", b64url(&sig))
}

#[test]
fn single_sign_on_with_identity_provider_tokens() {
    let t = Tmp::new();
    let (api, admin) = (free_port(), free_port());
    let (cfg, static_token) = config(&t, api, admin);
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let pem = t.s("idp.pem");
    std::fs::write(&pem, key.public_key_pem()).unwrap();
    edit(&cfg, |y| {
        let jwt: serde_yaml::Value = serde_yaml::from_str(&format!(
            "issuer: https://sso.corp.local/realms/corp\n\
             audience: [llm-shield-admin]\n\
             public_keys: ['{pem}']\n\
             algorithms: [EdDSA]\n\
             id_claim: preferred_username\n\
             role_claim: realm_access.roles\n\
             roles: {{ admin: [shield-admin], operator: [shield-ops], auditor: [shield-audit] }}\n\
             require_amr: [mfa, otp]\n"
        ))
        .unwrap();
        admin_section(y).insert("jwt".into(), jwt);
    });
    let p = Proc::start(&cfg);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = |user: &str, roles: Value, amr: Value, exp: u64| {
        json!({
            "iss": "https://sso.corp.local/realms/corp",
            "aud": "llm-shield-admin",
            "exp": exp,
            "preferred_username": user,
            "realm_access": { "roles": roles },
            "amr": amr,
        })
    };

    // An operator who signed in with a second factor at the identity
    // provider.
    let ops = jwt(
        &key,
        claims(
            "alice",
            json!(["staff", "shield-ops"]),
            json!(["pwd", "otp"]),
            now + 600,
        ),
    );
    let (status, me) = admin_get(admin, &ops, "/admin/whoami", "");
    assert_eq!(status, 200, "{me}\n{}", p.log());
    assert_eq!(me["id"], json!("sso:alice"), "{me}");
    assert_eq!(me["role"], json!("operator"), "{me}");
    assert_eq!(me["mfa"], json!(true), "{me}");
    // The CLI takes the identity provider's token like any admin token.
    let o = cmd()
        .env("SHIELD_ADMIN_TOKEN", &ops)
        .args(["blocks", "--config", &cfg])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));

    // Refused: no second factor reported, no mapped role, expired, a
    // token signed by someone else. All the same 401.
    let other_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    for (what, token) in [
        (
            "no second factor",
            jwt(
                &key,
                claims("bob", json!(["shield-admin"]), json!(["pwd"]), now + 600),
            ),
        ),
        (
            "no mapped role",
            jwt(
                &key,
                claims("carol", json!(["staff"]), json!(["otp"]), now + 600),
            ),
        ),
        (
            "expired",
            jwt(
                &key,
                claims("dave", json!(["shield-admin"]), json!(["otp"]), now - 3600),
            ),
        ),
        (
            "wrong key",
            jwt(
                &other_key,
                claims("eve", json!(["shield-admin"]), json!(["otp"]), now + 600),
            ),
        ),
    ] {
        let (status, body) = admin_get(admin, &token, "/admin/whoami", "");
        assert_eq!(
            (status, &body["error"]),
            (401, &json!("unauthorized")),
            "{what}: {body}"
        );
    }

    // The configured token keeps working next to single sign-on, and the
    // audit trail names the administrator who came through it.
    let (status, log) = admin_get(admin, &static_token, "/admin/audit/access-log?limit=50", "");
    assert_eq!(status, 200, "{log}");
    assert!(
        log["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["admin_id"] == "sso:alice" && r["endpoint"] == "GET /admin/blocks"),
        "{log}"
    );
    // The role table applies: an operator may not read a raw request.
    let (status, body) = admin_get(admin, &ops, "/admin/events/evt_x/raw", "");
    assert_eq!(
        (status, &body["reason"]),
        (403, &json!("insufficient_role")),
        "{body}"
    );

    // Shutting an administrator out before the token expires: the
    // revocation list, applied by a reload (no restart, the identity
    // provider's keys are not re-read). The token itself still verifies.
    let frank = jwt(
        &key,
        claims("frank", json!(["shield-audit"]), json!(["otp"]), now + 600),
    );
    assert_eq!(admin_get(admin, &frank, "/admin/whoami", "").0, 200);
    edit(&cfg, |y| {
        let jwt = admin_section(y)
            .get_mut("jwt")
            .unwrap()
            .as_mapping_mut()
            .unwrap();
        jwt.insert(
            "revoked".into(),
            serde_yaml::from_str("[alice, 'jti:lost-laptop']").unwrap(),
        );
    });
    let o = cmd()
        .env("SHIELD_ADMIN_TOKEN", &static_token)
        .args(["reload", "--config", &cfg])
        .output()
        .unwrap();
    let out = format!("{}{}", text(&o.stdout), text(&o.stderr));
    assert!(o.status.success(), "{out}\n{}", p.log());
    assert!(out.contains("admin.jwt.revoked"), "{out}");
    assert!(!out.contains("restart"), "{out}");
    let (status, body) = admin_get(admin, &ops, "/admin/whoami", "");
    assert_eq!(
        (status, &body["error"]),
        (401, &json!("unauthorized")),
        "alice is revoked: {body}"
    );
    // The reason is in the server log (as one token: its spaces are
    // replaced), never in the answer; the others are not affected.
    p.wait_log("administrator?is?listed?in?admin.jwt.revoked");
    assert_eq!(admin_get(admin, &frank, "/admin/whoami", "").0, 200);
    // One token by its jti, whoever holds it.
    let mut lost = claims("frank", json!(["shield-audit"]), json!(["otp"]), now + 600);
    lost["jti"] = json!("lost-laptop");
    assert_eq!(
        admin_get(admin, &jwt(&key, lost), "/admin/whoami", "").0,
        401
    );

    // A token age limit, also by reload: tokens say when they were
    // issued, and one issued too long ago is refused whatever its exp.
    edit(&cfg, |y| {
        let jwt = admin_section(y)
            .get_mut("jwt")
            .unwrap()
            .as_mapping_mut()
            .unwrap();
        jwt.insert("max_age_s".into(), 600.into());
    });
    let o = cmd()
        .env("SHIELD_ADMIN_TOKEN", &static_token)
        .args(["reload", "--config", &cfg])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));
    let issued = |ago: u64| {
        let mut c = claims(
            "grace",
            json!(["shield-audit"]),
            json!(["otp"]),
            now + 86_400,
        );
        c["iat"] = json!(now - ago);
        jwt(&key, c)
    };
    assert_eq!(admin_get(admin, &issued(30), "/admin/whoami", "").0, 200);
    assert_eq!(admin_get(admin, &issued(3600), "/admin/whoami", "").0, 401);
    // No iat at all: refused once the limit is set (frank's token has none).
    assert_eq!(admin_get(admin, &frank, "/admin/whoami", "").0, 401);
}

/// One request to the admin listener with the given request line and
/// header lines; returns (status, head, body).
fn raw(admin: u16, request_line: &str, headers: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", admin)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(
        format!("{request_line} HTTP/1.1\r\nHost: 127.0.0.1:{admin}\r\n{headers}Connection: close\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let out = String::from_utf8_lossy(&out).into_owned();
    let status = out
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let (head, body) = out.split_once("\r\n\r\n").unwrap_or((&out, ""));
    (status, head.to_ascii_lowercase(), body.to_string())
}

/// What a browser sends when the operator types the console address.
const NAVIGATE: &str =
    "User-Agent: Mozilla/5.0\r\nSec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\n\
                        Sec-Fetch-Dest: document\r\nAccept: text/html\r\n";

#[test]
fn the_web_console_is_off_by_default_and_same_origin_only_when_on() {
    let t = Tmp::new();
    let (api, admin) = (free_port(), free_port());
    let (cfg, token) = config(&t, api, admin);

    // Off (the default): the page is not served and a browser gets
    // nothing from the admin API, as before.
    {
        let p = Proc::start(&cfg);
        let (status, _, body) = raw(admin, "GET /console/", NAVIGATE);
        assert_eq!(status, 403, "{body}\n{}", p.log());
        assert!(body.contains("browser_request"), "{body}");
    }

    edit(&cfg, |y| {
        let console: serde_yaml::Value =
            serde_yaml::from_str("{ enabled: true, language: ko }").unwrap();
        admin_section(y).insert("console".into(), console);
    });
    let check = shield(&["--check", "--config", &cfg]);
    assert!(
        check.status.success() && !text(&check.stderr).contains("admin_console"),
        "{}",
        text(&check.stderr)
    );
    let p = Proc::start(&cfg);
    p.wait_log("admin web console enabled");

    // The page: served to a typed address, with the headers that pin it
    // down, and nothing from another origin in it.
    let (status, head, body) = raw(admin, "GET /console/", NAVIGATE);
    assert_eq!(status, 200, "{head}\n{}", p.log());
    assert!(head.contains("content-type: text/html"), "{head}");
    for want in [
        "content-security-policy: default-src 'none'",
        "frame-ancestors 'none'",
        "x-frame-options: deny",
        "cache-control: no-store",
        "x-content-type-options: nosniff",
    ] {
        assert!(head.contains(want), "{want}: {head}");
    }
    assert!(
        body.contains("/console/app.js") && !body.contains("http://") && !body.contains("https://"),
        "{body}"
    );
    let (status, _, body) = raw(
        admin,
        "GET /console/config.json",
        "User-Agent: Mozilla/5.0\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\n\
         Sec-Fetch-Dest: empty\r\nX-Shield-Console: 1\r\n",
    );
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["language"], json!("ko"), "{v}");
    assert_eq!(v["version"], json!(env!("CARGO_PKG_VERSION")), "{v}");

    // The page's own API call: same origin, the console header, the
    // console session id (the server's idle clock), the token.
    let same_origin = format!(
        "User-Agent: Mozilla/5.0\r\nOrigin: http://127.0.0.1:{admin}\r\nSec-Fetch-Site: same-origin\r\n\
         Sec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\nX-Shield-Console: 1\r\n\
         X-Shield-Console-Session: 00112233445566778899aabbccddeeff\r\nX-Shield-Console-Idle: 0\r\n\
         Authorization: Bearer {token}\r\n"
    );
    let (status, _, body) = raw(admin, "GET /admin/whoami", &same_origin);
    assert_eq!(status, 200, "{body}\n{}", p.log());
    assert!(body.contains("\"role\":\"admin\""), "{body}");

    // Everything else a browser can send stays refused, with a valid
    // token too: another site, another origin, no console header, a
    // navigation to the API, a link from another site to the page.
    for (what, line, headers) in [
        (
            "cross-site fetch",
            "GET /admin/whoami",
            same_origin.replace("Sec-Fetch-Site: same-origin", "Sec-Fetch-Site: cross-site"),
        ),
        (
            "another origin",
            "GET /admin/whoami",
            same_origin.replace(
                &format!("Origin: http://127.0.0.1:{admin}"),
                "Origin: http://evil.example",
            ),
        ),
        (
            "no console header",
            "GET /admin/whoami",
            same_origin.replace("X-Shield-Console: 1\r\n", ""),
        ),
        (
            "navigation to the API",
            "GET /admin/status",
            format!("{NAVIGATE}Authorization: Bearer {token}\r\n"),
        ),
        (
            "link from another site",
            "GET /console/",
            NAVIGATE.replace("Sec-Fetch-Site: none", "Sec-Fetch-Site: cross-site"),
        ),
    ] {
        let (status, _, body) = raw(admin, line, &headers);
        assert_eq!(status, 403, "{what}: {body}");
    }
    // The command line is unaffected.
    let o = shield(&["blocks", "--config", &cfg]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    // The console's API call is in the audit trail like any other.
    let (_, log) = admin_get(admin, &token, "/admin/audit/access-log?limit=20", "");
    assert!(
        log["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["endpoint"] == "GET /admin/whoami" && r["status"] == 200),
        "{log}"
    );
}

/// A console beyond loopback needs TLS: without it the page is not served
/// (reported), and the admin API and the proxy run.
#[test]
fn the_console_is_not_served_in_clear_text_beyond_loopback() {
    let t = Tmp::new();
    let (api, admin) = (free_port(), free_port());
    let (cfg, _token) = config(&t, api, admin);
    edit(&cfg, |y| {
        let a = admin_section(y);
        a.insert("allow_non_loopback".into(), true.into());
        a.insert(
            "console".into(),
            serde_yaml::from_str("{ enabled: true }").unwrap(),
        );
        y.as_mapping_mut()
            .unwrap()
            .get_mut("listen")
            .unwrap()
            .as_mapping_mut()
            .unwrap()
            .insert("admin".into(), format!("0.0.0.0:{admin}").into());
    });
    let check = shield(&["--check", "--config", &cfg]);
    let err = text(&check.stderr);
    assert!(check.status.success(), "{err}");
    assert!(
        err.contains("error: admin_console will not be started") && err.contains("admin.tls"),
        "{err}"
    );
    let p = Proc::start(&cfg);
    let (status, _, body) = raw(admin, "GET /console/", NAVIGATE);
    assert_eq!(status, 403, "{body}\n{}", p.log());
    assert!(
        !p.log().contains("admin web console enabled"),
        "{}",
        p.log()
    );
}
