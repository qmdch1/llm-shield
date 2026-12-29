//! `shield` with a PostgreSQL history database (`history.url:
//! postgres://...`): `shield --check` and `shield doctor` probe it without
//! writing, the kill switch record is kept in it across a restart, a second
//! instance given the same database runs with its history degraded, and the
//! database password (from `history.password_file`) never appears in any
//! output.
//!
//! Runs when `SHIELD_TEST_POSTGRES_URL` names a PostgreSQL server
//! (`postgres://user:password@host:port/db`, the user may create
//! databases); each test creates a database of its own and drops it. With
//! `SHIELD_TEST_POSTGRES_REQUIRED=1` a missing server fails the tests
//! instead of skipping them.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sqlx::Connection;

static N: AtomicU32 = AtomicU32::new(0);

/// The server of `SHIELD_TEST_POSTGRES_URL`, or `None` (test skipped).
fn server() -> Option<url::Url> {
    match std::env::var("SHIELD_TEST_POSTGRES_URL") {
        Ok(u) if !u.is_empty() => Some(url::Url::parse(&u).expect("SHIELD_TEST_POSTGRES_URL")),
        _ => {
            assert!(
                std::env::var("SHIELD_TEST_POSTGRES_REQUIRED").as_deref() != Ok("1"),
                "SHIELD_TEST_POSTGRES_REQUIRED=1 but SHIELD_TEST_POSTGRES_URL is not set"
            );
            eprintln!("SHIELD_TEST_POSTGRES_URL not set: PostgreSQL test skipped");
            None
        }
    }
}

/// Runs `sql` on the server's own database.
fn admin(server: &url::Url, sql: &str) {
    let server = server.to_string();
    let sql = sql.to_string();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut c = sqlx::PgConnection::connect(&server).await.unwrap();
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                    .execute(&mut c)
                    .await
                    .unwrap();
                c.close().await.unwrap();
            })
    })
    .join()
    .unwrap();
}

/// A database of its own, dropped at the end.
struct Db {
    server: url::Url,
    name: String,
}

impl Db {
    fn new(server: &url::Url) -> Self {
        let name = format!(
            "shield_b_{}_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        );
        admin(server, &format!("CREATE DATABASE {name}"));
        Db {
            server: server.clone(),
            name,
        }
    }

    /// The URL Shield is given: no password (it is in the password file).
    fn url(&self) -> String {
        let mut u = self.server.clone();
        u.set_password(None).unwrap();
        u.set_path(&self.name);
        u.to_string()
    }

    fn password(&self) -> String {
        let p = self
            .server
            .password()
            .expect("a password in SHIELD_TEST_POSTGRES_URL");
        percent_decode(p)
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        admin(
            &self.server,
            &format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name),
        );
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shield-pg-test-{}-{}",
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
        .env_remove("SHIELD_CONFIG")
        .env_remove("PGPASSWORD")
        .env_remove("PGPASSFILE")
        .env_remove("PGSSLMODE")
        .env("NO_COLOR", "1");
    c
}

fn shield(args: &[&str]) -> Output {
    cmd().args(args).output().unwrap()
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn ok(cfg: &str, args: &[&str]) -> String {
    let mut full = args.to_vec();
    full.extend(["--config", cfg]);
    let o = shield(&full);
    assert!(o.status.success(), "shield {args:?} failed:\n{}", out(&o));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn ok_json(cfg: &str, args: &[&str]) -> Value {
    let mut full = args.to_vec();
    full.push("--json");
    let text = ok(cfg, &full);
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

fn free_port() -> u16 {
    static GIVEN: Mutex<Vec<u16>> = Mutex::new(Vec::new());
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

/// Writes `text` to `path` with mode 0600.
fn secret(path: &str, text: &str) {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path).unwrap().write_all(text.as_bytes()).unwrap();
}

/// A config from `shield init` (API and admin on the given loopback
/// ports, media off) with its history in `db`; the database password in
/// a password file, the history key in `key_file`. Returns (config path,
/// client API key).
fn config(t: &Tmp, api: u16, admin: u16, db: &Db, key_file: &str) -> (String, String) {
    let cfg = t.s("shield.yaml");
    let o = shield(&[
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
    assert!(o.status.success(), "{}", out(&o));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let key = std::fs::read_to_string(v["client_api_key_file"].as_str().unwrap()).unwrap();
    let pw_file = t.s("db-password");
    secret(&pw_file, &format!("{}\n", db.password()));
    let mut y: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
    let m = y.as_mapping_mut().unwrap();
    let mut media = serde_yaml::Mapping::new();
    media.insert("max_items".into(), 0.into());
    m.entry("inbound".into())
        .or_insert_with(|| serde_yaml::Mapping::new().into())
        .as_mapping_mut()
        .unwrap()
        .insert("media".into(), media.into());
    let h = m
        .entry("history".into())
        .or_insert_with(|| serde_yaml::Mapping::new().into())
        .as_mapping_mut()
        .unwrap();
    h.insert("driver".into(), "postgres".into());
    h.insert("url".into(), db.url().into());
    h.insert("password_file".into(), pw_file.into());
    h.insert("raw_encryption_key_file".into(), key_file.into());
    std::fs::write(&cfg, serde_yaml::to_string(&y).unwrap()).unwrap();
    (cfg, key.trim().to_string())
}

fn key_file(t: &Tmp) -> String {
    let path = t.s("raw.key");
    let key: [u8; 32] = rand::random();
    secret(
        &path,
        &key.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    );
    path
}

/// A running `shield` with its output collected.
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
        p.wait_for("admin API listening");
        p
    }

    fn wait_for(&self, text: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.log().contains(text) {
            assert!(
                Instant::now() < deadline,
                "no {text:?} in the output:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// POSTs a chat completion; returns (status, body).
fn chat(port: u16, key: &str) -> (u16, String) {
    let body =
        json!({"model": "m", "messages": [{"role": "user", "content": "hello"}]}).to_string();
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        s,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {key}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut text = String::new();
    s.read_to_string(&mut text).unwrap();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, text)
}

/// `shield doctor --json`: (the checks named `name`, the whole output).
fn doctor(cfg: &str, name: &str) -> (Vec<Value>, String) {
    let o = shield(&["doctor", "--json", "--config", cfg]);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", out(&o)));
    let checks = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"] == name)
        .cloned()
        .collect();
    (checks, out(&o))
}

fn events(cfg: &str, kind: &str, n: usize) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let v = ok_json(cfg, &["events", "--since", "1h", "--type", kind]);
        let items = v["items"].as_array().unwrap().clone();
        if items.len() >= n || Instant::now() > deadline {
            return items;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn the_halt_is_kept_in_a_postgres_history_and_a_second_instance_is_refused() {
    let Some(server) = server() else { return };
    let db = Db::new(&server);
    let password = db.password();
    assert!(password.len() >= 8, "use a generated test password");
    let t = Tmp::new();
    let key = key_file(&t);
    let (api, admin) = (free_port(), free_port());
    let (cfg, client_key) = config(&t, api, admin, &db, &key);
    let cfg = cfg.as_str();
    let mut shown = String::new();

    // Before the first start: reachable, no tables yet, nobody owns it.
    let o = shield(&["--check", "--config", cfg]);
    shown.push_str(&out(&o));
    assert!(o.status.success(), "{}", out(&o));
    assert!(!out(&o).contains("history is degraded"), "{}", out(&o));
    let (checks, text) = doctor(cfg, "history");
    shown.push_str(&text);
    assert!(checks.len() >= 3, "{text}");
    for c in &checks {
        assert!(c["status"] == "ok" || c["status"] == "info", "{c}");
    }
    let all = checks
        .iter()
        .map(|c| c["message"].to_string())
        .collect::<String>();
    assert!(all.contains("on this machine"), "{all}");
    assert!(all.contains("no history tables yet"), "{all}");

    let p = Proc::start(cfg);
    let halt = ok(cfg, &["halt", "global", "--note", "incident 7"]);
    assert!(halt.contains("Halted global"), "{halt}");
    let (status, body) = chat(api, &client_key);
    assert_eq!(status, 403, "{body}");
    assert_eq!(events(cfg, "system.halted", 1).len(), 1);

    // Doctor while it runs: the database is in use by this instance.
    let (checks, text) = doctor(cfg, "history");
    shown.push_str(&text);
    let all = checks
        .iter()
        .map(|c| c["message"].to_string())
        .collect::<String>();
    assert!(all.contains("in use by a running Shield"), "{all}");
    assert!(all.contains("schema version"), "{all}");
    assert!(checks.iter().all(|c| c["status"] != "fail"), "{text}");

    // A second instance with the same database: it starts, its history
    // degraded, and the first keeps its history.
    let t2 = Tmp::new();
    let (api2, admin2) = (free_port(), free_port());
    let (cfg2, _) = config(&t2, api2, admin2, &db, &key);
    let o = shield(&["--check", "--config", &cfg2]);
    shown.push_str(&out(&o));
    assert!(o.status.success(), "{}", out(&o));
    let p2 = Proc::start(&cfg2);
    p2.wait_for("in use by another Shield instance");
    shown.push_str(&p2.log());
    drop(p2);
    let o = shield(&["resume", "global", "--note", "check", "--config", cfg]);
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(events(cfg, "system.resumed", 1).len(), 1);
    ok(cfg, &["halt", "global", "--note", "incident 8"]);

    // Kept across a restart.
    shown.push_str(&p.log());
    drop(p);
    let p = Proc::start(cfg);
    let (status, body) = chat(api, &client_key);
    assert_eq!(status, 403, "{body}\n{}", p.log());
    let (halt, text) = doctor(cfg, "halt");
    shown.push_str(&text);
    assert_eq!(halt[0]["status"], "warn", "{text}");
    assert!(
        halt[0]["message"].as_str().unwrap().contains("global"),
        "{text}"
    );
    ok(cfg, &["resume", "global", "--note", "incident 8 closed"]);
    let (status, _) = chat(api, &client_key);
    assert_ne!(status, 403);
    shown.push_str(&p.log());
    drop(p);

    // No history file next to the configuration: the database holds it.
    assert!(!std::path::Path::new(&t.s("data/history.db")).exists());
    assert!(!shown.is_empty());
    assert!(
        !shown.contains(&password),
        "the database password was shown"
    );
}

#[test]
fn a_wrong_database_password_is_reported_without_showing_it() {
    let Some(server) = server() else { return };
    let db = Db::new(&server);
    let t = Tmp::new();
    let key = key_file(&t);
    let (cfg, _) = config(&t, free_port(), free_port(), &db, &key);
    let wrong = format!("wrong-{}", db.name);
    secret(&t.s("db-password"), &wrong);

    let o = shield(&["--check", "--config", &cfg]);
    let text = out(&o);
    assert!(
        o.status.success(),
        "a degraded history does not fail the check: {text}"
    );
    assert!(text.contains("history is degraded"), "{text}");
    assert!(text.contains("password authentication failed"), "{text}");
    let (checks, doc) = doctor(&cfg, "history");
    assert_eq!(checks.len(), 1, "{doc}");
    assert_eq!(checks[0]["status"], "fail", "{doc}");
    for t in [&text, &doc] {
        assert!(!t.contains(&wrong) && !t.contains(&db.password()), "{t}");
    }

    // A password file others can read is refused before any connection.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(t.s("db-password"), std::fs::Permissions::from_mode(0o666))
            .unwrap();
        let o = shield(&["--check", "--config", &cfg]);
        assert!(out(&o).contains("chmod 600"), "{}", out(&o));
    }
}
