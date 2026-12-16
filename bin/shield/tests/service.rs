//! Running under systemd, end to end on the `shield` binary: the service
//! notifications reach `$NOTIFY_SOCKET` (ready, reload, stop, watchdog),
//! nothing is sent without it, and a start refused by the configuration
//! exits with 78 while `--check` keeps its exit statuses.
#![cfg(unix)]

use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// A directory with a short path (`sun_path` is about 100 bytes; macOS'
/// temporary directory is long).
fn tmp() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("shsvc")
        .tempdir_in("/tmp")
        .unwrap()
}

/// A free port, never the same one twice in this test binary: once a
/// listener is closed the kernel can give its port to the next caller,
/// in this test or in one running beside it.
fn free_port() -> u16 {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    loop {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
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

/// A configuration that starts without anything else (no admin API, no
/// media models, history in memory).
fn config(dir: &Path, port: u16, extra: &str) -> PathBuf {
    let path = dir.join("shield.yaml");
    // `extra` may bring its own `inbound:` (with media off).
    let inbound = if extra.contains("inbound:") {
        ""
    } else {
        "inbound: { media: { max_items: 0 } }\n"
    };
    std::fs::write(
        &path,
        format!(
            "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ required: false }}\n\
             listen: {{ api: '127.0.0.1:{port}', shutdown_grace_s: 2 }}\n\
             history: {{ url: 'sqlite::memory:' }}\n{inbound}{extra}"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

/// The socket systemd would listen on.
fn notify_socket(dir: &Path) -> (PathBuf, UnixDatagram) {
    let path = dir.join("n.sock");
    let sock = UnixDatagram::bind(&path).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    (path, sock)
}

fn start(config: &Path, env: &[(&str, &str)]) -> Child {
    let mut c = Command::new(env!("CARGO_BIN_EXE_shield"));
    c.args([
        "--config",
        &config.to_string_lossy(),
        "--log-format",
        "json",
    ])
    .env_remove("NOTIFY_SOCKET")
    .env_remove("WATCHDOG_USEC")
    .env_remove("WATCHDOG_PID")
    .env_remove("SHIELD_ADMIN_TOKEN")
    .env("NO_COLOR", "1")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    for (k, v) in env {
        c.env(k, v);
    }
    c.spawn().unwrap()
}

fn signal(child: &Child, sig: &str) {
    let ok = Command::new("kill")
        .args([&format!("-{sig}"), &child.id().to_string()])
        .status()
        .unwrap()
        .success();
    assert!(ok, "kill -{sig}");
}

fn wait_exit(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let until = Instant::now() + timeout;
    while Instant::now() < until {
        if let Some(s) = child.try_wait().unwrap() {
            return Some(s);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

/// The next notification that is not a watchdog ping.
fn next(sock: &UnixDatagram) -> String {
    let mut buf = [0u8; 4096];
    loop {
        let n = sock.recv(&mut buf).expect("no notification within 30 s");
        let m = String::from_utf8(buf[..n].to_vec()).unwrap();
        if m != "WATCHDOG=1\n" {
            return m;
        }
    }
}

fn output(child: Child) -> String {
    let out = child.wait_with_output().unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// READY=1 once the listener serves, with the status line; RELOADING=1
/// then READY=1 around a reload (applied or rejected); STOPPING=1 at
/// the shutdown.
#[test]
fn ready_reload_and_stop_are_notified() {
    let dir = tmp();
    let port = free_port();
    let cfg = config(dir.path(), port, "");
    let (sock_path, sock) = notify_socket(dir.path());
    let mut child = start(&cfg, &[("NOTIFY_SOCKET", &sock_path.to_string_lossy())]);
    let ready = next(&sock);
    assert!(
        ready.starts_with("READY=1\nSTATUS=listening on 127.0.0.1:"),
        "{ready}"
    );
    assert!(
        ready.contains(&format!("127.0.0.1:{port} (plain HTTP); mode enforce")),
        "{ready}"
    );
    assert!(
        ready.ends_with('\n') && ready.lines().count() == 2,
        "{ready:?}"
    );
    // Ready means serving.
    std::net::TcpStream::connect(("127.0.0.1", port)).expect("ready, but not listening");

    signal(&child, "HUP");
    assert_eq!(
        next(&sock),
        "RELOADING=1\nSTATUS=reloading the configuration\n"
    );
    let after = next(&sock);
    assert!(after.starts_with("READY=1\nSTATUS=listening on"), "{after}");
    assert!(after.contains("; last reload applied"), "{after}");

    // A broken file: rejected, still READY=1 (the old configuration runs).
    std::fs::write(&cfg, "upstream: [").unwrap();
    signal(&child, "HUP");
    assert!(next(&sock).starts_with("RELOADING=1\n"));
    let after = next(&sock);
    assert!(after.starts_with("READY=1\n"), "{after}");
    assert!(
        after.contains("last reload REJECTED, the running configuration stays"),
        "{after}"
    );

    signal(&child, "TERM");
    let stop = next(&sock);
    assert!(
        stop.starts_with("STOPPING=1\nSTATUS=stopping (SIGTERM)"),
        "{stop}"
    );
    let status = wait_exit(&mut child, Duration::from_secs(20)).expect("did not stop");
    assert!(status.success(), "{status:?}: {}", output(child));
}

/// With `$WATCHDOG_USEC`, `WATCHDOG=1` arrives at less than half the
/// interval; a `$WATCHDOG_PID` of another process turns it off.
#[test]
fn the_watchdog_is_fed_when_systemd_asks() {
    let dir = tmp();
    let cfg = config(dir.path(), free_port(), "");
    let (sock_path, sock) = notify_socket(dir.path());
    let mut child = start(
        &cfg,
        &[
            ("NOTIFY_SOCKET", &sock_path.to_string_lossy()),
            ("WATCHDOG_USEC", "800000"),
        ],
    );
    let mut buf = [0u8; 256];
    let t0 = Instant::now();
    let mut pings = Vec::new();
    while pings.len() < 4 && t0.elapsed() < Duration::from_secs(30) {
        let n = sock.recv(&mut buf).unwrap();
        if &buf[..n] == b"WATCHDOG=1\n" {
            pings.push(Instant::now());
        }
    }
    assert_eq!(pings.len(), 4, "too few WATCHDOG=1");
    for w in pings.windows(2) {
        // Every 200 ms (a quarter of 800 ms); never half the interval.
        assert!(
            w[1] - w[0] < Duration::from_millis(400),
            "{:?}",
            w[1] - w[0]
        );
    }
    signal(&child, "TERM");
    assert!(wait_exit(&mut child, Duration::from_secs(20)).is_some());

    // Meant for another process: no ping (a socket of its own).
    let dir = tmp();
    let cfg = config(dir.path(), free_port(), "");
    let (sock_path, sock) = notify_socket(dir.path());
    let mut child = start(
        &cfg,
        &[
            ("NOTIFY_SOCKET", &sock_path.to_string_lossy()),
            ("WATCHDOG_USEC", "400000"),
            ("WATCHDOG_PID", "1"),
        ],
    );
    let n = sock.recv(&mut buf).unwrap();
    assert!(buf[..n].starts_with(b"READY=1\n"), "{:?}", &buf[..n]);
    sock.set_read_timeout(Some(Duration::from_millis(800)))
        .unwrap();
    assert!(
        sock.recv(&mut buf).is_err(),
        "a ping meant for another process"
    );
    signal(&child, "TERM");
    assert!(wait_exit(&mut child, Duration::from_secs(20)).is_some());
}

/// Without `$NOTIFY_SOCKET` (a foreground run, Docker) Shield starts and
/// stops as before; a socket nobody listens on does not stop it either.
#[test]
fn no_systemd_no_notifications_no_failure() {
    let dir = tmp();
    let port = free_port();
    let cfg = config(dir.path(), port, "");
    for env in [
        vec![],
        vec![("NOTIFY_SOCKET", "/nonexistent/notify")],
        vec![("NOTIFY_SOCKET", "garbage")],
    ] {
        let mut child = start(&cfg, &env);
        let until = Instant::now() + Duration::from_secs(30);
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(Instant::now() < until, "{env:?}: not listening");
            assert!(child.try_wait().unwrap().is_none(), "{env:?}: exited");
            std::thread::sleep(Duration::from_millis(50));
        }
        signal(&child, "TERM");
        let status = wait_exit(&mut child, Duration::from_secs(20)).expect("did not stop");
        assert!(status.success(), "{env:?}: {status:?}");
    }
}

/// A configuration that does not load and a fatal pre-flight outcome end
/// the start with exit status 78 (the unit does not restart on it) and
/// say why on systemd's status line; `--check` keeps exit status 1; a
/// failure that can go away (the port is taken) stays 1, so systemd
/// restarts.
#[test]
fn a_refused_configuration_exits_78_and_says_why() {
    let dir = tmp();
    let (sock_path, sock) = notify_socket(dir.path());
    let env = [("NOTIFY_SOCKET", sock_path.to_string_lossy().into_owned())];
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let run = |cfg: &Path| {
        let mut child = start(cfg, &env);
        let status = wait_exit(&mut child, Duration::from_secs(30)).expect("did not exit");
        (status, output(child))
    };
    let check = |cfg: &Path| {
        Command::new(env!("CARGO_BIN_EXE_shield"))
            .args(["--check", "--config", &cfg.to_string_lossy()])
            .env_remove("NOTIFY_SOCKET")
            .output()
            .unwrap()
    };

    // An unknown key: the configuration does not load.
    let cfg = config(dir.path(), free_port(), "listen_typo: 1\n");
    let (status, out) = run(&cfg);
    assert_eq!(status.code(), Some(78), "{out}");
    assert!(out.contains("Error: loading "), "{out}");
    assert!(out.contains("listen_typo"), "{out}");
    let s = next(&sock);
    assert!(
        s.starts_with("STATUS=refusing to start (exit status 78, no automatic restart): loading "),
        "{s}"
    );
    assert!(s.contains("listen_typo") && s.lines().count() == 1, "{s}");
    assert_eq!(check(&cfg).status.code(), Some(1));

    // A fatal pre-flight outcome: the API certificate cannot be read.
    let cfg = config(
        dir.path(),
        free_port(),
        "tls: { cert: /nonexistent/cert.pem, key: /nonexistent/key.pem }\n",
    );
    let (status, out) = run(&cfg);
    assert_eq!(status.code(), Some(78), "{out}");
    assert!(out.contains("refusing to start: tls:"), "{out}");
    let s = next(&sock);
    assert!(s.contains("refusing to start: tls:"), "{s}");
    assert_eq!(check(&cfg).status.code(), Some(1));

    // A detector setting the start refuses (`--check` builds them too).
    let cfg = config(
        dir.path(),
        free_port(),
        "inbound: { media: { max_items: 0 }, detectors: { rules: { evasion_bonus: nope } } }\n",
    );
    let (status, out) = run(&cfg);
    assert_eq!(status.code(), Some(78), "{out}");
    assert_eq!(check(&cfg).status.code(), Some(1));

    // The port is taken: not the configuration's fault, exit 1 (restarted).
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let cfg = config(dir.path(), port, "");
    let (status, out) = run(&cfg);
    assert_eq!(status.code(), Some(1), "{out}");
    assert!(out.contains("binding 127.0.0.1:"), "{out}");
    assert_eq!(check(&cfg).status.code(), Some(0));
}
