//! Running under systemd: the service notification protocol, the watchdog
//! and the exit status of a start that cannot succeed without a change.
//!
//! The protocol (`sd_notify(3)`) is one datagram of `KEY=VALUE` lines sent
//! to the socket `$NOTIFY_SOCKET` names: a path, or `@name` in the abstract
//! namespace (Linux). systemd sets the variable for a `Type=notify` unit.
//! Without it (a foreground run, Docker, an older `Type=simple` unit)
//! nothing is sent and nothing fails; a datagram that cannot be sent is
//! logged once and never stops Shield. Shield sends:
//!
//! - `READY=1` with a one-line `STATUS=` (listening addresses, mode,
//!   degraded components) once every listener is bound and the first
//!   configuration is active: `systemctl start` returns then;
//! - `RELOADING=1`, then `READY=1` with the outcome in `STATUS=`, around
//!   every reload (SIGHUP, `systemctl reload`, `shield reload`), applied or
//!   rejected;
//! - `STOPPING=1` when the shutdown starts;
//! - `STATUS=` with the reason when the start is refused ([`EX_CONFIG`]);
//! - `WATCHDOG=1` while the async runtime runs, when systemd asks for it
//!   (`WatchdogSec=` in the unit sets `$WATCHDOG_USEC`): see [`Watchdog`].

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Exit status of a start refused for a reason that does not go away by
/// itself: the configuration does not load, or a fatal pre-flight outcome
/// (`EX_CONFIG` of BSD's sysexits). The shipped unit does not restart on
/// it (`RestartPreventExitStatus=78`); every other failure is restarted.
/// `shield --check` keeps its own exit statuses (0 / 1).
pub const EX_CONFIG: i32 = 78;

/// Longest `STATUS=` text sent (systemd shows it in `systemctl status`).
const MAX_STATUS: usize = 400;

/// A start refused because of the configuration (exit status
/// [`EX_CONFIG`]). It shows as the error it wraps, with the same causes.
#[derive(Debug)]
pub struct Refused(anyhow::Error);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for Refused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.chain().nth(1)
    }
}

/// `why` as an error that refuses the start ([`EX_CONFIG`]).
pub fn refused(why: impl Into<anyhow::Error>) -> anyhow::Error {
    anyhow::Error::new(Refused(why.into()))
}

/// True when `e` (or an error it wraps) refuses the start.
pub fn is_refused(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<Refused>())
}

/// One line of at most [`MAX_STATUS`] bytes: line breaks would end the
/// field (and start another one).
pub fn one_line(text: &str) -> String {
    let mut s: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if s.len() > MAX_STATUS {
        let mut end = MAX_STATUS - 3;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("...");
    }
    s
}

/// The datagram for `fields` (`KEY=VALUE` lines; values made one line).
pub fn message(fields: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (k, v) in fields {
        out.push_str(k);
        out.push('=');
        out.push_str(&one_line(v));
        out.push('\n');
    }
    out
}

/// Where the notifications go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notifier {
    target: Target,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Path(std::path::PathBuf),
    /// The abstract socket name (without the leading `@`).
    Abstract(Vec<u8>),
}

impl Notifier {
    /// From a `$NOTIFY_SOCKET` value: an absolute path or `@name`. Other
    /// forms (systemd's `vsock:`) are not used for services: `None`.
    pub fn parse(value: &std::ffi::OsStr) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let b = value.as_bytes();
            let target = match b.first()? {
                b'/' => Target::Path(std::path::PathBuf::from(value)),
                b'@' if b.len() > 1 => Target::Abstract(b[1..].to_vec()),
                _ => return None,
            };
            Some(Self { target })
        }
        #[cfg(not(unix))]
        {
            let _ = value;
            None
        }
    }

    /// Sends one datagram.
    pub fn send(&self, msg: &str) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            let sock = std::os::unix::net::UnixDatagram::unbound()?;
            let n = match &self.target {
                Target::Path(p) => sock.send_to(msg.as_bytes(), p)?,
                #[cfg(target_os = "linux")]
                Target::Abstract(name) => {
                    use std::os::linux::net::SocketAddrExt as _;
                    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
                    sock.send_to_addr(msg.as_bytes(), &addr)?
                }
                #[cfg(not(target_os = "linux"))]
                Target::Abstract(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "abstract sockets exist on Linux only",
                    ))
                }
            };
            if n != msg.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "the notification was cut short",
                ));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = msg;
            Ok(())
        }
    }
}

/// The notifier of this process (`$NOTIFY_SOCKET`, read once).
pub fn notifier() -> Option<&'static Notifier> {
    static N: OnceLock<Option<Notifier>> = OnceLock::new();
    N.get_or_init(|| {
        std::env::var_os("NOTIFY_SOCKET")
            .as_deref()
            .and_then(Notifier::parse)
    })
    .as_ref()
}

/// Sends `fields` to systemd, when it listens; a failure is logged once.
pub fn notify(fields: &[(&str, &str)]) {
    let Some(n) = notifier() else { return };
    if let Err(e) = n.send(&message(fields)) {
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                error = %e,
                "cannot send a service notification to systemd ($NOTIFY_SOCKET); readiness, \
                 reloads and the watchdog are not reported"
            );
        }
    }
}

/// The status line of the running service (without the reload outcome).
fn base_status() -> &'static Mutex<String> {
    static S: OnceLock<Mutex<String>> = OnceLock::new();
    S.get_or_init(Mutex::default)
}

/// Startup is through: every listener is bound, the configuration is
/// active. `status` is one line (listening addresses, mode, degraded
/// components).
pub fn ready(status: &str) {
    *base_status().lock().unwrap_or_else(|e| e.into_inner()) = status.to_string();
    notify(&[("READY", "1"), ("STATUS", status)]);
}

/// A reload starts.
pub fn reloading() {
    notify(&[
        ("RELOADING", "1"),
        ("STATUS", "reloading the configuration"),
    ]);
}

/// A reload ended; `outcome` is one line ("applied ...", "rejected ...").
pub fn reloaded(outcome: &str) {
    let base = base_status()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let status = if base.is_empty() {
        format!("last reload {outcome}")
    } else {
        format!("{base}; last reload {outcome}")
    };
    notify(&[("READY", "1"), ("STATUS", &status)]);
}

/// The shutdown starts.
pub fn stopping(status: &str) {
    notify(&[("STOPPING", "1"), ("STATUS", status)]);
}

/// A status line without a state change (e.g. why the start is refused).
pub fn status(status: &str) {
    notify(&[("STATUS", status)]);
}

// ------------------------------------------------------------- watchdog

/// The watchdog interval systemd asks for: `$WATCHDOG_USEC`, when
/// `$WATCHDOG_PID` is unset or this process' id.
pub fn watchdog_interval() -> Option<Duration> {
    watchdog_interval_from(
        std::env::var("WATCHDOG_USEC").ok().as_deref(),
        std::env::var("WATCHDOG_PID").ok().as_deref(),
        std::process::id(),
    )
}

/// [`watchdog_interval`] of the given values.
pub fn watchdog_interval_from(usec: Option<&str>, pid: Option<&str>, me: u32) -> Option<Duration> {
    if let Some(pid) = pid {
        if pid.trim().parse::<u32>().ok()? != me {
            return None;
        }
    }
    let usec: u64 = usec?.trim().parse().ok()?;
    (usec > 0).then(|| Duration::from_micros(usec))
}

/// The time the async runtime last ran the heartbeat task.
#[derive(Debug)]
pub struct Heartbeat {
    origin: Instant,
    /// Milliseconds since `origin`.
    last: AtomicU64,
}

impl Heartbeat {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    pub fn beat(&self) {
        let ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(ms, Ordering::Relaxed);
    }

    /// Time since the last beat.
    pub fn age(&self) -> Duration {
        let last = Duration::from_millis(self.last.load(Ordering::Relaxed));
        self.origin.elapsed().saturating_sub(last)
    }
}

impl Default for Heartbeat {
    fn default() -> Self {
        Self::new()
    }
}

/// systemd's watchdog (`WatchdogSec=`), fed only while the async runtime
/// schedules work.
///
/// A task on the runtime updates a [`Heartbeat`] often; a thread outside
/// the runtime sends `WATCHDOG=1` every quarter of the interval, but only
/// while the last beat is at most half the interval old. When the runtime
/// stops running tasks (every worker stuck, a deadlock), the beats and
/// then the pings stop, and systemd restarts Shield (`Restart=on-failure`
/// covers a watchdog timeout). Nothing here waits for a client connection
/// slot, the upstream or the history store: an overloaded Shield whose
/// runtime still runs is alive.
pub struct Watchdog {
    stop: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Watchdog {
    /// Starts the heartbeat task on the current runtime and the relay
    /// thread, when systemd asks for a watchdog and listens.
    pub fn start() -> Option<Self> {
        let interval = watchdog_interval()?;
        let notifier = notifier()?.clone();
        let w = Self::start_with(interval, move |m| notifier.send(m));
        tracing::info!(
            interval_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
            "systemd watchdog enabled (WatchdogSec=): Shield reports while its runtime runs"
        );
        Some(w)
    }

    /// [`Watchdog::start`] with `interval` and a sender (tests).
    pub fn start_with(
        interval: Duration,
        send: impl Fn(&str) -> std::io::Result<()> + Send + 'static,
    ) -> Self {
        let beats = Arc::new(Heartbeat::new());
        let stop = Arc::new(AtomicBool::new(false));
        let every = (interval / 8).clamp(Duration::from_millis(5), Duration::from_secs(1));
        let task = {
            let beats = beats.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(every);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    beats.beat();
                }
            })
        };
        let relay_stop = stop.clone();
        let spawned = std::thread::Builder::new()
            .name("shield-watchdog".into())
            .spawn(move || relay(&beats, interval, &relay_stop, send));
        if let Err(e) = spawned {
            tracing::error!(
                error = %e,
                "cannot start the watchdog thread: systemd will restart Shield when the watchdog \
                 interval passes"
            );
        }
        Self { stop, task }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.task.abort();
    }
}

/// The relay thread: a ping every quarter of `interval` while the beats
/// are fresh (at most half the interval old).
fn relay(
    beats: &Heartbeat,
    interval: Duration,
    stop: &AtomicBool,
    send: impl Fn(&str) -> std::io::Result<()>,
) {
    let period = interval / 4;
    let max_age = interval / 2;
    let ping = message(&[("WATCHDOG", "1")]);
    let mut stalled = false;
    let mut send_failed = false;
    while !stop.load(Ordering::Relaxed) {
        let age = beats.age();
        if age <= max_age {
            if stalled {
                stalled = false;
                tracing::warn!("the async runtime runs again; the systemd watchdog is fed again");
            }
            match send(&ping) {
                Ok(()) => send_failed = false,
                Err(e) if !send_failed => {
                    send_failed = true;
                    tracing::error!(error = %e, "cannot send WATCHDOG=1 to systemd");
                }
                Err(_) => {}
            }
        } else if !stalled {
            stalled = true;
            tracing::error!(
                stalled_ms = u64::try_from(age.as_millis()).unwrap_or(u64::MAX),
                "the async runtime has not run its heartbeat task for half the watchdog \
                 interval: the systemd watchdog is no longer fed and systemd restarts Shield \
                 unless it recovers"
            );
        }
        std::thread::sleep(period);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    /// A socket the test listens on, at a short path (`sun_path` is about
    /// 100 bytes; macOS' temporary directory is long).
    fn listener() -> (tempfile::TempDir, std::path::PathBuf, UnixDatagram) {
        let dir = tempfile::Builder::new()
            .prefix("sdn")
            .tempdir_in("/tmp")
            .unwrap();
        let path = dir.path().join("n.sock");
        let sock = UnixDatagram::bind(&path).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (dir, path, sock)
    }

    fn recv(sock: &UnixDatagram) -> String {
        let mut buf = [0u8; 4096];
        let n = sock.recv(&mut buf).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    #[test]
    fn messages_are_key_value_lines_and_status_is_one_line() {
        assert_eq!(
            message(&[("READY", "1"), ("STATUS", "listening on 0.0.0.0:8443")]),
            "READY=1\nSTATUS=listening on 0.0.0.0:8443\n"
        );
        // A line break in a value would start another field.
        assert_eq!(
            message(&[("STATUS", "bad\nREADY=1\rx")]),
            "STATUS=bad READY=1 x\n"
        );
        let long = "가".repeat(400);
        let s = one_line(&long);
        assert!(s.len() <= MAX_STATUS, "{}", s.len());
        assert!(s.ends_with("..."));
    }

    #[test]
    fn notify_socket_values() {
        let p = |s: &str| Notifier::parse(std::ffi::OsStr::new(s));
        assert_eq!(
            p("/run/systemd/notify"),
            Some(Notifier {
                target: Target::Path("/run/systemd/notify".into())
            })
        );
        assert_eq!(
            p("@/org/freedesktop/systemd1/notify/123"),
            Some(Notifier {
                target: Target::Abstract(b"/org/freedesktop/systemd1/notify/123".to_vec())
            })
        );
        for bad in ["", "@", "relative/socket", "vsock:2:1234"] {
            assert_eq!(p(bad), None, "{bad}");
        }
    }

    /// The datagrams arrive at a socket the test created, one per
    /// notification, in the documented order.
    #[test]
    fn notifications_reach_a_path_socket() {
        let (_dir, path, sock) = listener();
        let n = Notifier::parse(path.as_os_str()).unwrap();
        n.send(&message(&[
            ("READY", "1"),
            ("STATUS", "listening on 127.0.0.1:8443 (TLS); mode enforce"),
        ]))
        .unwrap();
        n.send(&message(&[("RELOADING", "1")])).unwrap();
        n.send(&message(&[("STOPPING", "1")])).unwrap();
        assert_eq!(
            recv(&sock),
            "READY=1\nSTATUS=listening on 127.0.0.1:8443 (TLS); mode enforce\n"
        );
        assert_eq!(recv(&sock), "RELOADING=1\n");
        assert_eq!(recv(&sock), "STOPPING=1\n");
        // Nobody listening: an error for the caller, never a panic.
        drop(sock);
        assert!(n.send("READY=1\n").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn notifications_reach_an_abstract_socket() {
        use std::os::linux::net::SocketAddrExt as _;
        let name = format!("shield-test-{}", std::process::id());
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let sock = UnixDatagram::bind_addr(&addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let n = Notifier::parse(std::ffi::OsStr::new(&format!("@{name}"))).unwrap();
        n.send("WATCHDOG=1\n").unwrap();
        assert_eq!(recv(&sock), "WATCHDOG=1\n");
    }

    #[test]
    fn watchdog_interval_comes_from_systemd_for_this_process_only() {
        let me = 4242;
        assert_eq!(
            watchdog_interval_from(Some("30000000"), None, me),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            watchdog_interval_from(Some("30000000"), Some("4242"), me),
            Some(Duration::from_secs(30))
        );
        // Meant for another process (inherited by a child), absent, zero
        // or garbage: no watchdog.
        assert_eq!(
            watchdog_interval_from(Some("30000000"), Some("1"), me),
            None
        );
        assert_eq!(watchdog_interval_from(None, None, me), None);
        assert_eq!(watchdog_interval_from(Some("0"), None, me), None);
        assert_eq!(watchdog_interval_from(Some("x"), None, me), None);
        assert_eq!(watchdog_interval_from(Some("1000"), Some("x"), me), None);
    }

    /// `WATCHDOG=1` is sent while the runtime runs the heartbeat task, at
    /// less than half the interval; when the runtime stops running tasks,
    /// the pings stop.
    #[test]
    fn the_watchdog_is_fed_only_while_the_runtime_runs() {
        let (_dir, path, sock) = listener();
        let n = Notifier::parse(path.as_os_str()).unwrap();
        let interval = Duration::from_millis(800);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let wd = rt.block_on(async {
            let wd = Watchdog::start_with(interval, move |m| n.send(m));
            // The runtime runs: the beats are fresh.
            tokio::time::sleep(Duration::from_millis(900)).await;
            wd
        });
        let mut pings = 0;
        sock.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 64];
        while let Ok(k) = sock.recv(&mut buf) {
            assert_eq!(&buf[..k], b"WATCHDOG=1\n");
            pings += 1;
        }
        // One every 200 ms: about four in 900 ms.
        assert!(pings >= 2, "{pings} pings");
        // The runtime does not run (nothing drives it): after half the
        // interval the pings stop.
        std::thread::sleep(interval);
        while sock.recv(&mut buf).is_ok() {}
        std::thread::sleep(interval * 2);
        assert!(
            sock.recv(&mut buf).is_err(),
            "pinged while the runtime was stopped"
        );
        // It runs again: the pings resume.
        rt.block_on(async { tokio::time::sleep(Duration::from_millis(600)).await });
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            sock.recv(&mut buf).is_ok(),
            "no ping after the runtime ran again"
        );
        drop(wd);
    }

    #[test]
    fn refusals_are_found_through_context() {
        use anyhow::Context as _;
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "no such file");
        let e: anyhow::Result<()> = Err(refused(io));
        let e = e.context("loading /etc/shield/shield.yaml").unwrap_err();
        assert!(is_refused(&e));
        // Shown like the error it wraps.
        assert_eq!(
            format!("{e:#}"),
            "loading /etc/shield/shield.yaml: no such file"
        );
        assert!(!is_refused(&anyhow::anyhow!(
            "binding 0.0.0.0:8443: in use"
        )));
    }
}
