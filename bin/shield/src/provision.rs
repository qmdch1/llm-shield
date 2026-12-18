//! `shield setup`: from "package installed" to "service running and
//! verified" in one command (Linux, as root, with systemd).
//!
//! The steps, each reported as one line on stderr (`[ok]`, `[skip]` or
//! `[FAIL]`):
//!
//! 1. `preflight` (changes nothing): the binary is the one the unit starts
//!    and not under a directory the unit hides; with `--tls-cert` /
//!    `--tls-key` the files parse and belong together; the listen
//!    addresses are free or held by the running Shield.
//! 2. `account`, `unit`: the service account (created like the packages'
//!    pre-install script does) and the unit (the packaged one, or the
//!    shipped unit installed like `shield init --systemd` does).
//! 3. `config`: generated with `shield init`'s code when missing; an
//!    existing file is kept byte for byte and the flags it makes moot are
//!    listed.
//! 4. `models`: installed from `--models DIR` (`shield models fetch
//!    --from`), or reported.
//! 5. `ownership`: the configuration and data directories and everything
//!    in them belong to the service account, directories 0700, files 0600.
//!    Nothing is followed through a link; links, hard-linked files and
//!    special files are left as they are and listed; a linked
//!    configuration file, `secrets/` or data directory is refused. Files
//!    named by the configuration elsewhere must be readable by the
//!    service account.
//! 6. `check`: `shield --check` run as the service account (what a start
//!    does).
//! 7. `service`: daemon-reload, enable, start when not running (a running
//!    service is not restarted). `--no-start` stops before this step.
//! 8. `ready`, `self-test` (and `compliance` with `--profile enterprise`):
//!    the health endpoint within about 60 s, then the end-to-end self-test.
//! 9. A summary: endpoint, files, logs and what is left for the operator.
//!
//! A failed step stops the sequence (exit status 1) with the error and the
//! fix; what earlier steps did stays (each step is idempotent) and running
//! `shield setup` again continues. Secret values are never printed.
//!
//! Everything that needs root or systemd goes through [`Host`], so the
//! tests run the sequence unprivileged and check the exact commands.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::json;

use crate::init::Profile;

/// The account the shipped unit runs Shield as.
pub const SERVICE_ACCOUNT: &str = "shield";
/// The systemd unit name.
const UNIT: &str = "shield";
/// Health checks after a start (one per second).
const READY_TRIES: u32 = 60;

pub const USAGE: &str =
    "shield setup [--profile default|enterprise] [--upstream URL | --detect]\n       \
[--tls-cert FILE --tls-key FILE] [--listen ADDR] [--admin ADDR] [--models DIR]\n       \
[--no-start | --restart] [--json]";

pub const LONG_ABOUT: &str =
    "Linux, as root: takes a host where the package or the offline bundle \
is installed to a running, verified service in one command. Creates the `shield` account and the \
systemd unit when they are missing, writes the configuration like `shield init` (an existing one \
is kept unchanged), installs the media models from --models DIR, gives the configuration and data \
directories to the service account, checks the configuration as that account (`shield --check`), \
enables and starts the service, waits for it and runs the self-test (with --profile enterprise \
also the compliance self-check).\n\n\
--upstream URL (or --detect) is needed only while there is no configuration: once it exists, \
`shield setup` alone checks and completes the installation again (the configuration is kept \
byte for byte).\n\n\
Each step prints one line on stderr: [ok], [skip] or [FAIL]. A failed step stops with the error \
and the fix; what was done stays, and running the same command again continues. A running \
service is not restarted, unless --restart is given (after an upgrade: the new binary is checked \
as the service account first, and restarted only when that passes). Secrets are written to 0600 \
files and never shown.";

pub const AFTER_HELP: &str = "Exit status: 0 everything passed (with --no-start: prepared and \
checked), 1 a step failed, 2 usage error or unsupported platform. Not Linux, not root or no \
systemd: run `shield start` in the foreground, or write a configuration with `shield init`.\n\n\
Examples:\n  shield setup --upstream http://127.0.0.1:11434\n  shield setup --profile enterprise \
--upstream http://10.0.0.7:8000 --tls-cert /etc/shield/tls/cert.pem --tls-key \
/etc/shield/tls/key.pem --models /media/usb/models\n  shield setup              (again: \
checks everything and starts the service if it is not running)\n  shield setup --restart    (after \
an upgrade: checks the new binary, then restarts and verifies the service)";

#[derive(Debug, Clone, clap::Args)]
pub struct SetupArgs {
    /// Which configuration to generate when there is none (see `shield
    /// init --help`).
    #[arg(long, value_enum, default_value_t = Profile::Default)]
    pub profile: Profile,
    /// Upstream LLM server base URL, e.g. http://127.0.0.1:11434 (needed
    /// while there is no configuration).
    #[arg(long, conflicts_with = "detect")]
    pub upstream: Option<String>,
    /// Probe localhost for a known LLM server instead of --upstream.
    #[arg(long)]
    pub detect: bool,
    /// Override the probed endpoints as `kind:port,...` (for tests).
    #[arg(long, hide = true, value_delimiter = ',')]
    pub detect_ports: Vec<String>,
    /// TLS certificate (PEM) of the client listener. Requires --tls-key.
    #[arg(long, value_name = "FILE", requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,
    /// TLS private key (PEM). Requires --tls-cert.
    #[arg(long, value_name = "FILE", requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    /// Address Shield listens on for clients [default: 0.0.0.0:8443].
    #[arg(long, value_name = "ADDR")]
    pub listen: Option<SocketAddr>,
    /// Admin API address (keep it on loopback) [default: 127.0.0.1:9000].
    #[arg(long, value_name = "ADDR")]
    pub admin: Option<SocketAddr>,
    /// Install the media inspection models from this directory
    /// (air-gapped hosts; see `shield models fetch --from`).
    #[arg(long, value_name = "DIR")]
    pub models: Option<PathBuf>,
    /// Prepare and check everything, but do not enable or start the
    /// service (the commands are printed).
    #[arg(long)]
    pub no_start: bool,
    /// Restart a running service once every check passed (after an
    /// upgrade or a change that needs a restart); a stopped one is started.
    #[arg(long, conflicts_with = "no_start")]
    pub restart: bool,
    /// One JSON document on stdout at the end (the step lines stay on
    /// stderr).
    #[arg(long)]
    pub json: bool,
}

/// What `shield setup` answers where it cannot run.
fn unsupported_text(why: &str) -> String {
    format!(
        "shield setup installs and starts the systemd service and needs Linux, root and a \
         running systemd: {why}. Nothing was changed. Instead: `shield start` runs Shield in \
         the foreground (it creates a configuration on first run), `shield init` writes a \
         configuration only."
    )
}

/// `shield setup`: returns the exit status.
pub fn run(args: SetupArgs) -> i32 {
    #[cfg(unix)]
    {
        let mut host = SystemHost;
        let report = execute(&args, &mut host, &Layout::system(), &mut std::io::stderr());
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&report.to_json()).unwrap_or_default()
            );
        } else {
            print!("{}", report.summary_text());
        }
        report.exit
    }
    #[cfg(not(unix))]
    {
        let text = unsupported_text("this is not Linux");
        eprintln!("{text}");
        if args.json {
            println!("{}", json!({"ok": false, "error": text}));
        }
        2
    }
}

// ---------------------------------------------------------------- report

/// How a step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Skip,
    Fail,
}

impl Status {
    fn tag(self) -> &'static str {
        match self {
            Status::Ok => "[ok]",
            Status::Skip => "[skip]",
            Status::Fail => "[FAIL]",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Skip => "skip",
            Status::Fail => "fail",
        }
    }
}

/// One step's result.
#[derive(Debug, Clone)]
pub struct Step {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
    /// Further lines: the quoted error, the fix, what was left as it is.
    pub more: Vec<String>,
}

/// The result of `shield setup`.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub steps: Vec<Step>,
    pub exit: i32,
    pub endpoint: Option<String>,
    pub tls: Option<bool>,
    pub config: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    /// Paths of the secret files (never their content).
    pub secrets: Vec<PathBuf>,
    /// What is left for the operator, as commands or sentences.
    pub next: Vec<String>,
    /// The service runs and passed the checks.
    pub running: bool,
    /// The exit status of a failed step when it is not 1 (2: a flag is
    /// missing).
    pub exit_override: Option<i32>,
}

impl Report {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "ok": self.exit == 0,
            "steps": self.steps.iter().map(|s| {
                let mut detail = s.detail.clone();
                for m in &s.more {
                    detail.push('\n');
                    detail.push_str(m);
                }
                json!({"name": s.name, "status": s.status.as_str(), "detail": detail})
            }).collect::<Vec<_>>(),
            "endpoint": self.endpoint,
            "tls": self.tls,
            "config": self.config,
            "data_dir": self.data_dir,
            "secrets": self.secrets,
            "next": self.next,
        })
    }

    /// The text summary (stdout without `--json`).
    pub fn summary_text(&self) -> String {
        if self.exit == 2 {
            return String::new();
        }
        let mut out = String::new();
        let head = match (self.exit, self.running) {
            (0, true) => "LLM Shield is running and verified.",
            (0, false) => "LLM Shield is prepared and checked; the service was not started (--no-start).",
            _ => "shield setup stopped at the step marked [FAIL] above; fix it and run the same command again.",
        };
        out.push_str(head);
        out.push('\n');
        let row = |out: &mut String, k: &str, v: String| out.push_str(&format!("  {k:<9} {v}\n"));
        if let Some(e) = &self.endpoint {
            let tls = match self.tls {
                Some(true) => "TLS on",
                _ => "TLS off: plain HTTP",
            };
            row(&mut out, "endpoint", format!("{e} ({tls})"));
        }
        if let Some(c) = &self.config {
            row(&mut out, "config", c.display().to_string());
        }
        if let Some(d) = &self.data_dir {
            row(&mut out, "data dir", d.display().to_string());
        }
        if !self.secrets.is_empty() {
            let list: Vec<String> = self
                .secrets
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            row(
                &mut out,
                "secrets",
                format!("{} (mode 0600; values are not shown)", list.join(", ")),
            );
        }
        if self.config.is_some() {
            row(&mut out, "logs", format!("journalctl -u {UNIT}"));
        }
        if !self.next.is_empty() {
            out.push_str("Left for you:\n");
            for n in &self.next {
                out.push_str(&format!("  - {n}\n"));
            }
        }
        out
    }
}

/// Where things are on the system (tests point it at a temporary tree).
#[derive(Debug, Clone)]
pub struct Layout {
    /// The configuration when the unit names none.
    pub config: PathBuf,
    /// The data directory when the configuration names none.
    pub data_dir: PathBuf,
    /// Where an installed unit is looked for, in systemd's order.
    pub units: Vec<PathBuf>,
    /// Drop-in directory of the unit (where an operator's own go).
    pub drop_ins: PathBuf,
    /// Every drop-in directory systemd reads for the unit, highest
    /// priority first (`drop_ins` among them).
    pub drop_in_dirs: Vec<PathBuf>,
    /// Where a missing unit is installed.
    pub unit_install: PathBuf,
    /// Directories the unit hides from the service (ProtectHome,
    /// PrivateTmp).
    pub hidden: Vec<PathBuf>,
    /// Candidates for the login shell of a new service account.
    pub nologin: Vec<PathBuf>,
}

impl Layout {
    pub fn system() -> Self {
        Self {
            config: PathBuf::from("/etc/shield/shield.yaml"),
            data_dir: PathBuf::from("/var/lib/shield"),
            units: [
                crate::init::SYSTEMD_PATH,
                "/usr/lib/systemd/system/shield.service",
                "/lib/systemd/system/shield.service",
            ]
            .iter()
            .map(PathBuf::from)
            .collect(),
            drop_ins: PathBuf::from("/etc/systemd/system/shield.service.d"),
            drop_in_dirs: [
                "/etc/systemd/system/shield.service.d",
                "/etc/systemd/system/service.d",
                "/run/systemd/system/shield.service.d",
                "/run/systemd/system/service.d",
                "/usr/local/lib/systemd/system/shield.service.d",
                "/usr/local/lib/systemd/system/service.d",
                "/usr/lib/systemd/system/shield.service.d",
                "/usr/lib/systemd/system/service.d",
                "/lib/systemd/system/shield.service.d",
                "/lib/systemd/system/service.d",
            ]
            .iter()
            .map(PathBuf::from)
            .collect(),
            unit_install: PathBuf::from(crate::init::SYSTEMD_PATH),
            hidden: crate::init::UNIT_HIDDEN_DIRS
                .iter()
                .map(PathBuf::from)
                .collect(),
            nologin: vec![
                PathBuf::from("/usr/sbin/nologin"),
                PathBuf::from("/sbin/nologin"),
            ],
        }
    }

    fn hidden_dir(&self, p: &Path) -> Option<&Path> {
        self.hidden
            .iter()
            .map(PathBuf::as_path)
            .find(|d| p.starts_with(d))
    }
}

// ----------------------------------------------------------- privileged

/// What a program run printed and how it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    /// Exit code; `None` when killed by a signal.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// The last non-empty lines of stderr (else stdout), for messages.
    fn tail(&self, n: usize) -> Vec<String> {
        let text = if self.stderr.trim().is_empty() {
            &self.stdout
        } else {
            &self.stderr
        };
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        lines[lines.len().saturating_sub(n)..]
            .iter()
            .map(|l| format!("  | {l}"))
            .collect()
    }
}

/// A user account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    pub gid: u32,
}

/// Everything `shield setup` does that needs root, systemd or the
/// network.
pub trait Host {
    fn is_linux(&self) -> bool;
    fn is_root(&self) -> bool;
    fn systemd_running(&self) -> bool;
    /// This binary, links resolved.
    fn exe(&self) -> std::io::Result<PathBuf>;
    /// Runs a program (working directory `/`, no stdin); `Err` when it
    /// cannot be started (`NotFound`: not installed).
    fn run(&mut self, program: &str, args: &[&str]) -> std::io::Result<Output>;
    /// Runs a program like [`Host::run`] with exactly `env` as its
    /// environment (nothing of this process's own), stopped after `limit`
    /// (SIGTERM, then SIGKILL): `Err(TimedOut)`.
    fn run_env(
        &mut self,
        program: &str,
        args: &[&str],
        env: &[(String, String)],
        limit: Duration,
    ) -> std::io::Result<Output>;
    /// `getent passwd NAME`.
    fn account(&mut self, name: &str) -> Option<Account>;
    /// `getent group NAME` succeeds.
    fn group_exists(&mut self, name: &str) -> bool;
    /// Changes the owner of an open file or directory (the walk checked
    /// what it opened; a path is never followed again).
    #[cfg(unix)]
    fn chown(
        &mut self,
        fd: std::os::fd::BorrowedFd<'_>,
        path: &Path,
        owner: Account,
    ) -> std::io::Result<()>;
    /// `addr` can be bound now.
    fn port_free(&mut self, addr: SocketAddr) -> bool;
    /// `GET /healthz` of the running Shield.
    fn health(&mut self, url: &str) -> Result<(), String>;
    /// `shield doctor --self-test` against the running Shield.
    fn self_test(
        &mut self,
        cfg: &shield_config::Config,
        api_key: Option<String>,
    ) -> Vec<crate::doctor::Check>;
    /// Whether the model server answers around Shield.
    fn bypass(&mut self, cfg: &shield_config::Config) -> Option<crate::doctor::Bypass>;
    fn sleep(&mut self, d: Duration);
}

/// The real system.
#[cfg(unix)]
pub struct SystemHost;

#[cfg(unix)]
impl SystemHost {
    fn runtime() -> Option<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()
    }
}

#[cfg(unix)]
impl Host for SystemHost {
    fn is_linux(&self) -> bool {
        cfg!(target_os = "linux")
    }

    fn is_root(&self) -> bool {
        rustix::process::geteuid().is_root()
    }

    fn systemd_running(&self) -> bool {
        Path::new("/run/systemd/system").is_dir()
    }

    fn exe(&self) -> std::io::Result<PathBuf> {
        std::env::current_exe()?.canonicalize()
    }

    fn run(&mut self, program: &str, args: &[&str]) -> std::io::Result<Output> {
        let out = std::process::Command::new(program)
            .args(args)
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .output()?;
        Ok(Output {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn run_env(
        &mut self,
        program: &str,
        args: &[&str],
        env: &[(String, String)],
        limit: Duration,
    ) -> std::io::Result<Output> {
        run_env_limited(program, args, env, limit)
    }

    fn account(&mut self, name: &str) -> Option<Account> {
        let out = self.run("getent", &["passwd", name]).ok()?;
        if !out.success() {
            return None;
        }
        parse_passwd(&out.stdout, name)
    }

    fn group_exists(&mut self, name: &str) -> bool {
        self.run("getent", &["group", name])
            .is_ok_and(|o| o.success())
    }

    fn chown(
        &mut self,
        fd: std::os::fd::BorrowedFd<'_>,
        _: &Path,
        owner: Account,
    ) -> std::io::Result<()> {
        std::os::unix::fs::fchown(fd, Some(owner.uid), Some(owner.gid))
    }

    fn port_free(&mut self, addr: SocketAddr) -> bool {
        std::net::TcpListener::bind(addr).is_ok()
    }

    fn health(&mut self, url: &str) -> Result<(), String> {
        crate::health::check_with(url, Duration::from_secs(3), None)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn self_test(
        &mut self,
        cfg: &shield_config::Config,
        api_key: Option<String>,
    ) -> Vec<crate::doctor::Check> {
        let args = crate::doctor::DoctorArgs {
            config: None,
            self_test: true,
            api_key: None,
            url: None,
            model: None,
            insecure: false,
            json: false,
            compliance: false,
            lang: None,
            implicit_config: false,
        };
        match Self::runtime() {
            Some(rt) => rt.block_on(crate::doctor::self_test(Some(cfg), &args, api_key)),
            None => Vec::new(),
        }
    }

    fn bypass(&mut self, cfg: &shield_config::Config) -> Option<crate::doctor::Bypass> {
        Self::runtime()?.block_on(crate::doctor::probe_bypass(cfg))
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// Two paths name the same file (one is reached through a link, such as
/// /lib -> usr/lib). Paths that cannot be resolved are not the same.
fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Largest output kept of a program run with [`Host::run_env`].
#[cfg(unix)]
const MAX_RUN_OUTPUT: u64 = 1 << 20;

/// [`Host::run_env`] on the real system. The output is read by two
/// threads; after a timeout they are left behind (a process the stopped
/// one started may keep the pipes open) instead of waited for.
#[cfg(unix)]
fn run_env_limited(
    program: &str,
    args: &[&str],
    env: &[(String, String)],
    limit: Duration,
) -> std::io::Result<Output> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::Instant;
    let mut child = std::process::Command::new(program)
        .args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let reader = |pipe: Option<Box<dyn Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let _ = (&mut p).take(MAX_RUN_OUTPUT).read_to_end(&mut buf);
                let _ = std::io::copy(&mut p, &mut std::io::sink());
            }
            let _ = tx.send(buf);
        });
        rx
    };
    let out = reader(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let err = reader(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let deadline = Instant::now() + limit;
    let wait_until = |child: &mut std::process::Child, until: Instant| loop {
        match child.try_wait() {
            Ok(Some(s)) => return Some(s),
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(50)),
            _ => return None,
        }
    };
    let Some(status) = wait_until(&mut child, deadline) else {
        // runuser passes SIGTERM on to the program it runs.
        let _ = rustix::process::kill_process(
            rustix::process::Pid::from_child(&child),
            rustix::process::Signal::TERM,
        );
        if wait_until(&mut child, Instant::now() + Duration::from_secs(5)).is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("stopped after {} s", limit.as_secs()),
        ));
    };
    let collect = |rx: std::sync::mpsc::Receiver<Vec<u8>>| {
        String::from_utf8_lossy(&rx.recv_timeout(Duration::from_secs(5)).unwrap_or_default())
            .into_owned()
    };
    Ok(Output {
        code: status.code(),
        stdout: collect(out),
        stderr: collect(err),
    })
}

/// uid and gid of `name` in `getent passwd` output.
fn parse_passwd(text: &str, name: &str) -> Option<Account> {
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 4 && f[0] == name).then_some(())?;
        Some(Account {
            uid: f[2].parse().ok()?,
            gid: f[3].parse().ok()?,
        })
    })
}

// ------------------------------------------------------------------ unit

/// What `shield setup` needs from the installed unit and its drop-ins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitInfo {
    /// The binary `ExecStart=` runs.
    pub exec: Option<PathBuf>,
    /// Its `--config`.
    pub config: Option<PathBuf>,
    /// `User=`.
    pub user: Option<String>,
    /// `SHIELD_MODELS_DIR` of `Environment=`.
    pub models_dir: Option<PathBuf>,
    /// `ReadWritePaths=`.
    pub rw_paths: Vec<PathBuf>,
    /// `TimeoutStopSec=` (or `TimeoutSec=`) when set: `Some(None)` is no
    /// limit (`infinity`, `0`).
    pub timeout_stop: Option<Option<Duration>>,
}

impl UnitInfo {
    /// Reads the `[Service]` settings of a unit and its drop-ins, in
    /// order (the last assignment wins; an empty one resets).
    pub fn parse<'a>(texts: impl Iterator<Item = &'a str> + Clone) -> Self {
        let mut u = UnitInfo {
            user: crate::doctor::service_user(texts.clone()),
            ..Self::default()
        };
        for (key, value) in crate::svccheck::service_settings(texts) {
            let value = value.as_str();
            match key.as_str() {
                "ExecStart" if value.is_empty() => {
                    u.exec = None;
                    u.config = None;
                }
                "ExecStart" => {
                    let mut words = value
                        .trim_start_matches(['-', '@', '+', '!', ':'])
                        .split_whitespace();
                    u.exec = words.next().map(PathBuf::from);
                    u.config = None;
                    while let Some(w) = words.next() {
                        if w == "--config" || w == "-c" {
                            u.config = words.next().map(PathBuf::from);
                        } else if let Some(p) = w.strip_prefix("--config=") {
                            u.config = Some(PathBuf::from(p));
                        }
                    }
                }
                "Environment" if value.is_empty() => u.models_dir = None,
                "Environment" => {
                    let (words, _) = crate::svccheck::unquote_words(value);
                    for w in words {
                        if let Some(d) =
                            w.strip_prefix(&format!("{}=", shield_config::MODELS_DIR_ENV))
                        {
                            u.models_dir =
                                Some(PathBuf::from(d)).filter(|d| !d.as_os_str().is_empty());
                        }
                    }
                }
                "TimeoutStopSec" | "TimeoutSec" if value.is_empty() => u.timeout_stop = None,
                "TimeoutStopSec" | "TimeoutSec" => {
                    if let Some(t) = parse_timespan(value) {
                        u.timeout_stop = Some(t);
                    }
                }
                "ReadWritePaths" if value.is_empty() => u.rw_paths.clear(),
                "ReadWritePaths" => u.rw_paths.extend(
                    value
                        .split_whitespace()
                        .map(|p| PathBuf::from(p.trim_start_matches(['-', '+']))),
                ),
                _ => {}
            }
        }
        u
    }
}

/// A systemd time span (`45s`, `1min 30s`, `90`: seconds, `500ms`,
/// `infinity`); `Some(None)` is no limit (`infinity`, `0`), `None` a value
/// systemd would refuse.
pub fn parse_timespan(value: &str) -> Option<Option<Duration>> {
    let v = value.trim();
    if v == "infinity" {
        return Some(None);
    }
    let mut total = 0f64;
    let mut rest = v;
    let mut any = false;
    while !rest.trim_start().is_empty() {
        rest = rest.trim_start();
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let n: f64 = rest[..num_end].parse().ok()?;
        rest = rest[num_end..].trim_start();
        let unit_end = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let secs = match &rest[..unit_end] {
            "" | "s" | "sec" | "second" | "seconds" => 1.0,
            "us" | "usec" | "\u{b5}s" => 1e-6,
            "ms" | "msec" => 1e-3,
            "m" | "min" | "minute" | "minutes" => 60.0,
            "h" | "hr" | "hour" | "hours" => 3600.0,
            "d" | "day" | "days" => 86_400.0,
            "w" | "week" | "weeks" => 604_800.0,
            _ => return None,
        };
        rest = &rest[unit_end..];
        total += n * secs;
        any = true;
    }
    if !any {
        return None;
    }
    Some((total > 0.0).then(|| Duration::from_secs_f64(total)))
}

/// systemd's stop timeout when the unit sets none (`DefaultTimeoutStopSec=`).
const DEFAULT_TIMEOUT_STOP: Duration = Duration::from_secs(90);
/// What a stop takes beyond `listen.shutdown_grace_s` (saving state, the
/// last log lines, the runtime's own shutdown).
const STOP_MARGIN: Duration = Duration::from_secs(5);

/// The installed `shield.service` systemd uses (the first of
/// [`Layout::units`]) with its drop-ins.
#[cfg(unix)]
pub fn installed_unit(layout: &Layout) -> Option<(PathBuf, UnitInfo)> {
    let path = layout.units.iter().find(|p| p.is_file())?.clone();
    let texts = crate::svccheck::unit_texts(&path, &layout.drop_in_dirs).ok()?;
    let info = UnitInfo::parse(texts.iter().map(String::as_str));
    Some((path, info))
}

/// Why systemd would kill Shield in the middle of its shutdown: the unit
/// that runs `config_path` stops it after less than
/// `listen.shutdown_grace_s` plus [`STOP_MARGIN`]. `None` when it fits or
/// no installed unit runs this configuration.
#[cfg(unix)]
pub fn stop_timeout_warning(
    cfg: &shield_config::Config,
    config_path: &Path,
    layout: &Layout,
) -> Option<String> {
    let (unit, info) = installed_unit(layout)?;
    let runs = info.config.clone().unwrap_or_else(|| layout.config.clone());
    let same = match (std::fs::metadata(&runs), std::fs::metadata(config_path)) {
        (Ok(a), Ok(b)) => {
            use std::os::unix::fs::MetadataExt as _;
            (a.dev(), a.ino()) == (b.dev(), b.ino())
        }
        _ => runs == config_path,
    };
    if !same {
        return None;
    }
    stop_timeout_problem(cfg.listen.shutdown_grace_s, info.timeout_stop, &unit)
}

/// [`stop_timeout_warning`] for a grace and the unit's setting.
fn stop_timeout_problem(
    grace_s: u64,
    timeout_stop: Option<Option<Duration>>,
    unit: &Path,
) -> Option<String> {
    let (limit, how) = match timeout_stop {
        Some(None) => return None,
        Some(Some(t)) => (t, format!("TimeoutStopSec={}s", t.as_secs())),
        None => (
            DEFAULT_TIMEOUT_STOP,
            format!(
                "systemd's default stop timeout ({} s; the unit sets no TimeoutStopSec=)",
                DEFAULT_TIMEOUT_STOP.as_secs()
            ),
        ),
    };
    let need = Duration::from_secs(grace_s) + STOP_MARGIN;
    (need > limit).then(|| {
        format!(
            "listen.shutdown_grace_s is {grace_s} s, but {} stops Shield after {how}: Shield \
             needs up to {} s to drain in-flight requests and save its state, so systemd would \
             kill it in the middle of draining (SIGKILL). Lower listen.shutdown_grace_s to {} or \
             less, or raise the stop timeout: systemctl edit shield, then [Service] \
             TimeoutStopSec={}s",
            unit.display(),
            need.as_secs(),
            limit.saturating_sub(STOP_MARGIN).as_secs(),
            need.as_secs() + 10
        )
    })
}

// ----------------------------------------------------------------- steps

/// The sequence stopped (the failed step is reported).
struct Stop;

type Flow<T = ()> = Result<T, Stop>;

/// What the steps found out, for the later ones.
struct Ctx {
    /// The binary the unit starts (this one when there was no unit).
    exe: PathBuf,
    unit_path: Option<PathBuf>,
    unit: UnitInfo,
    config: PathBuf,
    user: String,
    /// `--config` was not given and the configuration existed.
    config_existed: bool,
    /// The environment the unit gives the service (`Environment=`,
    /// `EnvironmentFile=`): `${VAR}` of the configuration is taken from
    /// it, and the check runs with it.
    env: crate::svccheck::ServiceEnv,
}

/// Runs `shield setup` against `host` and `layout`, writing the step
/// lines to `out`.
#[cfg(unix)]
pub fn execute<H: Host>(
    args: &SetupArgs,
    host: &mut H,
    layout: &Layout,
    out: &mut dyn std::io::Write,
) -> Report {
    let mut r = Run {
        args,
        host,
        layout,
        out,
        report: Report::default(),
    };
    let why = if !r.host.is_linux() {
        Some("this is not Linux")
    } else if !r.host.is_root() {
        Some("it is not running as root")
    } else if !r.host.systemd_running() {
        Some("systemd is not running here (/run/systemd/system is missing)")
    } else {
        None
    };
    if let Some(why) = why {
        let text = unsupported_text(why);
        let _ = writeln!(r.out, "{text}");
        r.report.steps.push(Step {
            name: "platform",
            status: Status::Fail,
            detail: text,
            more: Vec::new(),
        });
        r.report.exit = 2;
        return r.report;
    }
    r.report.exit = match r.sequence() {
        Ok(()) => 0,
        Err(Stop) => r.report.exit_override.unwrap_or(1),
    };
    r.report
}

#[cfg(unix)]
struct Run<'a, H: Host> {
    args: &'a SetupArgs,
    host: &'a mut H,
    layout: &'a Layout,
    out: &'a mut dyn std::io::Write,
    report: Report,
}

#[cfg(unix)]
impl<H: Host> Run<'_, H> {
    fn step(&mut self, name: &'static str, status: Status, detail: String, more: Vec<String>) {
        let _ = writeln!(self.out, "{} {name}: {detail}", status.tag());
        for m in &more {
            let _ = writeln!(self.out, "    {m}");
        }
        let _ = self.out.flush();
        self.report.steps.push(Step {
            name,
            status,
            detail,
            more,
        });
    }

    fn ok(&mut self, name: &'static str, detail: String) {
        self.step(name, Status::Ok, detail, Vec::new());
    }

    fn fail<T>(&mut self, name: &'static str, detail: String, more: Vec<String>) -> Flow<T> {
        self.step(name, Status::Fail, detail, more);
        Err(Stop)
    }

    /// Runs a program; a failure to start it is a failed step.
    fn run_cmd(&mut self, step: &'static str, program: &str, args: &[&str]) -> Flow<Output> {
        match self.host.run(program, args) {
            Ok(o) => Ok(o),
            Err(e) => self.fail(
                step,
                format!("cannot run {program}: {e}"),
                vec![format!("command: {program} {}", args.join(" "))],
            ),
        }
    }

    fn sequence(&mut self) -> Flow {
        let mut ctx = self.preflight()?;
        let account = self.account(&ctx)?;
        self.unit(&mut ctx)?;
        let cfg = self.config(&mut ctx)?;
        let models_missing = self.models(&ctx, &cfg)?;
        let data_dir = self.ownership(&ctx, &cfg, account)?;
        self.check(&ctx, &cfg)?;
        self.report.config = Some(ctx.config.clone());
        self.report.data_dir = Some(data_dir);
        self.report.secrets = secret_files(&ctx.config);
        self.report.tls = Some(cfg.tls.as_ref().is_some_and(|t| t.enabled));
        self.report.endpoint = Some(endpoint(&cfg));
        if self.args.no_start {
            for name in ["service", "ready"] {
                self.step(
                    name,
                    Status::Skip,
                    "--no-start: the service was not enabled or started".into(),
                    Vec::new(),
                );
            }
            self.report.next.push(format!(
                "start it: systemctl daemon-reload && systemctl enable --now {UNIT}"
            ));
            self.report.next.push(format!(
                "then verify it: {}",
                self_test_command(&ctx.config, &cfg)
            ));
        } else {
            self.service(&ctx)?;
            self.ready(&ctx, &cfg)?;
            self.report.running = true;
        }
        self.leftovers(&cfg, models_missing);
        Ok(())
    }

    // 1. preflight -------------------------------------------------------

    fn preflight(&mut self) -> Flow<Ctx> {
        const STEP: &str = "preflight";
        let mut notes: Vec<String> = Vec::new();
        // The unit (none yet: step 2 installs one).
        let unit_path = self.layout.units.iter().find(|p| p.exists()).cloned();
        let mut unit = UnitInfo::default();
        if let Some(path) = &unit_path {
            if std::fs::canonicalize(path).is_ok_and(|p| p == Path::new("/dev/null")) {
                return self.fail(
                    STEP,
                    format!("the unit {} is masked", path.display()),
                    vec![format!(
                        "fix: systemctl unmask {UNIT}, then run shield setup again"
                    )],
                );
            }
            match self.unit_texts(path) {
                Ok(texts) => unit = UnitInfo::parse(texts.iter().map(String::as_str)),
                Err(e) => {
                    return self.fail(
                        STEP,
                        format!("cannot read the unit {}: {e}", path.display()),
                        Vec::new(),
                    )
                }
            }
        }
        // The binary.
        let me = match self.host.exe() {
            Ok(p) => p,
            Err(e) => return self.fail(STEP, format!("cannot find this binary: {e}"), Vec::new()),
        };
        let exe = match (&unit_path, &unit.exec) {
            (Some(path), Some(exec)) => {
                let same = match (std::fs::metadata(exec), std::fs::metadata(&me)) {
                    (Ok(a), Ok(b)) => {
                        use std::os::unix::fs::MetadataExt;
                        (a.dev(), a.ino()) == (b.dev(), b.ino())
                    }
                    (Err(e), _) => {
                        return self.fail(
                            STEP,
                            format!(
                                "the unit {} starts {}, which cannot be used: {e}",
                                path.display(),
                                exec.display()
                            ),
                            vec![format!(
                            "fix: install Shield there (the package, or install-offline.sh), or \
                                 correct ExecStart= in {}",
                            path.display()
                        )],
                        )
                    }
                    (_, Err(_)) => false,
                };
                if !same {
                    return self.fail(
                        STEP,
                        format!(
                            "the unit {} starts {}, but this is {}: the service would run another \
                             binary than the one checking it",
                            path.display(),
                            exec.display(),
                            me.display()
                        ),
                        vec![format!(
                            "fix: run {} setup with the same options (or correct ExecStart=)",
                            exec.display()
                        )],
                    );
                }
                exec.clone()
            }
            (Some(path), None) => {
                return self.fail(
                    STEP,
                    format!("the unit {} has no ExecStart=", path.display()),
                    vec!["fix: use the shipped unit (deploy/systemd/shield.service)".into()],
                )
            }
            (None, _) => me.clone(),
        };
        if let Some(dir) = self.layout.hidden_dir(&exe) {
            return self.fail(
                STEP,
                format!(
                    "the binary {} is under {}, which the unit's ProtectHome=yes / PrivateTmp=yes \
                     hide from the service (it would fail with 203/EXEC)",
                    exe.display(),
                    dir.display()
                ),
                vec![format!(
                    "fix: install -m 0755 {} /usr/local/bin/shield, then run /usr/local/bin/shield \
                     setup",
                    exe.display()
                )],
            );
        }
        notes.push(format!("binary {}", exe.display()));
        // TLS files of the flags.
        if let (Some(cert), Some(key)) = (&self.args.tls_cert, &self.args.tls_key) {
            if let Err(e) = check_tls_pair(cert, key) {
                return self.fail(
                    STEP,
                    format!("--tls-cert {} / --tls-key {}: {e}", cert.display(), key.display()),
                    vec!["fix: pass the certificate (PEM, with its chain) and the private key that belongs to it".into()],
                );
            }
            notes.push("TLS certificate and key match".into());
        }
        // The configuration path and the listen addresses.
        let config = unit
            .config
            .clone()
            .unwrap_or_else(|| self.layout.config.clone());
        if !config.is_absolute() {
            return self.fail(
                STEP,
                format!(
                    "the configuration path {} is not absolute",
                    config.display()
                ),
                Vec::new(),
            );
        }
        // The unit's environment (as systemd assembles it for the service).
        let env = match &unit_path {
            // No unit yet: the shipped one this run installs sets no
            // variables, but systemd still gives the service its PATH. The
            // check is run with exactly this environment, and `runuser` is
            // looked up in it (in /usr/sbin or /sbin, which the libc's
            // fallback search path does not contain).
            None => {
                let mut env = crate::svccheck::ServiceEnv::default();
                env.vars
                    .insert("PATH".into(), crate::svccheck::SERVICE_PATH.into());
                env
            }
            Some(path) => {
                let texts = match self.unit_texts(path) {
                    Ok(t) => t,
                    Err(e) => {
                        return self.fail(
                            STEP,
                            format!("cannot read the unit {}: {e}", path.display()),
                            Vec::new(),
                        )
                    }
                };
                let settings = crate::svccheck::service_settings(texts.iter().map(String::as_str));
                let user = unit.user.clone().unwrap_or_else(|| SERVICE_ACCOUNT.into());
                let uid = self.host.account(&user).map(|a| a.uid);
                match crate::svccheck::UnitEnv::parse(&settings, &user, uid).resolve() {
                    Ok(env) => env,
                    Err(
                        crate::svccheck::EnvProblem::Refused(why)
                        | crate::svccheck::EnvProblem::Unsupported(why),
                    ) => {
                        return self.fail(
                            STEP,
                            format!("the unit {}: {why}", path.display()),
                            vec![format!(
                                "fix: correct the unit or its drop-ins (systemctl edit {UNIT}),                                  then run shield setup again"
                            )],
                        )
                    }
                }
            }
        };
        if let Some(d) = env.vars.get(shield_config::MODELS_DIR_ENV) {
            unit.models_dir = Some(PathBuf::from(d)).filter(|d| !d.as_os_str().is_empty());
        }
        if !env.is_empty() {
            notes.push(format!("the unit's environment: {}", env.describe()));
        }
        let existing = std::fs::symlink_metadata(&config).is_ok();
        if !existing && self.args.upstream.is_none() && !self.args.detect {
            self.report.exit_override = Some(2);
            return self.fail(
                STEP,
                format!(
                    "there is no configuration ({}) yet, so shield setup needs to know the model \
                     server: add --upstream URL (for example --upstream http://127.0.0.1:11434), or \
                     --detect to probe this host for a known one",
                    config.display()
                ),
                vec!["nothing was changed".into()],
            );
        }
        let addrs: Vec<SocketAddr> = if existing {
            match crate::svccheck::load_config_with(&config, &env) {
                Ok(c) => [Some(c.listen.api), c.listen.admin]
                    .into_iter()
                    .flatten()
                    .collect(),
                // Reported by the configuration step.
                Err(_) => Vec::new(),
            }
        } else {
            vec![
                self.args.listen.unwrap_or_else(default_listen),
                self.args.admin.unwrap_or_else(default_admin),
            ]
        };
        let mut held = Vec::new();
        for a in &addrs {
            if self.host.port_free(*a) {
                continue;
            }
            if self.service_active()? {
                held.push(a.to_string());
                continue;
            }
            return self.fail(
                STEP,
                format!("{a} is in use by another program"),
                vec![format!(
                    "fix: find it with `ss -ltnp 'sport = :{}'` and stop it, or choose another \
                     address ({})",
                    a.port(),
                    if existing {
                        "listen: in the configuration"
                    } else {
                        "--listen / --admin"
                    }
                )],
            );
        }
        if !addrs.is_empty() {
            let list: Vec<String> = addrs.iter().map(ToString::to_string).collect();
            notes.push(if held.is_empty() {
                format!("{} free", list.join(", "))
            } else {
                format!("{} free or held by the running Shield", list.join(", "))
            });
        }
        let user = match (&unit_path, &unit.user) {
            (_, Some(u)) => u.clone(),
            (None, None) => SERVICE_ACCOUNT.to_string(),
            (Some(path), None) => {
                return self.fail(
                    STEP,
                    format!(
                        "the unit {} has no User=: it would run Shield as root",
                        path.display()
                    ),
                    vec![format!(
                        "fix: use the shipped unit (remove {} and run shield setup again to \
                         install it)",
                        path.display()
                    )],
                )
            }
        };
        notes.push("systemd running".into());
        self.ok(STEP, notes.join(", "));
        Ok(Ctx {
            exe,
            unit_path,
            unit,
            config,
            user,
            config_existed: existing,
            env,
        })
    }

    /// The unit's text and its drop-ins' (sorted).
    fn unit_texts(&self, unit: &Path) -> std::io::Result<Vec<String>> {
        crate::svccheck::unit_texts(unit, &self.layout.drop_in_dirs)
    }

    fn service_active(&mut self) -> Flow<bool> {
        Ok(self
            .run_cmd("preflight", "systemctl", &["is-active", "--quiet", UNIT])?
            .success())
    }

    // 2. account and unit -------------------------------------------------

    fn account(&mut self, ctx: &Ctx) -> Flow<Account> {
        const STEP: &str = "account";
        if let Some(a) = self.host.account(&ctx.user) {
            self.ok(
                STEP,
                format!("{} exists (uid {}, gid {})", ctx.user, a.uid, a.gid),
            );
            return Ok(a);
        }
        if ctx.user != SERVICE_ACCOUNT {
            return self.fail(
                STEP,
                format!(
                    "the account {} (User= of the unit) does not exist",
                    ctx.user
                ),
                vec![format!(
                    "fix: create it (useradd --system --no-create-home --shell /usr/sbin/nologin \
                     {}), or use the shipped unit",
                    ctx.user
                )],
            );
        }
        // Like the packages' pre-install script.
        let mut made = Vec::new();
        if !self.host.group_exists(SERVICE_ACCOUNT) {
            let o = self.run_cmd(STEP, "groupadd", &["--system", SERVICE_ACCOUNT])?;
            if !o.success() {
                return self.fail(
                    STEP,
                    format!("groupadd --system {SERVICE_ACCOUNT} failed"),
                    o.tail(3),
                );
            }
            made.push("group");
        }
        let nologin = self
            .layout
            .nologin
            .iter()
            .find(|p| p.exists())
            .or(self.layout.nologin.first())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/usr/sbin/nologin".into());
        let o = self.run_cmd(
            STEP,
            "useradd",
            &[
                "--system",
                "--gid",
                SERVICE_ACCOUNT,
                "--no-create-home",
                "--home-dir",
                "/nonexistent",
                "--shell",
                &nologin,
                SERVICE_ACCOUNT,
            ],
        )?;
        if !o.success() {
            return self.fail(STEP, format!("useradd {SERVICE_ACCOUNT} failed"), o.tail(3));
        }
        made.push("user");
        match self.host.account(SERVICE_ACCOUNT) {
            Some(a) => {
                self.ok(
                    STEP,
                    format!(
                        "created the system {} {SERVICE_ACCOUNT} (uid {}, gid {}, no home, no login \
                         shell)",
                        made.join(" and "),
                        a.uid,
                        a.gid
                    ),
                );
                Ok(a)
            }
            None => self.fail(
                STEP,
                format!("useradd succeeded but getent passwd {SERVICE_ACCOUNT} finds nothing"),
                Vec::new(),
            ),
        }
    }

    fn unit(&mut self, ctx: &mut Ctx) -> Flow {
        const STEP: &str = "unit";
        if let Some(path) = &ctx.unit_path {
            let shadowed: Vec<&PathBuf> = self
                .layout
                .units
                .iter()
                // Where /lib is a link to /usr/lib (RHEL, Ubuntu, Debian 12),
                // /lib/systemd/system/shield.service is the same file.
                .filter(|p| *p != path && p.exists() && !same_file(p, path))
                .collect();
            let mut detail = format!(
                "using {} (runs {} as {})",
                path.display(),
                ctx.exe.display(),
                ctx.user
            );
            if let Some(p) = shadowed.first() {
                detail.push_str(&format!("; it overrides {}", p.display()));
            }
            self.ok(STEP, detail);
            return Ok(());
        }
        for (what, p) in [
            ("configuration", &ctx.config),
            ("data directory", &self.layout.data_dir),
        ] {
            if let Some(dir) = self.layout.hidden_dir(p) {
                return self.fail(
                    STEP,
                    format!(
                        "the {what} {} is under {}, which the unit hides from the service",
                        p.display(),
                        dir.display()
                    ),
                    Vec::new(),
                );
            }
        }
        let text = match crate::init::unit_text(&ctx.exe, &ctx.config, &self.layout.data_dir) {
            Ok(t) => t,
            Err(e) => return self.fail(STEP, format!("{e:#}"), Vec::new()),
        };
        let path = self.layout.unit_install.clone();
        if let Err(e) = crate::fsafe::write_private(&path, text.as_bytes())
            .and_then(|()| Ok(crate::init::set_mode(&path, 0o644)?))
        {
            return self.fail(
                STEP,
                format!("cannot write {}: {e:#}", path.display()),
                Vec::new(),
            );
        }
        ctx.unit = UnitInfo::parse(std::iter::once(text.as_str()));
        ctx.unit_path = Some(path.clone());
        self.ok(
            STEP,
            format!(
                "installed {} (runs {} as {}; the shipped unit with its sandbox)",
                path.display(),
                ctx.exe.display(),
                ctx.user
            ),
        );
        Ok(())
    }

    // 3. configuration ----------------------------------------------------

    fn config(&mut self, ctx: &mut Ctx) -> Flow<shield_config::Config> {
        const STEP: &str = "config";
        let path = ctx.config.clone();
        let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        if let Err(why) = dedicated(&dir) {
            return self.fail(
                STEP,
                format!("{}: {why}", path.display()),
                vec!["fix: keep the configuration in its own directory, e.g. /etc/shield/shield.yaml (ExecStart= --config of the unit)".into()],
            );
        }
        if let Some(h) = self.layout.hidden_dir(&path) {
            return self.fail(
                STEP,
                format!(
                    "{} is under {}, which the unit hides from the service",
                    path.display(),
                    h.display()
                ),
                Vec::new(),
            );
        }
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => self.fail(
                    STEP,
                    format!("{} is a symbolic link: refused (another account could point it anywhere)", path.display()),
                vec![format!("fix: replace the link with the file itself (cp --remove-destination \"$(readlink -f {p})\" {p})", p = path.display())],
            ),
            Ok(m) if !m.is_file() => {
                self.fail(STEP, format!("{} is not a regular file", path.display()), Vec::new())
            }
            Ok(_) => {
                let ignored = self.ignored_flags();
                let mut detail = format!("kept {} unchanged", path.display());
                if !ignored.is_empty() {
                    detail.push_str(&format!(
                        "; ignored because it exists: {} (change it with `shield set` or edit it, \
                         then `shield reload`)",
                        ignored.join(", ")
                    ));
                }
                ctx.config_existed = true;
                match crate::svccheck::load_config_with(&path, &ctx.env) {
                    Ok(cfg) => {
                        self.ok(STEP, detail);
                        Ok(cfg)
                    }
                    Err(e) => self.fail(
                        STEP,
                        format!("{} does not load: {e}", path.display()),
                        vec![format!(
                            "fix: correct the file (`shield --check --config {}` shows the same), then \
                             run shield setup again",
                            path.display()
                        )],
                    ),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.generate(&path),
            Err(e) => self.fail(STEP, format!("{}: {e}", path.display()), Vec::new()),
        }
    }

    /// The flags an existing configuration makes moot.
    fn ignored_flags(&self) -> Vec<String> {
        let a = self.args;
        let mut out = Vec::new();
        if let Some(u) = &a.upstream {
            out.push(format!("--upstream {}", crate::init::redact_url(u)));
        }
        if a.detect {
            out.push("--detect".into());
        }
        if a.profile == Profile::Enterprise {
            out.push("--profile enterprise".into());
        }
        if a.tls_cert.is_some() {
            out.push("--tls-cert/--tls-key".into());
        }
        if let Some(l) = a.listen {
            out.push(format!("--listen {l}"));
        }
        if let Some(l) = a.admin {
            out.push(format!("--admin {l}"));
        }
        out
    }

    /// No configuration yet: `shield init`'s code, with these flags.
    fn generate(&mut self, path: &Path) -> Flow<shield_config::Config> {
        const STEP: &str = "config";
        let a = self.args;
        let init = crate::init::InitArgs {
            upstream: a.upstream.clone(),
            detect: a.detect,
            detect_ports: a.detect_ports.clone(),
            listen: a.listen.unwrap_or_else(default_listen),
            admin: a.admin.unwrap_or_else(default_admin),
            out: Some(path.to_path_buf()),
            data_dir: Some(self.layout.data_dir.clone()),
            shadow: false,
            webhook: None,
            webhook_secret: None,
            tls_cert: a.tls_cert.clone(),
            tls_key: a.tls_key.clone(),
            force: false,
            systemd: false,
            json: false,
            print: false,
            profile: a.profile,
        };
        let prepared = match crate::init::prepare(&init) {
            Ok(p) => p,
            Err(e) => {
                return self.fail(
                    STEP,
                    format!("cannot generate {}: {e:#}", path.display()),
                    vec!["fix: correct the flags; files left from an earlier attempt can be replaced with `shield init --force` and the same flags".into()],
                )
            }
        };
        if let Err(e) = crate::init::write(&prepared) {
            return self.fail(
                STEP,
                format!("cannot write {}: {e:#}", path.display()),
                Vec::new(),
            );
        }
        let profile = if prepared.enterprise {
            "enterprise"
        } else {
            "default"
        };
        let upstream = if prepared.detected {
            format!("{} (detected {})", prepared.upstream, prepared.kind)
        } else {
            prepared.upstream.clone()
        };
        let more = prepared
            .warnings
            .iter()
            .map(|w| format!("warning: {w}"))
            .collect();
        self.step(
            STEP,
            Status::Ok,
            format!(
                "generated {} (profile {profile}, upstream {upstream}, secrets in {})",
                path.display(),
                prepared.plan.secrets_dir.display()
            ),
            more,
        );
        Ok(prepared.cfg.clone())
    }

    // 4. models -----------------------------------------------------------

    /// Returns the command that installs the models when they are missing.
    fn models(&mut self, ctx: &Ctx, cfg: &shield_config::Config) -> Flow<Option<String>> {
        const STEP: &str = "models";
        if !cfg.inbound.media.enabled() {
            self.step(
                STEP,
                Status::Skip,
                "media are off (inbound.media.max_items: 0): no model is needed".into(),
                Vec::new(),
            );
            return Ok(None);
        }
        let dir = cfg.media_models_dir_with(ctx.unit.models_dir.clone());
        let mut inspect = shield_proxy::inspect_config(cfg);
        inspect.models_dir = dir.clone();
        let files = shield_media::models::required_for(&inspect);
        let size = crate::models::human_size(shield_media::models::total_size(&files));
        if let Some(src) = &self.args.models {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => return self.fail(STEP, e.to_string(), Vec::new()),
            };
            let source = shield_media::models::ModelSource::Dir(src.clone());
            return match crate::models::fetch_files(&rt, &dir, &source, &files) {
                Ok(r) => {
                    self.ok(
                        STEP,
                        format!(
                            "{} files ({size}) in {}: {} copied from {}, {} already present; SHA-256 \
                             verified",
                            files.len(),
                            dir.display(),
                            r.fetched.len(),
                            src.display(),
                            r.present.len()
                        ),
                    );
                    Ok(None)
                }
                Err(e) => self.fail(
                    STEP,
                    format!(
                        "installing the media models from {} failed: {e}",
                        src.display()
                    ),
                    vec!["fix: DIR must hold the files `shield models verify --all` lists \
                          (Whisper may keep the Hugging Face layout); nothing was installed under a \
                          partial name. Without --models the setup continues without them"
                        .into()],
                ),
            };
        }
        let present = files
            .iter()
            .filter(|m| std::fs::metadata(dir.join(m.file)).is_ok_and(|md| md.len() == m.size))
            .count();
        let fetch = format!("shield models fetch --from DIR --dir {}", dir.display());
        if present == files.len() {
            self.ok(
                STEP,
                format!(
                    "{} files ({size}) present in {} (the check step verifies their SHA-256)",
                    files.len(),
                    dir.display()
                ),
            );
            Ok(None)
        } else {
            self.step(
                STEP,
                Status::Skip,
                format!(
                    "not installed in {} ({present} of {} files): images, audio and scanned pages \
                     are refused (503 media_inspection_unavailable) until they are; text works",
                    dir.display(),
                    files.len()
                ),
                vec![format!("add them later: {fetch} (or run shield setup again with --models DIR), then systemctl restart {UNIT}")],
            );
            Ok(Some(fetch))
        }
    }

    // 5. ownership --------------------------------------------------------

    /// Returns the data directory.
    fn ownership(
        &mut self,
        ctx: &Ctx,
        cfg: &shield_config::Config,
        owner: Account,
    ) -> Flow<PathBuf> {
        const STEP: &str = "ownership";
        let config_dir = ctx
            .config
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let data_dir =
            match crate::doctor::history_dir(&cfg.history.url).filter(|d| d.is_absolute()) {
                Some(d) if cfg.history.driver == shield_config::HistoryDriver::Sqlite => d,
                _ => self.layout.data_dir.clone(),
            };
        if let Err(why) = dedicated(&data_dir) {
            return self.fail(
                STEP,
                format!("the data directory {}: {why}", data_dir.display()),
                vec!["fix: keep the history database in its own directory, e.g. history.url: sqlite:///var/lib/shield/history.db".into()],
            );
        }
        if let Some(h) = self.layout.hidden_dir(&data_dir) {
            return self.fail(
                STEP,
                format!(
                    "the data directory {} is under {}, which the unit hides from the service",
                    data_dir.display(),
                    h.display()
                ),
                Vec::new(),
            );
        }
        let rw = &ctx.unit.rw_paths;
        if !rw.is_empty() && !rw.iter().any(|p| data_dir.starts_with(p)) {
            let list: Vec<String> = rw.iter().map(|p| p.display().to_string()).collect();
            return self.fail(
                STEP,
                format!(
                    "the service cannot write the data directory {}: the unit allows writes only \
                     to {} (ReadWritePaths=)",
                    data_dir.display(),
                    list.join(" ")
                ),
                vec![format!(
                    "fix: use {} (history.url), or add `[Service]` `ReadWritePaths={}` in {}/override.conf",
                    self.layout.data_dir.display(),
                    data_dir.display(),
                    self.layout.drop_ins.display()
                )],
            );
        }
        if let Err(e) = crate::fsafe::ensure_dir(&data_dir, 0o700) {
            return self.fail(STEP, format!("{e:#}"), Vec::new());
        }
        // Walk the outer directory only when one holds the other.
        let mut roots = vec![config_dir.clone(), data_dir.clone()];
        roots.sort();
        roots.dedup_by(|b, a| b.starts_with(a.as_path()));
        let mut walk = Walk {
            host: &mut *self.host,
            owner,
            changed: 0,
            unchanged: 0,
            left: Vec::new(),
        };
        for root in &roots {
            // What the service needs must not be a link.
            let must_be_real: Vec<PathBuf> = if *root == config_dir {
                vec![config_dir.join("secrets"), ctx.config.clone()]
            } else {
                Vec::new()
            };
            for p in &must_be_real {
                if std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
                    return self.fail(
                        STEP,
                        format!(
                            "{} is a symbolic link: refused, nothing below it is changed",
                            p.display()
                        ),
                        vec!["fix: replace the link with the real directory or file".into()],
                    );
                }
            }
            if let Err(e) = walk.root(root) {
                return self.fail(
                    STEP,
                    format!("{}: {e}", root.display()),
                    vec!["nothing outside this directory was changed".into()],
                );
            }
        }
        let (changed, unchanged, left) = (walk.changed, walk.unchanged, walk.left);
        let mut more: Vec<String> = left.iter().map(|l| format!("left as it is: {l}")).collect();
        // Files named by the configuration outside these directories
        // are not changed: the service account must be able to read them.
        let mut outside: Vec<(String, PathBuf)> = crate::preflight::named_files(cfg)
            .into_iter()
            .filter(|(_, p)| !roots.iter().any(|r| p.starts_with(r)))
            .map(|(k, p)| (k, p.to_path_buf()))
            .collect();
        let models = cfg.media_models_dir_with(ctx.unit.models_dir.clone());
        if cfg.inbound.media.enabled()
            && models.exists()
            && !roots.iter().any(|r| models.starts_with(r))
        {
            outside.push(("models directory".into(), models));
        }
        let mut unreadable = Vec::new();
        for (key, p) in &outside {
            let test = if p.is_dir() { "-x" } else { "-r" };
            let path = p.to_string_lossy();
            match self.host.run("runuser", &["-u", &ctx.user, "--", "test", test, &path]) {
                Ok(o) if o.success() => {}
                Ok(_) => unreadable.push(format!(
                    "{key}: {} is not readable by {}; fix: chgrp {u} {p} && chmod g+r {p} (and g+x on \
                     the directories above it), or move it under {}",
                    p.display(),
                    ctx.user,
                    config_dir.display(),
                    u = ctx.user,
                    p = p.display()
                )),
                Err(_) => {
                    more.push(format!(
                        "runuser not found: whether {} can read {} is checked by the check step",
                        ctx.user,
                        p.display()
                    ));
                    break;
                }
            }
        }
        let roots_text: Vec<String> = roots.iter().map(|r| r.display().to_string()).collect();
        if !unreadable.is_empty() {
            more.extend(unreadable);
            return self.fail(
                STEP,
                format!(
                    "files the configuration names are not readable by the service account {}",
                    ctx.user
                ),
                more,
            );
        }
        if !outside.is_empty() {
            more.push(format!(
                "{} file(s) outside these directories are readable by {} and were not changed",
                outside.len(),
                ctx.user
            ));
        }
        self.step(
            STEP,
            Status::Ok,
            format!(
                "{} and everything in them belong to {} (directories 0700, files 0600): {changed} \
                 changed, {unchanged} already right",
                roots_text.join(" and "),
                ctx.user
            ),
            more,
        );
        Ok(data_dir)
    }

    // 6. check ------------------------------------------------------------

    fn check(&mut self, ctx: &Ctx, cfg: &shield_config::Config) -> Flow {
        use crate::svccheck::Verdict;
        const STEP: &str = "check";
        // The same routine as `shield --check --service`: this binary (the
        // one the unit starts, preflight made sure), as the unit's
        // account, with the environment the unit gives the service.
        let with_env = if ctx.env.is_empty() {
            String::new()
        } else {
            format!(" with the unit's environment ({})", ctx.env.describe())
        };
        let verdict = crate::svccheck::run_check(
            &mut *self.host,
            &ctx.exe,
            &ctx.user,
            &ctx.config,
            &ctx.env,
            crate::svccheck::LIMIT,
        );
        let last_of = |t: &str| {
            t.lines()
                .rfind(|l| !l.trim().is_empty())
                .map(str::to_string)
        };
        let (ok, last, errors, how) = match verdict {
            Ok(Verdict::Accepted(o)) | Ok(Verdict::Refused(o)) => {
                let errors = crate::svccheck::error_lines(&o.stderr);
                // `--check` prints its verdict last on stdout ("configuration
                // OK ..."), a refusal last on stderr.
                let last = last_of(&o.stdout)
                    .or_else(|| last_of(&o.stderr))
                    .unwrap_or_default();
                (
                    o.success(),
                    last,
                    errors,
                    format!("as {}{with_env}", ctx.user),
                )
            }
            Ok(Verdict::Unchecked(why)) => {
                return self.fail(
                    STEP,
                    format!("shield --check as {}{with_env}: {why}", ctx.user),
                    vec![format!(
                        "fix: run shield setup again; to see where it stops: runuser -u {} -- {} \
                         --check --config {}",
                        ctx.user,
                        ctx.exe.display(),
                        ctx.config.display()
                    )],
                )
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // No runuser: the same checks in this process (as root).
                let pf = crate::preflight::Preflight::run(cfg, &ctx.config);
                let mut errors: Vec<String> = pf
                    .disabled
                    .iter()
                    .map(|(c, w)| format!("error: {c} will not be started: {w}"))
                    .chain(
                        pf.degraded
                            .iter()
                            .map(|(c, w)| format!("error: {c} is degraded: {w}")),
                    )
                    .collect();
                errors.extend(pf.fatal.iter().map(|f| format!("error: {f}")));
                let ok = pf.fatal.is_empty();
                let last = if ok {
                    "configuration OK".to_string()
                } else {
                    format!(
                        "Shield would refuse to start with this configuration ({} error(s))",
                        pf.fatal.len()
                    )
                };
                (ok, last, errors, "as root: runuser was not found, so the service account's access was not tested".into())
            }
            Err(e) => return self.fail(STEP, format!("cannot run runuser: {e}"), Vec::new()),
        };
        if !ok {
            let mut more = errors;
            more.push(format!(
                "fix: correct {} (or the files it names), then run shield setup again; `shield --check \
                 --service` prints the same",
                ctx.config.display(),
            ));
            return self.fail(STEP, format!("shield --check {how}: {last}"), more);
        }
        self.step(
            STEP,
            Status::Ok,
            format!("shield --check {how}: {last}"),
            errors,
        );
        Ok(())
    }

    // 7. service ----------------------------------------------------------

    fn service(&mut self, ctx: &Ctx) -> Flow {
        const STEP: &str = "service";
        for args in [&["daemon-reload"][..], &["enable", UNIT][..]] {
            let o = self.run_cmd(STEP, "systemctl", args)?;
            if !o.success() {
                return self.fail(
                    STEP,
                    format!("systemctl {} failed", args.join(" ")),
                    o.tail(5),
                );
            }
        }
        let running = self
            .run_cmd(STEP, "systemctl", &["is-active", "--quiet", UNIT])?
            .success();
        if running && !self.args.restart {
            self.ok(
                STEP,
                format!(
                    "enabled; already running, so it was NOT restarted: a new binary, a changed unit \
                     or a setting that needs a restart takes effect with `shield setup --restart` \
                     (or `systemctl restart {UNIT}`)"
                ),
            );
            return Ok(());
        }
        let verb = if running { "restart" } else { "start" };
        // With the shipped unit (Type=notify) this returns once Shield
        // serves, or fails with the reason.
        let o = self.run_cmd(STEP, "systemctl", &[verb, UNIT])?;
        if !o.success() {
            let mut more = o.tail(3);
            more.extend(self.failure_details());
            more.push(format!(
                "fix: read `journalctl -u {UNIT}`, correct the cause, then run shield setup again"
            ));
            return self.fail(STEP, format!("systemctl {verb} {UNIT} failed"), more);
        }
        let _ = ctx;
        self.ok(
            STEP,
            if running {
                format!("enabled (starts at boot) and restarted {UNIT}.service (--restart)")
            } else {
                format!("enabled (starts at boot) and started {UNIT}.service")
            },
        );
        Ok(())
    }

    /// Why the service is not running: systemd's result, the exit status
    /// (78: refused by the configuration, not restarted), Shield's status
    /// line and the last lines of its log.
    fn failure_details(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(o) = self.host.run(
            "systemctl",
            &[
                "show",
                UNIT,
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "Result",
                "-p",
                "ExecMainStatus",
                "-p",
                "StatusText",
            ],
        ) {
            let get = |k: &str| {
                o.stdout
                    .lines()
                    .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(str::to_string)
            };
            let state = [get("ActiveState"), get("SubState")]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("/");
            let code = get("ExecMainStatus").filter(|c| c != "0");
            let mut line = format!("systemd: {}", if state.is_empty() { "?" } else { &state });
            if let Some(r) = get("Result").filter(|r| r != "success") {
                line.push_str(&format!(", result {r}"));
            }
            match code.as_deref() {
                Some(c) if c == crate::service::EX_CONFIG.to_string() => line.push_str(&format!(
                    ", exit status {c}: the configuration was refused, so systemd does not restart \
                     it"
                )),
                Some(c) => line.push_str(&format!(
                    ", exit status {c} (systemd restarts it after RestartSec=)"
                )),
                None => {}
            }
            out.push(line);
            if let Some(t) = get("StatusText") {
                out.push(format!("status: {}", truncate(&t, 300)));
            }
        }
        out.extend(self.journal());
        out
    }

    /// The last lines of the service's log.
    fn journal(&mut self) -> Vec<String> {
        match self.host.run(
            "journalctl",
            &["-u", UNIT, "-n", "15", "--no-pager", "-o", "cat"],
        ) {
            Ok(o) => o
                .stdout
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| format!("  | {}", truncate(l, 300)))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    // 8. readiness, self-test, compliance --------------------------------

    fn ready(&mut self, ctx: &Ctx, cfg: &shield_config::Config) -> Flow {
        let url = crate::health::probe_url(None, Some(cfg));
        let mut waited = 0;
        loop {
            let last = match self.host.health(&url) {
                Ok(()) => break,
                Err(e) => e,
            };
            let state = self.run_cmd("ready", "systemctl", &["is-active", UNIT])?;
            let state = state.stdout.trim().to_string();
            if state == "failed" || waited >= READY_TRIES {
                let mut more = vec![format!("last answer: {last}")];
                more.extend(self.failure_details());
                more.push(format!("fix: read `journalctl -u {UNIT}`, correct the cause, then run shield setup again"));
                let why = if state == "failed" {
                    format!("{UNIT}.service failed while starting")
                } else {
                    format!("{url} did not answer within {READY_TRIES} s (service state: {state})")
                };
                return self.fail("ready", why, more);
            }
            self.host.sleep(Duration::from_secs(1));
            waited += 1;
        }
        self.ok("ready", format!("{url} answers (after {waited} s)"));
        // The self-test, with the generated client key when keys are on.
        let key_file = secrets_dir(&ctx.config).join("client-api-key");
        let key = if cfg.auth.required {
            match crate::fsafe::read_to_string_limited(&key_file, crate::fsafe::MAX_SECRET_BYTES) {
                Ok(k) => Some(k.trim().to_string()),
                Err(e) => {
                    return self.fail(
                        "self-test",
                        format!("client API keys are required but {} cannot be read: {e}", key_file.display()),
                        vec![format!("fix: run the self-test with a key: SHIELD_API_KEY=<key> shield doctor --config {} --self-test", ctx.config.display())],
                    )
                }
            }
        } else {
            None
        };
        let checks = self.host.self_test(cfg, key);
        let failed: Vec<String> = checks
            .iter()
            .filter(|c| c.status == crate::doctor::Status::Fail)
            .map(|c| format!("{}: {}", c.name, c.message))
            .collect();
        if checks.is_empty() || !failed.is_empty() {
            let mut more = failed;
            more.push(format!(
                "fix: see `{}`",
                self_test_command(&ctx.config, cfg)
            ));
            return self.fail("self-test", "the end-to-end self-test failed".into(), more);
        }
        let passed: Vec<String> = checks.iter().map(|c| c.message.clone()).collect();
        self.ok("self-test", passed.join("; "));
        if self.args.profile == Profile::Enterprise {
            self.compliance(ctx, cfg)?;
        }
        Ok(())
    }

    fn compliance(&mut self, ctx: &Ctx, cfg: &shield_config::Config) -> Flow {
        use crate::compliance::{default_lang, evaluate, Facts, Status as C};
        const STEP: &str = "compliance";
        let facts = match Facts::gather(cfg, &ctx.config) {
            Ok(f) => f,
            Err(e) => {
                return self.fail(
                    STEP,
                    format!("cannot run the compliance self-check: {e}"),
                    Vec::new(),
                )
            }
        };
        let lang = default_lang(Some(cfg), |k| std::env::var(k).ok());
        let findings = evaluate(cfg, &facts, lang);
        let count = |s: C| findings.iter().filter(|f| f.status == s).count();
        let detail = format!(
            "PASS {}, WARN {}, FAIL {}, MANUAL {} (a self-check, not a certification; full report: \
             shield doctor --compliance)",
            count(C::Pass),
            count(C::Warn),
            count(C::Fail),
            count(C::Manual)
        );
        let fails: Vec<String> = findings
            .iter()
            .filter(|f| f.status == C::Fail)
            .map(|f| format!("[FAIL] {} {}: {}", f.id, f.title, truncate(&f.detail, 300)))
            .collect();
        if fails.is_empty() {
            self.ok(STEP, detail);
            Ok(())
        } else {
            self.fail(STEP, detail, fails)
        }
    }

    // 9. summary ----------------------------------------------------------

    fn leftovers(&mut self, cfg: &shield_config::Config, models: Option<String>) {
        let next = &mut self.report.next;
        match self.host.bypass(cfg) {
            Some(crate::doctor::Bypass::Open { ip, port }) => next.push(format!(
                "close the bypass: the model server port {port} also answers on {ip}, so clients can \
                 reach it without Shield; bind it to 127.0.0.1 or firewall the port"
            )),
            Some(crate::doctor::Bypass::Remote { host }) => next.push(format!(
                "close the bypass: make sure only this host can reach the model server {host} \
                 (firewall on that host)"
            )),
            Some(crate::doctor::Bypass::Closed { ip, port }) => next.push(format!(
                "keep the bypass closed: the model server port {port} does not answer on {ip} now; \
                 clients must never reach it directly (keep it bound to 127.0.0.1 or firewalled)"
            )),
            _ => next.push(
                "close the bypass: the model server must not be reachable from clients directly \
                 (bind it to 127.0.0.1 or firewall its port)"
                    .into(),
            ),
        }
        let api = cfg.listen.api;
        if !api.ip().is_loopback() {
            next.push(format!(
                "firewall: open {}/tcp only to the client networks (firewalld / ufw / security \
                 groups)",
                api.port()
            ));
        }
        if let Some(fetch) = models {
            next.push(format!(
                "media models: {fetch}, then systemctl restart {UNIT} (until then images, audio and \
                 scanned pages are refused)"
            ));
        }
    }
}

/// Owner and mode changes of `shield setup`'s ownership step.
#[cfg(unix)]
struct Walk<'h, H: Host> {
    host: &'h mut H,
    owner: Account,
    changed: usize,
    unchanged: usize,
    /// What was left as it is, and why.
    left: Vec<String>,
}

/// Deepest directory level the walk enters.
#[cfg(unix)]
const MAX_DEPTH: usize = 32;

#[cfg(unix)]
impl<H: Host> Walk<'_, H> {
    /// `root` and everything below it, never through a link: a link at
    /// `root` itself is refused.
    fn root(&mut self, root: &Path) -> std::io::Result<()> {
        let dir = crate::fsafe::DirHandle::open(root)?;
        let m = dir.meta()?;
        self.fix(dir.fd(), root, m, 0o700)?;
        self.dir(&dir, 0)
    }

    fn dir(&mut self, dir: &crate::fsafe::DirHandle, depth: usize) -> std::io::Result<()> {
        use crate::fsafe::Kind;
        if depth >= MAX_DEPTH {
            self.left.push(format!(
                "{} (deeper than {MAX_DEPTH} levels; not entered)",
                dir.path().display()
            ));
            return Ok(());
        }
        for name in dir.names()? {
            let path = dir.path().join(&name);
            let m = dir.lstat(&name)?;
            match m.kind {
                Kind::Dir => {
                    let sub = dir.open_dir(&name)?;
                    let m = sub.meta()?;
                    self.fix(sub.fd(), &path, m, 0o700)?;
                    self.dir(&sub, depth + 1)?;
                }
                Kind::File => {
                    use std::os::fd::AsFd as _;
                    let f = dir.open_file(&name)?;
                    let m = crate::fsafe::file_meta(&f)?;
                    if m.kind != Kind::File {
                        self.left
                            .push(format!("{} ({})", path.display(), m.kind.describe()));
                    } else if m.nlink > 1 {
                        self.left.push(format!(
                            "{} ({} hard links: it is also a file elsewhere; replace it with a copy)",
                            path.display(),
                            m.nlink
                        ));
                    } else {
                        self.fix(f.as_fd(), &path, m, 0o600)?;
                    }
                }
                Kind::Symlink => self.left.push(format!(
                    "{} (symbolic link: not followed, not changed)",
                    path.display()
                )),
                other => self
                    .left
                    .push(format!("{} ({})", path.display(), other.describe())),
            }
        }
        Ok(())
    }

    fn fix(
        &mut self,
        fd: std::os::fd::BorrowedFd<'_>,
        path: &Path,
        m: crate::fsafe::Meta,
        mode: u32,
    ) -> std::io::Result<()> {
        let mut changed = false;
        if (m.uid, m.gid) != (self.owner.uid, self.owner.gid) {
            self.host.chown(fd, path, self.owner)?;
            changed = true;
        }
        if m.mode != mode {
            crate::fsafe::fchmod(fd, mode)?;
            changed = true;
        }
        if changed {
            self.changed += 1;
        } else {
            self.unchanged += 1;
        }
        Ok(())
    }
}

// --------------------------------------------------------------- helpers

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8443))
}

fn default_admin() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9000))
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}...", s.chars().take(max).collect::<String>())
    }
}

/// `secrets/` next to the configuration.
fn secrets_dir(config: &Path) -> PathBuf {
    config
        .parent()
        .map_or_else(|| PathBuf::from("secrets"), |d| d.join("secrets"))
}

/// The secret files next to the configuration (paths only).
fn secret_files(config: &Path) -> Vec<PathBuf> {
    let dir = secrets_dir(config);
    let mut out: Vec<PathBuf> = ["client-api-key", "admin-token", "auditor-token"]
        .iter()
        .map(|n| dir.join(n))
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .collect();
    out.sort();
    out
}

/// The client endpoint (`listen.openai_base_url` as `shield init` prints it).
fn endpoint(cfg: &shield_config::Config) -> String {
    let tls = cfg.tls.as_ref().is_some_and(|t| t.enabled);
    let scheme = if tls { "https" } else { "http" };
    let a = cfg.listen.api;
    let ip = if a.ip().is_unspecified() {
        crate::init::primary_ip().unwrap_or(std::net::IpAddr::from([127, 0, 0, 1]))
    } else {
        a.ip()
    };
    let host = if ip.is_ipv6() {
        format!("[{ip}]")
    } else {
        ip.to_string()
    };
    format!("{scheme}://{host}:{}/v1", a.port())
}

fn self_test_command(config: &Path, cfg: &shield_config::Config) -> String {
    let c = config.display();
    if cfg.auth.required {
        format!(
            "SHIELD_API_KEY=$(cat {}) shield doctor --config {c} --self-test",
            secrets_dir(config).join("client-api-key").display()
        )
    } else {
        format!("shield doctor --config {c} --self-test")
    }
}

/// A directory `shield setup` may give to the service account as a whole:
/// absolute, normalised, at least two levels deep and not a directory the
/// system shares (`/etc`, `/var/lib`, ...).
fn dedicated(dir: &Path) -> Result<(), String> {
    use std::path::Component;
    const SHARED: &[&str] = &[
        "/etc",
        "/usr",
        "/usr/local",
        "/usr/local/etc",
        "/usr/local/lib",
        "/usr/local/share",
        "/usr/lib",
        "/usr/share",
        "/usr/bin",
        "/usr/sbin",
        "/var",
        "/var/lib",
        "/var/log",
        "/var/opt",
        "/var/cache",
        "/var/spool",
        "/var/run",
        "/var/tmp",
        "/opt",
        "/srv",
        "/home",
        "/root",
        "/tmp",
        "/run",
        "/boot",
        "/mnt",
        "/media",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/dev",
        "/proc",
        "/sys",
    ];
    if !dir.is_absolute() {
        return Err("not an absolute path".into());
    }
    if dir
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("contains . or .. components".into());
    }
    let depth = dir
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    if depth < 2 || SHARED.iter().any(|s| Path::new(s) == dir) {
        return Err(format!(
            "{} is a directory the system shares; shield setup gives only Shield's own directories \
             to the service account",
            dir.display()
        ));
    }
    Ok(())
}

/// The certificate chain and the private key parse and belong together.
fn check_tls_pair(cert: &Path, key: &Path) -> Result<(), String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let read = |p: &Path| {
        crate::fsafe::read_limited(p, 1 << 20).map_err(|e| format!("{}: {e}", p.display()))
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&read(cert)?)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate (PEM) found", cert.display()));
    }
    let key_der = PrivateKeyDer::from_pem_slice(&read(key)?)
        .map_err(|e| format!("{}: no private key (PEM) found: {e}", key.display()))?;
    let provider = shield_tls::shared_crypto_provider();
    let signing = provider
        .key_provider
        .load_private_key(key_der)
        .map_err(|e| format!("{}: {e}", key.display()))?;
    rustls::sign::CertifiedKey::new(certs, signing)
        .keys_match()
        .map_err(|_| "the private key does not belong to the certificate".to_string())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use clap::Parser as _;
    use std::collections::{HashMap, HashSet};
    use std::os::unix::fs::PermissionsExt as _;

    /// A host that records what `shield setup` asks of it.
    struct Fake {
        linux: bool,
        root: bool,
        systemd: bool,
        exe: PathBuf,
        accounts: HashMap<String, Account>,
        groups: HashSet<String>,
        commands: Vec<String>,
        chowns: Vec<PathBuf>,
        busy: Vec<SocketAddr>,
        active: bool,
        start_ok: bool,
        check: Output,
        runuser_missing: bool,
        /// The environment of each program run with `run_env`.
        envs: Vec<Vec<(String, String)>>,
        /// `run_env` times out.
        hang: bool,
        self_test: Vec<crate::doctor::Check>,
    }

    impl Fake {
        fn new(exe: PathBuf) -> Self {
            Self {
                linux: true,
                root: true,
                systemd: true,
                exe,
                accounts: HashMap::new(),
                groups: HashSet::new(),
                commands: Vec::new(),
                chowns: Vec::new(),
                busy: Vec::new(),
                active: false,
                start_ok: true,
                check: Output {
                    code: Some(0),
                    stdout: "configuration OK: the proxy starts, but 1 component(s) run degraded (see the errors above)\n".into(),
                    stderr: "warning: TLS is disabled; API keys and prompts travel in plaintext\nerror: media_inspection is degraded: image: missing OCR models\n".into(),
                },
                runuser_missing: false,
                envs: Vec::new(),
                hang: false,
                self_test: vec![
                    crate::doctor::Check {
                        name: "self_test.benign".into(),
                        status: crate::doctor::Status::Ok,
                        message: "benign chat -> 200".into(),
                    },
                    crate::doctor::Check {
                        name: "self_test.injection".into(),
                        status: crate::doctor::Status::Ok,
                        message: "prompt injection -> 403 (blocked)".into(),
                    },
                ],
            }
        }

        fn with_account(mut self) -> Self {
            self.accounts
                .insert(SERVICE_ACCOUNT.into(), Account { uid: 990, gid: 990 });
            self.groups.insert(SERVICE_ACCOUNT.into());
            self
        }

        /// The recorded commands, with the temporary directory shown as `T`.
        fn cmds(&self, t: &Path) -> Vec<String> {
            let t = t.to_string_lossy();
            self.commands
                .iter()
                .map(|c| c.replace(t.as_ref(), "T"))
                .collect()
        }
    }

    impl Host for Fake {
        fn is_linux(&self) -> bool {
            self.linux
        }
        fn is_root(&self) -> bool {
            self.root
        }
        fn systemd_running(&self) -> bool {
            self.systemd
        }
        fn exe(&self) -> std::io::Result<PathBuf> {
            Ok(self.exe.clone())
        }
        fn run(&mut self, program: &str, args: &[&str]) -> std::io::Result<Output> {
            self.commands.push(format!("{program} {}", args.join(" ")));
            let ok = Output {
                code: Some(0),
                ..Output::default()
            };
            Ok(match (program, args) {
                ("groupadd", _) => {
                    self.groups.insert(SERVICE_ACCOUNT.into());
                    ok
                }
                ("useradd", _) => {
                    self.accounts
                        .insert(SERVICE_ACCOUNT.into(), Account { uid: 990, gid: 990 });
                    ok
                }
                ("systemctl", ["is-active", "--quiet", _]) => Output {
                    code: Some(if self.active { 0 } else { 3 }),
                    ..Output::default()
                },
                ("systemctl", ["is-active", _]) => Output {
                    code: Some(if self.active { 0 } else { 3 }),
                    stdout: if self.active { "active\n" } else { "failed\n" }.into(),
                    ..Output::default()
                },
                ("systemctl", ["start", _]) if !self.start_ok => Output {
                    code: Some(1),
                    stderr: "Job for shield.service failed because the control process exited with error code.\n".into(),
                    ..Output::default()
                },
                ("systemctl", ["start", _]) => {
                    self.active = true;
                    ok
                }
                ("systemctl", ["show", ..]) if !self.start_ok => Output {
                    code: Some(0),
                    stdout: "ActiveState=failed\nSubState=failed\nResult=exit-code\n\
                             ExecMainStatus=78\nStatusText=refusing to start (exit status 78, no \
                             automatic restart): tls: cannot read /etc/shield/tls/key.pem\n"
                        .into(),
                    ..Output::default()
                },
                ("journalctl", _) => Output {
                    code: Some(0),
                    stdout: "Error: refusing to start: tls: cannot read /etc/shield/tls/key.pem\n".into(),
                    ..Output::default()
                },
                ("runuser", a) if a.contains(&"--check") => {
                    if self.runuser_missing {
                        return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
                    }
                    self.check.clone()
                }
                _ => ok,
            })
        }
        fn run_env(
            &mut self,
            program: &str,
            args: &[&str],
            env: &[(String, String)],
            _: Duration,
        ) -> std::io::Result<Output> {
            self.envs.push(env.to_vec());
            if self.hang {
                self.commands.push(format!("{program} {}", args.join(" ")));
                return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
            }
            self.run(program, args)
        }
        fn account(&mut self, name: &str) -> Option<Account> {
            self.accounts.get(name).copied()
        }
        fn group_exists(&mut self, name: &str) -> bool {
            self.groups.contains(name)
        }
        fn chown(
            &mut self,
            _: std::os::fd::BorrowedFd<'_>,
            path: &Path,
            _: Account,
        ) -> std::io::Result<()> {
            self.chowns.push(path.to_path_buf());
            Ok(())
        }
        fn port_free(&mut self, addr: SocketAddr) -> bool {
            !self.busy.contains(&addr)
        }
        fn health(&mut self, _: &str) -> Result<(), String> {
            if self.active {
                Ok(())
            } else {
                Err("connection refused".into())
            }
        }
        fn self_test(
            &mut self,
            _: &shield_config::Config,
            _: Option<String>,
        ) -> Vec<crate::doctor::Check> {
            self.self_test.clone()
        }
        fn bypass(&mut self, _: &shield_config::Config) -> Option<crate::doctor::Bypass> {
            None
        }
        fn sleep(&mut self, _: Duration) {}
    }

    /// A temporary system: `T/usr/bin/shield`, `T/etc/shield`,
    /// `T/var/lib/shield`, units under `T/etc/systemd/system` and
    /// `T/usr/lib/systemd/system`.
    struct Sys {
        _dir: tempfile::TempDir,
        root: PathBuf,
        layout: Layout,
        exe: PathBuf,
    }

    impl Sys {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let exe = root.join("usr/bin/shield");
            std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
            std::fs::write(&exe, "binary").unwrap();
            std::fs::create_dir_all(root.join("usr/sbin")).unwrap();
            std::fs::write(root.join("usr/sbin/nologin"), "").unwrap();
            let etc_units = root.join("etc/systemd/system");
            std::fs::create_dir_all(&etc_units).unwrap();
            std::fs::create_dir_all(root.join("usr/lib/systemd/system")).unwrap();
            let layout = Layout {
                config: root.join("etc/shield/shield.yaml"),
                data_dir: root.join("var/lib/shield"),
                units: vec![
                    etc_units.join("shield.service"),
                    root.join("usr/lib/systemd/system/shield.service"),
                ],
                drop_ins: etc_units.join("shield.service.d"),
                drop_in_dirs: vec![
                    etc_units.join("shield.service.d"),
                    root.join("run/systemd/system/shield.service.d"),
                    root.join("usr/lib/systemd/system/shield.service.d"),
                ],
                unit_install: etc_units.join("shield.service"),
                hidden: Vec::new(),
                nologin: vec![root.join("usr/sbin/nologin")],
            };
            Self {
                _dir: dir,
                root,
                layout,
                exe,
            }
        }

        /// The packaged unit (as the rpm / deb install it).
        fn packaged_unit(&self) {
            let text =
                crate::init::unit_text(&self.exe, &self.layout.config, &self.layout.data_dir)
                    .unwrap();
            std::fs::write(&self.layout.units[1], text).unwrap();
        }

        fn setup(&self, host: &mut Fake, args: &[&str]) -> (Report, String) {
            let args = parse(args);
            let mut out = Vec::new();
            let r = execute(&args, host, &self.layout, &mut out);
            let text = String::from_utf8(out)
                .unwrap()
                .replace(self.root.to_string_lossy().as_ref(), "T");
            (r, text)
        }

        fn read(&self, p: &str) -> String {
            std::fs::read_to_string(self.root.join(p)).unwrap_or_default()
        }
    }

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        setup: SetupArgs,
    }

    fn parse(args: &[&str]) -> SetupArgs {
        Cli::try_parse_from(std::iter::once("setup").chain(args.iter().copied()))
            .unwrap()
            .setup
    }

    fn names(r: &Report) -> Vec<(&'static str, Status)> {
        r.steps.iter().map(|s| (s.name, s.status)).collect()
    }

    const UPSTREAM: &[&str] = &["--upstream", "http://127.0.0.1:11434"];

    /// Nothing installed but the binary: the account is created the way
    /// the packages' pre-install script does, the unit is installed,
    /// the configuration generated, ownership given, the configuration
    /// checked as the service account; `--no-start` stops there.
    #[test]
    fn plan_without_configuration_account_or_unit_and_no_start() {
        let sys = Sys::new();
        let mut host = Fake::new(sys.exe.clone());
        let (r, text) = sys.setup(&mut host, &[UPSTREAM, &["--no-start"]].concat());
        assert_eq!(r.exit, 0, "{text}");
        assert_eq!(
            names(&r),
            [
                ("preflight", Status::Ok),
                ("account", Status::Ok),
                ("unit", Status::Ok),
                ("config", Status::Ok),
                ("models", Status::Skip),
                ("ownership", Status::Ok),
                ("check", Status::Ok),
                ("service", Status::Skip),
                ("ready", Status::Skip),
            ],
            "{text}"
        );
        assert_eq!(
            host.cmds(&sys.root),
            [
                "groupadd --system shield",
                "useradd --system --gid shield --no-create-home --home-dir /nonexistent --shell \
                 T/usr/sbin/nologin shield",
                "runuser -u shield -- T/usr/bin/shield --check --config T/etc/shield/shield.yaml",
            ]
        );
        // The unit did not exist when the run began: the check still gets
        // the PATH systemd gives the service (runuser is looked up in it).
        assert_eq!(
            host.envs.last().unwrap(),
            &[(
                "PATH".to_string(),
                crate::svccheck::SERVICE_PATH.to_string()
            )]
        );
        // One line per step on the output, in order.
        let lines: Vec<&str> = text.lines().filter(|l| l.starts_with('[')).collect();
        assert_eq!(lines.len(), 9, "{text}");
        assert!(lines[1].starts_with("[ok] account: created the system group and user shield"));
        assert!(lines[2].starts_with("[ok] unit: installed T/etc/systemd/system/shield.service"));
        assert!(lines[3].starts_with("[ok] config: generated T/etc/shield/shield.yaml (profile default, upstream http://127.0.0.1:11434"), "{text}");
        assert!(
            lines[4].starts_with("[skip] models: not installed in T/var/lib/shield/models"),
            "{text}"
        );
        assert!(
            lines[6].starts_with("[ok] check: shield --check as shield: configuration OK"),
            "{text}"
        );
        assert!(
            text.contains("    error: media_inspection is degraded"),
            "{text}"
        );
        // The unit is the shipped one, for this binary, configuration and
        // data directory.
        let unit = sys.read("etc/systemd/system/shield.service");
        assert!(unit.contains(&format!(
            "ExecStart={} --config {} --log-format json",
            sys.exe.display(),
            sys.layout.config.display()
        )));
        assert!(unit.contains("User=shield\n"));
        assert!(unit.contains(&format!(
            "ReadWritePaths={}\n",
            sys.layout.data_dir.display()
        )));
        // The files `shield init` writes, owned by the account, 0600 / 0700.
        for f in [
            "etc/shield/shield.yaml",
            "etc/shield/canary.txt",
            "etc/shield/secrets/client-api-key",
            "etc/shield/secrets/admin-token",
        ] {
            let p = sys.root.join(f);
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{f}");
            assert!(host.chowns.contains(&p), "{f} not given to shield");
        }
        for d in ["etc/shield", "etc/shield/secrets", "var/lib/shield"] {
            let p = sys.root.join(d);
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o700,
                "{d}"
            );
            assert!(host.chowns.contains(&p), "{d}");
        }
        // Nothing outside the two directories was given away.
        assert!(host
            .chowns
            .iter()
            .all(|p| p.starts_with(sys.root.join("etc/shield"))
                || p.starts_with(sys.root.join("var/lib/shield"))));
        // What is left: start, verify, bypass, firewall, models.
        let next = r.next.join("\n");
        assert!(
            next.contains("systemctl daemon-reload && systemctl enable --now shield"),
            "{next}"
        );
        assert!(next.contains("shield doctor --config"), "{next}");
        assert!(next.contains("close the bypass"), "{next}");
        assert!(next.contains("firewall: open 8443/tcp"), "{next}");
        assert!(
            next.contains("shield models fetch --from DIR --dir"),
            "{next}"
        );
        let summary = r.summary_text();
        assert!(summary.contains("--no-start"), "{summary}");
        assert!(summary.contains("journalctl -u shield"), "{summary}");
    }

    /// The full sequence on a packaged installation (account and unit
    /// present): reload, enable, start, health, self-test; a second run
    /// keeps the configuration byte for byte, lists the flags it ignored
    /// and does not restart the running service.
    #[test]
    fn plan_with_package_then_existing_configuration() {
        let sys = Sys::new();
        sys.packaged_unit();
        let mut host = Fake::new(sys.exe.clone()).with_account();
        let (r, text) = sys.setup(&mut host, UPSTREAM);
        assert_eq!(r.exit, 0, "{text}");
        assert!(r.running);
        assert_eq!(
            host.cmds(&sys.root),
            [
                "runuser -u shield -- T/usr/bin/shield --check --config T/etc/shield/shield.yaml",
                "systemctl daemon-reload",
                "systemctl enable shield",
                "systemctl is-active --quiet shield",
                "systemctl start shield",
            ]
        );
        assert!(
            text.contains("[ok] account: shield exists (uid 990, gid 990)"),
            "{text}"
        );
        assert!(
            text.contains("[ok] unit: using T/usr/lib/systemd/system/shield.service"),
            "{text}"
        );
        assert!(
            text.contains("[ok] service: enabled (starts at boot) and started shield.service"),
            "{text}"
        );
        assert!(text.contains("[ok] ready: "), "{text}");
        assert!(
            text.contains("[ok] self-test: benign chat -> 200; prompt injection -> 403 (blocked)"),
            "{text}"
        );
        assert!(r
            .summary_text()
            .starts_with("LLM Shield is running and verified."));

        let config = sys.read("etc/shield/shield.yaml");
        let key = sys.read("etc/shield/secrets/client-api-key");
        host.commands.clear();
        let (r, text) = sys.setup(
            &mut host,
            &[
                UPSTREAM,
                &["--profile", "enterprise", "--listen", "127.0.0.1:1"],
            ]
            .concat(),
        );
        assert_eq!(
            sys.read("etc/shield/shield.yaml"),
            config,
            "the configuration changed"
        );
        assert_eq!(sys.read("etc/shield/secrets/client-api-key"), key);
        assert!(
            text.contains("[ok] config: kept T/etc/shield/shield.yaml unchanged; ignored because it exists: --upstream http://127.0.0.1:11434, --profile enterprise, --listen 127.0.0.1:1"),
            "{text}"
        );
        // --profile enterprise also runs the compliance self-check: the
        // default configuration kept here does not pass it.
        assert_eq!(r.exit, 1, "{text}");
        assert_eq!(r.steps.last().unwrap().name, "compliance");
        assert!(text.contains("[FAIL] compliance: PASS "), "{text}");
        assert!(text.contains("    [FAIL] TLS-01 "), "{text}");
        assert!(
            text.contains("already running, so it was NOT restarted"),
            "{text}"
        );
        assert!(!host
            .commands
            .iter()
            .any(|c| c.contains("start shield") || c.contains("restart")));
        // The running Shield holds its ports: not an obstacle.
        host.busy = vec![default_listen(), default_admin()];
        let (r, text) = sys.setup(&mut host, UPSTREAM);
        assert_eq!(r.exit, 0, "{text}");
        assert!(text.contains("held by the running Shield"), "{text}");
    }

    /// `--restart` restarts a running service once the checks passed (the
    /// upgrade path); without it a running service is left alone; with a
    /// failed check nothing is restarted.
    #[test]
    fn restart_only_when_asked_and_after_the_checks() {
        let sys = Sys::new();
        sys.packaged_unit();
        let mut host = Fake::new(sys.exe.clone()).with_account();
        let (r, text) = sys.setup(&mut host, UPSTREAM);
        assert_eq!(r.exit, 0, "{text}");
        host.commands.clear();
        let (r, text) = sys.setup(&mut host, &["--restart"]);
        assert_eq!(r.exit, 0, "{text}");
        assert!(
            text.contains(
                "[ok] service: enabled (starts at boot) and restarted shield.service (--restart)"
            ),
            "{text}"
        );
        assert!(host
            .commands
            .contains(&"systemctl restart shield".to_string()));
        let check = host
            .commands
            .iter()
            .position(|c| c.contains("--check"))
            .unwrap();
        let restart = host
            .commands
            .iter()
            .position(|c| c == "systemctl restart shield")
            .unwrap();
        assert!(check < restart, "{:?}", host.commands);
        // A failed check: nothing is restarted.
        host.commands.clear();
        host.check.code = Some(1);
        let (r, text) = sys.setup(&mut host, &["--restart"]);
        assert_eq!(r.exit, 1, "{text}");
        assert!(!host.commands.iter().any(|c| c.contains("restart")));
        // --restart and --no-start exclude each other.
        let cli = Cli::try_parse_from(["setup", "--restart", "--no-start"]);
        assert!(cli.is_err());
    }

    /// Without a configuration, --upstream or --detect is needed and the
    /// message names them (exit status 2, nothing changed); with one, a
    /// rerun needs neither and keeps it byte for byte.
    #[test]
    fn a_rerun_needs_no_flags_a_first_run_names_the_missing_one() {
        let sys = Sys::new();
        sys.packaged_unit();
        let mut host = Fake::new(sys.exe.clone()).with_account();
        let (r, text) = sys.setup(&mut host, &["--no-start"]);
        assert_eq!(r.exit, 2, "{text}");
        assert_eq!(names(&r), [("preflight", Status::Fail)], "{text}");
        assert!(text.contains("add --upstream URL"), "{text}");
        assert!(text.contains("--detect"), "{text}");
        assert!(text.contains("nothing was changed"), "{text}");
        assert!(!sys.root.join("etc/shield").exists());
        assert!(host.commands.is_empty(), "{:?}", host.commands);
        assert_eq!(r.to_json()["ok"], false);
        // The first run with the flag, then the same command without it.
        let (r, text) = sys.setup(&mut host, UPSTREAM);
        assert_eq!(r.exit, 0, "{text}");
        let config = sys.read("etc/shield/shield.yaml");
        host.commands.clear();
        let (r, text) = sys.setup(&mut host, &[]);
        assert_eq!(r.exit, 0, "{text}");
        assert!(
            text.contains("[ok] config: kept T/etc/shield/shield.yaml unchanged\n"),
            "{text}"
        );
        assert_eq!(sys.read("etc/shield/shield.yaml"), config);
        assert!(
            text.contains("already running, so it was NOT restarted"),
            "{text}"
        );
        assert!(!host.commands.iter().any(|c| c == "systemctl start shield"));
    }

    /// A unit in /etc that does not start this binary is refused before
    /// anything changes; a missing unit is installed.
    #[test]
    fn plan_with_a_unit_for_another_binary_or_none() {
        let sys = Sys::new();
        let other = sys.root.join("opt/old/shield");
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
        std::fs::write(&other, "old").unwrap();
        let text =
            crate::init::unit_text(&other, &sys.layout.config, &sys.layout.data_dir).unwrap();
        std::fs::write(&sys.layout.units[0], text).unwrap();
        let mut host = Fake::new(sys.exe.clone()).with_account();
        let (r, text) = sys.setup(&mut host, UPSTREAM);
        assert_eq!(r.exit, 1);
        assert_eq!(names(&r), [("preflight", Status::Fail)], "{text}");
        assert!(
            text.contains("starts T/opt/old/shield, but this is T/usr/bin/shield"),
            "{text}"
        );
        assert!(text.contains("fix: run T/opt/old/shield setup"), "{text}");
        assert!(!sys.root.join("etc/shield").exists());
        assert!(host.commands.is_empty());
        // Without a unit, the shipped one is installed for this binary.
        std::fs::remove_file(&sys.layout.units[0]).unwrap();
        let (r, text) = sys.setup(&mut host, &[UPSTREAM, &["--no-start"]].concat());
        assert_eq!(r.exit, 0, "{text}");
        assert!(sys
            .read("etc/systemd/system/shield.service")
            .contains(&format!("ExecStart={} ", sys.exe.display())));
        let mode = std::fs::metadata(&sys.layout.units[0])
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);
    }

    /// Where /lib is a link to /usr/lib, the packaged unit is found under
    /// both names: it is not reported as overriding itself. A unit in /etc
    /// in front of it still is.
    #[test]
    fn a_unit_reached_through_a_link_does_not_override_itself() {
        let mut sys = Sys::new();
        std::os::unix::fs::symlink("usr/lib", sys.root.join("lib")).unwrap();
        let linked = sys.root.join("lib/systemd/system/shield.service");
        sys.layout.units.push(linked);
        sys.packaged_unit();
        let mut host = Fake::new(sys.exe.clone()).with_account();
        let (r, text) = sys.setup(&mut host, &[UPSTREAM, &["--no-start"]].concat());
        assert_eq!(r.exit, 0, "{text}");
        assert!(
            text.contains("[ok] unit: using T/usr/lib/systemd/system/shield.service (runs"),
            "{text}"
        );
        assert!(!text.contains("overrides"), "{text}");
        let packaged = sys.read("usr/lib/systemd/system/shield.service");
        std::fs::write(&sys.layout.units[0], packaged).unwrap();
        let (r, text) = sys.setup(&mut host, &["--no-start"]);
        assert_eq!(r.exit, 0, "{text}");
        assert!(
            text.contains(
                "[ok] unit: using T/etc/systemd/system/shield.service (runs T/usr/bin/shield as \
                 shield); it overrides T/usr/lib/systemd/system/shield.service"
            ),
            "{text}"
        );
    }

    /// The ownership walk never follows a link, does not change a file
    /// that has other names elsewhere or a FIFO, and lists them; a linked
    /// `secrets/` is refused.
    #[test]
    fn ownership_walk_does_not_follow_links() {
        let sys = Sys::new();
        sys.packaged_unit();
        let mut host = Fake::new(sys.exe.clone()).with_account();
        let (r, text) = sys.setup(&mut host, &[UPSTREAM, &["--no-start"]].concat());
        assert_eq!(r.exit, 0, "{text}");
        // Another account's tree: a link to a file elsewhere, a hard link,
        // a FIFO and a nested directory.
        let outside = sys.root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("passwd"), "root:x:0:0").unwrap();
        std::fs::set_permissions(
            outside.join("passwd"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let data = sys.root.join("var/lib/shield");
        std::os::unix::fs::symlink(outside.join("passwd"), data.join("risk-state.json")).unwrap();
        std::os::unix::fs::symlink(&outside, data.join("models")).unwrap();
        std::fs::hard_link(outside.join("passwd"), data.join("quota-state.json")).unwrap();
        crate::fsafe::tests::mkfifo(&data.join("pipe"));
        std::fs::create_dir_all(data.join("sub/deeper")).unwrap();
        std::fs::write(data.join("sub/deeper/file"), "x").unwrap();
        std::fs::set_permissions(
            data.join("sub/deeper/file"),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        host.chowns.clear();
        let (r, text) = sys.setup(&mut host, &[UPSTREAM, &["--no-start"]].concat());
        assert_eq!(r.exit, 0, "{text}");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode(&outside.join("passwd")),
            0o644,
            "changed through a link"
        );
        assert_eq!(mode(&outside), 0o755.min(mode(&outside)));
        assert!(host.chowns.iter().all(|p| !p.starts_with(&outside)));
        for p in ["risk-state.json", "models", "quota-state.json", "pipe"] {
            assert!(!host.chowns.contains(&data.join(p)), "{p} was changed");
        }
        assert!(text.contains("left as it is: T/var/lib/shield/risk-state.json (symbolic link: not followed, not changed)"), "{text}");
        assert!(
            text.contains("left as it is: T/var/lib/shield/quota-state.json (2 hard links"),
            "{text}"
        );
        assert!(
            text.contains("left as it is: T/var/lib/shield/pipe (a FIFO (named pipe))"),
            "{text}"
        );
        assert_eq!(mode(&data.join("sub/deeper/file")), 0o600);
        assert_eq!(mode(&data.join("sub/deeper")), 0o700);
        assert!(host.chowns.contains(&data.join("sub/deeper/file")));

        // secrets/ replaced by a link: refused, nothing below it changed.
        let secrets = sys.root.join("etc/shield/secrets");
        std::fs::rename(&secrets, sys.root.join("moved")).unwrap();
        std::os::unix::fs::symlink(&outside, &secrets).unwrap();
        host.chowns.clear();
        host.commands.clear();
        let (r, text) = sys.setup(&mut host, &[UPSTREAM, &["--no-start"]].concat());
        assert_eq!(r.exit, 1, "{text}");
        assert_eq!(r.steps.last().unwrap().name, "ownership");
        assert!(
            text.contains("[FAIL] ownership: T/etc/shield/secrets is a symbolic link: refused"),
            "{text}"
        );
        assert!(host.chowns.is_empty());
        assert!(host.commands.is_empty(), "{:?}", host.commands);
        // A linked configuration file is refused before anything is changed.
        std::fs::remove_file(&secrets).unwrap();
        std::fs::rename(sys.root.join("moved"), &secrets).unwrap();
        let config = sys.root.join("etc/shield/shield.yaml");
        std::fs::rename(&config, outside.join("shield.yaml")).unwrap();
        std::os::unix::fs::symlink(outside.join("shield.yaml"), &config).unwrap();
        let (r, text) = sys.setup(&mut host, &[UPSTREAM, &["--no-start"]].concat());
        assert_eq!(r.exit, 1, "{text}");
        assert!(
            text.contains("[FAIL] config: T/etc/shield/shield.yaml is a symbolic link: refused"),
            "{text}"
        );
    }

    /// A failed step stops the sequence with the error and the fix; the
    /// next run continues.
    #[test]
    fn a_failed_step_stops_and_a_rerun_continues() {
        let sys = Sys::new();
        sys.packaged_unit();
        let mut host = Fake::new(sys.exe.clone()).with_account();
        host.check = Output {
            code: Some(1),
            stdout: String::new(),
            stderr: "error: tls: cannot read /etc/shield/tls/key.pem: Permission denied\nError: Shield would refuse to start with this configuration (1 error(s) above)\n".into(),
        };
        let (r, text) = sys.setup(&mut host, UPSTREAM);
        assert_eq!(r.exit, 1);
        assert_eq!(r.steps.last().unwrap().name, "check");
        assert!(
            text.contains(
                "[FAIL] check: shield --check as shield: Error: Shield would refuse to start"
            ),
            "{text}"
        );
        assert!(
            text.contains("    error: tls: cannot read /etc/shield/tls/key.pem"),
            "{text}"
        );
        assert!(
            text.contains("fix: correct T/etc/shield/shield.yaml"),
            "{text}"
        );
        assert!(!host.commands.iter().any(|c| c.starts_with("systemctl")));
        // Fixed: the same command continues (the configuration is kept).
        host.check.code = Some(0);
        host.check.stderr.clear();
        host.start_ok = false;
        let (r, text) = sys.setup(&mut host, UPSTREAM);
        assert_eq!(r.exit, 1);
        assert!(
            text.contains("[FAIL] service: systemctl start shield failed"),
            "{text}"
        );
        assert!(text.contains("  | Error: refusing to start: tls"), "{text}");
        assert!(
            text.contains(
                "    systemd: failed/failed, result exit-code, exit status 78: the configuration \
                 was refused, so systemd does not restart it"
            ),
            "{text}"
        );
        assert!(
            text.contains("    status: refusing to start (exit status 78"),
            "{text}"
        );
        host.start_ok = true;
        let (r, text) = sys.setup(&mut host, UPSTREAM);
        assert_eq!(r.exit, 0, "{text}");
        // Without runuser the check runs in this process.
        host.runuser_missing = true;
        let (r, text) = sys.setup(&mut host, UPSTREAM);
        assert_eq!(r.exit, 0, "{text}");
        assert!(text.contains("as root: runuser was not found"), "{text}");
        // A port held by another program: nothing is changed.
        let sys2 = Sys::new();
        let mut host = Fake::new(sys2.exe.clone()).with_account();
        host.busy = vec![default_listen()];
        let (r, text) = sys2.setup(&mut host, UPSTREAM);
        assert_eq!(r.exit, 1);
        assert!(
            text.contains("[FAIL] preflight: 0.0.0.0:8443 is in use by another program"),
            "{text}"
        );
        assert!(!sys2.root.join("etc/shield").exists());
        assert!(!sys2.layout.units[0].exists());
    }

    /// A configuration that takes `${VAR}` from the unit's environment
    /// (an `EnvironmentFile=` in a drop-in) loads and is checked with that
    /// environment, as the service gets it; the value is in no output and
    /// not on the check's command line.
    #[test]
    fn a_configuration_with_variables_of_the_unit_passes() {
        const SECRET: &str = "sk-team-from-environment-file-0123456789";
        let sys = Sys::new();
        sys.packaged_unit();
        let mut host = Fake::new(sys.exe.clone()).with_account();
        let (r, text) = sys.setup(&mut host, &[UPSTREAM, &["--no-start"]].concat());
        assert_eq!(r.exit, 0, "{text}");
        let config = sys.read("etc/shield/shield.yaml");
        let config = config
            .replace(
                "url: \"http://127.0.0.1:11434\"",
                "url: \"${UPSTREAM_URL}\"",
            )
            .replacen(
                "  keys:\n",
                "  keys:\n    - { id: team, key: \"${TEAM_KEY}\" }\n",
                1,
            );
        assert!(config.contains("${TEAM_KEY}") && config.contains("${UPSTREAM_URL}"));
        std::fs::write(&sys.layout.config, &config).unwrap();
        // Without the unit's environment the configuration does not load.
        host.commands.clear();
        let (r, text) = sys.setup(&mut host, &["--no-start"]);
        assert_eq!(r.exit, 1, "{text}");
        assert!(text.contains("[FAIL] config:"), "{text}");
        // The variables in a file a drop-in names.
        let env_file = sys.root.join("etc/shield/shield.env");
        std::fs::write(
            &env_file,
            format!(
                "# for the service\nTEAM_KEY=\"{SECRET}\"\nUPSTREAM_URL=http://127.0.0.1:11434\n"
            ),
        )
        .unwrap();
        std::fs::create_dir_all(&sys.layout.drop_ins).unwrap();
        std::fs::write(
            sys.layout.drop_ins.join("env.conf"),
            format!("[Service]\nEnvironmentFile={}\n", env_file.display()),
        )
        .unwrap();
        host.commands.clear();
        host.envs.clear();
        let (r, text) = sys.setup(&mut host, &["--no-start"]);
        assert_eq!(r.exit, 0, "{text}");
        assert!(
            text.contains("the unit's environment: 0 variables from Environment=, 2 from T/etc/shield/shield.env"),
            "{text}"
        );
        assert!(
            text.contains("[ok] check: shield --check as shield with the unit's environment (0 variables from Environment=, 2 from T/etc/shield/shield.env): configuration OK"),
            "{text}"
        );
        let check = host
            .commands
            .iter()
            .find(|c| c.contains("--check"))
            .unwrap();
        assert_eq!(
            check.replace(sys.root.to_string_lossy().as_ref(), "T"),
            "runuser -u shield -- T/usr/bin/shield --check --config T/etc/shield/shield.yaml"
        );
        assert_eq!(
            host.envs.last().unwrap(),
            &[
                (
                    "PATH".to_string(),
                    crate::svccheck::SERVICE_PATH.to_string()
                ),
                ("TEAM_KEY".to_string(), SECRET.to_string()),
                (
                    "UPSTREAM_URL".to_string(),
                    "http://127.0.0.1:11434".to_string()
                ),
            ]
        );
        let json = r.to_json().to_string();
        assert!(!text.contains(SECRET) && !json.contains(SECRET));
        assert!(!host.commands.iter().any(|c| c.contains(SECRET)));
        // A required file that is missing: systemd would not start the
        // service, so setup stops before changing anything.
        std::fs::remove_file(&env_file).unwrap();
        let (r, text) = sys.setup(&mut host, &["--no-start"]);
        assert_eq!(r.exit, 1, "{text}");
        assert!(text.contains("[FAIL] preflight: the unit"), "{text}");
        assert!(
            text.contains("systemd does not start the service without it"),
            "{text}"
        );
        // A check that does not finish is stopped and reported.
        std::fs::write(
            &env_file,
            format!("TEAM_KEY={SECRET}\nUPSTREAM_URL=http://127.0.0.1:11434\n"),
        )
        .unwrap();
        host.hang = true;
        let (r, text) = sys.setup(&mut host, &["--restart"]);
        assert_eq!(r.exit, 1, "{text}");
        assert!(text.contains("did not finish within 240 s"), "{text}");
        assert!(!host.commands.iter().any(|c| c.contains("restart")));
    }

    /// `--models DIR` without the files: the step fails with the fix and
    /// no file is installed under a partial name.
    #[test]
    fn models_from_a_directory_without_them_fail_the_step() {
        let sys = Sys::new();
        sys.packaged_unit();
        let src = sys.root.join("usb");
        std::fs::create_dir_all(&src).unwrap();
        let mut host = Fake::new(sys.exe.clone()).with_account();
        let (r, text) = sys.setup(
            &mut host,
            &[UPSTREAM, &["--models", src.to_str().unwrap(), "--no-start"]].concat(),
        );
        assert_eq!(r.exit, 1, "{text}");
        assert_eq!(r.steps.last().unwrap().name, "models");
        assert!(
            text.contains("[FAIL] models: installing the media models from T/usb failed"),
            "{text}"
        );
        assert!(text.contains("shield models verify --all"), "{text}");
        let models = sys.root.join("var/lib/shield/models");
        let left: Vec<_> = std::fs::read_dir(&models)
            .map(|d| d.count())
            .into_iter()
            .collect();
        assert!(left.iter().all(|n| *n == 0), "{left:?}");
    }

    /// Not Linux, not root or no systemd: one message, exit 2, nothing
    /// changed.
    #[test]
    fn unsupported_platforms_change_nothing() {
        for (linux, root, systemd) in [
            (false, true, true),
            (true, false, true),
            (true, true, false),
        ] {
            let sys = Sys::new();
            let mut host = Fake::new(sys.exe.clone());
            (host.linux, host.root, host.systemd) = (linux, root, systemd);
            let (r, text) = sys.setup(&mut host, UPSTREAM);
            assert_eq!(r.exit, 2);
            assert!(
                text.contains("`shield start`") && text.contains("`shield init`"),
                "{text}"
            );
            assert!(host.commands.is_empty());
            assert!(!sys.root.join("etc/shield").exists());
            assert_eq!(r.to_json()["ok"], false);
            assert_eq!(r.summary_text(), "");
        }
    }

    /// The JSON document, and no secret value anywhere in the output.
    #[test]
    fn json_shape_and_no_secret_in_any_output() {
        let sys = Sys::new();
        let mut host = Fake::new(sys.exe.clone());
        let (r, text) = sys.setup(&mut host, &[UPSTREAM, &["--profile", "default"]].concat());
        assert_eq!(r.exit, 0, "{text}");
        let v = r.to_json();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            ["config", "data_dir", "endpoint", "next", "ok", "secrets", "steps", "tls"]
        );
        assert_eq!(v["ok"], true);
        assert_eq!(v["tls"], false);
        assert!(v["endpoint"].as_str().unwrap().ends_with(":8443/v1"));
        assert_eq!(v["config"], sys.layout.config.display().to_string());
        assert_eq!(v["data_dir"], sys.layout.data_dir.display().to_string());
        for s in v["steps"].as_array().unwrap() {
            let o = s.as_object().unwrap();
            assert_eq!(o.keys().collect::<Vec<_>>(), ["detail", "name", "status"]);
            assert!(["ok", "skip", "fail"].contains(&o["status"].as_str().unwrap()));
        }
        let secrets: Vec<&str> = v["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        assert_eq!(secrets.len(), 2, "{secrets:?}");
        let all = format!(
            "{text}\n{}\n{}",
            serde_json::to_string(&v).unwrap(),
            r.summary_text()
        );
        for s in &secrets {
            let value = std::fs::read_to_string(s).unwrap();
            assert!(value.trim().len() > 20);
            assert!(
                !all.contains(value.trim()),
                "the content of {s} was printed"
            );
        }
        for t in std::fs::read_to_string(sys.root.join("etc/shield/canary.txt"))
            .unwrap()
            .lines()
            .filter(|l| l.starts_with("CANARY-"))
        {
            assert!(!all.contains(t));
        }
    }

    /// `--tls-cert` / `--tls-key` must parse and belong together.
    #[test]
    fn tls_files_must_belong_together() {
        let dir = tempfile::tempdir().unwrap();
        let a = rcgen::generate_simple_self_signed(vec!["shield.corp".into()]).unwrap();
        let b = rcgen::generate_simple_self_signed(vec!["shield.corp".into()]).unwrap();
        let p = |n: &str| dir.path().join(n);
        std::fs::write(p("a.pem"), a.cert.pem()).unwrap();
        std::fs::write(p("a.key"), a.signing_key.serialize_pem()).unwrap();
        std::fs::write(p("b.key"), b.signing_key.serialize_pem()).unwrap();
        assert!(check_tls_pair(&p("a.pem"), &p("a.key")).is_ok());
        let e = check_tls_pair(&p("a.pem"), &p("b.key")).unwrap_err();
        assert!(e.contains("does not belong"), "{e}");
        let e = check_tls_pair(&p("a.key"), &p("a.key")).unwrap_err();
        assert!(e.contains("no certificate"), "{e}");
        assert!(check_tls_pair(&p("missing.pem"), &p("a.key")).is_err());
        // In the sequence: a mismatch stops the preflight.
        let sys = Sys::new();
        let mut host = Fake::new(sys.exe.clone()).with_account();
        let (cert, key) = (p("a.pem"), p("b.key"));
        let (r, text) = sys.setup(
            &mut host,
            &[
                UPSTREAM,
                &[
                    "--tls-cert",
                    cert.to_str().unwrap(),
                    "--tls-key",
                    key.to_str().unwrap(),
                ],
            ]
            .concat(),
        );
        assert_eq!(r.exit, 1);
        assert!(text.contains("[FAIL] preflight: --tls-cert"), "{text}");
    }

    #[test]
    fn timespans_like_systemd() {
        let s = |v: &str| parse_timespan(v);
        assert_eq!(s("45s"), Some(Some(Duration::from_secs(45))));
        assert_eq!(s("45"), Some(Some(Duration::from_secs(45))));
        assert_eq!(s("1min 30s"), Some(Some(Duration::from_secs(90))));
        assert_eq!(s("1m30s"), Some(Some(Duration::from_secs(90))));
        assert_eq!(s("2min"), Some(Some(Duration::from_secs(120))));
        assert_eq!(s("1h"), Some(Some(Duration::from_secs(3600))));
        assert_eq!(s("500ms"), Some(Some(Duration::from_millis(500))));
        assert_eq!(s("infinity"), Some(None));
        assert_eq!(s("0"), Some(None));
        for bad in ["", "abc", "5 parsecs", "-1s"] {
            assert_eq!(s(bad), None, "{bad}");
        }
    }

    /// `shield --check` and `shield doctor` warn when the unit that runs
    /// the configuration stops Shield before it can drain.
    #[test]
    fn a_stop_timeout_shorter_than_the_grace_is_reported() {
        let sys = Sys::new();
        sys.packaged_unit();
        std::fs::create_dir_all(sys.layout.config.parent().unwrap()).unwrap();
        let load = |grace: u64| {
            let text = format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ required: false }}\nlisten: {{ shutdown_grace_s: {grace} }}\n"
            );
            std::fs::write(&sys.layout.config, &text).unwrap();
            crate::fsafe::parse_config(&text).unwrap()
        };
        // The shipped unit (TimeoutStopSec=45s) and the default grace.
        let cfg = load(25);
        assert_eq!(
            stop_timeout_warning(&cfg, &sys.layout.config, &sys.layout),
            None
        );
        let cfg = load(60);
        let w = stop_timeout_warning(&cfg, &sys.layout.config, &sys.layout).unwrap();
        assert!(w.contains("listen.shutdown_grace_s is 60 s"), "{w}");
        assert!(w.contains("TimeoutStopSec=45s"), "{w}");
        assert!(w.contains("needs up to 65 s"), "{w}");
        assert!(
            w.contains("Lower listen.shutdown_grace_s to 40 or less"),
            "{w}"
        );
        assert!(w.contains("TimeoutStopSec=75s"), "{w}");
        // A drop-in raises it: fits.
        std::fs::create_dir_all(&sys.layout.drop_ins).unwrap();
        std::fs::write(
            sys.layout.drop_ins.join("timeout.conf"),
            "[Service]\nTimeoutStopSec=2min\n",
        )
        .unwrap();
        assert_eq!(
            stop_timeout_warning(&cfg, &sys.layout.config, &sys.layout),
            None
        );
        // Another configuration than the unit's: not its business.
        let other = sys.root.join("other.yaml");
        std::fs::write(&other, "x").unwrap();
        std::fs::remove_file(sys.layout.drop_ins.join("timeout.conf")).unwrap();
        assert_eq!(stop_timeout_warning(&cfg, &other, &sys.layout), None);
        assert!(stop_timeout_warning(&cfg, &sys.layout.config, &sys.layout).is_some());
        // No limit, or systemd's default of 90 s.
        let unit = Path::new("/u");
        assert_eq!(stop_timeout_problem(600, Some(None), unit), None);
        assert_eq!(stop_timeout_problem(80, None, unit), None);
        let w = stop_timeout_problem(86, None, unit).unwrap();
        assert!(w.contains("default stop timeout (90 s"), "{w}");
    }

    /// The shipped unit: readiness notification, no restart on a refused
    /// configuration, a start timeout that covers loading the models, a
    /// stop timeout that covers the default grace, the watchdog offered
    /// but off.
    #[test]
    fn the_shipped_unit_supervises_the_service() {
        let text = crate::init::unit_text(
            Path::new("/usr/bin/shield"),
            Path::new("/etc/shield/shield.yaml"),
            Path::new("/var/lib/shield"),
        )
        .unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for want in [
            "Type=notify",
            "NotifyAccess=main",
            "Restart=on-failure",
            "RestartPreventExitStatus=78",
            "TimeoutStartSec=300s",
            "TimeoutStopSec=45s",
            "ExecReload=/bin/kill -HUP $MAINPID",
            "#WatchdogSec=30s",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        ] {
            assert!(lines.contains(&want), "missing {want:?}");
        }
        assert!(!lines.iter().any(|l| l.starts_with("WatchdogSec=")));
        assert_eq!(
            crate::service::EX_CONFIG.to_string(),
            "78",
            "RestartPreventExitStatus= of the unit"
        );
        let u = UnitInfo::parse(std::iter::once(text.as_str()));
        assert_eq!(u.timeout_stop, Some(Some(Duration::from_secs(45))));
        assert_eq!(
            stop_timeout_problem(25, u.timeout_stop, Path::new("/u")),
            None
        );
    }

    #[test]
    fn unit_settings_are_read_like_systemd() {
        let unit = "[Unit]\nDescription=x\n[Service]\nUser=shield\nExecStart=/usr/bin/shield --config /etc/shield/shield.yaml --log-format json\nReadWritePaths=/var/lib/shield\n";
        let drop_in = "[Service]\nEnvironment=\"SHIELD_MODELS_DIR=/srv/models\" OTHER=1\nReadWritePaths=-/srv/shield\nExecStart=\nExecStart=/opt/shield/bin/shield --config=/etc/shield/prod.yaml\n";
        let u = UnitInfo::parse([unit, drop_in].into_iter());
        assert_eq!(u.exec, Some(PathBuf::from("/opt/shield/bin/shield")));
        assert_eq!(u.config, Some(PathBuf::from("/etc/shield/prod.yaml")));
        assert_eq!(u.user.as_deref(), Some("shield"));
        assert_eq!(u.models_dir, Some(PathBuf::from("/srv/models")));
        assert_eq!(
            u.rw_paths,
            [
                PathBuf::from("/var/lib/shield"),
                PathBuf::from("/srv/shield")
            ]
        );
        assert_eq!(
            parse_passwd(
                "shield:x:998:997::/nonexistent:/usr/sbin/nologin\n",
                "shield"
            ),
            Some(Account { uid: 998, gid: 997 })
        );
        assert_eq!(parse_passwd("shieldx:x:1:1::/:/bin/sh\n", "shield"), None);
        for bad in [
            "/",
            "/etc",
            "/var/lib",
            "relative/dir",
            "/etc/../etc/shield",
            "/opt",
        ] {
            assert!(dedicated(Path::new(bad)).is_err(), "{bad}");
        }
        for good in ["/etc/shield", "/var/lib/shield", "/srv/shield/data"] {
            assert!(dedicated(Path::new(good)).is_ok(), "{good}");
        }
    }
}
