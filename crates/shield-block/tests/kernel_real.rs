//! `auto_block.kernel_drop` against real nftables: Shield's command
//! runner, the `nft` binary and the kernel, end to end (sets created from
//! `deploy/kernel-drop/shield-block.nft`, IPv4 and IPv6 elements with
//! timeouts, upserts, removals, expiry, large re-syncs, a deleted table,
//! a full set, missing CAP_NET_ADMIN, restore after a restart, and packets
//! actually dropped).
//!
//! Linux only and opt-in: every real test is `#[ignore]`d and also returns
//! early unless `SHIELD_REAL_NFT=1`:
//!
//! ```sh
//! SHIELD_REAL_NFT=1 cargo test -p shield-block --test kernel_real -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Each test creates its own network namespace(s), so the host firewall is
//! never touched: as root (or with passwordless `sudo -n`) through `ip
//! netns add`, otherwise through an unprivileged user namespace (`unshare
//! -rn`). `SHIELD_REAL_NFT_NETNS=ipnetns|sudo|userns` forces a mode. On a
//! failure the test prints `nft list ruleset` and the addresses of its
//! namespaces. CI: job `kernel-drop-linux` in `.github/workflows/ci.yml`
//! (runs the test binary as root).
//!
//! Needs `nft` (nftables), `ip` (iproute2), `ping` (iputils) and
//! util-linux (`unshare`, `nsenter`, `setpriv`); with `python3` the packet
//! test also checks TCP connects.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use serde_json::Value;
use shield_block::kernel::{
    CommandRunner, Element, KernelDrop, KernelDropOptions, NftError, NftRunner, NftTarget, Op,
};
use shield_block::{AutoBlock, AutoBlockOptions};
use shield_config::{AutoBlockConfig, HistoryConfig, KernelDropConfig};
use shield_core::{
    BlockList, Category, EventKind, Finding, MemorySink, Principal, Source, Stage, Violation,
};
use shield_history::{HistoryOptions, ManualClock};

// ------------------------------------------------------------ opt-in

fn enabled() -> bool {
    std::env::var("SHIELD_REAL_NFT").is_ok_and(|v| v == "1")
}

/// Returns from the test unless `SHIELD_REAL_NFT=1`.
macro_rules! real_nft {
    () => {
        if !enabled() {
            eprintln!("skipped: set SHIELD_REAL_NFT=1 to run against real nftables (Linux)");
            return;
        }
        env_report();
    };
}

// ------------------------------------------------------------ host tools

fn find_bin(name: &str) -> Option<PathBuf> {
    let fixed = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .iter()
        .map(|d| Path::new(d).join(name));
    let path: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).map(|d| d.join(name)).collect())
        .unwrap_or_default();
    fixed.chain(path).find(|p| p.is_file())
}

fn bin(name: &str) -> String {
    let p = find_bin(name).unwrap_or_else(|| {
        panic!("`{name}` not found: install it (see the header of tests/kernel_real.rs)")
    });
    p.to_str().expect("utf-8 path").to_string()
}

fn nft_bin() -> String {
    shield_block::kernel::find_nft()
        .unwrap_or_else(|| panic!("nft not found: install nftables"))
        .to_str()
        .expect("utf-8 path")
        .to_string()
}

/// Effective uid (`/proc/self/status`).
fn euid() -> Option<u32> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn text(out: &Output) -> String {
    format!(
        "status {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    )
}

fn run_argv(argv: &[String]) -> Output {
    Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run {argv:?}: {e}"))
}

fn run_argv_ok(argv: &[String]) -> String {
    let out = run_argv(argv);
    assert!(out.status.success(), "{argv:?} failed\n{}", text(&out));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Printed once per test binary: versions and the namespace mode.
fn env_report() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let nft = run_argv(&[nft_bin(), "--version".into()]);
        let uname = run_argv(&argv(&["uname", "-srm"]));
        eprintln!(
            "kernel_real: {} | {} | euid {:?} | namespace mode {:?}",
            String::from_utf8_lossy(&nft.stdout).trim(),
            String::from_utf8_lossy(&uname.stdout).trim(),
            euid(),
            mode()
        );
    });
}

// ------------------------------------------------------------ namespaces

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Root: `ip netns add` / `ip netns exec`.
    IpNetns,
    /// Not root, passwordless sudo: `sudo -n ip netns ...`.
    Sudo,
    /// Unprivileged user + network namespace (`unshare -rn`), entered
    /// with `nsenter`.
    UserNs,
}

fn mode() -> Mode {
    static MODE: OnceLock<Mode> = OnceLock::new();
    *MODE.get_or_init(|| match std::env::var("SHIELD_REAL_NFT_NETNS").as_deref() {
        Ok("ipnetns") => Mode::IpNetns,
        Ok("sudo") => Mode::Sudo,
        Ok("userns") => Mode::UserNs,
        Ok(other) => panic!("SHIELD_REAL_NFT_NETNS={other:?}: expected ipnetns, sudo or userns"),
        Err(_) if euid() == Some(0) => Mode::IpNetns,
        Err(_) if userns_works() => Mode::UserNs,
        Err(_) if sudo_works() => Mode::Sudo,
        Err(_) => panic!(
            "SHIELD_REAL_NFT=1 needs root, unprivileged user namespaces (unshare -rn) or \
             passwordless sudo, to run nft in a private network namespace"
        ),
    })
}

/// `unshare -rn nft list ruleset` works (user namespaces allowed, nft
/// usable inside).
fn userns_works() -> bool {
    let Some(unshare) = find_bin("unshare") else {
        return false;
    };
    Command::new(unshare)
        .args(["--user", "--map-root-user", "--net"])
        .arg(nft_bin())
        .args(["list", "ruleset"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn sudo_works() -> bool {
    find_bin("sudo").is_some_and(|sudo| {
        Command::new(sudo)
            .args(["-n", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Waits until a holder process has exec'd `sleep` (its namespaces exist).
fn wait_holder(child: &mut Child, what: &str) -> u32 {
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            panic!("{what}: namespace holder exited with {st}");
        }
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if comm.trim() == "sleep" {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: namespace holder not ready"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One private network namespace. Programs run inside through `prefix`.
struct Netns {
    label: String,
    prefix: Vec<String>,
    /// For `ip link ... netns <ref>`: the netns name or the holder pid.
    ns_ref: String,
    /// User-namespace mode: keeps the namespaces alive.
    holder: Option<Child>,
    /// `ip netns` mode: removes the namespace.
    delete: Option<Vec<String>>,
    /// Background programs inside (killed first on drop).
    procs: Mutex<Vec<Child>>,
    dir: tempfile::TempDir,
}

impl Netns {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        match mode() {
            Mode::IpNetns | Mode::Sudo => {
                let sudo: Vec<String> = if mode() == Mode::Sudo {
                    vec![bin("sudo"), "-n".into()]
                } else {
                    Vec::new()
                };
                let name = format!("shieldt-{}-{n}-{label}", std::process::id());
                let ip = bin("ip");
                let with = |rest: &[&str]| -> Vec<String> {
                    sudo.iter()
                        .cloned()
                        .chain(std::iter::once(ip.clone()))
                        .chain(rest.iter().map(|s| s.to_string()))
                        .collect()
                };
                run_argv_ok(&with(&["netns", "add", &name]));
                Self::finish(Self {
                    label: label.into(),
                    prefix: with(&["netns", "exec", &name]),
                    ns_ref: name.clone(),
                    holder: None,
                    delete: Some(with(&["netns", "del", &name])),
                    procs: Mutex::new(Vec::new()),
                    dir: tempfile::tempdir().unwrap(),
                })
            }
            Mode::UserNs => {
                let mut holder = Command::new(bin("unshare"))
                    .args(["--user", "--map-root-user", "--net"])
                    .arg(bin("sleep"))
                    .arg("3600")
                    .stdin(Stdio::null())
                    .spawn()
                    .expect("unshare");
                let pid = wait_holder(&mut holder, label);
                Self::finish(Self::userns(label, pid, holder))
            }
        }
    }

    fn userns(label: &str, pid: u32, holder: Child) -> Self {
        let pid = pid.to_string();
        Self {
            label: label.into(),
            prefix: vec![
                bin("nsenter"),
                "--target".into(),
                pid.clone(),
                "--user".into(),
                "--net".into(),
                "--preserve-credentials".into(),
            ],
            ns_ref: pid,
            holder: Some(holder),
            delete: None,
            procs: Mutex::new(Vec::new()),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    /// A second namespace that can be linked to this one with a veth pair
    /// (user-namespace mode: inside the same user namespace).
    fn peer(&self, label: &str) -> Self {
        match mode() {
            Mode::IpNetns | Mode::Sudo => Self::new(label),
            Mode::UserNs => {
                let owner = self.ns_ref.clone();
                let mut holder = Command::new(bin("nsenter"))
                    .args(["--target", &owner, "--user", "--preserve-credentials"])
                    .arg(bin("unshare"))
                    .arg("--net")
                    .arg(bin("sleep"))
                    .arg("3600")
                    .stdin(Stdio::null())
                    .spawn()
                    .expect("nsenter unshare");
                let pid = wait_holder(&mut holder, label);
                Self::finish(Self::userns(label, pid, holder))
            }
        }
    }

    /// Loopback up, IPv6 on without duplicate address detection (so
    /// addresses are usable at once).
    fn finish(self) -> Self {
        self.ip(&["link", "set", "lo", "up"]);
        let out = self.run(
            &bin("sysctl"),
            &[
                "-qw",
                "net.ipv6.conf.all.disable_ipv6=0",
                "net.ipv6.conf.default.disable_ipv6=0",
                "net.ipv6.conf.all.accept_dad=0",
                "net.ipv6.conf.default.accept_dad=0",
            ],
        );
        if !out.status.success() {
            eprintln!("[{}] sysctl (ignored): {}", self.label, text(&out));
        }
        self
    }

    fn cmd(&self, program: &str, args: &[&str]) -> Command {
        let mut c = Command::new(&self.prefix[0]);
        c.args(&self.prefix[1..]).arg(program).args(args);
        c
    }

    fn run(&self, program: &str, args: &[&str]) -> Output {
        self.cmd(program, args)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("[{}] cannot run {program}: {e}", self.label))
    }

    fn run_ok(&self, program: &str, args: &[&str]) -> String {
        let out = self.run(program, args);
        assert!(
            out.status.success(),
            "[{}] {program} {args:?} failed\n{}",
            self.label,
            text(&out)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn ip(&self, args: &[&str]) -> String {
        self.run_ok(&bin("ip"), args)
    }

    /// `nft <args>` (argument vector), stdout or the failure text.
    fn nft(&self, args: &[&str]) -> Result<String, String> {
        let out = self.run(&nft_bin(), args);
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(text(&out))
        }
    }

    fn nft_ok(&self, args: &[&str]) -> String {
        self.nft(args)
            .unwrap_or_else(|e| panic!("[{}] nft {args:?} failed\n{e}", self.label))
    }

    /// `nft -f -` with `script` on stdin.
    fn nft_script_ok(&self, script: &str) {
        let mut child = self
            .cmd(&nft_bin(), &["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("nft");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "[{}] nft -f - failed for\n{script}\n{}",
            self.label,
            text(&out)
        );
    }

    /// Loads the shipped ruleset (twice: it must be idempotent).
    fn load_deploy_ruleset(&self) {
        let file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/kernel-drop/shield-block.nft")
            .canonicalize()
            .expect("deploy/kernel-drop/shield-block.nft");
        let file = file.to_str().unwrap();
        self.nft_ok(&["-c", "-f", file]);
        self.nft_ok(&["-f", file]);
        self.nft_ok(&["-f", file]);
    }

    /// A wrapper that runs nft inside this namespace, for [`CommandRunner`]
    /// (which clears the environment, so every path is absolute).
    fn wrapper(&self, name: &str, extra: &[String]) -> PathBuf {
        let mut line = String::from("exec");
        for part in self.prefix.iter().chain(extra).chain([&nft_bin()]) {
            assert!(!part.contains('\''), "{part:?}");
            line.push_str(&format!(" '{part}'"));
        }
        let p = self.dir.path().join(name);
        // Written by a child process, not by this one: a descriptor open
        // for writing here would be inherited by children that other test
        // threads fork at that moment, and executing the script meanwhile
        // fails with ETXTBSY ("Text file busy").
        let mut sh = std::process::Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(&p)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(
            &mut sh.stdin.take().unwrap(),
            format!("#!/bin/sh\n{line} \"$@\"\n").as_bytes(),
        )
        .unwrap();
        assert!(sh.wait().unwrap().success(), "writing {}", p.display());
        p
    }

    /// Shield's real runner (`nft -f -`, commands on stdin), inside this
    /// namespace. The timeout is generous for slow CI machines.
    fn runner(&self) -> CommandRunner {
        CommandRunner::new(self.wrapper("nft", &[])).with_timeout(Duration::from_secs(20))
    }

    /// Like [`Self::runner`], but nft runs without any capability.
    fn runner_without_caps(&self) -> CommandRunner {
        let extra = vec![
            bin("setpriv"),
            "--inh-caps=-all".into(),
            "--bounding-set=-all".into(),
            "--".into(),
        ];
        CommandRunner::new(self.wrapper("nft-nocaps", &extra)).with_timeout(Duration::from_secs(20))
    }

    /// [`Self::runner`] for a [`KernelDrop`] worker, printing failures.
    fn kd_runner(&self) -> Arc<dyn NftRunner> {
        Arc::new(Logged {
            inner: self.runner(),
            label: self.label.clone(),
        })
    }

    /// `nft -j list set <family> <table> <set>`.
    fn set(&self, family: &str, table: &str, set: &str) -> SetDump {
        let json = self.nft_ok(&["-j", "list", "set", family, table, set]);
        parse_set(&json).unwrap_or_else(|e| panic!("{e}\n{json}"))
    }

    fn shield_v4(&self) -> SetDump {
        self.set("inet", "shield", "shield_block")
    }

    fn shield_v6(&self) -> SetDump {
        self.set("inet", "shield", "shield_block6")
    }

    /// Starts a background program inside (killed on drop; `ip netns
    /// exec` and `nsenter` exec it, so the kill reaches it directly).
    fn spawn_bg(&self, program: &str, args: &[&str]) -> std::process::ChildStdout {
        let mut child = self
            .cmd(program, args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .expect("background program");
        let out = child.stdout.take().unwrap();
        self.procs.lock().unwrap().push(child);
        out
    }

    /// One ping from `src` to `dst` got an answer.
    fn ping(&self, src: &str, dst: &str) -> bool {
        let mut args = vec!["-n", "-c", "1", "-W", "2", "-I", src, dst];
        if dst.contains(':') {
            args.insert(0, "-6");
        }
        self.run(&bin("ping"), &args).status.success()
    }

    fn assert_reachable(&self, src: &str, dst: &str) {
        for attempt in 1..=5 {
            if self.ping(src, dst) {
                return;
            }
            eprintln!(
                "[{}] ping {src} -> {dst}: no answer (attempt {attempt})",
                self.label
            );
        }
        panic!("[{}] {dst} unreachable from {src}", self.label);
    }

    fn assert_unreachable(&self, src: &str, dst: &str) {
        assert!(
            !self.ping(src, dst),
            "[{}] {dst} answered a ping from {src}, which is in the drop set",
            self.label
        );
    }

    fn diagnostics(&self) {
        eprintln!("---- [{}] diagnostics", self.label);
        match self.nft(&["list", "ruleset"]) {
            Ok(s) => eprintln!("nft list ruleset:\n{s}"),
            Err(e) => eprintln!("nft list ruleset failed: {e}"),
        }
        let out = self.run(&bin("ip"), &["-br", "addr"]);
        eprintln!("ip -br addr:\n{}", String::from_utf8_lossy(&out.stdout));
    }
}

impl Drop for Netns {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.diagnostics();
        }
        for mut p in self.procs.lock().unwrap().drain(..) {
            let _ = p.kill();
            let _ = p.wait();
        }
        if let Some(del) = &self.delete {
            let out = run_argv(del);
            if !out.status.success() {
                eprintln!(
                    "[{}] cannot delete the namespace: {}",
                    self.label,
                    text(&out)
                );
            }
        }
        if let Some(h) = &mut self.holder {
            let _ = h.kill();
            let _ = h.wait();
        }
    }
}

/// Shield's runner, printing every failed invocation with its input: the
/// worker reports failures only through `tracing`, which tests do not show.
struct Logged {
    inner: CommandRunner,
    label: String,
}

#[async_trait::async_trait]
impl NftRunner for Logged {
    async fn run(&self, args: Vec<String>) -> Result<(), NftError> {
        let script = shield_block::kernel::nft_script(&args).unwrap_or_default();
        let result = self.inner.run(args).await;
        if let Err(e) = &result {
            let lines: Vec<&str> = script.lines().collect();
            let shown = lines.len().min(12);
            eprintln!(
                "[{}] nft failed: {e}
  input ({} lines, first {shown}):
    {}",
                self.label,
                lines.len(),
                lines[..shown].join("\n    ")
            );
        }
        result
    }
}

/// Links `a` and `b` with a veth pair (`a_if` in `a`, `b_if` in `b`), up.
fn veth(a: &Netns, a_if: &str, b: &Netns, b_if: &str) {
    a.ip(&[
        "link", "add", a_if, "type", "veth", "peer", "name", b_if, "netns", &b.ns_ref,
    ]);
    a.ip(&["link", "set", a_if, "up"]);
    b.ip(&["link", "set", b_if, "up"]);
}

// ------------------------------------------------------------ nft JSON

/// One element of `nft -j list set`, normalised: the address or prefix as
/// an [`IpNet`] string (`192.0.2.7/32`, `2001:db8:1:2::/64`), or `a-b` for
/// a range.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Elem {
    net: String,
    /// Seconds (nft prints element timeouts in seconds).
    timeout: Option<u64>,
    expires: Option<u64>,
}

#[derive(Debug, Default)]
struct SetDump {
    flags: Vec<String>,
    elems: Vec<Elem>,
}

impl SetDump {
    fn get(&self, e: &Element) -> Option<&Elem> {
        let want = e.net().to_string();
        self.elems.iter().find(|x| x.net == want)
    }

    fn has(&self, e: &Element) -> bool {
        self.get(e).is_some()
    }

    fn nets(&self) -> BTreeSet<String> {
        self.elems.iter().map(|e| e.net.clone()).collect()
    }
}

fn canonical(s: &str) -> String {
    if let Ok(n) = s.parse::<IpNet>() {
        return n.trunc().to_string();
    }
    if let Ok(a) = s.parse::<IpAddr>() {
        return IpNet::from(a).to_string();
    }
    s.to_string()
}

fn value_net(v: &Value) -> Result<String, String> {
    match v {
        Value::String(s) => Ok(canonical(s)),
        Value::Object(o) if o.contains_key("prefix") => {
            let p = &o["prefix"];
            let addr = p["addr"].as_str().ok_or("prefix without addr")?;
            let len = p["len"].as_u64().ok_or("prefix without len")?;
            Ok(canonical(&format!("{addr}/{len}")))
        }
        Value::Object(o) if o.contains_key("range") => {
            let r = o["range"].as_array().ok_or("range is not an array")?;
            let a = r.first().and_then(Value::as_str).ok_or("range start")?;
            let b = r.get(1).and_then(Value::as_str).ok_or("range end")?;
            Ok(format!("{a}-{b}"))
        }
        other => Err(format!("unexpected element value {other}")),
    }
}

/// `"x"`, `{"prefix": ..}`, `{"range": ..}`, or any of them wrapped as
/// `{"elem": {"val": .., "timeout": s, "expires": s}}` (an element with a
/// timeout, comment or counter).
fn parse_elem(v: &Value) -> Result<Elem, String> {
    if let Some(inner) = v.get("elem") {
        let mut e = parse_elem(&inner["val"])?;
        e.timeout = inner.get("timeout").and_then(Value::as_u64);
        e.expires = inner.get("expires").and_then(Value::as_u64);
        return Ok(e);
    }
    Ok(Elem {
        net: value_net(v)?,
        timeout: None,
        expires: None,
    })
}

/// Parses `nft -j list set` output (nft 0.9.x .. 1.1.x): the `set` object
/// of the `nftables` array; `flags` as an array or a single string; no
/// `elem` key when the set is empty.
fn parse_set(json: &str) -> Result<SetDump, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| format!("not JSON: {e}"))?;
    let items = v["nftables"].as_array().ok_or("no nftables array")?;
    let set = items
        .iter()
        .find_map(|i| i.get("set"))
        .ok_or("no set object")?;
    let flags = match set.get("flags") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    };
    let elems = match set.get("elem") {
        Some(Value::Array(a)) => a.iter().map(parse_elem).collect::<Result<_, _>>()?,
        Some(other) => vec![parse_elem(other)?],
        None => Vec::new(),
    };
    Ok(SetDump { flags, elems })
}

/// Packet counters of the rules of `nft -j list chain` (one per rule with
/// a `counter` statement).
fn rule_counters(json: &str) -> Vec<u64> {
    let v: Value = serde_json::from_str(json).expect("nft JSON");
    v["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i.get("rule"))
        .filter_map(|r| {
            r["expr"]
                .as_array()?
                .iter()
                .find_map(|x| x.get("counter")?.get("packets")?.as_u64())
        })
        .collect()
}

// ------------------------------------------------------------ Shield side

const BASE: &str = r#"
never_block_ip: []
trusted_proxies: []
instant_triggers: [special_token_injection]
escalation: [10m, 1h, 24h, manual]
window: 24h
identity_priority: [ip]
shared_ip_policy: block
"#;

fn kd_cfg(ipset: &str) -> KernelDropConfig {
    KernelDropConfig {
        enabled: true,
        ipset: ipset.into(),
        after_level: 1,
        ..Default::default()
    }
}

fn opts(events: Option<Arc<MemorySink>>) -> KernelDropOptions {
    KernelDropOptions {
        events: events.map(|e| e as Arc<dyn shield_core::EventSink>),
        // Only explicit re-syncs unless a test asks for the periodic one.
        resync_interval: Some(Duration::ZERO),
        retry_backoff: Duration::from_secs(60),
        ..Default::default()
    }
}

fn target() -> NftTarget {
    NftTarget::parse("shield_block").unwrap()
}

fn el(s: &str) -> Element {
    target().element(s.parse().unwrap(), 64).unwrap()
}

fn add(e: Element, secs: Option<u64>) -> Op {
    Op::Add {
        element: e,
        timeout: secs.map(Duration::from_secs),
    }
}

fn attack(ip: &str) -> Violation {
    let mut source = Source::from_peer(ip.parse::<IpAddr>().unwrap());
    source.key_id = Some("k".into());
    Violation {
        request_id: None,
        stage: Stage::RequestPrompt,
        source,
        findings: vec![Finding::deterministic(
            "rules",
            "special_token_injection",
            Category::SpecialTokenInjection,
        )],
        enforced: true,
    }
}

fn assert_no_failures(kd: &KernelDrop) {
    let c = kd.counters();
    assert_eq!(
        c.commands_failed, 0,
        "nft invocations failed: {c:?} (see the log above)"
    );
}

async fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?} waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Element timeouts: exact for IPv4; for IPv6 interval elements exact when
/// this nft lists them (some older releases do not), the expiry checks
/// cover the behaviour either way.
fn assert_timeout(set: &SetDump, e: &Element, secs: Option<u64>) {
    let got = set.get(e).unwrap_or_else(|| panic!("{e} missing: {set:?}"));
    match (e.is_v6(), got.timeout, secs) {
        (true, None, Some(s)) => {
            eprintln!("note: nft lists no timeout for interval element {e} (expected {s}s)")
        }
        _ => assert_eq!(got.timeout, secs, "timeout of {e}: {got:?}"),
    }
}

// ------------------------------------------------------------ tests

/// Upserts, timeouts, removals of missing elements and expiry, through
/// Shield's runner (`nft -f -`) on the shipped ruleset, IPv4 and IPv6.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real nftables: needs Linux, SHIELD_REAL_NFT=1"]
async fn sets_upsert_timeouts_removals_and_expiry() {
    real_nft!();
    let ns = Netns::new("sets");
    ns.load_deploy_ruleset();
    let v4 = ns.shield_v4();
    let v6 = ns.shield_v6();
    assert!(v4.flags.iter().any(|f| f == "timeout"), "{v4:?}");
    assert!(v4.elems.is_empty(), "{v4:?}");
    assert!(
        ["interval", "timeout"]
            .iter()
            .all(|f| v6.flags.iter().any(|x| x == f)),
        "{v6:?}"
    );
    // The rules are not duplicated by loading the file twice.
    let chain = ns.nft_ok(&["-j", "list", "chain", "inet", "shield", "input"]);
    assert_eq!(rule_counters(&chain).len(), 2, "{chain}");

    let kd = KernelDrop::spawn(&kd_cfg("shield_block"), ns.kd_runner(), opts(None)).unwrap();
    assert!(kd.try_resync(Vec::new()));
    kd.idle().await;
    assert_no_failures(&kd);

    let timed = [el("192.0.2.1"), el("2001:db8:1::1")];
    let to_forever = [el("192.0.2.2"), el("2001:db8:2::1")];
    let to_timed = [el("192.0.2.3"), el("2001:db8:3::1")];
    let removed = [el("192.0.2.4"), el("2001:db8:4::1")];
    let never_added = [el("192.0.2.5"), el("2001:db8:5::1")];
    let phase1 = Instant::now();
    for e in timed {
        kd.submit(add(e, Some(600)));
    }
    for e in to_forever {
        kd.submit(add(e, Some(6)));
    }
    for e in to_timed.into_iter().chain(removed) {
        kd.submit(add(e, None));
    }
    kd.idle().await;
    assert_no_failures(&kd);
    let (v4, v6) = (ns.shield_v4(), ns.shield_v6());
    for e in timed {
        let set = if e.is_v6() { &v6 } else { &v4 };
        assert_timeout(set, &e, Some(600));
        let got = set.get(&e).unwrap();
        assert!(got.expires.is_none_or(|x| x <= 600), "{got:?}");
    }
    for e in to_timed {
        let set = if e.is_v6() { &v6 } else { &v4 };
        assert_timeout(set, &e, None);
    }
    for e in to_forever {
        let set = if e.is_v6() { &v6 } else { &v4 };
        assert_timeout(set, &e, Some(6));
    }
    assert_eq!(v6.get(&timed[1]).unwrap().net, "2001:db8:1::/64");

    // Upserts of existing elements replace the timeout (a plain `add`
    // would keep the old one); removing a missing element is not an error.
    for e in timed {
        kd.submit(add(e, Some(1200)));
    }
    for e in to_forever {
        kd.submit(add(e, None));
    }
    for e in to_timed {
        kd.submit(add(e, Some(3)));
    }
    for e in removed.into_iter().chain(never_added) {
        kd.submit(Op::Remove { element: e });
    }
    kd.idle().await;
    assert_no_failures(&kd);
    let (v4, v6) = (ns.shield_v4(), ns.shield_v6());
    for e in timed {
        assert_timeout(if e.is_v6() { &v6 } else { &v4 }, &e, Some(1200));
    }
    for e in removed.into_iter().chain(never_added) {
        let set = if e.is_v6() { &v6 } else { &v4 };
        assert!(!set.has(&e), "{e} still present: {set:?}");
    }

    // Expiry in the kernel: the 3 s elements go; the former 6 s ones that
    // became indefinite stay past their old timeout.
    let wake = (phase1 + Duration::from_secs(8)).max(Instant::now() + Duration::from_secs(4));
    tokio::time::sleep_until(tokio::time::Instant::from_std(wake)).await;
    let (v4, v6) = (ns.shield_v4(), ns.shield_v6());
    for e in to_timed {
        let set = if e.is_v6() { &v6 } else { &v4 };
        assert!(!set.has(&e), "{e} did not expire: {set:?}");
    }
    for e in to_forever.into_iter().chain(timed) {
        let set = if e.is_v6() { &v6 } else { &v4 };
        assert!(set.has(&e), "{e} vanished: {set:?}");
    }
    assert_timeout(&v4, &to_forever[0], None);

    // Removing timed and indefinite elements.
    for e in timed.into_iter().chain(to_forever) {
        kd.submit(Op::Remove { element: e });
    }
    kd.idle().await;
    assert_no_failures(&kd);
    assert!(ns.shield_v4().elems.is_empty(), "{:?}", ns.shield_v4());
    assert!(ns.shield_v6().elems.is_empty(), "{:?}", ns.shield_v6());
}

/// A re-sync of thousands of elements (several invocations of
/// `RESYNC_CHUNK`, far beyond a comfortable command line) replaces the
/// set contents.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real nftables: needs Linux, SHIELD_REAL_NFT=1"]
async fn large_resync_replaces_the_sets() {
    real_nft!();
    let ns = Netns::new("bulk");
    ns.load_deploy_ruleset();
    ns.nft_ok(&[
        "add",
        "element",
        "inet",
        "shield",
        "shield_block",
        "{",
        "198.51.100.1",
        "}",
    ]);
    let kd = KernelDrop::spawn(&kd_cfg("shield_block"), ns.kd_runner(), opts(None)).unwrap();
    let t = target();
    let mut entries = Vec::new();
    for i in 0..3000u32 {
        let ip = std::net::Ipv4Addr::from(0x0a40_0000 + i);
        let timeout = (i % 2 == 0).then(|| Duration::from_secs(3600));
        entries.push((Element::V4(ip), timeout));
    }
    for i in 0..1000u32 {
        // Separate (not adjacent) /64 networks.
        let ip: IpAddr = format!("2001:db8:{:x}:{:x}::7", 0x1000 + i / 100, (i % 100) * 2)
            .parse()
            .unwrap();
        let timeout = (i % 2 == 1).then(|| Duration::from_secs(3600));
        entries.push((t.element(ip, 64).unwrap(), timeout));
    }
    let started = Instant::now();
    assert!(kd.try_resync(entries.clone()));
    kd.idle().await;
    eprintln!(
        "re-sync of {} elements: {:?}",
        entries.len(),
        started.elapsed()
    );
    assert_no_failures(&kd);
    let (v4, v6) = (ns.shield_v4(), ns.shield_v6());
    assert_eq!(v4.elems.len(), 3000);
    assert_eq!(v6.elems.len(), 1000);
    assert!(!v4.nets().contains("198.51.100.1/32"), "flushed first");
    let want: BTreeSet<String> = entries.iter().map(|(e, _)| e.net().to_string()).collect();
    let got: BTreeSet<String> = v4.nets().union(&v6.nets()).cloned().collect();
    assert_eq!(got, want);
    assert_timeout(&v4, &entries[0].0, Some(3600));
    assert_timeout(&v4, &entries[1].0, None);

    // A second re-sync with a smaller snapshot drops the rest.
    assert!(kd.try_resync(entries[..10].to_vec()));
    kd.idle().await;
    assert_no_failures(&kd);
    assert_eq!(ns.shield_v4().elems.len(), 10);
    assert!(ns.shield_v6().elems.is_empty());
}

/// A firewall reload that deletes the table (firewalld, `nft -f
/// /etc/nftables.conf` starting with `flush ruleset`): changes fail and
/// are reported, and once the ruleset is back the worker's re-sync from
/// its mirror restores every element, including the one that failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real nftables: needs Linux, SHIELD_REAL_NFT=1"]
async fn resync_restores_the_sets_after_the_table_was_deleted() {
    real_nft!();
    let ns = Netns::new("reload");
    ns.load_deploy_ruleset();
    let events = Arc::new(MemorySink::new());
    let kd = KernelDrop::spawn(
        &kd_cfg("shield_block"),
        ns.kd_runner(),
        KernelDropOptions {
            retry_backoff: Duration::from_millis(200),
            resync_interval: Some(Duration::from_secs(2)),
            ..opts(Some(events.clone()))
        },
    )
    .unwrap();
    let (a, b, n6) = (el("192.0.2.10"), el("192.0.2.11"), el("2001:db8:10::1"));
    assert!(kd.try_resync(vec![(a, None), (n6, Some(Duration::from_secs(600)))]));
    kd.idle().await;
    assert_no_failures(&kd);
    assert!(ns.shield_v4().has(&a) && ns.shield_v6().has(&n6));

    ns.nft_ok(&["delete", "table", "inet", "shield"]);
    let err = ns
        .runner()
        .run(target().list_args("shield_block"))
        .await
        .unwrap_err();
    eprintln!("missing table: {err}");
    assert!(err.is_missing(), "{err}");
    kd.submit(add(b, None));
    kd.idle().await;
    assert!(kd.counters().commands_failed >= 1, "{:?}", kd.counters());
    let evs = events.events();
    assert_eq!(evs.len(), 1, "one event per failure streak");
    assert_eq!(evs[0].kind, EventKind::SystemDegraded);
    eprintln!("event: {:?}", evs[0].reason_text);

    ns.load_deploy_ruleset();
    wait_until(
        "the re-sync after the reload",
        Duration::from_secs(30),
        || {
            let v4 = ns.shield_v4();
            v4.has(&a) && v4.has(&b) && ns.shield_v6().has(&n6)
        },
    )
    .await;
    assert!(kd.counters().repairs >= 1, "{:?}", kd.counters());

    // An external flush (sets emptied, table kept) is repaired by the
    // periodic re-sync without any new block.
    ns.nft_ok(&["flush", "set", "inet", "shield", "shield_block"]);
    wait_until("the periodic re-sync", Duration::from_secs(30), || {
        ns.shield_v4().has(&a)
    })
    .await;
}

/// A full set (`size 2`) and nft without CAP_NET_ADMIN: the invocation
/// fails as one transaction (nothing half-applied), the worker keeps
/// running and reports one `system.degraded` event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real nftables: needs Linux, SHIELD_REAL_NFT=1"]
async fn full_set_and_missing_capability_fail_cleanly() {
    real_nft!();
    let ns = Netns::new("errors");
    ns.nft_script_ok(
        "table inet shieldfull {\n\
         \tset blk { type ipv4_addr; flags timeout; size 2; }\n\
         \tset blk6 { type ipv6_addr; flags interval, timeout; }\n\
         }\n",
    );
    let set = || ns.set("inet", "shieldfull", "blk");
    let t = NftTarget::parse("inet shieldfull blk").unwrap();
    let e = |s: &str| t.element(s.parse().unwrap(), 64).unwrap();
    let events = Arc::new(MemorySink::new());
    let kd = KernelDrop::spawn(
        &kd_cfg("inet shieldfull blk"),
        ns.kd_runner(),
        opts(Some(events.clone())),
    )
    .unwrap();
    assert!(kd.try_resync(vec![(e("192.0.2.21"), None), (e("192.0.2.22"), None)]));
    kd.idle().await;
    assert_no_failures(&kd);
    assert_eq!(set().elems.len(), 2);

    kd.submit(add(e("192.0.2.23"), Some(600)));
    kd.idle().await;
    assert_eq!(kd.counters().commands_failed, 1);
    let after = set();
    assert_eq!(
        after.nets(),
        BTreeSet::from(["192.0.2.21/32".to_string(), "192.0.2.22/32".to_string()]),
        "{after:?}"
    );
    assert_eq!(events.events().len(), 1);
    assert!(kd.resync_pending());
    let err = ns
        .runner()
        .run(t.batch_args(&[add(e("192.0.2.23"), None)]))
        .await
        .unwrap_err();
    eprintln!("full set: {err}");
    assert!(
        matches!(err, NftError::Failed { .. }) && !err.is_permission(),
        "{err}"
    );

    // No capability: EPERM, reported with the CAP_NET_ADMIN hint.
    let nocaps = ns.runner_without_caps();
    let err = nocaps.run(t.list_args("blk")).await.unwrap_err();
    eprintln!("without CAP_NET_ADMIN: {err}");
    assert!(err.is_permission(), "{err}");
    let events = Arc::new(MemorySink::new());
    let kd = KernelDrop::spawn(
        &kd_cfg("inet shieldfull blk"),
        Arc::new(Logged {
            inner: nocaps,
            label: "errors/nocaps".into(),
        }),
        opts(Some(events.clone())),
    )
    .unwrap();
    assert!(kd.try_resync(vec![(e("192.0.2.24"), None)]));
    kd.submit(Op::Remove {
        element: e("192.0.2.21"),
    });
    kd.idle().await;
    assert_eq!(kd.counters().commands_failed, 2, "{:?}", kd.counters());
    let evs = events.events();
    assert_eq!(evs.len(), 1);
    let reason = evs[0].reason_text.clone().unwrap_or_default();
    assert!(reason.contains("CAP_NET_ADMIN"), "{reason}");
    assert_eq!(
        set().elems.len(),
        2,
        "nothing changed without the capability"
    );
}

/// `ipset: "ip <table> <set>"` and `"ip6 <table> <set>"`: single-family
/// tables, only the matching set is touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real nftables: needs Linux, SHIELD_REAL_NFT=1"]
async fn ip_and_ip6_family_tables() {
    real_nft!();
    let ns = Netns::new("families");
    ns.nft_script_ok(
        "table ip shield4 {\n\tset blk { type ipv4_addr; flags timeout; }\n}\n\
         table ip6 shield6 {\n\tset blk6 { type ipv6_addr; flags interval, timeout; }\n}\n",
    );
    for (ipset, family, table, set, addr) in [
        ("ip shield4 blk", "ip", "shield4", "blk", "192.0.2.44"),
        (
            "ip6 shield6 blk",
            "ip6",
            "shield6",
            "blk6",
            "2001:db8:44::1",
        ),
    ] {
        let t = NftTarget::parse(ipset).unwrap();
        let e = t.element(addr.parse().unwrap(), 64).unwrap();
        let kd = KernelDrop::spawn(&kd_cfg(ipset), ns.kd_runner(), opts(None)).unwrap();
        assert!(kd.try_resync(vec![(e, Some(Duration::from_secs(600)))]));
        kd.idle().await;
        assert_no_failures(&kd);
        assert_timeout(&ns.set(family, table, set), &e, Some(600));
        kd.submit(Op::Remove { element: e });
        kd.idle().await;
        assert_no_failures(&kd);
        assert!(ns.set(family, table, set).elems.is_empty());
    }
}

/// Restart: an automatic IP block that qualified for kernel drop (direct
/// attack) is persisted with its eligibility, and `restore()` +
/// `kernel_drop_resync()` put it back into sets that came back empty
/// (reboot), with the remaining block time as timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real nftables: needs Linux, SHIELD_REAL_NFT=1"]
async fn restart_restores_automatic_blocks_into_the_kernel() {
    real_nft!();
    let ns = Netns::new("restart");
    ns.load_deploy_ruleset();
    let dir = tempfile::tempdir().unwrap();
    let hcfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    let clock = ManualClock::fixed();
    let hopts = || HistoryOptions {
        retention_interval: None,
        clock: Arc::new(clock.clone()),
        ..Default::default()
    };
    let c: AutoBlockConfig = serde_yaml::from_str(BASE).unwrap();
    let ab_opts = || AutoBlockOptions {
        clock: Arc::new(clock.clone()),
        ..Default::default()
    };
    let (v4, v6) = (el("192.0.2.50"), el("2001:db8:50::7"));
    {
        let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
        let kd = KernelDrop::spawn(&kd_cfg("shield_block"), ns.kd_runner(), opts(None)).unwrap();
        let b = AutoBlock::with_options(&c, Some(sink.clone()), ab_opts()).with_kernel_drop(kd);
        assert!(b.kernel_drop_resync());
        for ip in ["192.0.2.50", "2001:db8:50::7"] {
            b.record_violation(&attack(ip)).await.expect("blocked");
        }
        b.kernel_drop().unwrap().idle().await;
        assert_no_failures(b.kernel_drop().unwrap());
        assert_timeout(&ns.shield_v4(), &v4, Some(600));
        assert!(ns.shield_v6().has(&v6));
        sink.flush().await.unwrap();
        handle.shutdown().await;
    }
    // Reboot: the ruleset is loaded again with empty sets.
    ns.nft_ok(&["flush", "set", "inet", "shield", "shield_block"]);
    ns.nft_ok(&["flush", "set", "inet", "shield", "shield_block6"]);
    clock.advance(Duration::from_secs(60));

    let (sink, handle) = shield_history::start_with(&hcfg, hopts()).await.unwrap();
    let kd = KernelDrop::spawn(&kd_cfg("shield_block"), ns.kd_runner(), opts(None)).unwrap();
    let b = AutoBlock::with_options(&c, Some(sink.clone()), ab_opts()).with_kernel_drop(kd);
    assert_eq!(b.restore().await.unwrap(), 2);
    assert!(b.kernel_drop_resync());
    b.kernel_drop().unwrap().idle().await;
    assert_no_failures(b.kernel_drop().unwrap());
    assert_timeout(&ns.shield_v4(), &v4, Some(540));
    assert_timeout(&ns.shield_v6(), &v6, Some(540));
    handle.shutdown().await;
}

/// Accepts and closes connections; exits by itself after two minutes, so
/// it cannot outlive the test even if the kill does not reach it (sudo).
const TCP_LISTEN: &str = r#"
import select, socket, sys, time
deadline = time.time() + 120
port = int(sys.argv[-1])
socks = []
for host in sys.argv[1:-1]:
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(64)
    socks.append(s)
print("ready", flush=True)
while time.time() < deadline:
    ready, _, _ = select.select(socks, [], [], 1)
    for s in ready:
        s.accept()[0].close()
"#;

const TCP_CONNECT: &str = r#"
import socket, sys
src, dst, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_INET6 if ":" in dst else socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3)
s.bind((src, 0))
s.connect((dst, port))
"#;

const HOST_V4: &str = "10.200.0.1";
const HOST_V6: &str = "fd00:200::1";
const BAD_V4: &str = "10.200.0.2";
const GOOD_V4: &str = "10.200.0.3";
/// Different /64 networks (Shield drops IPv6 per /64), one on-link /48.
const BAD_V6: &str = "fd00:200:0:2::2";
const GOOD_V6: &str = "fd00:200:0:3::2";
const PORT: &str = "8080";

/// The shipped ruleset really drops packets: a client namespace linked to
/// the "host" namespace by a veth pair has two IPv4 and two IPv6 source
/// addresses; after Shield blocks one of each (manual blocks through
/// `AutoBlock`, the real runner and nft), pings (and TCP connects, with
/// python3) from those fail while the others still work, the rules' drop
/// counters move, and a release restores reachability.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real nftables: needs Linux, SHIELD_REAL_NFT=1"]
async fn ruleset_drops_packets_of_listed_sources_only() {
    real_nft!();
    let host = Netns::new("host");
    let client = host.peer("client");
    host.load_deploy_ruleset();
    veth(&host, "vh", &client, "vc");
    host.ip(&["addr", "add", "10.200.0.1/24", "dev", "vh"]);
    host.ip(&["-6", "addr", "add", "fd00:200::1/48", "dev", "vh", "nodad"]);
    client.ip(&["addr", "add", "10.200.0.2/24", "dev", "vc"]);
    client.ip(&["addr", "add", "10.200.0.3/24", "dev", "vc"]);
    client.ip(&[
        "-6",
        "addr",
        "add",
        "fd00:200:0:2::2/48",
        "dev",
        "vc",
        "nodad",
    ]);
    client.ip(&[
        "-6",
        "addr",
        "add",
        "fd00:200:0:3::2/48",
        "dev",
        "vc",
        "nodad",
    ]);

    let python = find_bin("python3").map(|p| p.to_str().unwrap().to_string());
    if let Some(py) = &python {
        let out = host.spawn_bg(py, &["-c", TCP_LISTEN, HOST_V4, HOST_V6, PORT]);
        let mut line = String::new();
        BufReader::new(out).read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready", "TCP listener did not start");
    } else {
        eprintln!("python3 not found: TCP checks skipped, ping only");
    }
    let connects = |src: &str, dst: &str| -> bool {
        let py = python.as_ref().expect("python3");
        client
            .run(py, &["-c", TCP_CONNECT, src, dst, PORT])
            .status
            .success()
    };
    // No-ops without python3.
    let assert_tcp_ok = |src: &str, dst: &str| {
        if python.is_some() && !(1..=3).any(|_| connects(src, dst)) {
            panic!("TCP {src} -> {dst}:{PORT} does not connect");
        }
    };
    let assert_tcp_dropped = |src: &str, dst: &str| {
        if python.is_some() {
            assert!(
                !connects(src, dst),
                "TCP {src} -> {dst}:{PORT} connected although {src} is in the drop set"
            );
        }
    };

    // Before any block: every source reaches the host.
    for (src, dst) in [
        (BAD_V4, HOST_V4),
        (GOOD_V4, HOST_V4),
        (BAD_V6, HOST_V6),
        (GOOD_V6, HOST_V6),
    ] {
        client.assert_reachable(src, dst);
        assert_tcp_ok(src, dst);
    }

    let c: AutoBlockConfig = serde_yaml::from_str(BASE).unwrap();
    let kd = KernelDrop::spawn(&kd_cfg("shield_block"), host.kd_runner(), opts(None)).unwrap();
    let b = AutoBlock::with_options(&c, None, AutoBlockOptions::default()).with_kernel_drop(kd);
    assert!(b.kernel_drop_resync());
    for ip in [BAD_V4, BAD_V6] {
        b.block_manual(Principal::Ip(ip.parse().unwrap()), None, "test", None);
    }
    b.kernel_drop().unwrap().idle().await;
    assert_no_failures(b.kernel_drop().unwrap());
    assert!(host.shield_v4().has(&el(BAD_V4)));
    assert_eq!(
        host.shield_v6().nets(),
        BTreeSet::from(["fd00:200:0:2::/64".to_string()])
    );
    assert!(b
        .is_blocked(&Source::from_peer(BAD_V4.parse().unwrap()))
        .await
        .is_some());

    for (bad, good, dst) in [(BAD_V4, GOOD_V4, HOST_V4), (BAD_V6, GOOD_V6, HOST_V6)] {
        client.assert_reachable(good, dst);
        client.assert_unreachable(bad, dst);
        assert_tcp_ok(good, dst);
        assert_tcp_dropped(bad, dst);
    }
    let chain = host.nft_ok(&["-j", "list", "chain", "inet", "shield", "input"]);
    let counters = rule_counters(&chain);
    assert_eq!(counters.len(), 2, "{chain}");
    assert!(
        counters.iter().all(|n| *n > 0),
        "both drop rules matched: {chain}"
    );

    // Released: reachable again.
    for ip in [BAD_V4, BAD_V6] {
        b.release(&Principal::Ip(ip.parse().unwrap()), "test", None)
            .expect("was blocked");
    }
    b.kernel_drop().unwrap().idle().await;
    assert_no_failures(b.kernel_drop().unwrap());
    assert!(host.shield_v4().elems.is_empty() && host.shield_v6().elems.is_empty());
    for (src, dst) in [(BAD_V4, HOST_V4), (BAD_V6, HOST_V6)] {
        client.assert_reachable(src, dst);
        assert_tcp_ok(src, dst);
    }
}

// ------------------------------------------------------------ always run

/// The JSON parser of these tests, on listings in the shapes of nft 0.9.x
/// .. 1.1.x (runs everywhere, without nft).
#[test]
fn nft_json_listings_parse() {
    let v4 = r#"{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "shield_block", "table": "shield", "type": "ipv4_addr", "handle": 2, "flags": ["timeout"], "elem": [{"elem": {"val": "192.0.2.7", "timeout": 600, "expires": 597}}, "192.0.2.8"]}}]}"#;
    let s = parse_set(v4).unwrap();
    assert_eq!(s.flags, vec!["timeout"]);
    assert_eq!(
        s.elems,
        vec![
            Elem {
                net: "192.0.2.7/32".into(),
                timeout: Some(600),
                expires: Some(597)
            },
            Elem {
                net: "192.0.2.8/32".into(),
                timeout: None,
                expires: None
            },
        ]
    );
    assert!(s.has(&el("192.0.2.8")) && !s.has(&el("192.0.2.9")));

    let v6 = r#"{"nftables": [{"metainfo": {"version": "1.1.1", "release_name": "Commodore Bullmoose #2", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "shield_block6", "table": "shield", "type": "ipv6_addr", "handle": 3, "flags": ["interval", "timeout"], "elem": [{"elem": {"val": {"prefix": {"addr": "2001:db8:1:2::", "len": 64}}, "timeout": 600, "expires": 590}}, {"prefix": {"addr": "2001:db8:1:3::", "len": 64}}, "2001:db8::9", {"range": ["2001:db8::10", "2001:db8::20"]}]}}]}"#;
    let s = parse_set(v6).unwrap();
    assert_eq!(s.flags, vec!["interval", "timeout"]);
    assert_eq!(s.get(&el("2001:db8:1:2::5")).unwrap().timeout, Some(600));
    assert!(s.has(&el("2001:db8:1:3::1")));
    assert!(s.nets().contains("2001:db8::9/128"));
    assert!(s.nets().contains("2001:db8::10-2001:db8::20"));

    // Older releases: no metainfo schema version, a single flag as a
    // string, an empty set without `elem`.
    let old = r#"{"nftables": [{"metainfo": {"json_schema_version": 1}}, {"set": {"family": "ip", "name": "blk", "table": "f", "type": "ipv4_addr", "handle": 1, "flags": "timeout"}}]}"#;
    let s = parse_set(old).unwrap();
    assert_eq!(s.flags, vec!["timeout"]);
    assert!(s.elems.is_empty());
    assert!(parse_set("{}").is_err());

    let chain = r#"{"nftables": [{"metainfo": {}}, {"chain": {"family": "inet", "table": "shield", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": -10, "policy": "accept"}}, {"rule": {"family": "inet", "table": "shield", "chain": "input", "handle": 4, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@shield_block"}}, {"counter": {"packets": 3, "bytes": 252}}, {"drop": null}]}}, {"rule": {"family": "inet", "table": "shield", "chain": "input", "handle": 5, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "saddr"}}, "right": "@shield_block6"}}, {"counter": {"packets": 0, "bytes": 0}}, {"drop": null}]}}]}"#;
    assert_eq!(rule_counters(chain), vec![3, 0]);
}
