//! Kernel-level drop of repeatedly blocked IPs (`auto_block.kernel_drop`,
//! docs/06) through nftables sets.
//!
//! [`crate::AutoBlock`] decides *which* addresses belong in the kernel
//! sets (see [`crate::AutoBlock::with_kernel_drop`]); this module owns the
//! nftables side: set naming, command construction, and one background
//! task that runs `nft`.
//!
//! # Set naming
//!
//! `auto_block.kernel_drop.ipset` is either a set name (`shield_block`,
//! table `inet shield`) or `"<family> <table> <set>"` (family `inet`, `ip`
//! or `ip6`). IPv4 and IPv6 need separately typed sets:
//!
//! | set | type | flags | elements |
//! |---|---|---|---|
//! | `<set>` | `ipv4_addr` | `timeout` | single addresses |
//! | `<set>6` | `ipv6_addr` | `interval, timeout` | the IPv6 block bucket (`/64` by default, see [`crate::AutoBlock::with_ipv6_prefix`]) |
//!
//! With family `ip` only the IPv4 set is managed, with `ip6` only the IPv6
//! set. `deploy/kernel-drop/shield-block.nft` creates the default table,
//! both sets and the input-chain drop rules.
//!
//! # Commands
//!
//! Commands are built as token lists ([`NftTarget::batch_args`],
//! [`NftTarget::resync_args`]). Every token is a fixed keyword, a name
//! validated by [`NftTarget::parse`] (`[A-Za-z_][A-Za-z0-9_]{0,63}`), or an
//! address / number formatted by Rust. [`CommandRunner`] spawns `nft -f -`
//! directly (never a shell) and writes the commands to its stdin, one per
//! line ([`nft_script`], which refuses any token outside that alphabet), so
//! a large batch never hits the argument-length limit and one invocation is
//! one atomic transaction. An upsert is the transaction
//!
//! ```text
//! add element inet shield shield_block { 192.0.2.7 }
//! delete element inet shield shield_block { 192.0.2.7 }
//! add element inet shield shield_block { 192.0.2.7 timeout 600s }
//! ```
//!
//! (the leading add/delete pair removes a possibly existing element without
//! failing when it does not exist, so the timeout is always replaced; this
//! works on kernels without `destroy element`). A removal is the add/delete
//! pair alone. Many operations are coalesced into one invocation. Timed
//! blocks get an element timeout so the kernel expires them even if Shield
//! dies; indefinite blocks get none.
//!
//! The add/delete pair matters on real nftables: `add` of an element that
//! exists succeeds without touching its timeout (kernels before 6.x cannot
//! update a timeout in place), `delete` of a missing element fails the
//! whole transaction (`ENOENT`), and nft >= 1.0.3 checks interval-set
//! deletions against the elements known so far in the same batch. The
//! real-nftables tests (`tests/kernel_real.rs`, `SHIELD_REAL_NFT=1`) cover
//! these cases, IPv6 interval elements, expiry and the packet drop itself.
//!
//! # Flow control
//!
//! Operations go through a bounded channel ([`KernelDropOptions::queue_capacity`])
//! to a single task, which coalesces them per element (last write wins) into
//! batches of at most [`KernelDropOptions::max_batch`] and runs one `nft` at a
//! time with a 5 s timeout. When the queue is full the operation is dropped,
//! counted ([`KernelDropStats::dropped`]) and a full re-sync is scheduled
//! (the next block-map sweep sends a snapshot), so a flood never spawns
//! unbounded processes and a dropped removal is repaired. Failures are
//! logged at most once a minute and reported once per failure streak as a
//! `system.degraded` event.
//!
//! # Self-repair
//!
//! The worker keeps a mirror of what the sets should contain (every
//! accepted operation and snapshot, with absolute deadlines). Once it has
//! received a first snapshot ([`KernelDrop::try_resync`], sent after
//! [`crate::AutoBlock::restore`]) it re-syncs the sets from that mirror:
//!
//! - every `kernel_drop.resync_interval` (default 5 min), so elements lost
//!   to a firewall reload (e.g. a firewalld reload that flushed or
//!   re-created the table) come back without traffic;
//! - after any failed `nft` invocation, with exponential backoff
//!   ([`KernelDropOptions::retry_backoff`] .. [`MAX_RETRY_BACKOFF`]), so a
//!   failed removal (e.g. of an indefinite element after an admin release)
//!   or addition is repaired.
//!
//! Any failure also marks the handle dirty, so the next block-map sweep
//! sends a fresh snapshot (no earlier than the current backoff).

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use shield_config::KernelDropConfig;
use shield_core::{
    Action, Category, EventKind, EventSink, Finding, SecurityEvent, Severity, Source, Stage,
};
use tokio::sync::{mpsc, oneshot};

/// Table used when `ipset` is a bare set name.
pub const DEFAULT_TABLE: &str = "shield";
/// Timeout of one `nft` invocation.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
/// Default queue capacity (operations waiting for the worker).
pub const DEFAULT_QUEUE_CAPACITY: usize = 4096;
/// Default maximum number of element operations per `nft` invocation.
pub const DEFAULT_MAX_BATCH: usize = 128;
/// Elements per `nft` invocation during a re-sync.
pub const RESYNC_CHUNK: usize = 512;
/// Longest element timeout written. Older kernels / nft releases reject
/// timeouts above 2^31 ms (~24.8 days); a longer timed block is dropped in
/// the kernel for 23 days and stays blocked by Shield afterwards.
pub const MAX_ELEMENT_TIMEOUT: Duration = Duration::from_secs(23 * 24 * 3600);
/// Minimum interval between two failure log lines.
const LOG_EVERY: Duration = Duration::from_secs(60);
/// Default first retry delay after a failed `nft` invocation.
pub const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_secs(5);
/// Longest retry delay after repeated failures.
pub const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(300);
/// Longest name accepted for a table or set.
const MAX_NAME: usize = 64;
/// Supervised task name of the nft worker (in [`KernelDropOptions::health`]).
pub const KERNEL_DROP_TASK: &str = "kernel_drop_worker";
/// At most one `system.degraded` event per this interval for restarts of
/// the worker (each restart is logged).
const RESTART_REPORT_EVERY: Duration = Duration::from_secs(3600);

/// Invalid `kernel_drop` configuration or missing runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelDropError(pub String);

impl fmt::Display for KernelDropError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KernelDropError {}

/// nftables address family of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    Inet,
    Ip,
    Ip6,
}

impl Family {
    pub fn as_str(self) -> &'static str {
        match self {
            Family::Inet => "inet",
            Family::Ip => "ip",
            Family::Ip6 => "ip6",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "inet" => Some(Family::Inet),
            "ip" => Some(Family::Ip),
            "ip6" => Some(Family::Ip6),
            _ => None,
        }
    }

    /// The IPv4 set is managed (a rule in this family sees IPv4 packets).
    pub fn has_v4(self) -> bool {
        matches!(self, Family::Inet | Family::Ip)
    }

    /// The IPv6 set is managed.
    pub fn has_v6(self) -> bool {
        matches!(self, Family::Inet | Family::Ip6)
    }
}

/// `[A-Za-z_][A-Za-z0-9_]{0,63}`: nft identifiers cannot start with a
/// digit, and nothing outside this charset ever reaches the command line.
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_NAME
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// Where elements go: `<family> <table>`, `set_v4` (IPv4) and `set_v6`
/// (`<set>6`, IPv6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftTarget {
    pub family: Family,
    pub table: String,
    pub set_v4: String,
    pub set_v6: String,
}

impl NftTarget {
    /// Parses `auto_block.kernel_drop.ipset`: `"<set>"` (table `inet
    /// shield`) or `"<family> <table> <set>"`.
    pub fn parse(ipset: &str) -> Result<Self, KernelDropError> {
        let parts: Vec<&str> = ipset.split_whitespace().collect();
        let (family, table, set) = match parts.as_slice() {
            [set] => (Family::Inet, DEFAULT_TABLE, *set),
            [fam, table, set] => {
                let family = Family::parse(fam).ok_or_else(|| {
                    KernelDropError(format!(
                        "auto_block.kernel_drop.ipset: family {fam:?} must be inet, ip or ip6"
                    ))
                })?;
                (family, *table, *set)
            }
            _ => {
                return Err(KernelDropError(format!(
                    "auto_block.kernel_drop.ipset {ipset:?}: expected \"<set>\" or \"<family> <table> <set>\""
                )))
            }
        };
        for (what, name) in [("table", table), ("set", set)] {
            if !valid_name(name) {
                return Err(KernelDropError(format!(
                    "auto_block.kernel_drop.ipset: {what} name {name:?} must match [A-Za-z_][A-Za-z0-9_]{{0,63}}"
                )));
            }
        }
        let set_v6 = format!("{set}6");
        if !valid_name(&set_v6) {
            return Err(KernelDropError(format!(
                "auto_block.kernel_drop.ipset: set name {set:?} is too long (the IPv6 set {set_v6:?} must fit in {MAX_NAME} characters)"
            )));
        }
        Ok(Self {
            family,
            table: table.to_string(),
            set_v4: set.to_string(),
            set_v6,
        })
    }

    /// The sets this target manages: `(set, is_v6)`.
    pub fn managed_sets(&self) -> Vec<(&str, bool)> {
        let mut v = Vec::with_capacity(2);
        if self.family.has_v4() {
            v.push((self.set_v4.as_str(), false));
        }
        if self.family.has_v6() {
            v.push((self.set_v6.as_str(), true));
        }
        v
    }

    fn set_for(&self, e: &Element) -> &str {
        match e {
            Element::V4(_) => &self.set_v4,
            Element::V6(_) => &self.set_v6,
        }
    }

    /// The element for a blocked address, or `None` when it must never be
    /// dropped in the kernel or the family does not carry it. IPv4-mapped
    /// IPv6 is folded to IPv4; IPv6 becomes its `/v6_prefix` network.
    /// Loopback, unspecified, multicast and broadcast addresses (and IPv6
    /// networks containing `::1` or starting at `::`) are refused.
    pub fn element(&self, ip: IpAddr, v6_prefix: u8) -> Option<Element> {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                if !self.family.has_v4()
                    || v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                {
                    return None;
                }
                Some(Element::V4(v4))
            }
            IpAddr::V6(v6) => {
                if !self.family.has_v6() || v6.is_multicast() {
                    return None;
                }
                let net = Ipv6Net::new(v6, v6_prefix.clamp(1, 128)).ok()?.trunc();
                if net.contains(&Ipv6Addr::LOCALHOST) || net.network().is_unspecified() {
                    return None;
                }
                Some(Element::V6(net))
            }
        }
    }

    fn command(&self, out: &mut Vec<String>, verb: &str, set: &str, body: Vec<String>) {
        if !out.is_empty() {
            out.push(";".into());
        }
        out.extend(
            [verb, "element", self.family.as_str(), &self.table, set, "{"]
                .into_iter()
                .map(String::from),
        );
        out.extend(body);
        out.push("}".into());
    }

    fn flush(&self, out: &mut Vec<String>, set: &str) {
        if !out.is_empty() {
            out.push(";".into());
        }
        out.extend(
            ["flush", "set", self.family.as_str(), &self.table, set]
                .into_iter()
                .map(String::from),
        );
    }

    /// Arguments of one `nft` invocation applying `ops` in one transaction.
    pub fn batch_args(&self, ops: &[Op]) -> Vec<String> {
        let mut out = Vec::new();
        for op in ops {
            let e = op.element();
            let set = self.set_for(&e);
            // add + delete: removes an existing element, never fails on a missing one.
            self.command(&mut out, "add", set, vec![e.to_string()]);
            self.command(&mut out, "delete", set, vec![e.to_string()]);
            if let Op::Add { timeout, .. } = op {
                self.command(&mut out, "add", set, element_tokens(&e, *timeout));
            }
        }
        out
    }

    /// Arguments of the `nft` invocations of a re-sync: the first flushes
    /// the managed sets, every invocation adds up to [`RESYNC_CHUNK`]
    /// elements.
    pub fn resync_args(&self, entries: &[(Element, Option<Duration>)]) -> Vec<Vec<String>> {
        let mut first = Vec::new();
        for (set, _) in self.managed_sets() {
            self.flush(&mut first, set);
        }
        let mut invocations = vec![first];
        let mut chunks = entries.chunks(RESYNC_CHUNK);
        if let Some(c) = chunks.next() {
            self.add_many(&mut invocations[0], c);
        }
        for c in chunks {
            let mut v = Vec::new();
            self.add_many(&mut v, c);
            invocations.push(v);
        }
        invocations
    }

    fn add_many(&self, out: &mut Vec<String>, entries: &[(Element, Option<Duration>)]) {
        for v6 in [false, true] {
            let mut body = Vec::new();
            for (e, t) in entries.iter().filter(|(e, _)| e.is_v6() == v6) {
                if !body.is_empty() {
                    body.push(",".into());
                }
                body.extend(element_tokens(e, *t));
            }
            if !body.is_empty() {
                let set = if v6 { &self.set_v6 } else { &self.set_v4 };
                self.command(out, "add", set, body);
            }
        }
    }

    /// `nft list set <family> <table> <set>` (doctor).
    pub fn list_args(&self, set: &str) -> Vec<String> {
        ["list", "set", self.family.as_str(), &self.table, set]
            .into_iter()
            .map(String::from)
            .collect()
    }
}

/// The `timeout` of an element: whole seconds rounded up, 1 s ..
/// [`MAX_ELEMENT_TIMEOUT`].
pub fn timeout_secs(d: Duration) -> u64 {
    let ms = d.as_millis().min(u128::from(u64::MAX)) as u64;
    ms.div_ceil(1000).clamp(1, MAX_ELEMENT_TIMEOUT.as_secs())
}

fn element_tokens(e: &Element, timeout: Option<Duration>) -> Vec<String> {
    let mut v = vec![e.to_string()];
    if let Some(t) = timeout {
        v.push("timeout".into());
        v.push(format!("{}s", timeout_secs(t)));
    }
    v
}

/// One set element: an IPv4 address or an IPv6 network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Element {
    V4(Ipv4Addr),
    V6(Ipv6Net),
}

impl Element {
    pub fn is_v6(&self) -> bool {
        matches!(self, Element::V6(_))
    }

    /// The addresses this element covers.
    pub fn net(&self) -> IpNet {
        match self {
            Element::V4(a) => IpNet::V4(Ipv4Net::from(*a)),
            Element::V6(n) => IpNet::V6(*n),
        }
    }
}

impl fmt::Display for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Element::V4(a) => write!(f, "{a}"),
            Element::V6(n) if n.prefix_len() == 128 => write!(f, "{}", n.addr()),
            Element::V6(n) => write!(f, "{n}"),
        }
    }
}

/// An element change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Add or replace; `timeout: None` = until removed.
    Add {
        element: Element,
        timeout: Option<Duration>,
    },
    Remove {
        element: Element,
    },
}

impl Op {
    pub fn element(&self) -> Element {
        match self {
            Op::Add { element, .. } | Op::Remove { element } => *element,
        }
    }
}

/// Failure of one `nft` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NftError {
    /// The program could not be started (missing binary, permissions).
    Spawn(String),
    /// No exit within the timeout (the process was killed).
    Timeout,
    /// Non-zero exit; `stderr` truncated.
    Failed { status: Option<i32>, stderr: String },
}

impl fmt::Display for NftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NftError::Spawn(e) => write!(f, "cannot run nft: {e}"),
            NftError::Timeout => write!(f, "nft timed out after {}s", COMMAND_TIMEOUT.as_secs()),
            NftError::Failed { status, stderr } => match status {
                Some(c) => write!(f, "nft exited with {c}: {stderr}"),
                None => write!(f, "nft killed by a signal: {stderr}"),
            },
        }
    }
}

impl NftError {
    fn text(&self) -> Option<String> {
        match self {
            NftError::Spawn(s) | NftError::Failed { stderr: s, .. } => Some(s.to_ascii_lowercase()),
            NftError::Timeout => None,
        }
    }

    /// The failure looks like a missing capability (EPERM).
    pub fn is_permission(&self) -> bool {
        self.text().is_some_and(|s| {
            s.contains("operation not permitted") || s.contains("permission denied")
        })
    }

    /// The table or set does not exist (`ENOENT`, e.g. after a firewall
    /// reload that deleted the table, or the ruleset was never loaded).
    pub fn is_missing(&self) -> bool {
        matches!(self, NftError::Failed { .. })
            && self
                .text()
                .is_some_and(|s| s.contains("no such file or directory"))
    }

    /// No netlink socket (`EAFNOSUPPORT`): a systemd unit whose
    /// `RestrictAddressFamilies=` lacks `AF_NETLINK`.
    pub fn is_netlink_blocked(&self) -> bool {
        self.text()
            .is_some_and(|s| s.contains("address family not supported"))
    }

    /// The set reached its `size` limit. The kernel reports it as
    /// `ENFILE`, which nft prints as "Too many open files in system"
    /// (seen with nft 1.1.6 on Linux 7.0).
    pub fn is_set_full(&self) -> bool {
        matches!(self, NftError::Failed { .. })
            && self
                .text()
                .is_some_and(|s| s.contains("too many open files in system"))
    }

    /// Operator hint for a log line (empty when there is none).
    pub fn hint(&self) -> &'static str {
        if self.is_set_full() {
            " (the nftables set is full: raise its `size` in deploy/kernel-drop/shield-block.nft, \
             or shorten auto-block durations; this is not a file-descriptor problem)"
        } else if self.is_permission() {
            " (Shield needs CAP_NET_ADMIN, see deploy/kernel-drop/README.md)"
        } else if self.is_netlink_blocked() {
            " (allow AF_NETLINK in RestrictAddressFamilies=, see deploy/kernel-drop/README.md)"
        } else if self.is_missing() {
            " (table or set missing: load deploy/kernel-drop/shield-block.nft and keep it in the \
             firewall's persistent configuration)"
        } else {
            ""
        }
    }
}

/// Runs one `nft` invocation. The real implementation is
/// [`CommandRunner`]; tests inject a recorder.
#[async_trait]
pub trait NftRunner: Send + Sync {
    async fn run(&self, args: Vec<String>) -> Result<(), NftError>;
}

/// A token may reach nft: the characters of keywords, validated names,
/// addresses, prefixes and timeouts, and `{ } ,`. Anything else (spaces,
/// newlines, `;`, `#` comments, quotes, `$`) is refused, so a token can
/// never start another command or comment out the rest of a line.
fn safe_token(t: &str) -> bool {
    !t.is_empty()
        && t.bytes().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'_' | b':' | b'.' | b'/' | b'{' | b'}' | b',')
        })
}

/// The `nft -f -` input of a token list: tokens separated by spaces, a
/// newline for every `;` token (one command per line, so an nft error
/// names the failing command's line). Fails on a token outside the
/// alphabet of [`safe_token`].
pub fn nft_script(args: &[String]) -> Result<String, NftError> {
    let mut s = String::with_capacity(args.iter().map(|a| a.len() + 1).sum::<usize>() + 1);
    let mut at_line_start = true;
    for a in args {
        if a == ";" {
            if !at_line_start {
                s.push('\n');
                at_line_start = true;
            }
            continue;
        }
        if !safe_token(a) {
            return Err(NftError::Spawn(format!("refusing unsafe nft token {a:?}")));
        }
        if !at_line_start {
            s.push(' ');
        }
        s.push_str(a);
        at_line_start = false;
    }
    if !at_line_start {
        s.push('\n');
    }
    Ok(s)
}

/// Runs `nft -f -` directly (no shell) with an empty environment
/// (`LC_ALL=C`, so errors are in English), the commands on stdin
/// ([`nft_script`]), stdout closed and a timeout after which the child is
/// killed. One invocation is one nft transaction.
#[derive(Debug, Clone)]
pub struct CommandRunner {
    program: PathBuf,
    timeout: Duration,
}

/// Locations searched for `nft` before `$PATH`.
const NFT_PATHS: [&str; 4] = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"];

/// The `nft` binary: the standard locations, then `$PATH`.
pub fn find_nft() -> Option<PathBuf> {
    find_nft_in(std::env::var_os("PATH").as_deref())
}

/// [`find_nft`] with an explicit `PATH` value (`None` = unset).
fn find_nft_in(path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let fixed = NFT_PATHS.iter().map(PathBuf::from);
    let path: Vec<PathBuf> = path
        .map(|p| {
            std::env::split_paths(p)
                .filter(|d| d.is_absolute())
                .map(|d| d.join("nft"))
                .collect()
        })
        .unwrap_or_default();
    fixed.chain(path).find(|p| p.is_file())
}

impl CommandRunner {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            timeout: COMMAND_TIMEOUT,
        }
    }

    /// [`find_nft`], else plain `nft` (fails at run time, logged).
    pub fn system() -> Self {
        Self::new(find_nft().unwrap_or_else(|| PathBuf::from("nft")))
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn program(&self) -> &Path {
        &self.program
    }
}

#[async_trait]
impl NftRunner for CommandRunner {
    async fn run(&self, args: Vec<String>) -> Result<(), NftError> {
        use tokio::io::AsyncWriteExt;

        let script = nft_script(&args)?;
        let mut child = tokio::process::Command::new(&self.program)
            .args(["-f", "-"])
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| NftError::Spawn(format!("{}: {e}", self.program.display())))?;
        let stdin = child.stdin.take();
        // Written concurrently with the wait, so neither side can block the
        // other; the pipe is closed (EOF) when `feed` ends. A write error
        // (nft exited early) shows up in the exit status and stderr.
        let feed = async move {
            if let Some(mut stdin) = stdin {
                let _ = stdin.write_all(script.as_bytes()).await;
            }
        };
        let run = async move {
            let ((), out) = tokio::join!(feed, child.wait_with_output());
            out
        };
        let out = tokio::time::timeout(self.timeout, run)
            .await
            .map_err(|_| NftError::Timeout)?
            .map_err(|e| NftError::Spawn(e.to_string()))?;
        if out.status.success() {
            return Ok(());
        }
        let mut stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if stderr.len() > 512 {
            let mut cut = 512;
            while !stderr.is_char_boundary(cut) {
                cut -= 1;
            }
            stderr.truncate(cut);
        }
        Err(NftError::Failed {
            status: out.status.code(),
            stderr,
        })
    }
}

/// Counters (admin / tests).
#[derive(Debug, Default)]
pub struct KernelDropStats {
    /// Operations accepted into the queue.
    pub queued: AtomicU64,
    /// Operations dropped because the queue was full (or the worker gone).
    pub dropped: AtomicU64,
    /// Successful / failed `nft` invocations.
    pub commands_ok: AtomicU64,
    pub commands_failed: AtomicU64,
    /// Full re-syncs executed.
    pub resyncs: AtomicU64,
    /// Re-syncs the worker ran from its own mirror (periodic or after a
    /// failure); also counted in `resyncs`.
    pub repairs: AtomicU64,
    /// Restarts of the worker after it ended unexpectedly (a panic).
    pub restarts: AtomicU64,
}

/// Point-in-time copy of [`KernelDropStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelDropCounters {
    pub queued: u64,
    pub dropped: u64,
    pub commands_ok: u64,
    pub commands_failed: u64,
    pub resyncs: u64,
    pub repairs: u64,
    pub restarts: u64,
}

/// Tunables of [`KernelDrop::spawn`].
#[derive(Clone)]
pub struct KernelDropOptions {
    pub queue_capacity: usize,
    pub max_batch: usize,
    /// Receives one `system.degraded` event per failure streak (the
    /// history sink in production, which feeds the notifier).
    pub events: Option<Arc<dyn EventSink>>,
    /// Overrides `kernel_drop.resync_interval` (tests); `Some(ZERO)`
    /// disables the periodic re-sync.
    pub resync_interval: Option<Duration>,
    /// First retry delay after a failed invocation (doubles per failure
    /// up to [`MAX_RETRY_BACKOFF`]).
    pub retry_backoff: Duration,
    /// Registry the worker is supervised in ([`KERNEL_DROP_TASK`]: state,
    /// restarts and last error, as in `/admin/status`). The worker is
    /// restarted after a panic (back-off 1 s .. 60 s) either way; `None`
    /// uses a registry of its own.
    pub health: Option<Arc<shield_history::Health>>,
}

impl Default for KernelDropOptions {
    fn default() -> Self {
        Self {
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            max_batch: DEFAULT_MAX_BATCH,
            events: None,
            resync_interval: None,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
            health: None,
        }
    }
}

/// State shared between the handle and the worker.
#[derive(Debug, Default)]
struct Shared {
    /// An operation was dropped or an invocation failed: a full re-sync
    /// from the block map is due.
    dirty: AtomicBool,
    /// After a failure: no snapshot is requested before this instant.
    not_before: std::sync::Mutex<Option<Instant>>,
}

enum Msg {
    Op(Op),
    Resync(Vec<(Element, Option<Duration>)>),
    Barrier(oneshot::Sender<()>),
}

/// Handle to the nft worker. Cheap to call from the request path: every
/// method is non-blocking except [`KernelDrop::idle`].
pub struct KernelDrop {
    target: NftTarget,
    after_level: u8,
    tx: mpsc::Sender<Msg>,
    stats: Arc<KernelDropStats>,
    shared: Arc<Shared>,
}

impl fmt::Debug for KernelDrop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelDrop")
            .field("target", &self.target)
            .field("after_level", &self.after_level)
            .finish_non_exhaustive()
    }
}

impl KernelDrop {
    /// Validates the config and starts the worker on the current Tokio
    /// runtime. Invalid names are an error (the operator enabled the
    /// feature; silently running without it would hide that). A missing
    /// `nft` or capability is not: it is logged and reported at run time.
    pub fn spawn(
        cfg: &KernelDropConfig,
        runner: Arc<dyn NftRunner>,
        opts: KernelDropOptions,
    ) -> Result<Self, KernelDropError> {
        let target = NftTarget::parse(&cfg.ipset)?;
        tokio::runtime::Handle::try_current()
            .map_err(|_| KernelDropError("auto_block.kernel_drop needs a Tokio runtime".into()))?;
        let (tx, rx) = mpsc::channel(opts.queue_capacity.max(1));
        let stats = Arc::new(KernelDropStats::default());
        let shared = Arc::new(Shared::default());
        let interval = opts.resync_interval.unwrap_or(cfg.resync_interval.0);
        let seed = WorkerSeed {
            target: target.clone(),
            runner,
            stats: stats.clone(),
            shared: shared.clone(),
            events: opts.events,
            max_batch: opts.max_batch.max(1),
            resync_interval: (!interval.is_zero()).then_some(interval),
            first_backoff: opts.retry_backoff.max(Duration::from_millis(1)),
            health: opts.health.unwrap_or_default(),
            last_report: Arc::new(std::sync::Mutex::new(None)),
        };
        let rx = Arc::new(tokio::sync::Mutex::new(rx));
        // Never set: the worker ends when every handle is gone (its queue
        // closes), which also ends the supervision.
        let (_stop, stop) = tokio::sync::watch::channel(false);
        let starts = Arc::new(AtomicU64::new(0));
        shield_history::supervise(KERNEL_DROP_TASK, seed.health.clone(), stop, move || {
            let restart = starts.fetch_add(1, Ordering::Relaxed) > 0;
            let (seed, rx) = (seed.clone(), rx.clone());
            async move {
                if restart {
                    seed.restarted().await;
                }
                seed.worker().run(rx).await;
                Ok(())
            }
        });
        Ok(Self {
            target,
            after_level: cfg.after_level.max(1),
            tx,
            stats,
            shared,
        })
    }

    pub fn target(&self) -> &NftTarget {
        &self.target
    }

    /// Lowest escalation level that is dropped in the kernel (>= 1).
    pub fn after_level(&self) -> u8 {
        self.after_level
    }

    pub fn counters(&self) -> KernelDropCounters {
        KernelDropCounters {
            queued: self.stats.queued.load(Ordering::Relaxed),
            dropped: self.stats.dropped.load(Ordering::Relaxed),
            commands_ok: self.stats.commands_ok.load(Ordering::Relaxed),
            commands_failed: self.stats.commands_failed.load(Ordering::Relaxed),
            resyncs: self.stats.resyncs.load(Ordering::Relaxed),
            repairs: self.stats.repairs.load(Ordering::Relaxed),
            restarts: self.stats.restarts.load(Ordering::Relaxed),
        }
    }

    /// Queues one element change; drops it (counted, re-sync scheduled)
    /// when the queue is full. Never blocks.
    pub fn submit(&self, op: Op) {
        match self.tx.try_send(Msg::Op(op)) {
            Ok(()) => {
                self.stats.queued.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                self.shared.dirty.store(true, Ordering::Relaxed);
                let n = self.stats.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if n.is_power_of_two() {
                    let closed = matches!(e, mpsc::error::TrySendError::Closed(_));
                    tracing::warn!(target: "shield::block", dropped = n, closed, "kernel_drop queue full; element change dropped (a full re-sync follows)");
                }
            }
        }
    }

    /// Queues a full re-sync (flush, then add `entries`). `false` when the
    /// queue is full; the re-sync stays due ([`Self::take_resync_due`]).
    pub fn try_resync(&self, entries: Vec<(Element, Option<Duration>)>) -> bool {
        match self.tx.try_send(Msg::Resync(entries)) {
            Ok(()) => true,
            Err(_) => {
                self.shared.dirty.store(true, Ordering::Relaxed);
                false
            }
        }
    }

    /// True (and cleared) when an operation was dropped or an `nft`
    /// invocation failed since the last call, so the caller should send a
    /// snapshot with [`Self::try_resync`]. After a failure this stays
    /// false (and the re-sync due) until the retry backoff has passed.
    pub fn take_resync_due(&self) -> bool {
        if !self.shared.dirty.load(Ordering::Relaxed) {
            return false;
        }
        let waiting = self
            .shared
            .not_before
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| Instant::now() < t);
        !waiting && self.shared.dirty.swap(false, Ordering::Relaxed)
    }

    /// A full re-sync is pending (an operation was dropped or an
    /// invocation failed and no snapshot was sent since).
    pub fn resync_pending(&self) -> bool {
        self.shared.dirty.load(Ordering::Relaxed)
    }

    /// Waits until everything queued before this call has been executed
    /// (tests, shutdown).
    pub async fn idle(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Msg::Barrier(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

/// What every (re)started worker is built from.
#[derive(Clone)]
struct WorkerSeed {
    target: NftTarget,
    runner: Arc<dyn NftRunner>,
    stats: Arc<KernelDropStats>,
    shared: Arc<Shared>,
    events: Option<Arc<dyn EventSink>>,
    max_batch: usize,
    resync_interval: Option<Duration>,
    first_backoff: Duration,
    health: Arc<shield_history::Health>,
    /// When a restart was last reported as `system.degraded`.
    last_report: Arc<std::sync::Mutex<Option<Instant>>>,
}

impl WorkerSeed {
    /// A worker that knows nothing about the sets yet: it executes queued
    /// operations and asks for a full snapshot before it repairs anything.
    fn worker(&self) -> Worker {
        Worker {
            target: self.target.clone(),
            runner: self.runner.clone(),
            stats: self.stats.clone(),
            shared: self.shared.clone(),
            events: self.events.clone(),
            max_batch: self.max_batch,
            failures: 0,
            suppressed_logs: 0,
            last_log: None,
            notified: false,
            mirror: HashMap::new(),
            initialized: false,
            resync_interval: self.resync_interval,
            next_periodic: None,
            retry_at: None,
            first_backoff: self.first_backoff,
            backoff: self.first_backoff,
        }
    }

    /// The previous worker ended unexpectedly (the supervisor logged it and
    /// waited its back-off): count it, ask the block map for a full
    /// snapshot right away (the new worker's view of the sets is empty and
    /// operations the old one had taken are lost) and report it.
    async fn restarted(&self) {
        let n = self.stats.restarts.fetch_add(1, Ordering::Relaxed) + 1;
        *self
            .shared
            .not_before
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.shared.dirty.store(true, Ordering::Relaxed);
        let why = self
            .health
            .snapshot()
            .tasks
            .into_iter()
            .find(|t| t.name == KERNEL_DROP_TASK)
            .and_then(|t| t.last_error)
            .unwrap_or_else(|| "ended unexpectedly".into());
        tracing::error!(target: "shield::block", restarts = n, error = %why, "kernel_drop: the nft worker was restarted; the sets are re-synced from the block list");
        let report = {
            let mut last = self.last_report.lock().unwrap_or_else(|e| e.into_inner());
            let due = last.is_none_or(|t| t.elapsed() >= RESTART_REPORT_EVERY);
            if due {
                *last = Some(Instant::now());
            }
            due
        };
        if let (true, Some(sink)) = (report, &self.events) {
            sink.publish(&restart_event(&self.target, &why, n)).await;
        }
    }
}

struct Worker {
    target: NftTarget,
    runner: Arc<dyn NftRunner>,
    stats: Arc<KernelDropStats>,
    shared: Arc<Shared>,
    events: Option<Arc<dyn EventSink>>,
    max_batch: usize,
    failures: u64,
    suppressed_logs: u64,
    last_log: Option<Instant>,
    notified: bool,
    /// What the sets should contain: element -> deadline (`None` = until
    /// removed). Authoritative once `initialized`.
    mirror: HashMap<Element, Option<Instant>>,
    /// A full snapshot has been received.
    initialized: bool,
    resync_interval: Option<Duration>,
    next_periodic: Option<Instant>,
    /// A failed invocation is retried (as a re-sync from the mirror) then.
    retry_at: Option<Instant>,
    first_backoff: Duration,
    backoff: Duration,
}

impl Worker {
    /// Next timer: a pending retry or the periodic re-sync.
    fn next_wake(&self) -> Option<Instant> {
        [self.retry_at, self.next_periodic]
            .into_iter()
            .flatten()
            .min()
    }

    fn mirror_apply(&mut self, op: &Op, now: Instant) {
        match *op {
            Op::Add { element, timeout } => {
                self.mirror
                    .insert(element, timeout.and_then(|t| now.checked_add(t)));
            }
            Op::Remove { element } => {
                self.mirror.remove(&element);
            }
        }
    }

    fn mirror_replace(&mut self, entries: &[(Element, Option<Duration>)], now: Instant) {
        self.mirror = entries
            .iter()
            .map(|(e, t)| (*e, t.and_then(|t| now.checked_add(t))))
            .collect();
        self.initialized = true;
    }

    /// The mirror as re-sync entries (expired elements dropped).
    fn mirror_entries(&mut self, now: Instant) -> Vec<(Element, Option<Duration>)> {
        self.mirror.retain(|_, d| d.is_none_or(|d| d > now));
        self.mirror
            .iter()
            .map(|(e, d)| (*e, d.map(|d| d.saturating_duration_since(now))))
            .collect()
    }

    /// Periodic or retry re-sync from the mirror. Before the first
    /// snapshot the mirror is not authoritative: only ask for one.
    async fn repair(&mut self) {
        self.retry_at = None;
        self.next_periodic = None;
        if !self.initialized {
            self.shared.dirty.store(true, Ordering::Relaxed);
            return;
        }
        let entries = self.mirror_entries(Instant::now());
        self.stats.repairs.fetch_add(1, Ordering::Relaxed);
        self.resync(entries).await;
    }

    /// Executes queued messages until every handle is gone. The queue
    /// outlives a worker that panics, so its restart continues with it.
    async fn run(mut self, rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Msg>>>) {
        let mut rx = rx.lock().await;
        loop {
            let first = match self.next_wake() {
                Some(at) => {
                    match tokio::time::timeout_at(tokio::time::Instant::from_std(at), rx.recv())
                        .await
                    {
                        Ok(Some(m)) => m,
                        Ok(None) => break,
                        Err(_) => {
                            self.repair().await;
                            continue;
                        }
                    }
                }
                None => match rx.recv().await {
                    Some(m) => m,
                    None => break,
                },
            };
            let mut pending: HashMap<Element, Op> = HashMap::new();
            let mut resync = None;
            let mut barrier = None;
            let mut next = Some(first);
            // Bounded drain: a continuous flood of one element cannot keep
            // this loop from executing.
            let mut budget = self.max_batch.saturating_mul(8);
            while let Some(msg) = next.take() {
                let now = Instant::now();
                match msg {
                    Msg::Op(op) => {
                        self.mirror_apply(&op, now);
                        pending.insert(op.element(), op);
                    }
                    // A snapshot supersedes everything queued before it.
                    Msg::Resync(entries) => {
                        self.mirror_replace(&entries, now);
                        pending.clear();
                        resync = Some(entries);
                    }
                    Msg::Barrier(tx) => {
                        barrier = Some(tx);
                        break;
                    }
                }
                budget = budget.saturating_sub(1);
                if pending.len() >= self.max_batch || budget == 0 {
                    break;
                }
                next = rx.try_recv().ok();
            }
            if let Some(entries) = resync {
                self.resync(entries).await;
            }
            if !pending.is_empty() {
                let mut ops: Vec<Op> = pending.into_values().collect();
                ops.sort_by_key(Op::element);
                let args = self.target.batch_args(&ops);
                if self.exec(args).await {
                    tracing::debug!(target: "shield::block", ops = ops.len(), "kernel_drop sets updated");
                }
            }
            if let Some(tx) = barrier {
                let _ = tx.send(());
            }
        }
    }

    async fn resync(&mut self, mut entries: Vec<(Element, Option<Duration>)>) {
        entries.sort_by_key(|(e, _)| *e);
        let n = entries.len();
        let mut ok = true;
        for args in self.target.resync_args(&entries) {
            if !self.exec(args).await {
                ok = false;
                break;
            }
        }
        self.stats.resyncs.fetch_add(1, Ordering::Relaxed);
        if ok {
            // The sets now match the mirror: nothing left to retry.
            self.retry_at = None;
            self.backoff = self.first_backoff;
            tracing::info!(target: "shield::block", elements = n, table = %self.target.table, "kernel_drop sets re-synced");
        }
        if self.initialized {
            self.next_periodic = self
                .resync_interval
                .and_then(|i| Instant::now().checked_add(i));
        }
    }

    /// Records a failure: the handle becomes dirty (the block map sends a
    /// snapshot after the backoff) and, once the mirror is authoritative,
    /// the worker retries a full re-sync itself.
    fn schedule_retry(&mut self) {
        let now = Instant::now();
        let at = now.checked_add(self.backoff);
        *self
            .shared
            .not_before
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = at;
        self.shared.dirty.store(true, Ordering::Relaxed);
        if self.initialized && self.retry_at.is_none() {
            self.retry_at = at;
        }
        self.backoff = (self.backoff * 2).min(MAX_RETRY_BACKOFF.max(self.first_backoff));
    }

    async fn exec(&mut self, args: Vec<String>) -> bool {
        match self.runner.run(args).await {
            Ok(()) => {
                self.stats.commands_ok.fetch_add(1, Ordering::Relaxed);
                if self.failures > 0 {
                    tracing::info!(target: "shield::block", failures = self.failures, "kernel_drop: nft works again");
                }
                self.failures = 0;
                self.notified = false;
                true
            }
            Err(e) => {
                self.stats.commands_failed.fetch_add(1, Ordering::Relaxed);
                self.failures += 1;
                self.schedule_retry();
                self.log_failure(&e);
                if !self.notified {
                    self.notified = true;
                    if let Some(sink) = &self.events {
                        sink.publish(&failure_event(&self.target, &e)).await;
                    }
                }
                false
            }
        }
    }

    fn log_failure(&mut self, e: &NftError) {
        let now = Instant::now();
        if self
            .last_log
            .is_some_and(|t| now.duration_since(t) < LOG_EVERY)
        {
            self.suppressed_logs += 1;
            return;
        }
        self.last_log = Some(now);
        let suppressed = std::mem::take(&mut self.suppressed_logs);
        let hint = e.hint();
        tracing::error!(
            target: "shield::block",
            error = %e,
            suppressed,
            table = %self.target.table,
            "kernel_drop: nft command failed; blocked IPs are not dropped in the kernel{hint}"
        );
    }
}

fn failure_event(target: &NftTarget, e: &NftError) -> SecurityEvent {
    let finding = Finding::deterministic(
        "kernel_drop",
        "kernel_drop_failure",
        Category::DetectorFailure,
    )
    .with_stage(Stage::Transport)
    .with_evidence(e.to_string());
    SecurityEvent::new(
        EventKind::SystemDegraded,
        Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(Severity::High)
    .with_findings(vec![finding])
    .with_reason(format!(
        "auto_block.kernel_drop: nft failed for table {} {} ({e}){}; Shield still blocks these \
         clients itself, but their packets are not dropped in the kernel",
        target.family.as_str(),
        target.table,
        e.hint()
    ))
}

fn restart_event(target: &NftTarget, why: &str, restarts: u64) -> SecurityEvent {
    let finding = Finding::deterministic(
        "kernel_drop",
        "kernel_drop_worker_restarted",
        Category::DetectorFailure,
    )
    .with_stage(Stage::Transport)
    .with_evidence(why);
    SecurityEvent::new(
        EventKind::SystemDegraded,
        Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(Severity::High)
    .with_findings(vec![finding])
    .with_reason(format!(
        "auto_block.kernel_drop: the nft worker for table {} {} stopped unexpectedly ({why}) and \
         was restarted ({restarts} restarts so far); the kernel sets are re-synced from the block \
         list. Shield kept blocking these clients itself meanwhile",
        target.family.as_str(),
        target.table,
    ))
}

/// `CAP_NET_ADMIN` in the effective set of this process (Linux
/// `/proc/self/status`); `None` when unknown.
pub fn has_cap_net_admin() -> Option<bool> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    cap_eff_has_net_admin(&status)
}

/// Parses the `CapEff:` line of a `/proc/<pid>/status` text.
pub fn cap_eff_has_net_admin(status: &str) -> Option<bool> {
    const CAP_NET_ADMIN: u32 = 12;
    let hex = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))?
        .trim();
    let bits = u64::from_str_radix(hex, 16).ok()?;
    Some(bits & (1 << CAP_NET_ADMIN) != 0)
}

#[cfg(test)]
mod tests {
    /// Only absolute `PATH` entries are searched for `nft`: a relative or
    /// empty entry (the working directory) never supplies the program that
    /// runs with `CAP_NET_ADMIN`.
    #[test]
    fn nft_is_never_taken_from_a_relative_path_entry() {
        let dir = tempfile::tempdir_in(".").unwrap();
        std::fs::write(dir.path().join("nft"), b"#!/bin/sh\n").unwrap();
        let rel = dir.path().file_name().unwrap().to_owned();
        let dot = std::path::Path::new(".").join(&rel);
        let abs = std::fs::canonicalize(dir.path()).unwrap();
        for entry in [rel.clone(), dot.into_os_string()] {
            let found = super::find_nft_in(Some(&entry));
            assert!(
                found.as_ref().is_none_or(|p| p.is_absolute()),
                "{entry:?} -> {found:?}"
            );
        }
        // An absolute entry is still searched (after the standard paths).
        let found = super::find_nft_in(Some(abs.as_os_str())).unwrap();
        assert!(found.is_absolute(), "{found:?}");
    }

    #[test]
    fn set_full_gets_its_own_hint() {
        // Real nft 1.1.6 output for a set at its `size` limit (ENFILE).
        let e = NftError::Failed {
            status: Some(1),
            stderr:
                "/dev/stdin:1:35-44: Error: Could not process rule: Too many open files in system"
                    .into(),
        };
        assert!(e.is_set_full());
        assert!(e.hint().contains("set is full"));
        assert!(!e.is_permission() && !e.is_missing());
        let other = NftError::Failed {
            status: Some(1),
            stderr: "Error: syntax error".into(),
        };
        assert!(!other.is_set_full());
    }

    use super::*;

    #[test]
    fn names() {
        assert!(valid_name("shield_block"));
        assert!(valid_name("_x9"));
        assert!(valid_name(&"a".repeat(64)));
        for bad in [
            "",
            "9abc",
            "a-b",
            "a b",
            "a;b",
            "a}",
            "ä",
            "a\n",
            &"a".repeat(65),
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn cap_eff_parsing() {
        let s = "Name:\tshield\nCapEff:\t0000000000001000\n";
        assert_eq!(cap_eff_has_net_admin(s), Some(true));
        let s = "CapEff:\t0000000000000000\n";
        assert_eq!(cap_eff_has_net_admin(s), Some(false));
        assert_eq!(
            cap_eff_has_net_admin("CapEff:\t000001ffffffffff\n"),
            Some(true)
        );
        assert_eq!(cap_eff_has_net_admin("Name: x\n"), None);
    }

    fn toks(s: &str) -> Vec<String> {
        s.split(' ').map(String::from).collect()
    }

    #[test]
    fn scripts_have_one_command_per_line() {
        assert_eq!(
            nft_script(&toks(
                "flush set inet t s ; add element inet t s { 192.0.2.1 timeout 5s , 192.0.2.2 }"
            ))
            .unwrap(),
            "flush set inet t s\nadd element inet t s { 192.0.2.1 timeout 5s , 192.0.2.2 }\n"
        );
        assert_eq!(nft_script(&[]).unwrap(), "");
        // Leading / doubled separators never produce empty commands.
        assert_eq!(
            nft_script(&toks("; list ruleset ; ;")).unwrap(),
            "list ruleset\n"
        );
        assert_eq!(
            nft_script(&toks("add element ip6 t s6 { 2001:db8:0:2::/64 }")).unwrap(),
            "add element ip6 t s6 { 2001:db8:0:2::/64 }\n"
        );
        for bad in [
            "a b", "a\nb", "a;b", "#", "-x", "a\"", "a'", "$x", "a\\", "\t", "ä", "",
        ] {
            assert!(
                nft_script(&["list".into(), bad.into()]).is_err(),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn error_hints() {
        let failed = |s: &str| NftError::Failed {
            status: Some(1),
            stderr: s.into(),
        };
        let eperm = failed("netlink: Error: cache initialization failed: Operation not permitted");
        assert!(eperm.is_permission() && eperm.hint().contains("CAP_NET_ADMIN"));
        let enoent =
            failed("/dev/stdin:1:1-40: Error: Could not process rule: No such file or directory");
        assert!(enoent.is_missing() && !enoent.is_permission());
        assert!(enoent.hint().contains("shield-block.nft"));
        let afnosupport = failed("Error: socket(): Address family not supported by protocol");
        assert!(afnosupport.is_netlink_blocked() && afnosupport.hint().contains("AF_NETLINK"));
        // A missing nft binary is not a missing table.
        let spawn = NftError::Spawn("/usr/sbin/nft: No such file or directory (os error 2)".into());
        assert!(!spawn.is_missing());
        assert_eq!(NftError::Timeout.hint(), "");
        assert_eq!(failed("Error: syntax error").hint(), "");
    }

    #[test]
    fn timeouts_round_up_and_cap() {
        assert_eq!(timeout_secs(Duration::from_millis(1)), 1);
        assert_eq!(timeout_secs(Duration::ZERO), 1);
        assert_eq!(timeout_secs(Duration::from_millis(600_000)), 600);
        assert_eq!(timeout_secs(Duration::from_millis(600_001)), 601);
        assert_eq!(
            timeout_secs(Duration::from_secs(365 * 86400)),
            MAX_ELEMENT_TIMEOUT.as_secs()
        );
        assert_eq!(timeout_secs(Duration::MAX), MAX_ELEMENT_TIMEOUT.as_secs());
    }
}
