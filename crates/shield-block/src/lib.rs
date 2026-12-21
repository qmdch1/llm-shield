//! Auto-block (docs/06): identity resolution, strikes, instant triggers,
//! staged escalation and persistence through the history DB.
//!
//! Entry point: [`AutoBlock::new`] (then optionally [`AutoBlock::restore`]
//! to reload active blocks after a restart). It implements
//! [`shield_core::BlockList`].
//!
//! # Hardening (audit M13)
//!
//! - **IPv6 aggregation.** IPv6 clients are tracked per prefix (default
//!   `/64`, see [`AutoBlock::with_ipv6_prefix`]) for strikes, auth-failure
//!   counters and blocks, so rotating addresses inside one allocation does
//!   not reset anything. IPv4-mapped IPv6 addresses are folded to IPv4.
//! - **Bounded state.** Every per-principal map is capped
//!   ([`AutoBlock::with_max_tracked`], default [`DEFAULT_MAX_TRACKED`]).
//!   When a map overflows, stale entries are pruned first and then the
//!   least recently touched ones are evicted. Active blocks that came from
//!   authenticated evidence or an admin are never evicted; only
//!   unauthenticated-IP blocks are.
//! - **Shared-NAT safety.** Strikes and auth failures produced by requests
//!   that carry no key and no signed user only create an
//!   *unauthenticated-IP* block ([`BlockScope::Unauthenticated`]). Such a
//!   block applies to [`BlockList::is_blocked`] calls whose source has no
//!   `key_id` / `user_id`, and never to a source that authenticated. IP
//!   blocks that come from an authenticated request (when
//!   `identity_priority` resolves to the IP) or from an admin are
//!   [`BlockScope::All`] and apply to everyone behind that IP.
//!
//! - **Shared API keys (OPS-2).** A key principal with no signed user
//!   behind it may be shared by many people, so by default it is never
//!   blocked as a whole: the evidence blocks that key *from that client
//!   IP* only ([`BlockScope::KeyFromIp`]); other holders of the key are
//!   unaffected. If the IP is a trusted proxy / `never_block_ip`, only the
//!   request itself is rejected. Set
//!   [`AutoBlockOptions::block_shared_keys`] to block whole keys.
//! - **No re-blocking while blocked (OPS-1).** A violation by a principal
//!   that is already blocked does not re-apply the block, write a new
//!   block row or return a block (so no new `principal.quarantined`); it
//!   only counts a suppressed hit on the existing block
//!   ([`ActiveEntry::suppressed_hits`], admin API). Escalation happens
//!   when the principal re-offends after the block ended.
//! - **Canonical addresses.** IPv4-mapped IPv6 client addresses
//!   (`::ffff:a.b.c.d`, from a dual-stack listener) are folded to IPv4
//!   before `never_block_ip` / `trusted_proxies` are checked, and nets
//!   written in mapped form (`::ffff:10.0.0.0/104`) are compiled to their
//!   IPv4 net, so IPv4 exemptions hold on any listener.
//! - **Bounded automatic escalation (OPS-2).** Automatic blocks stop at
//!   [`AutoBlockOptions::max_auto_level`] (default: the last timed step
//!   before the first `manual` step), so an indefinite block always needs
//!   an admin.
//!
//!   Note for the proxy: `handler.rs` currently performs the pre-auth
//!   check (step 2) with only IP data, so it cannot tell a client that is
//!   about to authenticate from one that will not. To let valid keys
//!   through a shared NAT, step 2 must be skipped for requests that carry
//!   credentials, and step 6 must run for every request after
//!   authentication (see the crate report / `docs`).
//!
//! # Production safety (OPS-3)
//!
//! - **Only attacks are strikes.** [`counts_as_strike`] drops findings
//!   that are not evidence of an attack by the requester: detector
//!   failures (timeouts, guard outages, detection budget), risk-engine
//!   verdicts, request-shape / parameter-policy rejections, rate limits,
//!   auth failures (counted separately), indirect injection and anything
//!   found in tool results, retrieved documents, responses or egress
//!   ([`NON_STRIKE_STAGES`], [`NON_STRIKE_RULES`]). Operators can add rule
//!   ids / categories with `auto_block.no_strike_rules`.
//! - **Retries are one strike.** The same (rule id, stage) from one
//!   principal counts once per `auto_block.strike_dedup_window` (60 s).
//! - **Shared IPs.** IP-only principals (unauthenticated clients, or an
//!   `identity_priority` that resolves to the IP) may be a NAT or a chat
//!   front-end used by many people: `auto_block.shared_ip_policy`
//!   (default `threshold`: `ip_strike_threshold` strikes, content instant
//!   triggers count as one strike). Evidence for a client address taken
//!   from `X-Forwarded-For` (via a trusted proxy) never escalates past
//!   level 1 automatically.
//! - **Operator allowlists.** `never_block_keys` / `never_block_users`
//!   (alert / log only, like `never_block_ip`).
//! - **Recovery.** [`AutoBlock::release`] and [`AutoBlock::forgive`] reset
//!   the principal's strikes and escalation level (the audit rows stay);
//!   [`AutoBlock::add_release_hook`] lets other components (risk engine)
//!   forget the principal too.
//! - **Bounded persistence.** Evicted blocks and blocks that expired while
//!   Shield was stopped delete their `active_blocks` row; restore keeps at
//!   most the in-memory cap.
//!
//! # Kernel drop
//!
//! With [`AutoBlock::with_kernel_drop`] (`auto_block.kernel_drop`), some IP
//! blocks at escalation level `>= after_level` (and indefinite ones) are
//! also added to an nftables set so their packets are dropped by the
//! kernel ([`kernel`]). The kernel drops *every* packet of the address,
//! so only all-scope [`Principal::Ip`] blocks qualify, and only when they
//! come from a human ([`AutoBlock::block_manual`]) or from attack evidence
//! (not probe-only, not auth failures, not detector failures) whose client
//! address was the TCP peer (not taken from `X-Forwarded-For`).
//! Unauthenticated-IP blocks never qualify (they must not affect
//! authenticated users behind the same NAT), nor key / user / key-from-IP
//! blocks, addresses in (or overlapping) `never_block_ip` /
//! `trusted_proxies`, loopback or unspecified addresses, nor anything in
//! shadow mode. Every change of a qualifying block (apply, manual block,
//! release, expiry, eviction) recomputes the kernel element of that IP.
//!
//! # Cluster replication
//!
//! [`AutoBlock::add_change_hook`] reports every strike, auth failure,
//! block, release and forgive to an observer (the `shield-cluster` crate),
//! and [`AutoBlock::apply_remote`] / [`AutoBlock::merge_remote_snapshot`]
//! apply a peer's changes without reporting them again. Block versions,
//! tombstones and the rules that make this idempotent and convergent are
//! described in the `replication` module ([`Change`]). With no hook
//! registered nothing is collected.
//!
//! # Reconfiguration
//!
//! [`AutoBlock::reconfigure`] (configuration reload) swaps the settings
//! that decide how *new* evidence is judged: `identity_priority`,
//! `instant_triggers`, `no_auto_block_stages`, `escalation`, `window`,
//! `strike_threshold`, `ip_strike_threshold`, `auth_failure_threshold`,
//! `shared_ip_policy`, `strike_dedup_window` and `no_strike_rules`. They
//! live behind one `ArcSwap`: a check loads them once (no lock), and a
//! check racing a reload sees either the old or the new settings, never a
//! mix.
//!
//! A reload never blocks, releases or forgets anyone by itself:
//!
//! - **Active blocks** keep their level, expiry, scope, suppressed hits and
//!   kernel-drop element. A changed escalation ladder applies to the next
//!   block, at the level the principal's (kept) escalation history gives.
//! - **Strikes are judged against the new thresholds at the next strike,
//!   never retroactively.** A principal with 2 strikes whose
//!   `strike_threshold` drops from 3 to 2 is not blocked at reload time;
//!   its next strike makes 3 and blocks it. A raised threshold keeps the
//!   strikes and needs more of them. Auth failures and
//!   `auth_failure_threshold` work the same way.
//! - **A shorter `window` does not drop strikes early.** Strikes,
//!   escalation history and auth failures are pruned with the longer of the
//!   old and the new window until the old one has run out (one old window
//!   after the reload), then with the new one. A longer window applies at
//!   once (it only keeps more).
//!
//! Settings that decide whether an *existing* block is enforced or how
//! state is keyed stay fixed until a restart: `mode` (shadow would stop
//! enforcing every block), `never_block_ip` / `never_block_keys` /
//! `never_block_users` and `trusted_proxies` (an exemption would lift
//! active blocks; the proxy and the history store read them at startup
//! too), the IPv6 aggregation prefix, the map caps and `kernel_drop`.
#![forbid(unsafe_code)]

pub mod breaker;
pub mod halt;
pub mod kernel;
mod replication;

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use ipnet::{IpNet, Ipv4Net};
use serde::Serialize;
use shield_config::{AutoBlockConfig, EscalationStep, Identity, Mode, SharedIpPolicy};
use shield_core::datetime::{self, Rfc3339, SignedDuration, UtcDateTime};
use shield_core::{BlockInfo, BlockList, Category, Finding, Principal, Source, Stage, Violation};
use shield_history::{BlockOp, HistoryError, HistorySink, SharedClock, SystemClock};

use kernel::{Element, KernelDrop, Op};
use replication::Outbox;
pub use replication::{
    BlockKey, BlockRecord, Change, ChangeHook, ChangeHookId, ChangeKind, MergeOutcome,
    RemoteOutcome, ReplicationSnapshot, StrikeRule, Tombstone, DEFAULT_TOMBSTONE_RETENTION,
};

/// Default cap on each per-principal state map.
pub const DEFAULT_MAX_TRACKED: usize = 100_000;

/// Default IPv6 aggregation prefix (the kill switch's and the autonomy
/// budget's too, [`shield_core::halt::IPV6_PREFIX`]).
pub const DEFAULT_IPV6_PREFIX: u8 = shield_core::halt::IPV6_PREFIX;

/// Persisted target prefix of unauthenticated-IP blocks (`unauth-ip:<ip>`).
pub const UNAUTH_IP_PREFIX: &str = "unauth-ip:";

/// How often the whole active-block map is swept for expired entries.
const SWEEP_EVERY_SECS: i64 = 30;

/// Persisted target prefix of key-from-IP blocks (`key-ip:<ip>/<key id>`).
pub const KEY_FROM_IP_PREFIX: &str = "key-ip:";

/// Duration used when an automatic block lands on a `manual` escalation
/// step without [`AutoBlockOptions::max_auto_level`] allowing it.
pub const AUTO_FALLBACK_BLOCK: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// Stages whose findings never count as strikes: the text came from a
/// third party (tool output, retrieved documents) or from the model /
/// upstream, not from the requester.
pub const NON_STRIKE_STAGES: &[Stage] = &[
    Stage::ToolResult,
    Stage::RagContext,
    Stage::ResponseChunk,
    Stage::ResponseFinal,
    Stage::Egress,
];

/// Rule ids that never count as strikes although their category may
/// (`resource_abuse`, `other.*`): oversized or long-running but legitimate
/// agent requests, detection that could not run, and verdicts of the risk
/// engine (which re-derives them from earlier blocks). Listed explicitly
/// so a re-categorised rule stays excluded; every id must exist in the
/// source tree (checked by a test).
pub const NON_STRIKE_RULES: &[&str] = &[
    // Detection could not run (fail-closed) / budget (D114): CPU load or a
    // large input, not intent. Emitted for deadline and byte exhaustion.
    "detector_failure",
    "detect_budget_exhausted",
    "guard_input_too_long",
    "circuit_breaker_open",
    "moderator_failure",
    // Risk engine (D45 / D75): blocks derived from earlier evidence.
    "risk.cumulative",
    "risk.oracle",
    // Request shape / parameter policy (coding agents, chat front-ends).
    "server_owned_field",
    "server_owned_field_stripped",
    "unknown_field",
    "denied_parameter",
    "tool_not_allowed",
    "tool_max_rounds",
    "tool_max_declared",
    "tool_duplicate_name",
    "tool_confusable_name",
    "tool_definition_changed",
    "tool_pin_mismatch",
    "tool_args_after_complete",
    "max_input_tokens",
    "max_messages",
    "repetition_flood",
];

/// Detector ids whose findings never count as strikes (the risk engine).
pub const NON_STRIKE_DETECTORS: &[&str] = &["shield.risk"];

/// Built-in strike filter: `false` for findings that are not evidence of
/// an attack by the requester (see the crate docs). Genuine injection,
/// jailbreak, special-token / tag smuggling, probes, known exploits,
/// smuggling and abuse findings (and unknown / custom categories) count.
pub fn counts_as_strike(f: &Finding) -> bool {
    if NON_STRIKE_STAGES.contains(&f.stage)
        || NON_STRIKE_RULES.contains(&f.rule_id.as_str())
        || NON_STRIKE_DETECTORS.contains(&f.detector.as_str())
    {
        return false;
    }
    match &f.category {
        // Not an attack by the requester: client bugs / policy, limits,
        // auth (brute force is counted by `record_auth_failure`), detector
        // outages, data the user is allowed to handle, third-party text.
        Category::DetectorFailure
        | Category::ParamPolicy
        | Category::ProtocolViolation
        | Category::RateLimit
        | Category::PathNotAllowed
        | Category::AuthFailure
        | Category::IndirectInjection
        | Category::Pii(_)
        | Category::Secret
        // Canary leaks: block the response only; a human decides the cause.
        | Category::Canary => false,
        // Risk-engine categories (`other.risk.*`) and tool-definition
        // drift (agent upgrades).
        Category::Other(name) => !(name.starts_with("risk.") || name == "tool_definition"),
        _ => true,
    }
}

/// Default number of strikes before an IP-only principal is blocked.
pub const DEFAULT_IP_STRIKE_THRESHOLD: u32 = 10;

/// Most targets whose block history is looked up one by one on restore.
const MAX_RESTORE_LOOKUPS: usize = 256;

/// Fewest strike timestamps kept per principal (see
/// `Policy::strike_queue_cap`).
const MIN_STRIKE_QUEUE: usize = 64;

/// Called with the canonical principal after a release / forgive.
pub type ReleaseHook = Arc<dyn Fn(&Principal) + Send + Sync>;

/// Told that a block was applied ([`AutoBlock::add_apply_hook`]).
pub type ApplyHook = Arc<dyn Fn() + Send + Sync>;

/// Options not (yet) present in [`AutoBlockConfig`].
#[derive(Clone)]
pub struct AutoBlockOptions {
    /// Non-instant violations (e.g. probabilistic detections) only block
    /// once this many strikes accumulated within `window`.
    pub strike_threshold: u32,
    pub clock: SharedClock,
    /// Block a whole API key on evidence from a request that carries no
    /// signed user (`auto_block.block_shared_keys`). Default `false`: only
    /// that key from that client IP is blocked.
    pub block_shared_keys: bool,
    /// Highest escalation level automatic blocks may reach
    /// (`auto_block.max_auto_level`). `None` = the number of timed steps
    /// before the first `manual` step (at least 1), so automatic blocks
    /// are never indefinite. A level whose step is `manual` is only applied
    /// automatically when this is set explicitly to reach it.
    pub max_auto_level: Option<u8>,
}

impl Default for AutoBlockOptions {
    fn default() -> Self {
        Self {
            strike_threshold: 3,
            clock: Arc::new(SystemClock),
            block_shared_keys: false,
            max_auto_level: None,
        }
    }
}

/// Who an active block applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockScope {
    /// Every request matching the principal.
    All,
    /// Only requests from the IP that carry no API key and no signed user.
    Unauthenticated,
    /// Only requests with this API key (`info.target`) from the IP in
    /// [`ActiveEntry::ip`] (a shared key misused by one client).
    KeyFromIp,
}

/// An active block with its scope (admin view).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ActiveEntry {
    #[serde(flatten)]
    pub info: BlockInfo,
    pub scope: BlockScope,
    /// Client IP (bucket) of a [`BlockScope::KeyFromIp`] block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    /// Violations seen while this block was active (not re-applied).
    pub suppressed_hits: u64,
}

/// Internal state key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    /// Key / user blocks, and IP blocks from authenticated evidence or an admin.
    P(Principal),
    /// Evidence from unauthenticated requests from this (aggregated) IP.
    Anon(IpAddr),
    /// A (shared) API key used from this (aggregated) IP.
    Shared(String, IpAddr),
}

impl Key {
    fn principal(&self) -> Principal {
        match self {
            Key::P(p) => p.clone(),
            Key::Anon(ip) => Principal::Ip(*ip),
            Key::Shared(k, _) => Principal::Key(k.clone()),
        }
    }

    fn scope(&self) -> BlockScope {
        match self {
            Key::P(_) => BlockScope::All,
            Key::Anon(_) => BlockScope::Unauthenticated,
            Key::Shared(..) => BlockScope::KeyFromIp,
        }
    }

    fn ip(&self) -> Option<IpAddr> {
        match self {
            Key::Shared(_, ip) => Some(*ip),
            _ => None,
        }
    }

    /// The IP of an IP-scoped block (all-scope IP or unauthenticated-IP).
    fn block_ip(&self) -> Option<IpAddr> {
        match self {
            Key::P(Principal::Ip(ip)) | Key::Anon(ip) => Some(*ip),
            _ => None,
        }
    }

    /// `other` is this key or one of the scoped keys it covers (an IP
    /// covers its unauthenticated-IP and key-from-IP keys, a key its
    /// key-from-IP keys).
    fn covers(&self, other: &Key) -> bool {
        if self == other {
            return true;
        }
        match (self, other) {
            (Key::P(Principal::Ip(ip)), Key::Anon(a)) => ip == a,
            (Key::P(Principal::Ip(ip)), Key::Shared(_, a)) => ip == a,
            (Key::P(Principal::Key(k)), Key::Shared(kk, _)) => k == kk,
            _ => false,
        }
    }

    /// String stored in `active_blocks.target` / `block_history.target`.
    fn persisted(&self) -> String {
        match self {
            Key::P(p) => p.to_string(),
            Key::Anon(ip) => format!("{UNAUTH_IP_PREFIX}{ip}"),
            Key::Shared(k, ip) => format!("{KEY_FROM_IP_PREFIX}{ip}/{k}"),
        }
    }

    fn parse_persisted(s: &str) -> Option<Key> {
        if let Some(ip) = s.strip_prefix(UNAUTH_IP_PREFIX) {
            return ip.parse().ok().map(Key::Anon);
        }
        if let Some(rest) = s.strip_prefix(KEY_FROM_IP_PREFIX) {
            let (ip, k) = rest.split_once('/')?;
            if k.is_empty() {
                return None;
            }
            return ip.parse().ok().map(|ip| Key::Shared(k.to_string(), ip));
        }
        s.parse().ok().map(Key::P)
    }
}

#[derive(Debug, Clone)]
struct ActiveBlock {
    level: u8,
    until: Option<UtcDateTime>,
    strike_count: u32,
    /// Violations recorded while the block was active.
    suppressed: u64,
    /// May be dropped in the kernel (see the crate docs): a manual IP
    /// block, or an automatic all-scope IP block from attack evidence
    /// whose client address was the TCP peer. Persisted with the block
    /// (`active_blocks.kernel_drop`), so [`AutoBlock::restore`] keeps it.
    kernel: bool,
    /// When this version of the block was applied (whole milliseconds).
    /// Orders concurrent changes between instances (cluster replication:
    /// the most recent version wins, a release removes the versions it is
    /// not older than) and is the block's entry in the escalation history.
    since: UtcDateTime,
}

/// Strike de-duplication key: (principal, rule id, stage).
type DedupKey = (Key, String, Stage);

#[derive(Debug)]
struct State {
    active: HashMap<Key, ActiveBlock>,
    /// Violation timestamps per key (within `window`).
    strikes: HashMap<Key, VecDeque<UtcDateTime>>,
    /// Times a block was applied per key (drives escalation).
    blocks: HashMap<Key, VecDeque<UtcDateTime>>,
    /// Failed authentications per aggregated IP.
    auth_failures: HashMap<IpAddr, VecDeque<UtcDateTime>>,
    /// When a (principal, rule, stage) last counted as a strike.
    recent: HashMap<DedupKey, UtcDateTime>,
    last_sweep: Option<UtcDateTime>,
    /// Cluster replication only: when each key was last released or
    /// forgiven (a release of a principal is recorded on its own key and
    /// covers its scoped keys). A block version that is not newer is not
    /// adopted from a peer. Empty while no change hook is registered.
    tombstones: HashMap<Key, UtcDateTime>,
    /// Ids of the changes received from peers recently (applying one
    /// twice is a no-op), oldest first in `seen_order`.
    seen: HashSet<uuid::Uuid>,
    seen_order: VecDeque<uuid::Uuid>,
}

impl State {
    fn new() -> Self {
        Self {
            active: HashMap::new(),
            strikes: HashMap::new(),
            blocks: HashMap::new(),
            auth_failures: HashMap::new(),
            recent: HashMap::new(),
            last_sweep: None,
            tombstones: HashMap::new(),
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
        }
    }
}

/// What [`AutoBlock::apply`] records besides the key.
struct ApplyCtx {
    strike_count: u32,
    request_id: Option<uuid::Uuid>,
    note: Option<String>,
    /// Automatic escalation stops here (below `max_auto_level`).
    level_cap: Option<u8>,
    /// See [`ActiveBlock::kernel`].
    kernel: bool,
    /// The block comes from `auth_failure_threshold`, whose counter was
    /// reset (peers reset theirs too).
    auth_reset: bool,
}

/// Auto-block [`BlockList`] implementation.
pub struct AutoBlock {
    // Fixed for the life of the block list (restart-required settings and
    // construction options): they decide whether an *existing* block is
    // enforced (`mode`, the exemptions) or how state is keyed and stored.
    mode: Mode,
    never_block_ip: Vec<IpNet>,
    trusted_proxies: Vec<IpNet>,
    block_shared_keys: bool,
    /// [`AutoBlockOptions::max_auto_level`] (kept across reconfigurations;
    /// the default is re-derived from each new escalation ladder).
    explicit_max_auto_level: Option<u8>,
    ipv6_prefix: u8,
    max_tracked: usize,
    never_block_keys: HashSet<String>,
    never_block_users: HashSet<String>,
    clock: SharedClock,
    history: Option<Arc<HistorySink>>,
    kernel: Option<KernelDrop>,
    release_hooks: Mutex<Vec<ReleaseHook>>,
    /// Told when a block was applied ([`Self::add_apply_hook`]).
    apply_hooks: Mutex<Vec<ApplyHook>>,
    /// Cluster replication ([`Self::add_change_hook`]).
    change_hooks: Mutex<Vec<(u64, ChangeHook)>>,
    next_change_hook: AtomicU64,
    /// At least one change hook is registered: changes are collected and
    /// releases leave tombstones. Off for a single instance.
    replicating: AtomicBool,
    /// How long a release is remembered against older block versions from
    /// peers ([`Self::with_tombstone_retention`]).
    tombstone_retention: SignedDuration,
    /// Reloadable settings ([`Self::reconfigure`]); loaded once per call.
    policy: ArcSwap<Policy>,
    state: Mutex<State>,
}

/// The reloadable part of the block list configuration (see
/// [`AutoBlock::reconfigure`] and the crate docs, "Reconfiguration").
#[derive(Debug, Clone)]
struct Policy {
    identity_priority: Vec<Identity>,
    instant_triggers: Vec<String>,
    no_auto_block_stages: Vec<Stage>,
    escalation: Vec<EscalationStep>,
    window: SignedDuration,
    /// After a reload shortened `window`: the previous (longer) window and
    /// when it has run out. Until then strikes, escalation history and
    /// auth failures are pruned with the longer one, so a reload never
    /// drops a strike earlier than the window it was recorded under.
    window_floor: Option<(UtcDateTime, SignedDuration)>,
    auth_failure_threshold: u32,
    strike_threshold: u32,
    max_auto_level: u8,
    /// `max_auto_level` was set explicitly (may reach a `manual` step).
    auto_manual_allowed: bool,
    shared_ip_policy: SharedIpPolicy,
    ip_strike_threshold: u32,
    dedup_window: SignedDuration,
    no_strike_rules: Vec<String>,
}

impl Policy {
    fn new(cfg: &AutoBlockConfig, strike_threshold: u32, explicit_max: Option<u8>) -> Self {
        let mut escalation = cfg.escalation.clone();
        if escalation.is_empty() {
            escalation.push(EscalationStep::Manual);
        }
        let timed = escalation
            .iter()
            .take_while(|s| matches!(s, EscalationStep::For(_)))
            .count();
        let default_max = timed.clamp(1, u8::MAX as usize) as u8;
        Self {
            identity_priority: cfg.identity_priority.clone(),
            instant_triggers: cfg.instant_triggers.clone(),
            no_auto_block_stages: cfg.no_auto_block_stages.clone(),
            escalation,
            window: datetime::duration_from_std(cfg.window.0).unwrap_or(SignedDuration::days(1)),
            window_floor: None,
            auth_failure_threshold: cfg.auth_failure_threshold.max(1),
            strike_threshold: strike_threshold.max(1),
            max_auto_level: explicit_max.unwrap_or(default_max).max(1),
            auto_manual_allowed: explicit_max.is_some(),
            shared_ip_policy: cfg.shared_ip_policy,
            ip_strike_threshold: cfg.ip_strike_threshold.max(1),
            dedup_window: datetime::duration_from_std(cfg.strike_dedup_window.0)
                .unwrap_or(SignedDuration::seconds(60)),
            no_strike_rules: cfg.no_strike_rules.clone(),
        }
    }

    /// The strike / escalation window in force at `now` (see
    /// [`Self::window_floor`]).
    fn window_at(&self, now: UtcDateTime) -> SignedDuration {
        match self.window_floor {
            Some((until, w)) if now < until => w.max(self.window),
            _ => self.window,
        }
    }

    /// Start of the window at `now`.
    fn since(&self, now: UtcDateTime) -> UtcDateTime {
        datetime::saturating_sub(now, self.window_at(now))
    }

    fn step_for(&self, level: u8) -> EscalationStep {
        let idx = (level as usize)
            .saturating_sub(1)
            .min(self.escalation.len() - 1);
        self.escalation[idx]
    }

    /// Most strike timestamps kept per principal: one more than the
    /// highest threshold (so every threshold is reached with an exact
    /// count, and `alert_only`'s once-at-the-threshold warning stays
    /// once), at least [`MIN_STRIKE_QUEUE`]. Older strikes beyond it only
    /// cost memory: instant triggers skip de-duplication, and a principal
    /// that is already blocked keeps producing them at its request rate.
    fn strike_queue_cap(&self) -> usize {
        let highest = self.strike_threshold.max(self.ip_strike_threshold);
        usize::try_from(highest)
            .unwrap_or(usize::MAX)
            .saturating_add(1)
            .max(MIN_STRIKE_QUEUE)
    }

    fn is_instant(&self, f: &Finding) -> bool {
        let cat = f.category.as_string();
        self.instant_triggers
            .iter()
            .any(|t| *t == f.rule_id || *t == cat)
    }
}

impl std::fmt::Debug for AutoBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutoBlock")
            .field("mode", &self.mode)
            .field("escalation", &self.policy.load().escalation)
            .field("ipv6_prefix", &self.ipv6_prefix)
            .field("max_tracked", &self.max_tracked)
            .finish_non_exhaustive()
    }
}

/// Outcome of [`AutoBlock::release`].
#[derive(Debug, Clone, PartialEq)]
pub struct Released {
    pub target: Principal,
    pub level: u8,
}

/// Outcome of [`AutoBlock::forgive`].
#[derive(Debug, Clone, PartialEq)]
pub struct Forgiven {
    pub target: Principal,
    /// Highest level of the blocks that were released, if any was active.
    pub released_level: Option<u8>,
    /// Strikes / escalation history / auth failures were cleared.
    pub reset: bool,
}

fn prune(q: &mut VecDeque<UtcDateTime>, since: UtcDateTime) {
    while q.front().is_some_and(|t| *t < since) {
        q.pop_front();
    }
}

/// Time left until `until` (zero when past).
fn remaining(until: UtcDateTime, now: UtcDateTime) -> Duration {
    datetime::duration_to_std(until - now).unwrap_or(Duration::ZERO)
}

/// Folds IPv4-mapped IPv6 to IPv4 and masks IPv6 to `prefix` bits.
pub fn aggregate_ip(ip: IpAddr, ipv6_prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let prefix = u32::from(ipv6_prefix.min(128));
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// An IPv6 net inside `::ffff:0:0/96` (IPv4-mapped form, e.g.
/// `::ffff:10.0.0.0/104`) as the IPv4 net it maps (`10.0.0.0/8`); other
/// nets unchanged. With canonical addresses (see [`aggregate_ip`]) a mapped
/// net would otherwise never match.
pub fn canonical_net(net: IpNet) -> IpNet {
    if let IpNet::V6(n) = net {
        if n.prefix_len() >= 96 {
            if let Some(v4) = n.network().to_ipv4_mapped() {
                if let Ok(v4net) = Ipv4Net::new(v4, n.prefix_len() - 96) {
                    return IpNet::V4(v4net);
                }
            }
        }
    }
    net
}

/// Keeps a timestamp-queue map under `cap`: drops empty / stale entries,
/// then evicts the least recently touched until 90% of `cap`.
fn cap_queue_map<K: Clone + Eq + Hash>(
    map: &mut HashMap<K, VecDeque<UtcDateTime>>,
    cap: usize,
    since: UtcDateTime,
) {
    if map.len() <= cap {
        return;
    }
    map.retain(|_, q| {
        prune(q, since);
        !q.is_empty()
    });
    if map.len() <= cap {
        return;
    }
    let target = cap - cap / 10;
    let mut by_age: Vec<(UtcDateTime, K)> = map
        .iter()
        .map(|(k, q)| (q.back().copied().unwrap_or(since), k.clone()))
        .collect();
    by_age.sort_by_key(|(t, _)| *t);
    let excess = map.len().saturating_sub(target);
    for (_, k) in by_age.into_iter().take(excess) {
        map.remove(&k);
    }
}

impl AutoBlock {
    /// Builds the block list. `history` persists blocks (`active_blocks`,
    /// `block_history`); `None` keeps everything in memory.
    pub fn new(cfg: &AutoBlockConfig, history: Option<Arc<HistorySink>>) -> Self {
        Self::with_options(cfg, history, AutoBlockOptions::default())
    }

    pub fn with_options(
        cfg: &AutoBlockConfig,
        history: Option<Arc<HistorySink>>,
        opts: AutoBlockOptions,
    ) -> Self {
        Self {
            mode: cfg.mode,
            never_block_ip: cfg
                .never_block_ip
                .iter()
                .copied()
                .map(canonical_net)
                .collect(),
            trusted_proxies: cfg
                .trusted_proxies
                .iter()
                .copied()
                .map(canonical_net)
                .collect(),
            block_shared_keys: opts.block_shared_keys,
            explicit_max_auto_level: opts.max_auto_level,
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            max_tracked: DEFAULT_MAX_TRACKED,
            never_block_keys: cfg
                .never_block_keys
                .iter()
                .filter(|k| !k.is_empty())
                .cloned()
                .collect(),
            never_block_users: cfg
                .never_block_users
                .iter()
                .filter(|u| !u.is_empty())
                .cloned()
                .collect(),
            clock: opts.clock,
            history,
            kernel: None,
            release_hooks: Mutex::new(Vec::new()),
            apply_hooks: Mutex::new(Vec::new()),
            change_hooks: Mutex::new(Vec::new()),
            next_change_hook: AtomicU64::new(1),
            replicating: AtomicBool::new(false),
            tombstone_retention: datetime::duration_from_std(DEFAULT_TOMBSTONE_RETENTION)
                .unwrap_or(SignedDuration::days(30)),
            policy: ArcSwap::from_pointee(Policy::new(
                cfg,
                opts.strike_threshold,
                opts.max_auto_level,
            )),
            state: Mutex::new(State::new()),
        }
    }

    /// Applies the reloadable settings of `cfg` (configuration reload, see
    /// the crate docs, "Reconfiguration"): `identity_priority`,
    /// `instant_triggers`, `no_auto_block_stages`, `escalation`, `window`,
    /// `strike_threshold` (taken from `cfg`, not from
    /// [`AutoBlockOptions`]), `ip_strike_threshold`,
    /// `auth_failure_threshold`, `shared_ip_policy`, `strike_dedup_window`
    /// and `no_strike_rules`. The rest of `cfg` is ignored here: `mode`,
    /// the `never_block_*` exemptions, `trusted_proxies` and `kernel_drop`
    /// keep their value until a restart (see the crate docs), and
    /// `signed_user_header` is read by the proxy, not by the block list.
    ///
    /// The block list, strikes, escalation history, auth failures and
    /// de-duplication state are not touched, and nobody is blocked or
    /// released by the call itself: the new settings are applied from the
    /// next check on. One atomic swap; calls are cheap and may race with
    /// requests (each request sees either the old or the new settings).
    pub fn reconfigure(&self, cfg: &AutoBlockConfig) {
        let now = self.now();
        self.policy.rcu(|old| {
            let mut next = Policy::new(cfg, cfg.strike_threshold, self.explicit_max_auto_level);
            // A shorter window applies once the longer one in force now has
            // run out (strikes recorded under it are kept that long).
            let in_force = old.window_at(now);
            if next.window < in_force {
                next.window_floor = Some((datetime::saturating_add(now, in_force), in_force));
            }
            next
        });
        tracing::info!(target: "shield::block", "block list settings reconfigured (blocks, strikes and escalation history kept)");
    }

    /// Registers a callback run after [`Self::release`] (when a block was
    /// released) and [`Self::forgive`], with the canonical principal, so
    /// other per-principal state (e.g. the proxy's cumulative risk score
    /// and oracle sketches) can be forgotten too. Runs outside the block
    /// map lock; must not block.
    pub fn add_release_hook(&self, hook: ReleaseHook) {
        self.release_hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(hook);
    }

    /// Registers a callback told every time a block is applied here: a
    /// manual or automatic block, or one taken from a peer (never in
    /// shadow mode, which applies none). It runs with the block map
    /// locked, on the thread that applied the block: it must not block
    /// nor call back into the block list. The binary wakes the requests
    /// in flight with it, so that a new block also ends the blocked
    /// principal's responses in flight.
    pub fn add_apply_hook(&self, hook: ApplyHook) {
        self.apply_hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(hook);
    }

    /// Tells the apply hooks that a block was applied.
    pub(crate) fn applied(&self) {
        for h in self
            .apply_hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            h();
        }
    }

    fn run_release_hooks(&self, target: &Principal) {
        let hooks: Vec<ReleaseHook> = self
            .release_hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for h in hooks {
            h(target);
        }
    }

    /// IPv6 aggregation prefix length (clamped to 1..=128; default 64).
    pub fn with_ipv6_prefix(mut self, prefix: u8) -> Self {
        self.ipv6_prefix = prefix.clamp(1, 128);
        self
    }

    /// Cap on each per-principal state map (minimum 16).
    pub fn with_max_tracked(mut self, max: usize) -> Self {
        self.max_tracked = max.max(16);
        self
    }

    /// Drops qualifying IP blocks in the kernel (`auto_block.kernel_drop`).
    /// Call [`Self::kernel_drop_resync`] after [`Self::restore`] so the
    /// kernel sets match the restored blocks.
    pub fn with_kernel_drop(mut self, kd: KernelDrop) -> Self {
        self.kernel = Some(kd);
        self
    }

    /// The kernel-drop handle, if enabled.
    pub fn kernel_drop(&self) -> Option<&KernelDrop> {
        self.kernel.as_ref()
    }

    /// Flushes the kernel sets and re-adds every active qualifying block.
    /// Returns `false` when kernel drop is off or the queue is full (the
    /// re-sync is then retried by the next sweep).
    pub fn kernel_drop_resync(&self) -> bool {
        let Some(kd) = &self.kernel else { return false };
        let now = self.now();
        let st = self.lock();
        let entries = self.kernel_snapshot(kd, &st, now);
        // Sent under the lock: no element change can slip in between the
        // snapshot and the re-sync message.
        kd.try_resync(entries)
    }

    /// The kernel element of a block, when the block qualifies for
    /// kernel drop (see the crate docs).
    fn kernel_element(&self, kd: &KernelDrop, key: &Key, b: &ActiveBlock) -> Option<Element> {
        if self.mode == Mode::Shadow || !b.kernel {
            return None;
        }
        // Unauthenticated-IP blocks must not cut off authenticated users
        // behind the same address; key / user blocks are not addresses.
        let Key::P(Principal::Ip(ip)) = key else {
            return None;
        };
        let ip = *ip;
        if b.level < kd.after_level() && b.until.is_some() {
            return None;
        }
        let e = kd.target().element(ip, self.ipv6_prefix)?;
        if self.net_exempt(&e.net()) {
            return None;
        }
        Some(e)
    }

    /// `net` overlaps `never_block_ip` or `trusted_proxies` (an IPv6 bucket
    /// containing one exempt address is exempt as a whole).
    fn net_exempt(&self, net: &IpNet) -> bool {
        self.never_block_ip
            .iter()
            .chain(&self.trusted_proxies)
            .any(|n| n.contains(net) || net.contains(n))
    }

    /// Re-evaluates the kernel element of `key`'s IP after its block went
    /// from `old` to `new` (either may be absent). No-op unless one of
    /// them qualifies.
    fn kernel_touch(
        &self,
        st: &State,
        key: &Key,
        old: Option<&ActiveBlock>,
        new: Option<&ActiveBlock>,
        now: UtcDateTime,
    ) {
        let Some(kd) = &self.kernel else { return };
        let element = [old, new]
            .into_iter()
            .flatten()
            .find_map(|b| self.kernel_element(kd, key, b));
        let (Some(element), Some(ip)) = (element, key.block_ip()) else {
            return;
        };
        // Union of the IP's qualifying blocks: indefinite wins, else the
        // latest expiry. (Only the all-scope block can qualify today.)
        let mut want: Option<Option<UtcDateTime>> = None;
        for k in [Key::P(Principal::Ip(ip))] {
            let Some(b) = st.active.get(&k) else { continue };
            if b.until.is_some_and(|u| u <= now) || self.kernel_element(kd, &k, b).is_none() {
                continue;
            }
            want = Some(match want {
                None => b.until,
                Some(None) => None,
                Some(Some(a)) => b.until.map(|u| a.max(u)),
            });
        }
        kd.submit(match want {
            None => Op::Remove { element },
            Some(until) => Op::Add {
                element,
                timeout: until.map(|u| remaining(u, now)),
            },
        });
    }

    /// Every active qualifying block as `(element, timeout)`.
    fn kernel_snapshot(
        &self,
        kd: &KernelDrop,
        st: &State,
        now: UtcDateTime,
    ) -> Vec<(Element, Option<Duration>)> {
        let mut m: HashMap<Element, Option<UtcDateTime>> = HashMap::new();
        for (k, b) in &st.active {
            if b.until.is_some_and(|u| u <= now) {
                continue;
            }
            let Some(e) = self.kernel_element(kd, k, b) else {
                continue;
            };
            m.entry(e)
                .and_modify(|cur| {
                    *cur = match (*cur, b.until) {
                        (Some(a), Some(u)) => Some(a.max(u)),
                        _ => None,
                    }
                })
                .or_insert(b.until);
        }
        let mut v: Vec<(Element, Option<Duration>)> = m
            .into_iter()
            .map(|(e, u)| (e, u.map(|u| remaining(u, now))))
            .collect();
        v.sort_by_key(|(e, _)| *e);
        v
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now(&self) -> UtcDateTime {
        self.clock.now()
    }

    /// The bucket an IP is tracked under (IPv6 aggregated to the prefix).
    pub fn ip_bucket(&self, ip: IpAddr) -> IpAddr {
        aggregate_ip(ip, self.ipv6_prefix)
    }

    /// Canonical form of a principal (IPs aggregated).
    fn canonical(&self, p: &Principal) -> Principal {
        match p {
            Principal::Ip(ip) => Principal::Ip(self.ip_bucket(*ip)),
            other => other.clone(),
        }
    }

    /// Reloads active blocks and recent escalation history from the DB.
    /// Returns the number of active blocks restored.
    ///
    /// Rows that expired while Shield was stopped are deleted (`expired`).
    /// At most the in-memory cap is restored: authenticated / admin blocks
    /// always, then unauthenticated-IP and key-from-IP blocks by severity
    /// (indefinite, higher level, later expiry, newer first); the rest are
    /// deleted (`evicted`). A `released` / `forgiven` row resets the
    /// escalation history before it.
    ///
    /// Kernel drop: each row stores whether its block qualified
    /// (`active_blocks.kernel_drop`, see [`ActiveBlock::kernel`]), so
    /// qualifying automatic and manual IP blocks are dropped in the kernel
    /// again after [`Self::kernel_drop_resync`]. Rows written before that
    /// column existed (NULL) fall back to the `block_history` actor: manual
    /// IP blocks keep kernel drop, automatic ones do not (their evidence was
    /// not persisted).
    pub async fn restore(&self) -> Result<usize, HistoryError> {
        let Some(h) = &self.history else { return Ok(0) };
        let store = h.store();
        let now = self.now();
        let rows = store.active_blocks().await?;
        let since = self.policy.load().since(now);
        let hist = store.block_actions_since(since).await?;

        // Latest apply actor per target (manual blocks keep kernel drop)
        // and its time (the version of the block, see `ActiveBlock::since`).
        let mut actor: HashMap<String, bool> = HashMap::new();
        let mut applied: HashMap<String, i64> = HashMap::new();
        for r in &hist {
            if r.action == "blocked" || r.action == "extended" {
                actor.insert(r.target.clone(), r.actor != "auto");
                applied.insert(r.target.clone(), r.ts_ms);
            }
        }
        let mut expired = Vec::new();
        let mut hard = Vec::new();
        let mut soft = Vec::new();
        for r in rows {
            let Some(key) = Key::parse_persisted(&r.target) else {
                continue;
            };
            let until = r.until_ms.map(shield_history::clock::from_ms);
            if until.is_some_and(|u| u <= now) {
                expired.push(key);
                continue;
            }
            // Blocks applied before the window: their row's creation time.
            let since = applied
                .get(&r.target)
                .map(|ms| shield_history::clock::from_ms(*ms))
                .or_else(|| datetime::parse_rfc3339(&r.created_at).ok())
                .map_or_else(|| replication::whole_ms(now), replication::whole_ms);
            let b = ActiveBlock {
                level: r.level.clamp(1, u8::MAX as i64) as u8,
                until,
                strike_count: r.strike_count.max(0) as u32,
                suppressed: 0,
                kernel: r.kernel_drop.unwrap_or(false),
                since,
            };
            match key {
                Key::P(_) => hard.push((key, b, r.target, r.kernel_drop.is_none())),
                _ => soft.push((key, b, r.created_at)),
            }
        }
        // Legacy rows (no stored eligibility): a manual IP block keeps
        // kernel drop. Blocks older than the window: look their actor up.
        let mut lookups = 0usize;
        for (key, b, target, legacy) in &mut hard {
            if !*legacy || !matches!(key, Key::P(Principal::Ip(_))) {
                continue;
            }
            let manual = match actor.get(target.as_str()) {
                Some(m) => *m,
                None if lookups < MAX_RESTORE_LOOKUPS => {
                    lookups += 1;
                    store
                        .block_history(Some(target), None, Some(20))
                        .await?
                        .items
                        .iter()
                        .find(|r| r.action == "blocked" || r.action == "extended")
                        .is_some_and(|r| r.actor != "auto")
                }
                None => false,
            };
            b.kernel = manual;
        }
        // Most severe first: indefinite, level, latest expiry, newest.
        soft.sort_by(|(_, a, ca), (_, b, cb)| {
            (b.until.is_none(), b.level, b.until, cb).cmp(&(
                a.until.is_none(),
                a.level,
                a.until,
                ca,
            ))
        });
        let room = self.max_tracked.saturating_sub(hard.len());
        let evicted: Vec<Key> = soft.iter().skip(room).map(|(k, ..)| k.clone()).collect();
        soft.truncate(room);

        let mut st = self.lock();
        let mut n = 0;
        for (key, b, ..) in hard {
            st.active.insert(key, b);
            n += 1;
        }
        for (key, b, _) in soft {
            st.active.insert(key, b);
            n += 1;
        }
        for r in hist {
            let Some(key) = Key::parse_persisted(&r.target) else {
                continue;
            };
            match r.action.as_str() {
                "blocked" | "extended" => st
                    .blocks
                    .entry(key)
                    .or_default()
                    .push_back(shield_history::clock::from_ms(r.ts_ms)),
                // A release resets the escalation of the principal.
                "released" | "forgiven" => st.blocks.retain(|k, _| !key.covers(k)),
                _ => {}
            }
        }
        cap_queue_map(&mut st.blocks, self.max_tracked, since);
        drop(st);
        for k in &expired {
            self.persist_remove(
                k,
                "expired",
                "auto",
                Some("expired while stopped".into()),
                now,
            );
        }
        for k in &evicted {
            self.persist_remove(
                k,
                "evicted",
                "auto",
                Some("over capacity on restore".into()),
                now,
            );
        }
        if !evicted.is_empty() {
            tracing::warn!(target: "shield::block", evicted = evicted.len(), cap = self.max_tracked, "restore: more persisted blocks than the in-memory cap; dropped the least severe unauthenticated-IP / key-from-IP blocks");
        }
        Ok(n)
    }

    /// Queues an `active_blocks` row removal with a `block_history` row.
    fn persist_remove(
        &self,
        key: &Key,
        action: &'static str,
        actor: &str,
        note: Option<String>,
        at: UtcDateTime,
    ) {
        if let Some(h) = &self.history {
            if let Err(e) = h.record_block(BlockOp::Remove {
                target: key.persisted(),
                action,
                actor: actor.to_string(),
                note,
                at,
            }) {
                tracing::error!(error = %e, action, "failed to queue block removal");
            }
        }
    }

    /// `ip` (canonical: IPv4-mapped folded to IPv4) is in `never_block_ip`
    /// or `trusted_proxies` (compiled with [`canonical_net`]).
    fn ip_exempt(&self, ip: &IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.never_block_ip.iter().any(|n| n.contains(&ip))
            || self.trusted_proxies.iter().any(|n| n.contains(&ip))
    }

    /// Picks the principal to block following `identity_priority`.
    /// IPs in `never_block_ip` / `trusted_proxies` are never chosen; IPv6
    /// addresses are returned aggregated to the configured prefix.
    pub fn resolve_target(&self, source: &Source) -> Option<Principal> {
        self.resolve_with(&self.policy.load(), source)
    }

    fn resolve_with(&self, p: &Policy, source: &Source) -> Option<Principal> {
        for id in &p.identity_priority {
            match id {
                Identity::SignedUser => {
                    if let Some(u) = source.user_id.as_ref().filter(|u| !u.is_empty()) {
                        return Some(Principal::User(u.clone()));
                    }
                }
                Identity::ApiKey => {
                    if let Some(k) = source.key_id.as_ref().filter(|k| !k.is_empty()) {
                        return Some(Principal::Key(k.clone()));
                    }
                }
                Identity::Ip => {
                    if !self.ip_exempt(&source.client_ip) {
                        return Some(Principal::Ip(self.ip_bucket(source.client_ip)));
                    }
                }
            }
        }
        None
    }

    /// Findings that may count against the requester: the built-in
    /// filter ([`counts_as_strike`]), `no_auto_block_stages` and
    /// `no_strike_rules`.
    fn countable<'a>(p: &Policy, findings: &'a [Finding]) -> Vec<&'a Finding> {
        findings
            .iter()
            .filter(|f| !p.no_auto_block_stages.contains(&f.stage))
            .filter(|f| counts_as_strike(f))
            .filter(|f| {
                let cat = f.category.as_string();
                !p.no_strike_rules
                    .iter()
                    .any(|r| *r == f.rule_id || *r == cat)
            })
            .collect()
    }

    /// The request carries a `never_block_users` user / `never_block_keys` key.
    fn allowlisted(&self, source: &Source) -> (bool, bool) {
        let user = source
            .user_id
            .as_ref()
            .is_some_and(|u| self.never_block_users.contains(u));
        let key = source
            .key_id
            .as_ref()
            .is_some_and(|k| self.never_block_keys.contains(k));
        (user, key)
    }

    /// `true` when this evidence must only be logged: the request carries
    /// a `never_block_users` user, or a `never_block_keys` key and the
    /// block would not land on a (non-exempt) signed user.
    fn identity_exempt(&self, source: &Source, key: &Key) -> bool {
        let (user, k) = self.allowlisted(source);
        user || (k && !matches!(key, Key::P(Principal::User(_))))
    }

    /// Whether automatic action against `target` (from
    /// [`AutoBlock::resolve_target`] for `source`) is ruled out by the
    /// `never_block_users` / `never_block_keys` exemptions, by the same
    /// rule as automatic blocks (the circuit breaker, `crate::breaker`).
    pub fn never_automatic(&self, source: &Source, target: &Principal) -> bool {
        let (user, key) = self.allowlisted(source);
        user || (key && !matches!(target, Principal::User(_)))
    }

    /// Counts the violation's (rule, stage) pairs for de-duplication.
    /// `false` when every pair already counted within the window (an
    /// automatic retry of the same rejected request).
    /// `fresh_out` (cluster replication) receives the pairs that counted.
    fn dedup_fresh(
        &self,
        p: &Policy,
        st: &mut State,
        key: &Key,
        findings: &[&Finding],
        now: UtcDateTime,
        mut fresh_out: Option<&mut Vec<StrikeRule>>,
    ) -> bool {
        if p.dedup_window <= SignedDuration::ZERO {
            if let Some(out) = fresh_out {
                out.extend(findings.iter().map(|f| StrikeRule::of(f)));
            }
            return true;
        }
        let since = datetime::saturating_sub(now, p.dedup_window);
        let mut fresh = false;
        for f in findings {
            let k = (key.clone(), f.rule_id.clone(), f.stage);
            match st.recent.get(&k) {
                Some(t) if *t > since => {}
                _ => {
                    st.recent.insert(k, now);
                    fresh = true;
                    if let Some(out) = fresh_out.as_deref_mut() {
                        out.push(StrikeRule::of(f));
                    }
                }
            }
        }
        if st.recent.len() > self.max_tracked {
            st.recent.retain(|_, t| *t > since);
            if st.recent.len() > self.max_tracked {
                let mut by_age: Vec<(UtcDateTime, DedupKey)> =
                    st.recent.iter().map(|(k, t)| (*t, k.clone())).collect();
                by_age.sort_by_key(|(t, _)| *t);
                let excess = st.recent.len() - (self.max_tracked - self.max_tracked / 10);
                for (_, k) in by_age.into_iter().take(excess) {
                    st.recent.remove(&k);
                }
            }
        }
        fresh
    }

    /// Keeps the active map under the cap by evicting unauthenticated-IP
    /// and key-from-IP blocks that expire soonest. Hard blocks are never
    /// evicted.
    fn cap_active(&self, st: &mut State) {
        if st.active.len() <= self.max_tracked {
            return;
        }
        let target = self.max_tracked - self.max_tracked / 10;
        let mut soft: Vec<(Option<UtcDateTime>, Key)> = st
            .active
            .iter()
            .filter(|(k, _)| matches!(k, Key::Anon(_) | Key::Shared(..)))
            .map(|(k, b)| (b.until, k.clone()))
            .collect();
        // Timed blocks first (soonest expiry), indefinite ones last.
        soft.sort_by_key(|(u, _)| (u.is_none(), *u));
        let excess = st.active.len().saturating_sub(target);
        let mut evicted = 0usize;
        let now = self.now();
        for (_, k) in soft.into_iter().take(excess) {
            if let Some(b) = st.active.remove(&k) {
                self.kernel_touch(st, &k, Some(&b), None, now);
            }
            // Delete the persisted row too, or `active_blocks` grows.
            self.persist_remove(
                &k,
                "evicted",
                "auto",
                Some("active block map over capacity".into()),
                now,
            );
            evicted += 1;
        }
        if evicted > 0 {
            tracing::warn!(target: "shield::block", evicted, cap = self.max_tracked, "active block map over capacity; evicted unauthenticated-IP blocks");
        }
    }

    /// Applies a block (the caller decided one is due).
    fn apply(
        &self,
        p: &Policy,
        st: &mut State,
        key: Key,
        ctx: ApplyCtx,
        out: &mut Outbox,
    ) -> Option<BlockInfo> {
        let ApplyCtx {
            strike_count,
            request_id,
            note,
            level_cap,
            kernel,
            auth_reset,
        } = ctx;
        let now = self.now();
        let window_start = p.since(now);
        // Already blocked (OPS-1): count the hit on the existing block; do
        // not re-apply, escalate, persist or report a new block.
        if self.suppress_if_blocked(st, &key, strike_count, now) {
            return None;
        }
        let blocks = st.blocks.entry(key.clone()).or_default();
        prune(blocks, window_start);
        let max = level_cap.map_or(p.max_auto_level, |c| c.clamp(1, p.max_auto_level));
        let level = (blocks.len() + 1).min(max as usize) as u8;
        let until = match p.step_for(level) {
            EscalationStep::For(d) => {
                // Like chrono's `TimeDelta::from_std`, a duration above
                // `i64::MAX` ms counts as zero.
                Some(datetime::saturating_add(
                    now,
                    datetime::duration_from_std(d).unwrap_or(SignedDuration::ZERO),
                ))
            }
            EscalationStep::Manual if p.auto_manual_allowed => None,
            // Indefinite blocks need an admin unless explicitly allowed.
            EscalationStep::Manual => Some(datetime::saturating_add(
                now,
                datetime::duration_from_std(AUTO_FALLBACK_BLOCK).unwrap_or(SignedDuration::days(1)),
            )),
        };
        let target = key.principal();
        let info = BlockInfo {
            target: target.clone(),
            level,
            until,
            strike_count,
        };
        if self.mode == Mode::Shadow {
            tracing::info!(target: "shield::block", principal = %target, scope = ?key.scope(), level, "shadow: would block");
            return None;
        }
        let since = Self::next_version(st, &key, now);
        st.blocks.entry(key.clone()).or_default().push_back(since);
        let block = ActiveBlock {
            level,
            until,
            strike_count,
            suppressed: 0,
            kernel,
            since,
        };
        let prev = st.active.insert(key.clone(), block.clone());
        self.kernel_touch(st, &key, prev.as_ref(), Some(&block), now);
        self.applied();
        cap_queue_map(&mut st.blocks, self.max_tracked, window_start);
        self.cap_active(st);
        let action = if prev.is_some() {
            "extended"
        } else {
            "blocked"
        };
        tracing::warn!(target: "shield::block", principal = %target, scope = ?key.scope(), level, until = ?until.map(Rfc3339), strike_count, "principal blocked");
        out.block(&key, &block, "auto", note.as_deref(), auth_reset);
        if let Some(h) = &self.history {
            let op = BlockOp::Apply {
                target: key.persisted(),
                action,
                level,
                until,
                strike_count,
                request_id,
                actor: "auto".into(),
                note,
                at: since,
                kernel_drop: kernel,
            };
            if let Err(e) = h.record_block(op) {
                tracing::error!(error = %e, "failed to queue block persistence");
            }
        }
        Some(info)
    }

    /// True (and the hit counted) when `key` is covered by an active block:
    /// its own, or for unauthenticated-IP / key-from-IP evidence, an
    /// all-scope block of the same IP or key.
    fn suppress_if_blocked(
        &self,
        st: &mut State,
        key: &Key,
        strike_count: u32,
        now: UtcDateTime,
    ) -> bool {
        let mut covering = vec![key.clone()];
        match key {
            Key::Anon(ip) => covering.push(Key::P(Principal::Ip(*ip))),
            Key::Shared(k, ip) => {
                covering.push(Key::P(Principal::Key(k.clone())));
                covering.push(Key::P(Principal::Ip(*ip)));
            }
            Key::P(_) => {}
        }
        for k in covering {
            if self.lookup(st, &k, now).is_none() {
                continue;
            }
            if let Some(b) = st.active.get_mut(&k) {
                b.suppressed = b.suppressed.saturating_add(1);
                b.strike_count = b.strike_count.max(strike_count);
                tracing::debug!(target: "shield::block", principal = %k.principal(), level = b.level, suppressed = b.suppressed, "violation while blocked; block not re-applied");
            }
            return true;
        }
        false
    }

    /// Currently active blocks (expired ones are pruned). Unauthenticated-IP
    /// blocks are reported as `Principal::Ip`; see [`Self::active_entries`]
    /// for the scope.
    pub fn active(&self) -> Vec<BlockInfo> {
        self.active_entries().into_iter().map(|e| e.info).collect()
    }

    /// Currently active blocks with their scope.
    pub fn active_entries(&self) -> Vec<ActiveEntry> {
        let now = self.now();
        let mut st = self.lock();
        self.sweep(&mut st, now, true);
        let mut v: Vec<ActiveEntry> = st
            .active
            .iter()
            .map(|(k, b)| ActiveEntry {
                info: BlockInfo {
                    target: k.principal(),
                    level: b.level,
                    until: b.until,
                    strike_count: b.strike_count,
                },
                scope: k.scope(),
                ip: k.ip(),
                suppressed_hits: b.suppressed,
            })
            .collect();
        v.sort_by_key(|e| (e.info.target.to_string(), e.scope as u8, e.ip));
        v
    }

    fn record_expired(&self, key: &Key, now: UtcDateTime) {
        if let Some(h) = &self.history {
            let _ = h.record_block(BlockOp::Remove {
                target: key.persisted(),
                action: "expired",
                actor: "auto".into(),
                note: None,
                at: now,
            });
        }
    }

    /// Full expiry sweep; rate-limited unless `force`.
    fn sweep(&self, st: &mut State, now: UtcDateTime, force: bool) {
        if !force
            && st
                .last_sweep
                .is_some_and(|t| now - t < SignedDuration::seconds(SWEEP_EVERY_SECS))
        {
            return;
        }
        st.last_sweep = Some(now);
        let expired: Vec<Key> = st
            .active
            .iter()
            .filter(|(_, b)| b.until.is_some_and(|u| u <= now))
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            if let Some(b) = st.active.remove(&k) {
                self.kernel_touch(st, &k, Some(&b), None, now);
            }
            self.record_expired(&k, now);
        }
        // An element change was dropped (queue full): repair with a snapshot.
        if let Some(kd) = &self.kernel {
            if kd.take_resync_due() {
                let entries = self.kernel_snapshot(kd, st, now);
                kd.try_resync(entries);
            }
        }
        let since = self.policy.load().since(now);
        cap_queue_map(&mut st.strikes, self.max_tracked, since);
        cap_queue_map(&mut st.blocks, self.max_tracked, since);
        cap_queue_map(&mut st.auth_failures, self.max_tracked, since);
    }

    /// Looks up one key, expiring it lazily.
    fn lookup(&self, st: &mut State, key: &Key, now: UtcDateTime) -> Option<ActiveBlock> {
        let b = st.active.get(key)?;
        if b.until.is_some_and(|u| u <= now) {
            if let Some(b) = st.active.remove(key) {
                self.kernel_touch(st, key, Some(&b), None, now);
            }
            self.record_expired(key, now);
            return None;
        }
        Some(b.clone())
    }

    /// Manual release (admin API). For an IP this removes the all-scope,
    /// the unauthenticated-IP and the key-from-IP blocks of the address;
    /// for a key also its key-from-IP blocks. The principal is forgiven:
    /// strikes, escalation history (so the next block starts at level 1
    /// again), de-duplication state and auth failures are cleared; the
    /// `block_history` audit rows stay. Release hooks run when a block was
    /// released. `None` when nothing was blocked.
    pub fn release(
        &self,
        target: &Principal,
        actor: &str,
        note: Option<String>,
    ) -> Option<Released> {
        let (target, level, _) = self.reset_principal(target, actor, note, false);
        let level = level?;
        self.run_release_hooks(&target);
        Some(Released { target, level })
    }

    /// Like [`Self::release`], but also when nothing is blocked: clears
    /// strikes and escalation history of the principal (admin "forgive",
    /// e.g. after fixing a client that produced false positives) and runs
    /// the release hooks. Without an active block a `forgiven` audit row
    /// is written, which a restart honours.
    pub fn forgive(&self, target: &Principal, actor: &str, note: Option<String>) -> Forgiven {
        let (target, released_level, reset) = self.reset_principal(target, actor, note, true);
        self.run_release_hooks(&target);
        Forgiven {
            target,
            released_level,
            reset,
        }
    }

    /// Release + forgive. Returns the canonical target, the highest
    /// released level and whether any counter was cleared.
    fn reset_principal(
        &self,
        target: &Principal,
        actor: &str,
        note: Option<String>,
        audit_idle: bool,
    ) -> (Principal, Option<u8>, bool) {
        let now = self.now();
        let target = self.canonical(target);
        let root = Key::P(target.clone());
        let mut out = self.outbox();
        let mut st = self.lock();
        // Every key the principal covers (IP: anon + key-from-IP; key:
        // key-from-IP), wherever it has state.
        let mut keys = vec![root.clone()];
        if let Principal::Ip(ip) = &target {
            keys.push(Key::Anon(*ip));
        }
        let related: HashSet<Key> = st
            .active
            .keys()
            .chain(st.strikes.keys())
            .chain(st.blocks.keys())
            .chain(st.recent.keys().map(|(k, ..)| k))
            .filter(|k| root.covers(k))
            .cloned()
            .collect();
        for k in related {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
        let mut reset = false;
        if let Principal::Ip(ip) = &target {
            reset |= st.auth_failures.remove(ip).is_some();
        }
        let mut level = None;
        // Cluster replication: the release is newer than every version it
        // removes, also one stamped by a peer whose clock runs ahead, and
        // than the previous release of the principal.
        let mut at = Self::release_stamp(&st, &root, now);
        for k in &keys {
            reset |= st.strikes.remove(k).is_some();
            reset |= st.blocks.remove(k).is_some();
            let Some(removed) = st.active.remove(k) else {
                continue;
            };
            at = at.max(removed.since);
            self.kernel_touch(&st, k, Some(&removed), None, now);
            level = Some(level.map_or(removed.level, |l: u8| l.max(removed.level)));
            self.persist_remove(k, "released", actor, note.clone(), now);
        }
        let before = st.recent.len();
        st.recent.retain(|(k, ..), _| !root.covers(k));
        reset |= st.recent.len() != before;
        if out.is_on() {
            self.remember_tombstone(&mut st, root.clone(), at);
            out.release(&target, at, actor, note.as_deref(), audit_idle);
        }
        drop(st);
        self.emit(out);
        if level.is_none() && audit_idle {
            self.persist_remove(&root, "forgiven", actor, note, now);
        }
        if level.is_some() || reset {
            tracing::info!(target: "shield::block", principal = %target, actor, released = level.is_some(), "principal released and forgiven (strikes and escalation reset)");
        }
        (target, level, reset)
    }

    /// Manual block (admin API). The block applies to every request of the
    /// principal (an IP block also hits authenticated requests from it).
    /// `until = None` blocks until released (key / user revocation).
    pub fn block_manual(
        &self,
        target: Principal,
        until: Option<UtcDateTime>,
        actor: &str,
        note: Option<String>,
    ) -> BlockInfo {
        let now = self.now();
        let target = self.canonical(&target);
        let key = Key::P(target.clone());
        let mut out = self.outbox();
        let mut st = self.lock();
        let prev = st.active.get(&key).map(|b| (b.level, b.suppressed));
        let level = prev.map_or(1, |p| p.0);
        let strike_count = st.strikes.get(&key).map_or(0, |q| q.len() as u32);
        let since = Self::next_version(&st, &key, now);
        let block = ActiveBlock {
            level,
            until,
            strike_count,
            suppressed: prev.map_or(0, |p| p.1),
            // A human chose this address.
            kernel: true,
            since,
        };
        let old = st.active.insert(key.clone(), block.clone());
        self.kernel_touch(&st, &key, old.as_ref(), Some(&block), now);
        self.applied();
        self.cap_active(&mut st);
        out.block(&key, &block, actor, note.as_deref(), false);
        tracing::warn!(target: "shield::block", principal = %target, until = ?until.map(Rfc3339), actor, "manual block");
        if let Some(h) = &self.history {
            if let Err(e) = h.record_block(BlockOp::Apply {
                target: key.persisted(),
                action: if prev.is_some() {
                    "extended"
                } else {
                    "blocked"
                },
                level,
                until,
                strike_count,
                request_id: None,
                actor: actor.to_string(),
                note,
                at: since,
                kernel_drop: true,
            }) {
                tracing::error!(error = %e, "failed to queue manual block");
            }
        }
        drop(st);
        self.emit(out);
        BlockInfo {
            target,
            level,
            until,
            strike_count,
        }
    }

    /// Number of tracked entries per map `(active, strikes, blocks, auth_failures)`.
    pub fn tracked(&self) -> (usize, usize, usize, usize) {
        let st = self.lock();
        (
            st.active.len(),
            st.strikes.len(),
            st.blocks.len(),
            st.auth_failures.len(),
        )
    }
}

fn has_user(source: &Source) -> bool {
    source.user_id.as_ref().is_some_and(|u| !u.is_empty())
}

fn authenticated(source: &Source) -> bool {
    source.key_id.as_ref().is_some_and(|k| !k.is_empty())
        || source.user_id.as_ref().is_some_and(|u| !u.is_empty())
}

#[async_trait]
impl BlockList for AutoBlock {
    /// Checks user, key and IP blocks. Unauthenticated-IP blocks only apply
    /// when the source carries neither a key nor a signed user.
    async fn is_blocked(&self, source: &Source) -> Option<BlockInfo> {
        if self.mode == Mode::Shadow {
            return None;
        }
        let now = self.now();
        let authed = authenticated(source);
        let mut st = self.lock();
        self.sweep(&mut st, now, false);
        let mut keys: Vec<Key> = Vec::with_capacity(4);
        if let Some(u) = source.user_id.as_ref().filter(|u| !u.is_empty()) {
            keys.push(Key::P(Principal::User(u.clone())));
        }
        if let Some(k) = source.key_id.as_ref().filter(|k| !k.is_empty()) {
            keys.push(Key::P(Principal::Key(k.clone())));
        }
        // `never_block_keys` / `never_block_users`: only explicit blocks of
        // the key / user itself apply, never address-derived ones.
        let (user_ok, key_ok) = self.allowlisted(source);
        if !self.ip_exempt(&source.client_ip) && !user_ok && !key_ok {
            let ip = self.ip_bucket(source.client_ip);
            if let Some(k) = source.key_id.as_ref().filter(|k| !k.is_empty()) {
                keys.push(Key::Shared(k.clone(), ip));
            }
            keys.push(Key::P(Principal::Ip(ip)));
            if !authed {
                keys.push(Key::Anon(ip));
            }
        }
        for k in keys {
            if let Some(b) = self.lookup(&mut st, &k, now) {
                return Some(BlockInfo {
                    target: k.principal(),
                    level: b.level,
                    until: b.until,
                    strike_count: b.strike_count,
                });
            }
        }
        None
    }

    async fn record_violation(&self, v: &Violation) -> Option<BlockInfo> {
        // One settings snapshot for the whole decision (a concurrent
        // reconfiguration applies from the next violation on).
        let p = self.policy.load_full();
        if !v.enforced || p.no_auto_block_stages.contains(&v.stage) {
            return None;
        }
        let countable = Self::countable(&p, &v.findings);
        if countable.is_empty() {
            return None;
        }
        let target = self.resolve_with(&p, &v.source)?;
        let key = match target {
            // Evidence from an unauthenticated request only counts against
            // "unauthenticated requests from this IP".
            Principal::Ip(ip) if !authenticated(&v.source) => Key::Anon(ip),
            // A key with no signed user behind it may be shared (OPS-2):
            // block it only from this client IP, and if that IP is a
            // trusted proxy / never-block address, only the request.
            Principal::Key(k) if !self.block_shared_keys && !has_user(&v.source) => {
                if self.ip_exempt(&v.source.client_ip) {
                    tracing::info!(target: "shield::block", key = %k, ip = %v.source.client_ip, "shared key violation from an exempt IP: request rejected, nothing blocked");
                    return None;
                }
                Key::Shared(k, self.ip_bucket(v.source.client_ip))
            }
            p => Key::P(p),
        };
        let rule = countable.first().map(|f| f.rule_id.clone());
        if self.identity_exempt(&v.source, &key) {
            tracing::info!(target: "shield::block", principal = %key.principal(), rule = ?rule, "violation by a never_block key / user: request rejected, nothing blocked");
            return None;
        }
        // IP-only principals may stand for many people (NAT, a chat
        // front-end without per-user identity): `shared_ip_policy`.
        let ip_only = matches!(key, Key::Anon(_) | Key::P(Principal::Ip(_)));
        let transport_instant = countable
            .iter()
            .any(|f| f.stage == Stage::Transport && p.is_instant(f));
        let any_instant = countable.iter().any(|f| p.is_instant(f));
        let (instant, threshold) = match (ip_only, p.shared_ip_policy) {
            (false, _) | (true, SharedIpPolicy::Block) => (any_instant, p.strike_threshold),
            (true, SharedIpPolicy::Threshold) => (transport_instant, p.ip_strike_threshold),
            (true, SharedIpPolicy::AlertOnly) => (transport_instant, u32::MAX),
        };
        // The client address came from X-Forwarded-For (a trusted proxy):
        // never escalate past the first step without a human.
        let client = v.source.client_ip.to_canonical();
        let peer = v.source.peer_ip.to_canonical();
        let via_proxy = ip_only && client != peer;
        // Kernel drop needs an all-scope IP block from attack evidence
        // (not probe-only) for the TCP peer itself.
        let kernel = matches!(key, Key::P(Principal::Ip(_)))
            && client == peer
            && countable
                .iter()
                .any(|f| f.category != Category::AdminEndpointProbe);
        let now = self.now();
        let since = p.since(now);
        let mut out = self.outbox();
        let mut fresh = Vec::new();
        let mut st = self.lock();
        self.sweep(&mut st, now, false);
        // An automatic retry of the same rejected request: one strike.
        let fresh_out = out.is_on().then_some(&mut fresh);
        if !self.dedup_fresh(&p, &mut st, &key, &countable, now, fresh_out) {
            tracing::debug!(target: "shield::block", principal = %key.principal(), rule = ?rule, "repeated violation within the de-duplication window: no new strike");
            if !instant {
                return None;
            }
        }
        // Peers count the strike too (not a retry: only fresh pairs).
        let stamp = Self::event_stamp(&st, &key, now);
        out.strike(&key, fresh, stamp);
        let q = st.strikes.entry(key.clone()).or_default();
        prune(q, since);
        q.push_back(now);
        // Bounded per principal (instant triggers skip de-duplication and a
        // blocked principal keeps producing them); never below a threshold.
        let cap = p.strike_queue_cap();
        while q.len() > cap {
            q.pop_front();
        }
        let strikes = u32::try_from(q.len()).unwrap_or(u32::MAX);
        cap_queue_map(&mut st.strikes, self.max_tracked, since);
        if !instant && strikes < threshold {
            if ip_only
                && p.shared_ip_policy == SharedIpPolicy::AlertOnly
                && strikes == p.ip_strike_threshold
            {
                tracing::warn!(target: "shield::block", principal = %key.principal(), strikes, "shared_ip_policy alert_only: IP-only principal reached ip_strike_threshold; not blocked");
            }
            drop(st);
            self.emit(out);
            return None;
        }
        let applied = self.apply(
            &p,
            &mut st,
            key,
            ApplyCtx {
                strike_count: strikes,
                request_id: v.request_id,
                note: rule,
                level_cap: via_proxy.then_some(1),
                kernel,
                auth_reset: false,
            },
            &mut out,
        );
        drop(st);
        self.emit(out);
        applied
    }

    async fn record_auth_failure(&self, source: &Source) -> Option<BlockInfo> {
        let raw = source.client_ip;
        if self.ip_exempt(&raw) {
            return None;
        }
        let ip = self.ip_bucket(raw);
        let p = self.policy.load_full();
        let now = self.now();
        let since = p.since(now);
        let mut out = self.outbox();
        let mut st = self.lock();
        self.sweep(&mut st, now, false);
        let stamp = Self::event_stamp(&st, &Key::Anon(ip), now);
        let q = st.auth_failures.entry(ip).or_default();
        prune(q, since);
        q.push_back(now);
        let n = q.len() as u32;
        out.auth_failure(ip, stamp);
        if n < p.auth_failure_threshold {
            cap_queue_map(&mut st.auth_failures, self.max_tracked, since);
            drop(st);
            self.emit(out);
            return None;
        }
        st.auth_failures.remove(&ip);
        // Failed auth carries no key/user identity: block unauthenticated
        // requests from the IP; a client with a valid key is unaffected.
        let applied = self.apply(
            &p,
            &mut st,
            Key::Anon(ip),
            ApplyCtx {
                strike_count: n,
                request_id: None,
                note: Some("auth_bruteforce".into()),
                level_cap: None,
                // Never in the kernel: the address may be a shared NAT.
                kernel: false,
                auth_reset: true,
            },
            &mut out,
        );
        drop(st);
        self.emit(out);
        applied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_ipv6_and_mapped() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:1:2:3".parse().unwrap();
        assert_eq!(aggregate_ip(a, 64), aggregate_ip(b, 64));
        assert_eq!(
            aggregate_ip(a, 64),
            "2001:db8:1:2::".parse::<IpAddr>().unwrap()
        );
        assert_ne!(
            aggregate_ip(a, 64),
            aggregate_ip("2001:db8:1:3::1".parse().unwrap(), 64)
        );
        assert_eq!(
            aggregate_ip("::ffff:192.0.2.1".parse().unwrap(), 64),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(aggregate_ip(a, 128), a);
    }

    #[test]
    fn mapped_nets_compile_to_ipv4() {
        let n = |s: &str| s.parse::<IpNet>().unwrap();
        assert_eq!(canonical_net(n("::ffff:10.0.0.0/104")), n("10.0.0.0/8"));
        assert_eq!(canonical_net(n("::ffff:192.0.2.7/128")), n("192.0.2.7/32"));
        assert_eq!(canonical_net(n("::ffff:0:0/96")), n("0.0.0.0/0"));
        // Not inside the mapped range: unchanged.
        assert_eq!(canonical_net(n("::/0")), n("::/0"));
        assert_eq!(canonical_net(n("2001:db8::/32")), n("2001:db8::/32"));
        assert_eq!(canonical_net(n("10.0.0.0/8")), n("10.0.0.0/8"));
    }

    #[test]
    fn exemptions_match_mapped_addresses_and_nets() {
        let cfg: AutoBlockConfig = serde_yaml::from_str(
            r#"{"never_block_ip": ["10.0.1.0/24", "::ffff:172.16.0.0/108"],
                "trusted_proxies": ["::ffff:10.0.9.5/128", "192.168.5.0/24"]}"#,
        )
        .unwrap();
        let b = AutoBlock::new(&cfg, None);
        for ip in [
            "::ffff:10.0.1.20",
            "10.0.1.20",
            "172.16.3.4",
            "::ffff:172.16.3.4",
            "10.0.9.5",
            "::ffff:10.0.9.5",
            "::ffff:192.168.5.1",
        ] {
            assert!(b.ip_exempt(&ip.parse().unwrap()), "{ip} must be exempt");
        }
        for ip in ["10.0.2.1", "::ffff:10.0.2.1", "2001:db8::1"] {
            assert!(
                !b.ip_exempt(&ip.parse().unwrap()),
                "{ip} must not be exempt"
            );
        }
    }

    #[test]
    fn persisted_keys_roundtrip() {
        let k = Key::Anon("192.0.2.1".parse().unwrap());
        assert_eq!(k.persisted(), "unauth-ip:192.0.2.1");
        assert_eq!(Key::parse_persisted(&k.persisted()), Some(k));
        let k = Key::P(Principal::Key("a".into()));
        assert_eq!(Key::parse_persisted(&k.persisted()), Some(k));
        let k = Key::Shared("team/a:b".into(), "2001:db8::".parse().unwrap());
        assert_eq!(k.persisted(), "key-ip:2001:db8::/team/a:b");
        assert_eq!(Key::parse_persisted(&k.persisted()), Some(k));
        assert_eq!(Key::parse_persisted("key-ip:192.0.2.1/"), None);
    }

    #[test]
    fn queue_map_cap_evicts_oldest() {
        let t0 = UtcDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let mut m: HashMap<u32, VecDeque<UtcDateTime>> = HashMap::new();
        for i in 0..100u32 {
            m.insert(i, VecDeque::from([t0 + SignedDuration::seconds(i as i64)]));
        }
        cap_queue_map(&mut m, 50, t0);
        assert!(m.len() <= 50);
        assert!(m.contains_key(&99));
        assert!(!m.contains_key(&0));
    }

    fn probe(source: Source) -> Violation {
        Violation {
            request_id: None,
            source,
            stage: Stage::Transport,
            findings: vec![Finding::deterministic(
                "t",
                "admin_endpoint_probe",
                Category::AdminEndpointProbe,
            )
            .with_stage(Stage::Transport)],
            enforced: true,
        }
    }

    fn strike_len(ab: &AutoBlock, key: &Key) -> usize {
        ab.lock().strikes.get(key).map_or(0, VecDeque::len)
    }

    /// Instant triggers skip strike de-duplication, and a principal that is
    /// already blocked keeps producing them: the proxy records an
    /// admin-path probe before authentication, and a probe that carries any
    /// `Authorization` header passes the pre-auth IP block check. Every one
    /// used to append a timestamp kept for the whole `window` (24 h), so one
    /// client grew its queue at its request rate (the map cap only bounds
    /// the number of principals, not each queue).
    #[tokio::test]
    async fn strike_queue_is_bounded_while_blocked() {
        let cfg: AutoBlockConfig =
            serde_yaml::from_str("instant_triggers: [admin_endpoint_probe]\nwindow: 24h\n")
                .unwrap();
        let ab = AutoBlock::new(&cfg, None);
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let v = probe(Source::from_peer(ip));
        assert!(
            ab.record_violation(&v).await.is_some(),
            "first probe blocks"
        );
        for _ in 0..10_000 {
            assert!(ab.record_violation(&v).await.is_none());
        }
        let len = strike_len(&ab, &Key::Anon(ip));
        assert!(len <= MIN_STRIKE_QUEUE, "{len} strike timestamps kept");
        // Still blocked; the hits are counted on the block.
        assert!(ab.is_blocked(&Source::from_peer(ip)).await.is_some());
        assert_eq!(ab.active_entries()[0].suppressed_hits, 10_000);
    }

    /// The bound never undercuts a threshold: a principal still reaches
    /// `ip_strike_threshold` / `strike_threshold` (here above the floor).
    #[tokio::test]
    async fn strike_queue_bound_keeps_thresholds_reachable() {
        let cfg: AutoBlockConfig = serde_yaml::from_str(
            "window: 24h\nstrike_dedup_window: 0s\nip_strike_threshold: 200\n",
        )
        .unwrap();
        let ab = AutoBlock::new(&cfg, None);
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let v = probe(Source::from_peer(ip));
        for i in 1..200 {
            assert!(ab.record_violation(&v).await.is_none(), "blocked at {i}");
        }
        assert_eq!(strike_len(&ab, &Key::Anon(ip)), 199);
        let b = ab.record_violation(&v).await.expect("200th strike blocks");
        assert_eq!(b.strike_count, 200);
    }
}
