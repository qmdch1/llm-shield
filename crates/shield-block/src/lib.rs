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
//! # Kernel drop
//!
//! With [`AutoBlock::with_kernel_drop`] (`auto_block.kernel_drop`), IP
//! blocks at escalation level `>= after_level`, and indefinite IP blocks,
//! are also added to an nftables set so their packets are dropped by the
//! kernel ([`kernel`]). Only [`Principal::Ip`] and unauthenticated-IP blocks
//! qualify; key / user blocks and key-from-IP blocks never do (other users
//! may share the IP), nor addresses in (or overlapping) `never_block_ip` /
//! `trusted_proxies`, loopback or unspecified addresses, nor anything in
//! shadow mode. Every change of a qualifying block (apply, manual block,
//! release, expiry, eviction) recomputes the kernel element of that IP.
#![forbid(unsafe_code)]

pub mod kernel;

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ipnet::{IpNet, Ipv4Net};
use serde::Serialize;
use shield_config::{AutoBlockConfig, EscalationStep, Identity, Mode};
use shield_core::{BlockInfo, BlockList, Category, Finding, Principal, Source, Stage, Violation};
use shield_history::{BlockOp, HistoryError, HistorySink, SharedClock, SystemClock};

use kernel::{Element, KernelDrop, Op};

/// Default cap on each per-principal state map.
pub const DEFAULT_MAX_TRACKED: usize = 100_000;

/// Default IPv6 aggregation prefix.
pub const DEFAULT_IPV6_PREFIX: u8 = 64;

/// Persisted target prefix of unauthenticated-IP blocks (`unauth-ip:<ip>`).
pub const UNAUTH_IP_PREFIX: &str = "unauth-ip:";

/// How often the whole active-block map is swept for expired entries.
const SWEEP_EVERY_SECS: i64 = 30;

/// Persisted target prefix of key-from-IP blocks (`key-ip:<ip>/<key id>`).
pub const KEY_FROM_IP_PREFIX: &str = "key-ip:";

/// Duration used when an automatic block lands on a `manual` escalation
/// step without [`AutoBlockOptions::max_auto_level`] allowing it.
pub const AUTO_FALLBACK_BLOCK: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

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
    until: Option<DateTime<Utc>>,
    strike_count: u32,
    /// Violations recorded while the block was active.
    suppressed: u64,
}

#[derive(Debug)]
struct State {
    active: HashMap<Key, ActiveBlock>,
    /// Violation timestamps per key (within `window`).
    strikes: HashMap<Key, VecDeque<DateTime<Utc>>>,
    /// Times a block was applied per key (drives escalation).
    blocks: HashMap<Key, VecDeque<DateTime<Utc>>>,
    /// Failed authentications per aggregated IP.
    auth_failures: HashMap<IpAddr, VecDeque<DateTime<Utc>>>,
    last_sweep: Option<DateTime<Utc>>,
}

impl State {
    fn new() -> Self {
        Self {
            active: HashMap::new(),
            strikes: HashMap::new(),
            blocks: HashMap::new(),
            auth_failures: HashMap::new(),
            last_sweep: None,
        }
    }
}

/// Auto-block [`BlockList`] implementation.
pub struct AutoBlock {
    mode: Mode,
    identity_priority: Vec<Identity>,
    never_block_ip: Vec<IpNet>,
    trusted_proxies: Vec<IpNet>,
    instant_triggers: Vec<String>,
    no_auto_block_stages: Vec<Stage>,
    escalation: Vec<EscalationStep>,
    window: chrono::Duration,
    auth_failure_threshold: u32,
    strike_threshold: u32,
    block_shared_keys: bool,
    max_auto_level: u8,
    /// `max_auto_level` was set explicitly (may reach a `manual` step).
    auto_manual_allowed: bool,
    ipv6_prefix: u8,
    max_tracked: usize,
    clock: SharedClock,
    history: Option<Arc<HistorySink>>,
    kernel: Option<KernelDrop>,
    state: Mutex<State>,
}

impl std::fmt::Debug for AutoBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutoBlock")
            .field("mode", &self.mode)
            .field("escalation", &self.escalation)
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

fn prune(q: &mut VecDeque<DateTime<Utc>>, since: DateTime<Utc>) {
    while q.front().is_some_and(|t| *t < since) {
        q.pop_front();
    }
}

/// Time left until `until` (zero when past).
fn remaining(until: DateTime<Utc>, now: DateTime<Utc>) -> Duration {
    (until - now).to_std().unwrap_or(Duration::ZERO)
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
    map: &mut HashMap<K, VecDeque<DateTime<Utc>>>,
    cap: usize,
    since: DateTime<Utc>,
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
    let mut by_age: Vec<(DateTime<Utc>, K)> = map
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
        let mut escalation = cfg.escalation.clone();
        if escalation.is_empty() {
            escalation.push(EscalationStep::Manual);
        }
        let timed = escalation
            .iter()
            .take_while(|s| matches!(s, EscalationStep::For(_)))
            .count();
        let default_max = timed.clamp(1, u8::MAX as usize) as u8;
        let max_auto_level = opts.max_auto_level.unwrap_or(default_max).max(1);
        Self {
            mode: cfg.mode,
            identity_priority: cfg.identity_priority.clone(),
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
            instant_triggers: cfg.instant_triggers.clone(),
            no_auto_block_stages: cfg.no_auto_block_stages.clone(),
            escalation,
            window: chrono::Duration::from_std(cfg.window.0)
                .unwrap_or_else(|_| chrono::Duration::days(1)),
            auth_failure_threshold: cfg.auth_failure_threshold.max(1),
            strike_threshold: opts.strike_threshold.max(1),
            block_shared_keys: opts.block_shared_keys,
            max_auto_level,
            auto_manual_allowed: opts.max_auto_level.is_some(),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            max_tracked: DEFAULT_MAX_TRACKED,
            clock: opts.clock,
            history,
            kernel: None,
            state: Mutex::new(State::new()),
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
        if self.mode == Mode::Shadow {
            return None;
        }
        let ip = match key {
            Key::P(Principal::Ip(ip)) | Key::Anon(ip) => *ip,
            Key::P(_) | Key::Shared(..) => return None,
        };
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
        now: DateTime<Utc>,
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
        // latest expiry.
        let mut want: Option<Option<DateTime<Utc>>> = None;
        for k in [Key::P(Principal::Ip(ip)), Key::Anon(ip)] {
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
        now: DateTime<Utc>,
    ) -> Vec<(Element, Option<Duration>)> {
        let mut m: HashMap<Element, Option<DateTime<Utc>>> = HashMap::new();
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

    fn now(&self) -> DateTime<Utc> {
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
    pub async fn restore(&self) -> Result<usize, HistoryError> {
        let Some(h) = &self.history else { return Ok(0) };
        let store = h.store();
        let now = self.now();
        let rows = store.active_blocks().await?;
        let since = now - self.window;
        let hist = store.block_actions_since(since).await?;
        let mut st = self.lock();
        let mut n = 0;
        for r in rows {
            let Some(key) = Key::parse_persisted(&r.target) else {
                continue;
            };
            let until = r.until_ms.map(shield_history::clock::from_ms);
            if until.is_some_and(|u| u <= now) {
                continue;
            }
            st.active.insert(
                key,
                ActiveBlock {
                    level: r.level.clamp(1, u8::MAX as i64) as u8,
                    until,
                    strike_count: r.strike_count.max(0) as u32,
                    suppressed: 0,
                },
            );
            n += 1;
        }
        for r in hist {
            if r.action != "blocked" && r.action != "extended" {
                continue;
            }
            if let Some(key) = Key::parse_persisted(&r.target) {
                st.blocks
                    .entry(key)
                    .or_default()
                    .push_back(shield_history::clock::from_ms(r.ts_ms));
            }
        }
        cap_queue_map(&mut st.blocks, self.max_tracked, since);
        Ok(n)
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
        for id in &self.identity_priority {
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

    fn is_instant(&self, f: &Finding) -> bool {
        let cat = f.category.as_string();
        self.instant_triggers
            .iter()
            .any(|t| *t == f.rule_id || *t == cat)
    }

    /// Findings that may count against the requester.
    fn countable<'a>(&self, findings: &'a [Finding]) -> Vec<&'a Finding> {
        findings
            .iter()
            .filter(|f| !self.no_auto_block_stages.contains(&f.stage))
            // Canary leaks: block the response only; a human decides the cause.
            .filter(|f| f.category != Category::Canary)
            .collect()
    }

    fn step_for(&self, level: u8) -> EscalationStep {
        let idx = (level as usize)
            .saturating_sub(1)
            .min(self.escalation.len() - 1);
        self.escalation[idx]
    }

    /// Keeps the active map under the cap by evicting unauthenticated-IP
    /// and key-from-IP blocks that expire soonest. Hard blocks are never
    /// evicted.
    fn cap_active(&self, st: &mut State) {
        if st.active.len() <= self.max_tracked {
            return;
        }
        let target = self.max_tracked - self.max_tracked / 10;
        let mut soft: Vec<(Option<DateTime<Utc>>, Key)> = st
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
            evicted += 1;
        }
        if evicted > 0 {
            tracing::warn!(target: "shield::block", evicted, cap = self.max_tracked, "active block map over capacity; evicted unauthenticated-IP blocks");
        }
    }

    /// Applies a block (the caller decided one is due).
    fn apply(
        &self,
        st: &mut State,
        key: Key,
        strike_count: u32,
        request_id: Option<uuid::Uuid>,
        note: Option<String>,
    ) -> Option<BlockInfo> {
        let now = self.now();
        let since = now - self.window;
        // Already blocked (OPS-1): count the hit on the existing block; do
        // not re-apply, escalate, persist or report a new block.
        if self.suppress_if_blocked(st, &key, strike_count, now) {
            return None;
        }
        let blocks = st.blocks.entry(key.clone()).or_default();
        prune(blocks, since);
        let level = (blocks.len() + 1).min(self.max_auto_level as usize) as u8;
        let until = match self.step_for(level) {
            EscalationStep::For(d) => {
                Some(now + chrono::Duration::from_std(d).unwrap_or(chrono::Duration::zero()))
            }
            EscalationStep::Manual if self.auto_manual_allowed => None,
            // Indefinite blocks need an admin unless explicitly allowed.
            EscalationStep::Manual => Some(
                now + chrono::Duration::from_std(AUTO_FALLBACK_BLOCK)
                    .unwrap_or(chrono::Duration::days(1)),
            ),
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
        blocks.push_back(now);
        let block = ActiveBlock {
            level,
            until,
            strike_count,
            suppressed: 0,
        };
        let prev = st.active.insert(key.clone(), block.clone());
        self.kernel_touch(st, &key, prev.as_ref(), Some(&block), now);
        cap_queue_map(&mut st.blocks, self.max_tracked, since);
        self.cap_active(st);
        let action = if prev.is_some() {
            "extended"
        } else {
            "blocked"
        };
        tracing::warn!(target: "shield::block", principal = %target, scope = ?key.scope(), level, until = ?until, strike_count, "principal blocked");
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
                at: now,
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
        now: DateTime<Utc>,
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

    fn record_expired(&self, key: &Key, now: DateTime<Utc>) {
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
    fn sweep(&self, st: &mut State, now: DateTime<Utc>, force: bool) {
        if !force
            && st
                .last_sweep
                .is_some_and(|t| now - t < chrono::Duration::seconds(SWEEP_EVERY_SECS))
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
        let since = now - self.window;
        cap_queue_map(&mut st.strikes, self.max_tracked, since);
        cap_queue_map(&mut st.blocks, self.max_tracked, since);
        cap_queue_map(&mut st.auth_failures, self.max_tracked, since);
    }

    /// Looks up one key, expiring it lazily.
    fn lookup(&self, st: &mut State, key: &Key, now: DateTime<Utc>) -> Option<ActiveBlock> {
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

    /// Manual release (admin API). Clears strikes for the principal. For an
    /// IP this removes both the all-scope and the unauthenticated-IP block.
    pub fn release(
        &self,
        target: &Principal,
        actor: &str,
        note: Option<String>,
    ) -> Option<Released> {
        let now = self.now();
        let target = self.canonical(target);
        let mut st = self.lock();
        let mut keys = vec![Key::P(target.clone())];
        if let Principal::Ip(ip) = &target {
            keys.push(Key::Anon(*ip));
        }
        // Key-from-IP blocks of this key / IP.
        let related: Vec<Key> = st
            .active
            .keys()
            .chain(st.strikes.keys())
            .filter(|k| match (k, &target) {
                (Key::Shared(kk, _), Principal::Key(t)) => kk == t,
                (Key::Shared(_, ip), Principal::Ip(t)) => ip == t,
                _ => false,
            })
            .cloned()
            .collect();
        for k in related {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
        let mut level = None;
        for k in keys {
            st.strikes.remove(&k);
            if let Principal::Ip(ip) = &target {
                st.auth_failures.remove(ip);
            }
            let Some(removed) = st.active.remove(&k) else {
                continue;
            };
            self.kernel_touch(&st, &k, Some(&removed), None, now);
            level = Some(level.map_or(removed.level, |l: u8| l.max(removed.level)));
            if let Some(h) = &self.history {
                if let Err(e) = h.record_block(BlockOp::Remove {
                    target: k.persisted(),
                    action: "released",
                    actor: actor.to_string(),
                    note: note.clone(),
                    at: now,
                }) {
                    tracing::error!(error = %e, "failed to queue block release");
                }
            }
        }
        level.map(|level| Released { target, level })
    }

    /// Manual block (admin API). The block applies to every request of the
    /// principal (an IP block also hits authenticated requests from it).
    /// `until = None` blocks until released (key / user revocation).
    pub fn block_manual(
        &self,
        target: Principal,
        until: Option<DateTime<Utc>>,
        actor: &str,
        note: Option<String>,
    ) -> BlockInfo {
        let now = self.now();
        let target = self.canonical(&target);
        let key = Key::P(target.clone());
        let mut st = self.lock();
        let prev = st.active.get(&key).map(|b| (b.level, b.suppressed));
        let level = prev.map_or(1, |p| p.0);
        let strike_count = st.strikes.get(&key).map_or(0, |q| q.len() as u32);
        let block = ActiveBlock {
            level,
            until,
            strike_count,
            suppressed: prev.map_or(0, |p| p.1),
        };
        let old = st.active.insert(key.clone(), block.clone());
        self.kernel_touch(&st, &key, old.as_ref(), Some(&block), now);
        self.cap_active(&mut st);
        tracing::warn!(target: "shield::block", principal = %target, until = ?until, actor, "manual block");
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
                at: now,
            }) {
                tracing::error!(error = %e, "failed to queue manual block");
            }
        }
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
        if !self.ip_exempt(&source.client_ip) {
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
        if !v.enforced || self.no_auto_block_stages.contains(&v.stage) {
            return None;
        }
        let countable = self.countable(&v.findings);
        if countable.is_empty() {
            return None;
        }
        let target = self.resolve_target(&v.source)?;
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
        let instant = countable.iter().any(|f| self.is_instant(f));
        let now = self.now();
        let since = now - self.window;
        let mut st = self.lock();
        self.sweep(&mut st, now, false);
        let q = st.strikes.entry(key.clone()).or_default();
        prune(q, since);
        q.push_back(now);
        let strikes = q.len() as u32;
        cap_queue_map(&mut st.strikes, self.max_tracked, since);
        if !instant && strikes < self.strike_threshold {
            return None;
        }
        let note = countable.first().map(|f| f.rule_id.clone());
        self.apply(&mut st, key, strikes, v.request_id, note)
    }

    async fn record_auth_failure(&self, source: &Source) -> Option<BlockInfo> {
        let raw = source.client_ip;
        if self.ip_exempt(&raw) {
            return None;
        }
        let ip = self.ip_bucket(raw);
        let now = self.now();
        let since = now - self.window;
        let mut st = self.lock();
        self.sweep(&mut st, now, false);
        let q = st.auth_failures.entry(ip).or_default();
        prune(q, since);
        q.push_back(now);
        let n = q.len() as u32;
        if n < self.auth_failure_threshold {
            cap_queue_map(&mut st.auth_failures, self.max_tracked, since);
            return None;
        }
        st.auth_failures.remove(&ip);
        // Failed auth carries no key/user identity: block unauthenticated
        // requests from the IP; a client with a valid key is unaffected.
        self.apply(
            &mut st,
            Key::Anon(ip),
            n,
            None,
            Some("auth_bruteforce".into()),
        )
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
        let t0 = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let mut m: HashMap<u32, VecDeque<DateTime<Utc>>> = HashMap::new();
        for i in 0..100u32 {
            m.insert(
                i,
                VecDeque::from([t0 + chrono::Duration::seconds(i as i64)]),
            );
        }
        cap_queue_map(&mut m, 50, t0);
        assert!(m.len() <= 50);
        assert!(m.contains_key(&99));
        assert!(!m.contains_key(&0));
    }
}
