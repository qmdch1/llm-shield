//! Replication of the block state between Shield instances (the
//! `shield-cluster` crate drives it; nothing here does I/O).
//!
//! # Observing changes
//!
//! [`AutoBlock::add_change_hook`] registers a callback that receives every
//! change another instance has to know about: a strike that counted
//! ([`ChangeKind::Strike`]), a failed authentication
//! ([`ChangeKind::AuthFailure`]), a block that was applied, automatically or
//! by an admin ([`ChangeKind::Block`], with its scope, level, expiry, actor
//! and note), and a release or forgive ([`ChangeKind::Release`]). Hooks run
//! outside the block map lock, once per change, and must not block. With no
//! hook registered nothing is collected and a single instance behaves
//! exactly as before.
//!
//! # Applying a peer's change
//!
//! [`AutoBlock::apply_remote`] applies a change that came from a peer
//! without telling the hooks again (no echo, no loop). Applying the same
//! change twice is a no-op (recent change ids are remembered), and so is
//! applying an outdated one:
//!
//! - **Strikes and auth failures** are counted with the time they happened
//!   on the peer and the same (rule, stage) de-duplication as local ones. A
//!   counted strike never blocks by itself on the receiving instance: the
//!   instance that sees the violation that reaches the threshold blocks,
//!   and its block is replicated.
//! - **Blocks are versioned** by the time they were applied
//!   ([`BlockRecord::since`], whole milliseconds). The most recent version
//!   of a key wins; an equal or older one is ignored.
//! - **Releases leave a tombstone**: the principal's key and the time of
//!   the release. A release removes every block version of the principal
//!   (and of the scoped keys it covers) that is not newer than the
//!   tombstone, and resets the strikes, escalation history and auth
//!   failures recorded before it. A block version that is not newer than a
//!   tombstone is never adopted, so a peer that missed a release cannot
//!   bring the block back. A local block applied after a release is always
//!   newer than the tombstone (its version is bumped past it), so it
//!   replicates even when the release was stamped by a peer whose clock
//!   runs ahead. A strike, failed authentication or second release
//!   recorded after a release is stamped after it too, also within the
//!   same millisecond, so peers that applied the release count it like
//!   the origin. Tombstones are kept for
//!   [`DEFAULT_TOMBSTONE_RETENTION`] ([`AutoBlock::with_tombstone_retention`])
//!   and rebuilt from `block_history` by [`AutoBlock::restore_tombstones`].
//!
//! # Repair
//!
//! [`AutoBlock::replication_snapshot`] lists the active blocks and
//! tombstones; [`AutoBlock::merge_remote_snapshot`] merges a peer's list
//! with the rules above (tombstones first, then blocks), so a lost message,
//! a full queue or a restart converges at the next comparison.
//!
//! # Records
//!
//! A block or release that came from a peer is written to the local
//! history like a local one, with the actor `peer:<node>` and the
//! originating actor in the note, so it survives a restart and `shield why`
//! explains it on every instance. Nothing here publishes a security event.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use shield_core::datetime::{self, Rfc3339, SignedDuration, UtcDateTime};
use shield_core::{Finding, Principal, Stage};
use shield_history::{BlockOp, HistoryError};
use uuid::Uuid;

use crate::{cap_queue_map, prune, ActiveBlock, AutoBlock, BlockScope, Key, Policy, State};

/// How long a release is remembered against older block versions from
/// peers (30 days). A peer that was stopped for longer may bring back a
/// block that was released meanwhile: release it again there.
pub const DEFAULT_TOMBSTONE_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);

/// Ids of applied peer changes remembered for de-duplication.
const SEEN_CAP: usize = 65_536;

/// Longest actor / note carried in a change (bytes, cut at a character
/// boundary).
const MAX_TEXT: usize = 512;

/// `t` rounded down to whole milliseconds: the precision of block versions
/// and tombstones (the history store and the wire keep milliseconds, so a
/// version survives a round trip exactly).
pub(crate) fn whole_ms(t: UtcDateTime) -> UtcDateTime {
    datetime::from_unix_millis(datetime::unix_millis(t)).unwrap_or(t)
}

fn one_ms() -> SignedDuration {
    SignedDuration::milliseconds(1)
}

fn clip(s: &str) -> String {
    if s.len() <= MAX_TEXT {
        return s.to_string();
    }
    let mut end = MAX_TEXT;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Inserts `t` keeping `q` sorted; an equal timestamp already present is
/// kept once when `unique`.
fn insert_sorted(q: &mut VecDeque<UtcDateTime>, t: UtcDateTime, unique: bool) {
    let pos = q.partition_point(|x| *x < t);
    if unique && q.get(pos) == Some(&t) {
        return;
    }
    q.insert(pos, t);
}

/// A block-list key: a principal and the scope its block applies to.
/// Written as the `active_blocks.target` string (`ip:<addr>`,
/// `key:<id>`, `user:<id>`, `unauth-ip:<addr>`, `key-ip:<addr>/<id>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlockKey(pub(crate) Key);

impl BlockKey {
    /// The all-scope key of a principal.
    pub fn of(principal: Principal) -> Self {
        Self(Key::P(principal))
    }

    /// The principal (an unauthenticated-IP block reports its IP, a
    /// key-from-IP block its key).
    pub fn principal(&self) -> Principal {
        self.0.principal()
    }

    pub fn scope(&self) -> BlockScope {
        self.0.scope()
    }

    /// Client IP of a [`BlockScope::KeyFromIp`] key.
    pub fn ip(&self) -> Option<IpAddr> {
        self.0.ip()
    }
}

impl fmt::Display for BlockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.persisted())
    }
}

impl FromStr for BlockKey {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Key::parse_persisted(s)
            .map(Self)
            .ok_or_else(|| format!("invalid block key: {s:?}"))
    }
}

/// A (rule id, stage) pair that counted as a strike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrikeRule {
    pub rule: String,
    pub stage: Stage,
}

impl StrikeRule {
    pub(crate) fn of(f: &Finding) -> Self {
        Self {
            rule: f.rule_id.clone(),
            stage: f.stage,
        }
    }
}

/// One version of an active block.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockRecord {
    pub key: BlockKey,
    pub level: u8,
    /// `None` = indefinite.
    pub until: Option<UtcDateTime>,
    pub strike_count: u32,
    /// When this version was applied (whole milliseconds): the most recent
    /// version wins.
    pub since: UtcDateTime,
    /// Qualifies for kernel drop where it is applied (the originating
    /// instance's evidence decision; the receiver applies its own
    /// `kernel_drop` rules on top).
    pub kernel: bool,
}

/// A release / forgive remembered against older block versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    /// The released principal's key (it covers the scoped keys of the
    /// principal), or a scoped key restored from `block_history`.
    pub key: BlockKey,
    pub at: UtcDateTime,
}

/// What changed (see the module docs).
#[derive(Debug, Clone, PartialEq)]
pub enum ChangeKind {
    /// A violation counted as a strike against `key`; `rules` are the
    /// (rule, stage) pairs that were not de-duplicated.
    Strike {
        key: BlockKey,
        rules: Vec<StrikeRule>,
    },
    /// A failed authentication from `ip` (the aggregated bucket).
    AuthFailure { ip: IpAddr },
    /// A block was applied. `actor` is `auto` or the admin's id.
    Block {
        block: BlockRecord,
        actor: String,
        note: Option<String>,
        /// The block comes from `auth_failure_threshold`: the address'
        /// auth-failure counter was reset with it.
        auth_reset: bool,
    },
    /// `target` was released (`forgive: false`) or forgiven.
    Release {
        target: Principal,
        actor: String,
        note: Option<String>,
        forgive: bool,
    },
}

/// One replicated change.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    /// Unique (UUID v7); a change applied twice is a no-op.
    pub id: Uuid,
    /// When it happened on the originating instance (whole milliseconds):
    /// the strike / failure time, the block version
    /// ([`BlockRecord::since`]) or the release (tombstone) time.
    pub at: UtcDateTime,
    pub kind: ChangeKind,
}

/// Called with every replicated change (see the module docs).
pub type ChangeHook = Arc<dyn Fn(&Change) + Send + Sync>;

/// Returned by [`AutoBlock::add_change_hook`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChangeHookId(u64);

/// Result of [`AutoBlock::apply_remote`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteOutcome {
    /// The state changed.
    Applied,
    /// This change was applied before.
    Duplicate,
    /// Superseded: an equal or newer block version, or a release that is
    /// not older, is already known here.
    Stale,
    /// Nothing to do (an expired block, a strike outside the window or
    /// de-duplicated, an exempt address).
    Ignored,
}

/// Result of [`AutoBlock::merge_remote_snapshot`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeOutcome {
    /// Block versions adopted from the peer.
    pub adopted: usize,
    /// Local blocks removed by the peer's tombstones.
    pub released: usize,
}

/// Active blocks and tombstones of one instance.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReplicationSnapshot {
    pub blocks: Vec<BlockRecord>,
    pub tombstones: Vec<Tombstone>,
}

/// Changes collected under the lock, handed to the hooks after it.
pub(crate) struct Outbox(Option<Vec<Change>>);

impl Outbox {
    pub(crate) fn is_on(&self) -> bool {
        self.0.is_some()
    }

    fn push(&mut self, at: UtcDateTime, kind: impl FnOnce() -> ChangeKind) {
        if let Some(v) = &mut self.0 {
            v.push(Change {
                id: Uuid::now_v7(),
                at: whole_ms(at),
                kind: kind(),
            });
        }
    }

    pub(crate) fn strike(&mut self, key: &Key, rules: Vec<StrikeRule>, now: UtcDateTime) {
        if rules.is_empty() {
            return;
        }
        self.push(now, || ChangeKind::Strike {
            key: BlockKey(key.clone()),
            rules,
        });
    }

    pub(crate) fn auth_failure(&mut self, ip: IpAddr, now: UtcDateTime) {
        self.push(now, || ChangeKind::AuthFailure { ip });
    }

    pub(crate) fn block(
        &mut self,
        key: &Key,
        b: &ActiveBlock,
        actor: &str,
        note: Option<&str>,
        auth_reset: bool,
    ) {
        self.push(b.since, || ChangeKind::Block {
            block: BlockRecord {
                key: BlockKey(key.clone()),
                level: b.level,
                until: b.until,
                strike_count: b.strike_count,
                since: b.since,
                kernel: b.kernel,
            },
            actor: clip(actor),
            note: note.map(clip),
            auth_reset,
        });
    }

    pub(crate) fn release(
        &mut self,
        target: &Principal,
        at: UtcDateTime,
        actor: &str,
        note: Option<&str>,
        forgive: bool,
    ) {
        self.push(at, || ChangeKind::Release {
            target: target.clone(),
            actor: clip(actor),
            note: note.map(clip),
            forgive,
        });
    }
}

/// "`actor`: `note`", the note of a record written for a peer's change.
fn origin_note(actor: &str, note: Option<&str>) -> String {
    match note {
        Some(n) if !n.is_empty() => format!("{actor}: {n}"),
        _ => actor.to_string(),
    }
}

/// What a remote release did, for the hooks run after the lock.
struct ResetDone {
    outcome: RemoteOutcome,
    removed: usize,
    principal: Principal,
}

impl AutoBlock {
    /// Registers a callback that receives every change to replicate (see
    /// the module docs). It runs outside the block map lock, after the
    /// change, on the thread that made it (a request task): it must not
    /// block. Changes applied with [`Self::apply_remote`] /
    /// [`Self::merge_remote_snapshot`] are not reported.
    pub fn add_change_hook(&self, hook: ChangeHook) -> ChangeHookId {
        let id = self.next_change_hook.fetch_add(1, Ordering::Relaxed);
        let mut hooks = self.change_hooks.lock().unwrap_or_else(|e| e.into_inner());
        hooks.push((id, hook));
        self.replicating.store(true, Ordering::Release);
        ChangeHookId(id)
    }

    /// Removes a hook; `false` when it was not registered. Tombstones are
    /// no longer recorded once the last hook is gone.
    pub fn remove_change_hook(&self, id: ChangeHookId) -> bool {
        let mut hooks = self.change_hooks.lock().unwrap_or_else(|e| e.into_inner());
        let before = hooks.len();
        hooks.retain(|(i, _)| *i != id.0);
        self.replicating.store(!hooks.is_empty(), Ordering::Release);
        hooks.len() != before
    }

    /// How long releases are remembered against older block versions from
    /// peers (default [`DEFAULT_TOMBSTONE_RETENTION`], at least one
    /// second).
    pub fn with_tombstone_retention(mut self, retention: Duration) -> Self {
        self.tombstone_retention =
            datetime::duration_from_std(retention.max(Duration::from_secs(1)))
                .unwrap_or(SignedDuration::days(30));
        self
    }

    pub(crate) fn outbox(&self) -> Outbox {
        Outbox(self.replicating.load(Ordering::Acquire).then(Vec::new))
    }

    /// Hands collected changes to the hooks (call without the lock).
    pub(crate) fn emit(&self, out: Outbox) {
        let Some(changes) = out.0.filter(|v| !v.is_empty()) else {
            return;
        };
        let hooks: Vec<ChangeHook> = self
            .change_hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(_, h)| h.clone())
            .collect();
        for c in &changes {
            for h in &hooks {
                h(c);
            }
        }
    }

    /// Latest tombstone that covers `key` (its own, or its principal's).
    fn tomb_covering(st: &State, key: &Key) -> Option<UtcDateTime> {
        let mut roots = vec![key.clone()];
        match key {
            Key::Anon(ip) => roots.push(Key::P(Principal::Ip(*ip))),
            Key::Shared(k, ip) => {
                roots.push(Key::P(Principal::Key(k.clone())));
                roots.push(Key::P(Principal::Ip(*ip)));
            }
            Key::P(_) => {}
        }
        roots
            .iter()
            .filter_map(|r| st.tombstones.get(r).copied())
            .max()
    }

    /// The version of a block applied now on `key`: newer than the
    /// covering tombstone and than the block it replaces.
    pub(crate) fn next_version(st: &State, key: &Key, now: UtcDateTime) -> UtcDateTime {
        let mut v = whole_ms(now);
        if let Some(t) = Self::tomb_covering(st, key) {
            v = v.max(t + one_ms());
        }
        if let Some(b) = st.active.get(key) {
            v = v.max(b.since + one_ms());
        }
        v
    }

    /// The time a strike or failed authentication on `key`, recorded now,
    /// is replicated with: after every release known here that covers
    /// `key`. A peer drops such a change when it is not newer than a
    /// release it applied, so one recorded after a release on this
    /// instance within the same millisecond would be counted here and
    /// dropped there. (The local counters keep `now`.)
    pub(crate) fn event_stamp(st: &State, key: &Key, now: UtcDateTime) -> UtcDateTime {
        let at = whole_ms(now);
        match Self::tomb_covering(st, key) {
            Some(t) if t >= at => t + one_ms(),
            _ => at,
        }
    }

    /// The time a release / forgive of `root` made now is replicated with:
    /// newer than the previous release of `root` known here, so that a
    /// second release within the same millisecond (which also clears what
    /// was recorded after the first one) is not dropped by the peers as
    /// "not newer".
    pub(crate) fn release_stamp(st: &State, root: &Key, now: UtcDateTime) -> UtcDateTime {
        let at = whole_ms(now);
        match st.tombstones.get(root) {
            Some(t) if *t >= at => *t + one_ms(),
            _ => at,
        }
    }

    /// Records a tombstone (the later of the known and `at`), bounded.
    pub(crate) fn remember_tombstone(&self, st: &mut State, key: Key, at: UtcDateTime) {
        let e = st.tombstones.entry(key).or_insert(at);
        *e = (*e).max(at);
        if st.tombstones.len() > self.max_tracked {
            let horizon = datetime::saturating_sub(self.now(), self.tombstone_retention);
            st.tombstones.retain(|_, t| *t >= horizon);
            if st.tombstones.len() > self.max_tracked {
                let mut by_age: Vec<(UtcDateTime, Key)> =
                    st.tombstones.iter().map(|(k, t)| (*t, k.clone())).collect();
                by_age.sort_by_key(|(t, _)| *t);
                let excess = st.tombstones.len() - (self.max_tracked - self.max_tracked / 10);
                for (_, k) in by_age.into_iter().take(excess) {
                    st.tombstones.remove(&k);
                }
            }
        }
    }

    fn mark_seen(st: &mut State, id: Uuid) -> bool {
        if !st.seen.insert(id) {
            return false;
        }
        st.seen_order.push_back(id);
        while st.seen_order.len() > SEEN_CAP {
            if let Some(old) = st.seen_order.pop_front() {
                st.seen.remove(&old);
            }
        }
        true
    }

    /// A peer's key in this instance's canonical form (IPs aggregated).
    fn canonical_key(&self, k: &Key) -> Key {
        match k {
            Key::P(p) => Key::P(self.canonical(p)),
            Key::Anon(ip) => Key::Anon(self.ip_bucket(*ip)),
            Key::Shared(id, ip) => Key::Shared(id.clone(), self.ip_bucket(*ip)),
        }
    }

    /// Applies a change received from peer `peer` (its `cluster.node`
    /// name) without reporting it to the change hooks (see the module
    /// docs). Records are written with the actor `peer:<peer>`; a release
    /// runs the release hooks like a local one. Never publishes an event.
    pub fn apply_remote(&self, change: &Change, peer: &str) -> RemoteOutcome {
        let now = self.now();
        let p = self.policy.load_full();
        let actor = format!("peer:{peer}");
        let mut st = self.lock();
        if !Self::mark_seen(&mut st, change.id) {
            return RemoteOutcome::Duplicate;
        }
        match &change.kind {
            ChangeKind::Strike { key, rules } => {
                let key = self.canonical_key(&key.0);
                self.remote_strike(&p, &mut st, key, rules, change.at, now)
            }
            ChangeKind::AuthFailure { ip } => {
                self.remote_auth_failure(&p, &mut st, *ip, change.at, now)
            }
            ChangeKind::Block {
                block,
                actor: origin,
                note,
                auth_reset,
            } => {
                let note = origin_note(origin, note.as_deref());
                self.adopt(&p, &mut st, block, &actor, note, *auth_reset, now)
            }
            ChangeKind::Release {
                target,
                actor: origin,
                note,
                forgive,
            } => {
                let root = Key::P(self.canonical(target));
                let note = origin_note(origin, note.as_deref());
                let done =
                    self.reset_remote(&mut st, root, change.at, &actor, note, *forgive, false, now);
                drop(st);
                if done.outcome == RemoteOutcome::Applied {
                    self.run_release_hooks(&done.principal);
                }
                done.outcome
            }
        }
    }

    fn remote_strike(
        &self,
        p: &Policy,
        st: &mut State,
        key: Key,
        rules: &[StrikeRule],
        at: UtcDateTime,
        now: UtcDateTime,
    ) -> RemoteOutcome {
        // Ordered against releases with the origin's own stamp (it stamps
        // a strike after the releases it knew), before the clamp below: a
        // receiver whose clock is behind must not take a strike made after
        // a release for one made before it.
        if Self::tomb_covering(st, &key).is_some_and(|t| t >= at) {
            return RemoteOutcome::Stale;
        }
        // A clock ahead of ours must not keep a strike longer.
        let at = at.min(now);
        let window_start = p.since(now);
        if rules.is_empty() || at < window_start {
            return RemoteOutcome::Ignored;
        }
        let mut fresh = p.dedup_window <= SignedDuration::ZERO;
        if !fresh {
            for r in rules {
                let k = (key.clone(), r.rule.clone(), r.stage);
                match st.recent.get(&k).copied() {
                    Some(t) if (t - at).abs() < p.dedup_window => {}
                    seen => {
                        st.recent.insert(k, seen.map_or(at, |t| t.max(at)));
                        fresh = true;
                    }
                }
            }
            if st.recent.len() > self.max_tracked {
                let since = datetime::saturating_sub(now, p.dedup_window);
                st.recent.retain(|_, t| *t > since);
            }
        }
        if !fresh {
            return RemoteOutcome::Ignored;
        }
        let cap = p.strike_queue_cap();
        let q = st.strikes.entry(key).or_default();
        prune(q, window_start);
        insert_sorted(q, at, false);
        while q.len() > cap {
            q.pop_front();
        }
        cap_queue_map(&mut st.strikes, self.max_tracked, window_start);
        RemoteOutcome::Applied
    }

    fn remote_auth_failure(
        &self,
        p: &Policy,
        st: &mut State,
        ip: IpAddr,
        at: UtcDateTime,
        now: UtcDateTime,
    ) -> RemoteOutcome {
        if self.ip_exempt(&ip) {
            return RemoteOutcome::Ignored;
        }
        let ip = self.ip_bucket(ip);
        // Ordered against releases before the clamp (see `remote_strike`).
        if Self::tomb_covering(st, &Key::Anon(ip)).is_some_and(|t| t >= at) {
            return RemoteOutcome::Stale;
        }
        let at = at.min(now);
        let window_start = p.since(now);
        if at < window_start {
            return RemoteOutcome::Ignored;
        }
        let q = st.auth_failures.entry(ip).or_default();
        prune(q, window_start);
        insert_sorted(q, at, false);
        cap_queue_map(&mut st.auth_failures, self.max_tracked, window_start);
        RemoteOutcome::Applied
    }

    /// Adopts a peer's block version when it is the most recent one known
    /// here and not older than a release.
    #[allow(clippy::too_many_arguments)]
    fn adopt(
        &self,
        p: &Policy,
        st: &mut State,
        rec: &BlockRecord,
        actor: &str,
        note: String,
        auth_reset: bool,
        now: UtcDateTime,
    ) -> RemoteOutcome {
        let key = self.canonical_key(&rec.key.0);
        if rec.until.is_some_and(|u| u <= now) {
            return RemoteOutcome::Ignored;
        }
        if Self::tomb_covering(st, &key).is_some_and(|t| t >= rec.since) {
            return RemoteOutcome::Stale;
        }
        let prev = self.lookup(st, &key, now);
        if prev.as_ref().is_some_and(|b| b.since >= rec.since) {
            return RemoteOutcome::Stale;
        }
        // A full map evicts unauthenticated-IP / key-from-IP blocks: do
        // not take new ones from a peer (each comparison would re-adopt
        // what the cap just evicted).
        if prev.is_none()
            && matches!(key, Key::Anon(_) | Key::Shared(..))
            && st.active.len() >= self.max_tracked
        {
            return RemoteOutcome::Ignored;
        }
        let block = ActiveBlock {
            level: rec.level.max(1),
            until: rec.until,
            strike_count: rec.strike_count,
            suppressed: prev.as_ref().map_or(0, |b| b.suppressed),
            kernel: rec.kernel,
            since: rec.since,
        };
        st.active.insert(key.clone(), block.clone());
        // One escalation-history entry per block: the replaced version's
        // entry makes room for this one (two instances that blocked at the
        // same time count once).
        let window_start = p.since(now);
        let h = st.blocks.entry(key.clone()).or_default();
        if let Some(old) = &prev {
            if let Some(pos) = h.iter().position(|t| *t == old.since) {
                h.remove(pos);
            }
        }
        insert_sorted(h, rec.since, true);
        prune(h, window_start);
        if auth_reset {
            if let Key::Anon(ip) = &key {
                if let Some(q) = st.auth_failures.get_mut(ip) {
                    q.retain(|t| *t > rec.since);
                }
            }
        }
        self.kernel_touch(st, &key, prev.as_ref(), Some(&block), now);
        self.applied();
        cap_queue_map(&mut st.blocks, self.max_tracked, window_start);
        self.cap_active(st);
        tracing::warn!(
            target: "shield::block",
            principal = %key.principal(),
            scope = ?key.scope(),
            level = block.level,
            until = ?block.until.map(Rfc3339),
            actor,
            "principal blocked (replicated from a cluster peer)"
        );
        if let Some(h) = &self.history {
            if let Err(e) = h.record_block(BlockOp::Apply {
                target: key.persisted(),
                action: if prev.is_some() {
                    "extended"
                } else {
                    "blocked"
                },
                level: block.level,
                until: block.until,
                strike_count: block.strike_count,
                request_id: None,
                actor: actor.to_string(),
                note: Some(note),
                at: block.since,
                kernel_drop: block.kernel,
            }) {
                tracing::error!(error = %e, "failed to queue replicated block persistence");
            }
        }
        RemoteOutcome::Applied
    }

    /// A peer's release / forgive (or tombstone) of `root` at `at`:
    /// removes the block versions it is not older than and the counters
    /// recorded before it.
    #[allow(clippy::too_many_arguments)]
    fn reset_remote(
        &self,
        st: &mut State,
        root: Key,
        at: UtcDateTime,
        actor: &str,
        note: String,
        forgive: bool,
        from_sync: bool,
        now: UtcDateTime,
    ) -> ResetDone {
        let principal = root.principal();
        if st.tombstones.get(&root).is_some_and(|t| *t >= at) {
            return ResetDone {
                outcome: RemoteOutcome::Stale,
                removed: 0,
                principal,
            };
        }
        self.remember_tombstone(st, root.clone(), at);
        let mut keys: HashSet<Key> = st
            .active
            .keys()
            .chain(st.strikes.keys())
            .chain(st.blocks.keys())
            .filter(|k| root.covers(k))
            .cloned()
            .collect();
        keys.insert(root.clone());
        let mut removed = 0usize;
        for k in &keys {
            if st.active.get(k).is_some_and(|b| b.since <= at) {
                if let Some(b) = st.active.remove(k) {
                    self.kernel_touch(st, k, Some(&b), None, now);
                    self.persist_remove(k, "released", actor, Some(note.clone()), at);
                    tracing::info!(target: "shield::block", principal = %k.principal(), scope = ?k.scope(), actor, "principal released (replicated from a cluster peer)");
                    removed += 1;
                }
            }
            for map in [&mut st.strikes, &mut st.blocks] {
                if let Some(q) = map.get_mut(k) {
                    q.retain(|t| *t > at);
                    if q.is_empty() {
                        map.remove(k);
                    }
                }
            }
        }
        st.recent.retain(|(k, ..), t| !(root.covers(k) && *t <= at));
        if let Key::P(Principal::Ip(ip)) | Key::Anon(ip) = &root {
            if let Some(q) = st.auth_failures.get_mut(ip) {
                q.retain(|t| *t > at);
                if q.is_empty() {
                    st.auth_failures.remove(ip);
                }
            }
        }
        if removed == 0 && forgive && !from_sync {
            self.persist_remove(&root, "forgiven", actor, Some(note), at);
        }
        ResetDone {
            outcome: RemoteOutcome::Applied,
            removed,
            principal,
        }
    }

    /// The active blocks and the tombstones within the retention, for a
    /// peer's periodic comparison. Expired blocks are swept first.
    pub fn replication_snapshot(&self) -> ReplicationSnapshot {
        let now = self.now();
        let horizon = datetime::saturating_sub(now, self.tombstone_retention);
        let mut st = self.lock();
        self.sweep(&mut st, now, true);
        st.tombstones.retain(|_, t| *t >= horizon);
        let mut blocks: Vec<BlockRecord> = st
            .active
            .iter()
            .map(|(k, b)| BlockRecord {
                key: BlockKey(k.clone()),
                level: b.level,
                until: b.until,
                strike_count: b.strike_count,
                since: b.since,
                kernel: b.kernel,
            })
            .collect();
        let mut tombstones: Vec<Tombstone> = st
            .tombstones
            .iter()
            .map(|(k, t)| Tombstone {
                key: BlockKey(k.clone()),
                at: *t,
            })
            .collect();
        drop(st);
        blocks.sort_by_cached_key(|b| b.key.to_string());
        tombstones.sort_by_cached_key(|t| t.key.to_string());
        ReplicationSnapshot { blocks, tombstones }
    }

    /// Merges a peer's [`ReplicationSnapshot`]: its tombstones that are
    /// newer than what is known here release older local block versions,
    /// then its block versions that are newer than the local ones (and
    /// than every tombstone) are adopted. Records: actor `peer:<peer>`,
    /// note `periodic comparison`. Nothing is reported to the change hooks.
    pub fn merge_remote_snapshot(&self, snap: &ReplicationSnapshot, peer: &str) -> MergeOutcome {
        let now = self.now();
        let p = self.policy.load_full();
        let actor = format!("peer:{peer}");
        let horizon = datetime::saturating_sub(now, self.tombstone_retention);
        let mut out = MergeOutcome::default();
        let mut released: Vec<Principal> = Vec::new();
        let mut st = self.lock();
        for t in &snap.tombstones {
            if t.at < horizon {
                continue;
            }
            let root = self.canonical_key(&t.key.0);
            let done = self.reset_remote(
                &mut st,
                root,
                t.at,
                &actor,
                "periodic comparison".into(),
                false,
                true,
                now,
            );
            if done.removed > 0 {
                out.released += done.removed;
                released.push(done.principal);
            }
        }
        for b in &snap.blocks {
            let r = self.adopt(
                &p,
                &mut st,
                b,
                &actor,
                "periodic comparison".into(),
                false,
                now,
            );
            if r == RemoteOutcome::Applied {
                out.adopted += 1;
            }
        }
        drop(st);
        for principal in &released {
            self.run_release_hooks(principal);
        }
        if out.adopted > 0 || out.released > 0 {
            tracing::info!(target: "shield::block", peer, adopted = out.adopted, released = out.released, "block list repaired from a cluster peer");
        }
        out
    }

    /// Rebuilds the tombstones from the `released` / `forgiven` rows of
    /// `block_history` within the tombstone retention, so a restart does
    /// not forget the releases a stopped peer may have missed. Call after
    /// [`Self::restore`], before replication starts. Returns the number of
    /// tombstones known afterwards.
    pub async fn restore_tombstones(&self) -> Result<usize, HistoryError> {
        let Some(h) = &self.history else { return Ok(0) };
        let since = datetime::saturating_sub(self.now(), self.tombstone_retention);
        let rows = h.store().block_actions_since(since).await?;
        let mut found: HashMap<Key, UtcDateTime> = HashMap::new();
        for r in rows {
            if r.action != "released" && r.action != "forgiven" {
                continue;
            }
            let Some(key) = Key::parse_persisted(&r.target) else {
                continue;
            };
            let at = shield_history::clock::from_ms(r.ts_ms);
            let e = found.entry(key).or_insert(at);
            *e = (*e).max(at);
        }
        let mut st = self.lock();
        for (k, at) in found {
            self.remember_tombstone(&mut st, k, at);
        }
        Ok(st.tombstones.len())
    }
}
