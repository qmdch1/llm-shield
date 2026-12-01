//! Auto-block (docs/06): identity resolution, strikes, instant triggers,
//! staged escalation and persistence through the history DB.
//!
//! Entry point: [`AutoBlock::new`] (then optionally [`AutoBlock::restore`]
//! to reload active blocks after a restart). It implements
//! [`shield_core::BlockList`].
#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use shield_config::{AutoBlockConfig, EscalationStep, Identity, Mode};
use shield_core::{BlockInfo, BlockList, Category, Finding, Principal, Source, Stage, Violation};
use shield_history::{BlockOp, HistoryError, HistorySink, SharedClock, SystemClock};

/// Options not (yet) present in [`AutoBlockConfig`].
#[derive(Clone)]
pub struct AutoBlockOptions {
    /// Non-instant violations (e.g. probabilistic detections) only block
    /// once this many strikes accumulated within `window`.
    pub strike_threshold: u32,
    pub clock: SharedClock,
}

impl Default for AutoBlockOptions {
    fn default() -> Self {
        Self {
            strike_threshold: 3,
            clock: Arc::new(SystemClock),
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveBlock {
    level: u8,
    until: Option<DateTime<Utc>>,
    strike_count: u32,
}

#[derive(Debug, Default)]
struct State {
    active: HashMap<Principal, ActiveBlock>,
    /// Violation timestamps per principal (within `window`).
    strikes: HashMap<Principal, VecDeque<DateTime<Utc>>>,
    /// Times a block was applied per principal (drives escalation).
    blocks: HashMap<Principal, VecDeque<DateTime<Utc>>>,
    auth_failures: HashMap<IpAddr, VecDeque<DateTime<Utc>>>,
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
    clock: SharedClock,
    history: Option<Arc<HistorySink>>,
    state: Mutex<State>,
}

impl std::fmt::Debug for AutoBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutoBlock")
            .field("mode", &self.mode)
            .field("escalation", &self.escalation)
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
        Self {
            mode: cfg.mode,
            identity_priority: cfg.identity_priority.clone(),
            never_block_ip: cfg.never_block_ip.clone(),
            trusted_proxies: cfg.trusted_proxies.clone(),
            instant_triggers: cfg.instant_triggers.clone(),
            no_auto_block_stages: cfg.no_auto_block_stages.clone(),
            escalation,
            window: chrono::Duration::from_std(cfg.window.0)
                .unwrap_or_else(|_| chrono::Duration::days(1)),
            auth_failure_threshold: cfg.auth_failure_threshold.max(1),
            strike_threshold: opts.strike_threshold.max(1),
            clock: opts.clock,
            history,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now(&self) -> DateTime<Utc> {
        self.clock.now()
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
            let Ok(target) = r.target.parse::<Principal>() else {
                continue;
            };
            let until = r.until_ms.map(shield_history::clock::from_ms);
            if until.is_some_and(|u| u <= now) {
                continue;
            }
            st.active.insert(
                target,
                ActiveBlock {
                    level: r.level.clamp(1, u8::MAX as i64) as u8,
                    until,
                    strike_count: r.strike_count.max(0) as u32,
                },
            );
            n += 1;
        }
        for r in hist {
            if r.action != "blocked" && r.action != "extended" {
                continue;
            }
            if let Ok(target) = r.target.parse::<Principal>() {
                st.blocks
                    .entry(target)
                    .or_default()
                    .push_back(shield_history::clock::from_ms(r.ts_ms));
            }
        }
        Ok(n)
    }

    fn ip_exempt(&self, ip: &IpAddr) -> bool {
        self.never_block_ip.iter().any(|n| n.contains(ip))
            || self.trusted_proxies.iter().any(|n| n.contains(ip))
    }

    /// Picks the principal to block following `identity_priority`.
    /// IPs in `never_block_ip` / `trusted_proxies` are never chosen.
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
                        return Some(Principal::Ip(source.client_ip));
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

    /// Applies a block (the caller decided one is due).
    fn apply(
        &self,
        st: &mut State,
        target: Principal,
        strike_count: u32,
        request_id: Option<uuid::Uuid>,
        note: Option<String>,
    ) -> Option<BlockInfo> {
        let now = self.now();
        let since = now - self.window;
        let blocks = st.blocks.entry(target.clone()).or_default();
        prune(blocks, since);
        let level = (blocks.len() + 1).min(u8::MAX as usize) as u8;
        let until = match self.step_for(level) {
            EscalationStep::For(d) => {
                Some(now + chrono::Duration::from_std(d).unwrap_or(chrono::Duration::zero()))
            }
            EscalationStep::Manual => None,
        };
        let info = BlockInfo {
            target: target.clone(),
            level,
            until,
            strike_count,
        };
        if self.mode == Mode::Shadow {
            tracing::info!(target: "shield::block", principal = %target, level, "shadow: would block");
            return None;
        }
        blocks.push_back(now);
        let prev = st.active.insert(
            target.clone(),
            ActiveBlock {
                level,
                until,
                strike_count,
            },
        );
        let action = if prev.is_some() {
            "extended"
        } else {
            "blocked"
        };
        tracing::warn!(target: "shield::block", principal = %target, level, until = ?until, strike_count, "principal blocked");
        if let Some(h) = &self.history {
            let op = BlockOp::Apply {
                target: target.to_string(),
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

    /// Currently active blocks (expired ones are pruned).
    pub fn active(&self) -> Vec<BlockInfo> {
        let now = self.now();
        let mut st = self.lock();
        self.expire(&mut st, now);
        let mut v: Vec<BlockInfo> = st
            .active
            .iter()
            .map(|(p, b)| BlockInfo {
                target: p.clone(),
                level: b.level,
                until: b.until,
                strike_count: b.strike_count,
            })
            .collect();
        v.sort_by_key(|b| b.target.to_string());
        v
    }

    fn expire(&self, st: &mut State, now: DateTime<Utc>) {
        let expired: Vec<Principal> = st
            .active
            .iter()
            .filter(|(_, b)| b.until.is_some_and(|u| u <= now))
            .map(|(p, _)| p.clone())
            .collect();
        for p in expired {
            st.active.remove(&p);
            if let Some(h) = &self.history {
                let _ = h.record_block(BlockOp::Remove {
                    target: p.to_string(),
                    action: "expired",
                    actor: "auto".into(),
                    note: None,
                    at: now,
                });
            }
        }
    }

    /// Manual release (admin API). Clears strikes for the principal.
    pub fn release(
        &self,
        target: &Principal,
        actor: &str,
        note: Option<String>,
    ) -> Option<Released> {
        let now = self.now();
        let mut st = self.lock();
        st.strikes.remove(target);
        let removed = st.active.remove(target)?;
        if let Some(h) = &self.history {
            if let Err(e) = h.record_block(BlockOp::Remove {
                target: target.to_string(),
                action: "released",
                actor: actor.to_string(),
                note,
                at: now,
            }) {
                tracing::error!(error = %e, "failed to queue block release");
            }
        }
        Some(Released {
            target: target.clone(),
            level: removed.level,
        })
    }

    /// Manual block (admin API) at an explicit level.
    pub fn block_manual(
        &self,
        target: Principal,
        until: Option<DateTime<Utc>>,
        actor: &str,
        note: Option<String>,
    ) -> BlockInfo {
        let now = self.now();
        let mut st = self.lock();
        let level = st.active.get(&target).map_or(1, |b| b.level);
        let strike_count = st.strikes.get(&target).map_or(0, |q| q.len() as u32);
        st.active.insert(
            target.clone(),
            ActiveBlock {
                level,
                until,
                strike_count,
            },
        );
        if let Some(h) = &self.history {
            let _ = h.record_block(BlockOp::Apply {
                target: target.to_string(),
                action: "blocked",
                level,
                until,
                strike_count,
                request_id: None,
                actor: actor.to_string(),
                note,
                at: now,
            });
        }
        BlockInfo {
            target,
            level,
            until,
            strike_count,
        }
    }
}

#[async_trait]
impl BlockList for AutoBlock {
    async fn is_blocked(&self, source: &Source) -> Option<BlockInfo> {
        if self.mode == Mode::Shadow {
            return None;
        }
        let now = self.now();
        let mut st = self.lock();
        self.expire(&mut st, now);
        for p in source.principals() {
            if let Principal::Ip(ip) = &p {
                if self.ip_exempt(ip) {
                    continue;
                }
            }
            if let Some(b) = st.active.get(&p) {
                return Some(BlockInfo {
                    target: p,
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
        let instant = countable.iter().any(|f| self.is_instant(f));
        let now = self.now();
        let mut st = self.lock();
        self.expire(&mut st, now);
        let q = st.strikes.entry(target.clone()).or_default();
        prune(q, now - self.window);
        q.push_back(now);
        let strikes = q.len() as u32;
        if !instant && strikes < self.strike_threshold {
            return None;
        }
        let note = countable.first().map(|f| f.rule_id.clone());
        self.apply(&mut st, target, strikes, v.request_id, note)
    }

    async fn record_auth_failure(&self, source: &Source) -> Option<BlockInfo> {
        let ip = source.client_ip;
        if self.ip_exempt(&ip) {
            return None;
        }
        let now = self.now();
        let mut st = self.lock();
        self.expire(&mut st, now);
        let q = st.auth_failures.entry(ip).or_default();
        prune(q, now - self.window);
        q.push_back(now);
        let n = q.len() as u32;
        if n < self.auth_failure_threshold {
            return None;
        }
        q.clear();
        // Failed auth carries no key/user identity: the IP is the only target.
        self.apply(
            &mut st,
            Principal::Ip(ip),
            n,
            None,
            Some("auth_bruteforce".into()),
        )
    }
}
