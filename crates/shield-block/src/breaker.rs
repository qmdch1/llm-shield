//! Circuit breaker (`halt.auto`, see `shield_config::AutoHaltConfig`):
//! halts one client (scope `halt.auto.scope`: its agent traffic by
//! default, or all its requests) once its requests or responses raised
//! `threshold` critical agent findings within `window`.
//!
//! It reads the security events the rest of Shield publishes (it is an
//! event sink, after the history), so it judges exactly what the history
//! and the notifier record. An event counts once when it is not a
//! shadow-mode record, at least one of its findings matches
//! `halt.auto.rules`, and Shield stopped it (blocked the request or
//! response, or removed the offending part) or rated it critical: an
//! alert alone does not halt anybody. The client is named like an
//! automatic block (`auto_block.identity_priority`), and the exemptions of
//! automatic blocks apply (`never_block_*`, `trusted_proxies`): an
//! operator who exempted a shared address or a service key from automatic
//! blocks does not want it halted automatically either.
//!
//! The halt it engages is an ordinary automatic halt ([`HaltOrigin::Auto`]):
//! listed, released, replicated, audited and reported (`system.halted`,
//! which reaches the notifier like every event) like an operator's, and
//! it never replaces a stricter or longer halt of the same client. Counting
//! is per instance: each one counts what it served.
//!
//! Memory and work are bounded: at most `threshold` times are kept per
//! client and at most [`MAX_TRACKED`] clients are followed. When that many
//! have findings within the window, a tenth of them, those with the fewest
//! findings counted (the longest unseen first), stop being followed to
//! make room; they are counted (`dropped`) and logged.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use shield_config::AutoHaltConfig;
use shield_core::datetime;
use shield_core::{Action, EventKind, EventSink, HaltTarget, Principal, SecurityEvent, Severity};

use crate::halt::{Engage, Engaged, HaltBoard, HaltError, HaltOrigin, MAX_NOTE_CHARS};
use crate::AutoBlock;

/// Most clients followed at once.
pub const MAX_TRACKED: usize = 50_000;
/// Clients no longer followed at once when [`MAX_TRACKED`] are.
const MAKE_ROOM: usize = MAX_TRACKED / 10;
/// The actor of the halts it engages.
pub const ACTOR: &str = "circuit_breaker";
/// Rule ids named in a halt's note.
const NOTE_RULES: usize = 4;

/// Counts of [`Breaker`] (for `/admin/status` and the metrics).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BreakerStats {
    pub enabled: bool,
    /// Clients with findings counted within the window.
    pub tracked: usize,
    /// Halts engaged since the start.
    pub halts: u64,
    /// Clients no longer followed to make room for others (see the module
    /// docs).
    pub dropped: u64,
}

/// The circuit breaker (see the module docs).
pub struct Breaker {
    board: Arc<HaltBoard>,
    blocks: Arc<AutoBlock>,
    settings: ArcSwap<AutoHaltConfig>,
    /// Times (Unix ms) of the counted events of each client, oldest first.
    tracks: Mutex<HashMap<Principal, VecDeque<i64>>>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    halts: AtomicU64,
    dropped: AtomicU64,
    /// When the last "too many clients" warning was logged (Unix ms).
    warned: AtomicU64,
}

impl std::fmt::Debug for Breaker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Breaker")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl Breaker {
    /// A breaker that halts on `board` and names clients like `blocks`.
    pub fn new(cfg: &AutoHaltConfig, board: Arc<HaltBoard>, blocks: Arc<AutoBlock>) -> Self {
        Self {
            board,
            blocks,
            settings: ArcSwap::from_pointee(cfg.clone()),
            tracks: Mutex::new(HashMap::new()),
            clock: Arc::new(crate::halt::system_now_ms),
            halts: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            warned: AtomicU64::new(0),
        }
    }

    /// Replaces the clock (Unix milliseconds); for tests.
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// New settings (a reload). Findings already counted are kept and
    /// meet a new threshold at the next finding; turned off, they are
    /// forgotten.
    pub fn reconfigure(&self, cfg: &AutoHaltConfig) {
        self.settings.store(Arc::new(cfg.clone()));
        if !cfg.enabled {
            lock(&self.tracks).clear();
        }
    }

    pub fn stats(&self) -> BreakerStats {
        BreakerStats {
            enabled: self.settings.load().enabled,
            tracked: lock(&self.tracks).len(),
            halts: self.halts.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }

    /// Counts `event`; the halt to engage when its client reached the
    /// threshold (its count starts again from zero then).
    pub fn count(&self, event: &SecurityEvent) -> Option<Engage> {
        let cfg = self.settings.load();
        if !cfg.enabled
            || event.shadow
            || matches!(event.kind, EventKind::Halted | EventKind::Resumed)
        {
            return None;
        }
        let stopped = matches!(
            event.action,
            Action::Block { .. } | Action::Redact(_) | Action::Quarantine { .. }
        ) || event.severity >= Severity::Critical;
        if !stopped {
            return None;
        }
        let mut rules: Vec<&str> = Vec::new();
        for f in &event.findings {
            let r = f.rule_id.as_str();
            if cfg.counts(r) && !rules.contains(&r) {
                rules.push(r);
            }
        }
        if rules.is_empty() {
            return None;
        }
        let target = self.blocks.resolve_target(&event.source)?;
        if self.blocks.never_automatic(&event.source, &target) {
            return None;
        }
        let now = (self.clock)();
        let window = i64::try_from(cfg.window.0.as_millis()).unwrap_or(i64::MAX);
        let threshold = usize::try_from(cfg.threshold.max(1)).unwrap_or(usize::MAX);
        let mut tracks = lock(&self.tracks);
        if !tracks.contains_key(&target) && tracks.len() >= MAX_TRACKED {
            tracks.retain(|_, t| {
                t.back()
                    .is_some_and(|&last| now.saturating_sub(last) < window)
            });
            if tracks.len() >= MAX_TRACKED {
                let n = make_room(&mut tracks);
                self.dropped.fetch_add(n as u64, Ordering::Relaxed);
                let last = self.warned.load(Ordering::Relaxed);
                let now_u = u64::try_from(now).unwrap_or(0);
                if now_u.saturating_sub(last) >= 60_000
                    && self
                        .warned
                        .compare_exchange(last, now_u, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
                {
                    tracing::warn!(
                        target: "shield::halt",
                        tracked = MAX_TRACKED,
                        dropped = n,
                        "circuit breaker: as many clients with critical agent findings as it \
                         follows; those with the fewest findings are no longer followed"
                    );
                }
            }
        }
        let times = tracks.entry(target.clone()).or_default();
        while times
            .front()
            .is_some_and(|&at| now.saturating_sub(at) >= window)
        {
            times.pop_front();
        }
        times.push_back(now);
        while times.len() > threshold {
            times.pop_front();
        }
        if times.len() < threshold {
            return None;
        }
        tracks.remove(&target);
        drop(tracks);
        let until = (!cfg.duration.0.is_zero())
            .then(|| {
                let ms = i64::try_from(cfg.duration.0.as_millis()).unwrap_or(i64::MAX);
                datetime::from_unix_millis(now.saturating_add(ms))
            })
            .flatten();
        let mut note = format!(
            "circuit breaker: {threshold} request(s) or response(s) with critical agent \
             findings within {}s (last: {})",
            cfg.window.0.as_secs(),
            rules
                .iter()
                .take(NOTE_RULES)
                .map(|r| r.chars().take(64).collect::<String>())
                .collect::<Vec<_>>()
                .join(", ")
        );
        if note.chars().count() > MAX_NOTE_CHARS {
            note = note.chars().take(MAX_NOTE_CHARS).collect();
        }
        Some(Engage {
            target: HaltTarget::Principal(target),
            scope: cfg.scope,
            until,
            origin: HaltOrigin::Auto,
            actor: ACTOR.into(),
            note: Some(note),
        })
    }

    /// Engages `req` (from [`Breaker::count`]).
    pub fn engage(&self, req: Engage) -> Option<Engaged> {
        let target = req.target.to_string();
        let r = self.board.engage(req);
        self.engaged(&target, r)
    }

    /// Counts and logs the outcome of an engage.
    fn engaged(&self, target: &str, r: Result<Engaged, HaltError>) -> Option<Engaged> {
        match r {
            Ok(e) => {
                if e.changed {
                    self.halts.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        target: "shield::halt",
                        halted = %target,
                        scope = %e.record.scope,
                        "circuit breaker: agent traffic halted"
                    );
                }
                Some(e)
            }
            Err(err) => {
                tracing::error!(
                    target: "shield::halt",
                    halted = %target,
                    error = ?err,
                    "circuit breaker: the halt could not be engaged"
                );
                None
            }
        }
    }
}

#[async_trait]
impl EventSink for Breaker {
    fn name(&self) -> &'static str {
        "halt_breaker"
    }

    async fn publish(&self, event: &SecurityEvent) {
        let Some(req) = self.count(event) else {
            return;
        };
        // Engaging writes the halt record: off the async workers.
        let target = req.target.to_string();
        let board = Arc::clone(&self.board);
        match tokio::task::spawn_blocking(move || board.engage(req)).await {
            Ok(r) => {
                self.engaged(&target, r);
            }
            Err(err) => tracing::error!(
                target: "shield::halt",
                halted = %target,
                error = %err,
                "circuit breaker: the halt task failed"
            ),
        }
    }
}

/// Stops following the [`MAKE_ROOM`] clients with the fewest findings
/// counted, the longest unseen first; returns how many.
fn make_room(tracks: &mut HashMap<Principal, VecDeque<i64>>) -> usize {
    let n = MAKE_ROOM.min(tracks.len());
    if n == 0 {
        return 0;
    }
    let mut by: Vec<(usize, i64, &Principal)> = tracks
        .iter()
        .map(|(p, t)| (t.len(), t.back().copied().unwrap_or(i64::MIN), p))
        .collect();
    by.select_nth_unstable_by_key(n - 1, |&(count, last, _)| (count, last));
    let gone: Vec<Principal> = by[..n].iter().map(|&(_, _, p)| p.clone()).collect();
    for p in &gone {
        tracks.remove(p);
    }
    n
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
