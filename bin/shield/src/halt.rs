//! The kill switch in the running binary: the halt board (persisted next
//! to the history database, restored before anything is served), the
//! `system.halted` / `system.resumed` events of its changes, its expiry
//! task, the wake-up of requests in flight when a block is applied, the
//! circuit breaker (`halt.auto`), and what `/admin/status` and `shield
//! doctor` show of it and of the autonomy budget (`halt.budget`, counted
//! in the proxy). The commands (`shield halt`, `shield resume`) are in
//! `admin_ops::halt`.
//!
//! The halt ledger ([`Ledger`]) keeps, in the history database, the copy
//! of the halt record a restart compares the file with (a record that is
//! missing or older than the copy is replaced by it, with a critical
//! event) and the audit trail of halt changes: one admin audit row per
//! change, queued (in memory and in the halt record) while the audit
//! store cannot be written, and written with its original time and actor
//! once it can.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use shield_block::breaker::Breaker;
use shield_block::halt::{
    Anchor, AnchorCheck, HaltAudit, HaltBoard, HaltChange, HaltChangeKind, HaltOrigin, HaltRecord,
    RestoreOutcome, HALT_FILE, MAX_PENDING_AUDIT, TOMBSTONE_RETENTION,
};
use shield_config::Config;
use shield_core::datetime;
use shield_core::{
    Action, EventKind, EventSink, HaltTarget, Principal, SecurityEvent, Severity, Source, Stage,
};
use shield_history::{AdminRecord, HistoryStore, HALT_AUDIT_PREFIX};
use tokio::sync::mpsc;

/// How often expired halts are removed (and reported) and a failed write
/// of the record is retried. Requests stop being refused at the expiry
/// time itself: the check compares the time.
const EXPIRY_TICK: Duration = Duration::from_secs(1);
/// While the audit store cannot be written, how often the ledger tries
/// again.
const LEDGER_RETRY: Duration = Duration::from_secs(10);
/// Longest actor kept in an audit record of a halt change (characters).
const MAX_AUDIT_ACTOR_CHARS: usize = 256;

/// The board: persisted as `halt-state.json` in the state files'
/// directory, sealed with a key derived from their base key
/// (`history.raw_encryption_key_file` when set, never created; else
/// `responses-state.key` there, created by the first write). With the
/// raw key set, a record still sealed with `responses-state.key` (written
/// before the raw key was configured) is read and sealed again. In memory
/// only with an in-memory history.
pub(crate) fn board(cfg: &Config, node: Option<String>) -> Arc<HaltBoard> {
    // IPv6 halts aggregate like blocks (the block list's default prefix).
    let mut b = HaltBoard::new()
        .with_node(node)
        .refuse_tokenless_egress(
            cfg.halt.egress_without_token == shield_config::EgressWithoutToken::Refuse,
        )
        .with_egress_warning(egress_warning(cfg))
        .with_agent_principals(&cfg.halt.agent_principals);
    if let Some(dir) = shield_proxy::halt_state_dir(cfg) {
        let (key, create, previous) = record_keys(cfg, &dir);
        b = b.with_store(dir.join(HALT_FILE), key, create);
        for p in previous {
            b = b.with_previous_key(p);
        }
    }
    Arc::new(b)
}

/// The halt record's base key file in `dir`, whether it may be created,
/// and the key files it may still be sealed with (see [`board`]).
fn record_keys(
    cfg: &Config,
    dir: &std::path::Path,
) -> (std::path::PathBuf, bool, Vec<std::path::PathBuf>) {
    let state_key = dir.join(shield_proxy::STATE_KEY_FILE);
    match &cfg.history.raw_encryption_key_file {
        Some(raw) => (raw.clone(), false, vec![state_key]),
        None => (state_key, true, Vec::new()),
    }
}

/// Egress connections that may carry no egress token: the egress listener
/// runs and does not require the token of a request in flight
/// (`egress.binding: any_active`, or `require_request_context: false`).
fn tokenless_egress(cfg: &Config) -> bool {
    cfg.listen.egress.is_some()
        && (cfg.egress.binding == shield_config::EgressBinding::AnyActive
            || !cfg.egress.require_request_context)
}

/// What a principal halt does not reach, said when one is engaged by hand
/// (the admin API's `warnings`) and by `shield doctor`: `None` when every
/// egress connection carries its request's token, or when
/// `halt.egress_without_token: refuse` stops the others.
fn egress_warning(cfg: &Config) -> Option<String> {
    (tokenless_egress(cfg)
        && cfg.halt.egress_without_token == shield_config::EgressWithoutToken::Allow)
        .then(|| {
            "a principal halt reaches egress connections by their request's egress token \
             (egress.binding: token); with egress.binding: any_active or \
             egress.require_request_context: false only a global halt is sure to stop this \
             principal's egress connections; set halt.egress_without_token: refuse to refuse \
             every connection without a token while a principal halt is in effect"
                .to_string()
        })
}

/// The circuit breaker (`halt.auto`) on `board`, naming clients like the
/// block list (so are the autonomy budget's halts). It is an event sink:
/// register it after the history.
pub(crate) fn breaker(
    cfg: &Config,
    board: &Arc<HaltBoard>,
    blocks: &Arc<shield_block::AutoBlock>,
) -> Arc<Breaker> {
    let a = &cfg.halt.auto;
    if a.enabled {
        tracing::info!(
            target: "shield::halt",
            threshold = a.threshold,
            window_s = a.window.0.as_secs(),
            duration_s = a.duration.0.as_secs(),
            "circuit breaker on: repeated critical agent findings halt a client's agent traffic"
        );
    }
    // The autonomy budget's halts name clients like the breaker's.
    board.name_automatic_halts(blocks);
    Arc::new(Breaker::new(a, board.clone(), blocks.clone()))
}

/// Restores the board's record: a halt survives a restart. A record that
/// cannot be read or verified halts everything (fail closed) until an
/// operator releases `global`; that returns the Critical event to publish.
/// A record that is missing or older than its copy in the history
/// database (`ledger`) is replaced by the copy, with a Critical event too.
pub(crate) fn restore(board: &HaltBoard, ledger: &Ledger) -> Option<SecurityEvent> {
    if board.store_path().is_some() {
        if let Some(why) = &ledger.unanchored {
            tracing::warn!(
                target: "shield::halt",
                "{why}: a halt record that was deleted or replaced by an older copy cannot be \
                 told from a first start at this start"
            );
        }
    }
    match board.restore_anchored(&ledger.anchor) {
        RestoreOutcome::NoStore => {
            tracing::warn!(
                target: "shield::halt",
                "the history is in memory: halts are not persisted and end at a restart"
            );
            None
        }
        RestoreOutcome::Empty => None,
        RestoreOutcome::Restored { halts, failsafe }
        | RestoreOutcome::Rekeyed { halts, failsafe } => {
            if halts > 0 || failsafe {
                tracing::warn!(
                    target: "shield::halt",
                    halts,
                    failsafe,
                    "restored halts in effect (shield halt to list them)"
                );
            }
            if failsafe {
                // Still halted from an earlier damaged record: say so again.
                board
                    .get(&HaltTarget::Global)
                    .filter(|r| r.origin == HaltOrigin::Failsafe)
                    .map(|r| failsafe_event(&r, None))
            } else {
                None
            }
        }
        RestoreOutcome::Recovered {
            halts,
            failsafe,
            reason,
        } => {
            ledger.status.set_rollback(&reason);
            let mut text = format!("{reason} ({halts} halt(s) in effect)");
            if failsafe && !text.contains("releases the halt of global") {
                text.push_str(
                    "; the fail-safe halt is in effect: every request is refused until an \
                     operator releases the halt of global (shield resume global --note ...)",
                );
            }
            Some(
                SecurityEvent::new(
                    EventKind::Halted,
                    Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    Stage::Transport,
                    Action::Allow,
                )
                .with_severity(Severity::Critical)
                .with_reason(text),
            )
        }
        RestoreOutcome::Failsafe { reason, kept } => {
            ledger.status.set_rollback(&reason);
            let kept = kept.map(|p| p.display().to_string());
            board
                .get(&HaltTarget::Global)
                .map(|r| failsafe_event(&r, Some((reason, kept))))
        }
    }
}

fn failsafe_event(r: &HaltRecord, why: Option<(String, Option<String>)>) -> SecurityEvent {
    let reason = match why {
        Some((reason, Some(kept))) => format!(
            "{reason}; every request is refused until an operator releases the halt of global \
             (shield resume global --note ...); the refused record was kept as {kept}"
        ),
        Some((reason, None)) => format!(
            "{reason}; every request is refused until an operator releases the halt of global \
             (shield resume global --note ...)"
        ),
        None => format!(
            "fail-safe halt still in effect ({}): every request is refused until an operator \
             releases the halt of global",
            r.note.as_deref().unwrap_or("halt record damaged")
        ),
    };
    SecurityEvent::new(
        EventKind::Halted,
        Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(Severity::Critical)
    .with_reason(reason)
}

/// Reports every change of the board: an event through `sinks` (history,
/// notifications, SIEM, log), in order, from one task. Of the changes
/// taken from a cluster peer, releases, changes of the global halt and
/// halts engaged longer ago than releases are remembered
/// ([`TOMBSTONE_RETENTION`]: one released since may be brought back by an
/// instance that missed the release) are published here too, marked as
/// taken from that peer (they lift or change what this instance enforces,
/// and their record must not depend on the peer); the others are logged
/// only, as the instance that made them published their event. An expiry
/// is published by the instance that engaged the halt (`node`), and on
/// every instance for the global halt. Publishes `startup` first (the
/// fail-safe event of [`restore`]), and starts the expiry task and the
/// ledger's (every reported change is also an audit row, and every change
/// a new copy of the record in the history database).
pub(crate) fn start(
    board: &Arc<HaltBoard>,
    sinks: Vec<Arc<dyn EventSink>>,
    node: Option<String>,
    startup: Option<SecurityEvent>,
    ledger: Ledger,
) {
    // Unbounded: changes are bounded by the board (at most one per target
    // per call), and the sinks queue without waiting for the network.
    let (tx, mut rx) = mpsc::unbounded_channel::<SecurityEvent>();
    if let Some(ev) = startup {
        let _ = tx.send(ev);
    }
    let (ledger_tx, ledger_rx) = mpsc::unbounded_channel::<Option<HaltAudit>>();
    let events = tx.clone();
    board.add_hook(Arc::new(move |c: &HaltChange| {
        let now = datetime::unix_millis(datetime::UtcDateTime::now());
        let ev = event_of(c, node.as_deref(), now);
        let audit = ev.as_ref().map(|_| audit_of(c, now));
        let _ = ledger_tx.send(audit);
        if let Some(ev) = ev {
            let _ = tx.send(ev);
        }
    }));
    let mut core = ledger.into_core(board);
    let weak = Arc::downgrade(board);
    tokio::spawn(async move {
        let mut rx = ledger_rx;
        let mut tick = tokio::time::interval(LEDGER_RETRY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                m = rx.recv() => match m {
                    None => return,
                    Some(a) => {
                        core.push(a);
                        while let Ok(a) = rx.try_recv() {
                            core.push(a);
                        }
                    }
                },
                _ = tick.tick() => {}
            }
            for ev in core.step(&weak).await {
                let _ = events.send(ev);
            }
        }
    });
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            for s in &sinks {
                s.publish(&ev).await;
            }
        }
    });
    let board = Arc::downgrade(board);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EXPIRY_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let Some(b) = board.upgrade() else { return };
            // Expiry writes the halt record: off the async workers.
            let _ = tokio::task::spawn_blocking(move || b.expire()).await;
        }
    });
}

/// The halt record's copy and the audit trail of halt changes in the
/// history database (see the module docs). Made before [`restore`]
/// ([`ledger`]), consumed by [`start`].
pub(crate) struct Ledger {
    /// What the history database holds of the record, compared with it
    /// by [`restore`].
    anchor: Anchor,
    /// Why the record is not compared with anything at this start, when
    /// it is not.
    unanchored: Option<String>,
    /// The durable history store: audit rows of halt changes are written
    /// there (none: the history runs in memory after a failure to open
    /// its database, so they wait in the halt record for the next start).
    store: Option<HistoryStore>,
    /// The record's copy is written: it was read at this start, so a
    /// newer copy is never replaced by an older record.
    anchored: bool,
    status: Arc<LedgerStatus>,
}

/// What `/admin/status` shows of the ledger (`halt_record`).
#[derive(Debug, Default)]
pub(crate) struct LedgerStatus {
    /// Why rollback of the record is not detected at this start.
    unanchored: Option<String>,
    /// What the last start found wrong with the record, if anything.
    rollback: Mutex<Option<String>>,
    /// Audit records of halt changes waiting for the audit trail, written
    /// after waiting, and dropped (queue full).
    queued: AtomicU64,
    written_late: AtomicU64,
    dropped: AtomicU64,
    /// The generation of the copy last written to the history database.
    anchored_generation: AtomicU64,
}

impl LedgerStatus {
    fn set_rollback(&self, reason: &str) {
        *self.rollback.lock().unwrap_or_else(|e| e.into_inner()) = Some(reason.to_string());
    }

    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "rollback_check": self.unanchored.is_none(),
            "rollback_check_off": self.unanchored,
            "startup_problem": *self.rollback.lock().unwrap_or_else(|e| e.into_inner()),
            "copy_generation": self.anchored_generation.load(Ordering::Relaxed),
            "audit": {
                "queued": self.queued.load(Ordering::Relaxed),
                "written_late": self.written_late.load(Ordering::Relaxed),
                "dropped": self.dropped.load(Ordering::Relaxed),
            },
        })
    }
}

impl Ledger {
    fn new(anchor: Anchor, unanchored: Option<String>, store: Option<HistoryStore>) -> Self {
        let anchored = matches!(anchor, Anchor::Known { .. });
        Self {
            anchor,
            status: Arc::new(LedgerStatus {
                unanchored: unanchored.clone(),
                ..Default::default()
            }),
            unanchored,
            store,
            anchored,
        }
    }

    /// `halt_record` of `/admin/status`.
    pub(crate) fn status_source(&self) -> shield_admin::StatusSource {
        let s = self.status.clone();
        Arc::new(move || s.json())
    }

    fn into_core(self, board: &HaltBoard) -> LedgerCore {
        let queue: VecDeque<HaltAudit> = board.pending_audit().into();
        self.status
            .queued
            .store(queue.len() as u64, Ordering::Relaxed);
        LedgerCore {
            store: self.store,
            anchored: self.anchored && board.store_path().is_some(),
            anchored_generation: 0,
            waiting: !queue.is_empty(),
            queue,
            failing: None,
            dropped: 0,
            status: self.status,
        }
    }
}

/// Reads what the history database holds of `board`'s record, for
/// [`restore`], and makes the ledger. Not compared (no false alarm, and
/// the limit said in the log and the status): a board without a record
/// (history in memory or not on SQLite), a history that runs in memory
/// because its database could not be opened, or a database that cannot be
/// read.
pub(crate) async fn ledger(board: &HaltBoard, history: &shield_history::HistorySink) -> Ledger {
    ledger_with(
        board,
        history.is_persistent().then(|| history.store().clone()),
    )
    .await
}

/// [`ledger`] with the durable history store, if there is one.
async fn ledger_with(board: &HaltBoard, store: Option<HistoryStore>) -> Ledger {
    if board.store_path().is_none() {
        return Ledger::new(
            Anchor::Unavailable,
            Some("the halt record is not persisted (history not on a SQLite file)".into()),
            store,
        );
    }
    let Some(st) = &store else {
        return Ledger::new(
            Anchor::Unavailable,
            Some("the history database is not available".into()),
            None,
        );
    };
    match st.halt_anchor().await {
        Ok(a) => Ledger::new(
            Anchor::Known {
                record: a.record.map(String::into_bytes),
                audit_generation: a.audit_generation,
            },
            None,
            store,
        ),
        Err(e) => Ledger::new(
            Anchor::Unavailable,
            Some(format!(
                "the copy of the halt record in the history database cannot be read ({e})"
            )),
            store,
        ),
    }
}

/// The ledger's task state: what waits for the audit trail, and what was
/// written of the record.
struct LedgerCore {
    store: Option<HistoryStore>,
    /// The record's copy is written (see [`Ledger::anchored`]).
    anchored: bool,
    anchored_generation: u64,
    /// Audit records of halt changes, oldest first.
    queue: VecDeque<HaltAudit>,
    /// Some were waiting (since a failed write, or restored with the
    /// record): say so when they are written.
    waiting: bool,
    /// Why the last write failed (the outage was announced).
    failing: Option<String>,
    /// Dropped since the last announcement.
    dropped: u64,
    status: Arc<LedgerStatus>,
}

impl LedgerCore {
    fn push(&mut self, audit: Option<HaltAudit>) {
        if let Some(a) = audit {
            self.queue.push_back(a);
        }
        while self.queue.len() > MAX_PENDING_AUDIT {
            self.queue.pop_front();
            self.dropped += 1;
            self.status.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Writes the record's copy when it changed and every queued audit
    /// record; keeps what could not be written in the halt record. Returns
    /// the events to publish.
    async fn step(&mut self, board: &Weak<HaltBoard>) -> Vec<SecurityEvent> {
        let Some(b) = board.upgrade() else {
            return Vec::new();
        };
        let mut events = Vec::new();
        if self.dropped > 0 {
            events.push(ledger_event(
                Severity::Critical,
                format!(
                    "{} audit record(s) of halt changes dropped: more than {MAX_PENDING_AUDIT} \
                     waited for the audit trail; the halts themselves are in effect (the \
                     system.halted / system.resumed events and the process log hold them)",
                    self.dropped
                ),
            ));
            self.dropped = 0;
        }
        let waited = self.queue.len();
        let result = self.write(&b).await;
        let left = self.queue.len();
        self.status.queued.store(left as u64, Ordering::Relaxed);
        if self.waiting {
            self.status
                .written_late
                .fetch_add((waited - left) as u64, Ordering::Relaxed);
        }
        match result {
            Ok(()) => {
                if self.waiting && waited > 0 {
                    events.push(ledger_event(
                        Severity::Medium,
                        format!(
                            "{waited} audit record(s) of halt changes that waited for the audit \
                             trail are written to it, with their original times and actors"
                        ),
                    ));
                }
                if let Some(why) = self.failing.take() {
                    tracing::info!(target: "shield::halt", was = %why, "audit trail of halt changes written again");
                }
                self.waiting = false;
            }
            Err(why) => {
                if self.failing.is_none() {
                    tracing::error!(target: "shield::halt", error = %why, queued = left, "cannot write the audit trail of halt changes; audit records wait (in the halt record) and are written once it can be written");
                    events.push(ledger_event(
                        Severity::High,
                        format!(
                            "the audit trail of halt changes cannot be written ({why}): {left} \
                             audit record(s) wait in memory and in the halt record and are \
                             written with their original times once it can be; halts keep \
                             working"
                        ),
                    ));
                }
                self.failing = Some(why);
                self.waiting |= left > 0;
            }
        }
        // What still waits is kept in the halt record (a write of it:
        // off the async workers).
        let pending: Vec<HaltAudit> = self.queue.iter().cloned().collect();
        if pending != b.pending_audit() {
            let _ = tokio::task::spawn_blocking(move || b.set_pending_audit(pending)).await;
        }
        events
    }

    async fn write(&mut self, b: &HaltBoard) -> Result<(), String> {
        let Some(st) = &self.store else {
            // No copy is kept then (the record was not compared at this
            // start); only audit records make an outage worth reporting.
            return if self.queue.is_empty() {
                Ok(())
            } else {
                Err("the history database is not available".into())
            };
        };
        if self.anchored {
            if let Some((generation, data)) = b.sealed_copy() {
                if generation > self.anchored_generation {
                    let text = std::str::from_utf8(&data)
                        .map_err(|e| format!("the sealed halt record is not text ({e})"))?;
                    st.set_halt_record(text)
                        .await
                        .map_err(|e| format!("cannot store the copy of the halt record: {e}"))?;
                    self.anchored_generation = generation;
                    self.status
                        .anchored_generation
                        .store(generation, Ordering::Relaxed);
                }
            }
        }
        while let Some(a) = self.queue.front() {
            let r = AdminRecord {
                id: &a.id,
                ts_ms: a.ts_ms,
                admin_id: &a.actor,
                endpoint: &a.endpoint,
                query: Some(&a.detail),
                status: None,
                client_ip: None,
            };
            match st.log_admin_record(&r).await {
                Ok(()) => {}
                // Written already (before a restart): once is enough.
                Err(e) if HistoryStore::is_duplicate(&e) => {}
                Err(e) => return Err(e.to_string()),
            }
            self.queue.pop_front();
        }
        Ok(())
    }
}

fn ledger_event(severity: Severity, reason: String) -> SecurityEvent {
    SecurityEvent::new(
        EventKind::SystemDegraded,
        Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(severity)
    .with_reason(reason)
}

/// The audit record of change `c` made at `at_ms` (an admin audit row:
/// who made it, `[halt] <change> <target>`, and the halt as JSON with the
/// record generation the change led to).
fn audit_of(c: &HaltChange, at_ms: i64) -> HaltAudit {
    let r = &c.record;
    let kind = kind_name(c.kind);
    let detail = serde_json::json!({
        "generation": c.generation,
        "change": kind,
        "target": r.target.to_string(),
        "scope": r.scope.as_str(),
        "origin": r.origin.as_str(),
        "engaged_by": r.actor,
        "since": r.since().map(datetime::format_rfc3339),
        "until": r.until().map(datetime::format_rfc3339),
        "halt_note": r.note,
        "note": c.note,
        "node": r.node,
        "peer": c.remote,
        "replaced_scope": c.replaced.as_ref().map(|o| o.scope.as_str()),
    });
    HaltAudit::new(
        at_ms,
        c.actor.chars().take(MAX_AUDIT_ACTOR_CHARS).collect(),
        format!("{HALT_AUDIT_PREFIX}{kind} {}", r.target),
        detail.to_string(),
    )
}

/// Wakes the requests in flight when a block is applied (manual,
/// automatic or from a peer): those of the blocked principal end like
/// halted ones. Installed as the block list's apply hook.
pub(crate) fn wake_on_block(board: &Arc<HaltBoard>) -> shield_block::ApplyHook {
    let board = Arc::downgrade(board);
    Arc::new(move || {
        if let Some(b) = board.upgrade() {
            b.kick();
        }
    })
}

/// `shield doctor`: what the halt record holds, read without changing it
/// (the running Shield may hold newer changes; `shield halt` asks it).
pub(crate) fn doctor_checks(cfg: &Config) -> Vec<crate::doctor::Check> {
    let mut out = vec![doctor_check(cfg)];
    out.extend(doctor_anchor_check(cfg));
    if let Some(warning) = egress_warning(cfg) {
        let automatic = cfg.halt.auto.enabled
            || (cfg.halt.budget.enabled()
                && cfg.halt.budget.action == shield_config::BudgetAction::Halt);
        out.push(crate::doctor::Check {
            name: "halt.egress".into(),
            status: crate::doctor::Status::Warn,
            message: if automatic {
                format!(
                    "{warning} (the halts of the circuit breaker and of the autonomy budget are \
                     principal halts too)"
                )
            } else {
                warning
            },
        });
    } else if tokenless_egress(cfg) {
        out.push(crate::doctor::Check {
            name: "halt.egress".into(),
            status: crate::doctor::Status::Info,
            message: "while a principal halt is in effect, egress connections without their \
                      request's egress token are refused (halt.egress_without_token: refuse)"
                .into(),
        });
    }
    let a = &cfg.halt.auto;
    if a.enabled {
        let lasts = if a.duration.0.is_zero() {
            "until released".to_string()
        } else {
            format!("for {}s", a.duration.0.as_secs())
        };
        out.push(crate::doctor::Check {
            name: "halt.auto".into(),
            status: crate::doctor::Status::Info,
            message: format!(
                "circuit breaker on: {} request(s) or response(s) of one client with critical \
                 agent findings within {}s halt its agent traffic {lasts} ({})",
                a.threshold,
                a.window.0.as_secs(),
                a.rules.join(", ")
            ),
        });
    }
    let b = &cfg.halt.budget;
    if b.enabled() {
        let cap = |n: u32, per: &str| (n > 0).then(|| format!("{n} per {per}"));
        let caps: Vec<String> = [
            cap(b.tool_calls_per_minute, "minute"),
            cap(b.tool_calls_per_day, "day"),
        ]
        .into_iter()
        .flatten()
        .collect();
        let then = match b.action {
            shield_config::BudgetAction::Alert => "an event".to_string(),
            shield_config::BudgetAction::Block => {
                "its agent requests wait (429) until the budget has room".to_string()
            }
            shield_config::BudgetAction::Halt if b.duration.0.is_zero() => {
                "its agent traffic is halted until released".to_string()
            }
            shield_config::BudgetAction::Halt => format!(
                "its agent traffic is halted for {}s",
                b.duration.0.as_secs()
            ),
        };
        out.push(crate::doctor::Check {
            name: "halt.budget".into(),
            status: crate::doctor::Status::Info,
            message: format!(
                "autonomy budget on: tool calls per client capped at {}; past it, {then}",
                caps.join(" and ")
            ),
        });
    }
    out
}

/// What engaged an automatic halt, by its actor: the circuit breaker or
/// the autonomy budget (`None`: neither).
pub(crate) fn auto_name(actor: &str) -> Option<&'static str> {
    match actor {
        shield_block::breaker::ACTOR => Some("circuit breaker"),
        shield_proxy::autonomy::ACTOR => Some("autonomy budget"),
        _ => None,
    }
}

/// `autonomy` of `/admin/status` and `/admin/metrics`: the circuit
/// breaker's and the autonomy budget's counters.
pub(crate) fn status_source(
    breaker: &Arc<Breaker>,
    live: &shield_proxy::LiveState,
) -> shield_admin::StatusSource {
    let (breaker, live) = (breaker.clone(), live.clone());
    Arc::new(move || {
        let b = breaker.stats();
        serde_json::json!({
            "circuit_breaker": {
                "enabled": b.enabled,
                "tracked": b.tracked,
                "halts": b.halts,
                "dropped": b.dropped,
            },
            "tool_budget": live.state().tool_budget_stats(),
        })
    })
}

fn doctor_check(cfg: &Config) -> crate::doctor::Check {
    use crate::doctor::{Check, Status};
    let checked = |status, message: String| Check {
        name: "halt".into(),
        status,
        message,
    };
    let Some(dir) = shield_proxy::halt_state_dir(cfg) else {
        return checked(
            Status::Info,
            "the history is in memory: halts are not kept across a restart".into(),
        );
    };
    let path = dir.join(HALT_FILE);
    let (key, create, previous) = record_keys(cfg, &dir);
    let now = datetime::unix_millis(datetime::UtcDateTime::now());
    match shield_block::halt::read_record_with(&path, &key, create, &previous, now) {
        Ok(None) => checked(Status::Ok, "no halt in effect".into()),
        Ok(Some(s)) if s.failsafe.is_some() => checked(
            Status::Fail,
            format!(
                "fail-safe halt in effect ({}): every request is refused until an operator \
                 runs: shield resume global --note \"<why>\"",
                s.failsafe
                    .and_then(|f| f.note)
                    .unwrap_or_else(|| "halt record damaged".into())
            ),
        ),
        Ok(Some(s)) if s.halts.is_empty() => checked(Status::Ok, "no halt in effect".into()),
        Ok(Some(s)) => {
            let list: Vec<String> = s
                .halts
                .iter()
                .map(|r| format!("{} ({})", r.target, r.scope))
                .collect();
            checked(
                Status::Warn,
                format!(
                    "{} halt(s) in effect: {}; list them with `shield halt`, release with \
                     `shield resume <target> --note \"<why>\"`",
                    list.len(),
                    list.join(", ")
                ),
            )
        }
        Err(e) => checked(
            Status::Fail,
            format!(
                "{} cannot be used ({e}): at the next start Shield refuses every request \
                 (fail-safe) until an operator runs: shield resume global --note \"<why>\"",
                path.display()
            ),
        ),
    }
}

/// `shield doctor`: the halt record compared with its copy in the history
/// database (read-only), and the audit records of halt changes waiting in
/// it. `None` when there is nothing to compare (history in memory, no
/// database yet, or a record the `halt` check already refuses).
fn doctor_anchor_check(cfg: &Config) -> Option<crate::doctor::Check> {
    use crate::doctor::{Check, Status};
    let checked = |status, message: String| Check {
        name: "halt.record".into(),
        status,
        message,
    };
    let dir = shield_proxy::halt_state_dir(cfg)?;
    let path = dir.join(HALT_FILE);
    let (key, create, previous) = record_keys(cfg, &dir);
    let now = datetime::unix_millis(datetime::UtcDateTime::now());
    let pending = shield_block::halt::read_record_with(&path, &key, create, &previous, now)
        .ok()?
        .map_or(0, |s| s.pending_audit);
    let waiting = (pending > 0).then(|| {
        format!(
            "; {pending} audit record(s) of halt changes wait in the halt record for the audit \
             trail (written once Shield runs with its history database)"
        )
    });
    // Its own runtime on its own thread: the caller may run in one.
    let url = cfg.history.url.clone();
    let anchor = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?
            .block_on(shield_history::read_halt_anchor(&url))
            .map_err(|e| e.to_string())
    })
    .join()
    .unwrap_or_else(|_| Err("the check panicked".into()));
    let row = match anchor {
        Ok(Some(row)) => row,
        Ok(None) => return None,
        Err(e) => {
            return Some(checked(
                Status::Info,
                format!(
                    "the copy of the halt record in the history database cannot be read ({e}); \
                     Shield compares them at its next start{}",
                    waiting.unwrap_or_default()
                ),
            ))
        }
    };
    let verdict = shield_block::halt::check_anchor(
        &path,
        &key,
        create,
        &previous,
        row.record.as_deref().map(str::as_bytes),
        row.audit_generation,
        now,
    )
    .ok()?;
    let waiting = waiting.unwrap_or_default();
    Some(match verdict {
        AnchorCheck::Empty => checked(
            Status::Ok,
            format!("no halt record and no copy of it in the history database{waiting}"),
        ),
        AnchorCheck::Consistent => checked(
            if pending > 0 {
                Status::Warn
            } else {
                Status::Ok
            },
            format!(
                "the halt record is at least as new as its copy in the history database{waiting}"
            ),
        ),
        AnchorCheck::Behind {
            record,
            copy,
            halts,
        } => {
            let found = match record {
                None => format!(
                    "{} is missing, but the history database holds its copy (generation {copy})",
                    path.display()
                ),
                Some(g) => format!(
                    "{} (generation {g}) is older than its copy in the history database \
                     (generation {copy})",
                    path.display()
                ),
            };
            checked(
                Status::Fail,
                format!(
                    "{found}: at the next start Shield restores the {halts} halt(s) in effect in \
                     the copy and raises a critical event; unless a write of the record failed, \
                     it was deleted or replaced by an older copy{waiting}"
                ),
            )
        }
        AnchorCheck::Unrecoverable(why) => checked(
            Status::Fail,
            format!(
                "{why}: at the next start Shield refuses every request (fail-safe) until an \
                 operator runs: shield resume global --note \"<why>\"{waiting}"
            ),
        ),
    })
}

/// The event of a change at `now_ms`, `None` when this instance does not
/// report it.
fn event_of(c: &HaltChange, node: Option<&str>, now_ms: i64) -> Option<SecurityEvent> {
    let r = &c.record;
    if let Some(peer) = &c.remote {
        tracing::warn!(
            target: "shield::halt",
            cluster_peer = %peer,
            target_name = %r.target,
            scope = %r.scope,
            change = kind_name(c.kind),
            "halt change taken from a cluster peer"
        );
        if c.kind != HaltChangeKind::Released
            && !r.target.is_global()
            && !engaged_long_ago(r, now_ms)
        {
            return None;
        }
    }
    if c.kind == HaltChangeKind::Expired
        && !r.target.is_global()
        && r.node.as_deref().is_some_and(|n| Some(n) != node)
    {
        return None;
    }
    let global = r.target.is_global();
    let (kind, severity) = match c.kind {
        HaltChangeKind::Engaged if global => (EventKind::Halted, Severity::Critical),
        HaltChangeKind::Engaged => (EventKind::Halted, Severity::High),
        _ if global => (EventKind::Resumed, Severity::High),
        _ => (EventKind::Resumed, Severity::Medium),
    };
    let scope = match r.scope {
        shield_core::HaltScope::All => "all requests",
        shield_core::HaltScope::Agents => "agent traffic",
    };
    let until = r
        .until()
        .map(|u| format!("until {}", datetime::format_rfc3339(u)))
        .unwrap_or_else(|| "until released".into());
    let by = match r.origin {
        HaltOrigin::Manual => format!("by {}", r.actor),
        HaltOrigin::Auto => match auto_name(&r.actor) {
            Some(n) => format!("automatically ({n})"),
            None => format!("automatically by {}", r.actor),
        },
        HaltOrigin::Failsafe => "by Shield (halt record damaged)".into(),
    };
    let on = r
        .node
        .as_deref()
        .map(|n| format!(" on {n}"))
        .unwrap_or_default();
    let mut reason = match (c.kind, &c.remote) {
        (HaltChangeKind::Engaged, None) => format!("{} halted ({scope}) {by}, {until}", r.target),
        (HaltChangeKind::Engaged, Some(peer)) if engaged_long_ago(r, now_ms) => format!(
            "{} halted ({scope}) {by}{on}, {until}; taken from cluster peer {peer}, engaged more \
             than {} days ago: if it was released since, an instance that missed the release \
             brought it back; release it again",
            r.target,
            TOMBSTONE_RETENTION.as_secs() / 86_400
        ),
        (HaltChangeKind::Engaged, Some(peer)) => format!(
            "{} halted ({scope}) {by}{on}, {until}; taken from cluster peer {peer}",
            r.target
        ),
        (HaltChangeKind::Released, None) => {
            format!("halt of {} ({scope}) released by {}", r.target, c.actor)
        }
        (HaltChangeKind::Released, Some(peer)) => format!(
            "halt of {} ({scope}, engaged {by}{on}) released on cluster peer {peer}",
            r.target
        ),
        (HaltChangeKind::Expired, _) => format!("halt of {} ({scope}) expired", r.target),
    };
    if let Some(n) = &c.note {
        reason.push_str(": ");
        reason.push_str(n);
    }
    if c.kind == HaltChangeKind::Engaged {
        if let Some(old) = &c.replaced {
            reason.push_str(&format!(" (replaces the halt of {})", old.scope));
        }
    }
    Some(
        SecurityEvent::new(kind, source_of(&r.target), Stage::Transport, Action::Allow)
            .with_severity(severity)
            .with_reason(reason),
    )
}

/// Whether `r` was engaged longer ago than releases are remembered.
fn engaged_long_ago(r: &HaltRecord, now_ms: i64) -> bool {
    let retention = i64::try_from(TOMBSTONE_RETENTION.as_millis()).unwrap_or(i64::MAX);
    now_ms.saturating_sub(r.since_ms) > retention
}

/// The event source naming the halted principal (the unspecified address
/// for the whole service), so the event is found by the usual filters.
fn source_of(t: &HaltTarget) -> Source {
    let unspecified = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    match t.principal() {
        Some(Principal::Ip(ip)) => Source::from_peer(*ip),
        Some(Principal::Key(k)) => {
            let mut s = Source::from_peer(unspecified);
            s.key_id = Some(k.clone());
            s
        }
        Some(Principal::User(u)) => {
            let mut s = Source::from_peer(unspecified);
            s.user_id = Some(u.clone());
            s
        }
        None => Source::from_peer(unspecified),
    }
}

fn kind_name(k: HaltChangeKind) -> &'static str {
    match k {
        HaltChangeKind::Engaged => "engaged",
        HaltChangeKind::Released => "released",
        HaltChangeKind::Expired => "expired",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_block::halt::Engage;
    use shield_core::HaltScope;

    /// A second after the halts of [`change`] were engaged.
    const NOW: i64 = 1_800_000_001_000;

    fn change(kind: HaltChangeKind, target: &str, remote: Option<&str>) -> HaltChange {
        HaltChange {
            kind,
            record: HaltRecord {
                target: target.parse().unwrap(),
                scope: HaltScope::All,
                since_ms: 1_800_000_000_000,
                until_ms: None,
                origin: HaltOrigin::Manual,
                actor: "alice".into(),
                note: Some("incident 12".into()),
                node: Some("shield-a".into()),
            },
            replaced: None,
            actor: "bob".into(),
            note: Some("all clear".into()),
            remote: remote.map(str::to_string),
            generation: 0,
        }
    }

    #[test]
    fn events_of_changes() {
        let ev = event_of(
            &change(HaltChangeKind::Engaged, "global", None),
            Some("shield-a"),
            NOW,
        )
        .unwrap();
        assert_eq!(ev.kind, EventKind::Halted);
        assert_eq!(ev.severity, Severity::Critical, "a global halt is critical");
        let text = ev.reason_text.unwrap();
        assert!(
            text.contains("global halted (all requests) by alice"),
            "{text}"
        );

        let ev = event_of(
            &change(HaltChangeKind::Engaged, "key:team-a", None),
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(ev.severity, Severity::High);
        assert_eq!(ev.source.key_id.as_deref(), Some("team-a"));

        let ev = event_of(
            &change(HaltChangeKind::Released, "user:kim", None),
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(ev.kind, EventKind::Resumed);
        assert_eq!(ev.source.user_id.as_deref(), Some("kim"));
        assert!(ev
            .reason_text
            .unwrap()
            .contains("released by bob: all clear"));

        let ev = event_of(
            &change(HaltChangeKind::Engaged, "ip:192.0.2.9", None),
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(ev.source.client_ip.to_string(), "192.0.2.9");

        // Automatic halts are named by what engaged them.
        for (actor, by) in [
            (
                shield_block::breaker::ACTOR,
                "automatically (circuit breaker)",
            ),
            (
                shield_proxy::autonomy::ACTOR,
                "automatically (autonomy budget)",
            ),
            ("other", "automatically by other"),
        ] {
            let mut c = change(HaltChangeKind::Engaged, "key:team-a", None);
            c.record.origin = HaltOrigin::Auto;
            c.record.actor = actor.into();
            let text = event_of(&c, None, NOW).unwrap().reason_text.unwrap();
            assert!(
                text.contains(&format!("key:team-a halted (all requests) {by}")),
                "{text}"
            );
        }

        // Taken from a peer: a principal halt is that peer's to report; a
        // release, or a change of the global halt, is reported here too.
        assert!(event_of(
            &change(HaltChangeKind::Engaged, "key:team-a", Some("shield-b")),
            None,
            NOW
        )
        .is_none());
        let ev = event_of(
            &change(HaltChangeKind::Engaged, "global", Some("shield-b")),
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(
            (ev.kind, ev.severity),
            (EventKind::Halted, Severity::Critical)
        );
        let text = ev.reason_text.unwrap();
        assert!(
            text.contains("global halted (all requests) by alice on shield-a")
                && text.contains("taken from cluster peer shield-b"),
            "{text}"
        );
        let mut c = change(HaltChangeKind::Released, "key:team-a", Some("shield-b"));
        c.actor = "peer:shield-b".into();
        c.note = None;
        let ev = event_of(&c, None, NOW).unwrap();
        assert_eq!(ev.kind, EventKind::Resumed);
        assert_eq!(ev.source.key_id.as_deref(), Some("team-a"));
        let text = ev.reason_text.unwrap();
        assert!(
            text.contains(
                "halt of key:team-a (all requests, engaged by alice on shield-a) released on \
                 cluster peer shield-b"
            ),
            "{text}"
        );
        // An expiry is reported where the halt was engaged, and everywhere
        // for the global halt.
        assert!(event_of(
            &change(HaltChangeKind::Expired, "key:team-a", None),
            Some("shield-b"),
            NOW
        )
        .is_none());
        assert!(event_of(
            &change(HaltChangeKind::Expired, "key:team-a", None),
            Some("shield-a"),
            NOW
        )
        .is_some());
        assert!(event_of(
            &change(HaltChangeKind::Expired, "global", None),
            Some("shield-b"),
            NOW
        )
        .is_some());

        // A halt taken from a peer and engaged longer ago than releases
        // are remembered is reported: it may have been released meanwhile.
        let c = change(HaltChangeKind::Engaged, "key:team-a", Some("shield-b"));
        let later = c.record.since_ms + TOMBSTONE_RETENTION.as_millis() as i64 + 1;
        let text = event_of(&c, None, later).unwrap().reason_text.unwrap();
        assert!(text.contains("more than 30 days ago"), "{text}");
    }

    fn config(yaml: &str) -> Config {
        Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: \
                 secret }} ] }}\nhistory: {{ url: 'sqlite::memory:' }}\n{yaml}"
            ),
            |_| None,
        )
        .unwrap()
    }

    /// Principal halts and egress connections without a token: a warning
    /// (doctor, and the admin API through the board) unless every
    /// connection carries one or `halt.egress_without_token: refuse`.
    #[test]
    fn egress_connections_without_a_token_are_reported() {
        let check = |yaml: &str| {
            doctor_checks(&config(yaml))
                .into_iter()
                .find(|c| c.name == "halt.egress")
        };
        assert!(check("").is_none(), "no egress listener");
        let listen = "listen: { egress: '127.0.0.1:3128' }\n";
        let c = check(listen).expect("any_active is the default");
        assert_eq!(c.status, crate::doctor::Status::Warn, "{}", c.message);
        assert!(c.message.contains("egress.binding: token"), "{}", c.message);
        assert!(!c.message.contains("circuit breaker"), "{}", c.message);
        let c = check(&format!("{listen}halt: {{ auto: {{ enabled: true }} }}\n")).unwrap();
        assert!(c.message.contains("circuit breaker"), "{}", c.message);
        assert!(check(&format!("{listen}egress: {{ binding: token }}\n")).is_none());
        let c = check(&format!(
            "{listen}egress: {{ binding: token, require_request_context: false }}\n"
        ))
        .unwrap();
        assert_eq!(c.status, crate::doctor::Status::Warn);
        let c = check(&format!(
            "{listen}halt: {{ egress_without_token: refuse }}\n"
        ))
        .unwrap();
        assert_eq!(c.status, crate::doctor::Status::Info, "{}", c.message);

        // The board says it when a principal halt is engaged.
        let b = board(&config(listen), None);
        assert!(b.egress_warning().is_some());
        let b = board(
            &config(&format!(
                "{listen}halt: {{ egress_without_token: refuse }}\n"
            )),
            None,
        );
        assert!(b.egress_warning().is_none());
        b.engage(Engage {
            target: "key:team-a".parse().unwrap(),
            scope: HaltScope::Agents,
            until: None,
            origin: HaltOrigin::Manual,
            actor: "alice".into(),
            note: None,
        })
        .unwrap();
        use shield_core::HaltSwitch;
        assert!(b.egress_without_token().is_some());
    }

    #[tokio::test]
    async fn a_damaged_record_publishes_a_critical_event() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n\
                 history: {{ url: 'sqlite://{}' }}\n",
                dir.path().join("h.db").display()
            ),
            |_| None,
        )
        .unwrap();
        let b = board(&cfg, Some("shield-a".into()));
        assert!(plain(&b).await.is_none(), "first start");
        b.engage(Engage {
            target: HaltTarget::Global,
            scope: HaltScope::Agents,
            until: None,
            origin: HaltOrigin::Manual,
            actor: "alice".into(),
            note: None,
        })
        .unwrap();
        assert!(dir.path().join(HALT_FILE).exists());
        assert!(dir.path().join(shield_proxy::STATE_KEY_FILE).exists());
        let restarted = board(&cfg, Some("shield-a".into()));
        assert!(plain(&restarted).await.is_none());
        assert!(
            restarted.get(&HaltTarget::Global).is_some(),
            "survives a restart"
        );

        std::fs::write(dir.path().join(HALT_FILE), "{\"version\":1}").unwrap();
        let damaged = board(&cfg, Some("shield-a".into()));
        let ev = plain(&damaged).await.expect("an event");
        assert_eq!(ev.kind, EventKind::Halted);
        assert_eq!(ev.severity, Severity::Critical);
        assert!(ev.reason_text.unwrap().contains("shield resume global"));
        let g = damaged.get(&HaltTarget::Global).unwrap();
        assert_eq!((g.origin, g.scope), (HaltOrigin::Failsafe, HaltScope::All));
        // Still halted after another restart, with the event again.
        let again = board(&cfg, Some("shield-a".into()));
        assert!(plain(&again).await.is_some());
        assert_eq!(
            again.get(&HaltTarget::Global).map(|r| r.origin),
            Some(HaltOrigin::Failsafe)
        );
        let c = doctor_check(&cfg);
        assert_eq!(c.status, crate::doctor::Status::Fail, "{}", c.message);
        assert!(c.message.contains("fail-safe"), "{}", c.message);

        // Released: doctor sees no halt; a damaged file is reported.
        again.release(&HaltTarget::Global, "alice", None).unwrap();
        let c = doctor_check(&cfg);
        assert_eq!(c.status, crate::doctor::Status::Ok, "{}", c.message);
        again
            .engage(Engage {
                target: "key:team-a".parse().unwrap(),
                scope: HaltScope::Agents,
                until: None,
                origin: HaltOrigin::Manual,
                actor: "alice".into(),
                note: None,
            })
            .unwrap();
        let c = doctor_check(&cfg);
        assert_eq!(c.status, crate::doctor::Status::Warn, "{}", c.message);
        assert!(c.message.contains("key:team-a (agents)"), "{}", c.message);
        std::fs::write(dir.path().join(HALT_FILE), "garbage").unwrap();
        let c = doctor_check(&cfg);
        assert_eq!(c.status, crate::doctor::Status::Fail, "{}", c.message);
        assert!(c.message.contains("at the next start"), "{}", c.message);
    }

    /// [`restore`] without the history database (nothing compared).
    async fn plain(b: &HaltBoard) -> Option<SecurityEvent> {
        restore(b, &ledger_with(b, None).await)
    }

    /// A configuration with its history in `dir`, and that history's store.
    async fn stored(dir: &std::path::Path) -> (Config, HistoryStore) {
        let db = dir.join("h.db");
        let cfg = Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n\
                 history: {{ url: 'sqlite://{}' }}\n",
                db.display()
            ),
            |_| None,
        )
        .unwrap();
        let store = HistoryStore::connect(
            &format!("sqlite://{}", db.display()),
            shield_history::StoreOptions::default(),
        )
        .await
        .unwrap();
        (cfg, store)
    }

    /// A started board: restored against `store`, its changes kept for the
    /// ledger. Returns the board, the restore event, the ledger's state and
    /// the changes not handed to it yet.
    async fn started(
        cfg: &Config,
        store: Option<&HistoryStore>,
    ) -> (
        Arc<HaltBoard>,
        Option<SecurityEvent>,
        LedgerCore,
        Arc<Mutex<Vec<HaltAudit>>>,
        Arc<LedgerStatus>,
    ) {
        let b = board(cfg, Some("shield-a".into()));
        let l = ledger_with(&b, store.cloned()).await;
        let ev = restore(&b, &l);
        let status = l.status.clone();
        let seen: Arc<Mutex<Vec<HaltAudit>>> = Arc::default();
        let s = seen.clone();
        b.add_hook(Arc::new(move |c: &HaltChange| {
            if event_of(
                c,
                Some("shield-a"),
                datetime::unix_millis(datetime::UtcDateTime::now()),
            )
            .is_some()
            {
                s.lock().unwrap().push(audit_of(c, 1_800_000_000_000));
            }
        }));
        let core = l.into_core(&b);
        (b, ev, core, seen, status)
    }

    /// Hands the changes seen so far to the ledger and runs it once.
    async fn step(
        core: &mut LedgerCore,
        b: &Arc<HaltBoard>,
        seen: &Mutex<Vec<HaltAudit>>,
    ) -> Vec<SecurityEvent> {
        for a in seen.lock().unwrap().drain(..) {
            core.push(Some(a));
        }
        core.step(&Arc::downgrade(b)).await
    }

    fn manual(target: &str, scope: HaltScope) -> Engage {
        Engage {
            target: target.parse().unwrap(),
            scope,
            until: None,
            origin: HaltOrigin::Manual,
            actor: "alice".into(),
            note: Some("incident 7".into()),
        }
    }

    async fn halt_rows(store: &HistoryStore) -> Vec<shield_history::AdminAccessRow> {
        store
            .admin_access_log(500)
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.endpoint.starts_with(HALT_AUDIT_PREFIX))
            .collect()
    }

    #[tokio::test]
    async fn a_first_start_raises_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, store) = stored(dir.path()).await;
        let (b, ev, mut core, seen, status) = started(&cfg, Some(&store)).await;
        assert!(ev.is_none(), "first start: {ev:?}");
        assert!(b.list().is_empty());
        assert!(step(&mut core, &b, &seen).await.is_empty());
        let s = status.json();
        assert_eq!(s["rollback_check"], true, "{s}");
        assert!(s["startup_problem"].is_null(), "{s}");
        let c = doctor_anchor_check(&cfg).expect("compared");
        assert_eq!(c.status, crate::doctor::Status::Ok, "{}", c.message);
    }

    /// The record deleted on a single instance: the next start restores
    /// the halts of the copy in the history database (an operator's and
    /// an automatic one with its remaining time) and raises a critical
    /// event; `shield doctor` says so before.
    #[tokio::test]
    async fn a_deleted_record_is_restored_from_its_copy() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, store) = stored(dir.path()).await;
        let (b, _, mut core, seen, _) = started(&cfg, Some(&store)).await;
        b.engage(manual("global", HaltScope::Agents)).unwrap();
        b.engage(manual("key:team-a", HaltScope::All)).unwrap();
        let until = datetime::from_unix_millis(
            datetime::unix_millis(datetime::UtcDateTime::now()) + 3_600_000,
        );
        b.engage(Engage {
            target: "user:kim".parse().unwrap(),
            scope: HaltScope::Agents,
            until,
            origin: HaltOrigin::Auto,
            actor: shield_block::breaker::ACTOR.into(),
            note: None,
        })
        .unwrap();
        assert!(step(&mut core, &b, &seen).await.is_empty());
        let rows = halt_rows(&store).await;
        assert_eq!(rows.len(), 3, "one audit row per change");
        assert!(rows.iter().any(|r| r.admin_id == "alice"
            && r.endpoint == "[halt] engaged key:team-a"
            && r.query
                .as_deref()
                .is_some_and(|q| q.contains("\"generation\":"))));
        let c = doctor_anchor_check(&cfg).unwrap();
        assert_eq!(c.status, crate::doctor::Status::Ok, "{}", c.message);
        drop(b);

        std::fs::remove_file(dir.path().join(HALT_FILE)).unwrap();
        let c = doctor_anchor_check(&cfg).unwrap();
        assert_eq!(c.status, crate::doctor::Status::Fail, "{}", c.message);
        assert!(c.message.contains("is missing"), "{}", c.message);

        let (b, ev, mut core, seen, status) = started(&cfg, Some(&store)).await;
        let ev = ev.expect("a critical event");
        assert_eq!(
            (ev.kind, ev.severity),
            (EventKind::Halted, Severity::Critical)
        );
        let text = ev.reason_text.unwrap();
        assert!(
            text.contains("is missing") && text.contains("3 halt(s)"),
            "{text}"
        );
        assert_eq!(
            b.get(&HaltTarget::Global).map(|r| (r.scope, r.origin)),
            Some((HaltScope::Agents, HaltOrigin::Manual))
        );
        assert!(b.get(&"key:team-a".parse().unwrap()).is_some());
        let kim = b.get(&"user:kim".parse().unwrap()).expect("automatic halt");
        assert_eq!(
            kim.until_ms,
            until.map(datetime::unix_millis),
            "its remaining time"
        );
        assert!(status.json()["startup_problem"].is_string());
        // The record is written again: the next start is quiet.
        assert!(dir.path().join(HALT_FILE).exists());
        assert!(step(&mut core, &b, &seen).await.is_empty());
        drop(b);
        let (b, ev, ..) = started(&cfg, Some(&store)).await;
        assert!(ev.is_none(), "{ev:?}");
        assert_eq!(b.list().len(), 3);
    }

    /// An older validly sealed copy of the record put back: the halts of
    /// the newer copy in the history database are restored.
    #[tokio::test]
    async fn an_older_copy_of_the_record_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, store) = stored(dir.path()).await;
        let (b, _, mut core, seen, _) = started(&cfg, Some(&store)).await;
        b.engage(manual("key:team-a", HaltScope::All)).unwrap();
        step(&mut core, &b, &seen).await;
        let old = std::fs::read(dir.path().join(HALT_FILE)).unwrap();
        b.engage(manual("global", HaltScope::All)).unwrap();
        b.release(&"key:team-a".parse().unwrap(), "bob", None)
            .unwrap();
        step(&mut core, &b, &seen).await;
        drop(b);

        std::fs::write(dir.path().join(HALT_FILE), &old).unwrap();
        let c = doctor_anchor_check(&cfg).unwrap();
        assert_eq!(c.status, crate::doctor::Status::Fail, "{}", c.message);
        assert!(
            c.message.contains("is older than its copy"),
            "{}",
            c.message
        );
        let (b, ev, ..) = started(&cfg, Some(&store)).await;
        let ev = ev.expect("a critical event");
        assert_eq!(ev.severity, Severity::Critical);
        assert!(ev.reason_text.unwrap().contains("older than its copy"));
        assert_eq!(
            b.get(&HaltTarget::Global).map(|r| r.origin),
            Some(HaltOrigin::Manual),
            "the newer halt is in effect"
        );
        assert!(
            b.get(&"key:team-a".parse().unwrap()).is_none(),
            "the release is kept"
        );
    }

    /// Without the history database nothing is compared: no event, and
    /// the limit is said (log, status).
    #[tokio::test]
    async fn without_the_history_database_nothing_is_compared() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, _store) = stored(dir.path()).await;
        let (b, ev, mut core, seen, status) = started(&cfg, None).await;
        assert!(ev.is_none());
        b.engage(manual("key:team-a", HaltScope::All)).unwrap();
        let events = step(&mut core, &b, &seen).await;
        assert_eq!(events.len(), 1, "the audit record waits: {events:?}");
        drop(b);
        std::fs::remove_file(dir.path().join(HALT_FILE)).unwrap();
        let (b, ev, _, _, status2) = started(&cfg, None).await;
        assert!(ev.is_none(), "{ev:?}");
        assert!(b.list().is_empty(), "the documented limit");
        for s in [status.json(), status2.json()] {
            assert_eq!(s["rollback_check"], false, "{s}");
            assert!(s["rollback_check_off"].is_string(), "{s}");
        }
    }

    /// Halt changes made while the audit trail cannot be written are
    /// accepted, wait (in memory and in the halt record) and reach the
    /// trail with their original time and actor once it can be written,
    /// in this process or after a restart.
    #[tokio::test]
    async fn audit_records_wait_for_the_audit_trail() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, store) = stored(dir.path()).await;
        let (b, _, mut core, seen, status) = started(&cfg, Some(&store)).await;
        let outage = |on: bool| {
            let store = store.clone();
            async move { store.suspend_admin_log_for_tests(on).await }
        };
        outage(true).await;
        b.engage(manual("global", HaltScope::All)).unwrap();
        let events = step(&mut core, &b, &seen).await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, EventKind::SystemDegraded);
        assert_eq!(events[0].severity, Severity::High);
        assert_eq!(b.pending_audit().len(), 1, "kept in the halt record");
        assert_eq!(status.json()["audit"]["queued"], 1);
        // Still down: nothing new is said.
        b.release(&HaltTarget::Global, "bob", Some("all clear".into()))
            .unwrap();
        assert!(step(&mut core, &b, &seen).await.is_empty());
        assert_eq!(b.pending_audit().len(), 2);

        outage(false).await;
        let events = step(&mut core, &b, &seen).await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert!(events[0]
            .reason_text
            .as_deref()
            .unwrap()
            .contains("2 audit record(s)"));
        assert!(b.pending_audit().is_empty());
        let rows = halt_rows(&store).await;
        assert_eq!(rows.len(), 2);
        let release = rows
            .iter()
            .find(|r| r.endpoint.contains("released"))
            .unwrap();
        assert_eq!(release.admin_id, "bob", "the original actor");
        assert_eq!(
            release.ts,
            shield_history::clock::fmt_ms(1_800_000_000_000),
            "the original time"
        );
        assert_eq!(status.json()["audit"]["written_late"], 2);

        // Across a restart: what waits in the halt record is written by
        // the next start, once.
        outage(true).await;
        b.engage(manual("key:team-b", HaltScope::Agents)).unwrap();
        step(&mut core, &b, &seen).await;
        drop(b);
        let c = doctor_anchor_check(&cfg).unwrap();
        assert!(c.message.contains("1 audit record(s)"), "{}", c.message);
        outage(false).await;
        let (b, ev, mut core, seen, _) = started(&cfg, Some(&store)).await;
        assert!(ev.is_none(), "{ev:?}");
        let events = step(&mut core, &b, &seen).await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(halt_rows(&store).await.len(), 3);
        assert!(b.pending_audit().is_empty());
        let rec = shield_block::halt::read_record(
            &dir.path().join(HALT_FILE),
            &dir.path().join(shield_proxy::STATE_KEY_FILE),
            true,
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(rec.pending_audit, 0);
    }
}
