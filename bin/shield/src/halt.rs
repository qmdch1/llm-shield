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
//! once it can, and a checkpoint row ([`HALT_CHECKPOINT_ENDPOINT`]) at
//! every start and every [`CHECKPOINT_EVERY`] naming the copy's generation
//! and digest. With a PostgreSQL history the copy is the record (no file).
//! An operator's change waits for its copy ([`HaltBoard::attach_copy_writer`]);
//! the copy of the latest record is written on a graceful shutdown
//! ([`HaltFlush`]).
//!
//! What reaches the SIEM off-host: every start with a persisted record
//! publishes the record's generation and what the start found (its reason
//! starts with `[halt_record_start generation=N ...]`), every change its
//! generation (`[halt_record generation=N change=...]`), so a SIEM rule
//! sees a generation that went down or a store that was created again
//! while halts existed. A history database
//! that did not exist before this start while the data directory shows an
//! earlier start, and a history database that cannot be used at the
//! start, raise events of their own.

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
use shield_history::halt_anchor::{record_digest, HALT_CHECKPOINT_ENDPOINT};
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
/// How often the ledger writes a checkpoint row of the halt record while
/// Shield runs (and once at every start): shorter than the shortest
/// retention (1 day), so the newest halt row always names the latest
/// generation.
const CHECKPOINT_EVERY: Duration = Duration::from_secs(6 * 3600);
/// The tokens that start the reason of an event of a start and of a
/// change with the halt record's state (`[halt_record_start generation=N
/// ...]`, `[halt_record generation=N ...]`): first, so a long note never
/// pushes them out of a message cut at its length limit, and a SIEM rule
/// matches them at the start.
const RECORD_START_TOKEN: &str = "halt_record_start";
const RECORD_CHANGE_TOKEN: &str = "halt_record";
/// The history store's sink: the Info event of a start does not go there
/// (nor to the notifications it feeds), only to the SIEM and the log.
const HISTORY_SINK: &str = "history";

/// The board: persisted as `halt-state.json` in the state files'
/// directory, sealed with a key derived from their base key
/// (`history.raw_encryption_key_file` when set, never created; else
/// `responses-state.key` there, created by the first write). With the
/// raw key set, a record still sealed with `responses-state.key` (written
/// before the raw key was configured) is read and sealed again. With a
/// PostgreSQL history (no state files' directory) the record is kept in
/// the history database only, sealed with a key derived from
/// `history.raw_encryption_key_file` (which such a history needs). In
/// memory only with an in-memory history.
pub(crate) fn board(cfg: &Config, node: Option<String>) -> Arc<HaltBoard> {
    // IPv6 halts aggregate like blocks (the block list's default prefix).
    let mut b = HaltBoard::new()
        .with_node(node)
        .refuse_tokenless_egress(
            cfg.halt.egress_without_token == shield_config::EgressWithoutToken::Refuse,
        )
        .tokenless_egress_operator_only(
            cfg.halt.egress_without_token_halts == shield_config::EgressWithoutTokenHalts::Operator,
        )
        .with_egress_warning(egress_warning(cfg))
        .with_agent_principals(&cfg.halt.agent_principals);
    if let Some(dir) = shield_proxy::halt_state_dir(cfg) {
        let (key, create, previous) = record_keys(cfg, &dir);
        b = b.with_store(dir.join(HALT_FILE), key, create);
        for p in previous {
            b = b.with_previous_key(p);
        }
    } else if let Some(key) = database_record_key(cfg) {
        b = b.with_database_store(key, false);
    }
    Arc::new(b)
}

/// The key of a halt record kept in a PostgreSQL history database
/// (`history.raw_encryption_key_file`); `None` for any other history.
fn database_record_key(cfg: &Config) -> Option<std::path::PathBuf> {
    cfg.history
        .url
        .starts_with("postgres")
        .then(|| cfg.history.raw_encryption_key_file.clone())
        .flatten()
}

/// The SQLite file of the history (`None`: in memory, or not SQLite).
fn history_file(url: &str) -> Option<std::path::PathBuf> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))?;
    let path = rest.split('?').next()?;
    (!path.is_empty() && !path.contains(":memory:") && !path.starts_with("file::memory"))
        .then(|| std::path::PathBuf::from(path))
}

/// What the data directory showed of the history database before this
/// start opened it ([`history_before_start`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HistoryBefore {
    /// The SQLite history database did not exist (or was empty).
    created: bool,
    /// Then: the files next to it that only an earlier start leaves.
    earlier_use: Vec<String>,
}

/// Looks at the history database's directory before the database is
/// opened (call before `shield_history::start_with`): a database created
/// by this start while files of an earlier start are there (its chain
/// key and side files, the halt record, the state files) was deleted, or
/// the directory was put back from an older copy without it; the halt
/// record and its copy may be gone with it. A first start finds nothing;
/// an upgrade finds the database.
pub(crate) fn history_before_start(cfg: &Config) -> HistoryBefore {
    let Some(db) = history_file(&cfg.history.url) else {
        return HistoryBefore::default();
    };
    if std::fs::metadata(&db).is_ok_and(|m| m.len() > 0) {
        return HistoryBefore::default();
    }
    HistoryBefore {
        created: true,
        earlier_use: earlier_use(&db),
    }
}

/// The files next to the history database `db` that an earlier start
/// leaves, by name.
fn earlier_use(db: &std::path::Path) -> Vec<String> {
    let dir = match db.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    let name = db
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    [
        format!("{name}-wal"),
        format!("{name}-shm"),
        format!("{name}.chain.key"),
        format!("{name}.chain.key.checkpoint"),
        HALT_FILE.to_string(),
        shield_proxy::STATE_KEY_FILE.to_string(),
        "responses-state.json".into(),
        "quota-state.json".into(),
        "risk-state.json".into(),
        "integrity-baseline.json".into(),
    ]
    .into_iter()
    .filter(|n| std::fs::symlink_metadata(dir.join(n)).is_ok())
    .collect()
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
/// operator releases `global`; that returns a Critical event to publish.
/// A record that is missing or older than its copy in the history
/// database (`ledger`) is replaced by the copy, with a Critical event too.
/// Also returned: a Critical event when the history database was created
/// by this start although the data directory shows an earlier one, a High
/// one when the record could not be compared with its copy, and, when
/// none of these, an Info event with the kill switch's state. The reason of
/// each starts with the record's generation and what the start found
/// ([`RECORD_START_TOKEN`]) for the SIEM.
pub(crate) fn restore(board: &HaltBoard, ledger: &Ledger) -> Vec<SecurityEvent> {
    if board.store_path().is_some() {
        if let Some(why) = &ledger.unanchored {
            tracing::warn!(
                target: "shield::halt",
                "{why}: a halt record that was deleted or replaced by an older copy cannot be \
                 told from a first start at this start"
            );
        }
    }
    let outcome = board.restore_anchored(&ledger.anchor);
    let mut events = Vec::new();
    let state = match outcome {
        RestoreOutcome::NoStore => {
            tracing::warn!(
                target: "shield::halt",
                "the history is in memory: halts are not persisted and end at a restart"
            );
            return events;
        }
        RestoreOutcome::Empty => "empty",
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
                events.extend(
                    board
                        .get(&HaltTarget::Global)
                        .filter(|r| r.origin == HaltOrigin::Failsafe)
                        .map(|r| failsafe_event(&r, None)),
                );
            }
            "restored"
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
            events.push(
                SecurityEvent::new(
                    EventKind::Halted,
                    Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    Stage::Transport,
                    Action::Allow,
                )
                .with_severity(Severity::Critical)
                .with_reason(text),
            );
            "recovered"
        }
        RestoreOutcome::Failsafe { reason, kept } => {
            ledger.status.set_rollback(&reason);
            let kept = kept.map(|p| p.display().to_string());
            events.extend(
                board
                    .get(&HaltTarget::Global)
                    .map(|r| failsafe_event(&r, Some((reason, kept)))),
            );
            "failsafe"
        }
    };
    let history = &ledger.history;
    if history.created && !history.earlier_use.is_empty() && ledger.store.is_some() {
        let why = format!(
            "the history database was created at this start, but its directory shows an earlier \
             start ({}): it was deleted, or the directory was put back without it; a halt \
             record deleted with it cannot be told from a first start, so halts in effect \
             before may be lifted (check the data directory, its backups and the SIEM's halt \
             events; shield halt lists what is in effect now)",
            history.earlier_use.join(", ")
        );
        tracing::error!(target: "shield::halt", "{why}");
        ledger.status.set_rollback(&why);
        events.push(ledger_event(Severity::Critical, why));
    }
    if board.store_path().is_some() {
        if let Some(why) = &ledger.unanchored {
            events.push(ledger_event(
                Severity::High,
                format!(
                    "{why}: the halt record was not compared with its copy in the history \
                     database at this start, and the copy is not written until a start with \
                     the database; a record deleted or replaced by an older copy is not \
                     detected (halts keep working)"
                ),
            ));
        }
    }
    if events.is_empty() {
        events.push(state_event(board));
    }
    let token = start_token(board, ledger, state);
    for ev in &mut events {
        let text = ev.reason_text.take().unwrap_or_default();
        ev.reason_text = Some(format!("{token} {text}"));
    }
    events
}

/// The Info event of a start that found nothing wrong: what the kill
/// switch holds (`system.halted` while something is halted, else
/// `system.resumed`).
fn state_event(board: &HaltBoard) -> SecurityEvent {
    let n = board.list().len();
    let (kind, text) = if n > 0 {
        (
            EventKind::Halted,
            format!("kill switch at start: {n} halt(s) in effect (shield halt to list them)"),
        )
    } else {
        (
            EventKind::Resumed,
            "kill switch at start: nothing is halted".to_string(),
        )
    };
    SecurityEvent::new(
        kind,
        Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(Severity::Info)
    .with_reason(text)
}

/// The token of a start: the record's generation and what the start
/// found (`record`: empty, restored, recovered or failsafe; `store`: file
/// or database; `anchor`: compared with the history database or not;
/// `history`: existing, created by this start, or unavailable).
fn start_token(board: &HaltBoard, ledger: &Ledger, state: &str) -> String {
    let history = if ledger.store.is_none() {
        "unavailable"
    } else if ledger.history.created {
        "created"
    } else {
        "existing"
    };
    let anchor = if ledger.unanchored.is_none() {
        "compared"
    } else {
        "not_compared"
    };
    let stats = board.stats();
    format!(
        "[{RECORD_START_TOKEN} generation={} record={state} store={} anchor={anchor} \
         history={history} halts={} failsafe={}]",
        board.record_generation(),
        board.store_kind(),
        stats.principals_all + stats.principals_agents + usize::from(stats.global.is_some()),
        stats.failsafe
    )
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
/// events of [`restore`]), and starts the expiry task and the ledger's
/// (every reported change is also an audit row, and every change a new
/// copy of the record in the history database, which an operator's
/// change waits for). Returns what writes the copy of the latest record
/// at a graceful shutdown.
pub(crate) fn start(
    board: &Arc<HaltBoard>,
    sinks: Vec<Arc<dyn EventSink>>,
    node: Option<String>,
    startup: Vec<SecurityEvent>,
    ledger: Ledger,
) -> HaltFlush {
    // Unbounded: changes are bounded by the board (at most one per target
    // per call), and the sinks queue without waiting for the network.
    let (tx, mut rx) = mpsc::unbounded_channel::<SecurityEvent>();
    // The Info event of a quiet start goes to the SIEM and the log only.
    let (quiet, startup): (Vec<_>, Vec<_>) = startup
        .into_iter()
        .partition(|ev| ev.severity == Severity::Info);
    for ev in startup {
        let _ = tx.send(ev);
    }
    let (ledger_tx, ledger_rx) = mpsc::unbounded_channel::<Option<HaltAudit>>();
    let flush = HaltFlush {
        board: Arc::downgrade(board),
        wake: ledger_tx.clone(),
    };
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
    if core.anchored {
        board.attach_copy_writer();
    }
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
        for ev in &quiet {
            for s in sinks.iter().filter(|s| s.name() != HISTORY_SINK) {
                s.publish(ev).await;
            }
        }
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
    flush
}

/// Writes the copy of the latest halt record to the history database at a
/// graceful shutdown ([`start`]): automatic halts and expiries do not wait
/// for it when they are made.
pub(crate) struct HaltFlush {
    board: Weak<HaltBoard>,
    wake: mpsc::UnboundedSender<Option<HaltAudit>>,
}

impl HaltFlush {
    /// Waits at most `wait` for the copy of the latest record. True when
    /// it is written (or nothing is to be written).
    pub(crate) async fn flush(&self, wait: Duration) -> bool {
        let Some(b) = self.board.upgrade() else {
            return true;
        };
        let Some((generation, _)) = b.sealed_copy() else {
            return true;
        };
        if !b.copy_writer_attached() || b.copy_generation() >= generation {
            return true;
        }
        let _ = self.wake.send(None);
        let written = tokio::task::spawn_blocking(move || b.wait_for_copy(generation, wait))
            .await
            .unwrap_or(false);
        if !written {
            tracing::warn!(
                target: "shield::halt",
                generation,
                "the copy of the halt record in the history database was not written before the \
                 shutdown; the next start writes it (the record itself is kept)"
            );
        }
        written
    }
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
    /// What the data directory showed before the history database was
    /// opened.
    history: HistoryBefore,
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
    /// The generation the last checkpoint row named.
    checkpoint_generation: AtomicU64,
    /// Where the record is kept (`file`, `database`, `memory`).
    store: &'static str,
    /// The history database was created by this start, and the files that
    /// show an earlier one.
    history_created: bool,
    earlier_use: Vec<String>,
}

impl LedgerStatus {
    fn set_rollback(&self, reason: &str) {
        *self.rollback.lock().unwrap_or_else(|e| e.into_inner()) = Some(reason.to_string());
    }

    fn json(&self, board: Option<&HaltBoard>) -> serde_json::Value {
        let copy = self.anchored_generation.load(Ordering::Relaxed);
        let sealed = board.and_then(|b| b.sealed_copy()).map_or(0, |(g, _)| g);
        let attached = board.is_some_and(|b| b.copy_writer_attached());
        serde_json::json!({
            "store": self.store,
            "rollback_check": self.unanchored.is_none(),
            "rollback_check_off": self.unanchored,
            "startup_problem": *self.rollback.lock().unwrap_or_else(|e| e.into_inner()),
            "history_created": self.history_created,
            "earlier_use": self.earlier_use,
            "record_generation": board.map_or(0, |b| b.record_generation()),
            "copy_generation": copy,
            "copy_lagging": attached && sealed > copy,
            "checkpoint_generation": self.checkpoint_generation.load(Ordering::Relaxed),
            "audit": {
                "queued": self.queued.load(Ordering::Relaxed),
                "written_late": self.written_late.load(Ordering::Relaxed),
                "dropped": self.dropped.load(Ordering::Relaxed),
            },
        })
    }
}

impl Ledger {
    fn new(
        board: &HaltBoard,
        anchor: Anchor,
        unanchored: Option<String>,
        store: Option<HistoryStore>,
        history: HistoryBefore,
    ) -> Self {
        let anchored = matches!(anchor, Anchor::Known { .. });
        Self {
            anchor,
            status: Arc::new(LedgerStatus {
                unanchored: unanchored.clone(),
                store: board.store_kind(),
                history_created: history.created,
                earlier_use: history.earlier_use.clone(),
                ..Default::default()
            }),
            unanchored,
            store,
            anchored,
            history,
        }
    }

    /// `halt_record` of `/admin/status`.
    pub(crate) fn status_source(&self, board: &Arc<HaltBoard>) -> shield_admin::StatusSource {
        let (s, b) = (self.status.clone(), Arc::downgrade(board));
        Arc::new(move || s.json(b.upgrade().as_deref()))
    }

    /// The ledger's task state, once the board is restored.
    fn into_core(self, board: &HaltBoard) -> LedgerCore {
        let queue: VecDeque<HaltAudit> = board.pending_audit().into();
        self.status
            .queued
            .store(queue.len() as u64, Ordering::Relaxed);
        // The copy the history database holds (it verified at the
        // restore): not written again at the same generation, so the
        // digest a checkpoint names stays the one stored.
        let held = board.copy_generation();
        let digest = match &self.anchor {
            Anchor::Known {
                record: Some(d), ..
            } if held > 0 => Some((held, record_digest(d))),
            _ => None,
        };
        self.status
            .anchored_generation
            .store(held, Ordering::Relaxed);
        LedgerCore {
            store: self.store,
            anchored: self.anchored && board.is_persisted(),
            anchored_generation: held,
            digest,
            checkpoint_due_ms: 0,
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
pub(crate) async fn ledger(
    board: &HaltBoard,
    history: &shield_history::HistorySink,
    before: HistoryBefore,
) -> Ledger {
    ledger_with(
        board,
        history.is_persistent().then(|| history.store().clone()),
        before,
    )
    .await
}

/// [`ledger`] with the durable history store, if there is one.
async fn ledger_with(
    board: &HaltBoard,
    store: Option<HistoryStore>,
    before: HistoryBefore,
) -> Ledger {
    if !board.is_persisted() {
        return Ledger::new(
            board,
            Anchor::Unavailable,
            Some(
                "the halt record is not persisted (history in memory, or PostgreSQL without \
                 history.raw_encryption_key_file)"
                    .into(),
            ),
            store,
            before,
        );
    }
    let Some(st) = &store else {
        return Ledger::new(
            board,
            Anchor::Unavailable,
            Some("the history database could not be opened at this start".into()),
            None,
            before,
        );
    };
    match st.halt_anchor().await {
        Ok(a) => Ledger::new(
            board,
            Anchor::Known {
                record: a.record.map(String::into_bytes),
                audit_generation: a.audit_generation,
                audit_digest: a.audit_digest,
            },
            None,
            store,
            before,
        ),
        Err(e) => Ledger::new(
            board,
            Anchor::Unavailable,
            Some(format!(
                "the copy of the halt record in the history database cannot be read ({e})"
            )),
            store,
            before,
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
    /// The generation and digest of the copy the history database holds.
    digest: Option<(u64, String)>,
    /// When the next checkpoint row is due (Unix ms; 0: at the next step).
    checkpoint_due_ms: i64,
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
        let Some(st) = self.store.clone() else {
            // No copy is kept then (the record was not compared at this
            // start); only audit records make an outage worth reporting.
            return if self.queue.is_empty() {
                Ok(())
            } else {
                Err("the history database is not available".into())
            };
        };
        if self.anchored {
            // A record in the database refused at the start: kept aside
            // before the fail-safe record replaces it.
            if let Some(rejected) = b.take_rejected_record() {
                let text = String::from_utf8_lossy(&rejected);
                if let Err(e) = st.set_rejected_halt_record(&text).await {
                    tracing::error!(target: "shield::halt", error = %e, "cannot keep the refused halt record aside in the history database");
                }
            }
            if let Some((generation, data)) = b.sealed_copy() {
                if generation > self.anchored_generation {
                    let text = std::str::from_utf8(&data)
                        .map_err(|e| format!("the sealed halt record is not text ({e})"))?;
                    if let Err(e) = st.set_halt_record(text).await {
                        b.copy_failed();
                        return Err(format!("cannot store the copy of the halt record: {e}"));
                    }
                    self.anchored_generation = generation;
                    self.digest = Some((generation, record_digest(&data)));
                    self.status
                        .anchored_generation
                        .store(generation, Ordering::Relaxed);
                    b.copy_written(generation);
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
        self.checkpoint(&st, b.store_kind()).await
    }

    /// Writes the checkpoint row when it is due: the generation and digest
    /// of the copy the history database holds, so the newest halt row
    /// names them whatever retention removed.
    async fn checkpoint(&mut self, st: &HistoryStore, store: &str) -> Result<(), String> {
        let now = datetime::unix_millis(datetime::UtcDateTime::now());
        if !self.anchored || now < self.checkpoint_due_ms {
            return Ok(());
        }
        // No copy yet: the first one written is checkpointed at once.
        let Some((generation, digest)) = self.digest.clone() else {
            return Ok(());
        };
        let a = checkpoint_of(generation, &digest, store, now);
        st.log_admin_record(&AdminRecord {
            id: &a.id,
            ts_ms: a.ts_ms,
            admin_id: &a.actor,
            endpoint: &a.endpoint,
            query: Some(&a.detail),
            status: None,
            client_ip: None,
        })
        .await
        .map_err(|e| format!("cannot write the checkpoint of the halt record: {e}"))?;
        self.checkpoint_due_ms = now + CHECKPOINT_EVERY.as_millis() as i64;
        self.status
            .checkpoint_generation
            .store(generation, Ordering::Relaxed);
        Ok(())
    }
}

/// The checkpoint row of the copy of generation `generation` with
/// `digest` (an admin audit row of actor `shield`).
fn checkpoint_of(generation: u64, digest: &str, store: &str, at_ms: i64) -> HaltAudit {
    HaltAudit::new(
        at_ms,
        "shield".into(),
        HALT_CHECKPOINT_ENDPOINT.into(),
        serde_json::json!({
            "generation": generation,
            "change": "checkpoint",
            "record_sha256": digest,
            "store": store,
        })
        .to_string(),
    )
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
/// `db_trusted`: the history database may be contacted with this
/// account's credentials (see `doctor::run`); else a record kept in a
/// PostgreSQL history is not read.
pub(crate) fn doctor_checks(cfg: &Config, db_trusted: bool) -> Vec<crate::doctor::Check> {
    let mut out = vec![doctor_check(cfg, db_trusted)];
    out.extend(doctor_anchor_check(cfg, db_trusted));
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
            message: if cfg.halt.egress_without_token_halts
                == shield_config::EgressWithoutTokenHalts::Operator
            {
                "while a principal halt an operator engaged is in effect, egress connections \
                 without their request's egress token are refused (halt.egress_without_token: \
                 refuse, halt.egress_without_token_halts: operator; automatic halts reach them \
                 by their token only)"
                    .into()
            } else {
                "while a principal halt is in effect, egress connections without their \
                 request's egress token are refused (halt.egress_without_token: refuse)"
                    .into()
            },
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

fn doctor_check(cfg: &Config, db_trusted: bool) -> crate::doctor::Check {
    use crate::doctor::{Check, Status};
    let checked = |status, message: String| Check {
        name: "halt".into(),
        status,
        message,
    };
    let now = datetime::unix_millis(datetime::UtcDateTime::now());
    let (read, path) = match shield_proxy::halt_state_dir(cfg) {
        Some(dir) => {
            let path = dir.join(HALT_FILE);
            let (key, create, previous) = record_keys(cfg, &dir);
            (
                shield_block::halt::read_record_with(&path, &key, create, &previous, now),
                path.display().to_string(),
            )
        }
        None => match database_record_key(cfg) {
            Some(_) if !db_trusted => {
                return checked(
                    Status::Info,
                    "the halt record is kept in the history database, which was not read (see \
                     the history check)"
                        .into(),
                )
            }
            Some(key) => match read_anchor_now(cfg) {
                Ok(row) => (
                    shield_block::halt::read_record_data(
                        row.and_then(|r| r.record).as_deref().map(str::as_bytes),
                        &key,
                        false,
                        &[],
                        now,
                    ),
                    "the halt record in the history database".to_string(),
                ),
                Err(e) => {
                    return checked(
                        Status::Warn,
                        format!(
                            "the halt record is kept in the history database, which cannot be \
                             read now ({e}); if Shield cannot read it at its start it refuses \
                             every request (fail-safe) until an operator runs: shield resume \
                             global --note \"<why>\""
                        ),
                    )
                }
            },
            None => {
                return checked(
                    Status::Info,
                    "the history is in memory: halts are not kept across a restart".into(),
                )
            }
        },
    };
    match read {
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
                "{path} cannot be used ({e}): at the next start Shield refuses every request \
                 (fail-safe) until an operator runs: shield resume global --note \"<why>\""
            ),
        ),
    }
}

/// The halt record's anchor in the history database at `url`, read
/// without changing anything (on its own runtime and thread: the caller
/// may run in one).
fn read_anchor_now(cfg: &Config) -> Result<Option<shield_history::HaltAnchorRow>, String> {
    // With the password of history.password_file (never shown).
    let url = shield_history::pg::connect_url(&cfg.history).map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?
            .block_on(shield_history::read_halt_anchor(&url))
            .map_err(|e| e.to_string())
    })
    .join()
    .unwrap_or_else(|_| Err("the check panicked".into()))
}

/// `shield doctor`: the halt record compared with its copy in the history
/// database (read-only), and the audit records of halt changes waiting in
/// it; with the record in the database, the record compared with its
/// audit trail. `None` when there is nothing to compare (history in
/// memory, no database yet, or a record the `halt` check already
/// refuses). A history database that is missing while its directory
/// shows an earlier start is said too (the next start raises a critical
/// event).
fn doctor_anchor_check(cfg: &Config, db_trusted: bool) -> Option<crate::doctor::Check> {
    use crate::doctor::{Check, Status};
    let checked = |status, message: String| Check {
        name: "halt.record".into(),
        status,
        message,
    };
    let now = datetime::unix_millis(datetime::UtcDateTime::now());
    let Some(dir) = shield_proxy::halt_state_dir(cfg) else {
        // The record is in the history database (PostgreSQL).
        let key = database_record_key(cfg).filter(|_| db_trusted)?;
        let row = read_anchor_now(cfg).ok()??;
        let verdict = shield_block::halt::check_database_record(
            row.record.as_deref().map(str::as_bytes),
            &key,
            false,
            &[],
            row.audit_generation,
            row.audit_digest.as_deref(),
            now,
        );
        return Some(match verdict {
            Ok(AnchorCheck::Empty) => checked(
                Status::Ok,
                "no halt record in the history database yet".into(),
            ),
            Ok(AnchorCheck::Consistent | AnchorCheck::Behind { .. }) => checked(
                Status::Ok,
                "the halt record in the history database is as new as its audit trail".into(),
            ),
            Ok(AnchorCheck::Unrecoverable(why)) => checked(
                Status::Fail,
                format!(
                    "{why}: at the next start Shield refuses every request (fail-safe) until an \
                     operator runs: shield resume global --note \"<why>\""
                ),
            ),
            Err(why) => checked(
                Status::Fail,
                format!(
                    "the halt record in the history database {why}: at the next start Shield \
                     refuses every request (fail-safe) until an operator runs: shield resume \
                     global --note \"<why>\""
                ),
            ),
        });
    };
    let before = history_before_start(cfg);
    if before.created && !before.earlier_use.is_empty() {
        return Some(checked(
            Status::Fail,
            format!(
                "the history database is missing, but its directory shows an earlier start ({}): \
                 it was deleted, or the directory was put back without it; the next start raises \
                 a critical event, and halts recorded only there are not known",
                before.earlier_use.join(", ")
            ),
        ));
    }
    let path = dir.join(HALT_FILE);
    let (key, create, previous) = record_keys(cfg, &dir);
    let pending = shield_block::halt::read_record_with(&path, &key, create, &previous, now)
        .ok()?
        .map_or(0, |s| s.pending_audit);
    let waiting = (pending > 0).then(|| {
        format!(
            "; {pending} audit record(s) of halt changes wait in the halt record for the audit \
             trail (written once Shield runs with its history database)"
        )
    });
    let row = match read_anchor_now(cfg) {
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
        row.audit_digest.as_deref(),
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
    // The generation, for a SIEM rule that follows it across restarts.
    let reason = format!(
        "[{RECORD_CHANGE_TOKEN} generation={} change={}] {reason}",
        c.generation,
        kind_name(c.kind)
    );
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
            doctor_checks(&config(yaml), true)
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

        // `halt.egress_without_token_halts: operator`: automatic halts do
        // not count.
        let only = format!(
            "{listen}halt: {{ egress_without_token: refuse, egress_without_token_halts: operator }}\n"
        );
        let c = check(&only).unwrap();
        assert!(c.message.contains("an operator engaged"), "{}", c.message);
        let b = board(&config(&only), None);
        b.engage(Engage {
            target: "key:team-b".parse().unwrap(),
            scope: HaltScope::Agents,
            until: None,
            origin: HaltOrigin::Auto,
            actor: shield_block::breaker::ACTOR.into(),
            note: None,
        })
        .unwrap();
        assert!(b.egress_without_token().is_none());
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
        let c = doctor_check(&cfg, true);
        assert_eq!(c.status, crate::doctor::Status::Fail, "{}", c.message);
        assert!(c.message.contains("fail-safe"), "{}", c.message);

        // Released: doctor sees no halt; a damaged file is reported.
        again.release(&HaltTarget::Global, "alice", None).unwrap();
        let c = doctor_check(&cfg, true);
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
        let c = doctor_check(&cfg, true);
        assert_eq!(c.status, crate::doctor::Status::Warn, "{}", c.message);
        assert!(c.message.contains("key:team-a (agents)"), "{}", c.message);
        std::fs::write(dir.path().join(HALT_FILE), "garbage").unwrap();
        let c = doctor_check(&cfg, true);
        assert_eq!(c.status, crate::doctor::Status::Fail, "{}", c.message);
        assert!(c.message.contains("at the next start"), "{}", c.message);
    }

    /// [`restore`] without the history database (nothing compared): its
    /// critical event, if any.
    async fn plain(b: &HaltBoard) -> Option<SecurityEvent> {
        alarm(restore(
            b,
            &ledger_with(b, None, HistoryBefore::default()).await,
        ))
        .filter(|e| e.severity == Severity::Critical)
    }

    /// The first event of a start that is more than its Info state event.
    fn alarm(events: Vec<SecurityEvent>) -> Option<SecurityEvent> {
        events.into_iter().find(|e| e.severity > Severity::Info)
    }

    /// The `[halt_record_start ...]` token that starts the reason of a
    /// start's events (the same on every one of them).
    fn start_evidence(events: &[SecurityEvent]) -> String {
        let all: Vec<&str> = events
            .iter()
            .map(|e| {
                let text = e.reason_text.as_deref().unwrap();
                assert!(text.starts_with("[halt_record_start "), "{text}");
                &text[..=text.find(']').unwrap()]
            })
            .collect();
        assert!(all.windows(2).all(|w| w[0] == w[1]), "{all:?}");
        all[0].to_string()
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
        let (b, events, core, seen, status) =
            started_with(cfg, store, HistoryBefore::default()).await;
        (b, alarm(events), core, seen, status)
    }

    /// [`started`] with every event of the start, and what the data
    /// directory showed before.
    async fn started_with(
        cfg: &Config,
        store: Option<&HistoryStore>,
        before: HistoryBefore,
    ) -> (
        Arc<HaltBoard>,
        Vec<SecurityEvent>,
        LedgerCore,
        Arc<Mutex<Vec<HaltAudit>>>,
        Arc<LedgerStatus>,
    ) {
        let b = board(cfg, Some("shield-a".into()));
        let l = ledger_with(&b, store.cloned(), before).await;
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

    /// The audit rows of halt changes (not the checkpoints).
    async fn halt_rows(store: &HistoryStore) -> Vec<shield_history::AdminAccessRow> {
        store
            .admin_access_log(500)
            .await
            .unwrap()
            .into_iter()
            .filter(|r| {
                r.endpoint.starts_with(HALT_AUDIT_PREFIX) && r.endpoint != HALT_CHECKPOINT_ENDPOINT
            })
            .collect()
    }

    /// The checkpoint rows of the halt record.
    async fn checkpoint_rows(store: &HistoryStore) -> Vec<shield_history::AdminAccessRow> {
        store
            .admin_access_log(500)
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.endpoint == HALT_CHECKPOINT_ENDPOINT)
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
        let s = status.json(Some(&b));
        assert_eq!(s["rollback_check"], true, "{s}");
        assert!(s["startup_problem"].is_null(), "{s}");
        assert_eq!(s["store"], "file", "{s}");
        let c = doctor_anchor_check(&cfg, true).expect("compared");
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
        let c = doctor_anchor_check(&cfg, true).unwrap();
        assert_eq!(c.status, crate::doctor::Status::Ok, "{}", c.message);
        drop(b);

        std::fs::remove_file(dir.path().join(HALT_FILE)).unwrap();
        let c = doctor_anchor_check(&cfg, true).unwrap();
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
        assert!(status.json(Some(&b))["startup_problem"].is_string());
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
        let c = doctor_anchor_check(&cfg, true).unwrap();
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

    /// Without the history database (it could not be opened at the start)
    /// nothing is compared: the limit is said in the log, the status and a
    /// High `system.degraded` event, which carries the record's generation.
    #[tokio::test]
    async fn a_history_database_that_cannot_be_opened_raises_an_event() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, _store) = stored(dir.path()).await;
        let (b, events, mut core, seen, status) =
            started_with(&cfg, None, HistoryBefore::default()).await;
        let ev = alarm(events.clone()).expect("an event");
        assert_eq!(
            (ev.kind, ev.severity),
            (EventKind::SystemDegraded, Severity::High)
        );
        let text = ev.reason_text.clone().unwrap();
        assert!(text.contains("could not be opened"), "{text}");
        assert!(text.contains("not compared"), "{text}");
        assert!(
            start_evidence(&events).contains("anchor=not_compared history=unavailable"),
            "{events:?}"
        );
        b.engage(manual("key:team-a", HaltScope::All)).unwrap();
        let events = step(&mut core, &b, &seen).await;
        assert_eq!(events.len(), 1, "the audit record waits: {events:?}");
        drop(b);
        std::fs::remove_file(dir.path().join(HALT_FILE)).unwrap();
        let (b, ev, _, _, status2) = started(&cfg, None).await;
        assert_eq!(ev.map(|e| e.severity), Some(Severity::High));
        assert!(b.list().is_empty(), "the documented limit");
        for s in [status.json(Some(&b)), status2.json(None)] {
            assert_eq!(s["rollback_check"], false, "{s}");
            assert!(s["rollback_check_off"].is_string(), "{s}");
        }
    }

    /// Every start publishes the record's generation and what it found,
    /// and every change its generation, so a SIEM can follow it across
    /// restarts.
    #[tokio::test]
    async fn starts_and_changes_carry_the_record_generation() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, store) = stored(dir.path()).await;
        let (b, events, mut core, seen, _) =
            started_with(&cfg, Some(&store), HistoryBefore::default()).await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(
            (events[0].kind, events[0].severity),
            (EventKind::Resumed, Severity::Info)
        );
        assert_eq!(
            start_evidence(&events),
            "[halt_record_start generation=0 record=empty store=file anchor=compared \
             history=existing halts=0 failsafe=false]"
        );
        let r = b.engage(manual("key:team-a", HaltScope::All)).unwrap();
        let change = HaltChange {
            kind: HaltChangeKind::Engaged,
            record: r.record,
            replaced: None,
            actor: "alice".into(),
            note: None,
            remote: None,
            generation: b.record_generation(),
        };
        let ev = event_of(&change, Some("shield-a"), NOW).unwrap();
        let g = b.record_generation();
        let text = ev.reason_text.unwrap();
        assert!(
            text.starts_with(&format!(
                "[halt_record generation={g} change=engaged] key:team-a"
            )),
            "{text}"
        );
        step(&mut core, &b, &seen).await;
        drop(b);
        let (b, events, ..) = started_with(&cfg, Some(&store), HistoryBefore::default()).await;
        assert_eq!(
            (events[0].kind, events[0].severity),
            (EventKind::Halted, Severity::Info)
        );
        let evidence = start_evidence(&events);
        assert!(
            evidence.starts_with(&format!(
                "[halt_record_start generation={} record=restored",
                b.record_generation()
            )),
            "{evidence}"
        );
        assert!(evidence.ends_with("halts=1 failsafe=false]"), "{evidence}");
    }

    /// A history database created by this start while its directory shows
    /// an earlier one raises a critical event (and `shield doctor` says so
    /// before); a first start and a database that is there raise nothing.
    #[tokio::test]
    async fn a_history_database_created_again_is_critical() {
        // A first start: nothing there.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("h.db");
        let cfg = Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n\
                 history: {{ url: 'sqlite://{}' }}\n",
                db.display()
            ),
            |_| None,
        )
        .unwrap();
        let before = history_before_start(&cfg);
        assert!(
            before.created && before.earlier_use.is_empty(),
            "{before:?}"
        );
        let (_, store) = stored(dir.path()).await;
        let (b, events, mut core, seen, status) = started_with(&cfg, Some(&store), before).await;
        assert!(alarm(events.clone()).is_none(), "{events:?}");
        assert!(start_evidence(&events).contains("history=created"));
        assert_eq!(status.json(None)["history_created"], true);
        b.engage(manual("key:team-a", HaltScope::All)).unwrap();
        step(&mut core, &b, &seen).await;
        drop(b);
        store.close().await;
        // The audit chain's key file the history keeps next to its database.
        std::fs::write(dir.path().join("h.db.chain.key"), "k").unwrap();
        assert_eq!(
            history_before_start(&cfg),
            HistoryBefore::default(),
            "the database is there"
        );

        // The database and its side files are gone, the rest is there.
        for f in std::fs::read_dir(dir.path()).unwrap() {
            let name = f.unwrap().file_name().into_string().unwrap();
            if name.starts_with("h.db") && !name.ends_with(".chain.key") {
                std::fs::remove_file(dir.path().join(&name)).unwrap();
            }
        }
        std::fs::remove_file(dir.path().join(HALT_FILE)).unwrap();
        let c = doctor_anchor_check(&cfg, true).expect("said");
        assert_eq!(c.status, crate::doctor::Status::Fail, "{}", c.message);
        assert!(c.message.contains("h.db.chain.key"), "{}", c.message);
        let before = history_before_start(&cfg);
        assert!(before.created, "{before:?}");
        assert!(
            before.earlier_use.contains(&"h.db.chain.key".to_string())
                && before
                    .earlier_use
                    .contains(&shield_proxy::STATE_KEY_FILE.to_string()),
            "{before:?}"
        );
        let (_, store) = stored(dir.path()).await;
        let (b, events, _, _, status) = started_with(&cfg, Some(&store), before).await;
        let ev = alarm(events.clone()).expect("a critical event");
        assert_eq!(
            (ev.kind, ev.severity),
            (EventKind::SystemDegraded, Severity::Critical)
        );
        assert!(
            ev.reason_text.unwrap().contains("created at this start"),
            "the reason"
        );
        assert!(start_evidence(&events).contains("generation=0 record=empty"));
        assert!(b.list().is_empty(), "nothing to restore from");
        let s = status.json(Some(&b));
        assert!(s["startup_problem"].is_string(), "{s}");
        assert!(
            s["earlier_use"].as_array().is_some_and(|a| !a.is_empty()),
            "{s}"
        );
    }

    /// The checkpoint rows: one at the start once a copy is held, one
    /// every [`CHECKPOINT_EVERY`], naming the copy's generation and digest;
    /// with them, an older copy put back with an older record is refused
    /// (fail-safe), and a copy other than the one named is not trusted.
    #[tokio::test]
    async fn checkpoints_name_the_copy_in_the_history_database() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, store) = stored(dir.path()).await;
        let (b, _, mut core, seen, status) = started(&cfg, Some(&store)).await;
        assert!(step(&mut core, &b, &seen).await.is_empty());
        assert!(checkpoint_rows(&store).await.is_empty(), "no copy yet");
        b.engage(manual("key:team-a", HaltScope::All)).unwrap();
        step(&mut core, &b, &seen).await;
        let old_file = std::fs::read(dir.path().join(HALT_FILE)).unwrap();
        let old_copy = store.halt_anchor().await.unwrap().record.unwrap();
        b.engage(manual("global", HaltScope::All)).unwrap();
        step(&mut core, &b, &seen).await;
        // Due again: a second row, naming the latest copy.
        core.checkpoint_due_ms = 0;
        step(&mut core, &b, &seen).await;
        let rows = checkpoint_rows(&store).await;
        assert_eq!(rows.len(), 2, "{rows:?}");
        let a = store.halt_anchor().await.unwrap();
        let copy = a.record.clone().unwrap();
        assert_eq!(a.audit_digest, Some(record_digest(copy.as_bytes())));
        assert_eq!(a.audit_generation, b.sealed_copy().unwrap().0);
        assert_eq!(
            status.json(Some(&b))["checkpoint_generation"],
            a.audit_generation
        );
        assert_eq!(status.json(Some(&b))["copy_lagging"], false);
        drop(b);

        // Record and copy put back to an older generation together.
        std::fs::write(dir.path().join(HALT_FILE), &old_file).unwrap();
        store.set_halt_record(&old_copy).await.unwrap();
        let c = doctor_anchor_check(&cfg, true).unwrap();
        assert_eq!(c.status, crate::doctor::Status::Fail, "{}", c.message);
        let (b, ev, ..) = started(&cfg, Some(&store)).await;
        let ev = ev.expect("a critical event");
        assert!(ev.reason_text.unwrap().contains("audit trail"));
        assert!(b.stats().failsafe);
    }

    /// The ledger running: an operator's change is reported once its copy
    /// is in the history database; when the copy cannot be written the
    /// change is in effect and says so; the copy of an automatic change is
    /// written by the shutdown's flush at the latest.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operator_change_is_reported_once_its_copy_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, store) = stored(dir.path()).await;
        let b = board(&cfg, Some("shield-a".into()));
        let l = ledger_with(&b, Some(store.clone()), HistoryBefore::default()).await;
        let startup = restore(&b, &l);
        let status = l.status_source(&b);
        let flush = start(&b, Vec::new(), Some("shield-a".into()), startup, l);
        assert!(b.copy_writer_attached());
        // A slow machine is not a lagging copy.
        b.set_copy_wait(Duration::from_secs(60));
        let engage = |e: Engage| {
            let b = b.clone();
            async move {
                tokio::task::spawn_blocking(move || b.engage(e).unwrap())
                    .await
                    .unwrap()
            }
        };
        let r = engage(manual("key:team-a", HaltScope::All)).await;
        assert_eq!(r.persistence, shield_block::halt::Persistence::Saved);
        let held = store.halt_anchor().await.unwrap().record.unwrap();
        assert_eq!(
            held.as_bytes(),
            &b.sealed_copy().unwrap().1[..],
            "the copy of this change is stored before it is reported"
        );
        // An automatic halt does not wait; the flush writes its copy.
        engage(Engage {
            origin: HaltOrigin::Auto,
            actor: shield_block::breaker::ACTOR.into(),
            ..manual("user:kim", HaltScope::Agents)
        })
        .await;
        assert!(flush.flush(Duration::from_secs(30)).await);
        assert!(b.copy_generation() >= b.sealed_copy().unwrap().0);
        assert_eq!(status()["copy_lagging"], false);

        // The history database cannot be written.
        store.close().await;
        let r = engage(manual("key:team-b", HaltScope::All)).await;
        assert_eq!(r.persistence, shield_block::halt::Persistence::CopyPending);
        assert!(b.get(&"key:team-b".parse().unwrap()).is_some(), "in effect");
        assert_eq!(status()["copy_lagging"], true);
        assert!(!flush.flush(Duration::from_secs(1)).await);
    }

    /// With a PostgreSQL history the record is kept in the history
    /// database only (no file): restored from there, written through the
    /// ledger, and a database that cannot be read engages the fail-safe
    /// halt. Run here against a SQLite store with the board set up as for
    /// PostgreSQL.
    #[tokio::test]
    async fn a_record_kept_in_the_history_database_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (_, store) = stored(dir.path()).await;
        let key = dir.path().join("raw.key");
        let db_board = || {
            Arc::new(
                HaltBoard::new()
                    .with_node(Some("shield-a".into()))
                    .with_database_store(key.clone(), true),
            )
        };
        let b = db_board();
        let l = ledger_with(&b, Some(store.clone()), HistoryBefore::default()).await;
        let events = restore(&b, &l);
        assert!(start_evidence(&events).contains("record=empty store=database"));
        let mut core = l.into_core(&b);
        b.engage(manual("key:team-a", HaltScope::All)).unwrap();
        core.push(None);
        core.step(&Arc::downgrade(&b)).await;
        assert!(!dir.path().join(HALT_FILE).exists(), "no file");
        assert!(store.halt_anchor().await.unwrap().record.is_some());
        assert_eq!(
            b.stats().persistence,
            shield_block::halt::Persistence::Saved
        );
        drop(b);

        let b = db_board();
        let l = ledger_with(&b, Some(store.clone()), HistoryBefore::default()).await;
        let events = restore(&b, &l);
        assert!(alarm(events.clone()).is_none(), "{events:?}");
        assert!(b.get(&"key:team-a".parse().unwrap()).is_some());
        drop(b);

        // The database cannot be read at the start: fail-safe.
        let b = db_board();
        let l = ledger_with(&b, None, HistoryBefore::default()).await;
        let ev = alarm(restore(&b, &l)).expect("an event");
        assert_eq!(
            (ev.kind, ev.severity),
            (EventKind::Halted, Severity::Critical)
        );
        assert!(b.stats().failsafe);

        // A record that does not verify is kept aside, then replaced.
        store.set_halt_record("garbage").await.unwrap();
        let b = db_board();
        let l = ledger_with(&b, Some(store.clone()), HistoryBefore::default()).await;
        let ev = alarm(restore(&b, &l)).expect("an event");
        assert_eq!(ev.severity, Severity::Critical);
        let mut core = l.into_core(&b);
        core.step(&Arc::downgrade(&b)).await;
        assert_ne!(
            store.halt_anchor().await.unwrap().record.as_deref(),
            Some("garbage")
        );
        assert_eq!(
            store.rejected_halt_record().await.unwrap().as_deref(),
            Some("garbage"),
            "kept aside"
        );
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
        assert_eq!(status.json(None)["audit"]["queued"], 1);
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
        assert_eq!(status.json(None)["audit"]["written_late"], 2);

        // Across a restart: what waits in the halt record is written by
        // the next start, once.
        outage(true).await;
        b.engage(manual("key:team-b", HaltScope::Agents)).unwrap();
        step(&mut core, &b, &seen).await;
        drop(b);
        let c = doctor_anchor_check(&cfg, true).unwrap();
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
