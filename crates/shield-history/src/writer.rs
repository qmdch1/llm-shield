//! The single writer task: events (hash chain + findings + outbox in one
//! transaction), digests, block mutations, raw blobs and retention, all in
//! submission order. Block mutations arrive on their own small queue and
//! are applied before queued events, so an event flood can neither drop nor
//! delay them.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use shield_core::{SecurityEvent, Severity};
use sqlx::{Executor, Row};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use uuid::Uuid;

use crate::chain::{
    anchor_key, sign_anchor, ChainHead, Checkpoint, AUX_CHAINS, BLOCK_HISTORY_CHAIN,
    META_CHECKPOINT, REQUEST_LOG_CHAIN, TABLE_CHAINS,
};
use crate::clock::{fmt_ts, to_ms};
use crate::health::Health;
use crate::integrity::Integrity;
use crate::model::{BlockOp, RequestLogEntry};
use crate::record::{
    build_row, chain_hash, request_id_str, EventRow, FindingRow, RowContext, EVENTS_CHAIN,
    GENESIS_HASH,
};
use crate::store::HistoryStore;
use crate::{HistoryError, Stats};

/// Commands for the writer task.
pub(crate) enum WriteCmd {
    Event(Box<SecurityEvent>),
    Digest(Box<DigestRecord>),
    Raw {
        request_id: Uuid,
        body: Vec<u8>,
    },
    Retention,
    /// Early retention (`history.max_db_mb`): remove about `fraction` of
    /// the oldest events / request-log rows, never the newest ones (see
    /// [`TRIM_KEEP_EVENTS`]). The reply says what was removed (`None`: the
    /// run failed); the maintenance task sends the next trim only after it.
    Trim {
        fraction: f64,
        reply: oneshot::Sender<Option<TrimOutcome>>,
    },
    /// Signs a checkpoint of `heads` (verified by the integrity task) and
    /// stores it (logs, `meta`, file, and a `system.checkpoint` event for
    /// the notify outbox). The reply carries the checkpoint, or `None` when
    /// nothing changed since the last one and `force` is false, or when
    /// verification currently fails.
    Checkpoint {
        heads: Vec<ChainHead>,
        force: bool,
        reply: Option<oneshot::Sender<Option<Checkpoint>>>,
    },
    /// Records a `system.degraded` event.
    Degraded {
        component: String,
        reason: String,
        severity: Severity,
    },
    /// Notify targets are loaded: attach deliveries to system events that
    /// were written before.
    TargetsReady,
    Flush(oneshot::Sender<()>),
    /// Debug builds only: panics the writer (supervision tests).
    #[cfg(debug_assertions)]
    PanicForTest,
    Shutdown {
        /// Verified heads for the final checkpoint (`None`: none written).
        final_heads: Option<Vec<ChainHead>>,
        done: oneshot::Sender<()>,
    },
}

/// A digest notification (dedup window summary) for one target.
#[derive(Debug, Clone)]
pub struct DigestRecord {
    pub target_id: String,
    pub severity: Severity,
    /// Dedup key, e.g. `key:team-a|prompt_injection`.
    pub dedup_key: String,
    pub suppressed: u64,
    pub window_start: shield_core::datetime::UtcDateTime,
    pub window_end: shield_core::datetime::UtcDateTime,
    pub sample_event_ids: Vec<String>,
}

/// What a retention run removed.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TrimOutcome {
    pub events_removed: u64,
    /// Request-log and raw-body rows removed.
    pub other_removed: u64,
    /// The early-retention floor (newest events, minimum age) kept the cut
    /// short of the requested fraction.
    pub at_floor: bool,
    /// SQLite bytes in use before / after an early-retention run (0 when
    /// unknown).
    pub used_before: u64,
    pub used_after: u64,
}

impl TrimOutcome {
    pub fn removed(&self) -> u64 {
        self.events_removed.saturating_add(self.other_removed)
    }
}

/// Early retention never removes the newest `max(TRIM_KEEP_EVENTS, 10 %)`
/// events, so `history.max_db_mb` cannot erase the recent audit trail;
/// the database then stays above the cap and the free-disk watermark is
/// what protects the volume.
pub(crate) const TRIM_KEEP_EVENTS: i64 = 1000;

/// Nor any event or request-log row younger than this.
pub(crate) const TRIM_MIN_AGE_MS: i64 = 3_600_000;

/// Retention settings (already clamped to sane values).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Retention {
    pub events_days: u32,
    pub request_log_days: u32,
    /// Keep at most this many events (in-memory fallback store).
    pub max_events: Option<i64>,
}

/// Shared pieces every (re)started writer needs.
#[derive(Clone)]
pub(crate) struct WriterDeps {
    pub store: HistoryStore,
    pub cx: RowContext,
    pub stats: Arc<Stats>,
    pub health: Arc<Health>,
    pub integrity: Arc<Integrity>,
    pub retention: Retention,
    pub raw_enabled: bool,
    pub sqlite: bool,
}

pub(crate) struct Writer {
    d: WriterDeps,
    last_seq: i64,
    last_hash: String,
    /// Heads right after the last checkpoint event (skip unchanged ones).
    last_checkpoint_heads: Option<Vec<ChainHead>>,
    /// Consecutive failed writes caused by the database (not by a row).
    fail_streak: u32,
    /// While set and in the future, events are dropped without trying the
    /// database (one probe after it passes).
    skip_until: Option<tokio::time::Instant>,
    targets_ready: bool,
    /// System events written before notify targets were loaded.
    early_alerts: Vec<(String, String, Severity)>,
    /// Events written since the in-memory store was last pruned.
    since_prune: u64,
}

/// Event type emitted when a component degrades (audit chain, database,
/// disk, notify target, ...).
pub const DEGRADED_EVENT: &str = "system.degraded";

/// Event type of checkpoint events.
pub const CHECKPOINT_EVENT: &str = "system.checkpoint";

/// Health component of database write failures.
pub(crate) const DB_COMPONENT: &str = "history_db";

const WRITE_RETRIES: u32 = 3;

/// Most events written in one transaction.
const MAX_EVENT_BATCH: usize = 256;

/// Most system events remembered for [`WriteCmd::TargetsReady`].
const MAX_EARLY_ALERTS: usize = 32;

/// An event turned into rows, waiting to be written.
struct PendingEvent {
    row: EventRow,
    findings: Vec<FindingRow>,
    targets: Vec<String>,
    request_id: Option<Uuid>,
    block_target: Option<String>,
}

/// Events still written while free disk space is below the watermark:
/// high / critical severity, system and block events, digests.
fn critical(ev: &SecurityEvent) -> bool {
    let kind = ev.kind.as_str();
    ev.severity >= Severity::High
        || kind.starts_with("system.")
        || kind.starts_with("principal.")
        || kind == "digest"
}

fn days_ms(days: u32) -> i64 {
    i64::from(days).saturating_mul(86_400_000)
}

impl Writer {
    /// `startup` is true for the first writer of the process: only then the
    /// checkpoint baseline is checked (a restarted writer would otherwise
    /// see this process' own rows as an unanchored tail).
    pub async fn new(d: WriterDeps, startup: bool) -> Result<Self, HistoryError> {
        let (last_seq, last_hash) = d.store.chain_head().await?;
        d.store.seal_legacy().await?;
        d.store.seal_request_log_legacy().await?;
        d.store.init_aux_heads().await?;
        d.store.set_live_events_head((last_seq, last_hash.clone()));
        let w = Self {
            d,
            last_seq,
            last_hash,
            last_checkpoint_heads: None,
            fail_streak: 0,
            skip_until: None,
            targets_ready: false,
            early_alerts: Vec::new(),
            since_prune: 0,
        };
        if startup {
            if let Err(e) = w.d.store.check_baseline().await {
                tracing::error!(error = %e, "cannot check the checkpoint baseline");
            }
            w.adopt_stored_checkpoint().await;
        }
        Ok(w)
    }

    /// Upgrade path: a DB with a validly signed stored checkpoint but no
    /// checkpoint file gets the file written from it. Copying an existing
    /// signed checkpoint anchors nothing new, so no walk is needed first.
    async fn adopt_stored_checkpoint(&self) {
        if !self.d.store.checkpoint_file_enabled()
            || !matches!(
                self.d.store.read_checkpoint_file(),
                crate::chain::CheckpointFile::Missing
            )
        {
            return;
        }
        let Ok(Some(cp)) = self.d.store.latest_checkpoint().await else {
            return;
        };
        let Ok(key) = self.d.store.chain_key() else {
            return;
        };
        if !cp.verify_mac(key) {
            return;
        }
        if let Err(e) = self.d.store.write_checkpoint_file(&cp) {
            tracing::error!(error = %e, "cannot write the checkpoint file");
        }
    }

    fn degraded_row(
        &self,
        component: &str,
        reason: &str,
        severity: Severity,
    ) -> (EventRow, Vec<FindingRow>) {
        let (mut row, _) = self.digest_row(&DigestRecord {
            target_id: String::new(),
            severity,
            dedup_key: String::new(),
            suppressed: 0,
            window_start: self.d.store.now(),
            window_end: self.d.store.now(),
            sample_event_ids: Vec::new(),
        });
        row.kind = DEGRADED_EVENT.into();
        row.action = "alert".into();
        row.stage = "system".into();
        row.severity = severity.as_str().into();
        row.summary = Some(if component == crate::integrity::AUDIT_COMPONENT {
            format!("감사 체인 무결성 실패: {reason}")
        } else {
            format!("기능 저하 ({component}): {reason}")
        });
        let mut payload = crate::record::payload(&row, &[], self.d.store.now(), &self.d.cx);
        if let Value::Object(m) = &mut payload {
            m.remove("request");
        }
        payload["degraded"] = serde_json::json!({ "component": component, "reason": reason });
        row.payload = payload.to_string();
        (row, Vec::new())
    }

    /// Main loop. Block ops are always applied before queued events.
    pub async fn run(
        mut self,
        rx: Arc<AsyncMutex<mpsc::Receiver<WriteCmd>>>,
        block_rx: Arc<AsyncMutex<mpsc::Receiver<BlockOp>>>,
    ) -> Result<(), String> {
        let mut rx = rx.lock().await;
        let mut block_rx = block_rx.lock().await;
        let mut block_open = true;
        // A command taken from the queue but not handled yet (keeps order).
        let mut stash: Option<WriteCmd> = None;
        loop {
            if block_open {
                block_open = self.drain_blocks(&mut block_rx).await;
            }
            let cmd = match stash.take() {
                Some(c) => c,
                None => {
                    let next = tokio::select! {
                        biased;
                        op = block_rx.recv(), if block_open => Err(op),
                        c = rx.recv() => Ok(c),
                    };
                    match next {
                        Err(Some(op)) => {
                            self.apply_block_logged(op).await;
                            continue;
                        }
                        Err(None) => {
                            block_open = false;
                            continue;
                        }
                        Ok(Some(c)) => {
                            self.d.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
                            c
                        }
                        Ok(None) => break,
                    }
                }
            };
            match cmd {
                WriteCmd::Shutdown { final_heads, done } => {
                    // Drain whatever is already queued, then stop.
                    rx.close();
                    if block_open {
                        self.drain_blocks(&mut block_rx).await;
                    }
                    while let Ok(cmd) = rx.try_recv() {
                        self.d.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
                        self.handle(cmd, &mut block_rx).await;
                    }
                    if block_open {
                        self.drain_blocks(&mut block_rx).await;
                    }
                    // Final checkpoint of the verified heads (logs + meta +
                    // file only: notify is already stopped), so truncation
                    // while stopped is detectable.
                    if let Some(heads) = final_heads {
                        if let Err(e) = self.checkpoint(heads, false, false).await {
                            tracing::error!(error = %e, "final audit checkpoint failed");
                        }
                    }
                    let _ = done.send(());
                    tracing::info!("history writer stopped");
                    return Ok(());
                }
                WriteCmd::Event(ev) => {
                    // A block op queued before this event is applied first
                    // (the event links to its block_history row).
                    if block_open && !block_rx.is_empty() {
                        stash = Some(WriteCmd::Event(ev));
                        continue;
                    }
                    // Events already queued behind this one are written in
                    // the same transaction (one commit instead of one per
                    // event); collection stops at the first other command.
                    let mut batch = vec![ev];
                    while batch.len() < MAX_EVENT_BATCH {
                        match rx.try_recv() {
                            Ok(c) => {
                                self.d.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
                                match c {
                                    WriteCmd::Event(e) if block_open && !block_rx.is_empty() => {
                                        stash = Some(WriteCmd::Event(e));
                                        break;
                                    }
                                    WriteCmd::Event(e) => batch.push(e),
                                    other => {
                                        stash = Some(other);
                                        break;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    self.write_events(&batch).await;
                }
                other => self.handle(other, &mut block_rx).await,
            }
            metrics::gauge!("shield_history_queue_depth")
                .set(self.d.stats.queue_depth.load(Ordering::Relaxed) as f64);
        }
        Ok(())
    }

    /// Applies every queued block op. Returns false once the channel closed.
    async fn drain_blocks(&mut self, block_rx: &mut mpsc::Receiver<BlockOp>) -> bool {
        loop {
            match block_rx.try_recv() {
                Ok(op) => self.apply_block_logged(op).await,
                Err(mpsc::error::TryRecvError::Empty) => return true,
                Err(mpsc::error::TryRecvError::Disconnected) => return false,
            }
        }
    }

    async fn apply_block_logged(&mut self, op: BlockOp) {
        self.d
            .stats
            .block_queue_depth
            .fetch_sub(1, Ordering::Relaxed);
        for attempt in 1..=WRITE_RETRIES {
            match self.apply_block(&op).await {
                Ok(()) => return,
                Err(e) => {
                    tracing::error!(error = %e, ?op, attempt, "failed to persist block change");
                    metrics::counter!("shield_history_write_errors_total").increment(1);
                    if attempt < WRITE_RETRIES {
                        tokio::time::sleep(Duration::from_millis(100 * attempt as u64)).await;
                    }
                }
            }
        }
        self.d.stats.block_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// False while the database is considered unavailable (back-off after
    /// failures); the first call after the back-off is the probe.
    fn db_available(&self) -> bool {
        self.skip_until
            .is_none_or(|t| tokio::time::Instant::now() >= t)
    }

    fn db_failed(&mut self, e: &HistoryError) {
        if crate::db::is_row_error(e) {
            return;
        }
        self.fail_streak = self.fail_streak.saturating_add(1);
        let secs = 1u64 << self.fail_streak.min(6);
        self.skip_until = Some(tokio::time::Instant::now() + Duration::from_secs(secs.min(60)));
        let reason = format!("history database writes fail: {e}");
        if self.d.health.set_degraded(DB_COMPONENT, &reason) {
            tracing::error!(
                error = %e,
                "HISTORY DATABASE UNAVAILABLE: security events are being dropped (counted in \
                 write_failures) until writes succeed again; check disk space, permissions and \
                 locks on the database"
            );
        }
    }

    fn db_ok(&mut self) {
        if self.fail_streak > 0 || self.skip_until.is_some() {
            self.fail_streak = 0;
            self.skip_until = None;
            if self.d.health.clear(DB_COMPONENT) {
                tracing::info!("history database writes succeed again");
            }
        }
    }

    /// Writes queued events, several per transaction. If a batched
    /// transaction fails, nothing of it is kept and every event is retried
    /// on its own (so one bad row cannot drop the others).
    async fn write_events(&mut self, batch: &[Box<SecurityEvent>]) {
        let disk_low = self.d.health.disk_low();
        let mut rows: Vec<PendingEvent> = Vec::with_capacity(batch.len());
        for ev in batch {
            if disk_low && !critical(ev) {
                self.d
                    .stats
                    .low_disk_dropped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let (row, findings) = build_row(ev, &self.d.cx);
            rows.push(PendingEvent {
                targets: self.d.store.matching_targets(&row.kind, ev.severity),
                request_id: ev.request_id,
                block_target: ev.block.as_ref().map(|b| b.target.to_string()),
                row,
                findings,
            });
        }
        if rows.is_empty() {
            return;
        }
        if !self.db_available() {
            self.d
                .stats
                .write_failures
                .fetch_add(rows.len() as u64, Ordering::Relaxed);
            return;
        }
        if rows.len() > 1 {
            match self.write_event_batch(&mut rows).await {
                Ok(()) => {
                    self.db_ok();
                    metrics::counter!("shield_history_events_written_total")
                        .increment(rows.len() as u64);
                    if rows.iter().any(|p| !p.targets.is_empty()) {
                        self.d.store.wake();
                    }
                    self.after_write(rows.len() as u64).await;
                    return;
                }
                Err(e) => {
                    tracing::warn!(
                        n = rows.len(),
                        error = %e,
                        "batched history write failed; writing events one by one"
                    );
                }
            }
        }
        let n = rows.len() as u64;
        for p in rows {
            self.write_with_retry(p.row, p.findings, p.targets, p.request_id, p.block_target)
                .await;
        }
        self.after_write(n).await;
    }

    /// In-memory fallback store: keep it bounded.
    async fn after_write(&mut self, n: u64) {
        let Some(max) = self.d.retention.max_events else {
            return;
        };
        self.since_prune += n;
        if self.since_prune < (max as u64 / 10).max(100) {
            return;
        }
        self.since_prune = 0;
        if let Err(e) = self.retention(None).await {
            tracing::warn!(error = %e, "pruning the in-memory history failed");
        }
    }

    async fn write_event_batch(&mut self, rows: &mut [PendingEvent]) -> Result<(), HistoryError> {
        let mut tx = self.d.store.pool().begin().await?;
        let mut seq = self.last_seq;
        let mut head = self.last_hash.clone();
        for p in rows.iter_mut() {
            p.row.seq = seq + 1;
            head = self
                .insert_event(
                    &mut tx,
                    &mut p.row,
                    &p.findings,
                    &p.targets,
                    p.request_id,
                    p.block_target.as_deref(),
                    &head,
                )
                .await?;
            seq = p.row.seq;
        }
        tx.commit().await?;
        self.last_seq = seq;
        self.last_hash = head;
        self.d
            .store
            .set_live_events_head((self.last_seq, self.last_hash.clone()));
        for p in rows.iter() {
            self.remember_early(&p.row);
        }
        Ok(())
    }

    async fn handle(&mut self, cmd: WriteCmd, block_rx: &mut mpsc::Receiver<BlockOp>) {
        match cmd {
            WriteCmd::Event(ev) => self.write_events(&[ev]).await,
            WriteCmd::Digest(d) => {
                let (row, findings) = self.digest_row(&d);
                let targets = vec![d.target_id.clone()];
                self.write_with_retry(row, findings, targets, None, None)
                    .await;
            }
            WriteCmd::Raw { request_id, body } => {
                if self.d.health.disk_low() {
                    self.d
                        .stats
                        .low_disk_dropped
                        .fetch_add(1, Ordering::Relaxed);
                } else if let Err(e) = self.store_raw(request_id, &body).await {
                    tracing::error!(error = %e, "failed to store raw request");
                }
            }
            WriteCmd::Retention => {
                if let Err(e) = self.retention(None).await {
                    tracing::error!(error = %e, "retention run failed");
                }
            }
            WriteCmd::Trim { fraction, reply } => {
                let pool = self.d.store.pool().clone();
                let used_before = crate::db::sqlite_used_bytes(&pool).await.unwrap_or(0);
                let outcome = match self.retention(Some(fraction)).await {
                    Ok(mut o) => {
                        o.used_before = used_before;
                        o.used_after = crate::db::sqlite_used_bytes(&pool).await.unwrap_or(0);
                        tracing::warn!(
                            fraction,
                            events_removed = o.events_removed,
                            other_removed = o.other_removed,
                            at_floor = o.at_floor,
                            "history.max_db_mb exceeded: removed the oldest history rows early"
                        );
                        Some(o)
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "early retention (max_db_mb) failed");
                        None
                    }
                };
                let _ = reply.send(outcome);
            }
            WriteCmd::Checkpoint {
                heads,
                force,
                reply,
            } => {
                let cp = match self.checkpoint(heads, force, true).await {
                    Ok(cp) => cp,
                    Err(e) => {
                        tracing::error!(error = %e, "audit checkpoint failed");
                        None
                    }
                };
                if let Some(r) = reply {
                    let _ = r.send(cp);
                }
            }
            WriteCmd::Degraded {
                component,
                reason,
                severity,
            } => {
                let (row, findings) = self.degraded_row(&component, &reason, severity);
                let targets = self.d.store.matching_targets(DEGRADED_EVENT, severity);
                self.write_with_retry(row, findings, targets, None, None)
                    .await;
            }
            WriteCmd::TargetsReady => {
                self.targets_ready = true;
                if let Err(e) = self.attach_early_alerts().await {
                    tracing::warn!(error = %e, "cannot queue early system alerts for notify targets");
                }
            }
            WriteCmd::Flush(done) => {
                self.drain_blocks(block_rx).await;
                let _ = done.send(());
            }
            #[cfg(debug_assertions)]
            WriteCmd::PanicForTest => panic!("history writer panic requested by a test"),
            WriteCmd::Shutdown { done, .. } => {
                let _ = done.send(());
            }
        }
    }

    fn remember_early(&mut self, row: &EventRow) {
        if self.targets_ready
            || !row.kind.starts_with("system.")
            || row.kind == CHECKPOINT_EVENT
            || self.early_alerts.len() >= MAX_EARLY_ALERTS
        {
            return;
        }
        let sev = row.severity.parse::<Severity>().unwrap_or_default();
        self.early_alerts
            .push((row.id.clone(), row.kind.clone(), sev));
    }

    /// Creates deliveries for system events written before the notify
    /// targets were loaded (e.g. a degraded start-up).
    async fn attach_early_alerts(&mut self) -> Result<(), HistoryError> {
        let early = std::mem::take(&mut self.early_alerts);
        if early.is_empty() {
            return Ok(());
        }
        let now = to_ms(self.d.store.now());
        let mut added = 0;
        for (event_id, kind, sev) in early {
            for t in self.d.store.matching_targets(&kind, sev) {
                let exists =
                    sqlx::query("SELECT id FROM deliveries WHERE event_id = $1 AND target_id = $2")
                        .bind(event_id.clone())
                        .bind(t.clone())
                        .fetch_optional(self.d.store.pool())
                        .await?
                        .is_some();
                if exists {
                    continue;
                }
                sqlx::query(
                    "INSERT INTO deliveries (id, event_id, target_id, status, attempts, next_attempt_at, \
                     last_http_status, last_error, delivered_at, created_at) \
                     VALUES ($1, $2, $3, 'pending', 0, $4, NULL, NULL, NULL, $4)",
                )
                .bind(Uuid::now_v7().to_string())
                .bind(event_id.clone())
                .bind(t)
                .bind(now)
                .execute(self.d.store.pool())
                .await?;
                added += 1;
            }
        }
        if added > 0 {
            self.d.store.wake();
        }
        Ok(())
    }

    fn digest_row(&self, d: &DigestRecord) -> (EventRow, Vec<FindingRow>) {
        let now = self.d.store.now();
        let id = crate::record::event_id_str(&Uuid::now_v7());
        let summary = format!(
            "중복 알림 요약: {}건 묶음 ({}, {} ~ {})",
            d.suppressed,
            d.dedup_key,
            fmt_ts(d.window_start),
            fmt_ts(d.window_end)
        );
        let mut row = EventRow {
            id: id.clone(),
            seq: 0,
            ts: fmt_ts(now),
            ts_ms: to_ms(now),
            kind: "digest".into(),
            severity: d.severity.as_str().into(),
            action: "alert".into(),
            stage: "transport".into(),
            method: None,
            request_id: None,
            peer_ip: None,
            forwarded_chain: "[]".into(),
            client_ip: None,
            user_id: None,
            key_id: None,
            user_agent: None,
            tls_fingerprint: None,
            model: None,
            path: None,
            score: None,
            rule_id: None,
            category: None,
            reason_text: None,
            summary: Some(crate::record::db_text(&summary)),
            block_target: None,
            block_level: None,
            block_until: None,
            strike_count: None,
            shadow: 0,
            body_size: None,
            prompt_tokens: None,
            raw_ref: None,
            payload: String::new(),
        };
        let mut payload = crate::record::payload(&row, &[], now, &self.d.cx);
        payload["digest"] = serde_json::json!({
            "dedup_key": d.dedup_key,
            "target_id": d.target_id,
            "suppressed": d.suppressed,
            "window_start": fmt_ts(d.window_start),
            "window_end": fmt_ts(d.window_end),
            "sample_event_ids": d.sample_event_ids,
        });
        if let Value::Object(m) = &mut payload {
            m.remove("request");
        }
        row.payload = payload.to_string();
        (row, Vec::new())
    }

    async fn write_with_retry(
        &mut self,
        mut row: EventRow,
        findings: Vec<FindingRow>,
        targets: Vec<String>,
        request_id: Option<Uuid>,
        block_target: Option<String>,
    ) {
        if !self.db_available() {
            self.d.stats.write_failures.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut last_err = None;
        for attempt in 1..=WRITE_RETRIES {
            match self
                .write_event(
                    &mut row,
                    &findings,
                    &targets,
                    request_id,
                    block_target.as_deref(),
                )
                .await
            {
                Ok(()) => {
                    self.db_ok();
                    metrics::counter!("shield_history_events_written_total").increment(1);
                    if !targets.is_empty() {
                        self.d.store.wake();
                    }
                    self.remember_early(&row);
                    return;
                }
                Err(e) => {
                    tracing::error!(event_id = %row.id, attempt, error = %e, "history write failed");
                    metrics::counter!("shield_history_write_errors_total").increment(1);
                    if attempt < WRITE_RETRIES {
                        tokio::time::sleep(Duration::from_millis(100 * attempt as u64)).await;
                    }
                    last_err = Some(e);
                }
            }
        }
        self.d.stats.write_failures.fetch_add(1, Ordering::Relaxed);
        tracing::error!(event_id = %row.id, "event dropped after repeated write failures");
        if let Some(e) = last_err {
            self.db_failed(&e);
        }
    }

    async fn write_event(
        &mut self,
        row: &mut EventRow,
        findings: &[FindingRow],
        targets: &[String],
        request_id: Option<Uuid>,
        block_target: Option<&str>,
    ) -> Result<(), HistoryError> {
        let mut tx = self.d.store.pool().begin().await?;
        row.seq = self.last_seq + 1;
        let prev = self.last_hash.clone();
        let hash = self
            .insert_event(
                &mut tx,
                row,
                findings,
                targets,
                request_id,
                block_target,
                &prev,
            )
            .await?;
        tx.commit().await?;
        self.last_seq = row.seq;
        self.last_hash = hash;
        self.d
            .store
            .set_live_events_head((self.last_seq, self.last_hash.clone()));
        Ok(())
    }

    /// Inserts one event (row, findings, deliveries, block links) chained
    /// after `prev` with sequence `row.seq`; returns its hash. Does not
    /// commit and does not touch the writer's chain head.
    #[allow(clippy::too_many_arguments)]
    async fn insert_event(
        &self,
        tx: &mut sqlx::Transaction<'static, sqlx::Any>,
        row: &mut EventRow,
        findings: &[FindingRow],
        targets: &[String],
        request_id: Option<Uuid>,
        block_target: Option<&str>,
        prev: &str,
    ) -> Result<String, HistoryError> {
        if self.d.raw_enabled {
            if let Some(rid) = request_id {
                let raw_id = raw_ref_for(&rid);
                let exists = sqlx::query("SELECT id FROM raw_requests WHERE id = $1")
                    .bind(raw_id.clone())
                    .fetch_optional(&mut **tx)
                    .await?
                    .is_some();
                row.raw_ref = exists.then_some(raw_id);
            }
        }

        let hash = chain_hash(self.d.store.chain_key()?, prev, row, findings);

        sqlx::query(
            "INSERT INTO events (id, seq, ts, ts_ms, type, severity, action, stage, method, request_id, \
             peer_ip, forwarded_chain, client_ip, user_id, key_id, user_agent, tls_fingerprint, model, path, \
             score, rule_id, category, reason_text, summary, block_target, block_level, block_until, \
             strike_count, shadow, body_size, prompt_tokens, raw_ref, payload, prev_hash, hash) VALUES \
             ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, \
             $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35)",
        )
        .bind(row.id.clone())
        .bind(row.seq)
        .bind(row.ts.clone())
        .bind(row.ts_ms)
        .bind(row.kind.clone())
        .bind(row.severity.clone())
        .bind(row.action.clone())
        .bind(row.stage.clone())
        .bind(row.method.clone())
        .bind(row.request_id.clone())
        .bind(row.peer_ip.clone())
        .bind(row.forwarded_chain.clone())
        .bind(row.client_ip.clone())
        .bind(row.user_id.clone())
        .bind(row.key_id.clone())
        .bind(row.user_agent.clone())
        .bind(row.tls_fingerprint.clone())
        .bind(row.model.clone())
        .bind(row.path.clone())
        .bind(row.score)
        .bind(row.rule_id.clone())
        .bind(row.category.clone())
        .bind(row.reason_text.clone())
        .bind(row.summary.clone())
        .bind(row.block_target.clone())
        .bind(row.block_level)
        .bind(row.block_until.clone())
        .bind(row.strike_count)
        .bind(row.shadow)
        .bind(row.body_size)
        .bind(row.prompt_tokens)
        .bind(row.raw_ref.clone())
        .bind(row.payload.clone())
        .bind(prev.to_string())
        .bind(hash.clone())
        .execute(&mut **tx)
        .await?;

        for f in findings {
            sqlx::query(
                "INSERT INTO findings (event_id, idx, detector, rule_id, category, method, score, stage, evidence) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(row.id.clone())
            .bind(f.idx)
            .bind(f.detector.clone())
            .bind(f.rule_id.clone())
            .bind(f.category.clone())
            .bind(f.method.clone())
            .bind(f.score)
            .bind(f.stage.clone())
            .bind(f.evidence.clone())
            .execute(&mut **tx)
            .await?;
        }

        let now = to_ms(self.d.store.now());
        for t in targets {
            sqlx::query(
                "INSERT INTO deliveries (id, event_id, target_id, status, attempts, next_attempt_at, \
                 last_http_status, last_error, delivered_at, created_at) \
                 VALUES ($1, $2, $3, 'pending', 0, $4, NULL, NULL, NULL, $4)",
            )
            .bind(Uuid::now_v7().to_string())
            .bind(row.id.clone())
            .bind(t.clone())
            .bind(now)
            .execute(&mut **tx)
            .await?;
        }

        // Link the block rows written for this request to the cause event.
        if let (Some(rid), Some(target)) = (request_id, block_target) {
            let rid = request_id_str(&rid);
            sqlx::query(
                "UPDATE block_history SET event_id = $1 WHERE target = $2 AND request_id = $3 AND event_id IS NULL",
            )
            .bind(row.id.clone())
            .bind(target.to_string())
            .bind(rid)
            .execute(&mut **tx)
            .await?;
            sqlx::query("UPDATE active_blocks SET last_event_id = $1 WHERE target = $2 AND last_event_id IS NULL")
                .bind(row.id.clone())
                .bind(target.to_string())
                .execute(&mut **tx)
                .await?;
        }

        Ok(hash)
    }

    fn current_heads(
        &self,
        aux: &std::collections::HashMap<String, (i64, String)>,
    ) -> Vec<ChainHead> {
        let mut heads = vec![ChainHead {
            chain: EVENTS_CHAIN.into(),
            seq: self.last_seq,
            head: self.last_hash.clone(),
        }];
        for c in TABLE_CHAINS {
            let (seq, head) = aux.get(c).cloned().unwrap_or((0, GENESIS_HASH.to_string()));
            heads.push(ChainHead {
                chain: c.into(),
                seq,
                head,
            });
        }
        heads
    }

    /// Stores a meta value durably: on SQLite the commit runs with
    /// `synchronous = FULL`, which fsyncs the WAL and with it every
    /// transaction committed before (they are only flushed lazily with
    /// `synchronous = NORMAL`), then the WAL is copied into the database
    /// file when nothing keeps it busy. Called before the checkpoint file
    /// is written, so the file is never ahead of what survives a power loss.
    async fn set_meta_durable(&self, key: &str, value: &str) -> Result<(), HistoryError> {
        let pool = self.d.store.pool();
        if !self.d.sqlite {
            HistoryStore::set_meta(pool, key, value).await?;
            return Ok(());
        }
        let mut conn = pool.acquire().await?;
        conn.execute("PRAGMA synchronous = FULL").await?;
        let res = HistoryStore::set_meta(&mut *conn, key, value).await;
        if conn.execute("PRAGMA synchronous = NORMAL").await.is_err() {
            // Do not hand a FULL connection back to the pool.
            let _ = conn.detach();
        } else {
            drop(conn);
        }
        res?;
        let _ = crate::db::wal_checkpoint(pool, "PASSIVE").await;
        Ok(())
    }

    /// Signs `heads` (verified by the integrity task), stores the
    /// checkpoint durably in `meta`, then in the checkpoint file, logs it
    /// (`target: shield::audit`) and, with `emit_event`, writes a
    /// `system.checkpoint` event for the notify outbox.
    async fn checkpoint(
        &mut self,
        heads: Vec<ChainHead>,
        force: bool,
        emit_event: bool,
    ) -> Result<Option<Checkpoint>, HistoryError> {
        // Never anchor a chain that fails verification (a restart would
        // otherwise launder the truncation).
        if !self.d.integrity.checkpoint_allowed() {
            return Ok(None);
        }
        if !force && self.last_checkpoint_heads.as_ref() == Some(&heads) {
            return Ok(None);
        }
        let now = self.d.store.now();
        let cp = Checkpoint::sign(
            self.d.store.chain_key()?,
            &self.d.cx.node,
            &fmt_ts(now),
            heads,
        );
        let json = serde_json::to_string(&cp)
            .map_err(|e| HistoryError::Internal(format!("checkpoint encode: {e}")))?;
        self.set_meta_durable(META_CHECKPOINT, &json).await?;
        // After the durable DB write, so the file is never ahead of the database.
        if let Err(e) = self.d.store.write_checkpoint_file(&cp) {
            tracing::error!(error = %e, "cannot write the checkpoint file; truncation across a restart will not be detected");
        }
        tracing::info!(target: "shield::audit", checkpoint = %json, "audit chain checkpoint");
        if !emit_event {
            return Ok(Some(cp));
        }

        let (row, findings) = self.checkpoint_row(&cp);
        // Only targets that opted in to `system.checkpoint` get it.
        let targets = self
            .d
            .store
            .matching_targets(CHECKPOINT_EVENT, Severity::Critical);
        self.write_with_retry(row, findings, targets, None, None)
            .await;
        let after = {
            let aux = self.d.store.inner.aux_heads.lock().await;
            self.current_heads(&aux)
        };
        self.last_checkpoint_heads = Some(after);
        metrics::counter!("shield_history_checkpoints_total").increment(1);
        Ok(Some(cp))
    }

    fn checkpoint_row(&self, cp: &Checkpoint) -> (EventRow, Vec<FindingRow>) {
        let (mut row, _) = self.digest_row(&DigestRecord {
            target_id: String::new(),
            severity: Severity::Info,
            dedup_key: String::new(),
            suppressed: 0,
            window_start: self.d.store.now(),
            window_end: self.d.store.now(),
            sample_event_ids: Vec::new(),
        });
        let ev_seq = cp.head(EVENTS_CHAIN).map(|h| h.seq).unwrap_or_default();
        row.kind = CHECKPOINT_EVENT.into();
        row.action = "log".into();
        row.stage = "system".into();
        row.summary = Some(format!("감사 체인 체크포인트 (events seq {ev_seq})"));
        let mut payload = crate::record::payload(&row, &[], self.d.store.now(), &self.d.cx);
        if let Value::Object(m) = &mut payload {
            m.remove("request");
        }
        payload["checkpoint"] = serde_json::to_value(cp).unwrap_or(Value::Null);
        row.payload = payload.to_string();
        (row, Vec::new())
    }

    async fn apply_block(&self, op: &BlockOp) -> Result<(), HistoryError> {
        let mut aux = self.d.store.inner.aux_heads.lock().await;
        let mut head = aux
            .get(BLOCK_HISTORY_CHAIN)
            .cloned()
            .unwrap_or((0, GENESIS_HASH.to_string()));
        let mut tx = self.d.store.pool().begin().await?;
        // A new block for the same target starts a fresh link to its cause event.
        if let BlockOp::Apply { target, .. } = op {
            sqlx::query("UPDATE active_blocks SET last_event_id = NULL WHERE target = $1")
                .bind(target.clone())
                .execute(&mut *tx)
                .await?;
        }
        HistoryStore::apply_block_op(&mut tx, self.d.store.chain_key()?, &mut head, op).await?;
        tx.commit().await?;
        aux.insert(BLOCK_HISTORY_CHAIN.to_string(), head);
        Ok(())
    }

    async fn store_raw(&self, request_id: Uuid, body: &[u8]) -> Result<(), HistoryError> {
        let Some(cipher) = &self.d.store.inner.cipher else {
            return Err(HistoryError::Config(
                "store_raw requires an encryption key".into(),
            ));
        };
        let rid = request_id_str(&request_id);
        let (nonce, ct) = cipher.encrypt(body, rid.as_bytes())?;
        sqlx::query(
            "INSERT INTO raw_requests (id, request_id, ts, nonce, ciphertext) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(raw_ref_for(&request_id))
        .bind(rid)
        .bind(to_ms(self.d.store.now()))
        .bind(nonce)
        .bind(ct)
        .execute(self.d.store.pool())
        .await?;
        Ok(())
    }

    /// Deletes data past retention. Events are removed as a contiguous
    /// prefix of the chain, and the last removed hash becomes the signed
    /// anchor. `trim` (from `history.max_db_mb`) additionally removes about
    /// that fraction of the oldest events and request-log / raw rows, but
    /// never the newest `max(TRIM_KEEP_EVENTS, 10 %)` events nor rows
    /// younger than `TRIM_MIN_AGE_MS`; the in-memory fallback store is
    /// capped at `max_events`. All arithmetic saturates, so absurd
    /// retention values cannot panic.
    async fn retention(&mut self, trim: Option<f64>) -> Result<TrimOutcome, HistoryError> {
        let now_ms = to_ms(self.d.store.now());
        let ev_cut = now_ms.saturating_sub(days_ms(self.d.retention.events_days));
        let mut log_cut = now_ms.saturating_sub(days_ms(self.d.retention.request_log_days));
        let trim = trim.map(|f| f.clamp(0.0, 0.9));
        let young_cut = now_ms.saturating_sub(TRIM_MIN_AGE_MS);
        let mut outcome = TrimOutcome::default();
        // Lock order everywhere: aux head lock first, then the transaction.
        // Holding it keeps admin-log inserts out while the chains are cut.
        let aux = self.d.store.inner.aux_heads.lock().await;
        let mut tx = self.d.store.pool().begin().await?;

        let keep_from: Option<i64> =
            sqlx::query("SELECT MIN(seq) AS s FROM events WHERE ts_ms >= $1")
                .bind(ev_cut)
                .fetch_one(&mut *tx)
                .await?
                .try_get::<Option<i64>, _>("s")?;
        let mut delete_below = keep_from.unwrap_or(self.last_seq.saturating_add(1));
        if let Some(f) = trim {
            let r = sqlx::query("SELECT MIN(seq) AS lo, MAX(seq) AS hi FROM events")
                .fetch_one(&mut *tx)
                .await?;
            if let (Some(lo), Some(hi)) = (
                r.try_get::<Option<i64>, _>("lo")?,
                r.try_get::<Option<i64>, _>("hi")?,
            ) {
                // The chain is a contiguous range: hi - lo + 1 events.
                let count = hi.saturating_sub(lo).saturating_add(1);
                let n = (count as f64 * f).ceil() as i64;
                let want = lo.saturating_add(n.max(1));
                // Floor: the newest events and everything recent stay.
                let keep = TRIM_KEEP_EVENTS.max(count.saturating_add(9) / 10);
                let mut limit = hi.saturating_add(1).saturating_sub(keep);
                let young: Option<i64> =
                    sqlx::query("SELECT MIN(seq) AS s FROM events WHERE ts_ms >= $1")
                        .bind(young_cut)
                        .fetch_one(&mut *tx)
                        .await?
                        .try_get::<Option<i64>, _>("s")?;
                if let Some(y) = young {
                    limit = limit.min(y);
                }
                outcome.at_floor = limit < want;
                delete_below = delete_below.max(want.min(limit));
            }
        }
        if let Some(max) = self.d.retention.max_events {
            delete_below = delete_below.max(self.last_seq.saturating_add(1).saturating_sub(max));
        }
        let last_deleted =
            sqlx::query("SELECT seq, hash FROM events WHERE seq < $1 ORDER BY seq DESC LIMIT 1")
                .bind(delete_below)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(r) = last_deleted {
            let seq: i64 = r.try_get("seq")?;
            let hash: String = r.try_get("hash")?;
            for sql in [
                "DELETE FROM deliveries WHERE event_id IN (SELECT id FROM events WHERE seq < $1)",
                "DELETE FROM findings WHERE event_id IN (SELECT id FROM events WHERE seq < $1)",
            ] {
                sqlx::query(sql)
                    .bind(delete_below)
                    .execute(&mut *tx)
                    .await?;
            }
            outcome.events_removed = sqlx::query("DELETE FROM events WHERE seq < $1")
                .bind(delete_below)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            let anchor = sign_anchor(self.d.store.chain_key()?, EVENTS_CHAIN, seq, &hash);
            HistoryStore::set_meta(&mut *tx, &anchor_key(EVENTS_CHAIN), &anchor).await?;
        }
        if let Some(f) = trim {
            // Cut by time, interpolated between the oldest and newest access
            // record (O(1) with the ts index, no COUNT); the chain is then
            // cut in chain order at that time (see `prune_request_log`).
            // Two subqueries: one MIN or MAX each is an index lookup, both
            // in one query would scan the whole index.
            let r = sqlx::query(
                "SELECT (SELECT MIN(ts) FROM request_log) AS lo, \
                 (SELECT MAX(ts) FROM request_log) AS hi",
            )
            .fetch_one(&mut *tx)
            .await?;
            if let (Some(lo), Some(hi)) = (
                r.try_get::<Option<i64>, _>("lo")?,
                r.try_get::<Option<i64>, _>("hi")?,
            ) {
                let cut = lo.saturating_add(((hi.saturating_sub(lo)) as f64 * f).ceil() as i64);
                log_cut = log_cut.max(cut.saturating_add(1).min(young_cut));
            }
        }
        let n = sqlx::query("DELETE FROM raw_requests WHERE ts < $1")
            .bind(log_cut)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        outcome.other_removed = outcome.other_removed.saturating_add(n);
        let log_head = aux.get(REQUEST_LOG_CHAIN).map(|h| h.0).unwrap_or(0);
        let n = self
            .prune_request_log(&mut tx, log_cut, log_head, now_ms)
            .await?;
        outcome.other_removed = outcome.other_removed.saturating_add(n);
        // Auxiliary chains: remove a contiguous prefix and sign an anchor.
        for chain in AUX_CHAINS {
            sqlx::query(safe_sql!(
                "DELETE FROM {chain} WHERE seq IS NULL AND ts < $1"
            ))
            .bind(ev_cut)
            .execute(&mut *tx)
            .await?;
            let keep_from: Option<i64> = sqlx::query(safe_sql!(
                "SELECT MIN(seq) AS s FROM {chain} WHERE seq IS NOT NULL AND ts >= $1"
            ))
            .bind(ev_cut)
            .fetch_one(&mut *tx)
            .await?
            .try_get::<Option<i64>, _>("s")?;
            let delete_below = match keep_from {
                Some(s) => s,
                None => aux.get(chain).map(|h| h.0).unwrap_or(0).saturating_add(1),
            };
            let last = sqlx::query(safe_sql!(
                "SELECT seq, hash FROM {chain} WHERE seq IS NOT NULL AND seq < $1 ORDER BY seq DESC LIMIT 1"
            ))
            .bind(delete_below)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(r) = last {
                let seq: i64 = r.try_get("seq")?;
                let hash: String = r.try_get("hash")?;
                sqlx::query(safe_sql!(
                    "DELETE FROM {chain} WHERE seq IS NOT NULL AND seq < $1"
                ))
                .bind(delete_below)
                .execute(&mut *tx)
                .await?;
                let anchor = sign_anchor(self.d.store.chain_key()?, chain, seq, &hash);
                HistoryStore::set_meta(&mut *tx, &anchor_key(chain), &anchor).await?;
            }
        }
        tx.commit().await?;
        drop(aux);
        let removed = outcome.events_removed;
        if removed > 0 && self.d.retention.max_events.is_none() {
            tracing::info!(removed, "retention removed old events");
        }
        Ok(outcome)
    }

    /// Removes access records older than `cut`. Unchained rows (from before
    /// schema v5) go by time as before. The chain loses a contiguous prefix
    /// in chain order, up to the first row that is not older than `cut`,
    /// and its last removed row becomes the signed anchor. Rows are chained
    /// when the response is done while `ts` is when the request arrived, so
    /// an old row written after a newer one (a long stream) stays until the
    /// rows before it are old enough too: removed a little late, never out
    /// of order. `head_seq` is the chain head (all rows may be old).
    async fn prune_request_log(
        &self,
        tx: &mut sqlx::Transaction<'static, sqlx::Any>,
        cut: i64,
        head_seq: i64,
        now_ms: i64,
    ) -> Result<u64, HistoryError> {
        let mut removed = sqlx::query("DELETE FROM request_log WHERE seq IS NULL AND ts < $1")
            .bind(cut)
            .execute(&mut **tx)
            .await?
            .rows_affected();
        // `+ts`: walk the chain in seq order (seq index) and stop at the
        // first young row, instead of reading every newer row through the
        // ts index. A row dated more than a day ahead (system clock set
        // wrong at the time) does not count as young: it would hold back
        // the pruning of every row after it.
        let keep_from: Option<i64> = sqlx::query(
            "SELECT seq FROM request_log WHERE seq IS NOT NULL AND +ts >= $1 AND +ts <= $2 \
             ORDER BY seq LIMIT 1",
        )
        .bind(cut)
        .bind(now_ms.saturating_add(FUTURE_TS_SLACK_MS))
        .fetch_optional(&mut **tx)
        .await?
        .map(|r| r.try_get::<i64, _>("seq"))
        .transpose()?;
        let delete_below = keep_from.unwrap_or(head_seq.saturating_add(1));
        let last = sqlx::query(
            "SELECT seq, hash FROM request_log WHERE seq IS NOT NULL AND seq < $1 \
             ORDER BY seq DESC LIMIT 1",
        )
        .bind(delete_below)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(r) = last {
            let seq: i64 = r.try_get("seq")?;
            let hash: String = r.try_get("hash")?;
            let n = sqlx::query("DELETE FROM request_log WHERE seq IS NOT NULL AND seq < $1")
                .bind(delete_below)
                .execute(&mut **tx)
                .await?
                .rows_affected();
            removed = removed.saturating_add(n);
            let anchor = sign_anchor(self.d.store.chain_key()?, REQUEST_LOG_CHAIN, seq, &hash);
            HistoryStore::set_meta(&mut **tx, &anchor_key(REQUEST_LOG_CHAIN), &anchor).await?;
        }
        Ok(removed)
    }
}

/// How far ahead of the clock an access record's `ts` may be and still
/// hold back the pruning of the access-record chain.
const FUTURE_TS_SLACK_MS: i64 = 86_400_000;

/// `raw_ref` for a request id.
pub fn raw_ref_for(request_id: &Uuid) -> String {
    format!("raw_{}", request_id.simple())
}

/// Batches request-log entries into one transaction per batch, chained
/// (see [`HistoryStore::insert_request_logs`]): the hashing happens here,
/// off the request path. Rows are dropped (and counted) while free disk
/// space is below the watermark, when the write fails (the chain head then
/// stays where it was) and when their request id is already stored; such
/// rows never enter the chain.
pub(crate) async fn run_request_log_writer(
    store: HistoryStore,
    rx: Arc<AsyncMutex<mpsc::Receiver<LogCmd>>>,
    stats: Arc<Stats>,
    health: Arc<Health>,
) -> Result<(), String> {
    let mut rx = rx.lock().await;
    let mut batch: Vec<RequestLogEntry> = Vec::with_capacity(256);
    let duplicate_log = crate::health::LogThrottle::new(Duration::from_secs(60));
    loop {
        let Some(cmd) = rx.recv().await else { break };
        let mut done: Option<oneshot::Sender<()>> = None;
        let mut next = Some(cmd);
        while let Some(cmd) = next.take() {
            match cmd {
                LogCmd::Entry(e) => batch.push(*e),
                LogCmd::Flush(tx) => done = Some(tx),
            }
            if batch.len() < 256 && done.is_none() {
                next = rx.try_recv().ok();
            }
        }
        if !batch.is_empty() {
            let dropped = |n: u64| {
                stats.request_log_dropped.fetch_add(n, Ordering::Relaxed);
            };
            if health.disk_low() {
                dropped(batch.len() as u64);
            } else {
                match store.insert_request_logs(&batch).await {
                    Ok(w) if w.duplicates > 0 => {
                        dropped(w.duplicates);
                        if let Some(suppressed) = duplicate_log.admit() {
                            tracing::warn!(
                                n = w.duplicates,
                                suppressed,
                                "access records not written: a record of the same request id \
                                 is already stored (access records are never changed once written)"
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::error!(error = %e, n = batch.len(), "request_log write failed");
                        dropped(batch.len() as u64);
                    }
                }
            }
            batch.clear();
        }
        if let Some(d) = done {
            let _ = d.send(());
        }
    }
    Ok(())
}

pub(crate) enum LogCmd {
    Entry(Box<RequestLogEntry>),
    Flush(oneshot::Sender<()>),
}
