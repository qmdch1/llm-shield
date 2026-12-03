//! The single writer task: events (hash chain + findings + outbox in one
//! transaction), digests, block mutations, raw blobs and retention, all in
//! submission order.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use shield_core::{SecurityEvent, Severity};
use sqlx::Row;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::chain::{
    anchor_key, sign_anchor, ChainHead, Checkpoint, AUX_CHAINS, BLOCK_HISTORY_CHAIN,
    META_CHECKPOINT,
};
use crate::clock::{fmt_ts, to_ms};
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
    Block(BlockOp),
    Raw {
        request_id: Uuid,
        body: Vec<u8>,
    },
    Retention,
    /// Emits a signed checkpoint of every chain head (logs, `meta`, and a
    /// `system.checkpoint` event for the notify outbox). The reply carries
    /// the checkpoint, or `None` when nothing changed since the last one
    /// and `force` is false.
    Checkpoint {
        force: bool,
        reply: Option<oneshot::Sender<Option<Checkpoint>>>,
    },
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

/// A digest notification (dedup window summary) for one target.
#[derive(Debug, Clone)]
pub struct DigestRecord {
    pub target_id: String,
    pub severity: Severity,
    /// Dedup key, e.g. `key:team-a|prompt_injection`.
    pub dedup_key: String,
    pub suppressed: u64,
    pub window_start: chrono::DateTime<chrono::Utc>,
    pub window_end: chrono::DateTime<chrono::Utc>,
    pub sample_event_ids: Vec<String>,
}

pub(crate) struct Writer {
    pub store: HistoryStore,
    pub cx: RowContext,
    pub stats: Arc<Stats>,
    pub events_days: u32,
    pub request_log_days: u32,
    pub raw_enabled: bool,
    last_seq: i64,
    last_hash: String,
    /// Heads right after the last checkpoint event (skip unchanged ones).
    last_checkpoint_heads: Option<Vec<ChainHead>>,
    /// A failed integrity check was already reported (log + event).
    degraded_reported: bool,
}

/// Event type emitted when the audit chain fails verification.
pub const DEGRADED_EVENT: &str = "system.degraded";

/// Event type of checkpoint events.
pub const CHECKPOINT_EVENT: &str = "system.checkpoint";

const WRITE_RETRIES: u32 = 3;

/// Most events written in one transaction.
const MAX_EVENT_BATCH: usize = 256;

/// An event turned into rows, waiting to be written.
struct PendingEvent {
    row: EventRow,
    findings: Vec<FindingRow>,
    targets: Vec<String>,
    request_id: Option<Uuid>,
    block_target: Option<String>,
}

impl Writer {
    pub async fn new(
        store: HistoryStore,
        cx: RowContext,
        stats: Arc<Stats>,
        events_days: u32,
        request_log_days: u32,
        raw_enabled: bool,
    ) -> Result<Self, HistoryError> {
        let (last_seq, last_hash) = store.chain_head().await?;
        store.seal_legacy().await?;
        store.init_aux_heads().await?;
        store.set_live_events_head((last_seq, last_hash.clone()));
        let mut w = Self {
            store,
            cx,
            stats,
            events_days,
            request_log_days,
            raw_enabled,
            last_seq,
            last_hash,
            last_checkpoint_heads: None,
            degraded_reported: false,
        };
        // Verify before any new checkpoint can re-anchor a truncated chain.
        if let Err(e) = w.store.check_baseline().await {
            tracing::error!(error = %e, "cannot check the checkpoint baseline");
        }
        if w.check_integrity("startup").await {
            w.adopt_stored_checkpoint().await;
        }
        Ok(w)
    }

    /// Verifies the audit chains. On failure logs an error and (once)
    /// emits a critical `system.degraded` event; returns whether it is ok.
    async fn check_integrity(&mut self, phase: &str) -> bool {
        let reason = match self.store.verify_chain().await {
            Ok(rep) if rep.ok => {
                self.degraded_reported = false;
                return true;
            }
            Ok(rep) => rep
                .reason
                .unwrap_or_else(|| "audit chain verification failed".into()),
            Err(e) => format!("audit chain verification could not run: {e}"),
        };
        tracing::error!(
            target: "shield::audit",
            phase,
            reason = %reason,
            "AUDIT CHAIN INTEGRITY FAILURE: the audit log was truncated or tampered with; \
             no new checkpoint will be written until this is resolved \
             (restore the database, or remove the checkpoint file after investigating)"
        );
        metrics::counter!("shield_history_integrity_failures_total").increment(1);
        if !self.degraded_reported {
            self.degraded_reported = true;
            let (row, findings) = self.degraded_row(&reason);
            let targets = self
                .store
                .matching_targets(DEGRADED_EVENT, Severity::Critical);
            self.write_with_retry(row, findings, targets, None, None)
                .await;
        }
        false
    }

    /// Upgrade path: a DB with a valid stored checkpoint but no checkpoint
    /// file gets the file written from it.
    async fn adopt_stored_checkpoint(&self) {
        if !self.store.checkpoint_file_enabled()
            || !matches!(
                self.store.read_checkpoint_file(),
                crate::chain::CheckpointFile::Missing
            )
        {
            return;
        }
        let Ok(Some(cp)) = self.store.latest_checkpoint().await else {
            return;
        };
        if let Err(e) = self.store.write_checkpoint_file(&cp) {
            tracing::error!(error = %e, "cannot write the checkpoint file");
        }
    }

    fn degraded_row(&self, reason: &str) -> (EventRow, Vec<FindingRow>) {
        let (mut row, _) = self.digest_row(&DigestRecord {
            target_id: String::new(),
            severity: Severity::Critical,
            dedup_key: String::new(),
            suppressed: 0,
            window_start: self.store.now(),
            window_end: self.store.now(),
            sample_event_ids: Vec::new(),
        });
        row.kind = DEGRADED_EVENT.into();
        row.action = "alert".into();
        row.stage = "system".into();
        row.severity = Severity::Critical.as_str().into();
        row.summary = Some(format!("감사 체인 무결성 실패: {reason}"));
        let mut payload = crate::record::payload(&row, &[], self.store.now(), &self.cx);
        if let Value::Object(m) = &mut payload {
            m.remove("request");
        }
        payload["degraded"] = serde_json::json!({ "component": "audit_chain", "reason": reason });
        row.payload = payload.to_string();
        (row, Vec::new())
    }

    pub async fn run(mut self, mut rx: mpsc::Receiver<WriteCmd>) {
        // A command taken from the queue while collecting an event batch
        // that is not an event itself; handled next, keeping queue order.
        let mut stash: Option<WriteCmd> = None;
        loop {
            let cmd = match stash.take() {
                Some(c) => c,
                None => match rx.recv().await {
                    Some(c) => {
                        self.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
                        c
                    }
                    None => break,
                },
            };
            match cmd {
                WriteCmd::Shutdown(done) => {
                    // Drain whatever is already queued, then stop.
                    rx.close();
                    while let Ok(cmd) = rx.try_recv() {
                        self.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
                        self.handle(cmd).await;
                    }
                    // Final checkpoint (logs + meta only: notify is already
                    // stopped), so truncation while stopped is detectable.
                    if let Err(e) = self.checkpoint(false, false).await {
                        tracing::error!(error = %e, "final audit checkpoint failed");
                    }
                    let _ = done.send(());
                    tracing::info!("history writer stopped");
                    return;
                }
                WriteCmd::Event(ev) => {
                    // Events already queued behind this one are written in
                    // the same transaction (one commit instead of one per
                    // event); collection stops at the first other command.
                    let mut batch = vec![ev];
                    while batch.len() < MAX_EVENT_BATCH {
                        match rx.try_recv() {
                            Ok(c) => {
                                self.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
                                match c {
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
                other => self.handle(other).await,
            }
            metrics::gauge!("shield_history_queue_depth")
                .set(self.stats.queue_depth.load(Ordering::Relaxed) as f64);
        }
    }

    /// Writes queued events, several per transaction. If a batched
    /// transaction fails, nothing of it is kept and every event is retried
    /// on its own (so one bad row cannot drop the others).
    async fn write_events(&mut self, batch: &[Box<SecurityEvent>]) {
        let mut rows: Vec<PendingEvent> = batch
            .iter()
            .map(|ev| {
                let (row, findings) = build_row(ev, &self.cx);
                PendingEvent {
                    targets: self.store.matching_targets(&row.kind, ev.severity),
                    request_id: ev.request_id,
                    block_target: ev.block.as_ref().map(|b| b.target.to_string()),
                    row,
                    findings,
                }
            })
            .collect();
        if rows.len() > 1 {
            match self.write_event_batch(&mut rows).await {
                Ok(()) => {
                    metrics::counter!("shield_history_events_written_total")
                        .increment(rows.len() as u64);
                    if rows.iter().any(|p| !p.targets.is_empty()) {
                        self.store.wake();
                    }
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
        for p in rows {
            self.write_with_retry(p.row, p.findings, p.targets, p.request_id, p.block_target)
                .await;
        }
    }

    async fn write_event_batch(&mut self, rows: &mut [PendingEvent]) -> Result<(), HistoryError> {
        let mut tx = self.store.pool().begin().await?;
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
        self.store
            .set_live_events_head((self.last_seq, self.last_hash.clone()));
        Ok(())
    }

    async fn handle(&mut self, cmd: WriteCmd) {
        match cmd {
            WriteCmd::Event(ev) => {
                let (row, findings) = build_row(&ev, &self.cx);
                let targets = self.store.matching_targets(&row.kind, ev.severity);
                let request_id = ev.request_id;
                let block_target = ev.block.as_ref().map(|b| b.target.to_string());
                self.write_with_retry(row, findings, targets, request_id, block_target)
                    .await;
            }
            WriteCmd::Digest(d) => {
                let (row, findings) = self.digest_row(&d);
                let targets = vec![d.target_id.clone()];
                self.write_with_retry(row, findings, targets, None, None)
                    .await;
            }
            WriteCmd::Block(op) => {
                if let Err(e) = self.apply_block(&op).await {
                    tracing::error!(error = %e, ?op, "failed to persist block change");
                    metrics::counter!("shield_history_write_errors_total").increment(1);
                }
            }
            WriteCmd::Raw { request_id, body } => {
                if let Err(e) = self.store_raw(request_id, &body).await {
                    tracing::error!(error = %e, "failed to store raw request");
                }
            }
            WriteCmd::Retention => {
                if let Err(e) = self.retention().await {
                    tracing::error!(error = %e, "retention run failed");
                }
            }
            WriteCmd::Checkpoint { force, reply } => {
                let cp = match self.checkpoint(force, true).await {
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
            WriteCmd::Flush(done) => {
                let _ = done.send(());
            }
            WriteCmd::Shutdown(done) => {
                let _ = done.send(());
            }
        }
    }

    fn digest_row(&self, d: &DigestRecord) -> (EventRow, Vec<FindingRow>) {
        let now = self.store.now();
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
            summary: Some(summary),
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
        let mut payload = crate::record::payload(&row, &[], now, &self.cx);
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
                    metrics::counter!("shield_history_events_written_total").increment(1);
                    if !targets.is_empty() {
                        self.store.wake();
                    }
                    return;
                }
                Err(e) => {
                    tracing::error!(event_id = %row.id, attempt, error = %e, "history write failed");
                    metrics::counter!("shield_history_write_errors_total").increment(1);
                    if attempt < WRITE_RETRIES {
                        tokio::time::sleep(Duration::from_millis(100 * attempt as u64)).await;
                    }
                }
            }
        }
        self.stats.write_failures.fetch_add(1, Ordering::Relaxed);
        tracing::error!(event_id = %row.id, "event dropped after repeated write failures");
    }

    async fn write_event(
        &mut self,
        row: &mut EventRow,
        findings: &[FindingRow],
        targets: &[String],
        request_id: Option<Uuid>,
        block_target: Option<&str>,
    ) -> Result<(), HistoryError> {
        let mut tx = self.store.pool().begin().await?;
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
        self.store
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
        if self.raw_enabled {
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

        let hash = chain_hash(self.store.chain_key()?, prev, row, findings);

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

        let now = to_ms(self.store.now());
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
        for c in AUX_CHAINS {
            let (seq, head) = aux.get(c).cloned().unwrap_or((0, GENESIS_HASH.to_string()));
            heads.push(ChainHead {
                chain: c.into(),
                seq,
                head,
            });
        }
        heads
    }

    /// Signs the current heads, stores the checkpoint in `meta`, logs it
    /// (`target: shield::audit`) and, with `emit_event`, writes a
    /// `system.checkpoint` event for the notify outbox.
    async fn checkpoint(
        &mut self,
        force: bool,
        emit_event: bool,
    ) -> Result<Option<Checkpoint>, HistoryError> {
        let heads = {
            let aux = self.store.inner.aux_heads.lock().await;
            self.current_heads(&aux)
        };
        if !force && self.last_checkpoint_heads.as_ref() == Some(&heads) {
            return Ok(None);
        }
        // Never anchor a chain that fails verification (a restart would
        // otherwise launder the truncation).
        if !self.check_integrity("checkpoint").await {
            return Ok(None);
        }
        let now = self.store.now();
        let cp = Checkpoint::sign(self.store.chain_key()?, &self.cx.node, &fmt_ts(now), heads);
        let json = serde_json::to_string(&cp)
            .map_err(|e| HistoryError::Internal(format!("checkpoint encode: {e}")))?;
        HistoryStore::set_meta(self.store.pool(), META_CHECKPOINT, &json).await?;
        // After the DB write, so the file is never ahead of the database.
        if let Err(e) = self.store.write_checkpoint_file(&cp) {
            tracing::error!(error = %e, "cannot write the checkpoint file; truncation across a restart will not be detected");
        }
        tracing::info!(target: "shield::audit", checkpoint = %json, "audit chain checkpoint");
        if !emit_event {
            return Ok(Some(cp));
        }

        let (row, findings) = self.checkpoint_row(&cp);
        // Checkpoints pass every severity filter; type filters still apply.
        let targets = self
            .store
            .matching_targets(CHECKPOINT_EVENT, Severity::Critical);
        self.write_with_retry(row, findings, targets, None, None)
            .await;
        let after = {
            let aux = self.store.inner.aux_heads.lock().await;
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
            window_start: self.store.now(),
            window_end: self.store.now(),
            sample_event_ids: Vec::new(),
        });
        let ev_seq = cp.head(EVENTS_CHAIN).map(|h| h.seq).unwrap_or_default();
        row.kind = CHECKPOINT_EVENT.into();
        row.action = "log".into();
        row.stage = "system".into();
        row.summary = Some(format!("감사 체인 체크포인트 (events seq {ev_seq})"));
        let mut payload = crate::record::payload(&row, &[], self.store.now(), &self.cx);
        if let Value::Object(m) = &mut payload {
            m.remove("request");
        }
        payload["checkpoint"] = serde_json::to_value(cp).unwrap_or(Value::Null);
        row.payload = payload.to_string();
        (row, Vec::new())
    }

    async fn apply_block(&self, op: &BlockOp) -> Result<(), HistoryError> {
        let mut aux = self.store.inner.aux_heads.lock().await;
        let mut head = aux
            .get(BLOCK_HISTORY_CHAIN)
            .cloned()
            .unwrap_or((0, GENESIS_HASH.to_string()));
        let mut tx = self.store.pool().begin().await?;
        // A new block for the same target starts a fresh link to its cause event.
        if let BlockOp::Apply { target, .. } = op {
            sqlx::query("UPDATE active_blocks SET last_event_id = NULL WHERE target = $1")
                .bind(target.clone())
                .execute(&mut *tx)
                .await?;
        }
        HistoryStore::apply_block_op(&mut tx, self.store.chain_key()?, &mut head, op).await?;
        tx.commit().await?;
        aux.insert(BLOCK_HISTORY_CHAIN.to_string(), head);
        Ok(())
    }

    async fn store_raw(&self, request_id: Uuid, body: &[u8]) -> Result<(), HistoryError> {
        let Some(cipher) = &self.store.inner.cipher else {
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
        .bind(to_ms(self.store.now()))
        .bind(nonce)
        .bind(ct)
        .execute(self.store.pool())
        .await?;
        Ok(())
    }

    /// Deletes data past retention. Events are removed as a contiguous
    /// prefix of the chain, and the last removed hash becomes the anchor.
    async fn retention(&mut self) -> Result<(), HistoryError> {
        let now = self.store.now();
        let ev_cut = to_ms(now - chrono::Duration::days(self.events_days as i64));
        let log_cut = to_ms(now - chrono::Duration::days(self.request_log_days as i64));
        // Lock order everywhere: aux head lock first, then the transaction.
        // Holding it keeps admin-log inserts out while the chains are cut.
        let aux = self.store.inner.aux_heads.lock().await;
        let mut tx = self.store.pool().begin().await?;

        let keep_from: Option<i64> =
            sqlx::query("SELECT MIN(seq) AS s FROM events WHERE ts_ms >= $1")
                .bind(ev_cut)
                .fetch_one(&mut *tx)
                .await?
                .try_get::<Option<i64>, _>("s")?;
        let delete_below = keep_from.unwrap_or(self.last_seq + 1);
        let last_deleted =
            sqlx::query("SELECT seq, hash FROM events WHERE seq < $1 ORDER BY seq DESC LIMIT 1")
                .bind(delete_below)
                .fetch_optional(&mut *tx)
                .await?;
        let mut removed = 0u64;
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
            removed = sqlx::query("DELETE FROM events WHERE seq < $1")
                .bind(delete_below)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            let anchor = sign_anchor(self.store.chain_key()?, EVENTS_CHAIN, seq, &hash);
            HistoryStore::set_meta(&mut *tx, &anchor_key(EVENTS_CHAIN), &anchor).await?;
        }
        sqlx::query("DELETE FROM request_log WHERE ts < $1")
            .bind(log_cut)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM raw_requests WHERE ts < $1")
            .bind(log_cut)
            .execute(&mut *tx)
            .await?;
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
                None => aux.get(chain).map(|h| h.0).unwrap_or(0) + 1,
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
                let anchor = sign_anchor(self.store.chain_key()?, chain, seq, &hash);
                HistoryStore::set_meta(&mut *tx, &anchor_key(chain), &anchor).await?;
            }
        }
        tx.commit().await?;
        drop(aux);
        if removed > 0 {
            tracing::info!(removed, "retention removed old events");
        }
        Ok(())
    }
}

/// `raw_ref` for a request id.
pub fn raw_ref_for(request_id: &Uuid) -> String {
    format!("raw_{}", request_id.simple())
}

/// Batches request-log entries into one transaction per batch.
pub(crate) async fn run_request_log_writer(
    store: HistoryStore,
    mut rx: mpsc::Receiver<LogCmd>,
    stats: Arc<Stats>,
) {
    let mut batch: Vec<RequestLogEntry> = Vec::with_capacity(256);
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
            if let Err(e) = store.insert_request_logs(&batch).await {
                tracing::error!(error = %e, n = batch.len(), "request_log write failed");
                stats
                    .request_log_dropped
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
            }
            batch.clear();
        }
        if let Some(d) = done {
            let _ = d.send(());
        }
    }
}

pub(crate) enum LogCmd {
    Entry(Box<RequestLogEntry>),
    Flush(oneshot::Sender<()>),
}
