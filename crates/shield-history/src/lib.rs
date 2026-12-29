//! History DB (sqlx: SQLite, optionally PostgreSQL) with a hash chain and an
//! outbox for notifications (docs/04 sections 4-7).
//!
//! Entry point: [`start`] opens the database, spawns the single writer task
//! and returns an [`EventSink`] that only enqueues (bounded channel, never
//! blocks the request path) plus a [`HistoryHandle`] for shutdown.
//!
//! The audit chains are keyed (HMAC-SHA256) with a key loaded from a 0600
//! key file and anchored by signed checkpoints; see [`chain`].
#![forbid(unsafe_code)]

/// `format!` for SQL whose dynamic parts are only compile-time constants
/// (table/column names) and `$n` placeholders; every value is bound.
/// Wraps the string in `sqlx::AssertSqlSafe` (sqlx 0.9).
macro_rules! safe_sql {
    ($($t:tt)*) => {
        ::sqlx::AssertSqlSafe(format!($($t)*))
    };
}

pub mod chain;
pub mod clock;
pub mod crypto;
mod db;
mod fsutil;
pub mod halt_anchor;
pub mod health;
mod integrity;
pub mod model;
pub mod pg;
pub mod record;
pub mod sealed;
mod store;
#[cfg(test)]
mod testdb;
mod writer;

use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ipnet::IpNet;
use shield_config::{HistoryConfig, RetentionConfig};
use shield_core::{EventSink, SecurityEvent, Severity};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use uuid::Uuid;

#[doc(hidden)]
#[cfg(debug_assertions)]
pub use chain::WalkPause;
pub use chain::{ChainHead, Checkpoint, TableReport, Truncation};
pub use clock::{Clock, ManualClock, SharedClock, SystemClock, TokioClock};
pub use crypto::{ChainKey, Cipher};
pub use halt_anchor::{
    read_halt_anchor, AdminRecord, HaltAnchorRow, HALT_AUDIT_PREFIX, HALT_RECORD_META,
};
pub use health::{
    supervise, DegradedComponent, Health, HealthSnapshot, LogThrottle, TaskSnapshot, TaskState,
};
pub use integrity::VerifyError;
pub use model::*;
pub use record::{RowContext, GENESIS_HASH};
pub use store::{
    config_target_id, normalize_event_id, scrub_urls, HistoryStore, StoreOptions, MAX_QUERY_DAYS,
};
pub use writer::{raw_ref_for, DigestRecord, CHECKPOINT_EVENT, DEGRADED_EVENT};

use integrity::Integrity;
use writer::{
    LogCmd, Retention, TrimOutcome, WriteCmd, Writer, WriterDeps, TRIM_KEEP_EVENTS, TRIM_MIN_AGE_MS,
};

#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    /// Stored data failed an integrity check that does not depend on the
    /// key (it was changed outside Shield).
    #[error("integrity error: {0}")]
    Tampered(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("internal error: {0}")]
    Internal(String),
    #[error("history writer is not running")]
    Closed,
}

/// Runtime counters of the history pipeline.
#[derive(Debug, Default)]
pub struct Stats {
    /// Commands currently queued for the writer.
    pub queue_depth: AtomicI64,
    /// Events accepted into the queue.
    pub enqueued: AtomicU64,
    /// Events not persisted: queue full or closed, or history degraded
    /// (then they only reach the bounded in-memory store used for webhooks).
    pub dropped: AtomicU64,
    /// Events dropped after repeated database write failures (or while the
    /// database is backed off after failures).
    pub write_failures: AtomicU64,
    /// Request-log rows dropped (queue full, write failure or low disk, or
    /// a record of a request id that is already stored: access records are
    /// never changed once written).
    pub request_log_dropped: AtomicU64,
    /// Block changes queued for the writer.
    pub block_queue_depth: AtomicI64,
    /// Block changes not persisted (block queue full or write failures).
    pub block_dropped: AtomicU64,
    /// Non-critical events and raw bodies skipped because free disk space
    /// was below the watermark.
    pub low_disk_dropped: AtomicU64,
}

/// Snapshot of [`Stats`] (serializable for the admin API).
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct StatsSnapshot {
    pub queue_depth: i64,
    pub enqueued: u64,
    pub dropped: u64,
    pub write_failures: u64,
    pub request_log_dropped: u64,
    pub block_queue_depth: i64,
    pub block_dropped: u64,
    pub low_disk_dropped: u64,
}

impl Stats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            queue_depth: self.queue_depth.load(Ordering::Relaxed),
            enqueued: self.enqueued.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            write_failures: self.write_failures.load(Ordering::Relaxed),
            request_log_dropped: self.request_log_dropped.load(Ordering::Relaxed),
            block_queue_depth: self.block_queue_depth.load(Ordering::Relaxed),
            block_dropped: self.block_dropped.load(Ordering::Relaxed),
            low_disk_dropped: self.low_disk_dropped.load(Ordering::Relaxed),
        }
    }
}

/// Options not (yet) present in [`HistoryConfig`].
#[derive(Clone)]
pub struct HistoryOptions {
    /// Capacity of the writer queue (events beyond this are dropped and counted).
    pub queue_capacity: usize,
    /// Capacity of the request-log queue.
    pub request_log_capacity: usize,
    /// Capacity of the separate block-change queue (never shared with events).
    pub block_queue_capacity: usize,
    pub max_connections: u32,
    /// Node name in webhook payloads (`notify.node`).
    pub node: String,
    /// Base URL of the admin API, used for `history_url` / `release_url`.
    pub admin_base_url: Option<String>,
    /// Used to mark `forwarded_chain` entries as trusted.
    pub trusted_proxies: Vec<IpNet>,
    /// How often retention runs (`None` disables the periodic run).
    pub retention_interval: Option<Duration>,
    /// How often the chains are verified incrementally and a signed
    /// checkpoint is emitted when they changed (`None` disables the
    /// periodic run; the start-up verification and the shutdown checkpoint
    /// still happen).
    pub checkpoint_interval: Option<Duration>,
    /// Dedicated HMAC key file of the audit chains (created with mode 0600
    /// when missing; must not be writable by group/others). When `None`,
    /// the key is derived from `history.raw_encryption_key_file`, else a
    /// `<db file>.chain.key` next to a SQLite database is used.
    pub chain_key_file: Option<PathBuf>,
    /// Longest time start-up waits for the database (open, migrate, read
    /// the chain heads) before history degrades to memory-only.
    pub startup_timeout: Duration,
    /// How often free disk space, the database size cap and WAL size are
    /// checked (`None` disables these checks).
    pub maintenance_interval: Option<Duration>,
    /// Events kept by the in-memory store used while history is degraded.
    pub memory_fallback_events: i64,
    pub clock: SharedClock,
}

impl Default for HistoryOptions {
    fn default() -> Self {
        Self {
            queue_capacity: 10_000,
            request_log_capacity: 10_000,
            block_queue_capacity: 4096,
            max_connections: 8,
            node: "shield".into(),
            admin_base_url: None,
            trusted_proxies: Vec::new(),
            retention_interval: Some(Duration::from_secs(3600)),
            checkpoint_interval: Some(Duration::from_secs(900)),
            chain_key_file: None,
            startup_timeout: Duration::from_secs(5),
            maintenance_interval: Some(Duration::from_secs(30)),
            memory_fallback_events: 10_000,
            clock: Arc::new(SystemClock),
        }
    }
}

/// Records degraded states once (rate limited): health registry, an ERROR
/// log line and a `system.degraded` event for the notify outbox.
#[derive(Clone)]
pub(crate) struct Reporter {
    health: Arc<Health>,
    tx: mpsc::Sender<WriteCmd>,
    stats: Arc<Stats>,
}

impl Reporter {
    fn degraded(&self, component: &str, reason: &str, severity: Severity) {
        if !self.health.set_degraded(component, reason) {
            return;
        }
        tracing::error!(component, reason = %reason, "SHIELD DEGRADED");
        self.stats.queue_depth.fetch_add(1, Ordering::Relaxed);
        let cmd = WriteCmd::Degraded {
            component: component.to_string(),
            reason: reason.to_string(),
            severity,
        };
        if self.tx.try_send(cmd).is_err() {
            self.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn recovered(&self, component: &str) {
        if self.health.clear(component) {
            tracing::info!(component, "recovered");
        }
    }
}

/// History status for the admin API (`/admin/status`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct HistoryStatus {
    /// Durable, verified, nothing degraded, every task running.
    pub ok: bool,
    /// `durable`, or `memory` when the database could not be opened at
    /// start-up (events then live only in a bounded in-memory store).
    pub mode: &'static str,
    /// `ok`, `pending` (start-up verification running) or `failed`.
    pub integrity: String,
    pub integrity_reason: Option<String>,
    pub disk_low: bool,
    pub degraded: Vec<DegradedComponent>,
    pub tasks: Vec<TaskSnapshot>,
    pub stats: StatsSnapshot,
}

/// [`EventSink`] that enqueues events for the writer task. Also the write
/// API for block changes, digests, request logs and raw bodies, so all
/// chained writes go through one ordered writer.
pub struct HistorySink {
    tx: mpsc::Sender<WriteCmd>,
    block_tx: mpsc::Sender<BlockOp>,
    log_tx: mpsc::Sender<LogCmd>,
    store: HistoryStore,
    stats: Arc<Stats>,
    raw_enabled: bool,
    /// False while history runs on the in-memory fallback store.
    persistent: bool,
    reporter: Reporter,
    integrity: Arc<Integrity>,
    drop_log: LogThrottle,
    block_drop_log: LogThrottle,
}

impl std::fmt::Debug for HistorySink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistorySink")
            .field("stats", &self.stats.snapshot())
            .field("persistent", &self.persistent)
            .finish()
    }
}

impl HistorySink {
    pub fn store(&self) -> &HistoryStore {
        &self.store
    }

    pub fn stats(&self) -> &Arc<Stats> {
        &self.stats
    }

    /// Shared health registry (degraded components, supervised tasks).
    pub fn health(&self) -> &Arc<Health> {
        &self.reporter.health
    }

    /// False when history degraded to the in-memory store at start-up.
    pub fn is_persistent(&self) -> bool {
        self.persistent
    }

    /// Status for the admin API.
    pub fn status(&self) -> HistoryStatus {
        let h = self.reporter.health.snapshot();
        let (integrity, integrity_reason) = self.integrity.status();
        HistoryStatus {
            ok: self.persistent && h.ok && integrity != "failed",
            mode: if self.persistent { "durable" } else { "memory" },
            integrity,
            integrity_reason,
            disk_low: self.reporter.health.disk_low(),
            degraded: h.degraded,
            tasks: h.tasks,
            stats: self.stats.snapshot(),
        }
    }

    /// Records a degraded component (ERROR log + `system.degraded` event,
    /// once per reason and hour) — e.g. a notify target that had to be
    /// disabled.
    pub fn report_degraded(&self, component: &str, reason: &str, severity: Severity) {
        self.reporter.degraded(component, reason, severity);
    }

    /// Clears a degraded component.
    pub fn clear_degraded(&self, component: &str) {
        self.reporter.recovered(component);
    }

    /// Tells the writer the notify targets are loaded: system alerts written
    /// before (e.g. a degraded start-up) get their deliveries now.
    pub fn targets_ready(&self) {
        let _ = self.enqueue(WriteCmd::TargetsReady);
    }

    fn enqueue(&self, cmd: WriteCmd) -> Result<(), HistoryError> {
        self.stats.queue_depth.fetch_add(1, Ordering::Relaxed);
        match self.tx.try_send(cmd) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
                self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                metrics::counter!("shield_history_dropped_total").increment(1);
                Err(match e {
                    mpsc::error::TrySendError::Full(_) => {
                        HistoryError::Internal("history queue full".into())
                    }
                    mpsc::error::TrySendError::Closed(_) => HistoryError::Closed,
                })
            }
        }
    }

    /// Queues an event (non-blocking). Returns an error if it was dropped.
    pub fn try_record(&self, event: &SecurityEvent) -> Result<(), HistoryError> {
        self.enqueue(WriteCmd::Event(Box::new(event.clone())))?;
        self.stats.enqueued.fetch_add(1, Ordering::Relaxed);
        if !self.persistent {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Queues a block mutation (`active_blocks` + `block_history`) on the
    /// dedicated block queue: event floods cannot crowd it out, and the
    /// writer applies it before events queued after it. Non-blocking.
    pub fn record_block(&self, op: BlockOp) -> Result<(), HistoryError> {
        self.stats.block_queue_depth.fetch_add(1, Ordering::Relaxed);
        match self.block_tx.try_send(op) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.stats.block_queue_depth.fetch_sub(1, Ordering::Relaxed);
                self.stats.block_dropped.fetch_add(1, Ordering::Relaxed);
                metrics::counter!("shield_history_block_dropped_total").increment(1);
                if let Some(n) = self.block_drop_log.admit() {
                    tracing::error!(
                        suppressed = n,
                        "block change not persisted (block queue full or closed); the in-memory \
                         block list is unaffected but a restart may not restore it"
                    );
                }
                Err(match e {
                    mpsc::error::TrySendError::Full(_) => {
                        HistoryError::Internal("history block queue full".into())
                    }
                    mpsc::error::TrySendError::Closed(_) => HistoryError::Closed,
                })
            }
        }
    }

    /// Queues a dedup digest notification for one target.
    pub fn record_digest(&self, d: DigestRecord) -> Result<(), HistoryError> {
        self.enqueue(WriteCmd::Digest(Box::new(d)))
    }

    /// Stores an encrypted raw request body (only when `store_raw` is on;
    /// otherwise a no-op). Call before publishing the event so `raw_ref` links.
    pub fn store_raw(&self, request_id: Uuid, body: &[u8]) -> Result<(), HistoryError> {
        if !self.raw_enabled {
            return Ok(());
        }
        self.enqueue(WriteCmd::Raw {
            request_id,
            body: body.to_vec(),
        })
    }

    /// Queues a request-log row (metadata only).
    pub fn log_request(&self, entry: RequestLogEntry) {
        if self
            .log_tx
            .try_send(LogCmd::Entry(Box::new(entry)))
            .is_err()
        {
            self.stats
                .request_log_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Verifies the chains incrementally, then emits a signed checkpoint of
    /// the verified heads now (logs, `meta`, file, `system.checkpoint`
    /// notify event) and returns it once written. Fails while verification
    /// fails.
    pub async fn checkpoint(&self) -> Result<Checkpoint, HistoryError> {
        let rep = self.integrity.verify_incremental().await?;
        if !rep.ok {
            return Err(HistoryError::Internal(format!(
                "audit chain verification fails: {}",
                rep.reason.unwrap_or_default()
            )));
        }
        let (tx, rx) = oneshot::channel();
        self.stats.queue_depth.fetch_add(1, Ordering::Relaxed);
        if self
            .tx
            .send(WriteCmd::Checkpoint {
                heads: rep.heads,
                force: true,
                reply: Some(tx),
            })
            .await
            .is_err()
        {
            self.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
            return Err(HistoryError::Closed);
        }
        rx.await
            .map_err(|_| HistoryError::Closed)?
            .ok_or_else(|| HistoryError::Internal("checkpoint failed".into()))
    }

    /// On-demand full verification of every chain (O(total rows)); at most
    /// one runs at a time and calls are rate limited. See
    /// [`HistoryStore::verify_chain_against`].
    pub async fn verify_full(
        &self,
        external: Option<&Checkpoint>,
    ) -> Result<VerifyReport, VerifyError> {
        self.integrity.verify_full(external).await
    }

    /// Incremental verification now (rows after the newest checkpoint).
    pub async fn verify_incremental(&self) -> Result<VerifyReport, HistoryError> {
        self.integrity.verify_incremental().await
    }

    /// Debug builds only: makes the writer task panic (supervision tests).
    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn panic_writer_for_tests(&self) -> Result<(), HistoryError> {
        self.enqueue(WriteCmd::PanicForTest)
    }

    /// Triggers a retention run now.
    pub fn run_retention(&self) -> Result<(), HistoryError> {
        self.enqueue(WriteCmd::Retention)
    }

    /// Debug builds only: runs one early-retention trim (`history.max_db_mb`)
    /// of `fraction` now and returns the number of rows it removed.
    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub async fn trim_for_tests(&self, fraction: f64) -> Result<u64, HistoryError> {
        let (reply, rx) = oneshot::channel();
        self.enqueue(WriteCmd::Trim { fraction, reply })?;
        rx.await
            .map_err(|_| HistoryError::Closed)?
            .map(|o| o.removed())
            .ok_or_else(|| HistoryError::Internal("early retention failed".into()))
    }

    /// Waits until the start-up verification finished and everything queued
    /// so far has been written.
    pub async fn flush(&self) -> Result<(), HistoryError> {
        self.integrity.wait_startup(Duration::from_secs(120)).await;
        let (tx, rx) = oneshot::channel();
        self.stats.queue_depth.fetch_add(1, Ordering::Relaxed);
        if self.tx.send(WriteCmd::Flush(tx)).await.is_err() {
            self.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
            return Err(HistoryError::Closed);
        }
        rx.await.map_err(|_| HistoryError::Closed)?;
        let (ltx, lrx) = oneshot::channel();
        if self.log_tx.send(LogCmd::Flush(ltx)).await.is_ok() {
            let _ = lrx.await;
        }
        Ok(())
    }
}

/// Access records go to `request_log` (batched by its own writer, dropped
/// and counted when its queue is full); raw bodies of requests that
/// produce events go to the encrypted `raw_requests` table when
/// `history.store_raw` is on.
impl shield_core::RequestRecorder for HistorySink {
    fn record(&self, r: &shield_core::AccessRecord) {
        self.log_request(RequestLogEntry {
            request_id: r.request_id,
            ts: r.ts,
            key_id: r.source.key_id.clone(),
            user_id: r.source.user_id.clone(),
            // A client a trusted proxy did not name: the address in
            // `client_ip` is the proxy's, so the record holds none.
            client_ip: (!r.source.client_unknown()).then_some(r.source.client_ip),
            model: r.model.clone(),
            path: Some(r.path.clone()),
            prompt_tokens: r.prompt_tokens,
            completion_tokens: r.completion_tokens,
            latency_ms: Some(r.latency_ms),
            status: Some(r.status),
            verdict: r.verdict.as_str().to_string(),
        });
    }

    fn stores_raw(&self) -> bool {
        self.raw_enabled
    }

    fn store_raw(&self, request_id: Uuid, body: &[u8]) {
        if let Err(e) = HistorySink::store_raw(self, request_id, body) {
            if let Some(suppressed) = self.drop_log.admit() {
                tracing::warn!(
                    %request_id,
                    error = %e,
                    suppressed,
                    "raw request body not stored"
                );
            }
        }
    }
}

#[async_trait]
impl EventSink for HistorySink {
    fn name(&self) -> &'static str {
        "history"
    }

    /// Never blocks: a full or closed queue drops the event (counted), and
    /// the warning is rate limited so a flood cannot flood the logs too.
    async fn publish(&self, event: &SecurityEvent) {
        if let Err(e) = self.try_record(event) {
            if let Some(suppressed) = self.drop_log.admit() {
                tracing::warn!(
                    event_id = %event.id,
                    error = %e,
                    suppressed,
                    dropped_total = self.stats.dropped.load(Ordering::Relaxed),
                    "history events dropped"
                );
            }
        }
    }
}

/// Owns the background tasks. Call [`HistoryHandle::shutdown`] for a clean
/// stop (drains the queue).
pub struct HistoryHandle {
    tx: mpsc::Sender<WriteCmd>,
    log_tx: mpsc::Sender<LogCmd>,
    stats: Arc<Stats>,
    integrity: Arc<Integrity>,
    writer: JoinHandle<()>,
    writer_stop: watch::Sender<bool>,
    /// Stops the integrity, maintenance, retention and log-writer tasks.
    aux_stop: watch::Sender<bool>,
    aux_tasks: Vec<JoinHandle<()>>,
    /// PostgreSQL: this instance's hold on the database, given up last.
    lease: Option<Arc<pg::Lease>>,
}

impl HistoryHandle {
    pub async fn shutdown(self) {
        // Access records already queued are written first, so the final
        // checkpoint covers them too.
        let (ltx, lrx) = oneshot::channel();
        if self.log_tx.send(LogCmd::Flush(ltx)).await.is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(10), lrx).await;
        }
        // Integrity / maintenance / retention / request-log tasks next (no
        // checkpoint racing the drain).
        let _ = self.aux_stop.send(true);
        // Write everything queued, verify what was written, then let the
        // writer sign the final checkpoint of exactly those heads.
        let (ftx, frx) = oneshot::channel();
        self.stats.queue_depth.fetch_add(1, Ordering::Relaxed);
        if self.tx.send(WriteCmd::Flush(ftx)).await.is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(30), frx).await;
        } else {
            self.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
        }
        let final_heads = match tokio::time::timeout(
            Duration::from_secs(30),
            self.integrity.verify_incremental(),
        )
        .await
        {
            Ok(Ok(rep)) if rep.ok => Some(rep.heads),
            _ => None,
        };
        let (done_tx, done_rx) = oneshot::channel();
        self.stats.queue_depth.fetch_add(1, Ordering::Relaxed);
        let sent = self
            .tx
            .send(WriteCmd::Shutdown {
                final_heads,
                done: done_tx,
            })
            .await
            .is_ok();
        if sent
            && tokio::time::timeout(Duration::from_secs(30), done_rx)
                .await
                .is_err()
        {
            tracing::warn!("history writer did not stop within 30s");
        }
        let _ = self.writer_stop.send(true);
        let _ = self.writer.await;
        for t in self.aux_tasks {
            let _ = t.await;
        }
        if let Some(lease) = self.lease {
            lease.release().await;
        }
    }
}

/// Opens the history DB from config and spawns the writer.
pub async fn start(cfg: &HistoryConfig) -> Result<(Arc<HistorySink>, HistoryHandle), HistoryError> {
    start_with(cfg, HistoryOptions::default()).await
}

/// Why the durable store could not be opened.
enum OpenError {
    /// The operator configuration is invalid: refuse to start.
    Config(String),
    /// Anything else (I/O, locks, corruption, key files): degrade.
    Unavailable(String),
}

const MAX_RETENTION_DAYS: u32 = MAX_QUERY_DAYS;

/// Health task name of the periodic retention run.
pub const RETENTION_TASK: &str = "history_retention";

fn clamp_days(name: &str, v: u32) -> u32 {
    if v == 0 {
        tracing::warn!(
            "history.retention.{name} = 0 is not supported (it would delete every row each hour); using 1 day"
        );
        1
    } else if v > MAX_RETENTION_DAYS {
        tracing::warn!(
            "history.retention.{name} = {v} is out of range; using {MAX_RETENTION_DAYS} days"
        );
        MAX_RETENTION_DAYS
    } else {
        v
    }
}

fn clamp_retention(r: &RetentionConfig) -> (u32, u32) {
    (
        clamp_days("events_days", r.events_days),
        clamp_days("request_log_days", r.request_log_days),
    )
}

/// [`start`] with extra options (node name, admin URL, clock, ...).
///
/// Returns quickly and degrades instead of failing: when the database,
/// its directory or a key file is unusable (missing and not creatable,
/// corrupt, locked, read-only, failed migration, empty key file next to
/// chained rows, key file writable by others, ...), history runs on a
/// bounded in-memory store (webhooks still work, blocks live in memory
/// only), the problem is logged once and reported as `system.degraded`,
/// and [`HistorySink::status`] shows it. Only an invalid configuration is
/// an error.
pub async fn start_with(
    cfg: &HistoryConfig,
    opts: HistoryOptions,
) -> Result<(Arc<HistorySink>, HistoryHandle), HistoryError> {
    if cfg.store_raw && cfg.raw_encryption_key_file.is_none() {
        return Err(HistoryError::Config(
            "history.store_raw requires history.raw_encryption_key_file".into(),
        ));
    }
    let (events_days, request_log_days) = clamp_retention(&cfg.retention);
    let stats = Arc::new(Stats::default());
    let health = Health::new();
    let (tx, rx) = mpsc::channel(opts.queue_capacity.max(1));
    let (block_tx, block_rx) = mpsc::channel(opts.block_queue_capacity.max(1));
    let (log_tx, log_rx) = mpsc::channel(opts.request_log_capacity.max(1));
    let rx = Arc::new(AsyncMutex::new(rx));
    let block_rx = Arc::new(AsyncMutex::new(block_rx));
    let log_rx = Arc::new(AsyncMutex::new(log_rx));
    let cx = RowContext {
        node: opts.node.clone(),
        admin_base_url: opts.admin_base_url.clone(),
        trusted_proxies: opts.trusted_proxies.clone(),
    };
    let sqlite_file = db::sqlite_file_path(&cfg.url).map(|p| p.to_path_buf());
    let deadline = tokio::time::Instant::now() + opts.startup_timeout;
    let timed_out = || {
        format!(
            "opening the history database took longer than {}s (locked, or very slow storage)",
            opts.startup_timeout.as_secs_f32()
        )
    };

    // Durable store and its first writer, within the start-up budget.
    let mut degraded_reason = None;
    let mut durable = None;
    let mut lease = None;
    match tokio::time::timeout_at(deadline, open_durable(cfg, &opts)).await {
        Err(_) => degraded_reason = Some(timed_out()),
        Ok(Err(OpenError::Config(m))) => return Err(HistoryError::Config(m)),
        Ok(Err(OpenError::Unavailable(m))) => degraded_reason = Some(m),
        Ok(Ok((store, raw_enabled, held))) => {
            lease = held;
            let integrity =
                Integrity::new(store.clone(), health.clone(), tx.clone(), stats.clone());
            let deps = WriterDeps {
                store: store.clone(),
                cx: cx.clone(),
                stats: stats.clone(),
                health: health.clone(),
                integrity: integrity.clone(),
                retention: Retention {
                    events_days,
                    request_log_days,
                    max_events: None,
                },
                raw_enabled,
                sqlite: sqlite_file.is_some(),
            };
            match tokio::time::timeout_at(deadline, Writer::new(deps.clone(), true)).await {
                Ok(Ok(w)) => durable = Some((deps, w)),
                Ok(Err(e)) => {
                    degraded_reason = Some(format!("cannot read the history database: {e}"));
                    store.close().await;
                }
                Err(_) => {
                    degraded_reason = Some(timed_out());
                    store.close().await;
                }
            }
            if durable.is_none() {
                if let Some(l) = lease.take() {
                    l.release().await;
                }
            }
        }
    }
    let persistent = durable.is_some();
    let (deps, first_writer) = match durable {
        Some(x) => x,
        None => {
            let reason = degraded_reason.clone().unwrap_or_default();
            tracing::error!(
                reason = %reason,
                "HISTORY DEGRADED: the history database is unavailable; Shield keeps serving, \
                 security events are kept only in a bounded in-memory store (webhooks still \
                 work) and blocks only in memory. Fix the problem and restart Shield."
            );
            let store = HistoryStore::connect(
                "sqlite::memory:",
                StoreOptions {
                    max_connections: 1,
                    cipher: None,
                    chain_key: Some(ChainKey::random()?),
                    checkpoint_file: None,
                    clock: opts.clock.clone(),
                },
            )
            .await?;
            let integrity =
                Integrity::new(store.clone(), health.clone(), tx.clone(), stats.clone());
            let deps = WriterDeps {
                store,
                cx: cx.clone(),
                stats: stats.clone(),
                health: health.clone(),
                integrity,
                retention: Retention {
                    events_days,
                    request_log_days,
                    max_events: Some(opts.memory_fallback_events.max(100)),
                },
                raw_enabled: false,
                // Not file-backed: nothing to make durable.
                sqlite: false,
            };
            let w = Writer::new(deps.clone(), true).await?;
            (deps, w)
        }
    };
    let store = deps.store.clone();
    let integrity = deps.integrity.clone();
    let reporter = Reporter {
        health: health.clone(),
        tx: tx.clone(),
        stats: stats.clone(),
    };

    let (writer_stop, writer_stop_rx) = watch::channel(false);
    let (aux_stop, aux_stop_rx) = watch::channel(false);
    let writer = {
        let first = Arc::new(std::sync::Mutex::new(Some(first_writer)));
        let (deps, rx, block_rx) = (deps.clone(), rx.clone(), block_rx.clone());
        supervise(
            "history_writer",
            health.clone(),
            writer_stop_rx,
            move || {
                let first = first.lock().unwrap_or_else(|e| e.into_inner()).take();
                let (deps, rx, block_rx) = (deps.clone(), rx.clone(), block_rx.clone());
                async move {
                    let w = match first {
                        Some(w) => w,
                        None => Writer::new(deps, false)
                            .await
                            .map_err(|e| format!("cannot restart the history writer: {e}"))?,
                    };
                    w.run(rx, block_rx).await
                }
            },
        )
    };
    let mut aux_tasks = Vec::new();
    {
        let (store, stats, health2) = (store.clone(), stats.clone(), health.clone());
        aux_tasks.push(supervise(
            "history_request_log",
            health.clone(),
            aux_stop_rx.clone(),
            move || {
                writer::run_request_log_writer(
                    store.clone(),
                    log_rx.clone(),
                    stats.clone(),
                    health2.clone(),
                )
            },
        ));
    }
    {
        let (integrity, every) = (integrity.clone(), opts.checkpoint_interval);
        aux_tasks.push(supervise(
            "history_integrity",
            health.clone(),
            aux_stop_rx.clone(),
            move || integrity.clone().run(every),
        ));
    }
    if let Some(lease) = &lease {
        let (lease, reporter) = (lease.clone(), reporter.clone());
        aux_tasks.push(supervise(
            pg::OWNER_COMPONENT,
            health.clone(),
            aux_stop_rx.clone(),
            move || {
                let reporter = reporter.clone();
                lease.clone().watch(move |r| match r {
                    Ok(()) => reporter.recovered(pg::OWNER_COMPONENT),
                    Err(why) => reporter.degraded(pg::OWNER_COMPONENT, &why, Severity::Critical),
                })
            },
        ));
    }
    if let (true, Some(every), Some(db_path)) =
        (persistent, opts.maintenance_interval, sqlite_file.clone())
    {
        let m = Maintenance {
            store: store.clone(),
            reporter: reporter.clone(),
            db_path,
            max_db_bytes: cfg.max_db_mb.saturating_mul(1024 * 1024),
            min_free_bytes: cfg.min_free_disk_mb.saturating_mul(1024 * 1024),
            min_free_pct: cfg.min_free_disk_pct.min(100),
            every,
        };
        aux_tasks.push(supervise(
            "history_maintenance",
            health.clone(),
            aux_stop_rx.clone(),
            move || m.clone().run(),
        ));
    }

    let sink = Arc::new(HistorySink {
        tx: tx.clone(),
        block_tx,
        log_tx: log_tx.clone(),
        store,
        stats: stats.clone(),
        raw_enabled: deps.raw_enabled,
        persistent,
        reporter: reporter.clone(),
        integrity: integrity.clone(),
        drop_log: LogThrottle::new(Duration::from_secs(10)),
        block_drop_log: LogThrottle::new(Duration::from_secs(10)),
    });
    // Periodic retention, supervised like the other history tasks
    // (restarted with back-off after a panic, visible in the status).
    if let Some(every) = opts.retention_interval {
        let weak = Arc::downgrade(&sink);
        aux_tasks.push(supervise(
            RETENTION_TASK,
            health.clone(),
            aux_stop_rx.clone(),
            move || {
                let weak = weak.clone();
                async move {
                    let mut iv = tokio::time::interval(every);
                    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        iv.tick().await;
                        let Some(sink) = weak.upgrade() else {
                            return Ok(());
                        };
                        let _ = sink.run_retention();
                    }
                }
            },
        ));
    }
    if let Some(reason) = degraded_reason {
        reporter.degraded(
            "history",
            &format!(
                "{reason}; security events are kept only in a bounded in-memory store (webhooks \
                 still work) and blocks only in memory until Shield restarts with a working \
                 history database"
            ),
            Severity::Critical,
        );
    }
    Ok((
        sink,
        HistoryHandle {
            tx,
            log_tx,
            stats,
            integrity,
            writer,
            writer_stop,
            aux_stop,
            aux_tasks,
            lease,
        },
    ))
}

/// Free-disk watermark, database size cap and WAL truncation.
#[derive(Clone)]
struct Maintenance {
    store: HistoryStore,
    reporter: Reporter,
    db_path: PathBuf,
    max_db_bytes: u64,
    min_free_bytes: u64,
    min_free_pct: u8,
    every: Duration,
}

/// Health component of the free-disk watermark.
const DISK_COMPONENT: &str = "history_disk";

/// Health component of the database size cap (`history.max_db_mb`).
const SIZE_COMPONENT: &str = "history_db_size";

/// Maintenance ticks without a new trim after one could not help.
const TRIM_PAUSE_TICKS: u32 = 20;

/// `history.max_db_mb` state carried between maintenance ticks.
#[derive(Default)]
struct TrimState {
    /// The trim the writer has not answered yet (at most one) and the
    /// fraction it asked for.
    in_flight: Option<(oneshot::Receiver<Option<TrimOutcome>>, f64)>,
    /// Set while trimming is stopped because the last trim could not help.
    paused: Option<TrimPause>,
}

/// When trimming may resume (both conditions must hold).
struct TrimPause {
    /// Not before this instant.
    until: Option<tokio::time::Instant>,
    /// Nor before the bytes in use grew past this (new rows arrived).
    grow_past: u64,
}

impl Maintenance {
    async fn run(self) -> Result<(), String> {
        let mut iv = tokio::time::interval(self.every);
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_truncate = tokio::time::Instant::now();
        let mut trim = TrimState::default();
        loop {
            iv.tick().await;
            self.check_disk();
            self.enforce_size_cap(&mut trim).await;
            if last_truncate.elapsed() >= Duration::from_secs(3600) {
                last_truncate = tokio::time::Instant::now();
                if let Err(e) = db::wal_checkpoint(self.store.pool(), "TRUNCATE").await {
                    tracing::debug!(error = %e, "WAL truncation skipped");
                }
            }
        }
    }

    /// `history.max_db_mb`: has the writer remove the oldest rows while the
    /// database is above the cap. One trim at a time: the size is measured
    /// again only after the writer answered the previous trim, so trims
    /// queued behind a backlog cannot stack up and erase the history. When
    /// trimming cannot help (the floor of newest events is reached, nothing
    /// is removable, the space is mostly other data, or the run failed),
    /// trimming pauses, the cap is reported as degraded and the free-disk
    /// watermark is what protects the volume. Never blocks the writer queue.
    async fn enforce_size_cap(&self, st: &mut TrimState) {
        if self.max_db_bytes == 0 {
            return;
        }
        let mut answered = None;
        if let Some((rx, fraction)) = st.in_flight.as_mut() {
            match rx.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) => return,
                // Dropped unanswered (writer restarted): measure again.
                Err(oneshot::error::TryRecvError::Closed) => {}
                Ok(outcome) => answered = Some((outcome, *fraction)),
            }
            st.in_flight = None;
        }
        let used = match db::sqlite_used_bytes(self.store.pool()).await {
            Ok(used) => used,
            Err(e) => {
                tracing::debug!(error = %e, "cannot measure the history database");
                return;
            }
        };
        if used <= self.max_db_bytes {
            st.paused = None;
            self.reporter.recovered(SIZE_COMPONENT);
            return;
        }
        let now = tokio::time::Instant::now();
        if let Some(p) = &st.paused {
            if p.until.is_some_and(|t| now < t) || used <= p.grow_past {
                return;
            }
            st.paused = None;
        }
        let max_mb = self.max_db_bytes / (1024 * 1024);
        if let Some((outcome, fraction)) = answered {
            // Why trimming stops, and the size it must grow past to resume.
            let stop = match outcome {
                None => Some((
                    "removing the oldest rows failed (see the error log)".to_string(),
                    0,
                )),
                // Retried after the pause: rows age past the floor.
                Some(o) if o.at_floor || o.removed() == 0 => Some((
                    format!(
                        "early retention reached its floor: the newest max({TRIM_KEEP_EVENTS}, \
                         10%) events and everything from the last {} min are never removed early",
                        TRIM_MIN_AGE_MS / 60_000
                    ),
                    0,
                )),
                // Pointless to retry before new rows arrive.
                Some(o) if self.trimming_cannot_fit(&o, fraction) => Some((
                    "removing the oldest events and request logs frees too little to get under \
                     it (most of the space is other data: block history, admin log, indexes)"
                        .to_string(),
                    used.saturating_add(used / 10),
                )),
                Some(_) => None,
            };
            if let Some((why, grow_past)) = stop {
                self.reporter.degraded(
                    SIZE_COMPONENT,
                    &format!(
                        "the history database is above history.max_db_mb ({max_mb} MiB) and {why}; \
                         trimming is paused and retried later, the free-disk watermark \
                         (history.min_free_disk_mb / min_free_disk_pct) still protects the volume. \
                         Raise history.max_db_mb or shorten history.retention"
                    ),
                    Severity::High,
                );
                st.paused = Some(TrimPause {
                    until: now.checked_add(self.every.saturating_mul(TRIM_PAUSE_TICKS)),
                    grow_past,
                });
                return;
            }
        }
        let target = self.max_db_bytes as f64 * 0.9;
        let fraction = ((used as f64 - target) / used as f64).clamp(0.01, 0.5);
        tracing::warn!(
            used_mb = used / (1024 * 1024),
            max_db_mb = max_mb,
            "history database above history.max_db_mb; removing the oldest rows"
        );
        let (reply, rx) = oneshot::channel();
        let stats = &self.reporter.stats;
        stats.queue_depth.fetch_add(1, Ordering::Relaxed);
        if self
            .reporter
            .tx
            .try_send(WriteCmd::Trim { fraction, reply })
            .is_err()
        {
            // Queue full: try again on a later tick.
            stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        st.in_flight = Some((rx, fraction));
    }

    /// True when even removing every old row would leave the database above
    /// the cap, extrapolated from what removing `fraction` of them freed.
    fn trimming_cannot_fit(&self, o: &TrimOutcome, fraction: f64) -> bool {
        if o.used_before == 0 {
            return false;
        }
        let freed = o.used_before.saturating_sub(o.used_after) as f64;
        o.used_before as f64 - freed / fraction.max(0.01) > self.max_db_bytes as f64
    }

    fn check_disk(&self) {
        if self.min_free_bytes == 0 {
            return;
        }
        let Some((free, total)) = fsutil::disk_space(&self.db_path) else {
            return;
        };
        let mut threshold = self.min_free_bytes;
        if self.min_free_pct > 0 {
            threshold = threshold.min(total / 100 * u64::from(self.min_free_pct));
        }
        let health = &self.reporter.health;
        let low = health.disk_low();
        let mib = |b: u64| b / (1024 * 1024);
        if !low && free < threshold {
            health.disk_low.store(true, Ordering::Relaxed);
            self.reporter.degraded(
                DISK_COMPONENT,
                &format!(
                    "free space on the history volume is {} MiB, below the {} MiB watermark \
                     (history.min_free_disk_mb / min_free_disk_pct): non-critical events, request \
                     logs and raw bodies are not recorded until space is freed; high/critical \
                     events, blocks and audit rows still are",
                    mib(free),
                    mib(threshold)
                ),
                Severity::High,
            );
        } else if low && free >= threshold.saturating_add(threshold / 10) {
            health.disk_low.store(false, Ordering::Relaxed);
            self.reporter.recovered(DISK_COMPONENT);
        }
    }
}

/// Opens the durable store: key files, data directory, connection,
/// migrations. Returns the store and whether raw bodies can be stored.
async fn open_durable(
    cfg: &HistoryConfig,
    opts: &HistoryOptions,
) -> Result<(HistoryStore, bool, Option<Arc<pg::Lease>>), OpenError> {
    let unavailable = |e: HistoryError| OpenError::Unavailable(e.to_string());
    let postgres = shield_config::PostgresUrl::is_postgres(&cfg.url);
    if postgres && !cfg!(feature = "postgres") {
        return Err(OpenError::Config(
            "PostgreSQL URL given but shield-history was built without the `postgres` feature"
                .into(),
        ));
    }
    // Holds the database password (history.password_file): never shown.
    let url = pg::connect_url(cfg).map_err(classify)?;
    let raw_key = match &cfg.raw_encryption_key_file {
        Some(p) => Some(crypto::load_key_file(p).map_err(unavailable)?),
        None => None,
    };
    let cipher = raw_key.as_ref().map(Cipher::new);
    let chain_key = match resolve_chain_key(cfg, opts, raw_key.as_ref())? {
        KeySource::Ready(k) => k,
        KeySource::Invalid(path, msg) => {
            // Replace it only if nothing was chained with the lost key.
            let pool = db::connect(&url, 1).await.map_err(classify)?;
            let has_rows = db_has_chained_rows(&pool).await.map_err(unavailable);
            pool.close().await;
            if has_rows? {
                return Err(OpenError::Unavailable(format!(
                    "{msg}, but the history database already holds audit rows chained with the \
                     original key. The key file was left untouched: restore it from a backup and \
                     restart (or move the database aside to start a new chain)"
                )));
            }
            ChainKey::new(crypto::replace_chain_key(&path).map_err(unavailable)?)
        }
    };
    // PostgreSQL: this instance's database alone, before anything in it
    // is read or written (see `pg`).
    let lease = if postgres {
        let since = clock::fmt_ts(opts.clock.now());
        let l = pg::Lease::acquire(&url, &chain_key, &opts.node, since)
            .await
            .map_err(OpenError::Unavailable)?;
        Some(Arc::new(l))
    } else {
        None
    };
    let release = |lease: &Option<Arc<pg::Lease>>| {
        let lease = lease.clone();
        async move {
            if let Some(l) = lease {
                l.release().await;
            }
        }
    };
    let store = match HistoryStore::connect(
        &url,
        StoreOptions {
            max_connections: opts.max_connections,
            cipher: cipher.clone(),
            chain_key: Some(chain_key),
            checkpoint_file: checkpoint_file_path(cfg, opts),
            clock: opts.clock.clone(),
        },
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            release(&lease).await;
            return Err(classify(e));
        }
    };
    if let Some(l) = &lease {
        if let Err(e) = l.claim(store.pool()).await {
            store.close().await;
            release(&lease).await;
            return Err(classify(e));
        }
    }
    Ok((store, cfg.store_raw && cipher.is_some(), lease))
}

/// Config errors from `db::connect` (unsupported URL / missing feature)
/// refuse start-up; everything else degrades.
fn classify(e: HistoryError) -> OpenError {
    match e {
        HistoryError::Config(m) => OpenError::Config(m),
        HistoryError::Db(e) => OpenError::Unavailable(format!("history database: {e}")),
        other => OpenError::Unavailable(other.to_string()),
    }
}

/// True when any chain has rows or a retention anchor.
async fn db_has_chained_rows(pool: &sqlx::AnyPool) -> Result<bool, HistoryError> {
    for sql in [
        "SELECT 1 AS x FROM events LIMIT 1",
        "SELECT 1 AS x FROM meta WHERE key LIKE 'chain_anchor%' OR key = 'chain_checkpoint' LIMIT 1",
        "SELECT 1 AS x FROM block_history WHERE seq IS NOT NULL LIMIT 1",
        "SELECT 1 AS x FROM admin_access_log WHERE seq IS NOT NULL LIMIT 1",
        "SELECT 1 AS x FROM request_log WHERE seq IS NOT NULL LIMIT 1",
    ] {
        if sqlx::query(sql).fetch_optional(pool).await?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Where the latest signed checkpoint is kept outside the database: next to
/// the chain key (`<key file>.checkpoint`); with a key derived from the
/// raw-body key, next to the SQLite file. `None` for in-memory databases.
fn checkpoint_file_path(cfg: &HistoryConfig, opts: &HistoryOptions) -> Option<PathBuf> {
    let base = match &opts.chain_key_file {
        Some(p) => p.clone(),
        None => {
            let mut name = db::sqlite_file_path(&cfg.url)?.as_os_str().to_owned();
            name.push(".chain.key");
            PathBuf::from(name)
        }
    };
    let mut name = base.into_os_string();
    name.push(".checkpoint");
    Some(PathBuf::from(name))
}

enum KeySource {
    Ready(ChainKey),
    /// The key file exists but holds no key.
    Invalid(PathBuf, String),
}

fn key_file_source(p: &std::path::Path) -> Result<KeySource, OpenError> {
    match crypto::load_or_create_chain_key(p) {
        Ok(crypto::KeyFileState::Loaded(k) | crypto::KeyFileState::Created(k)) => {
            Ok(KeySource::Ready(ChainKey::new(k)))
        }
        Ok(crypto::KeyFileState::Invalid(msg)) => Ok(KeySource::Invalid(p.to_path_buf(), msg)),
        Err(e) => Err(OpenError::Unavailable(e.to_string())),
    }
}

/// The key file next to a SQLite database file (`<db>.chain.key`).
fn chain_key_beside_db(cfg: &HistoryConfig) -> Option<PathBuf> {
    let mut name = db::sqlite_file_path(&cfg.url)?.as_os_str().to_owned();
    name.push(".chain.key");
    Some(PathBuf::from(name))
}

/// Chain key: dedicated key file, else the key file that already exists
/// next to the SQLite database file, else derived from the raw-body key,
/// else a new key file next to the database, else (in-memory) random.
///
/// A key file that exists next to the database is the key the existing
/// rows were chained with, so it stays the chain key when a raw-body key
/// is configured later (`history.raw_encryption_key_file`, to turn on
/// `history.store_raw`): switching to a key derived from the raw-body key
/// at that point would make every existing row fail verification and
/// report an intact audit trail as tampered with. A database that was
/// started with a raw-body key has no key file and keeps the derived key.
fn resolve_chain_key(
    cfg: &HistoryConfig,
    opts: &HistoryOptions,
    raw_key: Option<&[u8; 32]>,
) -> Result<KeySource, OpenError> {
    if let Some(p) = &opts.chain_key_file {
        return key_file_source(p);
    }
    if let Some(p) = chain_key_beside_db(cfg).filter(|p| p.exists()) {
        if raw_key.is_some() {
            tracing::info!(
                path = %p.display(),
                "the audit chain keeps the key file it was started with; \
                 history.raw_encryption_key_file encrypts stored raw bodies only"
            );
        }
        return key_file_source(&p);
    }
    if let Some(k) = raw_key {
        return Ok(KeySource::Ready(ChainKey::derive_from(k)));
    }
    if cfg.url.contains(":memory:") {
        return ChainKey::random()
            .map(KeySource::Ready)
            .map_err(|e| OpenError::Unavailable(e.to_string()));
    }
    if let Some(p) = chain_key_beside_db(cfg) {
        tracing::warn!(
            path = %p.display(),
            "no dedicated audit chain key configured; using a key file next to the database \
             (keep the key off the database host to make the chain tamper-evident against DB-level access)"
        );
        return key_file_source(&p);
    }
    Err(OpenError::Config(
        "the audit chain needs a key: set history.raw_encryption_key_file or a chain key file"
            .into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The free-disk watermark pauses and resumes on its own (with
    /// hysteresis), raising and clearing the degraded state.
    #[tokio::test]
    async fn disk_watermark_pauses_and_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let store = HistoryStore::connect("sqlite::memory:", StoreOptions::default())
            .await
            .unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let health = Health::new();
        let mut m = Maintenance {
            store,
            reporter: Reporter {
                health: health.clone(),
                tx,
                stats: Arc::new(Stats::default()),
            },
            db_path: dir.path().join("h.db"),
            max_db_bytes: 0,
            min_free_bytes: u64::MAX,
            min_free_pct: 0,
            every: Duration::from_secs(30),
        };
        m.check_disk();
        assert!(health.disk_low());
        assert!(health.is_degraded(DISK_COMPONENT));
        assert!(matches!(rx.try_recv(), Ok(WriteCmd::Degraded { .. })));
        // Still low: reported once only.
        m.check_disk();
        assert!(rx.try_recv().is_err());
        // Space is back: resume automatically.
        m.min_free_bytes = 1;
        m.check_disk();
        assert!(!health.disk_low());
        assert!(!health.is_degraded(DISK_COMPONENT));
    }

    /// `history.max_db_mb` against a writer that has not answered yet:
    /// however many ticks measure the database above the cap, one trim is
    /// in flight; a dropped trim is replaced; trimming stops (reported) at
    /// the floor or when it cannot fit, and stays stopped.
    #[tokio::test]
    async fn size_cap_keeps_one_trim_in_flight_and_stops_when_it_cannot_help() {
        let dir = tempfile::tempdir().unwrap();
        let store = HistoryStore::connect("sqlite::memory:", StoreOptions::default())
            .await
            .unwrap();
        let (tx, mut rx) = mpsc::channel(64);
        let health = Health::new();
        let m = Maintenance {
            store,
            reporter: Reporter {
                health: health.clone(),
                tx,
                stats: Arc::new(Stats::default()),
            },
            db_path: dir.path().join("h.db"),
            // Always above the cap.
            max_db_bytes: 1,
            min_free_bytes: 0,
            min_free_pct: 0,
            every: Duration::from_secs(30),
        };
        let mut st = TrimState::default();
        let next_trim = |rx: &mut mpsc::Receiver<WriteCmd>| {
            let mut trims = Vec::new();
            while let Ok(cmd) = rx.try_recv() {
                if let WriteCmd::Trim { reply, .. } = cmd {
                    trims.push(reply);
                }
            }
            assert!(trims.len() <= 1, "{} trims in flight", trims.len());
            trims.pop()
        };
        for _ in 0..50 {
            m.enforce_size_cap(&mut st).await;
        }
        let reply = next_trim(&mut rx).expect("a trim");
        // Dropped unanswered (writer restart): a new one replaces it.
        drop(reply);
        for _ in 0..50 {
            m.enforce_size_cap(&mut st).await;
        }
        let reply = next_trim(&mut rx).expect("a new trim");
        // Progress that would fit under the cap: trim again.
        let used = db::sqlite_used_bytes(m.store.pool()).await.unwrap();
        let fits = TrimOutcome {
            events_removed: 10,
            used_before: used.saturating_mul(2),
            used_after: used,
            ..Default::default()
        };
        reply.send(Some(fits)).unwrap();
        m.enforce_size_cap(&mut st).await;
        let reply = next_trim(&mut rx).expect("a trim after progress");
        // Floor reached: stop, report, and send nothing while paused.
        let floor = TrimOutcome {
            at_floor: true,
            ..fits
        };
        reply.send(Some(floor)).unwrap();
        for _ in 0..50 {
            m.enforce_size_cap(&mut st).await;
        }
        assert!(next_trim(&mut rx).is_none());
        assert!(health.is_degraded(SIZE_COMPONENT));
        // After the pause, one more try; it cannot fit (freed nothing
        // useful): stopped until the database grows, however long.
        st.paused.as_mut().unwrap().until = None;
        m.enforce_size_cap(&mut st).await;
        let reply = next_trim(&mut rx).expect("a retry after the pause");
        let useless = TrimOutcome {
            events_removed: 10,
            used_before: used,
            used_after: used,
            ..Default::default()
        };
        reply.send(Some(useless)).unwrap();
        m.enforce_size_cap(&mut st).await;
        st.paused.as_mut().unwrap().until = None;
        for _ in 0..50 {
            m.enforce_size_cap(&mut st).await;
        }
        assert!(next_trim(&mut rx).is_none());
        let snap = health.snapshot();
        let d = snap.degraded.iter().find(|d| d.component == SIZE_COMPONENT);
        assert!(d.unwrap().reason.contains("other data"), "{d:?}");
    }

    #[test]
    fn retention_days_are_clamped() {
        let r = RetentionConfig {
            events_days: 0,
            request_log_days: u32::MAX,
        };
        assert_eq!(clamp_retention(&r), (1, MAX_RETENTION_DAYS));
        let r = RetentionConfig::default();
        assert_eq!(clamp_retention(&r), (365, 90));
    }
}
