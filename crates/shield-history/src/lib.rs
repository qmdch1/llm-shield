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
pub mod model;
pub mod record;
mod store;
mod writer;

use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ipnet::IpNet;
use shield_config::HistoryConfig;
use shield_core::{EventSink, SecurityEvent};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use uuid::Uuid;

pub use chain::{ChainHead, Checkpoint, TableReport};
pub use clock::{Clock, ManualClock, SharedClock, SystemClock, TokioClock};
pub use crypto::{ChainKey, Cipher};
pub use model::*;
pub use record::{RowContext, GENESIS_HASH};
pub use store::{config_target_id, normalize_event_id, HistoryStore, StoreOptions};
pub use writer::{raw_ref_for, DigestRecord, CHECKPOINT_EVENT, DEGRADED_EVENT};

use writer::{LogCmd, WriteCmd, Writer};

#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("crypto error: {0}")]
    Crypto(String),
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
    /// Events dropped because the queue was full or closed.
    pub dropped: AtomicU64,
    /// Events dropped after repeated database write failures.
    pub write_failures: AtomicU64,
    /// Request-log rows dropped (queue full or write failure).
    pub request_log_dropped: AtomicU64,
}

/// Snapshot of [`Stats`] (serializable for the admin API).
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct StatsSnapshot {
    pub queue_depth: i64,
    pub enqueued: u64,
    pub dropped: u64,
    pub write_failures: u64,
    pub request_log_dropped: u64,
}

impl Stats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            queue_depth: self.queue_depth.load(Ordering::Relaxed),
            enqueued: self.enqueued.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            write_failures: self.write_failures.load(Ordering::Relaxed),
            request_log_dropped: self.request_log_dropped.load(Ordering::Relaxed),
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
    pub max_connections: u32,
    /// Node name in webhook payloads (`notify.node`).
    pub node: String,
    /// Base URL of the admin API, used for `history_url` / `release_url`.
    pub admin_base_url: Option<String>,
    /// Used to mark `forwarded_chain` entries as trusted.
    pub trusted_proxies: Vec<IpNet>,
    /// How often retention runs (`None` disables the periodic run).
    pub retention_interval: Option<Duration>,
    /// How often a signed chain checkpoint is emitted when the chains
    /// changed (`None` disables the periodic run; one is still written at
    /// shutdown).
    pub checkpoint_interval: Option<Duration>,
    /// Dedicated HMAC key file of the audit chains (created with mode 0600
    /// when missing; must not be group/world accessible). When `None`, the
    /// key is derived from `history.raw_encryption_key_file`, else a
    /// `<db file>.chain.key` next to a SQLite database is used.
    pub chain_key_file: Option<PathBuf>,
    pub clock: SharedClock,
}

impl Default for HistoryOptions {
    fn default() -> Self {
        Self {
            queue_capacity: 10_000,
            request_log_capacity: 10_000,
            max_connections: 8,
            node: "shield".into(),
            admin_base_url: None,
            trusted_proxies: Vec::new(),
            retention_interval: Some(Duration::from_secs(3600)),
            checkpoint_interval: Some(Duration::from_secs(900)),
            chain_key_file: None,
            clock: Arc::new(SystemClock),
        }
    }
}

/// [`EventSink`] that enqueues events for the writer task. Also the write
/// API for block changes, digests, request logs and raw bodies, so all
/// chained writes go through one ordered queue.
pub struct HistorySink {
    tx: mpsc::Sender<WriteCmd>,
    log_tx: mpsc::Sender<LogCmd>,
    store: HistoryStore,
    stats: Arc<Stats>,
    raw_enabled: bool,
}

impl std::fmt::Debug for HistorySink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistorySink")
            .field("stats", &self.stats.snapshot())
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
        Ok(())
    }

    /// Queues a block mutation (`active_blocks` + `block_history`).
    pub fn record_block(&self, op: BlockOp) -> Result<(), HistoryError> {
        self.enqueue(WriteCmd::Block(op))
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

    /// Emits a signed checkpoint of every chain head now (logs, `meta`,
    /// `system.checkpoint` notify event) and returns it once written.
    pub async fn checkpoint(&self) -> Result<Checkpoint, HistoryError> {
        let (tx, rx) = oneshot::channel();
        self.stats.queue_depth.fetch_add(1, Ordering::Relaxed);
        if self
            .tx
            .send(WriteCmd::Checkpoint {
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

    /// Triggers a retention run now.
    pub fn run_retention(&self) -> Result<(), HistoryError> {
        self.enqueue(WriteCmd::Retention)
    }

    /// Waits until everything queued so far has been written.
    pub async fn flush(&self) -> Result<(), HistoryError> {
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

#[async_trait]
impl EventSink for HistorySink {
    fn name(&self) -> &'static str {
        "history"
    }

    async fn publish(&self, event: &SecurityEvent) {
        if let Err(e) = self.try_record(event) {
            tracing::warn!(event_id = %event.id, error = %e, "history event dropped");
        }
    }
}

/// Owns the background tasks. Call [`HistoryHandle::shutdown`] for a clean
/// stop (drains the queue).
pub struct HistoryHandle {
    tx: mpsc::Sender<WriteCmd>,
    stats: Arc<Stats>,
    writer: JoinHandle<()>,
    log_writer: JoinHandle<()>,
    ticker: Option<JoinHandle<()>>,
    checkpoint_ticker: Option<JoinHandle<()>>,
}

impl HistoryHandle {
    pub async fn shutdown(self) {
        for t in [&self.ticker, &self.checkpoint_ticker]
            .into_iter()
            .flatten()
        {
            t.abort();
        }
        let (done_tx, done_rx) = oneshot::channel();
        self.stats.queue_depth.fetch_add(1, Ordering::Relaxed);
        if self.tx.send(WriteCmd::Shutdown(done_tx)).await.is_ok() {
            let _ = done_rx.await;
        }
        let _ = self.writer.await;
        self.log_writer.abort();
    }
}

/// Opens the history DB from config and spawns the writer.
pub async fn start(cfg: &HistoryConfig) -> Result<(Arc<HistorySink>, HistoryHandle), HistoryError> {
    start_with(cfg, HistoryOptions::default()).await
}

/// [`start`] with extra options (node name, admin URL, clock, ...).
pub async fn start_with(
    cfg: &HistoryConfig,
    opts: HistoryOptions,
) -> Result<(Arc<HistorySink>, HistoryHandle), HistoryError> {
    let raw_key = match &cfg.raw_encryption_key_file {
        Some(p) => Some(crypto::load_key_file(p)?),
        None => None,
    };
    let cipher = raw_key.as_ref().map(Cipher::new);
    let chain_key = resolve_chain_key(cfg, &opts, raw_key.as_ref())?;
    if cfg.store_raw && cipher.is_none() {
        return Err(HistoryError::Config(
            "history.store_raw requires history.raw_encryption_key_file".into(),
        ));
    }
    let store = HistoryStore::connect(
        &cfg.url,
        StoreOptions {
            max_connections: opts.max_connections,
            cipher,
            chain_key: Some(chain_key),
            checkpoint_file: checkpoint_file_path(cfg, &opts),
            clock: opts.clock.clone(),
        },
    )
    .await?;
    let stats = Arc::new(Stats::default());
    let cx = RowContext {
        node: opts.node.clone(),
        admin_base_url: opts.admin_base_url.clone(),
        trusted_proxies: opts.trusted_proxies.clone(),
    };
    let writer = Writer::new(
        store.clone(),
        cx,
        stats.clone(),
        cfg.retention.events_days,
        cfg.retention.request_log_days,
        cfg.store_raw,
    )
    .await?;
    let (tx, rx) = mpsc::channel(opts.queue_capacity.max(1));
    let (log_tx, log_rx) = mpsc::channel(opts.request_log_capacity.max(1));
    let writer = tokio::spawn(writer.run(rx));
    let log_writer = tokio::spawn(writer::run_request_log_writer(
        store.clone(),
        log_rx,
        stats.clone(),
    ));
    let sink = Arc::new(HistorySink {
        tx: tx.clone(),
        log_tx,
        store,
        stats: stats.clone(),
        raw_enabled: cfg.store_raw,
    });
    let ticker = opts.retention_interval.map(|every| {
        let weak = Arc::downgrade(&sink);
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(every);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                iv.tick().await;
                let Some(sink) = weak.upgrade() else { return };
                let _ = sink.run_retention();
            }
        })
    });
    let checkpoint_ticker = opts.checkpoint_interval.map(|every| {
        let tx = tx.clone();
        let stats = stats.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(every);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            iv.tick().await;
            loop {
                iv.tick().await;
                stats.queue_depth.fetch_add(1, Ordering::Relaxed);
                let cmd = WriteCmd::Checkpoint {
                    force: false,
                    reply: None,
                };
                if tx.try_send(cmd).is_err() {
                    stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
                    if tx.is_closed() {
                        return;
                    }
                }
            }
        })
    });
    Ok((
        sink,
        HistoryHandle {
            tx,
            stats,
            writer,
            log_writer,
            ticker,
            checkpoint_ticker,
        },
    ))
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

/// Chain key: dedicated key file, else derived from the raw-body key, else
/// a key file next to a SQLite database file, else (in-memory) random.
fn resolve_chain_key(
    cfg: &HistoryConfig,
    opts: &HistoryOptions,
    raw_key: Option<&[u8; 32]>,
) -> Result<ChainKey, HistoryError> {
    if let Some(p) = &opts.chain_key_file {
        return Ok(ChainKey::new(crypto::load_or_create_key_file(p)?));
    }
    if let Some(k) = raw_key {
        return Ok(ChainKey::derive_from(k));
    }
    if cfg.url.contains(":memory:") {
        return Ok(ChainKey::random());
    }
    if let Some(db) = db::sqlite_file_path(&cfg.url) {
        let mut name = db.as_os_str().to_owned();
        name.push(".chain.key");
        let p = PathBuf::from(name);
        tracing::warn!(
            path = %p.display(),
            "no dedicated audit chain key configured; using a key file next to the database \
             (keep the key off the database host to make the chain tamper-evident against DB-level access)"
        );
        return Ok(ChainKey::new(crypto::load_or_create_key_file(&p)?));
    }
    Err(HistoryError::Config(
        "the audit chain needs a key: set history.raw_encryption_key_file or a chain key file"
            .into(),
    ))
}
