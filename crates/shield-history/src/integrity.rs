//! Audit-chain verification off the hot paths.
//!
//! - Start-up and every checkpoint interval: an *incremental* walk (rows
//!   after the newest signed checkpoint head), in a background task on its
//!   own pool connection. Start-up never waits for it and the writer task
//!   never runs it.
//! - Checkpoints are signed only for heads such a walk verified, and only
//!   while verification passes (a truncated chain is never re-anchored).
//! - On demand (admin API): a *full* walk, one at a time and rate limited.
//!
//! A database that is slightly behind its checkpoint file while everything
//! else verifies (the typical result of a power loss before SQLite flushed
//! its WAL) raises one critical alert, keeps the old file as evidence and
//! lets checkpointing resume, instead of failing forever.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shield_core::Severity;
use tokio::sync::{mpsc, watch, Semaphore};

use crate::chain::{CheckpointFile, VerifyMode};
use crate::health::Health;
use crate::record::EVENTS_CHAIN;
use crate::writer::WriteCmd;
use crate::{Checkpoint, HistoryError, HistoryStore, Stats, VerifyReport};

/// Health component of a failing audit chain.
pub(crate) const AUDIT_COMPONENT: &str = "audit_chain";

/// Most rows per chain a database may be behind its checkpoint file for
/// the automatic power-loss recovery; more than that stays a failure.
const ROLLBACK_MAX_ROWS: i64 = 10_000;

/// Full walks: burst and refill interval of the rate limit.
const FULL_BURST: f64 = 3.0;
const FULL_REFILL: Duration = Duration::from_secs(60);

/// Why an on-demand full verification did not run.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("a full audit verification is already running")]
    Busy,
    #[error("full audit verification is rate limited; retry in {retry_after_s}s")]
    RateLimited { retry_after_s: u64 },
    #[error(transparent)]
    Failed(#[from] HistoryError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// Start-up verification has not finished yet.
    Unknown,
    Ok,
    Failed(String),
}

#[derive(Debug)]
struct State {
    incremental: Phase,
    /// A full walk failed (e.g. a modified old row); cleared by a passing
    /// full walk. Blocks checkpoints like an incremental failure.
    full_failed: Option<String>,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

pub(crate) struct Integrity {
    store: HistoryStore,
    health: Arc<Health>,
    tx: mpsc::Sender<WriteCmd>,
    stats: Arc<Stats>,
    state: Mutex<State>,
    run: tokio::sync::Mutex<()>,
    full: Semaphore,
    bucket: Mutex<Bucket>,
    startup_done: watch::Sender<bool>,
}

impl Integrity {
    pub fn new(
        store: HistoryStore,
        health: Arc<Health>,
        tx: mpsc::Sender<WriteCmd>,
        stats: Arc<Stats>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            health,
            tx,
            stats,
            state: Mutex::new(State {
                incremental: Phase::Unknown,
                full_failed: None,
            }),
            run: tokio::sync::Mutex::new(()),
            full: Semaphore::new(1),
            bucket: Mutex::new(Bucket {
                tokens: FULL_BURST,
                last: Instant::now(),
            }),
            startup_done: watch::channel(false).0,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True when a checkpoint may be signed now.
    pub fn checkpoint_allowed(&self) -> bool {
        let s = self.lock();
        s.incremental == Phase::Ok && s.full_failed.is_none()
    }

    /// `ok` / `unknown` / `failed: ...` for the admin status.
    pub fn status(&self) -> (String, Option<String>) {
        let s = self.lock();
        match (&s.incremental, &s.full_failed) {
            (_, Some(r)) | (Phase::Failed(r), None) => ("failed".into(), Some(r.clone())),
            (Phase::Unknown, None) => ("pending".into(), None),
            (Phase::Ok, None) => ("ok".into(), None),
        }
    }

    /// Resolves once the start-up verification finished (or `max` passed).
    pub async fn wait_startup(&self, max: Duration) {
        let mut rx = self.startup_done.subscribe();
        let _ = tokio::time::timeout(max, rx.wait_for(|v| *v)).await;
    }

    fn send(&self, cmd: WriteCmd) {
        self.stats.queue_depth.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(cmd).is_err() {
            self.stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
            tracing::warn!("history queue full; integrity notice not recorded");
        }
    }

    fn report_failure(&self, reason: &str) {
        metrics::counter!("shield_history_integrity_failures_total").increment(1);
        if self.health.set_degraded(AUDIT_COMPONENT, reason) {
            tracing::error!(
                target: "shield::audit",
                reason = %reason,
                "AUDIT CHAIN INTEGRITY FAILURE: the audit log was truncated or tampered with; \
                 no new checkpoint will be written until this is resolved \
                 (restore the database, or remove the checkpoint file after investigating)"
            );
            self.send(WriteCmd::Degraded {
                component: AUDIT_COMPONENT.into(),
                reason: reason.to_string(),
                severity: Severity::Critical,
            });
        }
    }

    fn update_state(&self) {
        let failed = {
            let s = self.lock();
            match (&s.incremental, &s.full_failed) {
                (_, Some(r)) | (Phase::Failed(r), None) => Some(r.clone()),
                _ => None,
            }
        };
        match failed {
            Some(r) => self.report_failure(&r),
            None => {
                if self.health.clear(AUDIT_COMPONENT) {
                    tracing::info!(target: "shield::audit", "audit chain verification passes again");
                }
            }
        }
    }

    /// Incremental verification (serialized). Updates the state, reports a
    /// failure once and handles the power-loss case.
    pub async fn verify_incremental(&self) -> Result<VerifyReport, HistoryError> {
        let _g = self.run.lock().await;
        let res = self.store.verify_chain_incremental().await;
        let res = match res {
            Ok(rep) if !rep.ok => match self.try_rollback_recovery(&rep).await {
                Some(r) => Ok(r),
                None => Ok(rep),
            },
            other => other,
        };
        {
            let mut s = self.lock();
            s.incremental = match &res {
                Ok(r) if r.ok => Phase::Ok,
                Ok(r) => Phase::Failed(
                    r.reason
                        .clone()
                        .unwrap_or_else(|| "audit chain verification failed".into()),
                ),
                Err(e) => Phase::Failed(format!("audit chain verification could not run: {e}")),
            };
        }
        self.update_state();
        res
    }

    /// The checkpoint file is ahead of a database that otherwise verifies
    /// (stored checkpoint, live heads): alert once, keep the file as
    /// evidence and continue from the database state.
    async fn try_rollback_recovery(&self, rep: &VerifyReport) -> Option<VerifyReport> {
        let t = rep.truncation.as_ref()?;
        if !t.source.starts_with("file checkpoint") {
            return None;
        }
        let CheckpointFile::Present(file_cp) = self.store.read_checkpoint_file() else {
            return None;
        };
        // The DB-stored checkpoint must exist: it is what survived together
        // with the rows (a deleted one points at tampering, not a crash).
        let stored = self.store.latest_checkpoint().await.ok().flatten()?;
        let alt = self
            .store
            .verify_with(
                None,
                VerifyMode {
                    incremental: true,
                    ignore_file: true,
                },
            )
            .await
            .ok()?;
        if !alt.ok {
            return None;
        }
        let mut gap = 0i64;
        for h in &file_cp.heads {
            let have = alt.heads.iter().find(|x| x.chain == h.chain)?;
            gap = gap.max(h.seq.saturating_sub(have.seq));
        }
        if gap > ROLLBACK_MAX_ROWS {
            return None;
        }
        let aside = match self.store.move_checkpoint_file_aside() {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(error = %e, "cannot move the checkpoint file aside");
                return None;
            }
        };
        let ev = |cp: &Checkpoint| cp.head(EVENTS_CHAIN).map(|h| h.seq).unwrap_or_default();
        let reason = format!(
            "the audit database is up to {gap} rows behind its checkpoint file (events seq {} in the \
             database, {} in the checkpoint of {}). This is what a power loss before the database \
             was flushed looks like, but also what deleting the newest audit rows looks like: \
             compare with the checkpoints kept by your webhook receiver or log archive. The old \
             checkpoint file was kept as {}; checkpointing resumes from the current database \
             state (stored checkpoint of {}).",
            alt.heads.first().map(|h| h.seq).unwrap_or_default(),
            ev(&file_cp),
            file_cp.ts,
            aside.display(),
            stored.ts,
        );
        tracing::error!(target: "shield::audit", reason = %reason, "AUDIT CHAIN ROLLBACK DETECTED");
        metrics::counter!("shield_history_integrity_failures_total").increment(1);
        self.send(WriteCmd::Degraded {
            component: "audit_chain_rollback".into(),
            reason,
            severity: Severity::Critical,
        });
        Some(alt)
    }

    fn take_token(&self) -> Result<(), u64> {
        let mut b = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let refill = now.duration_since(b.last).as_secs_f64() / FULL_REFILL.as_secs_f64();
        b.tokens = (b.tokens + refill).min(FULL_BURST);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            let wait = (1.0 - b.tokens) * FULL_REFILL.as_secs_f64();
            Err(wait.ceil() as u64)
        }
    }

    /// On-demand full verification (O(total rows)): at most one at a time,
    /// rate limited. A failure blocks checkpoints until a full walk passes.
    pub async fn verify_full(
        &self,
        external: Option<&Checkpoint>,
    ) -> Result<VerifyReport, VerifyError> {
        let _permit = self.full.try_acquire().map_err(|_| VerifyError::Busy)?;
        self.take_token()
            .map_err(|retry_after_s| VerifyError::RateLimited { retry_after_s })?;
        let started = Instant::now();
        let rep = self.store.verify_chain_against(external).await?;
        tracing::info!(
            ok = rep.ok,
            checked = rep.checked,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "full audit chain verification"
        );
        // An external checkpoint that does not match is the caller's
        // problem to judge; only the DB's own state drives the flag.
        if external.is_none() {
            self.lock().full_failed = (!rep.ok).then(|| {
                rep.reason
                    .clone()
                    .unwrap_or_else(|| "full audit chain verification failed".into())
            });
            self.update_state();
        }
        Ok(rep)
    }

    /// Background task: start-up verification, then every `interval` an
    /// incremental verification followed by a checkpoint of the verified
    /// heads.
    pub async fn run(self: Arc<Self>, interval: Option<Duration>) -> Result<(), String> {
        if !*self.startup_done.borrow() {
            let started = Instant::now();
            match self.verify_incremental().await {
                Ok(r) => tracing::info!(
                    ok = r.ok,
                    checked = r.checked,
                    from_seq = r.verified_from_seq,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "start-up audit chain verification (incremental)"
                ),
                Err(e) => {
                    tracing::error!(error = %e, "start-up audit chain verification failed to run")
                }
            }
            self.startup_done.send_replace(true);
        }
        let Some(every) = interval else {
            return Ok(());
        };
        let mut iv = tokio::time::interval(every);
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        iv.tick().await;
        loop {
            iv.tick().await;
            if let Ok(rep) = self.verify_incremental().await {
                if rep.ok {
                    self.send(WriteCmd::Checkpoint {
                        heads: rep.heads,
                        force: false,
                        reply: None,
                    });
                }
            }
            if self.tx.is_closed() {
                return Ok(());
            }
        }
    }
}
