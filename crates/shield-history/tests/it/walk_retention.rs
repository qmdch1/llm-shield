//! A verification walk reads each chain in pages, as separate queries,
//! while retention and early retention (`history.max_db_mb`) keep running.
//! Rows that retention removes ahead of the walk (a prefix of the chain,
//! with a signed anchor) are not a finding; a deletion that is not
//! retention still is. The walk is stopped between two pages through a
//! debug-only hook, so every interleaving here is deterministic.
#![cfg(debug_assertions)]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::testdb::{Backend, TestDb};
use shield_config::HistoryConfig;
use shield_core::{
    AccessRecord, AccessVerdict, Action, Category, EventKind, EventSink, Finding, RequestRecorder,
    SecurityEvent, Severity, Source, Stage,
};
use shield_history::{
    start_with, BlockOp, Clock, HistoryHandle, HistoryOptions, HistorySink, ManualClock,
    VerifyReport,
};
use uuid::Uuid;

/// Rows per page of the walk under test.
const PAGE: i64 = 10;

struct Env {
    dir: tempfile::TempDir,
    cfg: HistoryConfig,
    clock: ManualClock,
    _db: TestDb,
}

fn env(b: Backend) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let db = TestDb::new(b, dir.path());
    let cfg = HistoryConfig {
        url: db.url.clone(),
        ..Default::default()
    };
    Env {
        dir,
        cfg,
        clock: ManualClock::fixed(),
        _db: db,
    }
}

impl Env {
    async fn start(&self) -> (Arc<HistorySink>, HistoryHandle) {
        let opts = HistoryOptions {
            retention_interval: None,
            checkpoint_interval: None,
            chain_key_file: Some(self.dir.path().join("chain.key")),
            clock: Arc::new(self.clock.clone()),
            node: "n1".into(),
            ..Default::default()
        };
        start_with(&self.cfg, opts).await.unwrap()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chain {
    Events,
    BlockHistory,
    AdminAccess,
    RequestLog,
}

impl Chain {
    fn name(self) -> &'static str {
        match self {
            Chain::Events => "events",
            Chain::BlockHistory => "block_history",
            Chain::AdminAccess => "admin_access_log",
            Chain::RequestLog => "request_log",
        }
    }

    /// Appends `n` rows to the chain, dated now.
    async fn add(self, sink: &HistorySink, n: usize, clock: &ManualClock) {
        for i in 0..n {
            match self {
                Chain::Events => {
                    let src = Source::from_peer(format!("10.0.0.{}", i % 250).parse().unwrap());
                    let mut ev = SecurityEvent::new(
                        EventKind::InboundBlocked,
                        src,
                        Stage::RequestPrompt,
                        Action::Block {
                            reason: "injection".into(),
                        },
                    )
                    .with_severity(Severity::High)
                    .with_request(Uuid::now_v7(), "/v1/chat/completions")
                    .with_findings(vec![Finding::deterministic(
                        "rules.injection",
                        "special_token_injection",
                        Category::SpecialTokenInjection,
                    )
                    .with_evidence("<|im_start|>system")]);
                    ev.ts =
                        shield_history::clock::from_ms(shield_history::clock::to_ms(clock.now()));
                    sink.publish(&ev).await;
                }
                Chain::BlockHistory => sink
                    .record_block(BlockOp::Apply {
                        target: format!("key:k{i}"),
                        action: "blocked",
                        level: 1,
                        until: Some(
                            clock.now() + shield_core::datetime::SignedDuration::minutes(10),
                        ),
                        strike_count: 1,
                        request_id: None,
                        actor: "auto".into(),
                        note: None,
                        at: clock.now(),
                        kernel_drop: false,
                    })
                    .unwrap(),
                Chain::AdminAccess => sink
                    .store()
                    .log_admin_access("admin", "/admin/blocks", None, Some(200))
                    .await
                    .unwrap(),
                Chain::RequestLog => RequestRecorder::record(
                    sink,
                    &AccessRecord {
                        request_id: Uuid::now_v7(),
                        ts: clock.now(),
                        source: Source::from_peer("10.0.0.1".parse::<IpAddr>().unwrap()),
                        method: "POST".into(),
                        path: "/v1/chat/completions".into(),
                        model: Some("m".into()),
                        status: 200,
                        verdict: AccessVerdict::Allow,
                        stream: false,
                        prompt_tokens: Some(10),
                        completion_tokens: Some(5),
                        latency_ms: 30,
                    },
                ),
            }
        }
        sink.flush().await.unwrap();
    }

    /// Deletes rows by seq directly in the database (not retention).
    async fn delete(self, sink: &HistorySink, seqs: &[i64]) {
        let list = seqs
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let pool = sink.store().pool();
        if self == Chain::Events {
            for t in ["findings", "deliveries"] {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DELETE FROM {t} WHERE event_id IN (SELECT id FROM events WHERE seq IN ({list}))"
                )))
                .execute(pool)
                .await
                .unwrap();
            }
        }
        let n = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {} WHERE seq IN ({list})",
            self.name()
        )))
        .execute(pool)
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(n, seqs.len() as u64, "{self:?}");
    }
}

/// What happens while the walk is stopped after its first page.
#[derive(Debug, Clone)]
enum During {
    /// A retention run.
    Retention,
    /// An early-retention trim (`history.max_db_mb`).
    Trim(f64),
    /// Rows deleted directly, not by retention.
    Delete(Vec<i64>),
    /// A retention run, then rows deleted directly.
    RetentionThenDelete(Vec<i64>),
}

struct Outcome {
    report: VerifyReport,
    sink: Arc<HistorySink>,
    handle: HistoryHandle,
    _env: Env,
}

impl Outcome {
    /// The report of the chain under test (`None`: the events chain, at
    /// the top level).
    fn table(&self, chain: Chain) -> Option<&shield_history::TableReport> {
        self.report.tables.iter().find(|t| t.chain == chain.name())
    }

    fn reason(&self, chain: Chain) -> String {
        match self.table(chain) {
            Some(t) => t.reason.clone().unwrap_or_default(),
            None => self.report.reason.clone().unwrap_or_default(),
        }
    }

    /// Verification passes and nothing is reported or blocked.
    async fn assert_clean(self, chain: Chain) {
        assert!(self.report.ok, "{chain:?}: {:?}", self.report);
        let status = self.sink.status();
        assert_eq!(status.integrity, "ok", "{chain:?}: {status:?}");
        assert!(
            !self.sink.health().is_degraded("audit_chain"),
            "{chain:?}: {status:?}"
        );
        // Checkpoints go on.
        self.sink.checkpoint().await.unwrap();
        self.handle.shutdown().await;
    }

    /// Verification fails with a gap of this chain.
    async fn assert_gap(self, chain: Chain, expect: &str) {
        assert!(!self.report.ok, "{chain:?}: {:?}", self.report);
        let reason = self.reason(chain);
        assert!(reason.contains(expect), "{chain:?}: {reason}");
        assert_eq!(self.sink.status().integrity, "failed");
        assert!(self.sink.health().is_degraded("audit_chain"));
        self.handle.shutdown().await;
    }
}

/// `old` rows, then (after `age`) `new` rows; a full walk of `chain` is
/// stopped after its first page while `during` runs.
async fn walk(
    b: Backend,
    chain: Chain,
    old: usize,
    age: Duration,
    new: usize,
    during: During,
) -> Outcome {
    let e = env(b);
    let (sink, handle) = e.start().await;
    chain.add(&sink, old, &e.clock).await;
    e.clock.advance(age);
    chain.add(&sink, new, &e.clock).await;
    let mut pause = sink.store().pause_walk_for_tests(chain.name(), PAGE);
    let walker = {
        let sink = sink.clone();
        tokio::spawn(async move { sink.verify_full(None).await })
    };
    assert_eq!(pause.paused().await, PAGE, "{chain:?}");
    match &during {
        During::Retention | During::RetentionThenDelete(_) => {
            sink.run_retention().unwrap();
            sink.flush().await.unwrap();
        }
        During::Trim(f) => {
            assert!(sink.trim_for_tests(*f).await.unwrap() > 0, "{chain:?}");
        }
        During::Delete(_) => {}
    }
    if let During::Delete(seqs) | During::RetentionThenDelete(seqs) = &during {
        chain.delete(&sink, seqs).await;
    }
    pause.resume();
    let report = walker.await.unwrap().unwrap();
    Outcome {
        report,
        sink,
        handle,
        _env: e,
    }
}

const YEAR_AND_MORE: Duration = Duration::from_secs(400 * 86_400);

/// Retention removes rows ahead of the walk (the walk has verified rows
/// 1-10, retention removes 1-30): no gap, no alert, checkpoints go on.
async fn retention_ahead_of_a_full_walk(b: Backend, chain: Chain) {
    let o = walk(b, chain, 30, YEAR_AND_MORE, 5, During::Retention).await;
    let last = match o.table(chain) {
        Some(t) => t.last_seq,
        None => o.report.last_seq,
    };
    assert_eq!(last, Some(35), "{chain:?}: {:?}", o.report);
    o.assert_clean(chain).await;
}

/// Retention removes every row ahead of the walk (nothing is recent): the
/// chain ends at the anchor, which is not a truncation.
async fn retention_of_every_row_ahead_of_a_full_walk(b: Backend, chain: Chain) {
    let o = walk(b, chain, 30, YEAR_AND_MORE, 0, During::Retention).await;
    o.assert_clean(chain).await;
}

/// Rows deleted ahead of the walk without retention are reported.
async fn deletion_ahead_of_a_full_walk(b: Backend, chain: Chain) {
    let o = walk(b, chain, 30, YEAR_AND_MORE, 5, During::Delete(vec![15, 16])).await;
    o.assert_gap(chain, "sequence gap: expected 15, found 17")
        .await;
}

/// Retention removes rows ahead of the walk and rows after its cut are
/// deleted too: the walk continues from the anchor and reports the gap.
async fn deletion_after_the_retention_cut(b: Backend, chain: Chain) {
    let o = walk(
        b,
        chain,
        30,
        YEAR_AND_MORE,
        10,
        During::RetentionThenDelete(vec![35]),
    )
    .await;
    o.assert_gap(chain, "sequence gap: expected 35, found 36")
        .await;
}

/// The incremental walk (start-up and every checkpoint interval) reads
/// the same pages: retention ahead of it is not a gap either.
async fn retention_ahead_of_an_incremental_walk(b: Backend, chain: Chain) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    chain.add(&sink, 30, &e.clock).await;
    e.clock.advance(YEAR_AND_MORE);
    chain.add(&sink, 5, &e.clock).await;
    let mut pause = sink.store().pause_walk_for_tests(chain.name(), PAGE);
    let walker = {
        let sink = sink.clone();
        tokio::spawn(async move { sink.verify_incremental().await })
    };
    assert_eq!(pause.paused().await, PAGE, "{chain:?}");
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    pause.resume();
    let rep = walker.await.unwrap().unwrap();
    assert!(rep.ok, "{chain:?}: {rep:?}");
    assert_eq!(sink.status().integrity, "ok");
    assert!(!sink.health().is_degraded("audit_chain"));
    handle.shutdown().await;
}

macro_rules! per_chain {
    ($($m:ident: $chain:expr;)*) => {$(
        mod $m {
            use super::*;

            async fn retention_ahead_of_a_full_walk_is_not_a_gap(b: Backend) {
                super::retention_ahead_of_a_full_walk(b, $chain).await;
            }

            async fn retention_of_every_row_ahead_of_a_full_walk_is_not_a_truncation(b: Backend) {
                super::retention_of_every_row_ahead_of_a_full_walk(b, $chain).await;
            }

            async fn deletion_ahead_of_a_full_walk_is_reported(b: Backend) {
                super::deletion_ahead_of_a_full_walk(b, $chain).await;
            }

            async fn deletion_after_the_retention_cut_is_reported(b: Backend) {
                super::deletion_after_the_retention_cut(b, $chain).await;
            }

            async fn retention_ahead_of_an_incremental_walk_is_not_a_gap(b: Backend) {
                super::retention_ahead_of_an_incremental_walk(b, $chain).await;
            }

            crate::backend_tests! {
                retention_ahead_of_a_full_walk_is_not_a_gap,
                retention_of_every_row_ahead_of_a_full_walk_is_not_a_truncation,
                deletion_ahead_of_a_full_walk_is_reported,
                deletion_after_the_retention_cut_is_reported,
                retention_ahead_of_an_incremental_walk_is_not_a_gap,
            }
        }
    )*};
}

per_chain! {
    events: Chain::Events;
    block_history: Chain::BlockHistory;
    admin_access_log: Chain::AdminAccess;
    request_log: Chain::RequestLog;
}

/// Early retention (`history.max_db_mb`) removes rows ahead of the walk
/// (access records: it cuts them by time, at least an hour old).
async fn early_retention_ahead_of_a_full_walk_is_not_a_gap(b: Backend) {
    let chain = Chain::RequestLog;
    let o = walk(
        b,
        chain,
        30,
        Duration::from_secs(2 * 3600),
        5,
        During::Trim(0.5),
    )
    .await;
    o.assert_clean(chain).await;
}

/// Retention removes events (and their findings) after the walk read a
/// page of events and before it read their findings: the events it read
/// are gone, which is not a modified row.
async fn retention_between_events_and_their_findings_is_not_a_modified_row(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    Chain::Events.add(&sink, 30, &e.clock).await;
    e.clock.advance(YEAR_AND_MORE);
    Chain::Events.add(&sink, 5, &e.clock).await;
    let mut pause = sink.store().pause_walk_before_findings_for_tests(PAGE);
    let walker = {
        let sink = sink.clone();
        tokio::spawn(async move { sink.verify_full(None).await })
    };
    assert_eq!(pause.paused().await, PAGE);
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    pause.resume();
    let report = walker.await.unwrap().unwrap();
    assert_eq!(report.last_seq, Some(35), "{report:?}");
    Outcome {
        report,
        sink,
        handle,
        _env: e,
    }
    .assert_clean(Chain::Events)
    .await;
}

crate::backend_tests! {
    early_retention_ahead_of_a_full_walk_is_not_a_gap,
    retention_between_events_and_their_findings_is_not_a_modified_row,
}
