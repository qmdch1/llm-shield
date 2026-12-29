//! The access-record chain (`request_log`, schema v5): every stored column
//! is covered, tampering of any kind is reported under the chain's name,
//! retention cuts a prefix in chain order with a signed anchor, and the
//! chain survives restarts, upgrades from schema 4, failed batches,
//! concurrent producers and the degraded modes.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::testdb::{Backend, TestDb};
use shield_config::HistoryConfig;
use shield_core::datetime::{SignedDuration, UtcDateTime};
use shield_core::{AccessRecord, AccessVerdict, RequestRecorder, Source};
use shield_history::{
    start_with, BlockOp, ChainKey, Checkpoint, Clock, HistoryHandle, HistoryOptions, HistorySink,
    ManualClock, RequestLogFilter, TableReport, VerifyReport,
};
use sqlx::Row;
use uuid::Uuid;

struct Env {
    dir: tempfile::TempDir,
    cfg: HistoryConfig,
    clock: ManualClock,
    db: TestDb,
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
        db,
    }
}

impl Env {
    fn key_path(&self) -> PathBuf {
        self.dir.path().join("chain.key")
    }

    fn checkpoint_path(&self) -> PathBuf {
        self.dir.path().join("chain.key.checkpoint")
    }

    fn opts(&self) -> HistoryOptions {
        HistoryOptions {
            retention_interval: None,
            checkpoint_interval: None,
            maintenance_interval: None,
            chain_key_file: Some(self.key_path()),
            clock: Arc::new(self.clock.clone()),
            node: "n1".into(),
            startup_timeout: Duration::from_secs(3),
            ..Default::default()
        }
    }

    async fn start(&self) -> (Arc<HistorySink>, HistoryHandle) {
        start_with(&self.cfg, self.opts()).await.unwrap()
    }

    fn key(&self) -> ChainKey {
        ChainKey::new(shield_history::crypto::load_key_file(&self.key_path()).unwrap())
    }
}

/// An access record with fields that vary with `i`.
fn rec(i: usize, ts: UtcDateTime) -> AccessRecord {
    let mut source = Source::from_peer(
        format!("10.2.{}.{}", i / 250 % 250, i % 250)
            .parse::<IpAddr>()
            .unwrap(),
    );
    source.key_id = Some(format!("team-{}", i % 3));
    source.user_id = (!i.is_multiple_of(4)).then(|| format!("user{i}"));
    let verdicts = [
        AccessVerdict::Allow,
        AccessVerdict::Block,
        AccessVerdict::Error,
        AccessVerdict::Redact,
        AccessVerdict::Alert,
    ];
    AccessRecord {
        request_id: Uuid::now_v7(),
        ts,
        source,
        method: "POST".into(),
        path: if i.is_multiple_of(5) {
            "/v1/embeddings"
        } else {
            "/v1/chat/completions"
        }
        .into(),
        model: (i % 6 != 5).then(|| "llama-3.3-70b".to_string()),
        status: [200, 403, 429, 200, 499][i % 5],
        verdict: verdicts[i % 5],
        stream: i.is_multiple_of(2),
        prompt_tokens: Some(100 + i as u64),
        completion_tokens: (!i.is_multiple_of(3)).then_some(7 * i as u64),
        latency_ms: 40 + i as u64,
    }
}

/// Records `n` access records whose `ts` is not in write order (a few
/// seconds before the clock, varying), then waits until they are written.
async fn record_n(sink: &HistorySink, clock: &ManualClock, from: usize, n: usize) {
    for i in from..from + n {
        let ts = clock.now() - SignedDuration::seconds((i % 7) as i64);
        RequestRecorder::record(sink, &rec(i, ts));
    }
    sink.flush().await.unwrap();
}

/// The `request_log` entry of a report.
fn rl(rep: &VerifyReport) -> &TableReport {
    rep.tables
        .iter()
        .find(|t| t.chain == "request_log")
        .unwrap_or_else(|| panic!("no request_log in {rep:?}"))
}

/// Asserts a failure reported for the access-record chain.
fn assert_rl_broken(rep: &VerifyReport, what: &str) {
    assert!(!rep.ok, "{what}: not detected: {rep:?}");
    assert!(
        rep.reason
            .as_deref()
            .is_some_and(|r| r.starts_with("request_log: ")),
        "{what}: {rep:?}"
    );
    assert!(!rl(rep).ok, "{what}: {rep:?}");
}

async fn exec(pool: &sqlx::AnyPool, sql: &str) {
    sqlx::query(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn scalar(pool: &sqlx::AnyPool, sql: &str) -> Option<i64> {
    sqlx::query(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_one(pool)
        .await
        .unwrap()
        .get::<Option<i64>, _>(0)
}

async fn raw_pool(url: &str) -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    sqlx::AnyPool::connect(url).await.unwrap()
}

async fn meta(pool: &sqlx::AnyPool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM meta WHERE key = $1")
        .bind(key.to_string())
        .fetch_optional(pool)
        .await
        .unwrap()
}

// ------------------------------------------------------------ the chain

async fn access_records_form_a_verified_chain(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    record_n(&sink, &e.clock, 0, 20).await;
    let store = sink.store().clone();
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    let t = rl(&rep);
    assert_eq!(
        (t.checked, t.first_seq, t.last_seq, t.legacy_unchained),
        (20, Some(1), Some(20), 0),
        "{t:?}"
    );
    let head = rep.heads.iter().find(|h| h.chain == "request_log").unwrap();
    assert_eq!(head.seq, 20);
    // Contiguous chain positions, one 64-hex-digit hash per row.
    let pool = store.pool();
    assert_eq!(
        scalar(pool, "SELECT MAX(seq) - MIN(seq) + 1 FROM request_log").await,
        Some(20)
    );
    assert_eq!(
        scalar(
            pool,
            "SELECT COUNT(*) FROM request_log WHERE LENGTH(hash) = 64"
        )
        .await,
        Some(20)
    );
    // Readers are unchanged.
    assert_eq!(store.request_log_count().await.unwrap(), 20);
    let page = store
        .list_request_log(&RequestLogFilter {
            limit: Some(500),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.items.len(), 20);

    // Checkpoints carry the new head and verify.
    let cp = sink.checkpoint().await.unwrap();
    assert_eq!(cp.head("request_log").unwrap().seq, 20);
    assert_eq!(store.latest_checkpoint().await.unwrap().unwrap(), cp);
    assert!(store.verify_chain_against(Some(&cp)).await.unwrap().ok);
    // A checkpoint without the access-record head (written by a release
    // before the chain existed) is still accepted.
    let mut heads = cp.heads.clone();
    heads.retain(|h| h.chain != "request_log");
    let old = Checkpoint::sign(&e.key(), "n1", &cp.ts, heads);
    let rep = store.verify_chain_against(Some(&old)).await.unwrap();
    assert!(rep.ok, "{rep:?}");
    handle.shutdown().await;
}

/// Changing any stored column of a row (identity, result, token counts,
/// timestamps, chain columns) is detected at that row.
async fn editing_any_column_is_detected(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    record_n(&sink, &e.clock, 0, 10).await;
    let pool = sink.store().pool().clone();
    let store = sink.store().clone();
    exec(
        &pool,
        "CREATE TABLE saved AS SELECT * FROM request_log WHERE seq = 5",
    )
    .await;
    let id: String = sqlx::query_scalar("SELECT request_id FROM saved")
        .fetch_one(&pool)
        .await
        .unwrap();
    // Every edit changes the stored value, whatever it was.
    for (class, set) in [
        (
            "identity",
            "request_id = 'req_00000000000000000000000000000000'",
        ),
        ("identity", "key_id = COALESCE(key_id, '') || 'x'"),
        ("identity", "user_id = COALESCE(user_id, '') || 'x'"),
        (
            "identity",
            "user_id = CASE WHEN user_id IS NULL THEN 'kim' ELSE NULL END",
        ),
        ("identity", "client_ip = '203.0.113.9'"),
        ("what", "model = COALESCE(model, '') || 'x'"),
        ("what", "path = COALESCE(path, '') || 'x'"),
        ("result", "verdict = verdict || 'x'"),
        ("result", "status = COALESCE(status, 0) + 1"),
        ("tokens", "prompt_tokens = COALESCE(prompt_tokens, 0) + 1"),
        (
            "tokens",
            "completion_tokens = COALESCE(completion_tokens, 0) + 1",
        ),
        (
            "tokens",
            "completion_tokens = CASE WHEN completion_tokens IS NULL THEN 0 ELSE NULL END",
        ),
        ("time", "ts = ts - 1"),
        ("time", "latency_ms = COALESCE(latency_ms, 0) + 1"),
        (
            "chain",
            "hash = CASE WHEN SUBSTR(hash, 1, 1) = '0' THEN '1' ELSE '0' END || SUBSTR(hash, 2)",
        ),
        ("chain", "seq = 1000"),
    ] {
        exec(
            &pool,
            &format!("UPDATE request_log SET {set} WHERE seq = 5"),
        )
        .await;
        let rep = store.verify_chain().await.unwrap();
        let what = format!("{class}: {set}");
        assert_rl_broken(&rep, &what);
        let t = rl(&rep);
        if set.starts_with("seq") {
            assert_eq!(t.broken_seq, Some(6), "{what}: {t:?}");
        } else {
            assert_eq!(t.broken_seq, Some(5), "{what}: {t:?}");
        }
        if !set.starts_with("request_id") && !set.starts_with("seq") {
            assert_eq!(t.broken_id.as_deref(), Some(id.as_str()), "{what}: {t:?}");
        }
        // (The seq edit is the last one.)
        exec(&pool, "DELETE FROM request_log WHERE seq IN (5, 1000)").await;
        exec(&pool, "INSERT INTO request_log SELECT * FROM saved").await;
        let rep = store.verify_chain().await.unwrap();
        assert!(rep.ok, "{what}: restored: {rep:?}");
    }
    exec(&pool, "DROP TABLE saved").await;
    handle.shutdown().await;
}

/// A row deleted in the middle, two rows swapped, and forged rows (at the
/// end, before the first row, with a hash made with another key, and
/// without chain columns) are all detected.
async fn deleted_swapped_and_forged_rows_are_detected(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    record_n(&sink, &e.clock, 0, 10).await;
    let pool = sink.store().pool().clone();
    let store = sink.store().clone();
    let verify = || {
        let store = store.clone();
        async move { store.verify_chain().await.unwrap() }
    };

    // Deleted in the middle.
    exec(
        &pool,
        "CREATE TABLE saved AS SELECT * FROM request_log WHERE seq = 5",
    )
    .await;
    exec(&pool, "DELETE FROM request_log WHERE seq = 5").await;
    let rep = verify().await;
    assert_rl_broken(&rep, "deleted row");
    assert!(
        rep.reason.as_deref().unwrap().contains("sequence gap"),
        "{rep:?}"
    );
    assert_eq!(rl(&rep).broken_seq, Some(6));
    exec(&pool, "INSERT INTO request_log SELECT * FROM saved").await;
    exec(&pool, "DROP TABLE saved").await;
    assert!(verify().await.ok);

    // Two rows swapped (their positions exchanged).
    let swap = [
        "UPDATE request_log SET seq = -3 WHERE seq = 3",
        "UPDATE request_log SET seq = 3 WHERE seq = 4",
        "UPDATE request_log SET seq = 4 WHERE seq = -3",
    ];
    for sql in swap {
        exec(&pool, sql).await;
    }
    let rep = verify().await;
    assert_rl_broken(&rep, "swapped rows");
    assert_eq!(rl(&rep).broken_seq, Some(3));
    for sql in swap {
        exec(&pool, sql).await;
    }
    assert!(verify().await.ok);

    // Rows re-ordered by time only (ts is hashed).
    exec(
        &pool,
        "UPDATE request_log SET ts = ts + 100000 WHERE seq IN (2, 7)",
    )
    .await;
    assert_rl_broken(&verify().await, "re-dated rows");
    exec(
        &pool,
        "UPDATE request_log SET ts = ts - 100000 WHERE seq IN (2, 7)",
    )
    .await;
    assert!(verify().await.ok);

    let forged_cols = "request_id, ts, key_id, user_id, client_ip, model, path, prompt_tokens, \
                       completion_tokens, latency_ms, status, verdict, seq, hash";
    let head: String = sqlx::query_scalar("SELECT hash FROM request_log WHERE seq = 10")
        .fetch_one(&pool)
        .await
        .unwrap();
    // A forged row after the head with a hash made with another key.
    let content = shield_history::chain::RequestLogContent {
        request_id: "req_forged",
        ts: 1,
        key_id: Some("team-a"),
        user_id: Some("kim"),
        client_ip: Some("10.0.0.1"),
        model: Some("m"),
        path: Some("/v1/chat/completions"),
        prompt_tokens: Some(1),
        completion_tokens: Some(1),
        latency_ms: Some(1),
        status: Some(200),
        verdict: "allow",
        seq: 11,
    };
    let other_key = ChainKey::new([0x42; 32]);
    for (what, seq, hash) in [
        (
            "forged row after the head",
            "11",
            content.chain_hash(&other_key, &head),
        ),
        ("forged row before the first", "0", "0".repeat(64)),
        ("forged row without chain columns", "NULL", String::new()),
    ] {
        let hash = if hash.is_empty() {
            "NULL".to_string()
        } else {
            format!("'{hash}'")
        };
        exec(
            &pool,
            &format!(
                "INSERT INTO request_log ({forged_cols}) VALUES ('req_forged', 1, 'team-a', \
                 'kim', '10.0.0.1', 'm', '/v1/chat/completions', 1, 1, 1, 200, 'allow', {seq}, \
                 {hash})"
            ),
        )
        .await;
        let rep = verify().await;
        assert_rl_broken(&rep, what);
        if seq == "NULL" {
            assert!(
                rep.reason.as_deref().unwrap().contains("unchained"),
                "{rep:?}"
            );
            assert_eq!(rl(&rep).legacy_unchained, 1);
        }
        exec(
            &pool,
            "DELETE FROM request_log WHERE request_id = 'req_forged'",
        )
        .await;
        assert!(verify().await.ok, "{what}: removed");
    }
    handle.shutdown().await;
}

async fn truncating_newest_access_records_is_detected_live(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    record_n(&sink, &e.clock, 0, 10).await;
    let store = sink.store().clone();
    exec(store.pool(), "DELETE FROM request_log WHERE seq >= 9").await;
    let rep = store.verify_chain().await.unwrap();
    assert_rl_broken(&rep, "truncated tail");
    let reason = rep.reason.as_deref().unwrap();
    assert!(
        reason.contains("truncated") && reason.contains("live"),
        "{rep:?}"
    );
    handle.shutdown().await;
}

/// Newest access records deleted while Shield is stopped: the stored
/// checkpoint, then the checkpoint file, then an externally kept
/// checkpoint catch it, each one when the ones before are gone too.
async fn truncation_while_stopped_is_detected_by_every_checkpoint(b: Backend) {
    let e = env(b);
    let external: Checkpoint;
    {
        let (sink, handle) = e.start().await;
        record_n(&sink, &e.clock, 0, 8).await;
        external = sink.checkpoint().await.unwrap();
        assert_eq!(external.head("request_log").unwrap().seq, 8);
        record_n(&sink, &e.clock, 8, 2).await;
        // The shutdown checkpoint (meta + file) covers seq 10.
        handle.shutdown().await;
    }
    let pool = raw_pool(&e.cfg.url).await;
    exec(&pool, "DELETE FROM request_log WHERE seq > 6").await;
    pool.close().await;

    let (sink, handle) = e.start().await;
    sink.flush().await.unwrap();
    // The start-up verification already failed: history.integrity is bad.
    let st = sink.status();
    assert_eq!(st.integrity, "failed", "{st:?}");
    assert!(
        st.integrity_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("request_log")),
        "{st:?}"
    );
    assert!(!st.ok);
    // No checkpoint is signed over the truncated chain.
    assert!(sink.checkpoint().await.is_err());
    let store = sink.store().clone();
    let rep = store.verify_chain().await.unwrap();
    assert_rl_broken(&rep, "stored checkpoint");
    assert!(
        rep.reason.as_deref().unwrap().contains("stored checkpoint"),
        "{rep:?}"
    );
    exec(
        store.pool(),
        "DELETE FROM meta WHERE key = 'chain_checkpoint'",
    )
    .await;
    let rep = store.verify_chain().await.unwrap();
    assert_rl_broken(&rep, "checkpoint file");
    assert!(
        rep.reason.as_deref().unwrap().contains("file checkpoint"),
        "{rep:?}"
    );
    std::fs::remove_file(e.checkpoint_path()).unwrap();
    let rep = store.verify_chain_against(Some(&external)).await.unwrap();
    assert_rl_broken(&rep, "external checkpoint");
    assert!(
        rep.reason.as_deref().unwrap().contains("external"),
        "{rep:?}"
    );
    handle.shutdown().await;
}

/// Only access records are chained, then tail, stored checkpoint and
/// checkpoint file are all deleted while stopped: the missing baseline is
/// reported (the access-record chain counts as chained rows).
async fn deleting_tail_and_every_checkpoint_is_reported(b: Backend) {
    let e = env(b);
    {
        let (sink, handle) = e.start().await;
        record_n(&sink, &e.clock, 0, 6).await;
        handle.shutdown().await;
    }
    let pool = raw_pool(&e.cfg.url).await;
    exec(&pool, "DELETE FROM request_log WHERE seq > 3").await;
    exec(&pool, "DELETE FROM meta WHERE key = 'chain_checkpoint'").await;
    pool.close().await;
    std::fs::remove_file(e.checkpoint_path()).unwrap();
    let (sink, handle) = e.start().await;
    let rep = sink.store().verify_chain().await.unwrap();
    assert!(!rep.ok, "{rep:?}");
    assert!(
        rep.reason.as_deref().unwrap().contains("missing"),
        "{rep:?}"
    );
    handle.shutdown().await;
}

/// `history.integrity` (in `/admin/status`) turns bad when the
/// access-record chain fails, and no checkpoint is signed meanwhile.
async fn integrity_status_follows_the_access_record_chain(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    record_n(&sink, &e.clock, 0, 5).await;
    assert_eq!(sink.status().integrity, "ok");
    let pool = sink.store().pool().clone();
    exec(
        &pool,
        "UPDATE request_log SET verdict = 'allow' WHERE seq = 2",
    )
    .await;
    let rep = sink.verify_incremental().await.unwrap();
    assert_rl_broken(&rep, "incremental");
    let st = sink.status();
    assert_eq!(st.integrity, "failed", "{st:?}");
    assert!(st.integrity_reason.unwrap().starts_with("request_log"));
    assert!(!st.ok);
    assert!(sink.checkpoint().await.is_err());
    exec(
        &pool,
        "UPDATE request_log SET verdict = 'block' WHERE seq = 2",
    )
    .await;
    assert!(sink.verify_incremental().await.unwrap().ok);
    assert_eq!(sink.status().integrity, "ok");
    assert!(sink.checkpoint().await.is_ok());
    handle.shutdown().await;
}

// ------------------------------------------------------------ retention

/// Retention by age cuts a prefix in chain order: rows written after a
/// younger row stay until the rows before them are old too, the last cut
/// row becomes the signed anchor, and a forged beginning is detected.
async fn retention_cuts_a_prefix_in_chain_order(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    let pool = store.pool().clone();
    let day = |d: i64| e.clock.now() - SignedDuration::days(d);
    // Write order (chain order) vs. age: #4 is a long stream that started
    // before #3 but ended after it.
    for (i, ts) in [day(100), day(95), day(10), day(200), day(1), day(0)]
        .into_iter()
        .enumerate()
    {
        RequestRecorder::record(&*sink, &rec(i, ts));
    }
    sink.flush().await.unwrap();
    // request_log_days = 90.
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!(
        (rl(&rep).first_seq, rl(&rep).last_seq),
        (Some(3), Some(6)),
        "{rep:?}"
    );
    assert!(meta(&pool, "chain_anchor:request_log")
        .await
        .unwrap()
        .starts_with("2:"));
    assert_eq!(store.request_log_count().await.unwrap(), 4);

    // 85 days later #3 (and #4 behind it) are old enough; #5 is not.
    e.clock.advance(Duration::from_secs(85 * 86_400));
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!((rl(&rep).first_seq, rl(&rep).last_seq), (Some(5), Some(6)));

    // A forged beginning: anchor removed, unsigned, or signed with another key.
    let anchor = meta(&pool, "chain_anchor:request_log").await.unwrap();
    let parts: Vec<&str> = anchor.split(':').collect();
    for (what, forged) in [
        ("anchor removed", None),
        (
            "unsigned anchor",
            Some(format!("{}:{}", parts[0], parts[1])),
        ),
        (
            "anchor of a forged prefix",
            Some(format!("{}:{}:{}", parts[0], "1".repeat(64), parts[2])),
        ),
    ] {
        match &forged {
            None => {
                exec(
                    &pool,
                    "DELETE FROM meta WHERE key = 'chain_anchor:request_log'",
                )
                .await
            }
            Some(v) => {
                sqlx::query("UPDATE meta SET value = $1 WHERE key = 'chain_anchor:request_log'")
                    .bind(v.clone())
                    .execute(&pool)
                    .await
                    .unwrap();
            }
        }
        assert_rl_broken(&store.verify_chain().await.unwrap(), what);
        sqlx::query(
            "INSERT INTO meta (key, value) VALUES ('chain_anchor:request_log', $1) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        )
        .bind(anchor.clone())
        .execute(&pool)
        .await
        .unwrap();
        assert!(store.verify_chain().await.unwrap().ok, "{what}: restored");
    }

    // A row dated far ahead (clock set wrong) does not hold the cut back;
    // with every row old the whole chain goes and the anchor carries on.
    RequestRecorder::record(&*sink, &rec(7, e.clock.now() + SignedDuration::days(400)));
    RequestRecorder::record(&*sink, &rec(8, e.clock.now()));
    sink.flush().await.unwrap();
    e.clock.advance(Duration::from_secs(100 * 86_400));
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    assert_eq!(store.request_log_count().await.unwrap(), 0);
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!(rl(&rep).checked, 0);
    assert!(meta(&pool, "chain_anchor:request_log")
        .await
        .unwrap()
        .starts_with("8:"));
    record_n(&sink, &e.clock, 9, 2).await;
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!((rl(&rep).first_seq, rl(&rep).last_seq), (Some(9), Some(10)));
    handle.shutdown().await;

    // And after a restart.
    let (sink, handle) = e.start().await;
    sink.flush().await.unwrap();
    assert_eq!(sink.status().integrity, "ok", "{:?}", sink.status());
    record_n(&sink, &e.clock, 11, 1).await;
    let rep = sink.verify_full(None).await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!(rl(&rep).last_seq, Some(11));
    handle.shutdown().await;
}

/// `history.max_db_mb` removes the oldest access records as a chain
/// prefix with a signed anchor, never the last hour.
#[tokio::test]
async fn size_cap_trims_access_records_as_a_prefix() {
    let e = env(Backend::Sqlite);
    // Old records two hours before the store clock (past the one-hour
    // floor), all written before the cap applies.
    let past = ManualClock::fixed();
    e.clock.advance(Duration::from_secs(2 * 3600));
    {
        let mut opts = e.opts();
        opts.request_log_capacity = 100_000;
        let (sink, handle) = start_with(&e.cfg, opts).await.unwrap();
        for i in 0..8000 {
            let ts = past.now() + SignedDuration::seconds((i % 11) as i64);
            RequestRecorder::record(&*sink, &rec(i, ts));
        }
        record_n(&sink, &e.clock, 8000, 100).await;
        handle.shutdown().await;
    }
    let mut cfg = e.cfg.clone();
    cfg.max_db_mb = 1;
    let mut opts = e.opts();
    opts.maintenance_interval = Some(Duration::from_millis(50));
    let (sink, handle) = start_with(&cfg, opts).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        sink.flush().await.unwrap();
        if sink.store().request_log_count().await.unwrap() <= 100 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "not trimmed: {:?}",
            sink.status()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let store = sink.store().clone();
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    let t = rl(&rep);
    assert_eq!((t.first_seq, t.last_seq), (Some(8001), Some(8100)), "{t:?}");
    assert!(meta(store.pool(), "chain_anchor:request_log")
        .await
        .unwrap()
        .starts_with("8000:"));
    assert_eq!(sink.stats().snapshot().request_log_dropped, 0);
    handle.shutdown().await;
}

// ------------------------------------------------------------ robustness

/// The chain continues across restarts; records queued right before a
/// shutdown are written and covered by the shutdown checkpoint.
async fn chain_continues_across_restarts(b: Backend) {
    let e = env(b);
    {
        let (sink, handle) = e.start().await;
        record_n(&sink, &e.clock, 0, 5).await;
        for i in 5..55 {
            RequestRecorder::record(&*sink, &rec(i, e.clock.now()));
        }
        // No flush: shutdown writes what is queued.
        handle.shutdown().await;
    }
    let cp: Checkpoint =
        serde_json::from_str(&std::fs::read_to_string(e.checkpoint_path()).unwrap()).unwrap();
    assert_eq!(cp.head("request_log").unwrap().seq, 55);
    let (sink, handle) = e.start().await;
    sink.flush().await.unwrap();
    assert_eq!(sink.status().integrity, "ok", "{:?}", sink.status());
    record_n(&sink, &e.clock, 55, 5).await;
    let rep = sink.verify_full(None).await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!((rl(&rep).first_seq, rl(&rep).last_seq), (Some(1), Some(60)));
    let inc = sink.verify_incremental().await.unwrap();
    assert!(inc.ok, "{inc:?}");
    assert_eq!(rl(&inc).verified_from_seq, Some(55), "{inc:?}");
    handle.shutdown().await;
}

/// A batch that fails leaves nothing behind: no row of it is committed,
/// the head stays where it was (the rows are counted as dropped) and the
/// next batch continues the chain from there.
async fn a_failed_batch_leaves_the_head_where_it_was(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    record_n(&sink, &e.clock, 0, 5).await;
    let store = sink.store().clone();
    let pool = store.pool().clone();
    let before = store.verify_chain().await.unwrap();
    if b.is_postgres() {
        exec(
            &pool,
            "CREATE FUNCTION fail_access() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN IF NEW.path = '/fail' THEN RAISE EXCEPTION 'injected failure'; END IF; \
             RETURN NEW; END $$",
        )
        .await;
        exec(
            &pool,
            "CREATE TRIGGER fail_access BEFORE INSERT ON request_log \
             FOR EACH ROW EXECUTE FUNCTION fail_access()",
        )
        .await;
    } else {
        exec(
            &pool,
            "CREATE TRIGGER fail_access BEFORE INSERT ON request_log WHEN NEW.path = '/fail' \
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
        )
        .await;
    }
    // One batch: two good rows around a failing one.
    for i in 5..8 {
        let mut r = rec(i, e.clock.now());
        if i == 6 {
            r.path = "/fail".into();
        }
        RequestRecorder::record(&*sink, &r);
    }
    sink.flush().await.unwrap();
    assert_eq!(store.request_log_count().await.unwrap(), 5);
    assert_eq!(sink.stats().snapshot().request_log_dropped, 3);
    let after = store.verify_chain().await.unwrap();
    assert!(after.ok, "{after:?}");
    assert_eq!(after.heads, before.heads);
    if b.is_postgres() {
        exec(&pool, "DROP TRIGGER fail_access ON request_log").await;
    } else {
        exec(&pool, "DROP TRIGGER fail_access").await;
    }
    record_n(&sink, &e.clock, 8, 2).await;
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!((rl(&rep).checked, rl(&rep).last_seq), (7, Some(7)));
    handle.shutdown().await;
}

/// Records from many tasks, interleaved with admin-log writes, block
/// changes and retention runs (which share the chain-head lock), end up in
/// one contiguous chain.
async fn concurrent_producers_build_one_chain(b: Backend) {
    let e = env(b);
    let mut opts = e.opts();
    opts.request_log_capacity = 100_000;
    let (sink, handle) = start_with(&e.cfg, opts).await.unwrap();
    let mut tasks = Vec::new();
    for t in 0..16usize {
        let (sink, clock) = (sink.clone(), e.clock.clone());
        tasks.push(tokio::spawn(async move {
            for i in 0..250usize {
                let n = t * 1000 + i;
                RequestRecorder::record(&*sink, &rec(n, clock.now()));
                if i % 17 == 0 {
                    tokio::task::yield_now().await;
                }
            }
        }));
    }
    {
        let (sink, clock) = (sink.clone(), e.clock.clone());
        tasks.push(tokio::spawn(async move {
            for i in 0..40 {
                sink.store()
                    .log_admin_access("ops", &format!("GET /admin/requests?{i}"), None, Some(200))
                    .await
                    .unwrap();
                sink.record_block(BlockOp::Apply {
                    target: format!("ip:10.9.0.{i}"),
                    action: "blocked",
                    level: 1,
                    until: None,
                    strike_count: 1,
                    request_id: None,
                    actor: "auto".into(),
                    note: None,
                    at: clock.now(),
                    kernel_drop: false,
                })
                .unwrap();
                if i % 10 == 0 {
                    sink.run_retention().unwrap();
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    sink.flush().await.unwrap();
    let store = sink.store().clone();
    assert_eq!(sink.stats().snapshot().request_log_dropped, 0);
    assert_eq!(store.request_log_count().await.unwrap(), 4000);
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    let t = rl(&rep);
    assert_eq!(
        (t.checked, t.first_seq, t.last_seq),
        (4000, Some(1), Some(4000))
    );
    let admin = rep
        .tables
        .iter()
        .find(|t| t.chain == "admin_access_log")
        .unwrap();
    assert_eq!(admin.checked, 40);
    handle.shutdown().await;
}

/// A record of a request id that is already stored does not change the
/// stored record (access records are append-only); it is counted as dropped.
async fn a_committed_record_is_never_changed(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    let mut r = rec(1, e.clock.now());
    r.verdict = AccessVerdict::Block;
    r.status = 403;
    RequestRecorder::record(&*sink, &r);
    sink.flush().await.unwrap();
    r.verdict = AccessVerdict::Allow;
    r.status = 200;
    r.completion_tokens = Some(999);
    // In one batch with new records: those are written, chained without a hole.
    RequestRecorder::record(&*sink, &rec(2, e.clock.now()));
    RequestRecorder::record(&*sink, &r);
    RequestRecorder::record(&*sink, &rec(3, e.clock.now()));
    sink.flush().await.unwrap();
    let store = sink.store();
    let id = format!("req_{}", r.request_id.simple());
    let rows = store
        .list_request_log(&RequestLogFilter::default())
        .await
        .unwrap()
        .items;
    assert_eq!(rows.len(), 3);
    let first = rows.iter().find(|x| x.request_id == id).unwrap();
    assert_eq!((first.verdict.as_str(), first.status), ("block", Some(403)));
    assert_eq!(first.completion_tokens, Some(7));
    assert_eq!(sink.stats().snapshot().request_log_dropped, 1);
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!((rl(&rep).checked, rl(&rep).last_seq), (3, Some(3)));
    handle.shutdown().await;
}

/// Low free disk drops access records (counted) without touching the
/// chain; writing resumes after the head.
#[tokio::test]
async fn low_disk_drops_records_without_breaking_the_chain() {
    let e = env(Backend::Sqlite);
    {
        let (sink, handle) = e.start().await;
        record_n(&sink, &e.clock, 0, 3).await;
        handle.shutdown().await;
    }
    {
        let mut cfg = e.cfg.clone();
        // A watermark no volume can meet.
        cfg.min_free_disk_mb = u64::MAX / (1024 * 1024);
        cfg.min_free_disk_pct = 0;
        let mut opts = e.opts();
        opts.maintenance_interval = Some(Duration::from_millis(20));
        let (sink, handle) = start_with(&cfg, opts).await.unwrap();
        for _ in 0..200 {
            if sink.status().disk_low {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(sink.status().disk_low);
        record_n(&sink, &e.clock, 3, 4).await;
        assert_eq!(sink.stats().snapshot().request_log_dropped, 4);
        assert_eq!(sink.store().request_log_count().await.unwrap(), 3);
        assert!(sink.store().verify_chain().await.unwrap().ok);
        handle.shutdown().await;
    }
    let (sink, handle) = e.start().await;
    record_n(&sink, &e.clock, 7, 2).await;
    let rep = sink.verify_full(None).await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!((rl(&rep).checked, rl(&rep).last_seq), (5, Some(5)));
    handle.shutdown().await;
}

/// While history runs on the in-memory store the access records form a
/// chain there (never the durable one); the durable chain continues
/// unharmed once the database is back.
async fn memory_fallback_keeps_the_durable_chain_intact(b: Backend) {
    let e = env(b);
    let db = e.dir.path().join("h.db");
    let aside = e.dir.path().join("h.db.aside");
    {
        let (sink, handle) = e.start().await;
        record_n(&sink, &e.clock, 0, 3).await;
        handle.shutdown().await;
    }
    if b.is_postgres() {
        e.db.refuse_open(true).await;
    } else {
        std::fs::rename(&db, &aside).unwrap();
        std::fs::write(&db, vec![0x5au8; 8192]).unwrap();
    }
    {
        let (sink, handle) = e.start().await;
        assert!(!sink.is_persistent(), "{:?}", sink.status());
        record_n(&sink, &e.clock, 3, 4).await;
        let rep = sink.store().verify_chain().await.unwrap();
        assert!(rep.ok, "{rep:?}");
        assert_eq!(rl(&rep).checked, 4);
        handle.shutdown().await;
    }
    if b.is_postgres() {
        e.db.refuse_open(false).await;
    } else {
        std::fs::remove_file(&db).unwrap();
        std::fs::rename(&aside, &db).unwrap();
    }
    let (sink, handle) = e.start().await;
    assert!(sink.is_persistent());
    sink.flush().await.unwrap();
    assert_eq!(sink.status().integrity, "ok", "{:?}", sink.status());
    record_n(&sink, &e.clock, 7, 2).await;
    let rep = sink.verify_full(None).await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!((rl(&rep).checked, rl(&rep).last_seq), (5, Some(5)));
    handle.shutdown().await;
}

// ------------------------------------------------------------ upgrade

fn v020_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v0.2.0")
}

/// A stored access record, every column.
type StoredRecord = (
    String,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    String,
);

async fn stored_records(pool: &sqlx::AnyPool) -> Vec<StoredRecord> {
    sqlx::query(
        "SELECT request_id, ts, key_id, user_id, client_ip, model, path, prompt_tokens, \
         completion_tokens, latency_ms, status, verdict FROM request_log ORDER BY request_id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
    .iter()
    .map(|r| {
        (
            r.get(0),
            r.get(1),
            r.get(2),
            r.get(3),
            r.get(4),
            r.get(5),
            r.get(6),
            r.get(7),
            r.get(8),
            r.get(9),
            r.get(10),
            r.get(11),
        )
    })
    .collect()
}

/// A database written by v0.2.0 (schema 4, access records not chained;
/// see tests/fixtures/v0.2.0/gen_fixture.rs.txt) upgrades in place: the old
/// records are kept and listed unchanged and reported as not covered,
/// the old checkpoints (which know no access-record chain) are accepted
/// without a truncation alarm, new records are chained, a tampered new
/// record or a forged unchained one is detected, and old records age out.
#[tokio::test]
async fn v020_database_upgrades_with_unchained_old_records() {
    let e = env(Backend::Sqlite);
    for f in ["h.db", "chain.key", "chain.key.checkpoint"] {
        std::fs::copy(v020_dir().join(f), e.dir.path().join(f)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(e.dir.path().join(f), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
    }
    let periodic: Checkpoint = serde_json::from_str(
        &std::fs::read_to_string(v020_dir().join("periodic-checkpoint.json")).unwrap(),
    )
    .unwrap();
    assert!(periodic.head("request_log").is_none());
    let old_file: Checkpoint =
        serde_json::from_str(&std::fs::read_to_string(e.checkpoint_path()).unwrap()).unwrap();
    assert!(old_file.head("request_log").is_none());
    let before = {
        let pool = raw_pool(&e.cfg.url).await;
        let v = scalar(&pool, "SELECT MAX(version) FROM schema_version").await;
        assert_eq!(v, Some(4));
        let rows = stored_records(&pool).await;
        pool.close().await;
        rows
    };
    assert_eq!(before.len(), 6);
    // The fixture's clock: just after its newest record.
    let newest = before.iter().map(|r| r.1).max().unwrap();
    let e = Env {
        clock: ManualClock::new(shield_history::clock::from_ms(newest + 60_000)),
        ..e
    };

    let (sink, handle) = e.start().await;
    assert!(sink.is_persistent(), "{:?}", sink.status());
    sink.flush().await.unwrap();
    let st = sink.status();
    assert_eq!(st.integrity, "ok", "first start after the upgrade: {st:?}");
    let store = sink.store().clone();
    let pool = store.pool().clone();
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM schema_version ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(versions, vec![1, 2, 3, 4, 5]);
    assert_eq!(
        meta(&pool, "request_log_legacy").await,
        Some(format!("6:{newest}"))
    );
    assert!(meta(&pool, "request_log_legacy_seal").await.is_some());
    // Old records: kept, unchanged, listed, reported as not covered.
    assert_eq!(stored_records(&pool).await, before);
    assert_eq!(
        store
            .list_request_log(&RequestLogFilter::default())
            .await
            .unwrap()
            .items
            .len(),
        6
    );
    for external in [None, Some(&periodic), Some(&old_file)] {
        let rep = sink.verify_full(external).await.unwrap();
        assert!(rep.ok, "{external:?}: {rep:?}");
        let t = rl(&rep);
        assert_eq!((t.checked, t.legacy_unchained), (0, 6), "{t:?}");
    }
    let inc = sink.verify_incremental().await.unwrap();
    assert!(inc.ok, "{inc:?}");
    assert_eq!(
        inc.verified_from_seq,
        old_file.head("events").map(|h| h.seq),
        "{inc:?}"
    );

    // New records are chained after the old ones.
    record_n(&sink, &e.clock, 0, 4).await;
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    let t = rl(&rep);
    assert_eq!(
        (t.checked, t.first_seq, t.last_seq, t.legacy_unchained),
        (4, Some(1), Some(4), 6)
    );
    assert_eq!(store.request_log_count().await.unwrap(), 10);
    let cp = sink.checkpoint().await.unwrap();
    assert_eq!(cp.head("request_log").unwrap().seq, 4);

    // A tampered new record is detected (seq 2 is `rec(1)`: status 403).
    exec(&pool, "UPDATE request_log SET status = 200 WHERE seq = 2").await;
    assert_rl_broken(&store.verify_chain().await.unwrap(), "new record");
    exec(&pool, "UPDATE request_log SET status = 403 WHERE seq = 2").await;
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "restored: {rep:?}");

    // Forged unchained records: newer than the upgrade, or one too many.
    let cols = "request_id, ts, key_id, user_id, client_ip, model, path, prompt_tokens, \
                completion_tokens, latency_ms, status, verdict";
    for (what, ts) in [("newer", newest + 1), ("one too many", newest - 1)] {
        exec(
            &pool,
            &format!(
                "INSERT INTO request_log ({cols}) VALUES ('req_forged', {ts}, 'team-a', 'kim', \
                 '10.0.0.1', 'm', '/v1/chat/completions', 1, 1, 1, 200, 'allow')"
            ),
        )
        .await;
        let rep = store.verify_chain().await.unwrap();
        assert_rl_broken(&rep, what);
        assert!(
            rep.reason.as_deref().unwrap().contains("unchained"),
            "{rep:?}"
        );
        exec(
            &pool,
            "DELETE FROM request_log WHERE request_id = 'req_forged'",
        )
        .await;
        assert!(store.verify_chain().await.unwrap().ok);
    }
    // The limit, stated plainly: an old record is not covered by the chain.
    exec(
        &pool,
        "UPDATE request_log SET user_id = 'someone' WHERE seq IS NULL AND user_id = 'kim'",
    )
    .await;
    assert!(store.verify_chain().await.unwrap().ok);
    handle.shutdown().await;

    // Restart: the seal holds; the old records age out by time while the
    // chain keeps its prefix rule.
    let (sink, handle) = e.start().await;
    sink.flush().await.unwrap();
    assert_eq!(sink.status().integrity, "ok", "{:?}", sink.status());
    e.clock.advance(Duration::from_secs(100 * 86_400));
    record_n(&sink, &e.clock, 4, 2).await;
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    let rep = sink.verify_full(None).await.unwrap();
    assert!(rep.ok, "{rep:?}");
    let t = rl(&rep);
    assert_eq!(
        (t.checked, t.first_seq, t.last_seq, t.legacy_unchained),
        (2, Some(5), Some(6), 0),
        "{t:?}"
    );
    handle.shutdown().await;
}

crate::backend_tests! {
    access_records_form_a_verified_chain,
    editing_any_column_is_detected,
    deleted_swapped_and_forged_rows_are_detected,
    truncating_newest_access_records_is_detected_live,
    truncation_while_stopped_is_detected_by_every_checkpoint,
    deleting_tail_and_every_checkpoint_is_reported,
    integrity_status_follows_the_access_record_chain,
    retention_cuts_a_prefix_in_chain_order,
    chain_continues_across_restarts,
    a_failed_batch_leaves_the_head_where_it_was,
    multi_thread concurrent_producers_build_one_chain,
    a_committed_record_is_never_changed,
    memory_fallback_keeps_the_durable_chain_intact,
}
