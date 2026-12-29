//! Production robustness: start-up never fails or blocks on side systems,
//! verification stays off the hot paths, bounded disk use, supervised
//! tasks, and old (v0.1.0) data keeps working.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::testdb::{Backend, TestDb};
use shield_config::HistoryConfig;
use shield_core::{
    Action, Category, EventKind, EventSink, Finding, SecurityEvent, Severity, Source, Stage,
};
use shield_history::{
    start_with, BlockOp, Checkpoint, Clock, HistoryError, HistoryHandle, HistoryOptions,
    HistorySink, ManualClock, TaskState, VerifyError,
};
use sqlx::Row;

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
}

fn event_sev(i: usize, sev: Severity, clock: &ManualClock) -> SecurityEvent {
    let mut src = Source::from_peer(
        format!("10.0.{}.{}", i / 250 % 250, i % 250)
            .parse::<IpAddr>()
            .unwrap(),
    );
    src.key_id = Some("team-a".into());
    let mut ev = SecurityEvent::new(
        EventKind::InboundAlert,
        src,
        Stage::RequestPrompt,
        Action::Block {
            reason: "injection".into(),
        },
    )
    .with_severity(sev)
    .with_findings(vec![Finding::deterministic(
        "rules.injection",
        "special_token_injection",
        Category::SpecialTokenInjection,
    )
    .with_evidence("x".repeat(180))]);
    ev.ts = shield_history::clock::from_ms(shield_history::clock::to_ms(clock.now()));
    ev
}

fn event(i: usize, clock: &ManualClock) -> SecurityEvent {
    event_sev(i, Severity::High, clock)
}

async fn publish_n(sink: &HistorySink, from: usize, n: usize, clock: &ManualClock) {
    for i in from..from + n {
        sink.publish(&event(i, clock)).await;
    }
    sink.flush().await.unwrap();
}

async fn raw_pool(url: &str) -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    sqlx::AnyPool::connect(url).await.unwrap()
}

#[cfg(unix)]
fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    // A file we just created is owned by our euid.
    let f = tempfile::NamedTempFile::new().unwrap();
    std::fs::metadata(f.path()).unwrap().uid() == 0
}

fn degraded_reason(sink: &HistorySink, component: &str) -> String {
    sink.status()
        .degraded
        .into_iter()
        .find(|d| d.component == component)
        .map(|d| d.reason)
        .unwrap_or_else(|| panic!("{component} not degraded: {:?}", sink.status()))
}

// ------------------------------------------------------------ item 1

/// After a restart only rows written after the newest checkpoint are
/// walked (in the background); a full walk is still available on demand.
async fn startup_verification_is_incremental(b: Backend) {
    let e = env(b);
    {
        let (sink, handle) = e.start().await;
        publish_n(&sink, 0, 300, &e.clock).await;
        sink.checkpoint().await.unwrap();
        publish_n(&sink, 300, 5, &e.clock).await;
        handle.shutdown().await;
    }
    let (sink, handle) = e.start().await;
    sink.flush().await.unwrap();
    assert_eq!(sink.status().integrity, "ok", "{:?}", sink.status());
    let rep = sink.verify_incremental().await.unwrap();
    assert!(rep.ok && rep.incremental, "{rep:?}");
    // The shutdown checkpoint covers every row: nothing left to walk.
    assert!(rep.verified_from_seq.unwrap() >= 306, "{rep:?}");
    assert!(rep.checked < 5, "{rep:?}");
    publish_n(&sink, 400, 3, &e.clock).await;
    let rep = sink.verify_incremental().await.unwrap();
    assert!(rep.ok && rep.checked == 3, "{rep:?}");
    let full = sink.verify_full(None).await.unwrap();
    assert!(
        full.ok && !full.incremental && full.checked >= 309,
        "{full:?}"
    );
    handle.shutdown().await;
}

/// New rows are verified incrementally; a modified or deleted old row is
/// still found by the full walk, which then blocks checkpoints until it
/// passes again.
async fn new_rows_verified_incrementally_old_rows_by_the_full_walk(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    publish_n(&sink, 0, 10, &e.clock).await;
    let cp = sink.checkpoint().await.unwrap();
    let cp_seq = cp.head("events").unwrap().seq;
    publish_n(&sink, 10, 5, &e.clock).await;
    let newest: i64 = sqlx::query_scalar("SELECT MAX(seq) FROM events")
        .fetch_one(store.pool())
        .await
        .unwrap();

    // Tampering with a new row: caught incrementally; no checkpoint.
    let (new_ip,): (Option<String>,) =
        sqlx::query_as("SELECT client_ip FROM events WHERE seq = $1")
            .bind(newest - 1)
            .fetch_one(store.pool())
            .await
            .unwrap();
    sqlx::query("UPDATE events SET client_ip = '6.6.6.6' WHERE seq = $1")
        .bind(newest - 1)
        .execute(store.pool())
        .await
        .unwrap();
    let rep = sink.verify_incremental().await.unwrap();
    assert!(!rep.ok, "{rep:?}");
    assert_eq!(rep.broken_seq, Some(newest - 1));
    assert!(sink.checkpoint().await.is_err());
    sqlx::query("UPDATE events SET client_ip = $1 WHERE seq = $2")
        .bind(new_ip)
        .bind(newest - 1)
        .execute(store.pool())
        .await
        .unwrap();
    assert!(sink.verify_incremental().await.unwrap().ok);

    // Tampering with an old row (before the checkpoint): the incremental
    // walk trusts it, the full walk does not.
    let (old_ip,): (Option<String>,) = sqlx::query_as("SELECT client_ip FROM events WHERE seq = 3")
        .fetch_one(store.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE events SET client_ip = '6.6.6.6' WHERE seq = 3")
        .execute(store.pool())
        .await
        .unwrap();
    assert!(cp_seq > 3);
    assert!(sink.verify_incremental().await.unwrap().ok);
    let full = sink.verify_full(None).await.unwrap();
    assert!(!full.ok && full.broken_seq == Some(3), "{full:?}");
    assert_eq!(sink.status().integrity, "failed");
    assert!(
        sink.checkpoint().await.is_err(),
        "full-walk failure blocks checkpoints"
    );
    sqlx::query("UPDATE events SET client_ip = $1 WHERE seq = 3")
        .bind(old_ip)
        .execute(store.pool())
        .await
        .unwrap();
    assert!(sink.verify_full(None).await.unwrap().ok);
    sink.checkpoint().await.unwrap();

    // A deleted old row is a gap for the full walk.
    sqlx::query("DELETE FROM findings WHERE event_id = (SELECT id FROM events WHERE seq = 4)")
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("DELETE FROM events WHERE seq = 4")
        .execute(store.pool())
        .await
        .unwrap();
    // (Rate limited after three full walks in a row.)
    let full = match sink.verify_full(None).await {
        Err(VerifyError::RateLimited { .. }) => store.verify_chain().await.unwrap(),
        other => other.unwrap(),
    };
    assert!(
        !full.ok && full.reason.as_deref().unwrap().contains("gap"),
        "{full:?}"
    );
    handle.shutdown().await;
}

async fn full_verification_is_single_flight_and_rate_limited(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    publish_n(&sink, 0, 1500, &e.clock).await;
    let (a, b) = tokio::join!(sink.verify_full(None), sink.verify_full(None));
    assert!(a.unwrap().ok);
    assert!(matches!(b, Err(VerifyError::Busy)), "{b:?}");
    assert!(sink.verify_full(None).await.unwrap().ok);
    assert!(sink.verify_full(None).await.unwrap().ok);
    match sink.verify_full(None).await {
        Err(VerifyError::RateLimited { retry_after_s }) => assert!(retry_after_s >= 1),
        other => panic!("expected rate limit, got {other:?}"),
    }
    handle.shutdown().await;
}

// ------------------------------------------------------------ item 2

#[tokio::test]
async fn missing_data_and_key_directories_are_created() {
    let e = env(Backend::Sqlite);
    let mut cfg = e.cfg.clone();
    cfg.url = format!("sqlite://{}", e.dir.path().join("a/b/h.db").display());
    let mut opts = e.opts();
    opts.chain_key_file = Some(e.dir.path().join("keys/chain.key"));
    let (sink, handle) = start_with(&cfg, opts).await.unwrap();
    assert!(sink.is_persistent(), "{:?}", sink.status());
    publish_n(&sink, 0, 2, &e.clock).await;
    handle.shutdown().await;
    assert!(e.dir.path().join("a/b/h.db").exists());
    assert!(e.dir.path().join("keys/chain.key").exists());
}

/// The degraded store keeps the proxy-facing API working.
async fn assert_degraded_but_working(sink: &HistorySink, clock: &ManualClock) {
    assert!(!sink.is_persistent());
    let st = sink.status();
    assert_eq!(st.mode, "memory");
    assert!(!st.ok);
    publish_n(sink, 0, 3, clock).await;
    sink.record_block(BlockOp::Apply {
        target: "key:x".into(),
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
    sink.flush().await.unwrap();
    assert_eq!(sink.store().active_blocks().await.unwrap().len(), 1);
    // Not persisted: counted as dropped.
    assert!(sink.stats().snapshot().dropped >= 3);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE type = 'system.degraded'")
        .fetch_one(sink.store().pool())
        .await
        .unwrap();
    assert_eq!(n, 1, "one system.degraded event");
}

#[cfg(unix)]
#[tokio::test]
async fn unwritable_data_directory_degrades() {
    use std::os::unix::fs::PermissionsExt;
    if is_root() {
        return;
    }
    let e = env(Backend::Sqlite);
    let ro = e.dir.path().join("ro");
    std::fs::create_dir(&ro).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
    let mut cfg = e.cfg.clone();
    cfg.url = format!("sqlite://{}", ro.join("data/h.db").display());
    let mut opts = e.opts();
    opts.chain_key_file = Some(e.dir.path().join("chain.key"));
    let (sink, handle) = start_with(&cfg, opts).await.unwrap();
    assert!(degraded_reason(&sink, "history").contains("data directory"));
    assert_degraded_but_working(&sink, &e.clock).await;
    handle.shutdown().await;
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn corrupt_database_degrades_quickly() {
    let e = env(Backend::Sqlite);
    std::fs::write(e.dir.path().join("h.db"), vec![0x5au8; 8192]).unwrap();
    let t = Instant::now();
    let (sink, handle) = e.start().await;
    assert!(t.elapsed() < Duration::from_secs(5));
    let reason = degraded_reason(&sink, "history");
    assert!(reason.contains("database"), "{reason}");
    assert_degraded_but_working(&sink, &e.clock).await;
    handle.shutdown().await;
}

#[tokio::test]
async fn locked_database_degrades_within_the_startup_timeout() {
    let e = env(Backend::Sqlite);
    sqlx::any::install_default_drivers();
    let url = format!("{}?mode=rwc", e.cfg.url);
    let mut conn = <sqlx::AnyConnection as sqlx::Connection>::connect(&url)
        .await
        .unwrap();
    sqlx::query("PRAGMA journal_mode = DELETE")
        .fetch_optional(&mut conn)
        .await
        .unwrap();
    sqlx::query("BEGIN EXCLUSIVE")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE held (x TEXT)")
        .execute(&mut conn)
        .await
        .unwrap();
    let mut opts = e.opts();
    opts.startup_timeout = Duration::from_secs(1);
    let t = Instant::now();
    let (sink, handle) = start_with(&e.cfg, opts).await.unwrap();
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    let reason = degraded_reason(&sink, "history");
    assert!(
        reason.contains("longer than") || reason.contains("locked"),
        "{reason}"
    );
    assert_degraded_but_working(&sink, &e.clock).await;
    handle.shutdown().await;
    sqlx::query("ROLLBACK").execute(&mut conn).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn read_only_database_degrades() {
    use std::os::unix::fs::PermissionsExt;
    if is_root() {
        return;
    }
    let e = env(Backend::Sqlite);
    let data = e.dir.path().join("data");
    let mut cfg = e.cfg.clone();
    cfg.url = format!("sqlite://{}", data.join("h.db").display());
    {
        let (sink, handle) = start_with(&cfg, e.opts()).await.unwrap();
        publish_n(&sink, 0, 2, &e.clock).await;
        handle.shutdown().await;
        sink.store().close().await;
    }
    for f in std::fs::read_dir(&data).unwrap() {
        let p = f.unwrap().path();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
    }
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o500)).unwrap();
    let (sink, handle) = start_with(&cfg, e.opts()).await.unwrap();
    degraded_reason(&sink, "history");
    assert_degraded_but_working(&sink, &e.clock).await;
    handle.shutdown().await;
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
}

async fn failed_migration_degrades(b: Backend) {
    let e = env(b);
    let pool = raw_pool(&format!("{}?mode=rwc", e.cfg.url)).await;
    // Claims schema v1 but has none of its tables: migration 2 fails.
    sqlx::query(
        "CREATE TABLE schema_version (version BIGINT PRIMARY KEY, applied_at BIGINT NOT NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO schema_version VALUES (1, 0)")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let (sink, handle) = e.start().await;
    degraded_reason(&sink, "history");
    assert_degraded_but_working(&sink, &e.clock).await;
    handle.shutdown().await;
}

async fn empty_chain_key_is_replaced_only_when_nothing_is_chained(b: Backend) {
    let e = env(b);
    // Empty key file, no database yet: a new key is written.
    std::fs::write(e.key_path(), b"").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(e.key_path(), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (sink, handle) = e.start().await;
    assert!(sink.is_persistent(), "{:?}", sink.status());
    publish_n(&sink, 0, 3, &e.clock).await;
    handle.shutdown().await;
    let key = std::fs::read_to_string(e.key_path()).unwrap();
    assert_eq!(key.trim().len(), 64);

    // Truncated key next to chained rows: degrade, never replace it.
    std::fs::write(e.key_path(), &key.as_bytes()[..20]).unwrap();
    let (sink, handle) = e.start().await;
    let reason = degraded_reason(&sink, "history");
    assert!(reason.contains("restore it from a backup"), "{reason}");
    assert_degraded_but_working(&sink, &e.clock).await;
    handle.shutdown().await;
    assert_eq!(std::fs::read(e.key_path()).unwrap(), &key.as_bytes()[..20]);

    // Restoring the key brings everything back, chain intact.
    std::fs::write(e.key_path(), key.as_bytes()).unwrap();
    let (sink, handle) = e.start().await;
    assert!(sink.is_persistent());
    assert!(sink.store().verify_chain().await.unwrap().ok);
    handle.shutdown().await;
}

async fn invalid_configuration_still_refuses_to_start(b: Backend) {
    let e = env(b);
    let mut cfg = e.cfg.clone();
    cfg.store_raw = true;
    assert!(matches!(
        start_with(&cfg, e.opts()).await,
        Err(HistoryError::Config(_))
    ));
    let mut cfg = e.cfg.clone();
    cfg.url = "mysql://db/x".into();
    assert!(matches!(
        start_with(&cfg, e.opts()).await,
        Err(HistoryError::Config(_))
    ));
}

// ------------------------------------------------------------ item 6 / 9

async fn publish_never_blocks_and_block_changes_survive_an_event_flood(b: Backend) {
    let e = env(b);
    let mut opts = e.opts();
    opts.queue_capacity = 8;
    let (sink, handle) = start_with(&e.cfg, opts).await.unwrap();
    let block = |target: &str| BlockOp::Apply {
        target: target.into(),
        action: "blocked",
        level: 1,
        until: None,
        strike_count: 1,
        request_id: None,
        actor: "auto".into(),
        note: None,
        at: e.clock.now(),
        kernel_drop: false,
    };
    sink.record_block(block("key:flood")).unwrap();
    let t = Instant::now();
    for i in 0..5000 {
        sink.publish(&event(i, &e.clock)).await;
    }
    assert!(t.elapsed() < Duration::from_secs(5), "publish blocked");
    // The release is not crowded out by the flood.
    sink.record_block(BlockOp::Remove {
        target: "key:flood".into(),
        action: "released",
        actor: "admin".into(),
        note: None,
        at: e.clock.now(),
    })
    .unwrap();
    sink.flush().await.unwrap();
    let st = sink.stats().snapshot();
    assert!(st.dropped > 0, "{st:?}");
    assert_eq!(st.block_dropped, 0, "{st:?}");
    assert!(sink.store().active_blocks().await.unwrap().is_empty());
    let hist = sink
        .store()
        .block_history(Some("key:flood"), None, None)
        .await
        .unwrap();
    assert_eq!(hist.items.len(), 2);
    assert!(sink.store().verify_chain().await.unwrap().ok);
    handle.shutdown().await;
}

// ------------------------------------------------------------ item 7

/// Early retention never removes the newest 1000 events
/// (`TRIM_KEEP_EVENTS` in the writer) nor anything from the last hour.
const TRIM_FLOOR: i64 = 1000;

/// Health component of `history.max_db_mb`.
const SIZE_COMPONENT: &str = "history_db_size";

/// Events of the type the tests publish (not `system.*` rows).
async fn alert_count(sink: &HistorySink, since_ms: i64) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE type = 'inbound.alert' AND ts_ms >= $1")
        .bind(since_ms)
        .fetch_one(sink.store().pool())
        .await
        .unwrap()
}

/// Polls (bounded) until the size cap stopped trimming with a reason
/// containing `why`. Returns the fewest events seen while waiting.
async fn wait_trimming_stopped(sink: &HistorySink, why: &str) -> i64 {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut fewest = i64::MAX;
    loop {
        sink.flush().await.unwrap();
        fewest = fewest.min(sink.store().event_count().await.unwrap());
        let reason = sink
            .status()
            .degraded
            .into_iter()
            .find(|d| d.component == SIZE_COMPONENT)
            .map(|d| d.reason);
        if reason.as_deref().is_some_and(|r| r.contains(why)) {
            return fewest;
        }
        assert!(
            Instant::now() < deadline,
            "trimming did not stop ({why}): {reason:?}, {} events",
            sink.store().event_count().await.unwrap()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Events two hours old (past the minimum age of early retention) and a
/// store clock at "now".
fn aged_clocks(e: &Env) -> ManualClock {
    let past = ManualClock::fixed();
    e.clock.advance(Duration::from_secs(2 * 3600));
    past
}

#[tokio::test]
async fn max_db_mb_trims_the_oldest_rows_with_a_signed_anchor() {
    let e = env(Backend::Sqlite);
    let mut cfg = e.cfg.clone();
    cfg.max_db_mb = 1;
    let mut opts = e.opts();
    opts.maintenance_interval = Some(Duration::from_millis(50));
    opts.queue_capacity = 100_000;
    let past = aged_clocks(&e);
    let (sink, handle) = start_with(&cfg, opts).await.unwrap();
    publish_n(&sink, 0, 4000, &past).await;
    // 1000 events take more than 1 MiB: the oldest are removed down to the
    // floor, then trimming stops and says why.
    let fewest = wait_trimming_stopped(&sink, "floor").await;
    let store = sink.store().clone();
    let after = alert_count(&sink, 0).await;
    assert!(after < 4000, "{after}");
    assert!(fewest >= TRIM_FLOOR, "{fewest}");
    // Stopped, not looping: later retries keep the newest TRIM_FLOOR rows
    // (a `system.degraded` row displaces at most an old alert or two).
    tokio::time::sleep(Duration::from_millis(2500)).await;
    sink.flush().await.unwrap();
    assert!(store.event_count().await.unwrap() >= TRIM_FLOOR);
    let later = alert_count(&sink, 0).await;
    assert!((after - 2..=after).contains(&later), "{after} -> {later}");
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert!(rep.first_seq.unwrap() > 1, "{rep:?}");
    handle.shutdown().await;
}

/// A writer far behind (thousands of queued events) while the size is
/// checked every millisecond: trims never stack up behind the backlog, so
/// the newest events and the last hour survive and the chain verifies.
#[tokio::test]
async fn max_db_mb_never_trims_below_the_floor_behind_a_slow_writer() {
    let e = env(Backend::Sqlite);
    let mut cfg = e.cfg.clone();
    cfg.max_db_mb = 1;
    let mut opts = e.opts();
    opts.maintenance_interval = Some(Duration::from_millis(1));
    opts.queue_capacity = 100_000;
    let past = aged_clocks(&e);
    let (sink, handle) = start_with(&cfg, opts).await.unwrap();
    for i in 0..4500 {
        sink.publish(&event(i, &past)).await;
    }
    // The last hour is never trimmed early, even beyond the newest 1000.
    for i in 4500..6000 {
        sink.publish(&event(i, &e.clock)).await;
    }
    let fewest = wait_trimming_stopped(&sink, "floor").await;
    assert!(fewest >= TRIM_FLOOR, "{fewest}");
    let now_ms = shield_history::clock::to_ms(e.clock.now());
    assert_eq!(alert_count(&sink, now_ms - 3_600_000).await, 1500);
    let left = alert_count(&sink, 0).await;
    assert!((1500..6000).contains(&left), "{left}");
    let rep = sink.store().verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert!(rep.first_seq.unwrap() > 1, "{rep:?}");
    handle.shutdown().await;
}

/// Most of the space is data early retention does not remove: one trim
/// shows that removing events cannot reach the cap, so trimming stops
/// (reported) instead of deleting events down to the floor.
#[tokio::test]
async fn max_db_mb_stops_when_other_data_fills_the_database() {
    let e = env(Backend::Sqlite);
    let past = aged_clocks(&e);
    {
        let (sink, handle) = e.start().await;
        publish_n(&sink, 0, 4000, &past).await;
        handle.shutdown().await;
    }
    let pool = raw_pool(&e.cfg.url).await;
    for sql in [
        "CREATE TABLE ballast (b BLOB)",
        "INSERT INTO ballast VALUES (zeroblob(12582912))",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    pool.close().await;
    let mut cfg = e.cfg.clone();
    cfg.max_db_mb = 4;
    let mut opts = e.opts();
    opts.maintenance_interval = Some(Duration::from_millis(5));
    let (sink, handle) = start_with(&cfg, opts).await.unwrap();
    wait_trimming_stopped(&sink, "other data").await;
    let after = alert_count(&sink, 0).await;
    assert!((2000..4000).contains(&after), "{after}");
    // Stopped: no further trims while nothing changes.
    tokio::time::sleep(Duration::from_millis(500)).await;
    sink.flush().await.unwrap();
    assert_eq!(alert_count(&sink, 0).await, after);
    let rep = sink.store().verify_chain().await.unwrap();
    assert!(rep.ok && rep.first_seq.unwrap() > 1, "{rep:?}");
    handle.shutdown().await;
}

#[tokio::test]
async fn low_free_disk_pauses_non_critical_events_only() {
    let e = env(Backend::Sqlite);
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
    assert!(degraded_reason(&sink, "history_disk").contains("watermark"));
    let before = sink.store().event_count().await.unwrap();
    sink.publish(&event_sev(1, Severity::Low, &e.clock)).await;
    sink.publish(&event_sev(2, Severity::Critical, &e.clock))
        .await;
    sink.flush().await.unwrap();
    assert_eq!(sink.stats().snapshot().low_disk_dropped, 1);
    let kinds: Vec<String> = sqlx::query_scalar("SELECT severity FROM events WHERE seq > $1")
        .bind(before)
        .fetch_all(sink.store().pool())
        .await
        .unwrap();
    assert!(kinds.contains(&"critical".to_string()), "{kinds:?}");
    assert!(!kinds.contains(&"low".to_string()), "{kinds:?}");
    handle.shutdown().await;
}

#[tokio::test]
async fn wal_size_is_limited() {
    let e = env(Backend::Sqlite);
    let (sink, handle) = e.start().await;
    let limit: i64 = sqlx::query("PRAGMA journal_size_limit")
        .fetch_one(sink.store().pool())
        .await
        .unwrap()
        .get(0);
    assert_eq!(limit, 64 * 1024 * 1024);
    handle.shutdown().await;
}

/// The periodic retention run is a supervised task like the writer
/// (listed in the status, restarted after a panic, stopped on shutdown).
async fn retention_ticker_is_supervised(b: Backend) {
    let e = env(b);
    let opts = HistoryOptions {
        retention_interval: Some(Duration::from_secs(3600)),
        ..e.opts()
    };
    let (sink, handle) = start_with(&e.cfg, opts).await.unwrap();
    let task = sink
        .status()
        .tasks
        .into_iter()
        .find(|t| t.name == shield_history::RETENTION_TASK)
        .expect("retention task listed");
    assert_eq!(task.state, TaskState::Running);
    handle.shutdown().await;
    let task = sink
        .status()
        .tasks
        .into_iter()
        .find(|t| t.name == shield_history::RETENTION_TASK)
        .unwrap();
    assert_eq!(task.state, TaskState::Stopped);
    // Without an interval there is no task.
    let e = env(b);
    let (sink, handle) = e.start().await;
    assert!(!sink
        .status()
        .tasks
        .iter()
        .any(|t| t.name == shield_history::RETENTION_TASK));
    handle.shutdown().await;
}

// ------------------------------------------------------------ item 8

async fn absurd_retention_values_neither_panic_nor_wipe(b: Backend) {
    let e = env(b);
    let mut cfg = e.cfg.clone();
    cfg.retention.events_days = 999_999_999;
    cfg.retention.request_log_days = u32::MAX;
    let (sink, handle) = start_with(&cfg, e.opts()).await.unwrap();
    publish_n(&sink, 0, 3, &e.clock).await;
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    assert_eq!(sink.store().event_count().await.unwrap(), 3);
    let writer = sink
        .status()
        .tasks
        .into_iter()
        .find(|t| t.name == "history_writer")
        .unwrap();
    assert_eq!(writer.state, TaskState::Running);
    assert_eq!(writer.restarts, 0);
    handle.shutdown().await;

    // 0 days is raised to 1: an hourly run must not delete everything.
    let e = env(b);
    let mut cfg = e.cfg.clone();
    cfg.retention.events_days = 0;
    let (sink, handle) = start_with(&cfg, e.opts()).await.unwrap();
    publish_n(&sink, 0, 2, &e.clock).await;
    e.clock.advance(Duration::from_secs(2 * 86400));
    publish_n(&sink, 2, 1, &e.clock).await;
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    assert_eq!(sink.store().event_count().await.unwrap(), 1);
    assert!(sink.store().verify_chain().await.unwrap().ok);

    // Range queries reject absurd day counts instead of panicking.
    for days in [0u32, 36_501, 4_000_000_000] {
        assert!(matches!(
            sink.store().top_attackers(days, 10).await,
            Err(HistoryError::BadRequest(_))
        ));
    }
    assert!(sink.store().top_attackers(36_500, 10).await.is_ok());
    handle.shutdown().await;
}

// ------------------------------------------------------------ item 10

/// The checkpoint is in the database file (not only in a lazily synced
/// WAL) before the checkpoint file is written.
#[tokio::test]
async fn checkpoint_reaches_the_database_file_before_the_checkpoint_file() {
    let e = env(Backend::Sqlite);
    let (sink, handle) = e.start().await;
    publish_n(&sink, 0, 3, &e.clock).await;
    let cp = sink.checkpoint().await.unwrap();
    let copy = e.dir.path().join("copy.db");
    std::fs::copy(e.dir.path().join("h.db"), &copy).unwrap();
    let pool = raw_pool(&format!("sqlite://{}", copy.display())).await;
    let stored: String =
        sqlx::query_scalar("SELECT value FROM meta WHERE key = 'chain_checkpoint'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let stored: Checkpoint = serde_json::from_str(&stored).unwrap();
    assert_eq!(stored, cp);
    let file: Checkpoint = serde_json::from_str(
        &std::fs::read_to_string(e.dir.path().join("chain.key.checkpoint")).unwrap(),
    )
    .unwrap();
    assert_eq!(file, cp);
    pool.close().await;
    handle.shutdown().await;
}

/// A checkpoint file slightly ahead of an otherwise intact database (the
/// result of a power loss with the old code) alarms once, is kept aside
/// and checkpointing resumes.
async fn checkpoint_file_slightly_ahead_recovers_after_one_alert(b: Backend) {
    let e = env(b);
    let cp1;
    {
        let (sink, handle) = e.start().await;
        publish_n(&sink, 0, 5, &e.clock).await;
        cp1 = sink.checkpoint().await.unwrap();
        publish_n(&sink, 5, 3, &e.clock).await;
        sink.checkpoint().await.unwrap();
        publish_n(&sink, 8, 2, &e.clock).await;
        handle.shutdown().await;
    }
    // Power loss: everything after cp1 (and its own event row) is gone,
    // including the newer checkpoints in `meta`; the file survived.
    let keep = cp1.head("events").unwrap().seq + 1;
    let pool = raw_pool(&e.cfg.url).await;
    for sql in [
        "DELETE FROM deliveries WHERE event_id IN (SELECT id FROM events WHERE seq > $1)",
        "DELETE FROM findings WHERE event_id IN (SELECT id FROM events WHERE seq > $1)",
        "DELETE FROM events WHERE seq > $1",
    ] {
        sqlx::query(sql).bind(keep).execute(&pool).await.unwrap();
    }
    sqlx::query("UPDATE meta SET value = $1 WHERE key = 'chain_checkpoint'")
        .bind(serde_json::to_string(&cp1).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let (sink, handle) = e.start().await;
    sink.flush().await.unwrap();
    assert_eq!(sink.status().integrity, "ok", "{:?}", sink.status());
    let alerts: Vec<String> = sqlx::query_scalar(
        "SELECT summary FROM events WHERE type = 'system.degraded' ORDER BY seq",
    )
    .fetch_all(sink.store().pool())
    .await
    .unwrap();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(
        alerts[0].contains("behind its checkpoint file"),
        "{alerts:?}"
    );
    let aside: Vec<_> = std::fs::read_dir(e.dir.path())
        .unwrap()
        .filter_map(|f| f.ok())
        .filter(|f| {
            f.file_name()
                .to_string_lossy()
                .contains(".checkpoint.ahead-")
        })
        .collect();
    assert_eq!(aside.len(), 1);
    // Checkpointing works again and rewrites the file.
    let cp = sink.checkpoint().await.unwrap();
    let file: Checkpoint = serde_json::from_str(
        &std::fs::read_to_string(e.dir.path().join("chain.key.checkpoint")).unwrap(),
    )
    .unwrap();
    assert_eq!(file, cp);
    assert!(sink.verify_full(None).await.unwrap().ok);
    handle.shutdown().await;
}

// ------------------------------------------------------------ item 13

// The panic hook exists in debug builds only (`panic_writer_for_tests`).
#[cfg(debug_assertions)]
async fn writer_panic_is_supervised_and_restarted(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    publish_n(&sink, 0, 3, &e.clock).await;
    sink.panic_writer_for_tests().unwrap();
    let mut restarted = false;
    for _ in 0..300 {
        let w = sink
            .status()
            .tasks
            .into_iter()
            .find(|t| t.name == "history_writer")
            .unwrap();
        if w.restarts >= 1 && w.state == TaskState::Running {
            assert!(w.last_error.as_deref().unwrap().contains("panic"));
            restarted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(restarted, "{:?}", sink.status());
    publish_n(&sink, 3, 3, &e.clock).await;
    assert_eq!(sink.store().event_count().await.unwrap(), 6);
    let rep = sink.store().verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    handle.shutdown().await;
}

// ------------------------------------------------------------ upgrade

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v0.1.0")
}

/// A database, chain key and checkpoint file written by v0.1.0 (see
/// tests/fixtures/v0.1.0/gen_fixture.rs.txt) open with the current code, verify (full
/// and incremental, starting from the old checkpoint), keep the webhook
/// secret readable and continue the chains.
#[tokio::test]
async fn v010_database_key_and_checkpoint_still_load() {
    let e = env(Backend::Sqlite);
    for f in ["h.db", "chain.key", "chain.key.checkpoint"] {
        std::fs::copy(fixture_dir().join(f), e.dir.path().join(f)).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in ["h.db", "chain.key", "chain.key.checkpoint"] {
            std::fs::set_permissions(e.dir.path().join(f), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
    }
    let old_cp: Checkpoint = serde_json::from_str(
        &std::fs::read_to_string(e.dir.path().join("chain.key.checkpoint")).unwrap(),
    )
    .unwrap();
    let (sink, handle) = e.start().await;
    assert!(sink.is_persistent(), "{:?}", sink.status());
    sink.flush().await.unwrap();
    assert_eq!(sink.status().integrity, "ok", "{:?}", sink.status());
    let full = sink.verify_full(None).await.unwrap();
    assert!(full.ok, "{full:?}");
    assert!(
        full.first_seq.unwrap() > 1,
        "retention anchor from v0.1.0: {full:?}"
    );
    let inc = sink.verify_incremental().await.unwrap();
    assert!(
        inc.ok && inc.verified_from_seq == old_cp.head("events").map(|h| h.seq),
        "{inc:?}"
    );
    let t = sink.store().targets();
    assert_eq!(t.len(), 1);
    assert_eq!(
        sink.store().target_secret(&t[0]).unwrap().as_deref(),
        Some("old-secret")
    );
    // Schema v3 (kernel_drop column), v4 (client address of admin
    // requests) and v5 (access-record chain) were applied on top of v2; the
    // v0.1.0 rows have no eligibility and no address stored (NULL =
    // unknown), and still verify (checked above).
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM schema_version ORDER BY version")
            .fetch_all(sink.store().pool())
            .await
            .unwrap();
    assert_eq!(versions, vec![1, 2, 3, 4, 5]);
    let old_admin_rows = sink.store().admin_access_log(100).await.unwrap();
    assert!(!old_admin_rows.is_empty());
    assert!(
        old_admin_rows.iter().all(|r| r.client_ip.is_none()),
        "{old_admin_rows:?}"
    );
    let old_blocks = sink.store().active_blocks().await.unwrap();
    assert_eq!(old_blocks.len(), 2);
    assert!(
        old_blocks.iter().all(|b| b.kernel_drop.is_none()),
        "{old_blocks:?}"
    );
    let old_history = sink.store().block_history(None, None, None).await.unwrap();
    // New rows continue the old chains.
    publish_n(&sink, 100, 3, &e.clock).await;
    sink.store()
        .log_admin_access("ops", "/admin/after-upgrade", None, Some(200))
        .await
        .unwrap();
    // Eligibility is stored with new blocks, and re-applying an old target
    // fills it in; the chained block_history rows of v0.1.0 stay as they were.
    for (target, kernel_drop) in [("ip:10.9.9.9", true), ("ip:192.0.2.5", false)] {
        sink.record_block(BlockOp::Apply {
            target: target.into(),
            action: "extended",
            level: 3,
            until: None,
            strike_count: 4,
            request_id: None,
            actor: "auto".into(),
            note: None,
            at: e.clock.now(),
            kernel_drop,
        })
        .unwrap();
    }
    sink.flush().await.unwrap();
    let blocks = sink.store().active_blocks().await.unwrap();
    let kd = |t: &str| blocks.iter().find(|b| b.target == t).unwrap().kernel_drop;
    assert_eq!(kd("ip:10.9.9.9"), Some(true));
    assert_eq!(kd("ip:192.0.2.5"), Some(false));
    assert_eq!(kd("key:old"), None);
    let history = sink.store().block_history(None, None, None).await.unwrap();
    assert_eq!(history.items.len(), old_history.items.len() + 2);
    for old in &old_history.items {
        let now = history.items.iter().find(|h| h.id == old.id).unwrap();
        assert_eq!(
            (&now.target, &now.action, now.level, now.ts_ms),
            (&old.target, &old.action, old.level, old.ts_ms)
        );
    }
    let cp = sink.checkpoint().await.unwrap();
    assert!(cp.head("events").unwrap().seq > old_cp.head("events").unwrap().seq);
    assert!(sink.store().verify_chain().await.unwrap().ok);
    let full = sink.verify_full(None).await.unwrap();
    assert!(full.ok, "{full:?}");
    handle.shutdown().await;
}

/// The memory fallback (history degraded at start-up) runs the same
/// migrations: block eligibility round-trips there too.
async fn kernel_drop_flag_round_trips_in_memory_fallback(b: Backend) {
    let e = env(b);
    // Not a SQLite file (a database of a newer release with PostgreSQL):
    // history degrades to the in-memory store.
    if b.is_postgres() {
        e.db.refuse_open(true).await;
    } else {
        std::fs::write(e.dir.path().join("h.db"), vec![0x5au8; 8192]).unwrap();
    }
    let (sink, handle) = e.start().await;
    assert!(!sink.is_persistent(), "{:?}", sink.status());
    for (target, kernel_drop) in [("ip:192.0.2.7", true), ("unauth-ip:192.0.2.8", false)] {
        sink.record_block(BlockOp::Apply {
            target: target.into(),
            action: "blocked",
            level: 3,
            until: None,
            strike_count: 3,
            request_id: None,
            actor: "auto".into(),
            note: None,
            at: e.clock.now(),
            kernel_drop,
        })
        .unwrap();
    }
    sink.flush().await.unwrap();
    let blocks = sink.store().active_blocks().await.unwrap();
    let kd = |t: &str| blocks.iter().find(|b| b.target == t).unwrap().kernel_drop;
    assert_eq!(kd("ip:192.0.2.7"), Some(true));
    assert_eq!(kd("unauth-ip:192.0.2.8"), Some(false));
    handle.shutdown().await;
}

/// `h.db` and the size of its WAL (0 when there is none).
fn db_files(e: &Env) -> (Vec<u8>, u64) {
    let db = std::fs::read(e.dir.path().join("h.db")).unwrap();
    let wal = std::fs::metadata(e.dir.path().join("h.db-wal")).map_or(0, |m| m.len());
    (db, wal)
}

/// Every row of every table of a PostgreSQL history database, as text
/// (what "not written" is compared on).
async fn pg_contents(pool: &sqlx::AnyPool) -> Vec<u8> {
    let mut out = Vec::new();
    for table in [
        "schema_version",
        "meta",
        "events",
        "findings",
        "request_log",
        "notify_targets",
        "deliveries",
        "block_history",
        "active_blocks",
        "admin_access_log",
        "raw_requests",
        "added_by_a_newer_release",
    ] {
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT CAST(t AS TEXT) FROM {table} t ORDER BY CAST(t AS TEXT)"
        )))
        .fetch_all(pool)
        .await
        .unwrap();
        out.extend(format!("{table}: {rows:?}\n").into_bytes());
    }
    out
}

/// A database written by a newer release (its schema version is one above
/// this build's, as after an upgrade followed by a rollback to the older
/// package) is refused: history degrades to the in-memory store with a
/// message that says what happened and what to do, Shield keeps working,
/// and the database is never written.
async fn database_of_a_newer_release_is_refused_and_never_written(b: Backend) {
    let e = env(b);
    let v020 = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v0.2.0");
    // PostgreSQL: a database this build created (there is no file of an
    // older release to start from).
    let files: &[&str] = if b.is_postgres() {
        &[]
    } else {
        &["h.db", "chain.key", "chain.key.checkpoint"]
    };
    for f in files {
        std::fs::copy(v020.join(f), e.dir.path().join(f)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(e.dir.path().join(f), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
    }
    // The newer release: this build's schema (migrated and used by this
    // build), then one schema version more.
    let (sink, handle) = e.start().await;
    assert!(sink.is_persistent());
    publish_n(&sink, 0, 3, &e.clock).await;
    handle.shutdown().await;
    sink.store().close().await;
    drop(sink);
    let pool = raw_pool(&e.cfg.url).await;
    let current: i64 = sqlx::query_scalar("SELECT MAX(version) FROM schema_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    let newer = current + 1;
    sqlx::query("INSERT INTO schema_version (version, applied_at) VALUES ($1, 0)")
        .bind(newer)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE added_by_a_newer_release (id TEXT PRIMARY KEY)")
        .execute(&pool)
        .await
        .unwrap();
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    let before = if b.is_postgres() {
        (pg_contents(&pool).await, 0)
    } else {
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&pool)
            .await
            .unwrap();
        db_files(&e)
    };
    pool.close().await;
    assert_eq!(before.1, 0);

    let (sink, handle) = e.start().await;
    let reason = degraded_reason(&sink, "history");
    for want in [
        "written by a newer release".to_string(),
        format!("schema version {newer}"),
        format!("up to {current}"),
        "left unchanged".to_string(),
        "release that wrote it".to_string(),
        "backup".to_string(),
    ] {
        assert!(reason.contains(&want), "{want:?} not in {reason}");
    }
    assert_degraded_but_working(&sink, &e.clock).await;
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    handle.shutdown().await;
    sink.store().close().await;
    drop(sink);

    let pool = raw_pool(&e.cfg.url).await;
    let after = if b.is_postgres() {
        (pg_contents(&pool).await, 0)
    } else {
        db_files(&e)
    };
    assert!(after.0 == before.0, "the database was written");
    assert_eq!(after.1, 0, "the WAL was written");
    let version: i64 = sqlx::query_scalar("SELECT MAX(version) FROM schema_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(version, newer);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, events);
    pool.close().await;
}

crate::backend_tests! {
    startup_verification_is_incremental,
    new_rows_verified_incrementally_old_rows_by_the_full_walk,
    full_verification_is_single_flight_and_rate_limited,
    failed_migration_degrades,
    empty_chain_key_is_replaced_only_when_nothing_is_chained,
    invalid_configuration_still_refuses_to_start,
    publish_never_blocks_and_block_changes_survive_an_event_flood,
    retention_ticker_is_supervised,
    absurd_retention_values_neither_panic_nor_wipe,
    checkpoint_file_slightly_ahead_recovers_after_one_alert,
    writer_panic_is_supervised_and_restarted,
    kernel_drop_flag_round_trips_in_memory_fallback,
    database_of_a_newer_release_is_refused_and_never_written,
}
