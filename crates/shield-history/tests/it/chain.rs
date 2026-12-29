//! Keyed audit chains, checkpoints and auxiliary chains (audit M14).

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::testdb::{Backend, TestDb};
use shield_config::{HistoryConfig, NotifyTarget};
use shield_core::{
    AccessRecord, AccessVerdict, Action, EventKind, EventSink, RequestRecorder, SecurityEvent,
    Severity, Source, Stage,
};
use shield_history::{
    start_with, BlockOp, Checkpoint, Clock, HistoryHandle, HistoryOptions, HistorySink,
    ManualClock, CHECKPOINT_EVENT,
};
use uuid::Uuid;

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
            chain_key_file: Some(self.key_path()),
            clock: Arc::new(self.clock.clone()),
            node: "n1".into(),
            ..Default::default()
        }
    }

    async fn start(&self) -> (Arc<HistorySink>, HistoryHandle) {
        start_with(&self.cfg, self.opts()).await.unwrap()
    }
}

fn event(ip: &str, clock: &ManualClock) -> SecurityEvent {
    let src = Source::from_peer(ip.parse::<IpAddr>().unwrap());
    let mut ev = SecurityEvent::new(
        EventKind::InboundBlocked,
        src,
        Stage::RequestPrompt,
        Action::Block {
            reason: "injection".into(),
        },
    )
    .with_severity(Severity::High)
    .with_request(Uuid::now_v7(), "/v1/chat/completions");
    ev.ts = shield_history::clock::from_ms(shield_history::clock::to_ms(clock.now()));
    ev
}

async fn publish_n(sink: &HistorySink, n: usize, clock: &ManualClock) {
    for i in 0..n {
        sink.publish(&event(&format!("10.0.0.{i}"), clock)).await;
    }
    sink.flush().await.unwrap();
}

fn access(ip: &str, clock: &ManualClock) -> AccessRecord {
    AccessRecord {
        request_id: Uuid::now_v7(),
        ts: clock.now(),
        source: Source::from_peer(ip.parse::<IpAddr>().unwrap()),
        method: "POST".into(),
        path: "/v1/chat/completions".into(),
        model: Some("m".into()),
        status: 200,
        verdict: AccessVerdict::Allow,
        stream: false,
        prompt_tokens: Some(10),
        completion_tokens: Some(5),
        latency_ms: 30,
    }
}

fn block(target: &str, clock: &ManualClock) -> BlockOp {
    BlockOp::Apply {
        target: target.into(),
        action: "blocked",
        level: 1,
        until: Some(clock.now() + shield_core::datetime::SignedDuration::minutes(10)),
        strike_count: 1,
        request_id: None,
        actor: "auto".into(),
        note: None,
        at: clock.now(),
        kernel_drop: false,
    }
}

/// Group/world-readable key files (Kubernetes secret mounts) are accepted
/// with a warning; a key file others can write is refused, which degrades
/// history (memory-only) instead of failing start-up.
#[cfg(unix)]
async fn chain_key_file_is_created_0600_and_loose_modes_degrade(b: Backend) {
    use std::os::unix::fs::PermissionsExt;
    let e = env(b);
    let (sink, handle) = e.start().await;
    assert!(sink.is_persistent());
    drop(sink);
    handle.shutdown().await;
    let mode = std::fs::metadata(e.key_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    for readable in [0o640, 0o644] {
        std::fs::set_permissions(e.key_path(), std::fs::Permissions::from_mode(readable)).unwrap();
        let (sink, handle) = e.start().await;
        assert!(sink.is_persistent(), "{readable:o}");
        handle.shutdown().await;
    }
    std::fs::set_permissions(e.key_path(), std::fs::Permissions::from_mode(0o666)).unwrap();
    let (sink, handle) = start_with(&e.cfg, e.opts()).await.unwrap();
    assert!(!sink.is_persistent());
    let st = sink.status();
    assert_eq!(st.mode, "memory");
    let d = st
        .degraded
        .iter()
        .find(|d| d.component == "history")
        .unwrap();
    assert!(d.reason.contains("chmod 600"), "{}", d.reason);
    // The proxy-facing API keeps working.
    publish_n(&sink, 2, &e.clock).await;
    assert_eq!(
        sink.store().event_count().await.unwrap(),
        3,
        "2 events + the degraded event"
    );
    handle.shutdown().await;
}

async fn recomputed_unkeyed_hash_does_not_verify(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    publish_n(&sink, 3, &e.clock).await;
    let store = sink.store().clone();
    assert!(store.verify_chain().await.unwrap().ok);
    // An attacker without the key rewrites row 3 and recomputes an unkeyed hash.
    let (prev,): (String,) = sqlx::query_as("SELECT prev_hash FROM events WHERE seq = 3")
        .fetch_one(store.pool())
        .await
        .unwrap();
    use sha2::{Digest, Sha256};
    let fake = hex::encode(Sha256::digest(format!("{prev}forged").as_bytes()));
    sqlx::query("UPDATE events SET client_ip = '1.2.3.4', hash = $1 WHERE seq = 3")
        .bind(fake)
        .execute(store.pool())
        .await
        .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok);
    assert_eq!(rep.broken_seq, Some(3));
    handle.shutdown().await;
}

async fn wrong_key_fails_verification(b: Backend) {
    let e = env(b);
    {
        let (sink, handle) = e.start().await;
        publish_n(&sink, 2, &e.clock).await;
        handle.shutdown().await;
    }
    std::fs::remove_file(e.key_path()).unwrap();
    // A new key is generated: the old rows no longer verify.
    let (sink, handle) = e.start().await;
    if b.is_postgres() {
        // PostgreSQL: a database written with another key is not opened
        // (the owner record names the other key).
        assert!(!sink.is_persistent());
        let st = sink.status();
        let d = st
            .degraded
            .iter()
            .find(|d| d.component == "history")
            .unwrap();
        assert!(d.reason.contains("another audit chain key"), "{}", d.reason);
    } else {
        let rep = sink.store().verify_chain().await.unwrap();
        assert!(!rep.ok, "{rep:?}");
    }
    handle.shutdown().await;
}

async fn truncating_newest_rows_is_detected_live(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    publish_n(&sink, 5, &e.clock).await;
    let store = sink.store().clone();
    sqlx::query("DELETE FROM events WHERE seq >= 4")
        .execute(store.pool())
        .await
        .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok);
    assert!(
        rep.reason.as_deref().unwrap().contains("truncated"),
        "{rep:?}"
    );
    handle.shutdown().await;
}

async fn truncation_across_restart_is_detected_by_checkpoints(b: Backend) {
    let e = env(b);
    let external: Checkpoint;
    {
        let (sink, handle) = e.start().await;
        publish_n(&sink, 4, &e.clock).await;
        external = sink.checkpoint().await.unwrap();
        assert!(external.head("events").unwrap().seq >= 4);
        handle.shutdown().await;
    }
    // Truncate the newest rows while Shield is stopped.
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&e.cfg.url).await.unwrap();
    sqlx::query("DELETE FROM events WHERE seq >= 3")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    // The stored (shutdown) checkpoint catches it.
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok, "{rep:?}");
    // Even if the attacker also deletes the stored checkpoint and the
    // checkpoint file, the externally kept one still catches it.
    sqlx::query("DELETE FROM meta WHERE key = 'chain_checkpoint'")
        .execute(store.pool())
        .await
        .unwrap();
    std::fs::remove_file(e.checkpoint_path()).unwrap();
    let rep = store.verify_chain_against(Some(&external)).await.unwrap();
    assert!(!rep.ok, "{rep:?}");
    assert!(
        rep.reason.as_deref().unwrap().contains("external"),
        "{rep:?}"
    );

    // A forged checkpoint is rejected.
    let mut forged = external.clone();
    forged.heads[0].seq = 1;
    let rep = store.verify_chain_against(Some(&forged)).await.unwrap();
    assert!(!rep.ok);
    assert!(
        rep.reason.as_deref().unwrap().contains("signature"),
        "{rep:?}"
    );
    handle.shutdown().await;
}

async fn checkpoint_is_verified_and_queued_for_webhooks(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    store
        .sync_config_targets(&[
            NotifyTarget {
                url: "https://receiver.example/hook".into(),
                min_severity: Some(Severity::Critical),
                types: vec![],
                secret: None,
                format: None,
            },
            NotifyTarget {
                url: "https://audit.example/hook".into(),
                min_severity: Some(Severity::Critical),
                types: vec!["system.checkpoint".into()],
                secret: None,
                format: None,
            },
        ])
        .await
        .unwrap();
    publish_n(&sink, 2, &e.clock).await;
    let cp = sink.checkpoint().await.unwrap();
    sink.flush().await.unwrap();
    assert_eq!(cp.head("events").unwrap().seq, 2);
    let stored = store.latest_checkpoint().await.unwrap().unwrap();
    assert_eq!(stored, cp);

    let (kind, payload): (String, String) =
        sqlx::query_as("SELECT type, payload FROM events ORDER BY seq DESC LIMIT 1")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(kind, CHECKPOINT_EVENT);
    let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
    let from_hook: Checkpoint = serde_json::from_value(v["checkpoint"].clone()).unwrap();
    assert_eq!(from_hook, cp);
    // Checkpoints bypass severity filters, but only targets that opted in
    // to the type get them (a target without a type filter does not).
    let to: Vec<String> = sqlx::query_scalar(
        "SELECT t.url FROM deliveries d JOIN events e ON e.id = d.event_id \
         JOIN notify_targets t ON t.id = d.target_id WHERE e.type = $1",
    )
    .bind(CHECKPOINT_EVENT)
    .fetch_all(store.pool())
    .await
    .unwrap();
    assert_eq!(to, vec!["https://audit.example/hook".to_string()]);

    let rep = store.verify_chain_against(Some(&from_hook)).await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!(rep.checkpoint_seq, Some(2));
    handle.shutdown().await;
}

async fn block_history_and_admin_log_are_chained(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    sink.record_block(block("key:a", &e.clock)).unwrap();
    sink.record_block(block("ip:10.0.0.1", &e.clock)).unwrap();
    sink.flush().await.unwrap();
    for i in 0..3 {
        store
            .log_admin_access("admin", &format!("/admin/x{i}"), None, Some(200))
            .await
            .unwrap();
    }
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    let t: Vec<_> = rep
        .tables
        .iter()
        .map(|t| (t.chain.as_str(), t.checked))
        .collect();
    assert_eq!(
        t,
        vec![
            ("block_history", 2),
            ("admin_access_log", 3),
            ("request_log", 0)
        ]
    );

    sqlx::query("UPDATE block_history SET actor = 'someone' WHERE seq = 1")
        .execute(store.pool())
        .await
        .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok);
    assert!(
        rep.reason.as_deref().unwrap().starts_with("block_history"),
        "{rep:?}"
    );
    sqlx::query("UPDATE block_history SET actor = 'auto' WHERE seq = 1")
        .execute(store.pool())
        .await
        .unwrap();
    assert!(store.verify_chain().await.unwrap().ok);

    // Deleting the newest admin log row is caught by the live head.
    sqlx::query("DELETE FROM admin_access_log WHERE seq = 3")
        .execute(store.pool())
        .await
        .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok);
    assert!(
        rep.reason
            .as_deref()
            .unwrap()
            .starts_with("admin_access_log"),
        "{rep:?}"
    );
    handle.shutdown().await;
}

/// The address an admin request came from is stored and is part of the
/// chain: rows without one (older releases) and rows with one verify
/// together, and changing or removing a stored address is detected.
async fn admin_log_client_address_is_stored_and_chained(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    // A row as older releases wrote it, then rows with an address.
    store
        .log_admin_access("ops", "GET /admin/blocks", None, Some(200))
        .await
        .unwrap();
    store
        .log_admin_access_from(
            "kim.ops",
            "POST /admin/blocks",
            None,
            Some(201),
            Some("10.0.9.7".parse().unwrap()),
        )
        .await
        .unwrap();
    // An IPv4-mapped IPv6 peer is the IPv4 address.
    store
        .log_admin_access_from(
            "lee.audit",
            "GET /admin/events",
            Some("limit=10"),
            Some(200),
            Some("::ffff:192.0.2.5".parse().unwrap()),
        )
        .await
        .unwrap();

    let rows = store.admin_access_log(10).await.unwrap();
    let by_admin = |id: &str| rows.iter().find(|r| r.admin_id == id).unwrap();
    assert_eq!(by_admin("ops").client_ip, None);
    assert_eq!(by_admin("kim.ops").client_ip.as_deref(), Some("10.0.9.7"));
    assert_eq!(
        by_admin("lee.audit").client_ip.as_deref(),
        Some("192.0.2.5")
    );
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");

    for tamper in [
        "UPDATE admin_access_log SET client_ip = '10.0.9.8' WHERE admin_id = 'kim.ops'",
        "UPDATE admin_access_log SET client_ip = NULL WHERE admin_id = 'kim.ops'",
        "UPDATE admin_access_log SET client_ip = '127.0.0.1' WHERE admin_id = 'ops'",
    ] {
        sqlx::query(tamper).execute(store.pool()).await.unwrap();
        let rep = store.verify_chain().await.unwrap();
        assert!(!rep.ok, "{tamper}: {rep:?}");
        assert!(
            rep.reason
                .as_deref()
                .unwrap()
                .starts_with("admin_access_log"),
            "{rep:?}"
        );
        // Put the original value back for the next case.
        sqlx::query(
            "UPDATE admin_access_log SET client_ip = CASE admin_id \
             WHEN 'kim.ops' THEN '10.0.9.7' WHEN 'ops' THEN NULL ELSE client_ip END",
        )
        .execute(store.pool())
        .await
        .unwrap();
        assert!(store.verify_chain().await.unwrap().ok, "{tamper}: restored");
    }
    handle.shutdown().await;
}

async fn retention_signs_anchors_for_all_chains(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    publish_n(&sink, 3, &e.clock).await;
    sink.record_block(block("key:a", &e.clock)).unwrap();
    RequestRecorder::record(&*sink, &access("10.0.0.1", &e.clock));
    sink.flush().await.unwrap();
    store
        .log_admin_access("admin", "/admin/old", None, Some(200))
        .await
        .unwrap();
    e.clock.advance(std::time::Duration::from_secs(400 * 86400));
    publish_n(&sink, 1, &e.clock).await;
    sink.record_block(block("key:b", &e.clock)).unwrap();
    RequestRecorder::record(&*sink, &access("10.0.0.2", &e.clock));
    sink.flush().await.unwrap();
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    store
        .log_admin_access("admin", "/admin/new", None, Some(200))
        .await
        .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!(rep.first_seq, Some(4));
    for t in &rep.tables {
        assert_eq!(t.first_seq, Some(2), "{t:?}");
    }

    // Replacing an anchor with an unsigned / forged one is detected.
    sqlx::query("UPDATE meta SET value = '1:abcd' WHERE key = 'chain_anchor:block_history'")
        .execute(store.pool())
        .await
        .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok);
    handle.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn db_wal_and_shm_files_are_0600() {
    use std::os::unix::fs::PermissionsExt;
    let e = env(Backend::Sqlite);
    let db = e.dir.path().join("h.db");
    // A database left behind by an older version with loose modes.
    std::fs::write(&db, b"").unwrap();
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (sink, handle) = e.start().await;
    publish_n(&sink, 3, &e.clock).await;
    for suffix in ["", "-wal", "-shm"] {
        let mut name = db.as_os_str().to_owned();
        name.push(suffix);
        let p = PathBuf::from(name);
        if let Ok(m) = std::fs::metadata(&p) {
            assert_eq!(m.permissions().mode() & 0o777, 0o600, "{}", p.display());
        } else {
            assert_ne!(suffix, "", "main db file must exist");
        }
    }
    handle.shutdown().await;
}

async fn raw_pool(e: &Env) -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    sqlx::AnyPool::connect(&e.cfg.url).await.unwrap()
}

async fn count(pool: &sqlx::AnyPool, sql: &str) -> i64 {
    use sqlx::Row;
    sqlx::query(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_one(pool)
        .await
        .unwrap()
        .get::<i64, _>("n")
}

#[cfg(unix)]
async fn checkpoint_file_is_written_0600(b: Backend) {
    use std::os::unix::fs::PermissionsExt;
    let e = env(b);
    let (sink, handle) = e.start().await;
    publish_n(&sink, 3, &e.clock).await;
    let cp = sink.checkpoint().await.unwrap();
    handle.shutdown().await;
    let text = std::fs::read_to_string(e.checkpoint_path()).unwrap();
    let on_disk: Checkpoint = serde_json::from_str(&text).unwrap();
    assert!(on_disk.head("events").unwrap().seq >= cp.head("events").unwrap().seq);
    let mode = std::fs::metadata(e.checkpoint_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

/// OPS-5: tail + `meta` checkpoint row deleted while stopped.
async fn tail_and_meta_checkpoint_deletion_is_detected_and_not_laundered(b: Backend) {
    let e = env(b);
    {
        let (sink, handle) = e.start().await;
        publish_n(&sink, 25, &e.clock).await;
        handle.shutdown().await;
    }
    let pool = raw_pool(&e).await;
    sqlx::query("DELETE FROM events WHERE seq > 20")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM meta WHERE key = 'chain_checkpoint'")
        .execute(&pool)
        .await
        .unwrap();

    // First restart: verification fails, loudly (critical event).
    let (sink, handle) = e.start().await;
    sink.flush().await.unwrap();
    let rep = sink.store().verify_chain().await.unwrap();
    assert!(!rep.ok, "{rep:?}");
    assert!(rep.reason.as_deref().unwrap().contains("file"), "{rep:?}");
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) AS n FROM events WHERE type = 'system.degraded'"
        )
        .await,
        1
    );
    // No new checkpoint may be written while verification fails.
    assert!(sink.checkpoint().await.is_err());
    handle.shutdown().await;
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) AS n FROM meta WHERE key = 'chain_checkpoint'"
        )
        .await,
        0
    );

    // Second restart does not launder the truncation.
    let (sink, handle) = e.start().await;
    let rep = sink.store().verify_chain().await.unwrap();
    assert!(
        !rep.ok,
        "second restart re-anchored the truncation: {rep:?}"
    );
    handle.shutdown().await;
}

async fn missing_checkpoint_file_with_chained_rows_fails_verification(b: Backend) {
    let e = env(b);
    {
        let (sink, handle) = e.start().await;
        publish_n(&sink, 5, &e.clock).await;
        handle.shutdown().await;
    }
    let pool = raw_pool(&e).await;
    sqlx::query("DELETE FROM events WHERE seq > 3")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM meta WHERE key = 'chain_checkpoint'")
        .execute(&pool)
        .await
        .unwrap();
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

async fn existing_db_without_checkpoint_file_adopts_the_stored_checkpoint(b: Backend) {
    let e = env(b);
    {
        let (sink, handle) = e.start().await;
        publish_n(&sink, 5, &e.clock).await;
        handle.shutdown().await;
    }
    // Database from before the checkpoint file existed.
    std::fs::remove_file(e.checkpoint_path()).unwrap();
    let (sink, handle) = e.start().await;
    assert!(sink.store().verify_chain().await.unwrap().ok);
    assert!(e.checkpoint_path().exists());
    handle.shutdown().await;
}

/// Rows without chain columns in `block_history` and `admin_access_log`
/// can only be rows written before the chains existed (schema v1), so
/// they are older than every chained row. One that is newer than the
/// oldest chained row, or that is left after retention removed the whole
/// chain, was inserted outside the chained writer and is reported; rows
/// that are older than the chain still verify as legacy.
async fn unchained_rows_newer_than_the_chain_are_reported(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    e.clock.advance(std::time::Duration::from_secs(3600));
    sink.record_block(block("key:a", &e.clock)).unwrap();
    sink.flush().await.unwrap();
    store
        .log_admin_access("admin", "/admin/blocks", None, Some(200))
        .await
        .unwrap();
    let now = shield_history::clock::to_ms(e.clock.now());
    let chain_start = now;
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");

    let tables = |rep: &shield_history::VerifyReport| -> Vec<(String, bool, i64)> {
        rep.tables
            .iter()
            .map(|t| (t.chain.clone(), t.ok, t.legacy_unchained))
            .collect()
    };

    // A forged admin audit row and a forged block history row, dated after
    // the chains started.
    for (sql, chain) in [
        (
            "INSERT INTO admin_access_log (id, ts, admin_id, endpoint, query, status) \
             VALUES ('forged-1', $1, 'admin', '/admin/blocks/ip:10.9.9.9/release', NULL, 200)",
            "admin_access_log",
        ),
        (
            "INSERT INTO block_history (id, target, action, level, actor, ts) \
             VALUES ('forged-2', 'ip:10.9.9.9', 'released', NULL, 'admin:admin', $1)",
            "block_history",
        ),
    ] {
        sqlx::query(sql)
            .bind(now + 1000)
            .execute(store.pool())
            .await
            .unwrap();
        let rep = store.verify_chain().await.unwrap();
        assert!(!rep.ok, "{chain}: {:?}", tables(&rep));
        let t = rep.tables.iter().find(|t| t.chain == chain).unwrap();
        assert!(!t.ok, "{t:?}");
        assert!(
            t.reason.as_deref().unwrap_or("").contains("unchained"),
            "{t:?}"
        );
        let rep = sink.verify_incremental().await.unwrap();
        assert!(!rep.ok, "incremental: {chain}: {:?}", tables(&rep));
        // Rows from before the chain (an upgraded schema v1 database) are
        // still accepted.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {chain} SET ts = $1 WHERE seq IS NULL"
        )))
        .bind(chain_start - 3_600_000)
        .execute(store.pool())
        .await
        .unwrap();
        let rep = store.verify_chain().await.unwrap();
        assert!(rep.ok, "{chain}: {rep:?}");
        let t = rep.tables.iter().find(|t| t.chain == chain).unwrap();
        assert_eq!(t.legacy_unchained, 1, "{t:?}");
    }
    handle.shutdown().await;
}

/// Once retention removed every chained row of a table (only the signed
/// anchor is left), an unchained row cannot be a leftover from before the
/// chain (retention removes both with the same cut): it is reported.
async fn unchained_rows_after_a_fully_pruned_chain_are_reported(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    sink.record_block(block("key:a", &e.clock)).unwrap();
    sink.flush().await.unwrap();
    store
        .log_admin_access("admin", "/admin/old", None, Some(200))
        .await
        .unwrap();
    e.clock.advance(std::time::Duration::from_secs(400 * 86400));
    sink.run_retention().unwrap();
    sink.flush().await.unwrap();
    assert_eq!(
        count(store.pool(), "SELECT COUNT(*) AS n FROM block_history").await,
        0
    );
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    let now = shield_history::clock::to_ms(e.clock.now());
    sqlx::query(
        "INSERT INTO block_history (id, target, action, level, actor, ts) \
         VALUES ('forged', 'ip:10.9.9.9', 'released', NULL, 'admin:admin', $1)",
    )
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok, "{rep:?}");
    let t = rep
        .tables
        .iter()
        .find(|t| t.chain == "block_history")
        .unwrap();
    assert!(!t.ok && t.legacy_unchained == 1, "{t:?}");
    handle.shutdown().await;
}

/// Only a database that has never been keyed (schema v1, upgraded) gets
/// its legacy head sealed and an unsigned retention anchor signed at
/// start (trust on first use). Once the chain is keyed, an unsigned anchor
/// or an unsealed legacy marker is never signed, and removed events stay a
/// finding of both the full and the incremental verification.
async fn an_unsigned_anchor_is_not_signed_once_the_chain_is_keyed(b: Backend) {
    let e = env(b);
    let (sink, handle) = e.start().await;
    publish_n(&sink, 10, &e.clock).await;
    sink.checkpoint().await.unwrap();
    publish_n(&sink, 5, &e.clock).await;
    handle.shutdown().await;
    drop(sink);

    let pool = raw_pool(&e).await;
    let hash6: String = sqlx::query_scalar("SELECT hash FROM events WHERE seq = 6")
        .fetch_one(&pool)
        .await
        .unwrap();
    for sql in [
        "DELETE FROM deliveries WHERE event_id IN (SELECT id FROM events WHERE seq <= 6)",
        "DELETE FROM findings WHERE event_id IN (SELECT id FROM events WHERE seq <= 6)",
        "DELETE FROM events WHERE seq <= 6",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    for (k, v) in [
        ("chain_anchor", format!("6:{hash6}")),
        ("legacy_chain_seq", "6".to_string()),
    ] {
        sqlx::query(
            "INSERT INTO meta (key, value) VALUES ($1, $2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        )
        .bind(k)
        .bind(v)
        .execute(&pool)
        .await
        .unwrap();
    }
    pool.close().await;

    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    let anchor: String = sqlx::query_scalar("SELECT value FROM meta WHERE key = 'chain_anchor'")
        .fetch_one(store.pool())
        .await
        .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok, "deleted prefix verified: {rep:?}");
    let rep = sink.verify_incremental().await.unwrap();
    assert!(!rep.ok, "deleted prefix verified incrementally: {rep:?}");
    assert_eq!(anchor.split(':').count(), 2, "anchor was signed: {anchor}");
    let seal: Option<String> =
        sqlx::query_scalar("SELECT value FROM meta WHERE key = 'legacy_chain_seal'")
            .fetch_optional(store.pool())
            .await
            .unwrap();
    assert_eq!(seal, None, "legacy marker was sealed");
    handle.shutdown().await;
}

/// The trust-on-first-use seal still applies to a database whose chain was
/// never keyed (events chained with unkeyed SHA-256 before migration 0002,
/// no checkpoint anywhere): its legacy head is sealed on the first start
/// and its unsigned anchor is signed.
async fn a_never_keyed_database_is_sealed_on_first_start(b: Backend) {
    use shield_history::record::legacy_chain_hash;
    let e = env(b);
    let (sink, handle) = e.start().await;
    publish_n(&sink, 4, &e.clock).await;
    let store = sink.store().clone();
    let mut events = store
        .list_events(&shield_history::EventFilter::default())
        .await
        .unwrap()
        .items;
    events.sort_by_key(|ev| ev.row.seq);
    let mut legacy = Vec::new();
    for ev in &events {
        legacy.push((ev.row.clone(), store.findings_of(&ev.row.id).await.unwrap()));
    }
    handle.shutdown().await;
    drop(sink);
    drop(store);

    // Rewrite it as a schema v1 database would have left it: unkeyed
    // hashes, the oldest event removed by retention under an unsigned
    // anchor, the legacy head recorded, no checkpoint.
    let pool = raw_pool(&e).await;
    let mut prev = shield_history::GENESIS_HASH.to_string();
    let mut anchor = String::new();
    for (row, findings) in &legacy {
        let hash = legacy_chain_hash(&prev, row, findings);
        sqlx::query("UPDATE events SET prev_hash = $1, hash = $2 WHERE seq = $3")
            .bind(prev.clone())
            .bind(hash.clone())
            .bind(row.seq)
            .execute(&pool)
            .await
            .unwrap();
        if row.seq == 1 {
            anchor = format!("1:{hash}");
        }
        prev = hash;
    }
    for sql in [
        "DELETE FROM deliveries WHERE event_id IN (SELECT id FROM events WHERE seq = 1)",
        "DELETE FROM findings WHERE event_id IN (SELECT id FROM events WHERE seq = 1)",
        "DELETE FROM events WHERE seq = 1",
        "DELETE FROM meta",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    for (k, v) in [("chain_anchor", anchor), ("legacy_chain_seq", "4".into())] {
        sqlx::query("INSERT INTO meta (key, value) VALUES ($1, $2)")
            .bind(k)
            .bind(v)
            .execute(&pool)
            .await
            .unwrap();
    }
    pool.close().await;
    std::fs::remove_file(e.checkpoint_path()).unwrap();

    let (sink, handle) = e.start().await;
    let store = sink.store().clone();
    let meta = |k: &'static str| {
        let pool = store.pool().clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT value FROM meta WHERE key = $1")
                .bind(k)
                .fetch_optional(&pool)
                .await
                .unwrap()
        }
    };
    let key = std::fs::read_to_string(e.key_path()).unwrap();
    let key: [u8; 32] = hex::decode(key.trim()).unwrap().try_into().unwrap();
    let key = shield_history::ChainKey::new(key);
    let head = prev;
    let seal = meta("legacy_chain_seal")
        .await
        .expect("legacy head not sealed");
    assert!(key.verify(&[b"legacy", b"events", b"4", head.as_bytes()], &seal));
    let anchor = meta("chain_anchor").await.unwrap();
    let parts: Vec<&str> = anchor.split(':').collect();
    assert_eq!(parts.len(), 3, "anchor not signed: {anchor}");
    assert!(key.verify(&[b"anchor", b"events", b"1", parts[1].as_bytes()], parts[2]));
    handle.shutdown().await;
}

crate::backend_tests! {
    #[cfg(unix)] chain_key_file_is_created_0600_and_loose_modes_degrade,
    recomputed_unkeyed_hash_does_not_verify,
    wrong_key_fails_verification,
    truncating_newest_rows_is_detected_live,
    truncation_across_restart_is_detected_by_checkpoints,
    checkpoint_is_verified_and_queued_for_webhooks,
    block_history_and_admin_log_are_chained,
    admin_log_client_address_is_stored_and_chained,
    retention_signs_anchors_for_all_chains,
    #[cfg(unix)] checkpoint_file_is_written_0600,
    tail_and_meta_checkpoint_deletion_is_detected_and_not_laundered,
    missing_checkpoint_file_with_chained_rows_fails_verification,
    existing_db_without_checkpoint_file_adopts_the_stored_checkpoint,
    unchained_rows_newer_than_the_chain_are_reported,
    unchained_rows_after_a_fully_pruned_chain_are_reported,
    an_unsigned_anchor_is_not_signed_once_the_chain_is_keyed,
    a_never_keyed_database_is_sealed_on_first_start,
}
