//! PostgreSQL only: one Shield instance per database (or schema), the
//! audit chain key derived from `history.raw_encryption_key_file` (the
//! way Shield runs with PostgreSQL), and the database password given in
//! `history.password_file`, never shown. Run when `SHIELD_TEST_POSTGRES_URL`
//! is set (see `testdb`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::testdb::{Backend, TestDb, POSTGRES_ENV};
use shield_config::HistoryConfig;
use shield_core::{Action, EventKind, EventSink, SecurityEvent, Severity, Source, Stage};
use shield_history::{start_with, HistoryHandle, HistoryOptions, HistorySink, ManualClock};

fn available() -> bool {
    let ok = Backend::Postgres.available();
    if !ok {
        eprintln!("{POSTGRES_ENV}: not set, PostgreSQL test skipped");
    }
    ok
}

/// A 32-byte key file (hex, mode 0600).
fn key_file(dir: &Path, name: &str, byte: u8) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, hex::encode([byte; 32])).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    p
}

/// The configuration Shield runs a PostgreSQL history with: the chain key
/// derived from the raw-body key.
fn config(url: &str, raw_key: PathBuf) -> HistoryConfig {
    HistoryConfig {
        driver: shield_config::HistoryDriver::Postgres,
        url: url.to_string(),
        raw_encryption_key_file: Some(raw_key),
        ..Default::default()
    }
}

fn opts(node: &str) -> HistoryOptions {
    HistoryOptions {
        retention_interval: None,
        checkpoint_interval: None,
        maintenance_interval: None,
        clock: Arc::new(ManualClock::fixed()),
        node: node.into(),
        startup_timeout: Duration::from_secs(10),
        ..Default::default()
    }
}

async fn start(cfg: &HistoryConfig, node: &str) -> (Arc<HistorySink>, HistoryHandle) {
    start_with(cfg, opts(node)).await.unwrap()
}

fn degraded(sink: &HistorySink) -> String {
    sink.status()
        .degraded
        .into_iter()
        .find(|d| d.component == "history")
        .map(|d| d.reason)
        .unwrap_or_else(|| panic!("history not degraded: {:?}", sink.status()))
}

async fn publish(sink: &HistorySink, n: usize) {
    for i in 0..n {
        let ev = SecurityEvent::new(
            EventKind::InboundBlocked,
            Source::from_peer(format!("10.9.0.{i}").parse().unwrap()),
            Stage::RequestPrompt,
            Action::Block {
                reason: "injection".into(),
            },
        )
        .with_severity(Severity::High);
        sink.publish(&ev).await;
    }
    sink.flush().await.unwrap();
}

async fn admin(url: &str, sql: &str) {
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    pool.close().await;
}

/// The production key path (no chain key file: derived from the raw-body
/// key) works across restarts, and the owner record names the instance.
#[tokio::test]
async fn the_chain_key_derived_from_the_raw_key_survives_restarts() {
    if !available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = TestDb::new(Backend::Postgres, dir.path());
    let cfg = config(&db.url, key_file(dir.path(), "raw.key", 7));
    for round in 0..2 {
        let (sink, handle) = start(&cfg, "edge-1").await;
        assert!(sink.is_persistent(), "round {round}: {:?}", sink.status());
        publish(&sink, 3).await;
        let rep = sink.verify_full(None).await.unwrap();
        assert!(rep.ok, "round {round}: {rep:?}");
        assert_eq!(rep.last_seq, Some(3 * (round + 1)), "{rep:?}");
        let owner: String =
            sqlx::query_scalar("SELECT value FROM meta WHERE key = 'instance_owner'")
                .fetch_one(sink.store().pool())
                .await
                .unwrap();
        let owner: serde_json::Value = serde_json::from_str(&owner).unwrap();
        assert_eq!(owner["node"], "edge-1");
        assert_eq!(owner["pid"], std::process::id());
        handle.shutdown().await;
    }
    // No key file was created anywhere.
    let files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|f| f.unwrap().file_name())
        .collect();
    assert_eq!(files, vec![std::ffi::OsString::from("raw.key")]);
}

/// A second instance on the database of a running one is refused (its
/// history degrades, it keeps serving) and the first is unaffected; once
/// the first stopped, the database can be taken (same key: a restart of
/// the same instance, or a replacement that has its key).
#[tokio::test]
async fn a_second_instance_is_refused_while_the_first_runs() {
    if !available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = TestDb::new(Backend::Postgres, dir.path());
    let cfg = config(&db.url, key_file(dir.path(), "raw.key", 7));
    let (first, first_handle) = start(&cfg, "edge-1").await;
    assert!(first.is_persistent());
    publish(&first, 2).await;

    let (second, second_handle) = start(&cfg, "edge-2").await;
    assert!(!second.is_persistent());
    let why = degraded(&second);
    assert!(
        why.contains("in use by another Shield instance") && why.contains("\"edge-1\""),
        "{why}"
    );
    // The second still works (memory store); the first still writes.
    publish(&second, 1).await;
    publish(&first, 2).await;
    let rep = first.verify_full(None).await.unwrap();
    assert!(rep.ok && rep.last_seq == Some(4), "{rep:?}");
    second_handle.shutdown().await;
    first_handle.shutdown().await;

    let (again, handle) = start(&cfg, "edge-2").await;
    assert!(again.is_persistent(), "{:?}", again.status());
    let rep = again.verify_full(None).await.unwrap();
    assert!(rep.ok, "{rep:?}");
    handle.shutdown().await;
}

/// A database written by an instance with another audit chain key is
/// refused and left exactly as it was.
#[tokio::test]
async fn a_database_written_with_another_key_is_refused_and_unchanged() {
    if !available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = TestDb::new(Backend::Postgres, dir.path());
    let a = config(&db.url, key_file(dir.path(), "a.key", 7));
    let b = config(&db.url, key_file(dir.path(), "b.key", 8));
    let (sink, handle) = start(&a, "edge-a").await;
    publish(&sink, 3).await;
    handle.shutdown().await;
    sink.store().close().await;
    drop(sink);

    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&db.url).await.unwrap();
    let snapshot = |pool: sqlx::AnyPool| async move {
        let mut out = Vec::new();
        for t in ["meta", "events", "schema_version", "admin_access_log"] {
            let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT CAST(t AS TEXT) FROM {t} t ORDER BY CAST(t AS TEXT)"
            )))
            .fetch_all(&pool)
            .await
            .unwrap();
            out.push(rows);
        }
        out
    };
    let before = snapshot(pool.clone()).await;

    let (sink, handle) = start(&b, "edge-b").await;
    assert!(!sink.is_persistent());
    let why = degraded(&sink);
    assert!(
        why.contains("written by another Shield instance")
            && why.contains("\"edge-a\"")
            && why.contains("left unchanged"),
        "{why}"
    );
    publish(&sink, 2).await;
    handle.shutdown().await;
    assert_eq!(snapshot(pool.clone()).await, before);
    pool.close().await;

    // The instance that wrote it still opens it.
    let (sink, handle) = start(&a, "edge-a").await;
    assert!(sink.is_persistent(), "{:?}", sink.status());
    handle.shutdown().await;
}

/// Instances with a schema each in one database (`options=-c
/// search_path=...`) run side by side, each with its own chains.
#[tokio::test]
async fn instances_with_a_schema_each_share_a_database() {
    if !available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = TestDb::new(Backend::Postgres, dir.path());
    admin(&db.url, "CREATE SCHEMA shield_a; CREATE SCHEMA shield_b").await;
    let in_schema = |s: &str| format!("{}?options=-c%20search_path%3D{s}", db.url);
    let a = config(&in_schema("shield_a"), key_file(dir.path(), "a.key", 7));
    let b = config(&in_schema("shield_b"), key_file(dir.path(), "b.key", 8));
    let (sa, ha) = start(&a, "edge-a").await;
    let (sb, hb) = start(&b, "edge-b").await;
    assert!(sa.is_persistent(), "{:?}", sa.status());
    assert!(sb.is_persistent(), "{:?}", sb.status());
    publish(&sa, 3).await;
    publish(&sb, 1).await;
    for (sink, n) in [(&sa, 3), (&sb, 1)] {
        let rep = sink.verify_full(None).await.unwrap();
        assert!(rep.ok && rep.last_seq == Some(n), "{rep:?}");
    }
    // A third instance on schema a is refused.
    let (sc, hc) = start(&a, "edge-c").await;
    assert!(degraded(&sc).contains("in use by another Shield instance"));
    hc.shutdown().await;
    ha.shutdown().await;
    hb.shutdown().await;
    // Nothing was written to the default schema.
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&db.url).await.unwrap();
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 0);
    pool.close().await;
}

/// The password in `history.password_file` is used, and never appears in
/// what Shield reports: not when the connection works, not when the
/// password is wrong.
#[tokio::test]
async fn the_password_file_is_used_and_never_shown() {
    if !available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = TestDb::new(Backend::Postgres, dir.path());
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let role = format!("shield_r_{}", &suffix[suffix.len() - 12..]);
    let password = format!("pw-{}", uuid::Uuid::now_v7().simple());
    let server = std::env::var(POSTGRES_ENV).unwrap();
    admin(
        &server,
        &format!("CREATE ROLE {role} LOGIN PASSWORD '{password}'"),
    )
    .await;
    admin(&db.url, &format!("GRANT ALL ON SCHEMA public TO {role}")).await;
    let db_name = db
        .url
        .rsplit('/')
        .next()
        .unwrap()
        .split('?')
        .next()
        .unwrap()
        .to_string();
    // The test server's address, with this role and no password.
    let host = server
        .split_once("://")
        .unwrap()
        .1
        .rsplit_once('@')
        .map_or_else(|| server.split_once("://").unwrap().1, |(_, h)| h)
        .split('/')
        .next()
        .unwrap()
        .to_string();
    let url = format!("postgres://{role}@{host}/{db_name}");
    let pw_file = dir.path().join("pg-password");
    std::fs::write(&pw_file, format!("{password}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pw_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut cfg = config(&url, key_file(dir.path(), "raw.key", 7));
    cfg.password_file = Some(pw_file.clone());
    let shown = |sink: &HistorySink, cfg: &HistoryConfig| {
        format!(
            "{:?} {} {:?}",
            sink.status(),
            serde_json::to_string(&sink.status()).unwrap(),
            cfg
        )
    };
    let (sink, handle) = start(&cfg, "edge-1").await;
    assert!(sink.is_persistent(), "{:?}", sink.status());
    publish(&sink, 2).await;
    assert!(!shown(&sink, &cfg).contains(&password));
    handle.shutdown().await;

    // A wrong password: degraded, and neither password is shown.
    let wrong = format!("wrong-{}", uuid::Uuid::now_v7().simple());
    std::fs::write(&pw_file, format!("{wrong}\n")).unwrap();
    let (sink, handle) = start(&cfg, "edge-1").await;
    assert!(!sink.is_persistent());
    let why = degraded(&sink);
    assert!(why.contains("password authentication failed"), "{why}");
    let out = shown(&sink, &cfg);
    assert!(!out.contains(&password) && !out.contains(&wrong), "{out}");
    handle.shutdown().await;
    // The password in the URL itself is shown redacted only.
    let in_url = HistoryConfig {
        url: format!("postgres://{role}:{password}@{host}/{db_name}"),
        ..cfg.clone()
    };
    assert!(!format!("{in_url:?}").contains(&password));
    assert!(!in_url.url_for_display().contains(&password));

    drop(db);
    admin(&server, &format!("DROP ROLE {role}")).await;
}
