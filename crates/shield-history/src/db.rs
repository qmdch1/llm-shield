//! Connection pool (sqlx `Any`: SQLite always, PostgreSQL with the
//! `postgres` feature), embedded migrations and a tiny dynamic binder.

use std::time::Duration;

use sqlx::any::{AnyArguments, AnyPoolOptions};
use sqlx::{AnyPool, Arguments, Executor, Row};

use crate::HistoryError;

/// Embedded migrations, applied in order. Each statement is separated by `;`.
const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_hmac_chain.sql")),
    (
        3,
        include_str!("../migrations/0003_active_blocks_kernel_drop.sql"),
    ),
    (
        4,
        include_str!("../migrations/0004_admin_access_client_ip.sql"),
    ),
    (5, include_str!("../migrations/0005_request_log_chain.sql")),
];

/// Newest schema version this build knows (its last migration).
pub(crate) const SCHEMA_VERSION: i64 = MIGRATIONS[MIGRATIONS.len() - 1].0;

pub(crate) fn is_sqlite_url(url: &str) -> bool {
    url.starts_with("sqlite:")
}

/// Adds `mode=rwc` (create if missing) to file-based SQLite URLs.
fn normalize_url(url: &str) -> String {
    if is_sqlite_url(url) && !url.contains(":memory:") && !url.contains("mode=") {
        let sep = if url.contains('?') { '&' } else { '?' };
        format!("{url}{sep}mode=rwc")
    } else {
        url.to_string()
    }
}

/// File path of a `sqlite://path?query` URL (`None` for in-memory).
pub(crate) fn sqlite_file_path(url: &str) -> Option<&std::path::Path> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))?;
    let path = rest.split('?').next().unwrap_or(rest);
    (!path.is_empty() && !path.contains(":memory:")).then(|| std::path::Path::new(path))
}

/// Creates the SQLite file with mode 0600 before SQLite opens it (SQLite
/// gives `-wal` / `-shm` the mode of the main file), unix only.
fn precreate_private(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path);
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Sets the database file and its `-wal` / `-shm` side files to 0600
/// (unix). Existing files created with a looser umask are fixed too.
pub(crate) fn restrict_db_files(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for suffix in ["", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            let p = std::path::PathBuf::from(name);
            if let Ok(meta) = std::fs::metadata(&p) {
                if meta.permissions().mode() & 0o077 != 0 {
                    if let Err(e) =
                        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
                    {
                        tracing::warn!(path = %p.display(), error = %e, "cannot restrict history file mode to 0600");
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Size limit SQLite keeps the WAL file at after a checkpoint (64 MiB).
const JOURNAL_SIZE_LIMIT: i64 = 64 * 1024 * 1024;

pub(crate) async fn connect(url: &str, max_connections: u32) -> Result<AnyPool, HistoryError> {
    sqlx::any::install_default_drivers();
    let db_file = sqlite_file_path(url);
    if url.starts_with("postgres") && !cfg!(feature = "postgres") {
        return Err(HistoryError::Config(
            "PostgreSQL URL given but shield-history was built without the `postgres` feature"
                .into(),
        ));
    }
    if !is_sqlite_url(url) && !url.starts_with("postgres") {
        return Err(HistoryError::Config(format!(
            "history.url must start with sqlite: or postgres: (got {:?})",
            url.split(':').next().unwrap_or("")
        )));
    }
    if let Some(p) = db_file {
        if let Some(dir) = p.parent() {
            crate::fsutil::ensure_private_dir(dir).map_err(|e| {
                HistoryError::Internal(format!(
                    "cannot create the history data directory {}: {e}",
                    dir.display()
                ))
            })?;
        }
        check_sqlite_header(p)?;
        precreate_private(p);
    }
    let sqlite = is_sqlite_url(url);
    let memory = url.contains(":memory:");
    let pool = AnyPoolOptions::new()
        // In-memory SQLite is per connection: keep exactly one.
        .max_connections(if memory { 1 } else { max_connections.max(1) })
        .min_connections(if memory { 1 } else { 0 })
        .idle_timeout(if memory {
            None
        } else {
            Some(Duration::from_secs(600))
        })
        .max_lifetime(if memory {
            None
        } else {
            Some(Duration::from_secs(1800))
        })
        .acquire_timeout(Duration::from_secs(30))
        .test_before_acquire(false)
        .after_connect(move |conn, _meta| {
            Box::pin(async move {
                if sqlite {
                    conn.execute("PRAGMA foreign_keys = ON").await?;
                    conn.execute("PRAGMA busy_timeout = 5000").await?;
                    conn.execute("PRAGMA synchronous = NORMAL").await?;
                    conn.execute(sqlx::AssertSqlSafe(format!(
                        "PRAGMA journal_size_limit = {JOURNAL_SIZE_LIMIT}"
                    )))
                    .await?;
                }
                Ok(())
            })
        })
        .connect(&normalize_url(url))
        .await?;
    // Before anything is written: a database of a newer release is not
    // this build's to change.
    if let Err(e) = refuse_newer_schema(&pool, db_file).await {
        pool.close().await;
        return Err(e);
    }
    if sqlite && !memory {
        // Persistent per database file.
        sqlx::query("PRAGMA journal_mode = WAL")
            .fetch_optional(&pool)
            .await?;
    }
    if let Err(e) = migrate(&pool, db_file).await {
        pool.close().await;
        return Err(e);
    }
    if let Some(p) = db_file {
        restrict_db_files(p);
    }
    Ok(pool)
}

/// Fails fast on a file that is not a SQLite database (sqlx would retry
/// opening it until the start-up budget is spent). Missing and empty
/// files are fine (a new database).
fn check_sqlite_header(path: &std::path::Path) -> Result<(), HistoryError> {
    use std::io::Read;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        // Unreadable: let SQLite report it.
        Err(_) => return Ok(()),
    };
    let mut head = [0u8; 16];
    let mut n = 0;
    while n < head.len() {
        match f.read(&mut head[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(_) => return Ok(()),
        }
    }
    if n == 0 || head[..n] == b"SQLite format 3\0"[..n] {
        return Ok(());
    }
    Err(HistoryError::Internal(format!(
        "history database {} is not a SQLite database (corrupt or overwritten); move it aside \
         to start a new one, or restore it from a backup",
        path.display()
    )))
}

/// `PRAGMA wal_checkpoint(<mode>)` on SQLite (no-op elsewhere). Returns
/// whether the checkpoint completed (no reader / writer kept it busy).
pub(crate) async fn wal_checkpoint(
    pool: &AnyPool,
    mode: &'static str,
) -> Result<bool, HistoryError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "PRAGMA wal_checkpoint({mode})"
    )))
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        Some(r) => r.try_get::<i64, _>(0).map(|busy| busy == 0).unwrap_or(true),
        None => true,
    })
}

/// Bytes of the SQLite database actually in use (pages minus free pages).
pub(crate) async fn sqlite_used_bytes(pool: &AnyPool) -> Result<u64, HistoryError> {
    let one = |sql: &'static str| async move {
        sqlx::query(sql)
            .fetch_one(pool)
            .await
            .and_then(|r| r.try_get::<i64, _>(0))
    };
    let pages = one("PRAGMA page_count").await?;
    let free = one("PRAGMA freelist_count").await?;
    let size = one("PRAGMA page_size").await?;
    Ok((pages.saturating_sub(free).max(0) as u64).saturating_mul(size.max(0) as u64))
}

/// True for errors caused by the row itself (constraint violations), as
/// opposed to the database being unavailable (I/O, locked, full, read-only).
pub(crate) fn is_row_error(e: &HistoryError) -> bool {
    match e {
        HistoryError::Db(sqlx::Error::Database(d)) => {
            !matches!(d.kind(), sqlx::error::ErrorKind::Other)
                // PostgreSQL "data exception" (SQLSTATE class 22: a value
                // the column cannot hold) and "integrity constraint
                // violation" (class 23, also the kinds above).
                || d.code().is_some_and(|c| c.starts_with("22") || c.starts_with("23"))
        }
        HistoryError::Db(_) => false,
        _ => true,
    }
}

/// Refuses a database whose stored schema version is above
/// [`SCHEMA_VERSION`]: it was written by a newer release (typically an
/// upgrade followed by a rollback to an older package), and this build
/// neither knows what that release stores nor may change it (rows it does
/// not understand, chains it would extend or report as tampered). Read
/// only; a database without a `schema_version` table (a new one) passes,
/// and [`migrate`] checks again before it writes anything.
async fn refuse_newer_schema(
    pool: &AnyPool,
    db_file: Option<&std::path::Path>,
) -> Result<(), HistoryError> {
    let Ok(row) = sqlx::query("SELECT MAX(version) AS v FROM schema_version")
        .fetch_one(pool)
        .await
    else {
        return Ok(());
    };
    let stored = row.try_get::<Option<i64>, _>("v").ok().flatten();
    check_schema_version(stored.unwrap_or(0), db_file)
}

fn check_schema_version(
    stored: i64,
    db_file: Option<&std::path::Path>,
) -> Result<(), HistoryError> {
    if stored <= SCHEMA_VERSION {
        return Ok(());
    }
    let which = match db_file {
        Some(p) => format!("the history database {}", p.display()),
        None => "the history database".to_string(),
    };
    Err(HistoryError::Internal(format!(
        "{which} was written by a newer release of LLM Shield (schema version {stored}; this \
         release knows schema versions up to {SCHEMA_VERSION}), for example before a rollback \
         to an older package. It was not opened for writing and is left unchanged. Run the \
         release that wrote it again, or restore the backup of the history database (with its \
         chain key and checkpoint files) made before the upgrade to use this release"
    )))
}

async fn migrate(pool: &AnyPool, db_file: Option<&std::path::Path>) -> Result<(), HistoryError> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_version (version BIGINT PRIMARY KEY, applied_at BIGINT NOT NULL)",
    )
    .execute(pool)
    .await?;
    let current: i64 = sqlx::query("SELECT COALESCE(MAX(version), 0) AS v FROM schema_version")
        .fetch_one(pool)
        .await?
        .try_get::<i64, _>("v")?;
    check_schema_version(current, db_file)?;
    for (version, sql) in MIGRATIONS {
        if *version <= current {
            continue;
        }
        let mut tx = pool.begin().await?;
        for stmt in split_statements(sql) {
            // Statements come from the embedded migration files.
            sqlx::query(sqlx::AssertSqlSafe(stmt.to_string()))
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("INSERT INTO schema_version (version, applied_at) VALUES ($1, $2)")
            .bind(*version)
            .bind(crate::clock::to_ms(
                shield_core::datetime::UtcDateTime::now(),
            ))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        tracing::info!(version, "history schema migrated");
    }
    Ok(())
}

fn split_statements(sql: &str) -> Vec<String> {
    let without_comments: String = sql
        .lines()
        .map(|l| match l.find("--") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n");
    without_comments
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// A dynamically bound value (for queries assembled at runtime).
#[derive(Debug, Clone)]
pub(crate) enum Bind {
    I64(i64),
    Str(String),
}

/// Builds `WHERE` clauses with `$N` placeholders (accepted by both SQLite
/// and PostgreSQL).
#[derive(Debug, Default)]
pub(crate) struct Where {
    clauses: Vec<String>,
    pub binds: Vec<Bind>,
}

impl Where {
    /// Adds a bind and returns its placeholder.
    pub fn bind(&mut self, b: Bind) -> String {
        self.binds.push(b);
        format!("${}", self.binds.len())
    }

    /// Pushes a clause; `{}` occurrences are replaced by fresh placeholders
    /// for each bind in `binds`, in order.
    pub fn push(&mut self, template: &'static str, binds: Vec<Bind>) {
        let mut out = String::new();
        let mut parts = template.split("{}");
        if let Some(first) = parts.next() {
            out.push_str(first);
        }
        let mut binds = binds.into_iter();
        for part in parts {
            let ph = self.bind(binds.next().expect("placeholder without bind"));
            out.push_str(&ph);
            out.push_str(part);
        }
        self.clauses.push(out);
    }

    /// Pushes a clause whose placeholders were already created with
    /// [`Self::bind`].
    pub fn push_raw(&mut self, clause: String) {
        self.clauses.push(clause);
    }

    pub fn sql(&self) -> String {
        if self.clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", self.clauses.join(" AND "))
        }
    }

    pub fn args(&self) -> AnyArguments {
        let mut a = AnyArguments::default();
        for b in &self.binds {
            // Encoding these primitive types into Any arguments cannot fail.
            let _ = match b {
                Bind::I64(v) => a.add(*v),
                Bind::Str(v) => a.add(v.clone()),
            };
        }
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_schema_versions_are_refused() {
        assert_eq!(SCHEMA_VERSION, MIGRATIONS.len() as i64);
        for v in [0, 1, SCHEMA_VERSION] {
            assert!(check_schema_version(v, None).is_ok(), "{v}");
        }
        for v in [SCHEMA_VERSION + 1, i64::MAX] {
            let e = check_schema_version(v, Some(std::path::Path::new("/d/h.db")))
                .unwrap_err()
                .to_string();
            assert!(e.contains("/d/h.db") && e.contains("newer release"), "{e}");
        }
    }

    #[test]
    fn splits() {
        let s =
            split_statements("-- c\nCREATE TABLE a (x TEXT); -- t\n\nCREATE INDEX i ON a (x);\n");
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn where_builder() {
        let mut w = Where::default();
        w.push("a = {}", vec![Bind::I64(1)]);
        w.push(
            "(b = {} OR c = {})",
            vec![Bind::Str("x".into()), Bind::Str("x".into())],
        );
        assert_eq!(w.sql(), " WHERE a = $1 AND (b = $2 OR c = $3)");
    }
}
