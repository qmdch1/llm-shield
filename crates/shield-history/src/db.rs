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
];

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

pub(crate) async fn connect(url: &str, max_connections: u32) -> Result<AnyPool, HistoryError> {
    sqlx::any::install_default_drivers();
    if url.starts_with("postgres") && !cfg!(feature = "postgres") {
        return Err(HistoryError::Config(
            "PostgreSQL URL given but shield-history was built without the `postgres` feature"
                .into(),
        ));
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
                }
                Ok(())
            })
        })
        .connect(&normalize_url(url))
        .await?;
    if sqlite && !memory {
        // Persistent per database file.
        sqlx::query("PRAGMA journal_mode = WAL")
            .fetch_optional(&pool)
            .await?;
    }
    migrate(&pool).await?;
    Ok(pool)
}

async fn migrate(pool: &AnyPool) -> Result<(), HistoryError> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_version (version BIGINT PRIMARY KEY, applied_at BIGINT NOT NULL)",
    )
    .execute(pool)
    .await?;
    let current: i64 = sqlx::query("SELECT COALESCE(MAX(version), 0) AS v FROM schema_version")
        .fetch_one(pool)
        .await?
        .try_get::<i64, _>("v")?;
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
            .bind(chrono::Utc::now().timestamp_millis())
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
