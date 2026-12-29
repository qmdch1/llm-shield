//! Test databases on every backend (tests only; also compiled into the
//! integration tests with `#[path]`).
//!
//! SQLite is always tested. PostgreSQL is tested in a build with the
//! `postgres` feature when `SHIELD_TEST_POSTGRES_URL` names a server and a
//! role that may create databases (`postgres://user:password@host/db`):
//! every test gets a database of its own (created for it, dropped when it
//! ends), so tests run in parallel. Without the variable the PostgreSQL
//! variant of a test passes without running (it says so on stderr), unless
//! `SHIELD_TEST_POSTGRES_REQUIRED=1` (CI), which makes it fail.

#![allow(dead_code)]

use std::path::Path;

/// Environment variable naming the PostgreSQL server of the tests.
pub const POSTGRES_ENV: &str = "SHIELD_TEST_POSTGRES_URL";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

impl Backend {
    /// Whether this backend can be tested here (see the module docs);
    /// panics when PostgreSQL is required but not configured.
    pub fn available(self) -> bool {
        match self {
            Backend::Sqlite => true,
            Backend::Postgres => {
                let ok = cfg!(feature = "postgres") && std::env::var_os(POSTGRES_ENV).is_some();
                if !ok && std::env::var("SHIELD_TEST_POSTGRES_REQUIRED").as_deref() == Ok("1") {
                    panic!(
                        "SHIELD_TEST_POSTGRES_REQUIRED=1 but {POSTGRES_ENV} is not set or the \
                         `postgres` feature is off"
                    );
                }
                ok
            }
        }
    }

    pub fn is_postgres(self) -> bool {
        self == Backend::Postgres
    }
}

/// A database of one test: a SQLite file in the test's directory, or a
/// PostgreSQL database of its own (dropped with this value).
#[derive(Debug)]
pub struct TestDb {
    pub backend: Backend,
    pub url: String,
    /// PostgreSQL: the server URL and the database to drop.
    drop: Option<(String, String)>,
}

impl TestDb {
    /// `h.db` in `dir`, or a new PostgreSQL database. Call only when
    /// [`Backend::available`].
    pub fn new(backend: Backend, dir: &Path) -> TestDb {
        match backend {
            Backend::Sqlite => TestDb {
                backend,
                url: format!("sqlite://{}", dir.join("h.db").display()),
                drop: None,
            },
            Backend::Postgres => {
                let server = std::env::var(POSTGRES_ENV).expect(POSTGRES_ENV);
                let name = format!("shield_t_{}", uuid::Uuid::now_v7().simple());
                let sql = format!("CREATE DATABASE {name}");
                admin(&server, sql);
                TestDb {
                    backend,
                    url: database_url(&server, &name),
                    drop: Some((server, name)),
                }
            }
        }
    }

    /// The chain key file of a test that names none: `None` with SQLite
    /// (Shield keeps it next to the database file), a file in `dir` with
    /// PostgreSQL (no database file to put it next to).
    pub fn default_chain_key(&self, dir: &Path) -> Option<std::path::PathBuf> {
        self.backend.is_postgres().then(|| dir.join("chain.key"))
    }

    /// PostgreSQL: makes the database one this build refuses to open (it
    /// claims a schema version of a newer release, nothing else changes)
    /// or, with `false`, openable again.
    pub async fn refuse_open(&self, refuse: bool) {
        assert!(self.backend.is_postgres());
        sqlx::any::install_default_drivers();
        let pool = sqlx::AnyPool::connect(&self.url).await.unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS schema_version \
             (version BIGINT PRIMARY KEY, applied_at BIGINT NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let sql = if refuse {
            "INSERT INTO schema_version (version, applied_at) VALUES (1000000, 0)"
        } else {
            "DELETE FROM schema_version WHERE version = 1000000"
        };
        sqlx::query(sql).execute(&pool).await.unwrap();
        pool.close().await;
    }

    /// One more database for the same test (PostgreSQL: another database
    /// on the server; SQLite: `name` in `dir`).
    pub fn another(&self, dir: &Path, name: &str) -> TestDb {
        match self.backend {
            Backend::Sqlite => TestDb {
                backend: self.backend,
                url: format!("sqlite://{}", dir.join(name).display()),
                drop: None,
            },
            Backend::Postgres => TestDb::new(self.backend, dir),
        }
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        if let Some((server, name)) = self.drop.take() {
            admin(
                &server,
                format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
            );
        }
    }
}

/// `server` with its database replaced by `name` (query kept).
pub fn database_url(server: &str, name: &str) -> String {
    let (base, query) = match server.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (server, None),
    };
    let scheme_end = base.find("://").map_or(0, |i| i + 3);
    let authority_end = base[scheme_end..]
        .find('/')
        .map_or(base.len(), |i| scheme_end + i);
    let mut url = format!("{}/{name}", &base[..authority_end]);
    if let Some(q) = query {
        url.push('?');
        url.push_str(q);
    }
    url
}

/// Runs one statement on the server's own database, on a thread of its
/// own (callable from sync code and from inside a runtime, also in Drop).
fn admin(server: &str, sql: String) {
    let server = server.to_string();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async move {
            use sqlx::Connection;
            sqlx::any::install_default_drivers();
            let mut conn = sqlx::AnyConnection::connect(&server)
                .await
                .unwrap_or_else(|e| panic!("{POSTGRES_ENV}: cannot connect: {e}"));
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
                .execute(&mut conn)
                .await
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
            let _ = conn.close().await;
        });
    })
    .join()
    .expect("test database administration");
}

/// Generates, for each `async fn name(b: Backend)` given, a module `name`
/// with one test per backend (`name::sqlite`, `name::postgres`). An entry
/// may carry attributes for the generated module (`#[cfg(unix)]`) and a
/// runtime flavour before the name (`multi_thread name`, `paused name`).
#[macro_export]
macro_rules! backend_tests {
    () => {};
    ($(#[$m:meta])* multi_thread $name:ident $(, $($rest:tt)*)?) => {
        $crate::backend_tests!(@one [$(#[$m])*] [flavor = "multi_thread", worker_threads = 4] $name);
        $($crate::backend_tests!($($rest)*);)?
    };
    ($(#[$m:meta])* paused $name:ident $(, $($rest:tt)*)?) => {
        $crate::backend_tests!(@one [$(#[$m])*] [start_paused = true] $name);
        $($crate::backend_tests!($($rest)*);)?
    };
    ($(#[$m:meta])* $name:ident $(, $($rest:tt)*)?) => {
        $crate::backend_tests!(@one [$(#[$m])*] [] $name);
        $($crate::backend_tests!($($rest)*);)?
    };
    (@one [$($m:tt)*] [$($flavor:tt)*] $name:ident) => {
        $($m)*
        mod $name {
            #[tokio::test($($flavor)*)]
            async fn sqlite() {
                super::$name($crate::testdb::Backend::Sqlite).await
            }

            #[tokio::test($($flavor)*)]
            async fn postgres() {
                if !$crate::testdb::Backend::Postgres.available() {
                    eprintln!("{}: not set, PostgreSQL variant skipped", $crate::testdb::POSTGRES_ENV);
                    return;
                }
                super::$name($crate::testdb::Backend::Postgres).await
            }
        }
    };
}
