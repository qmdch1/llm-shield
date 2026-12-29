//! PostgreSQL history: the URL Shield connects with (the password of
//! `history.password_file`), one Shield instance per database, and the
//! read-only probe of `shield doctor` / `shield --check`.
//!
//! One instance per database (or per schema, `options=-c search_path=...`):
//! the writer keeps the heads of the audit chains in memory and is the only
//! writer of its chains, so a second writer would make every write of one
//! of them fail (a `seq` that is already taken: the unique indexes keep the
//! chains linear, but rows are lost). An instance therefore holds a
//! session-level advisory lock for as long as its history is open, on a
//! connection of its own, and records itself in `meta`
//! ([`OWNER_META`]: a fingerprint of its audit chain key, its node name,
//! its process id and since when). A start finds:
//!
//! - the lock held by another session: refused (the database is in use by
//!   another instance);
//! - an owner record with another key fingerprint: refused (the database
//!   was written by another instance, whose chains this one can neither
//!   verify nor continue);
//! - otherwise: it takes the database and writes its owner record.
//!
//! Refused means what an unopenable history means: Shield serves, history
//! runs on the bounded in-memory store, `system.degraded` says why.
//! While Shield runs, the lock's connection is checked periodically: if it
//! was lost (a database restart, a network cut), it is taken again; if
//! another instance took it meanwhile, `history_owner` is reported
//! degraded (critical).

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use shield_config::{HistoryConfig, PostgresUrl};
use sqlx::{AnyConnection, Connection, Row};

use crate::{ChainKey, HistoryError};

/// `meta` key of the record of the instance that owns the database.
pub const OWNER_META: &str = "instance_owner";
/// First half of the advisory lock key ("SHLD"); the second half is a
/// hash of the current schema, so instances with a schema each in one
/// database do not exclude each other.
const LOCK_CLASS: i32 = 0x5348_4C44;
/// Longest password file read.
const MAX_PASSWORD_FILE: u64 = 4096;
/// Attempts to take the lock at a start (a previous process of this
/// instance that just stopped may still be ending its session).
const LOCK_ATTEMPTS: u32 = 4;
const LOCK_RETRY: Duration = Duration::from_millis(250);
/// How often a running instance checks the lock's connection.
pub(crate) const OWNER_CHECK_EVERY: Duration = Duration::from_secs(30);
/// Health component of the lock.
pub const OWNER_COMPONENT: &str = "history_owner";

/// The URL to connect to the history database with: `history.url`, for
/// PostgreSQL with the password of `history.password_file` and an
/// `application_name`. Holds the password: never show or log it (show
/// [`HistoryConfig::url_for_display`]).
pub fn connect_url(cfg: &HistoryConfig) -> Result<String, HistoryError> {
    match PostgresUrl::parse(&cfg.url) {
        None => Ok(cfg.url.clone()),
        Some(Err(why)) => Err(HistoryError::Config(why)),
        Some(Ok(u)) => {
            let password = cfg
                .password_file
                .as_deref()
                .map(read_password_file)
                .transpose()?;
            Ok(u.connect_string(password.as_deref()))
        }
    }
}

/// The password in `path`: its first line. Refused when group or others
/// can write the file (warned when they can read it), when it is empty or
/// larger than 4 KiB. The error never contains the file's content.
pub fn read_password_file(path: &Path) -> Result<String, HistoryError> {
    let fail = |m: String| HistoryError::Internal(format!("history.password_file: {m}"));
    let meta = std::fs::metadata(path)
        .map_err(|e| fail(format!("cannot read {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(fail(format!(
                "{} has mode {mode:o}: group or others can write it (chmod 600)",
                path.display()
            )));
        }
        if mode & 0o044 != 0 {
            tracing::warn!(
                path = %path.display(),
                mode = format!("{mode:o}"),
                "history.password_file is readable by group/others (chmod 600 recommended)"
            );
        }
    }
    if !meta.is_file() || meta.len() > MAX_PASSWORD_FILE {
        return Err(fail(format!(
            "{} is not a file of at most {MAX_PASSWORD_FILE} bytes",
            path.display()
        )));
    }
    let text =
        std::fs::read(path).map_err(|e| fail(format!("cannot read {}: {e}", path.display())))?;
    let text = String::from_utf8(text)
        .map_err(|_| fail(format!("{} is not UTF-8 text", path.display())))?;
    let line = text.lines().next().unwrap_or("").trim_end_matches('\r');
    if line.is_empty() {
        return Err(fail(format!("{} is empty", path.display())));
    }
    Ok(line.to_string())
}

/// Who owns a PostgreSQL history database ([`OWNER_META`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRecord {
    /// Fingerprint of the instance's audit chain key ([`key_id`]).
    pub key_id: String,
    /// `notify.node` of the instance.
    pub node: String,
    pub pid: u32,
    /// When it took the database (RFC 3339).
    pub since: String,
}

impl OwnerRecord {
    fn describe(&self) -> String {
        format!(
            "node {:?}, process {} (took it at {})",
            self.node, self.pid, self.since
        )
    }
}

/// Fingerprint of an audit chain key as an owner record names it (an
/// HMAC of a constant: it does not reveal the key).
pub fn key_id(key: &ChainKey) -> String {
    key.sign(&[b"shield.history-owner.v1"])
}

/// The fingerprint of the chain key a PostgreSQL history derives from
/// `history.raw_encryption_key_file`.
pub fn key_id_of_raw_key(raw: &[u8; 32]) -> String {
    key_id(&ChainKey::derive_from(raw))
}

fn in_use_message(owner: Option<&OwnerRecord>) -> String {
    let who = owner.map_or(String::new(), |o| format!(" ({})", o.describe()));
    format!(
        "the PostgreSQL history database is in use by another Shield instance{who}: each \
         instance needs a database (or schema) of its own. Give this instance its own \
         history.url, or stop the other instance (a Shield whose host failed releases it within \
         about a minute) and restart"
    )
}

fn foreign_message(owner: &OwnerRecord) -> String {
    format!(
        "the PostgreSQL history database was written by another Shield instance ({}) with \
         another audit chain key (history.raw_encryption_key_file): this instance can neither \
         verify nor continue its chains, and it is left unchanged. Give this instance a \
         database (or schema) of its own, or restore the key that wrote it",
        owner.describe()
    )
}

/// FNV-1a of `s`, as the second half of the lock key.
fn schema_hash(s: &str) -> i32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h as i32
}

/// A connection for the lock (the server notices a vanished client
/// within about a minute), and the second half of its key.
async fn lock_session(url: &str) -> Result<(AnyConnection, i32), sqlx::Error> {
    sqlx::any::install_default_drivers();
    let mut conn = tokio::time::timeout(Duration::from_secs(10), AnyConnection::connect(url))
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
    for sql in [
        "SET tcp_keepalives_idle = 20",
        "SET tcp_keepalives_interval = 10",
        "SET tcp_keepalives_count = 3",
    ] {
        sqlx::query(sql).execute(&mut conn).await?;
    }
    let schema: String = sqlx::query("SELECT COALESCE(CAST(current_schema() AS TEXT), '') AS s")
        .fetch_one(&mut conn)
        .await?
        .try_get("s")?;
    Ok((conn, schema_hash(&schema)))
}

async fn try_lock(conn: &mut AnyConnection, key: i32) -> Result<bool, sqlx::Error> {
    sqlx::query("SELECT pg_try_advisory_lock($1, $2) AS ok")
        .bind(LOCK_CLASS)
        .bind(key)
        .fetch_one(&mut *conn)
        .await?
        .try_get::<bool, _>("ok")
}

async fn unlock(conn: &mut AnyConnection, key: i32) {
    let _ = sqlx::query("SELECT pg_advisory_unlock($1, $2) AS ok")
        .bind(LOCK_CLASS)
        .bind(key)
        .fetch_one(&mut *conn)
        .await;
}

/// Whether `table` exists (in the search path).
async fn table_exists(conn: &mut AnyConnection, table: &str) -> Result<bool, sqlx::Error> {
    sqlx::query("SELECT to_regclass($1) IS NOT NULL AS e")
        .bind(table.to_string())
        .fetch_one(&mut *conn)
        .await?
        .try_get::<bool, _>("e")
}

/// The owner record, if the database has one (none: no `meta` table yet,
/// or no record).
async fn read_owner(conn: &mut AnyConnection) -> Result<Option<OwnerRecord>, sqlx::Error> {
    if !table_exists(conn, "meta").await? {
        return Ok(None);
    }
    let v: Option<String> = sqlx::query("SELECT value FROM meta WHERE key = $1")
        .bind(OWNER_META)
        .fetch_optional(&mut *conn)
        .await?
        .map(|r| r.try_get("value"))
        .transpose()?;
    // A record that does not parse names no key: taken over like none.
    Ok(v.and_then(|v| serde_json::from_str(&v).ok()))
}

/// The exclusive use of a PostgreSQL history database by this instance
/// (see the module docs).
pub(crate) struct Lease {
    url: String,
    me: OwnerRecord,
    conn: tokio::sync::Mutex<Option<(AnyConnection, i32)>>,
}

impl Lease {
    /// Takes the database for the instance with chain key `key` (or says
    /// why not, in words for the operator).
    pub(crate) async fn acquire(
        url: &str,
        key: &ChainKey,
        node: &str,
        since: String,
    ) -> Result<Lease, String> {
        let db_err = |e: sqlx::Error| format!("history database: {e}");
        let (mut conn, lock) = lock_session(url).await.map_err(db_err)?;
        let mut locked = false;
        for attempt in 0..LOCK_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(LOCK_RETRY).await;
            }
            locked = try_lock(&mut conn, lock).await.map_err(db_err)?;
            if locked {
                break;
            }
        }
        let owner = read_owner(&mut conn).await.map_err(db_err)?;
        if !locked {
            let _ = conn.close().await;
            return Err(in_use_message(owner.as_ref()));
        }
        let me = OwnerRecord {
            key_id: key_id(key),
            node: node.to_string(),
            pid: std::process::id(),
            since,
        };
        if let Some(o) = owner.filter(|o| o.key_id != me.key_id) {
            unlock(&mut conn, lock).await;
            let _ = conn.close().await;
            return Err(foreign_message(&o));
        }
        Ok(Lease {
            url: url.to_string(),
            me,
            conn: tokio::sync::Mutex::new(Some((conn, lock))),
        })
    }

    /// Writes this instance's owner record (after the migrations).
    pub(crate) async fn claim(&self, pool: &sqlx::AnyPool) -> Result<(), HistoryError> {
        let v = serde_json::to_string(&self.me)
            .map_err(|e| HistoryError::Internal(format!("owner record: {e}")))?;
        crate::HistoryStore::set_meta(pool, OWNER_META, &v).await?;
        Ok(())
    }

    /// Checks that the lock is still held; a lost connection is replaced
    /// and the lock taken again. `Err` says why this instance no longer
    /// has the database to itself.
    pub(crate) async fn check(&self) -> Result<(), String> {
        let mut g = self.conn.lock().await;
        if let Some((c, _)) = g.as_mut() {
            if sqlx::query("SELECT 1").execute(&mut *c).await.is_ok() {
                return Ok(());
            }
        }
        *g = None;
        let lost = |why: String| {
            format!(
                "the connection that holds this instance's lock on the PostgreSQL history \
                 database was lost and {why}"
            )
        };
        let (mut conn, lock) = lock_session(&self.url)
            .await
            .map_err(|e| lost(format!("cannot be opened again: {e}")))?;
        let locked = try_lock(&mut conn, lock)
            .await
            .map_err(|e| lost(format!("the lock cannot be taken again: {e}")))?;
        let owner = read_owner(&mut conn).await.ok().flatten();
        if !locked {
            let _ = conn.close().await;
            return Err(lost(format!(
                "meanwhile {}; restart this instance once it has a database of its own",
                in_use_message(owner.as_ref())
            )));
        }
        if let Some(o) = owner.filter(|o| o.key_id != self.me.key_id) {
            unlock(&mut conn, lock).await;
            let _ = conn.close().await;
            return Err(lost(format!(
                "meanwhile another instance wrote it: {}",
                foreign_message(&o)
            )));
        }
        *g = Some((conn, lock));
        Ok(())
    }

    /// Gives the database up (shutdown): the lock is released before
    /// this returns, so a restart finds it free.
    pub(crate) async fn release(&self) {
        if let Some((mut conn, lock)) = self.conn.lock().await.take() {
            unlock(&mut conn, lock).await;
            let _ = conn.close().await;
        }
    }

    /// Runs [`Self::check`] every [`OWNER_CHECK_EVERY`], reporting a loss
    /// as degraded and a recovery as recovered.
    pub(crate) async fn watch(
        self: std::sync::Arc<Self>,
        report: impl Fn(Result<(), String>) + Send,
    ) -> Result<(), String> {
        let mut iv = tokio::time::interval(OWNER_CHECK_EVERY);
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        iv.tick().await;
        loop {
            iv.tick().await;
            report(self.check().await);
        }
    }
}

/// What `shield doctor` and `shield --check` learn of a PostgreSQL
/// history database, without writing anything (the session is read-only;
/// the lock is taken and released at once to see whether another session
/// holds it).
#[derive(Debug, Clone, Default, Serialize)]
pub struct PostgresProbe {
    pub server_version: String,
    /// The connection is encrypted (`pg_stat_ssl`).
    pub tls: bool,
    /// Schema version stored (`None`: no history tables yet; the first
    /// start creates them).
    pub schema_version: Option<i64>,
    /// Newest schema version this build knows.
    pub schema_known: i64,
    pub owner: Option<OwnerRecord>,
    /// The owner record names the chain key of this configuration
    /// (`None`: no record, or the key could not be read here).
    pub owner_is_this_key: Option<bool>,
    /// Another session holds the instance lock (a running Shield).
    pub in_use: bool,
}

/// Connects to the history database (at `url`, from [`connect_url`]) and
/// reads what [`PostgresProbe`] holds. `key_id`: the fingerprint of the
/// configuration's chain key ([`key_id_of_raw_key`]), when known.
pub async fn probe(url: &str, key_id: Option<&str>) -> Result<PostgresProbe, String> {
    let fail = |e: sqlx::Error| e.to_string();
    let (mut conn, lock) = lock_session(url).await.map_err(fail)?;
    let out = async {
        sqlx::query("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
            .execute(&mut conn)
            .await?;
        let server_version: String = sqlx::query("SHOW server_version")
            .fetch_one(&mut conn)
            .await?
            .try_get(0)?;
        let tls = sqlx::query("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
            .fetch_optional(&mut conn)
            .await?
            .map(|r| r.try_get::<bool, _>(0))
            .transpose()?
            .unwrap_or(false);
        let schema_version = if table_exists(&mut conn, "schema_version").await? {
            sqlx::query("SELECT MAX(version) AS v FROM schema_version")
                .fetch_one(&mut conn)
                .await?
                .try_get::<Option<i64>, _>("v")?
        } else {
            None
        };
        let owner = read_owner(&mut conn).await?;
        let in_use = if try_lock(&mut conn, lock).await? {
            unlock(&mut conn, lock).await;
            false
        } else {
            true
        };
        let owner_is_this_key = match (&owner, key_id) {
            (Some(o), Some(k)) => Some(o.key_id == k),
            _ => None,
        };
        Ok::<_, sqlx::Error>(PostgresProbe {
            server_version,
            tls,
            schema_version,
            schema_known: crate::db::SCHEMA_VERSION,
            owner,
            owner_is_this_key,
            in_use,
        })
    }
    .await;
    let _ = conn.close().await;
    out.map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_file_rules() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pw");
        let secret = ["pa", "ss w0rd"].concat();
        std::fs::write(&p, format!("{secret}\r\nsecond line\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(read_password_file(&p).unwrap(), secret);
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o620)).unwrap();
            let e = read_password_file(&p).unwrap_err().to_string();
            assert!(e.contains("chmod 600") && !e.contains(&secret), "{e}");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::write(&p, "\n").unwrap();
        assert!(read_password_file(&p)
            .unwrap_err()
            .to_string()
            .contains("empty"));
        let e = read_password_file(&dir.path().join("missing")).unwrap_err();
        assert!(e.to_string().contains("cannot read"), "{e}");
    }

    #[test]
    fn connect_url_takes_the_password_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pw");
        std::fs::write(&p, "a@b/c\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cfg = HistoryConfig {
            url: "postgres://shield@db.example.com/shield?sslmode=verify-full".into(),
            password_file: Some(p),
            ..Default::default()
        };
        assert_eq!(
            connect_url(&cfg).unwrap(),
            "postgres://shield:a%40b%2Fc@db.example.com/shield?sslmode=verify-full\
             &application_name=llm-shield"
        );
        let sqlite = HistoryConfig::default();
        assert_eq!(connect_url(&sqlite).unwrap(), sqlite.url);
    }

    /// The lock's connection is lost (terminated by the server): the next
    /// check takes the lock again; if another instance took the database
    /// meanwhile, the check says so. Release frees it at once.
    #[tokio::test]
    async fn a_lost_lock_is_taken_again_or_reported() {
        use crate::testdb::{Backend, TestDb};
        if !Backend::Postgres.available() {
            eprintln!("PostgreSQL test skipped");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let db = TestDb::new(Backend::Postgres, dir.path());
        sqlx::any::install_default_drivers();
        let admin = sqlx::AnyPool::connect(&db.url).await.unwrap();
        let terminate = || async {
            let n: i64 = sqlx::query_scalar(
                "SELECT COUNT(pg_terminate_backend(pid)) FROM pg_locks \
                 WHERE locktype = 'advisory' AND granted \
                 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
            )
            .fetch_one(&admin)
            .await
            .unwrap();
            assert_eq!(n, 1);
        };
        let key = ChainKey::new([1; 32]);
        let lease = Lease::acquire(&db.url, &key, "edge-1", "t0".into())
            .await
            .unwrap();
        let store = crate::HistoryStore::connect(&db.url, Default::default())
            .await
            .unwrap();
        lease.claim(store.pool()).await.unwrap();
        lease.check().await.unwrap();
        // Held: another acquire is refused.
        let e = Lease::acquire(&db.url, &key, "edge-2", "t1".into())
            .await
            .err()
            .unwrap();
        assert!(e.contains("in use") && e.contains("\"edge-1\""), "{e}");
        terminate().await;
        lease.check().await.unwrap();
        // Lost, and another instance (another key) took it meanwhile.
        terminate().await;
        let other = ChainKey::new([2; 32]);
        let thief = Lease::acquire(&db.url, &other, "edge-2", "t2".into())
            .await
            .err()
            .unwrap();
        assert!(thief.contains("written by another"), "{thief}");
        let held = Lease::acquire(&db.url, &key, "edge-3", "t3".into())
            .await
            .unwrap();
        let e = lease.check().await.unwrap_err();
        assert!(e.contains("was lost") && e.contains("in use"), "{e}");
        held.release().await;
        lease.check().await.unwrap();
        lease.release().await;
        // Released: free at once.
        let again = Lease::acquire(&db.url, &key, "edge-1", "t4".into())
            .await
            .unwrap();
        again.release().await;
        store.close().await;
        admin.close().await;
    }

    /// The probe reads without writing (a read-only session) and sees the
    /// lock of a running instance.
    #[tokio::test]
    async fn the_probe_reads_only() {
        use crate::testdb::{Backend, TestDb};
        if !Backend::Postgres.available() {
            eprintln!("PostgreSQL test skipped");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let db = TestDb::new(Backend::Postgres, dir.path());
        let key = ChainKey::new([1; 32]);
        let p = probe(&db.url, Some(&key_id(&key))).await.unwrap();
        assert_eq!(
            (p.schema_version, p.owner.is_some(), p.in_use),
            (None, false, false)
        );
        assert!(!p.server_version.is_empty() && !p.tls);
        let lease = Lease::acquire(&db.url, &key, "edge-1", "t0".into())
            .await
            .unwrap();
        let store = crate::HistoryStore::connect(&db.url, Default::default())
            .await
            .unwrap();
        lease.claim(store.pool()).await.unwrap();
        let p = probe(&db.url, Some(&key_id(&key))).await.unwrap();
        assert_eq!(p.schema_version, Some(crate::db::SCHEMA_VERSION));
        assert_eq!((p.owner_is_this_key, p.in_use), (Some(true), true));
        assert_eq!(p.owner.as_ref().unwrap().node, "edge-1");
        let p = probe(&db.url, Some("another")).await.unwrap();
        assert_eq!(p.owner_is_this_key, Some(false));
        lease.release().await;
        assert!(!probe(&db.url, None).await.unwrap().in_use);
        store.close().await;
    }

    #[test]
    fn schemas_get_different_lock_keys() {
        assert_ne!(schema_hash("public"), schema_hash("shield_b"));
        assert_eq!(schema_hash("public"), schema_hash("public"));
    }
}
