//! What the history database keeps of the kill switch's halt record, so a
//! record file that is deleted or replaced by an older copy is noticed at
//! the next start (and the halts in effect restored) instead of trusted.
//!
//! Two parts, both written by the binary after every change of the halt
//! record (no schema change: the `meta` table and the admin audit trail):
//!
//! - `meta` [`HALT_RECORD_META`]: the latest sealed record (the bytes the
//!   file holds, authenticated with the record's own key), with its
//!   generation inside. It is the copy the halts are restored from.
//! - admin audit rows whose endpoint starts with [`HALT_AUDIT_PREFIX`]:
//!   one per halt change, in the hash-chained `admin_access_log`, each
//!   naming the record generation the change led to (`"generation"` in
//!   its JSON `query`). They are the audit trail of halt changes, and a
//!   lower bound of the latest generation that does not depend on the
//!   `meta` row. Besides the rows of changes, the binary writes a
//!   checkpoint row ([`HALT_CHECKPOINT_ENDPOINT`]) at every start and every
//!   few hours while it runs: it names the generation of the copy stored
//!   then and the copy's digest ([`record_digest`]), so the newest halt
//!   row always names the latest generation, also once the rows of the
//!   changes are past retention, and an older copy put back in `meta`
//!   is refused.
//!
//! With a PostgreSQL history the copy in `meta` is the halt record itself
//! (there is no state file next to the database): it is read and written
//! the same way.

use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::{HistoryError, HistoryStore};

/// `meta` key of the latest sealed halt record.
pub const HALT_RECORD_META: &str = "halt_record";
/// `meta` key of the halt record refused at the latest start that refused
/// one (a record kept in the database: PostgreSQL), for inspection.
pub const HALT_RECORD_REJECTED_META: &str = "halt_record_rejected";
/// Start of the endpoint of an admin audit row that records a halt change
/// (`[halt] engaged key:team-a`). `[` is not a character of an HTTP
/// method, so no admin request's row starts with it.
pub const HALT_AUDIT_PREFIX: &str = "[halt] ";
/// Endpoint of the checkpoint row of the halt record (see the module
/// docs): its `query` holds `generation` and `record_sha256`.
pub const HALT_CHECKPOINT_ENDPOINT: &str = "[halt] record";
/// Halt audit rows read (newest first) for the latest generation: rows
/// written late (after the audit store was back) may follow newer ones.
const HALT_AUDIT_SCAN: i64 = 2048;

/// One admin audit row with its id and time given
/// ([`HistoryStore::log_admin_record`]).
#[derive(Debug, Clone, Copy)]
pub struct AdminRecord<'a> {
    pub id: &'a str,
    /// Unix milliseconds.
    pub ts_ms: i64,
    pub admin_id: &'a str,
    pub endpoint: &'a str,
    pub query: Option<&'a str>,
    pub status: Option<u16>,
    pub client_ip: Option<std::net::IpAddr>,
}

/// What the database holds of the halt record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HaltAnchorRow {
    /// The latest sealed record stored ([`HALT_RECORD_META`]).
    pub record: Option<String>,
    /// The highest generation named by a halt audit row still stored (0:
    /// none).
    pub audit_generation: u64,
    /// The digest of the copy ([`record_digest`]) a checkpoint row names
    /// for that generation, when the newest such row is a checkpoint.
    pub audit_digest: Option<String>,
}

/// The digest of a sealed halt record as a checkpoint row names it
/// (SHA-256, hex).
pub fn record_digest(sealed: &[u8]) -> String {
    hex::encode(Sha256::digest(sealed))
}

impl HistoryStore {
    /// The halt record's anchor (see the module docs).
    pub async fn halt_anchor(&self) -> Result<HaltAnchorRow, HistoryError> {
        read_anchor(self.pool()).await
    }

    /// Stores `sealed` as the latest halt record.
    pub async fn set_halt_record(&self, sealed: &str) -> Result<(), HistoryError> {
        Self::set_meta(self.pool(), HALT_RECORD_META, sealed).await?;
        Ok(())
    }

    /// Keeps `sealed`, a halt record refused at startup, aside
    /// ([`HALT_RECORD_REJECTED_META`]) before the record that replaces it
    /// is stored (the latest one refused is kept).
    pub async fn set_rejected_halt_record(&self, sealed: &str) -> Result<(), HistoryError> {
        Self::set_meta(self.pool(), HALT_RECORD_REJECTED_META, sealed).await?;
        Ok(())
    }

    /// The halt record kept aside by [`Self::set_rejected_halt_record`].
    pub async fn rejected_halt_record(&self) -> Result<Option<String>, HistoryError> {
        Ok(sqlx::query("SELECT value FROM meta WHERE key = $1")
            .bind(HALT_RECORD_REJECTED_META)
            .fetch_optional(self.pool())
            .await?
            .map(|r| r.try_get::<String, _>("value"))
            .transpose()?)
    }

    /// Debug builds only: makes the admin audit trail impossible to write
    /// (`true`) or writable again (tests of a store outage).
    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub async fn suspend_admin_log_for_tests(&self, suspended: bool) {
        let sql = if suspended {
            "ALTER TABLE admin_access_log RENAME TO admin_access_log_suspended"
        } else {
            "ALTER TABLE admin_access_log_suspended RENAME TO admin_access_log"
        };
        sqlx::query(sql)
            .execute(self.pool())
            .await
            .expect("rename the admin audit table");
    }
}

async fn read_anchor(pool: &sqlx::AnyPool) -> Result<HaltAnchorRow, HistoryError> {
    let record = sqlx::query("SELECT value FROM meta WHERE key = $1")
        .bind(HALT_RECORD_META)
        .fetch_optional(pool)
        .await?
        .map(|r| r.try_get::<String, _>("value"))
        .transpose()?;
    let rows = sqlx::query(
        "SELECT query FROM admin_access_log WHERE endpoint LIKE $1 ORDER BY seq DESC LIMIT $2",
    )
    .bind(format!("{HALT_AUDIT_PREFIX}%"))
    .bind(HALT_AUDIT_SCAN)
    .fetch_all(pool)
    .await?;
    let mut audit_generation = 0;
    let mut audit_digest = None;
    for (generation, digest) in rows
        .iter()
        .filter_map(|r| r.try_get::<Option<String>, _>("query").ok().flatten())
        .filter_map(|q| generation_of(&q))
    {
        if generation > audit_generation {
            audit_generation = generation;
            audit_digest = None;
        }
        if generation == audit_generation && audit_digest.is_none() {
            audit_digest = digest;
        }
    }
    Ok(HaltAnchorRow {
        record,
        audit_generation,
        audit_digest,
    })
}

/// The `generation` of a halt audit row's `query` (JSON), and the
/// `record_sha256` a checkpoint row names with it.
fn generation_of(query: &str) -> Option<(u64, Option<String>)> {
    let v = serde_json::from_str::<serde_json::Value>(query).ok()?;
    let generation = v.get("generation")?.as_u64()?;
    let digest = v
        .get("record_sha256")
        .and_then(|d| d.as_str())
        .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);
    Some((generation, digest))
}

/// Reads the halt record's anchor of the database at `url` without
/// changing anything (no migration; a SQLite file is opened read-only),
/// for `shield doctor`. `Ok(None)`: no database file (yet), or an
/// in-memory database. A PostgreSQL URL needs a build with the `postgres`
/// feature (else an error).
pub async fn read_halt_anchor(url: &str) -> Result<Option<HaltAnchorRow>, HistoryError> {
    if url.starts_with("postgres") {
        sqlx::any::install_default_drivers();
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(url)
            .await?;
        let out = read_anchor(&pool).await;
        pool.close().await;
        return out.map(Some);
    }
    let Some(path) = crate::db::sqlite_file_path(url) else {
        return Ok(None);
    };
    if std::fs::metadata(path).map_or(true, |m| m.len() == 0) {
        return Ok(None);
    }
    sqlx::any::install_default_drivers();
    let ro = format!("sqlite://{}?mode=ro", path.display());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect(&ro)
        .await?;
    let out = read_anchor(&pool).await;
    pool.close().await;
    out.map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreOptions;

    #[tokio::test]
    async fn the_anchor_is_stored_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}", dir.path().join("h.db").display());
        assert_eq!(read_halt_anchor(&url).await.unwrap(), None, "no database");
        let store = HistoryStore::connect(&url, StoreOptions::default())
            .await
            .unwrap();
        assert_eq!(store.halt_anchor().await.unwrap(), HaltAnchorRow::default());

        store.set_halt_record("{\"sealed\":1}").await.unwrap();
        store.set_halt_record("{\"sealed\":2}").await.unwrap();
        // An admin request's row never counts, whatever its query says.
        store
            .log_admin_access(
                "alice",
                "POST /admin/halts",
                Some("{\"generation\":99}"),
                None,
            )
            .await
            .unwrap();
        for (id, ts, generation) in [("a", 3_000, 7), ("b", 1_000, 5), ("c", 2_000, 6)] {
            store
                .log_admin_record(&AdminRecord {
                    id,
                    ts_ms: ts,
                    admin_id: "alice",
                    endpoint: "[halt] engaged global",
                    query: Some(&format!("{{\"generation\":{generation}}}")),
                    status: None,
                    client_ip: None,
                })
                .await
                .unwrap();
        }
        let a = store.halt_anchor().await.unwrap();
        assert_eq!(a.record.as_deref(), Some("{\"sealed\":2}"));
        assert_eq!(a.audit_generation, 7, "the highest, not the last written");

        // A record handed over twice is written once.
        let again = store
            .log_admin_record(&AdminRecord {
                id: "a",
                ts_ms: 3_000,
                admin_id: "alice",
                endpoint: "[halt] engaged global",
                query: Some("{\"generation\":7}"),
                status: None,
                client_ip: None,
            })
            .await
            .unwrap_err();
        assert!(HistoryStore::is_duplicate(&again), "{again}");
        // Its original time is kept.
        let rows = store.admin_access_log(10).await.unwrap();
        let b = rows.iter().find(|r| r.id == "b").unwrap();
        assert_eq!(b.ts, crate::clock::fmt_ms(1_000));
        store.close().await;

        assert_eq!(read_halt_anchor(&url).await.unwrap(), Some(a));
    }

    /// A checkpoint row names the digest of the copy with its generation;
    /// a newer change row without one supersedes it.
    #[tokio::test]
    async fn a_checkpoint_names_the_digest_of_its_generation() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}", dir.path().join("h.db").display());
        let store = HistoryStore::connect(&url, StoreOptions::default())
            .await
            .unwrap();
        let digest = record_digest(b"{\"sealed\":4}");
        assert_eq!(digest.len(), 64);
        let row = |id: &'static str, endpoint: &'static str, query: String| {
            let store = store.clone();
            async move {
                store
                    .log_admin_record(&AdminRecord {
                        id,
                        ts_ms: 1_000,
                        admin_id: "shield",
                        endpoint,
                        query: Some(&query),
                        status: None,
                        client_ip: None,
                    })
                    .await
                    .unwrap()
            }
        };
        row("a", "[halt] engaged global", "{\"generation\":4}".into()).await;
        row(
            "b",
            HALT_CHECKPOINT_ENDPOINT,
            format!(
                "{{\"generation\":4,\"record_sha256\":\"{}\"}}",
                digest.to_uppercase()
            ),
        )
        .await;
        let a = store.halt_anchor().await.unwrap();
        assert_eq!(a.audit_generation, 4);
        assert_eq!(a.audit_digest.as_deref(), Some(digest.as_str()));
        // A digest that is not one is ignored.
        row(
            "c",
            HALT_CHECKPOINT_ENDPOINT,
            "{\"generation\":5,\"record_sha256\":\"zz\"}".into(),
        )
        .await;
        let a = store.halt_anchor().await.unwrap();
        assert_eq!((a.audit_generation, a.audit_digest), (5, None));
        // The rows of the changes past retention: the checkpoint still
        // names the generation.
        sqlx::query("DELETE FROM admin_access_log WHERE endpoint <> $1")
            .bind(HALT_CHECKPOINT_ENDPOINT)
            .execute(store.pool())
            .await
            .unwrap();
        assert_eq!(store.halt_anchor().await.unwrap().audit_generation, 5);
        store.close().await;
    }

    /// With a PostgreSQL history the halt record and its audit rows are
    /// kept in PostgreSQL and read back (also by `shield doctor`). Runs
    /// with `--features postgres` and `SHIELD_TEST_POSTGRES_URL` set to a
    /// database it may write to; skipped otherwise.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn postgres_keeps_the_halt_record() {
        let Ok(url) = std::env::var("SHIELD_TEST_POSTGRES_URL") else {
            eprintln!("SHIELD_TEST_POSTGRES_URL not set: skipped");
            return;
        };
        let store = HistoryStore::connect(&url, StoreOptions::default())
            .await
            .unwrap();
        let tag = uuid::Uuid::now_v7().to_string();
        let sealed = format!("{{\"sealed\":\"{tag}\"}}");
        store.set_halt_record(&sealed).await.unwrap();
        let before = store.halt_anchor().await.unwrap().audit_generation;
        let generation = before + 1;
        let id = uuid::Uuid::now_v7().to_string();
        store
            .log_admin_record(&AdminRecord {
                id: &id,
                ts_ms: 1_000,
                admin_id: "shield",
                endpoint: HALT_CHECKPOINT_ENDPOINT,
                query: Some(&format!(
                    "{{\"generation\":{generation},\"record_sha256\":\"{}\"}}",
                    record_digest(sealed.as_bytes())
                )),
                status: None,
                client_ip: None,
            })
            .await
            .unwrap();
        let a = store.halt_anchor().await.unwrap();
        assert_eq!(a.record.as_deref(), Some(sealed.as_str()));
        assert_eq!(a.audit_generation, generation);
        assert_eq!(
            a.audit_digest.as_deref(),
            Some(record_digest(sealed.as_bytes()).as_str())
        );
        store.close().await;
        assert_eq!(read_halt_anchor(&url).await.unwrap(), Some(a));
    }
}
