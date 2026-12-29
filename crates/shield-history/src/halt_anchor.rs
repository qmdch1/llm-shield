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
//!   `meta` row.

use sqlx::Row;

use crate::{HistoryError, HistoryStore};

/// `meta` key of the latest sealed halt record.
pub const HALT_RECORD_META: &str = "halt_record";
/// Start of the endpoint of an admin audit row that records a halt change
/// (`[halt] engaged key:team-a`). `[` is not a character of an HTTP
/// method, so no admin request's row starts with it.
pub const HALT_AUDIT_PREFIX: &str = "[halt] ";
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
    let audit_generation = rows
        .iter()
        .filter_map(|r| r.try_get::<Option<String>, _>("query").ok().flatten())
        .filter_map(|q| generation_of(&q))
        .max()
        .unwrap_or(0);
    Ok(HaltAnchorRow {
        record,
        audit_generation,
    })
}

/// The `generation` of a halt audit row's `query` (JSON).
fn generation_of(query: &str) -> Option<u64> {
    serde_json::from_str::<serde_json::Value>(query)
        .ok()?
        .get("generation")?
        .as_u64()
}

/// Reads the halt record's anchor of the SQLite database at `url` without
/// changing anything (no migration, opened read-only), for `shield
/// doctor`. `Ok(None)`: no database file (yet), or not a SQLite file URL.
pub async fn read_halt_anchor(url: &str) -> Result<Option<HaltAnchorRow>, HistoryError> {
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
}
