//! A history database written by the chrono based code (fixture
//! `tests/fixtures/pre-time/`, see `gen_time_fixture.rs.txt` there) opens and verifies
//! (full, against the old periodic checkpoint, and incrementally from the
//! old checkpoint file); every stored timestamp text and hash is read back
//! unchanged; rebuilding the old events yields byte-identical rows and
//! identical chain hashes; new rows (events, blocks, digests, checkpoints)
//! carry the same timestamp text as the old ones and continue the chains.
//!
//! Only the `imp` module below touches the date-time implementation.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use shield_config::HistoryConfig;
use shield_core::{EventSink, SecurityEvent, Severity};
use shield_history::record::{build_row, chain_hash};
use shield_history::{
    start_with, BlockOp, ChainKey, Checkpoint, Clock, DigestRecord, HistoryHandle, HistoryOptions,
    HistorySink, ManualClock, RowContext,
};
use sqlx::Row;

mod imp {
    //! Adapter over the implementation under test (`shield_core::datetime`).
    pub type Ts = shield_core::datetime::UtcDateTime;

    pub fn parse(s: &str) -> Ts {
        shield_core::datetime::parse_rfc3339(s).unwrap()
    }
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pre-time")
}

fn read_json(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(fixture_dir().join(name)).unwrap()).unwrap()
}

struct Env {
    dir: tempfile::TempDir,
    url: String,
    clock: ManualClock,
}

impl Env {
    fn new(start: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        for f in ["h.db", "chain.key", "chain.key.checkpoint"] {
            std::fs::copy(fixture_dir().join(f), dir.path().join(f)).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    dir.path().join(f),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }
        }
        let url = format!("sqlite://{}", dir.path().join("h.db").display());
        Self {
            dir,
            url,
            clock: ManualClock::new(imp::parse(start)),
        }
    }

    fn cx() -> RowContext {
        RowContext {
            node: "pre-time".into(),
            admin_base_url: Some("https://shield.example:9443/".into()),
            trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
        }
    }

    async fn start(&self) -> (Arc<HistorySink>, HistoryHandle) {
        let cx = Self::cx();
        let opts = HistoryOptions {
            retention_interval: None,
            checkpoint_interval: None,
            maintenance_interval: None,
            chain_key_file: Some(self.dir.path().join("chain.key")),
            clock: Arc::new(self.clock.clone()),
            node: cx.node,
            admin_base_url: cx.admin_base_url,
            trusted_proxies: cx.trusted_proxies,
            ..Default::default()
        };
        let cfg = HistoryConfig {
            url: self.url.clone(),
            ..Default::default()
        };
        start_with(&cfg, opts).await.unwrap()
    }

    fn key(&self) -> ChainKey {
        ChainKey::new(
            shield_history::crypto::load_key_file(&self.dir.path().join("chain.key")).unwrap(),
        )
    }
}

/// Same columns as `gen_time_fixture::dump`.
async fn dump(url: &str) -> Value {
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(url).await.unwrap();
    let q = |sql: &'static str| sqlx::query(sql).fetch_all(&pool);
    let s = |r: &sqlx::any::AnyRow, c: &str| r.try_get::<Option<String>, _>(c).unwrap();
    let i = |r: &sqlx::any::AnyRow, c: &str| r.try_get::<Option<i64>, _>(c).unwrap();
    let events: Vec<Value> = q("SELECT id, seq, type, ts, ts_ms, block_until, summary, payload, prev_hash, hash FROM events ORDER BY seq")
        .await
        .unwrap()
        .iter()
        .map(|r| {
            json!({
                "id": s(r, "id"), "seq": i(r, "seq"), "type": s(r, "type"), "ts": s(r, "ts"),
                "ts_ms": i(r, "ts_ms"), "block_until": s(r, "block_until"), "summary": s(r, "summary"),
                "payload": s(r, "payload"), "prev_hash": s(r, "prev_hash"), "hash": s(r, "hash"),
            })
        })
        .collect();
    let block_history: Vec<Value> = q("SELECT id, seq, target, action, level, until, ts, hash FROM block_history ORDER BY seq")
        .await
        .unwrap()
        .iter()
        .map(|r| {
            json!({
                "id": s(r, "id"), "seq": i(r, "seq"), "target": s(r, "target"), "action": s(r, "action"),
                "level": i(r, "level"), "until": s(r, "until"), "ts": i(r, "ts"), "hash": s(r, "hash"),
            })
        })
        .collect();
    let active_blocks: Vec<Value> =
        q("SELECT target, level, until, until_ms, created_at FROM active_blocks ORDER BY target")
            .await
            .unwrap()
            .iter()
            .map(|r| {
                json!({
                    "target": s(r, "target"), "level": i(r, "level"), "until": s(r, "until"),
                    "until_ms": i(r, "until_ms"), "created_at": i(r, "created_at"),
                })
            })
            .collect();
    let admin: Vec<Value> = q("SELECT id, seq, ts, hash FROM admin_access_log ORDER BY seq")
        .await
        .unwrap()
        .iter()
        .map(|r| json!({"id": s(r, "id"), "seq": i(r, "seq"), "ts": i(r, "ts"), "hash": s(r, "hash")}))
        .collect();
    let request_log: Vec<Value> = q("SELECT request_id, ts FROM request_log ORDER BY request_id")
        .await
        .unwrap()
        .iter()
        .map(|r| json!({"request_id": s(r, "request_id"), "ts": i(r, "ts")}))
        .collect();
    let deliveries: Vec<Value> = q(
        "SELECT event_id, status, next_attempt_at, created_at FROM deliveries ORDER BY event_id",
    )
    .await
    .unwrap()
    .iter()
    .map(|r| {
        json!({
            "event_id": s(r, "event_id"), "status": s(r, "status"),
            "next_attempt_at": i(r, "next_attempt_at"), "created_at": i(r, "created_at"),
        })
    })
    .collect();
    pool.close().await;
    json!({
        "events": events,
        "block_history": block_history,
        "active_blocks": active_blocks,
        "admin_access_log": admin,
        "request_log": request_log,
        "deliveries": deliveries,
    })
}

fn old_events() -> Vec<SecurityEvent> {
    std::fs::read_to_string(fixture_dir().join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn find<'a>(rows: &'a Value, key: &str, val: &str) -> &'a Value {
    rows.as_array()
        .unwrap()
        .iter()
        .find(|r| r[key] == val)
        .unwrap_or_else(|| panic!("no row with {key} = {val}"))
}

#[tokio::test]
async fn pre_time_database_verifies_and_reads_unchanged() {
    let e = Env::new("2025-12-01T09:13:00.5Z");
    let old_cp: Checkpoint = serde_json::from_str(
        &std::fs::read_to_string(e.dir.path().join("chain.key.checkpoint")).unwrap(),
    )
    .unwrap();
    assert_eq!(old_cp.ts, "2025-12-01T09:12:34.873Z");
    let periodic: Checkpoint =
        serde_json::from_value(read_json("periodic-checkpoint.json")).unwrap();
    assert_eq!(periodic.ts, read_json("inputs.json")["checkpoint_ts"]);

    let (sink, handle) = e.start().await;
    assert!(sink.is_persistent(), "{:?}", sink.status());
    sink.flush().await.unwrap();
    assert_eq!(sink.status().integrity, "ok", "{:?}", sink.status());
    let full = sink.verify_full(None).await.unwrap();
    assert!(full.ok, "{full:?}");
    let against = sink.verify_full(Some(&periodic)).await.unwrap();
    assert!(against.ok, "{against:?}");
    let inc = sink.verify_incremental().await.unwrap();
    assert!(inc.ok, "{inc:?}");
    assert_eq!(inc.verified_from_seq, Some(11), "{inc:?}");
    // Every timestamp text, unix-ms value and hash reads back unchanged.
    assert_eq!(dump(&e.url).await, read_json("expected.json"));
    handle.shutdown().await;
}

#[tokio::test]
async fn rebuilt_rows_and_hashes_are_byte_identical() {
    let e = Env::new("2025-12-01T09:13:00.5Z");
    let (sink, handle) = e.start().await;
    sink.flush().await.unwrap();
    let key = e.key();
    let events = old_events();
    assert_eq!(events.len(), 9);
    for ev in &events {
        let (mut row, findings) = build_row(ev, &Env::cx());
        let d = sink.store().get_event(&row.id).await.unwrap().unwrap();
        row.seq = d.event.row.seq;
        row.raw_ref = d.event.row.raw_ref.clone();
        assert_eq!(row, d.event.row);
        assert_eq!(findings, d.findings);
        assert_eq!(
            chain_hash(&key, &d.event.prev_hash, &row, &findings),
            d.event.hash,
            "{}",
            row.id
        );
    }
    handle.shutdown().await;
}

/// New writes produce the old timestamp text and keep the chains intact,
/// including incremental verification from the old checkpoint.
#[tokio::test]
async fn new_rows_keep_the_old_text_and_continue_the_chains() {
    let e = Env::new("2025-12-01T09:12:34.623456912Z");
    let expected = read_json("expected.json");
    let inputs = read_json("inputs.json");
    let (sink, handle) = e.start().await;
    sink.flush().await.unwrap();

    // Republish the old events under new ids: everything but the id
    // dependent parts must match the rows the old code wrote.
    for (i, old) in old_events().into_iter().enumerate() {
        let mut ev = old.clone();
        ev.id = uuid::Uuid::from_u128(0x0194_0000_0000_7000_8000_0000_0000_0000 + i as u128);
        sink.publish(&ev).await;
        sink.flush().await.unwrap();
        let old_id = shield_history::record::event_id_str(&old.id);
        let new_id = shield_history::record::event_id_str(&ev.id);
        let new = sink
            .store()
            .get_event(&new_id)
            .await
            .unwrap()
            .unwrap()
            .event
            .row;
        let was = find(&expected["events"], "id", &old_id);
        assert_eq!(new.ts, was["ts"], "{old_id}");
        assert_eq!(new.ts_ms, was["ts_ms"], "{old_id}");
        assert_eq!(
            new.block_until.as_deref(),
            was["block_until"].as_str(),
            "{old_id}"
        );
        assert_eq!(new.summary.as_deref(), was["summary"].as_str(), "{old_id}");
        assert_eq!(
            new.payload.replace(&new_id, &old_id),
            was["payload"],
            "{old_id}"
        );
    }

    // Blocks: same `until` text / unix ms, `ts` from the clock.
    let block_until = imp::parse(inputs["block_until"].as_str().unwrap());
    sink.record_block(BlockOp::Apply {
        target: "key:team-b".into(),
        action: "blocked",
        level: 2,
        until: Some(block_until),
        strike_count: 3,
        request_id: None,
        actor: "auto".into(),
        note: None,
        at: e.clock.now(),
        kernel_drop: false,
    })
    .unwrap();
    // Digest: same window text in the summary and the payload.
    let digest = DigestRecord {
        target_id: sink.store().targets()[0].id.clone(),
        severity: Severity::High,
        dedup_key: "key:team-a|prompt_injection".into(),
        suppressed: 4,
        window_start: imp::parse(inputs["digest"]["window_start"].as_str().unwrap()),
        window_end: imp::parse(inputs["digest"]["window_end"].as_str().unwrap()),
        sample_event_ids: vec!["evt_1".into()],
    };
    sink.record_digest(digest).unwrap();
    sink.flush().await.unwrap();
    sink.store()
        .log_admin_access("ops", "/admin/after-upgrade", None, Some(200))
        .await
        .unwrap();

    let now = dump(&e.url).await;
    let old_key = find(&expected["active_blocks"], "target", "key:team-a");
    let new_key = find(&now["active_blocks"], "target", "key:team-b");
    assert_eq!(new_key["until"], old_key["until"]);
    assert_eq!(new_key["until_ms"], old_key["until_ms"]);
    assert_eq!(new_key["created_at"], old_key["created_at"]);
    let hist = now["block_history"].as_array().unwrap();
    let last = hist.last().unwrap();
    assert_eq!(last["target"], "key:team-b");
    assert_eq!(last["until"], expected["block_history"][0]["until"]);
    assert_eq!(last["ts"], expected["block_history"][0]["ts"]);
    let digests: Vec<&Value> = now["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["type"] == "digest")
        .collect();
    assert_eq!(digests.len(), 2);
    assert_eq!(digests[1]["summary"], digests[0]["summary"]);
    assert_eq!(digests[1]["ts"], "2025-12-01T09:12:34.623Z");
    let payload =
        |r: &Value| -> Value { serde_json::from_str(r["payload"].as_str().unwrap()).unwrap() };
    assert_eq!(payload(digests[1])["digest"], payload(digests[0])["digest"]);
    assert_eq!(
        payload(digests[1])["occurred_at"],
        "2025-12-01T09:12:34.623Z"
    );

    // Incremental verification walks the new rows from the old checkpoint.
    let inc = sink.verify_incremental().await.unwrap();
    assert!(inc.ok && inc.verified_from_seq == Some(11), "{inc:?}");
    e.clock.advance(Duration::from_nanos(250_000_999));
    let cp = sink.checkpoint().await.unwrap();
    assert_eq!(cp.ts, "2025-12-01T09:12:34.873Z");
    assert!(cp.head("events").unwrap().seq > 11);
    assert!(sink.store().verify_chain().await.unwrap().ok);
    handle.shutdown().await;

    // And again after a restart.
    let (sink, handle) = e.start().await;
    sink.flush().await.unwrap();
    assert_eq!(sink.status().integrity, "ok", "{:?}", sink.status());
    assert!(sink.verify_full(None).await.unwrap().ok);
    handle.shutdown().await;
}
