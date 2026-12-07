//! Generates the `tests/fixtures/pre-time/` history fixture with the
//! chrono 0.4.45 based code (before the migration to `time`):
//!
//!   TIME_FIXTURE_OUT=crates/shield-history/tests/fixtures/pre-time \
//!     cargo test -p shield-history --test gen_time_fixture
//!
//! Without `TIME_FIXTURE_OUT` the test does nothing. Writes the database,
//! chain key and checkpoint file, the exact inputs (`events.jsonl`,
//! `inputs.json`) and a dump of every timestamp-bearing column and hash
//! (`expected.json`). The chain key is a throwaway key for this fixture.
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use shield_config::{HistoryConfig, NotifyTarget};
use shield_core::{
    Action, BlockInfo, Category, EventKind, EventSink, Finding, Principal, SecurityEvent, Severity,
    Source, Stage,
};
use shield_history::{
    start_with, BlockOp, Clock, DigestRecord, HistoryOptions, ManualClock, RequestLogEntry,
};
use sqlx::Row;

fn ts(secs: i64, nanos: u32) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(secs, nanos).unwrap()
}

/// Every kind of timestamp the history rows / payloads carry.
fn events(base: i64) -> Vec<SecurityEvent> {
    let mut out = Vec::new();
    let mk = |i: u128, kind, action, block: Option<BlockInfo>, t| {
        let mut src = Source::from_peer(format!("10.2.0.{i}").parse().unwrap());
        src.key_id = Some("team-a".into());
        src.forwarded_chain = vec!["203.0.113.9".into(), "10.0.0.1".into()];
        let mut e = SecurityEvent::new(kind, src, Stage::RequestPrompt, action)
            .with_severity(Severity::High)
            .with_request(
                uuid::Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_0000_0100 + i),
                "/v1/chat/completions",
            )
            .with_findings(vec![Finding::deterministic(
                "rules.injection",
                "r1",
                Category::PromptInjection,
            )
            .with_evidence("ignore previous")])
            .with_block(block);
        e.id = uuid::Uuid::from_u128(0x0193_2222_3333_7444_8555_6666_7777_0000 + i);
        e.ts = t;
        e
    };
    for (i, nanos) in [
        0u32,
        120_000_000,
        123_456_000,
        123_456_789,
        999_999_999,
        1_000,
    ]
    .into_iter()
    .enumerate()
    {
        out.push(mk(
            i as u128,
            EventKind::InboundBlocked,
            Action::Block { reason: "x".into() },
            None,
            ts(base + i as i64, nanos),
        ));
    }
    let until = ts(base + 3600, 250_999_999);
    out.push(mk(
        10,
        EventKind::PrincipalQuarantined,
        Action::Quarantine {
            target: Principal::Key("team-a".into()),
            level: 2,
            until,
        },
        Some(BlockInfo {
            target: Principal::Key("team-a".into()),
            level: 2,
            until: Some(until),
            strike_count: 3,
        }),
        ts(base + 10, 5_000),
    ));
    out.push(mk(
        11,
        EventKind::PrincipalQuarantined,
        Action::Quarantine {
            target: Principal::User("u1".into()),
            level: 1,
            until: ts(base + 60, 0),
        },
        None,
        ts(base + 11, 1),
    ));
    out.push(mk(
        12,
        EventKind::PrincipalQuarantined,
        Action::Block {
            reason: "blocked by admin".into(),
        },
        Some(BlockInfo {
            target: Principal::Ip("10.9.9.9".parse().unwrap()),
            level: 1,
            until: None,
            strike_count: 0,
        }),
        ts(base + 12, 0),
    ));
    out
}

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

#[tokio::test]
async fn gen() {
    let Ok(out) = std::env::var("TIME_FIXTURE_OUT") else {
        return;
    };
    let dir = std::path::PathBuf::from(out);
    std::fs::create_dir_all(&dir).unwrap();
    for f in [
        "h.db",
        "h.db-wal",
        "h.db-shm",
        "chain.key",
        "chain.key.checkpoint",
    ] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    let url = format!("sqlite://{}", dir.join("h.db").display());
    let cfg = HistoryConfig {
        url: url.clone(),
        ..Default::default()
    };
    let base = 1_764_580_353; // 2025-12-01T09:12:33Z
    let clock = ManualClock::new(ts(base, 123_456_789));
    let opts = HistoryOptions {
        retention_interval: None,
        checkpoint_interval: None,
        maintenance_interval: None,
        chain_key_file: Some(dir.join("chain.key")),
        clock: Arc::new(clock.clone()),
        node: "pre-time".into(),
        admin_base_url: Some("https://shield.example:9443/".into()),
        trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
        ..Default::default()
    };
    let (sink, handle) = start_with(&cfg, opts).await.unwrap();
    sink.store()
        .sync_config_targets(&[NotifyTarget {
            url: "https://receiver.example/hook".into(),
            min_severity: None,
            types: vec!["inbound.*".into(), "principal.*".into(), "digest".into()],
            secret: Some("pre-time-secret".into()),
            format: None,
        }])
        .await
        .unwrap();
    sink.targets_ready();
    let evs = events(base);
    let mut jsonl = String::new();
    for ev in &evs {
        jsonl.push_str(&serde_json::to_string(ev).unwrap());
        jsonl.push('\n');
    }
    std::fs::write(dir.join("events.jsonl"), jsonl).unwrap();

    for ev in &evs[..6] {
        sink.publish(ev).await;
    }
    clock.advance(std::time::Duration::from_nanos(1_500_000_123));
    let block_until = ts(base + 7200, 987_654_321);
    sink.record_block(BlockOp::Apply {
        target: "key:team-a".into(),
        action: "blocked",
        level: 2,
        until: Some(block_until),
        strike_count: 3,
        request_id: Some(uuid::Uuid::from_u128(
            0x0193_0000_0000_7000_8000_0000_0000_0110,
        )),
        actor: "auto".into(),
        note: Some("strikes".into()),
        at: clock.now(),
    })
    .unwrap();
    sink.record_block(BlockOp::Apply {
        target: "ip:10.9.9.9".into(),
        action: "blocked",
        level: 1,
        until: None,
        strike_count: 0,
        request_id: None,
        actor: "admin".into(),
        note: None,
        at: clock.now(),
    })
    .unwrap();
    sink.record_block(BlockOp::Apply {
        target: "user:u1".into(),
        action: "blocked",
        level: 1,
        until: Some(ts(base + 60, 0)),
        strike_count: 1,
        request_id: None,
        actor: "auto".into(),
        note: None,
        at: clock.now(),
    })
    .unwrap();
    sink.log_request(RequestLogEntry {
        request_id: uuid::Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_0000_0120),
        ts: ts(base, 999_999_999),
        key_id: Some("team-a".into()),
        user_id: None,
        client_ip: Some("10.2.0.1".parse().unwrap()),
        model: Some("m".into()),
        path: Some("/v1/chat/completions".into()),
        prompt_tokens: Some(3),
        completion_tokens: Some(4),
        latency_ms: Some(5),
        status: Some(200),
        verdict: "allow".into(),
    });
    sink.flush().await.unwrap();
    sink.store()
        .log_admin_access("ops", "/admin/blocks", Some("x=1"), Some(201))
        .await
        .unwrap();
    // Mid checkpoint (kept as `periodic-checkpoint.json`), then more rows.
    let mid = sink.checkpoint().await.unwrap();
    std::fs::write(
        dir.join("periodic-checkpoint.json"),
        serde_json::to_string(&mid).unwrap(),
    )
    .unwrap();
    clock.advance(std::time::Duration::from_millis(250));
    for ev in &evs[6..] {
        sink.publish(ev).await;
    }
    let digest = DigestRecord {
        target_id: sink.store().targets()[0].id.clone(),
        severity: Severity::High,
        dedup_key: "key:team-a|prompt_injection".into(),
        suppressed: 4,
        window_start: ts(base - 60, 123_456_789),
        window_end: ts(base, 1_000_000),
        sample_event_ids: vec!["evt_1".into()],
    };
    sink.record_digest(digest.clone()).unwrap();
    sink.record_block(BlockOp::Remove {
        target: "user:u1".into(),
        action: "expired",
        actor: "auto".into(),
        note: Some("expired".into()),
        at: clock.now(),
    })
    .unwrap();
    sink.flush().await.unwrap();
    assert!(sink.store().verify_chain().await.unwrap().ok);
    handle.shutdown().await;
    sink.store().close().await;

    let inputs = json!({
        "base_secs": base,
        "clock_start": serde_json::to_value(ts(base, 123_456_789)).unwrap(),
        "block_until": serde_json::to_value(block_until).unwrap(),
        "digest": {
            "window_start": serde_json::to_value(digest.window_start).unwrap(),
            "window_end": serde_json::to_value(digest.window_end).unwrap(),
        },
        "checkpoint_ts": mid.ts,
    });
    std::fs::write(
        dir.join("inputs.json"),
        serde_json::to_string_pretty(&inputs).unwrap() + "\n",
    )
    .unwrap();
    let dumped = dump(&url).await;
    std::fs::write(
        dir.join("expected.json"),
        serde_json::to_string_pretty(&dumped).unwrap() + "\n",
    )
    .unwrap();
    for f in ["h.db-wal", "h.db-shm"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
}
