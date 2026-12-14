use std::net::IpAddr;
use std::sync::Arc;

use shield_config::{HistoryConfig, NotifyTarget};
use shield_core::{Action, Category, EventKind, Finding, SecurityEvent, Severity, Source, Stage};
use shield_history::{
    start_with, BlockOp, Clock, EventFilter, HistoryOptions, HistorySink, ManualClock,
    RequestLogEntry,
};
use uuid::Uuid;

struct Env {
    _dir: tempfile::TempDir,
    cfg: HistoryConfig,
    clock: ManualClock,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    Env {
        _dir: dir,
        cfg,
        clock: ManualClock::fixed(),
    }
}

fn opts(clock: &ManualClock) -> HistoryOptions {
    HistoryOptions {
        retention_interval: None,
        clock: Arc::new(clock.clone()),
        node: "test-node".into(),
        admin_base_url: Some("https://shield.local:9000".into()),
        ..Default::default()
    }
}

fn event(kind: EventKind, ip: &str, clock: &ManualClock) -> SecurityEvent {
    let mut src = Source::from_peer(ip.parse::<IpAddr>().unwrap());
    src.key_id = Some("team-a".into());
    let mut ev = SecurityEvent::new(
        kind,
        src,
        Stage::RequestPrompt,
        Action::Block {
            reason: "injection".into(),
        },
    )
    .with_severity(Severity::High)
    .with_request(Uuid::now_v7(), "/v1/chat/completions")
    .with_findings(vec![Finding::deterministic(
        "rules.injection",
        "special_token_injection",
        Category::SpecialTokenInjection,
    )
    .with_evidence("<|im_start|>system")]);
    ev.ts = shield_history::clock::from_ms(shield_history::clock::to_ms(clock.now()));
    ev
}

async fn publish(sink: &HistorySink, ev: &SecurityEvent) {
    use shield_core::EventSink;
    sink.publish(ev).await;
}

#[tokio::test]
async fn hash_chain_verifies_and_detects_tampering() {
    let e = env();
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    for i in 0..5 {
        publish(
            &sink,
            &event(EventKind::InboundBlocked, &format!("10.0.0.{i}"), &e.clock),
        )
        .await;
    }
    sink.flush().await.unwrap();
    let store = sink.store().clone();
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!(rep.checked, 5);
    assert_eq!(rep.first_seq, Some(1));
    assert_eq!(rep.last_seq, Some(5));

    // Modify one row's content.
    sqlx::query("UPDATE events SET client_ip = '1.2.3.4' WHERE seq = 3")
        .execute(store.pool())
        .await
        .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok);
    assert_eq!(rep.broken_seq, Some(3));

    // Restore it, then tamper with a finding instead.
    sqlx::query("UPDATE events SET client_ip = '10.0.0.2' WHERE seq = 3")
        .execute(store.pool())
        .await
        .unwrap();
    assert!(store.verify_chain().await.unwrap().ok);
    sqlx::query(
        "UPDATE findings SET evidence = 'x' WHERE event_id = (SELECT id FROM events WHERE seq = 2)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok);
    assert_eq!(rep.broken_seq, Some(2));

    handle.shutdown().await;
}

#[tokio::test]
async fn deleted_row_breaks_chain_and_chain_survives_restart() {
    let e = env();
    {
        let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
        for _ in 0..3 {
            publish(
                &sink,
                &event(EventKind::InboundBlocked, "10.0.0.1", &e.clock),
            )
            .await;
        }
        sink.flush().await.unwrap();
        handle.shutdown().await;
    }
    // Restart: chain continues from the stored head.
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    publish(&sink, &event(EventKind::InboundAlert, "10.0.0.1", &e.clock)).await;
    sink.flush().await.unwrap();
    let store = sink.store().clone();
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!(rep.checked, 4);

    sqlx::query("DELETE FROM findings WHERE event_id = (SELECT id FROM events WHERE seq = 2)")
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("DELETE FROM events WHERE seq = 2")
        .execute(store.pool())
        .await
        .unwrap();
    let rep = store.verify_chain().await.unwrap();
    assert!(!rep.ok);
    assert_eq!(rep.broken_seq, Some(3));
    handle.shutdown().await;
}

#[tokio::test]
async fn outbox_rows_created_for_matching_targets() {
    let e = env();
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    let store = sink.store().clone();
    store
        .sync_config_targets(&[
            NotifyTarget {
                url: "https://all.example/hook".into(),
                min_severity: None,
                types: vec![],
                secret: Some("s3cret".into()),
                format: None,
            },
            NotifyTarget {
                url: "https://egress.example/hook".into(),
                min_severity: Some(Severity::Critical),
                types: vec!["egress.*".into()],
                secret: None,
                format: None,
            },
        ])
        .await
        .unwrap();
    assert_eq!(store.targets().len(), 2);

    let ev = event(EventKind::InboundBlocked, "10.0.0.9", &e.clock);
    publish(&sink, &ev).await;
    sink.flush().await.unwrap();

    let due = store.due_deliveries(e.clock.now(), 10).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].target_url, "https://all.example/hook");
    assert_eq!(due[0].secret.as_deref(), Some("s3cret"));
    assert_eq!(due[0].event_type, "inbound.blocked");
    let payload: serde_json::Value = serde_json::from_str(&due[0].payload).unwrap();
    assert_eq!(payload["type"], "inbound.blocked");
    assert_eq!(payload["node"], "test-node");
    assert_eq!(payload["request"]["key_id"], "team-a");
    assert_eq!(payload["findings"][0]["rule_id"], "special_token_injection");
    assert!(payload["history_url"]
        .as_str()
        .unwrap()
        .starts_with("https://shield.local:9000/admin/events/evt_"));

    // Consume it.
    store
        .update_delivery(
            &due[0].id,
            &shield_history::DeliveryUpdate {
                status: shield_history::status::DELIVERED,
                attempts: 1,
                next_attempt_at_ms: 0,
                last_http_status: Some(200),
                last_error: None,
                delivered_at_ms: Some(1),
            },
        )
        .await
        .unwrap();
    assert!(store
        .due_deliveries(e.clock.now(), 10)
        .await
        .unwrap()
        .is_empty());
    let detail = store.get_event(&due[0].event_id).await.unwrap().unwrap();
    assert_eq!(detail.deliveries.len(), 1);
    assert_eq!(detail.deliveries[0].status, "delivered");
    assert_eq!(detail.findings.len(), 1);

    handle.shutdown().await;
}

#[tokio::test]
async fn queries_blocks_and_request_log() {
    let e = env();
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    let store = sink.store().clone();
    publish(
        &sink,
        &event(EventKind::InboundBlocked, "10.0.0.1", &e.clock),
    )
    .await;
    publish(&sink, &event(EventKind::InboundAlert, "10.0.0.2", &e.clock)).await;
    sink.record_block(BlockOp::Apply {
        target: "key:team-a".into(),
        action: "blocked",
        level: 1,
        until: Some(e.clock.now() + shield_core::datetime::SignedDuration::minutes(10)),
        strike_count: 1,
        request_id: None,
        actor: "auto".into(),
        note: None,
        at: e.clock.now(),
        kernel_drop: false,
    })
    .unwrap();
    sink.log_request(RequestLogEntry {
        request_id: Uuid::now_v7(),
        ts: e.clock.now(),
        key_id: Some("team-a".into()),
        user_id: None,
        client_ip: None,
        model: None,
        path: None,
        prompt_tokens: Some(10),
        completion_tokens: None,
        latency_ms: Some(3),
        status: Some(200),
        verdict: "allow".into(),
    });
    sink.flush().await.unwrap();

    let page = store
        .list_events(&EventFilter {
            ip: Some("10.0.0.2".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].row.kind, "inbound.alert");
    let page = store
        .list_events(&EventFilter {
            limit: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert!(page.next_cursor.is_some());

    let blocks = store.active_blocks().await.unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].target, "key:team-a");
    assert_eq!(store.request_log_count().await.unwrap(), 1);
    assert_eq!(sink.stats().snapshot().dropped, 0);

    handle.shutdown().await;
}

#[tokio::test]
async fn retention_keeps_chain_verifiable() {
    let e = env();
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    let store = sink.store().clone();
    for _ in 0..3 {
        publish(
            &sink,
            &event(EventKind::InboundBlocked, "10.0.0.1", &e.clock),
        )
        .await;
    }
    sink.flush().await.unwrap();
    e.clock.advance(std::time::Duration::from_secs(400 * 86400));
    publish(
        &sink,
        &event(EventKind::InboundBlocked, "10.0.0.1", &e.clock),
    )
    .await;
    sink.run_retention().unwrap();
    publish(
        &sink,
        &event(EventKind::InboundBlocked, "10.0.0.1", &e.clock),
    )
    .await;
    sink.flush().await.unwrap();
    assert_eq!(store.event_count().await.unwrap(), 2);
    let rep = store.verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!(rep.first_seq, Some(4));
    handle.shutdown().await;
}

#[tokio::test]
async fn raw_requests_are_encrypted() {
    let mut e = env();
    let key = e._dir.path().join("raw.key");
    std::fs::write(&key, hex::encode([9u8; 32])).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    e.cfg.store_raw = true;
    e.cfg.raw_encryption_key_file = Some(key);
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    let ev = event(EventKind::InboundBlocked, "10.0.0.1", &e.clock);
    let rid = ev.request_id.unwrap();
    sink.store_raw(rid, b"secret prompt").unwrap();
    publish(&sink, &ev).await;
    sink.flush().await.unwrap();
    let store = sink.store().clone();
    let stored: String = sqlx::query_scalar("SELECT ciphertext FROM raw_requests")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert!(!stored.contains("secret"));
    let page = store.list_events(&EventFilter::default()).await.unwrap();
    let raw_ref = page.items[0].row.raw_ref.clone().unwrap();
    assert_eq!(
        store.read_raw(&raw_ref).await.unwrap().unwrap(),
        b"secret prompt"
    );
    handle.shutdown().await;

    // store_raw without a key is rejected.
    let mut cfg = e.cfg.clone();
    cfg.raw_encryption_key_file = None;
    assert!(start_with(&cfg, opts(&e.clock)).await.is_err());
}

/// A 32-byte key file (hex, mode 0600) named `name` in the test directory.
fn raw_key_file(e: &Env, name: &str) -> std::path::PathBuf {
    let key = e._dir.path().join(name);
    std::fs::write(&key, hex::encode([9u8; 32])).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    key
}

/// Turning raw storage on later must not change the audit chain key. A
/// database that was started without a raw-body key keeps the key file
/// next to it: the rows written before still verify (under a key derived
/// from the new raw-body key an intact audit trail would be reported as
/// tampered with), and new rows continue the same chain.
#[tokio::test]
async fn enabling_raw_storage_later_keeps_the_audit_chain_key() {
    let mut e = env();
    let key_file = e._dir.path().join("h.db.chain.key");

    // As installed: no raw-body key, the chain key is the file next to
    // the database.
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    publish(
        &sink,
        &event(EventKind::InboundBlocked, "10.0.0.1", &e.clock),
    )
    .await;
    sink.flush().await.unwrap();
    sink.store()
        .log_admin_access_from(
            "ops",
            "POST /admin/blocks",
            None,
            Some(201),
            Some("10.0.9.7".parse().unwrap()),
        )
        .await
        .unwrap();
    assert!(sink.store().verify_chain().await.unwrap().ok);
    handle.shutdown().await;
    let key_before = std::fs::read(&key_file).expect("chain key file next to the database");

    // The operator turns raw storage on (restart).
    e.cfg.store_raw = true;
    e.cfg.raw_encryption_key_file = Some(raw_key_file(&e, "raw.key"));
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    assert!(sink.is_persistent(), "{:?}", sink.status());
    let rep = sink.store().verify_chain().await.unwrap();
    assert!(rep.ok, "the rows written before still verify: {rep:?}");
    assert_eq!(std::fs::read(&key_file).unwrap(), key_before);
    // Raw bodies are stored (encrypted with the raw-body key) and new rows
    // continue the chain.
    let ev = event(EventKind::InboundBlocked, "10.0.0.2", &e.clock);
    sink.store_raw(ev.request_id.unwrap(), b"secret prompt")
        .unwrap();
    publish(&sink, &ev).await;
    sink.flush().await.unwrap();
    let page = sink
        .store()
        .list_events(&EventFilter::default())
        .await
        .unwrap();
    let raw_ref = page
        .items
        .iter()
        .find_map(|i| i.row.raw_ref.clone())
        .expect("raw body stored");
    assert_eq!(
        sink.store().read_raw(&raw_ref).await.unwrap().unwrap(),
        b"secret prompt"
    );
    let rep = sink.store().verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!(sink.status().integrity, "ok", "{:?}", sink.status());
    handle.shutdown().await;

    // A database that starts with a raw-body key has no key file: the key
    // stays derived from the raw-body key across restarts.
    let mut e = env();
    let key_file = e._dir.path().join("h.db.chain.key");
    e.cfg.store_raw = true;
    e.cfg.raw_encryption_key_file = Some(raw_key_file(&e, "raw.key"));
    for round in 0..2 {
        let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
        publish(
            &sink,
            &event(EventKind::InboundBlocked, "10.0.0.3", &e.clock),
        )
        .await;
        sink.flush().await.unwrap();
        let rep = sink.store().verify_chain().await.unwrap();
        assert!(rep.ok, "round {round}: {rep:?}");
        handle.shutdown().await;
        assert!(!key_file.exists(), "round {round}: no key file is created");
    }
}

#[tokio::test]
async fn batched_writes_keep_the_chain_and_isolate_a_bad_event() {
    let e = env();
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    // Queued back to back, so the writer commits them in batches; the
    // duplicate id makes its batch fail, which must fall back to per-event
    // writes and drop only the duplicate.
    let mut evs: Vec<SecurityEvent> = (0..60)
        .map(|i| event(EventKind::InboundBlocked, &format!("10.0.1.{i}"), &e.clock))
        .collect();
    evs[40].id = evs[10].id;
    for ev in &evs {
        sink.try_record(ev).unwrap();
    }
    sink.flush().await.unwrap();
    let st = sink.stats().snapshot();
    assert_eq!(st.write_failures, 1, "{st:?}");
    let rep = sink.store().verify_chain().await.unwrap();
    assert!(rep.ok, "{rep:?}");
    assert_eq!(rep.checked, 59);
    assert_eq!(rep.last_seq, Some(59));
    handle.shutdown().await;
}

#[tokio::test]
async fn webhook_secret_is_encrypted_at_rest_without_a_raw_key() {
    use sqlx::Row;
    let e = env();
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    let store = sink.store().clone();
    store
        .sync_config_targets(&[NotifyTarget {
            url: "https://all.example/hook".into(),
            min_severity: None,
            types: vec![],
            secret: Some("s3cret-value".into()),
            format: None,
        }])
        .await
        .unwrap();
    let stored: String = sqlx::query("SELECT secret_enc FROM notify_targets")
        .fetch_one(store.pool())
        .await
        .unwrap()
        .get("secret_enc");
    assert!(!stored.contains("s3cret-value"), "{stored}");
    assert!(!stored.starts_with("plain:"), "{stored}");
    let t = store.targets().remove(0);
    assert_eq!(
        store.target_secret(&t).unwrap().as_deref(),
        Some("s3cret-value")
    );

    // Values written by older versions are still readable.
    sqlx::query("UPDATE notify_targets SET secret_enc = 'plain:legacy'")
        .execute(store.pool())
        .await
        .unwrap();
    store.reload_targets().await.unwrap();
    let t = store.targets().remove(0);
    assert_eq!(store.target_secret(&t).unwrap().as_deref(), Some("legacy"));
    handle.shutdown().await;
}

#[tokio::test]
async fn legacy_plain_secrets_are_resealed_on_open() {
    use sqlx::Row;
    let e = env();
    let key_file = e._dir.path().join("chain.key");
    let mk = || HistoryOptions {
        chain_key_file: Some(key_file.clone()),
        ..opts(&e.clock)
    };
    let (sink, handle) = start_with(&e.cfg, mk()).await.unwrap();
    let store = sink.store().clone();
    store
        .sync_config_targets(&[NotifyTarget {
            url: "https://all.example/hook".into(),
            min_severity: None,
            types: vec![],
            secret: Some("x".into()),
            format: None,
        }])
        .await
        .unwrap();
    sqlx::query("UPDATE notify_targets SET secret_enc = 'plain:legacy-secret'")
        .execute(store.pool())
        .await
        .unwrap();
    handle.shutdown().await;

    let (sink, handle) = start_with(&e.cfg, mk()).await.unwrap();
    let store = sink.store().clone();
    let stored: String = sqlx::query("SELECT secret_enc FROM notify_targets")
        .fetch_one(store.pool())
        .await
        .unwrap()
        .get("secret_enc");
    assert!(!stored.starts_with("plain:"), "{stored}");
    assert!(!stored.contains("legacy-secret"), "{stored}");
    let t = store.targets().remove(0);
    assert_eq!(
        store.target_secret(&t).unwrap().as_deref(),
        Some("legacy-secret")
    );
    handle.shutdown().await;

    // A further open leaves the sealed value alone and still decrypts it.
    let (sink, handle) = start_with(&e.cfg, mk()).await.unwrap();
    let store = sink.store().clone();
    let again: String = sqlx::query("SELECT secret_enc FROM notify_targets")
        .fetch_one(store.pool())
        .await
        .unwrap()
        .get("secret_enc");
    assert_eq!(again, stored);
    let t = store.targets().remove(0);
    assert_eq!(
        store.target_secret(&t).unwrap().as_deref(),
        Some("legacy-secret")
    );
    handle.shutdown().await;
}

/// A stored raw body only decrypts under the reference of its own request:
/// the evidence of an event is never the body of another request.
#[tokio::test]
async fn raw_evidence_is_bound_to_its_own_reference() {
    let mut e = env();
    e.cfg.store_raw = true;
    e.cfg.raw_encryption_key_file = Some(raw_key_file(&e, "raw.key"));
    let (sink, handle) = start_with(&e.cfg, opts(&e.clock)).await.unwrap();
    let a = event(EventKind::InboundBlocked, "10.0.0.1", &e.clock);
    let b = event(EventKind::InboundBlocked, "10.0.0.2", &e.clock);
    sink.store_raw(a.request_id.unwrap(), b"body of request a")
        .unwrap();
    sink.store_raw(b.request_id.unwrap(), b"body of request b")
        .unwrap();
    publish(&sink, &a).await;
    publish(&sink, &b).await;
    sink.flush().await.unwrap();
    let store = sink.store().clone();
    let ref_a = shield_history::raw_ref_for(&a.request_id.unwrap());
    let ref_b = shield_history::raw_ref_for(&b.request_id.unwrap());
    assert_eq!(
        store.read_raw(&ref_a).await.unwrap().unwrap(),
        b"body of request a"
    );

    // Move b's blob (with b's request id) under a's reference.
    let (rid, nonce, ct): (String, String, String) =
        sqlx::query_as("SELECT request_id, nonce, ciphertext FROM raw_requests WHERE id = $1")
            .bind(ref_b.clone())
            .fetch_one(store.pool())
            .await
            .unwrap();
    sqlx::query(
        "UPDATE raw_requests SET request_id = $1, nonce = $2, ciphertext = $3 WHERE id = $4",
    )
    .bind(rid)
    .bind(nonce.clone())
    .bind(ct.clone())
    .bind(ref_a.clone())
    .execute(store.pool())
    .await
    .unwrap();
    assert!(
        store.read_raw(&ref_a).await.is_err(),
        "a blob moved to another reference must not decrypt"
    );
    // Keeping a's request id but b's ciphertext does not decrypt either.
    let rid_a = format!("req_{}", a.request_id.unwrap().simple());
    sqlx::query("UPDATE raw_requests SET request_id = $1 WHERE id = $2")
        .bind(rid_a)
        .bind(ref_a.clone())
        .execute(store.pool())
        .await
        .unwrap();
    assert!(store.read_raw(&ref_a).await.is_err());
    // The untouched row still reads.
    assert_eq!(
        store.read_raw(&ref_b).await.unwrap().unwrap(),
        b"body of request b"
    );
    handle.shutdown().await;
}
