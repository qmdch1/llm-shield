//! Access records (`request_log`): written through `RequestRecorder`,
//! queried with `HistoryStore::list_request_log`.

use std::net::IpAddr;
use std::sync::Arc;

use crate::testdb::{Backend, TestDb};
use shield_config::HistoryConfig;
use shield_core::{AccessRecord, AccessVerdict, RequestRecorder, Source};
use shield_history::{start_with, Clock, HistoryOptions, ManualClock, RequestLogFilter};
use uuid::Uuid;

fn opts(clock: &ManualClock, chain_key_file: Option<std::path::PathBuf>) -> HistoryOptions {
    HistoryOptions {
        retention_interval: None,
        chain_key_file,
        clock: Arc::new(clock.clone()),
        node: "test-node".into(),
        ..Default::default()
    }
}

fn record(
    clock: &ManualClock,
    ip: &str,
    key: &str,
    user: Option<&str>,
    verdict: AccessVerdict,
    status: u16,
) -> AccessRecord {
    let mut source = Source::from_peer(ip.parse::<IpAddr>().unwrap());
    source.key_id = Some(key.into());
    source.user_id = user.map(str::to_string);
    AccessRecord {
        request_id: Uuid::now_v7(),
        ts: clock.now(),
        source,
        method: "POST".into(),
        path: "/v1/chat/completions".into(),
        model: Some("llama-3.3-70b".into()),
        status,
        verdict,
        stream: false,
        prompt_tokens: Some(120),
        completion_tokens: Some(40),
        latency_ms: 812,
    }
}

async fn access_records_are_stored_filtered_and_paged(b: Backend) {
    let dir = tempfile::tempdir().unwrap();
    let db = TestDb::new(b, dir.path());
    let cfg = HistoryConfig {
        url: db.url.clone(),
        ..Default::default()
    };
    let clock = ManualClock::fixed();
    let (sink, handle) = start_with(&cfg, opts(&clock, db.default_chain_key(dir.path())))
        .await
        .unwrap();
    let recorder: &dyn RequestRecorder = &*sink;
    assert!(!recorder.stores_raw(), "store_raw is off by default");

    let t0 = clock.now();
    let mut ids = Vec::new();
    for i in 0..5u16 {
        clock.advance(std::time::Duration::from_secs(1));
        let (ip, key, user, verdict, status) = match i {
            0 => ("10.0.0.1", "team-a", Some("kim"), AccessVerdict::Allow, 200),
            1 => ("10.0.0.2", "team-b", None, AccessVerdict::Block, 403),
            2 => (
                "10.0.0.1",
                "team-a",
                Some("lee"),
                AccessVerdict::Redact,
                200,
            ),
            3 => ("10.0.0.1", "team-a", Some("kim"), AccessVerdict::Error, 429),
            _ => (
                "2001:db8::7",
                "team-a",
                Some("kim"),
                AccessVerdict::Alert,
                200,
            ),
        };
        let r = record(&clock, ip, key, user, verdict, status);
        // Stored as `req_<32 hex digits>`, like in events.
        ids.push(format!("req_{}", r.request_id.simple()));
        recorder.record(&r);
    }
    sink.flush().await.unwrap();
    let store = sink.store().clone();
    assert_eq!(store.request_log_count().await.unwrap(), 5);

    // Newest first, with every stored field.
    let all = store
        .list_request_log(&RequestLogFilter::default())
        .await
        .unwrap();
    assert_eq!(all.items.len(), 5);
    assert!(all.next_cursor.is_none());
    let newest = &all.items[0];
    assert_eq!(newest.client_ip.as_deref(), Some("2001:db8::7"));
    assert_eq!(newest.verdict, "alert");
    assert_eq!(newest.key_id.as_deref(), Some("team-a"));
    assert_eq!(newest.user_id.as_deref(), Some("kim"));
    assert_eq!(newest.model.as_deref(), Some("llama-3.3-70b"));
    assert_eq!(newest.path.as_deref(), Some("/v1/chat/completions"));
    assert_eq!(newest.prompt_tokens, Some(120));
    assert_eq!(newest.completion_tokens, Some(40));
    assert_eq!(newest.latency_ms, Some(812));
    assert_eq!(newest.status, Some(200));
    assert!(newest.ts.ends_with('Z'), "{}", newest.ts);

    // Filters.
    let by = |f: RequestLogFilter| {
        let store = store.clone();
        async move { store.list_request_log(&f).await.unwrap().items }
    };
    assert_eq!(
        by(RequestLogFilter {
            user_id: Some("kim".into()),
            ..Default::default()
        })
        .await
        .len(),
        3
    );
    assert_eq!(
        by(RequestLogFilter {
            key_id: Some("team-b".into()),
            ..Default::default()
        })
        .await
        .len(),
        1
    );
    assert_eq!(
        by(RequestLogFilter {
            verdict: Some("block".into()),
            ..Default::default()
        })
        .await
        .len(),
        1
    );
    assert_eq!(
        by(RequestLogFilter {
            status: Some(429),
            ..Default::default()
        })
        .await
        .len(),
        1
    );
    assert_eq!(
        by(RequestLogFilter {
            ip: Some("10.0.0.1".into()),
            ..Default::default()
        })
        .await
        .len(),
        3
    );
    // An IPv6 address is matched in canonical form whatever its spelling.
    assert_eq!(
        by(RequestLogFilter {
            ip: Some("2001:0db8:0000::0007".into()),
            ..Default::default()
        })
        .await
        .len(),
        1
    );
    assert_eq!(
        by(RequestLogFilter {
            model: Some("other".into()),
            ..Default::default()
        })
        .await
        .len(),
        0
    );
    // Time range: [from, to).
    let from = t0 + shield_core::datetime::SignedDuration::seconds(2);
    let to = t0 + shield_core::datetime::SignedDuration::seconds(4);
    let ranged = by(RequestLogFilter {
        from: Some(from),
        to: Some(to),
        ..Default::default()
    })
    .await;
    assert_eq!(
        ranged
            .iter()
            .map(|r| r.request_id.clone())
            .collect::<Vec<_>>(),
        [ids[2].clone(), ids[1].clone()]
    );

    // Paging walks every row exactly once, newest first.
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = store
            .list_request_log(&RequestLogFilter {
                limit: Some(2),
                cursor: cursor.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        seen.extend(page.items.iter().map(|r| r.request_id.clone()));
        match page.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    let mut want = ids.clone();
    want.reverse();
    assert_eq!(seen, want);

    assert!(store
        .list_request_log(&RequestLogFilter {
            cursor: Some("not-a-cursor".into()),
            ..Default::default()
        })
        .await
        .is_err());
    handle.shutdown().await;
}

/// A record of the same request id (a retry of the write, or a late
/// completion) updates the row instead of duplicating it.
async fn a_request_has_one_access_record(b: Backend) {
    let dir = tempfile::tempdir().unwrap();
    let db = TestDb::new(b, dir.path());
    let cfg = HistoryConfig {
        url: db.url.clone(),
        ..Default::default()
    };
    let clock = ManualClock::fixed();
    let (sink, handle) = start_with(&cfg, opts(&clock, db.default_chain_key(dir.path())))
        .await
        .unwrap();
    let mut r = record(
        &clock,
        "10.0.0.1",
        "team-a",
        None,
        AccessVerdict::Allow,
        200,
    );
    RequestRecorder::record(&*sink, &r);
    r.completion_tokens = Some(999);
    r.verdict = AccessVerdict::Redact;
    RequestRecorder::record(&*sink, &r);
    sink.flush().await.unwrap();
    let rows = sink
        .store()
        .list_request_log(&RequestLogFilter::default())
        .await
        .unwrap()
        .items;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].completion_tokens, Some(999));
    assert_eq!(rows[0].verdict, "redact");
    handle.shutdown().await;
}

/// A client a trusted proxy did not name: `client_ip` of its source is
/// the proxy's address, so the access record holds no client address
/// (and it is not listed under the proxy's address). A client the proxy
/// named is recorded with its address.
async fn an_unknown_client_address_is_not_recorded_as_the_proxys(b: Backend) {
    let dir = tempfile::tempdir().unwrap();
    let db = TestDb::new(b, dir.path());
    let cfg = HistoryConfig {
        url: db.url.clone(),
        ..Default::default()
    };
    let clock = ManualClock::fixed();
    let (sink, handle) = start_with(&cfg, opts(&clock, db.default_chain_key(dir.path())))
        .await
        .unwrap();
    let recorder: &dyn RequestRecorder = &*sink;

    let mut unnamed = record(
        &clock,
        "10.0.0.5",
        "team-a",
        None,
        AccessVerdict::Allow,
        200,
    );
    unnamed.source.forwarded_chain = vec![format!(
        "{}client_ip 10.0.0.5 is the trusted proxy's",
        Source::CLIENT_UNKNOWN_MARK
    )];
    assert!(unnamed.source.client_unknown());
    recorder.record(&unnamed);
    clock.advance(std::time::Duration::from_secs(1));
    let mut named = record(
        &clock,
        "10.0.0.5",
        "team-a",
        None,
        AccessVerdict::Allow,
        200,
    );
    named.source.client_ip = "203.0.113.7".parse().unwrap();
    named.source.forwarded_chain = vec!["203.0.113.7".into()];
    assert!(!named.source.client_unknown());
    recorder.record(&named);
    sink.flush().await.unwrap();

    let all = sink
        .store()
        .list_request_log(&RequestLogFilter::default())
        .await
        .unwrap();
    assert_eq!(all.items.len(), 2);
    assert_eq!(all.items[0].client_ip.as_deref(), Some("203.0.113.7"));
    assert_eq!(all.items[1].client_ip, None);
    assert_eq!(all.items[1].key_id.as_deref(), Some("team-a"));
    handle.shutdown().await;
}

crate::backend_tests! {
    access_records_are_stored_filtered_and_paged,
    a_request_has_one_access_record,
    an_unknown_client_address_is_not_recorded_as_the_proxys,
}
