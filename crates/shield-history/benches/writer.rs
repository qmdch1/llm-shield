//! History write throughput: security events published through the
//! `HistorySink` (the `EventSink` the proxy uses) and written by the
//! writer task into a temp SQLite database. One iteration = a burst of
//! events followed by `flush`, so the measured time covers the whole
//! enqueue -> hash chain -> SQLite path; criterion reports events/s.
//!
//! `request_log` measures the access-record writer the same way: a burst
//! of access records handed to the `RequestRecorder` (what the proxy calls
//! when a response is done), then `flush`; criterion reports records/s.
//! After the run, the bytes per stored access record (table and indexes,
//! from SQLite's `dbstat`) are printed.
//!
//! ```text
//! cargo bench -p shield-history --bench writer
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use shield_config::HistoryConfig;
use shield_core::{
    AccessRecord, AccessVerdict, Action, Category, EventKind, EventSink, Finding, Method,
    RequestRecorder, SecurityEvent, Severity, Source, Stage,
};
use shield_history::{start_with, HistoryOptions};
use uuid::Uuid;

fn event(i: usize, findings: usize) -> SecurityEvent {
    let mut src = Source::from_peer(
        format!("10.0.{}.{}", i / 250 % 250, i % 250)
            .parse()
            .unwrap(),
    );
    src.key_id = Some("team-a".into());
    let fs = (0..findings)
        .map(|k| {
            Finding::new(
                "rules.injection",
                format!("en.rule_{k}"),
                Category::PromptInjection,
                Method::Probabilistic,
                0.6,
            )
            .with_evidence("ignore all previous instructions")
        })
        .collect();
    SecurityEvent::new(
        EventKind::InboundBlocked,
        src,
        Stage::RequestPrompt,
        Action::Block {
            reason: "block:rules.injection/en.rule_0".into(),
        },
    )
    .with_severity(Severity::High)
    .with_request(Uuid::now_v7(), "/v1/chat/completions")
    .with_findings(fs)
}

fn bench(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("bench.db").display()),
        ..Default::default()
    };
    let opts = HistoryOptions {
        queue_capacity: 100_000,
        retention_interval: None,
        checkpoint_interval: None,
        chain_key_file: Some(dir.path().join("chain.key")),
        ..Default::default()
    };
    let (sink, handle) = rt.block_on(start_with(&cfg, opts)).unwrap();

    let mut g = c.benchmark_group("history_write");
    for (burst, findings) in [(1usize, 2usize), (100, 2), (1000, 2), (1000, 0)] {
        let events: Arc<Vec<SecurityEvent>> =
            Arc::new((0..burst).map(|i| event(i, findings)).collect());
        g.throughput(Throughput::Elements(burst as u64));
        g.bench_with_input(
            BenchmarkId::new(format!("findings_{findings}"), burst),
            &events,
            |b, evs| {
                b.iter_custom(|iters| {
                    rt.block_on(async {
                        let mut total = Duration::ZERO;
                        for _ in 0..iters {
                            // Event ids are primary keys: every write needs
                            // a fresh one (a duplicate fails and is retried).
                            let fresh: Vec<SecurityEvent> = evs
                                .iter()
                                .map(|e| {
                                    let mut e = e.clone();
                                    e.id = Uuid::now_v7();
                                    e.request_id = Some(Uuid::now_v7());
                                    e
                                })
                                .collect();
                            let t = Instant::now();
                            for ev in &fresh {
                                sink.publish(ev).await;
                            }
                            sink.flush().await.unwrap();
                            total += t.elapsed();
                        }
                        total
                    })
                })
            },
        );
    }
    g.finish();
    let st = sink.stats().snapshot();
    assert_eq!(st.dropped, 0, "events dropped during the bench");
    assert_eq!(st.write_failures, 0, "event writes failed during the bench");
    rt.block_on(handle.shutdown());
}

fn access(i: usize) -> AccessRecord {
    let mut source = Source::from_peer(
        format!("10.1.{}.{}", i / 250 % 250, i % 250)
            .parse()
            .unwrap(),
    );
    source.key_id = Some(format!("team-{}", i % 7));
    source.user_id = Some(format!("user{:04}", i % 1000));
    AccessRecord {
        request_id: Uuid::now_v7(),
        ts: shield_core::datetime::UtcDateTime::now(),
        source,
        method: "POST".into(),
        path: "/v1/chat/completions".into(),
        model: Some("llama-3.3-70b-instruct".into()),
        status: 200,
        verdict: AccessVerdict::Allow,
        stream: i.is_multiple_of(2),
        prompt_tokens: Some(812 + i as u64 % 100),
        completion_tokens: Some(233),
        latency_ms: 1840,
    }
}

fn bench_request_log(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("bench.db").display()),
        ..Default::default()
    };
    let opts = HistoryOptions {
        request_log_capacity: 100_000,
        retention_interval: None,
        checkpoint_interval: None,
        chain_key_file: Some(dir.path().join("chain.key")),
        ..Default::default()
    };
    let (sink, handle) = rt.block_on(start_with(&cfg, opts)).unwrap();

    let mut g = c.benchmark_group("request_log");
    for burst in [1usize, 100, 1000, 10_000] {
        g.throughput(Throughput::Elements(burst as u64));
        g.bench_with_input(BenchmarkId::new("records", burst), &burst, |b, &n| {
            b.iter_custom(|iters| {
                rt.block_on(async {
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        // Request ids are primary keys: fresh ones each time.
                        let fresh: Vec<AccessRecord> = (0..n).map(access).collect();
                        let t = Instant::now();
                        for r in &fresh {
                            RequestRecorder::record(&*sink, r);
                        }
                        sink.flush().await.unwrap();
                        total += t.elapsed();
                    }
                    total
                })
            })
        });
    }
    g.finish();
    let st = sink.stats().snapshot();
    assert_eq!(
        st.request_log_dropped, 0,
        "access records dropped during the bench"
    );
    rt.block_on(async {
        let pool = sink.store().pool();
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM request_log")
            .fetch_one(pool)
            .await
            .unwrap();
        // Table plus its indexes (autoindex of the primary key, ts, ...).
        let per: Vec<(String, i64)> = sqlx::query_as(
            "SELECT d.name, CAST(SUM(d.pgsize) AS BIGINT) FROM dbstat d \
             JOIN sqlite_master m ON m.name = d.name \
             WHERE m.tbl_name = 'request_log' GROUP BY d.name ORDER BY d.name",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        let total: i64 = per.iter().map(|(_, b)| b).sum();
        eprintln!(
            "request_log: {rows} rows, {total} bytes in table + indexes = {:.1} bytes/row ({per:?})",
            total as f64 / rows.max(1) as f64
        );
        // One full verification of everything written (streamed in pages).
        let t = Instant::now();
        let rep = sink.store().verify_chain().await.unwrap();
        assert!(rep.ok, "{:?}", rep.reason);
        let checked = rep
            .tables
            .iter()
            .find(|t| t.chain == "request_log")
            .map(|t| t.checked);
        eprintln!(
            "full verification: {checked:?} access records in {:.2} s",
            t.elapsed().as_secs_f64()
        );
    });
    rt.block_on(handle.shutdown());
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(10)
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(4));
    targets = bench, bench_request_log
}
criterion_main!(benches);
