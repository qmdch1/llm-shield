//! History write throughput: security events published through the
//! `HistorySink` (the `EventSink` the proxy uses) and written by the
//! writer task into a temp SQLite database. One iteration = a burst of
//! events followed by `flush`, so the measured time covers the whole
//! enqueue -> hash chain -> SQLite path; criterion reports events/s.
//!
//! ```text
//! cargo bench -p shield-history --bench writer
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use shield_config::HistoryConfig;
use shield_core::{
    Action, Category, EventKind, EventSink, Finding, Method, SecurityEvent, Severity, Source, Stage,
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

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(10)
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(4));
    targets = bench
}
criterion_main!(benches);
