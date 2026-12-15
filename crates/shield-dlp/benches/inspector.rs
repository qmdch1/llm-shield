//! Response DLP benchmarks: the full inspector chain fed token-sized
//! chunks (2..=6 chars, like a streamed completion) over 8 KB and 64 KB
//! responses, clean and with PII / secrets / exfil sprinkled in, under the
//! "everything redacts" and the shipped-defaults configurations.
//!
//! ```text
//! cargo bench -p shield-dlp --bench inspector
//! ```

mod inputs;

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use shield_config::DlpAction;
use shield_core::{InspectCtx, ResponseInspectorFactory, Source, Stage};
use shield_dlp::DlpFactory;

fn ctx() -> InspectCtx {
    let mut c = InspectCtx::new(
        uuid::Uuid::nil(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::ResponseChunk,
        "/v1/chat/completions",
    );
    c.system_prompt = Some(inputs::SYSTEM_PROMPT.into());
    c.prompt_text = Some("분기 보고서를 요약해 주세요.".into());
    c
}

/// Feeds every chunk, then finishes; returns released chars (to keep the
/// work observable).
fn run(f: &DlpFactory, c: &InspectCtx, chunks: &[String]) -> usize {
    let mut insp = f.create(c).expect("inspector");
    let mut n = 0;
    for p in chunks {
        let o = insp.feed(p);
        n += o.emit_text.len() + o.findings.len();
        if o.block {
            return n;
        }
    }
    let o = insp.finish();
    n + o.emit_text.len() + o.findings.len()
}

/// [`run`] for one inspector factory.
fn run_one(f: &dyn ResponseInspectorFactory, c: &InspectCtx, chunks: &[String]) -> usize {
    let mut insp = f.create(c).expect("inspector");
    let mut n = 0;
    for p in chunks {
        let o = insp.feed(p);
        n += o.emit_text.len() + o.findings.len();
    }
    let o = insp.finish();
    n + o.emit_text.len() + o.findings.len()
}

fn bench(c: &mut Criterion) {
    let cx = ctx();
    let configs = [
        (
            "full_redact",
            DlpFactory::new(&inputs::full_redact_config()).unwrap(),
        ),
        (
            "defaults",
            DlpFactory::new(&inputs::default_block_config()).unwrap(),
        ),
    ];
    let texts = [
        ("clean_8k", inputs::response_clean(8 * 1024)),
        ("pii_8k", inputs::response_pii(8 * 1024)),
        ("clean_64k", inputs::response_clean(64 * 1024)),
        ("pii_64k", inputs::response_pii(64 * 1024)),
    ];
    for (cfg_name, f) in &configs {
        let mut g = c.benchmark_group(format!("dlp_stream/{cfg_name}"));
        for (name, text) in &texts {
            // The shipped defaults block on the first card / secret; only
            // the clean texts stream to the end there.
            if *cfg_name == "defaults" && name.starts_with("pii") {
                continue;
            }
            let chunks = inputs::token_chunks(text, 7);
            g.throughput(Throughput::Bytes(text.len() as u64));
            g.bench_with_input(BenchmarkId::from_parameter(name), &chunks, |b, ch| {
                b.iter(|| run(f, &cx, black_box(ch)))
            });
        }
        g.finish();
    }

    // Single scanners on their own (streamed in token chunks, then whole).
    let single: [(&str, Box<dyn ResponseInspectorFactory>); 1] = [(
        "secrets",
        Box::new(shield_dlp::secrets::factory(DlpAction::Redact, 256)),
    )];
    for (name, f) in &single {
        let mut g = c.benchmark_group(format!("scanner/{name}"));
        for (tname, text) in &texts[..2] {
            g.throughput(Throughput::Bytes(text.len() as u64));
            let chunks = inputs::token_chunks(text, 7);
            g.bench_with_input(BenchmarkId::new("stream", tname), &chunks, |b, ch| {
                b.iter(|| run_one(f.as_ref(), &cx, black_box(ch)))
            });
            let whole = vec![text.clone()];
            g.bench_with_input(BenchmarkId::new("whole", tname), &whole, |b, ch| {
                b.iter(|| run_one(f.as_ref(), &cx, black_box(ch)))
            });
        }
        g.finish();
    }

    // Whole-body inspection (non-streaming responses): one feed.
    let (_, f) = &configs[0];
    let mut g = c.benchmark_group("dlp_whole/full_redact");
    for (name, text) in &texts {
        let chunks = vec![text.clone()];
        g.throughput(Throughput::Bytes(text.len() as u64));
        g.bench_with_input(BenchmarkId::from_parameter(name), &chunks, |b, ch| {
            b.iter(|| run(f, &cx, black_box(ch)))
        });
    }
    g.finish();

    // Hostile inputs for the decoding pass, streamed and whole.
    let mut g = c.benchmark_group("dlp_decode_worst/full_redact");
    for (name, text) in inputs::decode_worst(64 * 1024) {
        g.throughput(Throughput::Bytes(text.len() as u64));
        let chunks = inputs::token_chunks(&text, 7);
        g.bench_with_input(BenchmarkId::new("stream", name), &chunks, |b, ch| {
            b.iter(|| run(f, &cx, black_box(ch)))
        });
        let whole = vec![text];
        g.bench_with_input(BenchmarkId::new("whole", name), &whole, |b, ch| {
            b.iter(|| run(f, &cx, black_box(ch)))
        });
    }
    g.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(20)
        .warm_up_time(std::time::Duration::from_millis(500))
        .measurement_time(std::time::Duration::from_secs(3));
    targets = bench
}
criterion_main!(benches);
