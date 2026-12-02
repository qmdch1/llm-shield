//! Inbound pipeline benchmarks: normalizer, every detector (over the
//! primary text and all variants, like `shield-proxy`'s pipeline), the
//! weighted policy and the whole pipeline, on the inputs of `inputs.rs`.
//!
//! ```text
//! cargo bench -p shield-detect --bench inbound
//! ```

mod inputs;

use std::future::Future;
use std::hint::black_box;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use shield_config::Config;
use shield_core::{Finding, InspectCtx, Registry, Source, Stage};

/// Polls a future that never suspends (the detectors of this crate are
/// synchronous behind an async trait) without runtime overhead.
fn now<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("detector suspended"),
    }
}

fn registry() -> Registry {
    let cfg = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n",
        |_| None,
    )
    .unwrap();
    shield_detect::register(Registry::new(), &cfg)
        .unwrap()
        .with_policy(Arc::new(shield_policy::WeightedPolicy::new(&cfg).unwrap()))
}

fn ctx(stage: Stage) -> (InspectCtx, InspectCtx) {
    let base = InspectCtx::new(
        uuid::Uuid::nil(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::RequestPrompt,
        "/v1/chat/completions",
    );
    let mut c = base.with_stage(stage);
    c.role = Some(
        if stage == Stage::ToolResult {
            "tool"
        } else {
            "user"
        }
        .into(),
    );
    (base, c)
}

/// Normalize + every detector over every text + policy (what the proxy
/// does for one message).
fn pipeline(reg: &Registry, base: &InspectCtx, ctx: &InspectCtx, text: &str) -> usize {
    let n = reg.normalizer.normalize(text);
    let mut findings: Vec<Finding> = n.findings.clone();
    for d in &reg.detectors {
        if !d.stages().contains(&ctx.stage) {
            continue;
        }
        findings.extend(now(d.inspect(ctx, &n.primary)).unwrap());
        for v in &n.variants {
            findings.extend(now(d.inspect(ctx, v)).unwrap());
        }
    }
    let a = reg.policy.decide(base, &findings);
    black_box(a);
    findings.len()
}

fn bench(c: &mut Criterion) {
    let reg = registry();
    let inputs = inputs::all();

    let mut g = c.benchmark_group("normalize");
    for inp in &inputs {
        g.throughput(Throughput::Bytes(inp.text.len() as u64));
        g.bench_with_input(BenchmarkId::from_parameter(inp.name), &inp.text, |b, t| {
            b.iter(|| reg.normalizer.normalize(black_box(t)))
        });
    }
    g.finish();

    let (base, user) = ctx(Stage::RequestPrompt);
    for d in &reg.detectors {
        let mut g = c.benchmark_group(format!("detector/{}", d.id()));
        for inp in &inputs {
            let n = reg.normalizer.normalize(&inp.text);
            let mut texts = vec![n.primary.clone()];
            texts.extend(n.variants.iter().cloned());
            let bytes: usize = texts.iter().map(String::len).sum();
            g.throughput(Throughput::Bytes(bytes as u64));
            g.bench_with_input(BenchmarkId::from_parameter(inp.name), &texts, |b, ts| {
                b.iter(|| {
                    let mut k = 0;
                    for t in ts {
                        k += now(d.inspect(&user, black_box(t))).unwrap().len();
                    }
                    k
                })
            });
        }
        g.finish();
    }

    let mut g = c.benchmark_group("policy");
    for inp in &inputs {
        let n = reg.normalizer.normalize(&inp.text);
        let mut findings = n.findings.clone();
        for d in &reg.detectors {
            findings.extend(now(d.inspect(&user, &n.primary)).unwrap());
            for v in &n.variants {
                findings.extend(now(d.inspect(&user, v)).unwrap());
            }
        }
        g.bench_with_input(BenchmarkId::from_parameter(inp.name), &findings, |b, fs| {
            b.iter(|| reg.policy.decide(&base, black_box(fs)))
        });
    }
    g.finish();

    for stage in [Stage::RequestPrompt, Stage::ToolResult] {
        let (base, sc) = ctx(stage);
        let mut g = c.benchmark_group(format!("pipeline/{}", stage.as_str()));
        for inp in &inputs {
            g.throughput(Throughput::Bytes(inp.text.len() as u64));
            g.bench_with_input(BenchmarkId::from_parameter(inp.name), &inp.text, |b, t| {
                b.iter(|| pipeline(&reg, &base, &sc, black_box(t)))
            });
        }
        g.finish();
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(30)
        .warm_up_time(std::time::Duration::from_millis(500))
        .measurement_time(std::time::Duration::from_secs(2));
    targets = bench
}
criterion_main!(benches);
