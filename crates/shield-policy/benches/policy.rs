//! `WeightedPolicy::decide` on synthetic finding sets (none, a few, many,
//! with and without a deterministic hit).
//!
//! ```text
//! cargo bench -p shield-policy --bench policy
//! ```

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use shield_config::Config;
use shield_core::{Category, Finding, InspectCtx, Method, PolicyEngine, Source, Stage};
use shield_policy::WeightedPolicy;

fn findings(n: usize, deterministic: bool) -> Vec<Finding> {
    let cats = [
        Category::PromptInjection,
        Category::Jailbreak,
        Category::PromptInjection,
        Category::Obfuscation,
    ];
    let dets = ["rules.injection", "rules.structure", "normalizer"];
    let mut v: Vec<Finding> = (0..n)
        .map(|i| {
            Finding::new(
                dets[i % dets.len()],
                format!("rule_{}", i % 7),
                cats[i % cats.len()].clone(),
                Method::Probabilistic,
                0.1 + (i % 6) as f32 * 0.1,
            )
            .with_evidence(format!("evidence {i}"))
        })
        .collect();
    if deterministic {
        v.push(Finding::deterministic(
            "rules.special_token",
            "special_token_injection",
            Category::SpecialTokenInjection,
        ));
    }
    v
}

fn bench(c: &mut Criterion) {
    let cfg = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n",
        |_| None,
    )
    .unwrap();
    let p = WeightedPolicy::new(&cfg).unwrap();
    let ctx = InspectCtx::new(
        uuid::Uuid::nil(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::RequestPrompt,
        "/v1/chat/completions",
    );
    let mut g = c.benchmark_group("decide");
    for (name, fs) in [
        ("empty", findings(0, false)),
        ("prob_4", findings(4, false)),
        ("prob_64", findings(64, false)),
        ("prob_64_det", findings(64, true)),
        ("prob_512", findings(512, false)),
    ] {
        g.bench_with_input(BenchmarkId::from_parameter(name), &fs, |b, fs| {
            b.iter(|| p.decide(&ctx, black_box(fs)))
        });
    }
    g.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(50)
        .warm_up_time(std::time::Duration::from_millis(300))
        .measurement_time(std::time::Duration::from_secs(1));
    targets = bench
}
criterion_main!(benches);
