//! Measurement driver for the detection budget (docs/05 D114).
//!
//! Runs worst-case requests (`benches/worst_case.rs`) through the
//! normalizer and every detector of this crate the way `shield-proxy`'s
//! pipeline does (each segment, then the joined user text; every text of
//! every job through every detector), once without a budget and once inside
//! a [`budget::Scope`] with the default limits, and prints the wall time of
//! each (one thread, so it is the CPU time of the job).
//!
//! ```text
//! cargo run --release -p shield-detect --example detect_budget -- \
//!     [--bytes 524288] [--parts 64] [--timeout-ms 200] \
//!     [--budget-bytes 33554432] [--only NAME]
//! ```

#[path = "../benches/worst_case.rs"]
mod worst_case;

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use shield_config::Config;
use shield_core::budget::{self, Exhausted};
use shield_core::{InspectCtx, Registry, Source, Stage};

fn now<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("detector suspended"),
    }
}

struct Args {
    bytes: usize,
    parts: usize,
    timeout: Duration,
    budget_bytes: usize,
    only: Option<String>,
}

fn args() -> Args {
    let mut a = Args {
        bytes: 512 * 1024,
        parts: 64,
        timeout: Duration::from_millis(200),
        budget_bytes: 32 << 20,
        only: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().unwrap_or_default();
        match k.as_str() {
            "--bytes" => a.bytes = v.parse().expect("--bytes"),
            "--parts" => a.parts = v.parse().expect("--parts"),
            "--timeout-ms" => a.timeout = Duration::from_millis(v.parse().expect("--timeout-ms")),
            "--budget-bytes" => a.budget_bytes = v.parse().expect("--budget-bytes"),
            "--only" => a.only = Some(v),
            _ => panic!("unknown option {k}"),
        }
    }
    a
}

struct Outcome {
    took: Duration,
    normalize: Duration,
    scanned: usize,
    findings: usize,
    exhausted: Option<Exhausted>,
}

/// Normalize (segments + joined user text) then every detector, like the
/// cheap hop of `shield-proxy`'s pipeline. With `limits`, inside a budget
/// scope: normalization and the detector pass each get `timeout`.
fn run(reg: &Registry, segments: &[String], limits: Option<(Duration, usize)>) -> Outcome {
    let start = Instant::now();
    let scope = limits.map(|(t, b)| budget::Scope::enter(Some(start + t), b));
    let ctx = {
        let mut c = InspectCtx::new(
            uuid::Uuid::nil(),
            Source::from_peer("127.0.0.1".parse().unwrap()),
            Stage::RequestPrompt,
            "/v1/chat/completions",
        );
        c.role = Some("user".into());
        c
    };
    let mut texts: Vec<Vec<String>> = Vec::new();
    let mut joined = String::new();
    for s in segments {
        for w in s.split_whitespace() {
            if !joined.is_empty() {
                joined.push(' ');
            }
            joined.push_str(w);
        }
    }
    let mut inputs: Vec<&str> = segments.iter().map(String::as_str).collect();
    if segments.len() > 1 || segments.iter().any(|s| s.contains('\n')) {
        inputs.push(&joined);
    }
    for input in inputs {
        if budget::check().is_err() {
            break;
        }
        let n = reg.normalizer.normalize(input);
        let mut t = vec![n.primary];
        for v in n.variants {
            if !t.contains(&v) {
                t.push(v);
            }
        }
        if budget::charge(t.iter().map(String::len).sum()).is_err() {
            break;
        }
        texts.push(t);
    }
    let normalize = start.elapsed();
    let mut findings = 0;
    if budget::exhausted().is_none() {
        if let (Some(scope), Some((t, _))) = (&scope, limits) {
            scope.set_deadline(Some(Instant::now() + t));
        }
        'pass: for job in &texts {
            for d in &reg.detectors {
                for text in job {
                    if budget::check().is_err() {
                        break 'pass;
                    }
                    findings += now(d.inspect(&ctx, text)).map_or(0, |f| f.len());
                }
            }
        }
    }
    let exhausted = budget::exhausted();
    let scanned = budget::used();
    drop(scope);
    Outcome {
        took: start.elapsed(),
        normalize,
        scanned: if limits.is_some() {
            scanned
        } else {
            texts.iter().flatten().map(String::len).sum()
        },
        findings,
        exhausted,
    }
}

fn ms(d: Duration) -> String {
    format!("{:.1}", d.as_secs_f64() * 1e3)
}

fn main() {
    let a = args();
    let cfg = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n",
        |_| None,
    )
    .unwrap();
    let reg = shield_detect::register(Registry::new(), &cfg).unwrap();
    // Warm-up: lazy regexes and automata.
    run(&reg, &["hello world".to_string()], None);

    let mut reqs = worst_case::normal();
    reqs.extend(worst_case::all(a.bytes, a.parts));
    println!(
        "bytes={} parts={} timeout={}ms budget_bytes={}\n",
        a.bytes,
        a.parts,
        a.timeout.as_millis(),
        a.budget_bytes
    );
    println!("| input | body KiB | unbounded ms (normalize) | scanned MiB | findings | bounded ms (normalize) | scanned MiB | outcome |");
    println!("|---|---|---|---|---|---|---|---|");
    for r in &reqs {
        if a.only.as_deref().is_some_and(|o| !r.name.contains(o)) {
            continue;
        }
        let u = run(&reg, &r.segments, None);
        let b = run(&reg, &r.segments, Some((a.timeout, a.budget_bytes)));
        println!(
            "| {} | {} | {} ({}) | {:.1} | {} | {} ({}) | {:.1} | {} |",
            r.name,
            r.bytes() / 1024,
            ms(u.took),
            ms(u.normalize),
            u.scanned as f64 / 1048576.0,
            u.findings,
            ms(b.took),
            ms(b.normalize),
            b.scanned as f64 / 1048576.0,
            b.exhausted
                .map_or("complete".to_string(), |e| e.to_string()),
        );
    }
}
