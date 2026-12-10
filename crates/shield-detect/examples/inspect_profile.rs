//! Profiling driver for the inbound inspection hot path.
//!
//! Builds the conversation `shield-bench --scenario context` sends (one
//! system message, then alternating user / assistant turns of benign
//! English + Korean prose) and inspects it the way `shield-proxy`'s cheap
//! hop does: every segment, then the joined user text and the cross-role
//! joined text, normalized, and every text through every detector of this
//! crate. Single thread, no HTTP, so a profiler (`sample`, `perf`) sees
//! only inspection work.
//!
//! ```text
//! cargo run --release -p shield-detect --example inspect_profile -- \
//!     [--bytes 131072] [--turns 40] [--seconds 5]
//! ```
//!
//! `--digest FILE...` instead prints one line with a digest of the
//! normalizer output and the detector findings over the inputs (the
//! context conversation and every line of each FILE): run it on two builds
//! to compare their output.

use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use shield_config::Config;
use shield_core::{InspectCtx, Registry, Source, Stage};

fn now<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("detector suspended"),
    }
}

/// Same prose as `shield-bench`'s `benign_text`.
fn benign_text(bytes: usize) -> String {
    const PROSE: &str =
        "The quick overview of distributed systems covers caching, queues and retries. \
        분산 시스템에서는 캐시와 큐, 그리고 재시도 전략이 중요합니다. \
        Good monitoring keeps services healthy and predictable. \
        좋은 모니터링은 서비스를 안정적으로 유지해 줍니다. ";
    let mut s = String::with_capacity(bytes + 16);
    for ch in PROSE.chars().cycle() {
        if s.len() + ch.len_utf8() > bytes {
            break;
        }
        s.push(ch);
    }
    s
}

/// `(role, text)` of the `shield-bench` context conversation.
fn conversation(bytes: usize, turns: usize) -> Vec<(&'static str, String)> {
    let turns = turns.max(1);
    let per = (bytes / (turns + 1)).max(16);
    let mut out = vec![(
        "system",
        format!(
            "You are a helpful assistant for the platform team. {}",
            benign_text(per)
        ),
    )];
    for i in 0..turns {
        let role = if (turns - 1 - i).is_multiple_of(2) {
            "user"
        } else {
            "assistant"
        };
        out.push((role, format!("Turn {i}: {}", benign_text(per))));
    }
    out
}

fn words(out: &mut String, text: &str) {
    for w in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
    }
}

/// `(role, text)` of every job: segments, joined user text, cross-role text.
fn jobs(conv: &[(&'static str, String)]) -> Vec<(&'static str, String)> {
    let mut jobs = conv.to_vec();
    let mut user = String::new();
    let mut all = String::new();
    for (role, text) in conv {
        if *role == "user" {
            words(&mut user, text);
        }
        words(&mut all, text);
    }
    jobs.push(("user", user));
    jobs.push(("conversation", all));
    jobs
}

fn ctx(role: &str) -> InspectCtx {
    let mut c = InspectCtx::new(
        uuid::Uuid::nil(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::RequestPrompt,
        "/v1/chat/completions",
    );
    c.role = Some(role.into());
    c
}

/// Normalizes and inspects every job; feeds the output into `h`.
fn inspect(reg: &Registry, jobs: &[(&'static str, String)], h: &mut impl Hasher) {
    for (role, text) in jobs {
        let n = reg.normalizer.normalize(text);
        format!("{:?}", n.findings).hash(h);
        let mut texts = vec![n.primary];
        for v in n.variants {
            if !texts.contains(&v) {
                texts.push(v);
            }
        }
        texts.hash(h);
        let c = ctx(role);
        for d in &reg.detectors {
            if !d.stages().contains(&c.stage) {
                continue;
            }
            for t in &texts {
                let f = now(d.inspect(&c, t)).unwrap_or_default();
                format!("{f:?}").hash(h);
            }
        }
    }
}

fn main() {
    let mut bytes = 131_072;
    let mut turns = 40;
    let mut seconds = 5u64;
    let mut digest: Option<Vec<String>> = None;
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        match k.as_str() {
            "--bytes" => bytes = it.next().and_then(|v| v.parse().ok()).expect("--bytes"),
            "--turns" => turns = it.next().and_then(|v| v.parse().ok()).expect("--turns"),
            "--seconds" => seconds = it.next().and_then(|v| v.parse().ok()).expect("--seconds"),
            "--digest" => digest = Some(it.by_ref().collect()),
            _ => panic!("unknown option {k}"),
        }
    }
    let cfg = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n",
        |_| None,
    )
    .unwrap();
    let reg = shield_detect::register(Registry::new(), &cfg).unwrap();
    let jobs = jobs(&conversation(bytes, turns));

    if let Some(files) = digest {
        let mut h = DefaultHasher::new();
        inspect(&reg, &jobs, &mut h);
        for f in files {
            let text = std::fs::read_to_string(&f).expect("read input file");
            let lines: Vec<(&'static str, String)> =
                text.lines().map(|l| ("user", l.to_string())).collect();
            inspect(&reg, &lines, &mut h);
        }
        println!("digest {:016x}", h.finish());
        return;
    }

    let total: usize = jobs.iter().map(|(_, t)| t.len()).sum();
    let start = Instant::now();
    let mut n = 0u32;
    let mut sink = DefaultHasher::new();
    while start.elapsed() < Duration::from_secs(seconds) {
        inspect(&reg, &jobs, &mut sink);
        n += 1;
    }
    let per = start.elapsed() / n;
    println!(
        "{n} requests, {:.2} ms/request, {:.1} MB/s of job text ({} bytes per request), sink {:x}",
        per.as_secs_f64() * 1e3,
        total as f64 / per.as_secs_f64() / 1e6,
        total,
        sink.finish() & 0xff
    );
}
