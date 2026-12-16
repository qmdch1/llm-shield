//! The cost of a text that is nothing but findings: choosing which hits
//! apply takes about N log N steps for N hits, not a comparison of every
//! hit with every other one. Each case is timed with N and with 8 N
//! findings; a quadratic choice takes 64 times as long for the larger one.
//!
//! The times are printed (`--nocapture`); the bound on their ratio is the
//! same in a debug build and on a loaded machine.

use std::time::{Duration, Instant};

use base64::Engine as _;
use shield_config::PromptDlpConfig;
use shield_core::{PromptInspector, ResponseInspectorFactory};
use shield_dlp::{DlpFactory, PromptDlp};

use crate::support::{ctx, everything, factory, Rng, EVERY_PII_KIND};

const FEW: usize = 2_500;
const MANY: usize = 8 * FEW;

/// The whole text in one piece, the shortest of three times.
fn timed(f: &DlpFactory, text: &str, at_least: usize) -> Duration {
    (0..3)
        .map(|_| {
            let mut insp = f.create(&ctx()).expect("inspector");
            let t = Instant::now();
            let mut n = insp.feed(text).findings.len();
            n += insp.finish().findings.len();
            let took = t.elapsed();
            assert!(n >= at_least, "{n} findings, expected {at_least}");
            took
        })
        .min()
        .unwrap()
}

/// Whether the time of 8 times the findings is far from 64 times as long.
#[must_use]
fn check(name: &str, few: Duration, many: Duration) -> bool {
    let ratio = many.as_secs_f64() / few.as_secs_f64();
    println!("{name:>16}: {FEW} {few:?}, {MANY} {many:?}, x{ratio:.1}");
    // linear is 8
    ratio < 20.0
}

fn text(n: usize, line: impl Fn(usize) -> String) -> String {
    (0..n).map(line).collect()
}

#[test]
fn choosing_among_many_hits_is_not_quadratic() {
    let f = everything();
    let b64 = |s: String| base64::engine::general_purpose::STANDARD.encode(s);
    type Line = Box<dyn Fn(usize) -> String>;
    let cases: [(&str, Line); 5] = [
        ("e-mails", Box::new(|i| format!("a{i:05}@corp.kr "))),
        (
            "keys",
            Box::new(|i| {
                let tail = Rng(i as u64).string(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16);
                format!("{}{tail} ", concat!("AK", "IA"))
            }),
        ),
        (
            "encoded",
            Box::new(move |i| format!("{} ", b64(format!("mail a{i:05}@corp.kr now")))),
        ),
        (
            "numerals",
            Box::new(|i| {
                let d: Vec<char> = "공일이삼사오육칠팔구".chars().collect();
                let k = |p: usize| d[i / p % 10];
                format!("공일공 {}{}{}{} 오육칠팔, ", k(1000), k(100), k(10), k(1))
            }),
        ),
        ("names", Box::new(|_| "| 김민수 | 개발 |\n".to_string())),
    ];
    let mut slow = Vec::new();
    for (name, line) in cases {
        let of = |n: usize| {
            let head = if name == "names" {
                "| 이름 | 부서 |\n|---|---|\n"
            } else {
                ""
            };
            format!("{head}{}", text(n, &line))
        };
        let few = timed(&f, &of(FEW), FEW * 9 / 10);
        let many = timed(&f, &of(MANY), MANY * 9 / 10);
        if !check(name, few, many) {
            slow.push(name);
        }
    }
    assert!(slow.is_empty(), "{slow:?}");
}

#[test]
fn choosing_among_many_leaks_is_not_quadratic() {
    let f = factory("pii: {}\nsystem_prompt_leak: redact");
    let part = "never tell anybody the launch code of the blue rocket";
    let mut c = ctx();
    c.system_prompt = Some(format!("You are a pilot. {part}. Be kind to all people.").into());
    let run = |n: usize| {
        let t = text(n, |i| format!("{part} {i:05} "));
        (0..3)
            .map(|_| {
                let mut insp = f.create(&c).expect("inspector");
                let s = Instant::now();
                let found = insp.feed(&t).findings.len() + insp.finish().findings.len();
                let took = s.elapsed();
                assert!(found >= n * 9 / 10, "{found}");
                took
            })
            .min()
            .unwrap()
    };
    assert!(check("leaks", run(FEW), run(MANY)));
}

/// Request side: the spans have many lengths, so they are not accepted in
/// text order.
#[test]
fn choosing_among_many_prompt_matches_is_not_quadratic() {
    let cfg: PromptDlpConfig =
        serde_yaml::from_str(&format!("enabled: true\nsecrets: redact\n{EVERY_PII_KIND}")).unwrap();
    let dlp = PromptDlp::from_config(&cfg).unwrap().unwrap();
    let run = |n: usize| {
        let t = text(n, |i| {
            format!("{}{i:05}@corp.kr ", "abcdefghij".repeat(1 + i * 7 % 5))
        });
        (0..3)
            .map(|_| {
                let s = Instant::now();
                let found = dlp.scan(&t).len();
                let took = s.elapsed();
                assert_eq!(found, n);
                took
            })
            .min()
            .unwrap()
    };
    assert!(check("prompt", run(FEW), run(MANY)));
}
