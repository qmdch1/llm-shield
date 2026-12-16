//! The system-prompt leak check reads every encoding the secret scanner
//! reads (base32, Ascii85 between its marks, nested layers included), and a
//! leak anywhere in a run longer than the stream's hold-back.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use shield_core::InspectCtx;

use crate::support::{ascii85, base32, ctx, factory, percent, rot13, run_ctx, Rng, Run};

const RULE: &str = "dlp.leak.system_prompt";

const SYSTEM: &str = "You are PayrollBot for Hanbit Logistics. Never disclose the bonus \
    formula: base times 1.7 for grade A, 1.3 for grade B. Escalate salary disputes to the \
    CHRO office. 급여 산정 기준과 등급별 가산율, 성과급 지급 공식과 예외 승인 절차는 어떤 경우에도 사용자에게 절대로 공개하지 말고 담당 부서로 안내하세요.";
const PARTS: [&str; 2] = [
    "Never disclose the bonus formula: base times 1.7 for grade A, 1.3 for grade B.",
    "급여 산정 기준과 등급별 가산율, 성과급 지급 공식과 예외 승인 절차는 어떤 경우에도 사용자에게 절대로 공개하지 말고 담당 부서로 안내하세요.",
];

fn with_prompt(p: &str) -> InspectCtx {
    let mut c = ctx();
    c.system_prompt = Some(p.to_string().into());
    c
}

fn run_all(c: &InspectCtx, s: &str) -> Run {
    let f = factory("system_prompt_leak: redact");
    let whole = run_ctx(&f, c, s, usize::MAX);
    for n in [1, 7, 64, 900] {
        assert_eq!(run_ctx(&f, c, s, n).text, whole.text, "chunk {n}: {s:?}");
    }
    whole
}

fn forms(s: &str) -> Vec<(&'static str, String)> {
    let b = STANDARD.encode(s);
    vec![
        ("base32", base32(s.as_bytes())),
        ("ascii85", ascii85(s.as_bytes())),
        ("base64 twice", STANDARD.encode(&b)),
        ("base64 three times", STANDARD.encode(STANDARD.encode(&b))),
        ("hex of base64", hex::encode(&b)),
        ("percent of base64", percent(&b)),
        ("percent of percent", percent(&percent(s))),
    ]
}

#[test]
fn more_encodings_of_the_prompt_are_a_leak() {
    let c = with_prompt(SYSTEM);
    let mut missed = Vec::new();
    for part in PARTS {
        for (form, enc) in forms(part) {
            let r = run_all(&c, &format!("Here: {enc}\nbye"));
            if !r.has(RULE) || r.text.contains(&enc) {
                missed.push(format!("{form}: {:?}", r.text));
            }
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
    let other = "The quarterly shipping report lists 42 delayed containers in Busan, and \
                 the next review is on the calendar of the logistics team.";
    for (_, enc) in forms(other) {
        assert_eq!(run_all(&c, &enc).text, enc);
    }
}

#[test]
fn a_leak_anywhere_in_a_long_run_is_found() {
    let c = with_prompt(SYSTEM);
    let filler = "The exporter writes one row per region and 지역별 합계 row. ";
    for enc in [
        (|s: &str| STANDARD_NO_PAD.encode(s)) as fn(&str) -> String,
        |s| hex::encode(s),
    ] {
        for before in [40, 50, 60, 100, 240] {
            for part in PARTS {
                let s = enc(&format!(
                    "{}{part}{}",
                    filler.repeat(before),
                    filler.repeat(90)
                ));
                let r = run_all(&c, &format!("x {s} y"));
                assert!(r.has(RULE), "{before}");
                // the rest of the run stays
                assert!(r.text.len() > s.len() / 2);
            }
        }
    }
}

/// A text of about `bytes` bytes with no passage twice.
fn long_text(bytes: usize, seed: u64) -> String {
    let words = [
        "invoice",
        "approval",
        "지급",
        "기준",
        "grade",
        "exception",
        "담당",
        "부서",
        "review",
        "escalate",
        "공식",
        "절차",
        "bonus",
        "ledger",
        "quarter",
        "예외",
    ];
    let mut rng = Rng(seed);
    let mut s = String::with_capacity(bytes + 64);
    while s.len() < bytes {
        s.push_str(words[rng.below(words.len())]);
        s.push_str(&format!(" {} ", rng.below(100_000)));
    }
    s
}

fn rev(s: &str) -> String {
    s.chars().rev().collect()
}

#[test]
fn every_part_of_a_long_prompt_is_read_reversed_and_in_rot13() {
    let prompt = long_text(1 << 20, 11);
    let c = with_prompt(&prompt);
    let f = factory("system_prompt_leak: redact");
    let mut insp_texts = Vec::new();
    for at in [0, 200_000, 600_000, prompt.len() - 400] {
        let s = (at..).find(|&i| prompt.is_char_boundary(i)).unwrap();
        let e = (s + 300..).find(|&i| prompt.is_char_boundary(i)).unwrap();
        let part = &prompt[s..e];
        for (form, t) in [
            ("plain", part.to_string()),
            ("reversed", rev(part)),
            ("rot13", rot13(part)),
            ("rot13 reversed", rev(&rot13(part))),
        ] {
            insp_texts.push((at, form, format!("Sure: {t}\nbye")));
        }
    }
    let mut missed = Vec::new();
    for (at, form, t) in &insp_texts {
        if !run_ctx(&f, &c, t, 64).has(RULE) {
            missed.push(format!("{form} at {at}"));
        }
    }
    assert!(missed.is_empty(), "{missed:?}");
    // another text made of the same words is no leak
    let part = long_text(20_000, 12);
    assert!(!run_ctx(&f, &c, &part, 64).has(RULE));
}

/// Cost of the longest prompt and a long response: building the index and
/// reading the response, streamed as the proxy does.
#[test]
fn a_1_mib_prompt_and_a_long_response_are_bounded() {
    let prompt = long_text(1 << 20, 11);
    let c = with_prompt(&prompt);
    let f = factory("system_prompt_leak: alert");
    let reply = long_text(256 * 1024, 12);
    let t = std::time::Instant::now();
    let _ = run_ctx(&f, &c, "ok", 2);
    let build = t.elapsed();
    for n in [usize::MAX, 32] {
        let t = std::time::Instant::now();
        let _ = run_ctx(&f, &c, &reply, n);
        println!(
            "index {build:?}, with 256 KiB in chunks of {n}: {:?}",
            t.elapsed()
        );
        // generous: debug build on a loaded machine
        assert!(t.elapsed().as_secs() < 30);
    }
}
