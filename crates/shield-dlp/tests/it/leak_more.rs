//! The system-prompt leak check reads every encoding the secret scanner
//! reads (base32, Ascii85 between its marks, nested layers included), and a
//! leak anywhere in a run longer than the stream's hold-back.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use shield_core::InspectCtx;

use crate::support::{ascii85, base32, ctx, factory, percent, run_ctx, Run};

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
