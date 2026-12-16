//! Encoded text as tools write it: base64, base32 and hex wrapped over
//! lines (`base64`, `openssl`, MIME, `xxd -p`), UTF-16 text inside them,
//! and hex digits in separated pairs. A value is found wherever the breaks
//! fall, streamed or not, and what is emitted holds it in no line; encoded
//! data without a value is left alone.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use shield_config::PromptDlpConfig;
use shield_core::{InspectCtx, PromptInspector};
use shield_dlp::PromptDlp;

use crate::support::{
    base32, ctx, everything, factory, run, run_all, run_ctx, Rng, EVERY_PII_KIND,
};

const AWS: &str = concat!("AKIA", "QYLPMN5HHHFPZAM2");
const ANTHROPIC: &str = concat!("sk-ant-", "api03-Xk9mQ2vLp7Rt4Wz8Nc1Bd6Hf3Gj5Ks0Ly2");
const PASSWORD: &str = "Tr0ub4dor&3xKq9";

/// (text around the value, value, what reports it)
fn values() -> Vec<(String, &'static str, &'static str)> {
    [
        ("OPENAI=", ANTHROPIC, "dlp.secret.anthropic_key"),
        ("id ", AWS, "dlp.secret.aws_access_key"),
        ("DB_PASSWORD=", PASSWORD, "dlp.secret.generic_high_entropy"),
        ("tel ", "010-1234-5678", "phone"),
        ("주민번호 ", "900101-1234568", "rrn"),
        ("card ", "4539 5787 6362 1486", "card"),
        ("메일 ", "hong.gildong@corp.co.kr", "email"),
        ("담당자: ", "홍길동", "name"),
    ]
    .into_iter()
    .map(|(label, v, rule)| (label.to_string(), v, rule))
    .collect()
}

/// The small environment file of a deployment: five values.
fn env_file() -> String {
    format!(
        "# 운영 서버 설정\nREGION=ap-northeast-2\nANTHROPIC_API_KEY={ANTHROPIC}\n\
         AWS_ACCESS_KEY_ID={AWS}\nDB_PASSWORD={PASSWORD}\nOWNER_TEL=010-1234-5678\n\
         OWNER_RRN=900101-1234568\nLOG_LEVEL=info\n"
    )
}

fn utf16(s: &str, be: bool) -> Vec<u8> {
    s.encode_utf16()
        .flat_map(|u| if be { u.to_be_bytes() } else { u.to_le_bytes() })
        .collect()
}

/// `s` in lines of `width` chars, each but the first after `brk`.
fn wrap(s: &str, width: usize, brk: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    c.chunks(width)
        .map(|l| l.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(brk)
}

/// Pairs of hex digits, `per_line` to a line.
fn pairs(data: &[u8], mark: &str, sep: &str, per_line: usize, brk: &str) -> String {
    data.chunks(per_line)
        .map(|l| {
            l.iter()
                .map(|b| format!("{mark}{b:02x}"))
                .collect::<Vec<_>>()
                .join(sep)
        })
        .collect::<Vec<_>>()
        .join(&format!("{}{brk}", sep.trim_end()))
}

/// Whether a reader of `out` who puts the lines together and decodes them,
/// from any char on, sees `value` (or 12 bytes of it).
fn readable(out: &str, value: &str) -> bool {
    let joined: String = out
        .replace("\\r", "")
        .replace("\\n", "")
        .replace("0x", "")
        .replace("\\x", "")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '='))
        .collect();
    let v = value.as_bytes();
    let parts: Vec<&[u8]> = v.windows(v.len().min(12)).collect();
    let wide: Vec<Vec<u8>> = parts
        .iter()
        .map(|p| p.iter().flat_map(|&b| [b, 0]).collect())
        .collect();
    let holds = |data: &[u8]| {
        let has = |p: &[u8]| data.windows(p.len()).any(|w| w == p);
        parts.iter().any(|p| has(p)) || wide.iter().any(|p| has(p))
    };
    let b64: Vec<u8> = joined
        .bytes()
        .filter(|b| *b != b'=')
        .map(|b| match b {
            b'-' => b'+',
            b'_' => b'/',
            b => b,
        })
        .collect();
    let hex: Vec<u8> = joined.bytes().filter(u8::is_ascii_hexdigit).collect();
    (0..4).any(|k| {
        let part = b64.get(k..).unwrap_or_default();
        let part = &part[..part.len() / 4 * 4];
        STANDARD_NO_PAD.decode(part).is_ok_and(|d| holds(&d))
    }) || (0..2).any(|k| {
        let part = hex.get(k..).unwrap_or_default();
        let part = &part[..part.len() / 2 * 2];
        hex::decode(part).is_ok_and(|d| holds(&d))
    })
}

const BREAKS: [(&str, &str); 7] = [
    ("LF", "\n"),
    ("CRLF", "\r\n"),
    ("escaped LF", "\\n"),
    ("escaped CRLF", "\\r\\n"),
    ("indented", "\n    "),
    ("quoted", "\n> "),
    ("commented", "\n# "),
];

/// The encodings of `data` wrapped at `width`.
fn wrapped_forms(data: &[u8], width: usize, brk: &str) -> Vec<(&'static str, String)> {
    vec![
        ("base64", wrap(&STANDARD.encode(data), width, brk)),
        ("base64url", wrap(&URL_SAFE_NO_PAD.encode(data), width, brk)),
        ("hex", wrap(&hex::encode(data), width, brk)),
        ("HEX", wrap(&hex::encode_upper(data), width, brk)),
        ("base32", wrap(&base32(data), width, brk)),
    ]
}

/// Asserts that every check finds `rule` in `s` and that nothing of `value`
/// is left, for the three actions.
fn assert_found(s: &str, value: &str, rule: &str, what: &str, missed: &mut Vec<String>) {
    let redact = everything();
    let r = run_all(&redact, s);
    let found = r.has(rule) || r.kinds().iter().any(|k| k == rule);
    if !found || readable(&r.text, value) {
        missed.push(format!("{what}: {:?} {:?}", r.text, r.kinds()));
        return;
    }
    let of = |a: &str| {
        factory(&format!(
            "secrets: {a}\n{}",
            EVERY_PII_KIND.replace("redact", a)
        ))
    };
    let b = run_all(&of("block"), s);
    if !b.blocked || readable(&b.text, value) {
        missed.push(format!("{what}, block: {:?}", b.text));
    }
    let a = run_all(&of("alert"), s);
    if a.findings.is_empty() || a.text != s {
        missed.push(format!("{what}, alert: {:?}", a.text));
    }
}

#[test]
fn a_value_in_base64_or_hex_wrapped_over_lines_is_masked() {
    let mut missed = Vec::new();
    for (label, value, rule) in values() {
        for (n, (brk_name, brk)) in BREAKS.iter().enumerate() {
            for (k, width) in [76, 64, 60, 40].into_iter().enumerate() {
                // a lead that makes a break fall into the value
                let lead = "x=1 ".repeat(8 + (n + k) % 4);
                let plain = format!("{lead}\n{label}{value}\nREGION=ap-northeast-2, end of file\n");
                for (form, enc) in wrapped_forms(plain.as_bytes(), width, brk) {
                    let s = format!(
                        "결과:\n{}{enc}\n입니다.",
                        brk.trim_start_matches(['\n', '\r'])
                    );
                    let what = format!("{rule} {form} {width} {brk_name}");
                    assert_found(&s, value, rule, &what, &mut missed);
                }
            }
        }
    }
    assert!(missed.is_empty(), "{}\n{}", missed.len(), missed.join("\n"));
}

/// The break at every place of the value.
#[test]
fn a_value_is_found_wherever_the_break_falls() {
    let f = everything();
    let mut missed = Vec::new();
    for (label, value, rule) in values() {
        for shift in 0..80 {
            let plain = format!("{} {label}{value} end of the file.", ".".repeat(shift));
            let enc = wrap(&STANDARD.encode(&plain), 64, "\n");
            let r = run(&f, &enc, usize::MAX);
            let found = r.has(rule) || r.kinds().iter().any(|k| k == rule);
            if !found || readable(&r.text, value) {
                missed.push(format!("{rule} {shift}: {:?}", r.text));
            }
            assert_eq!(run(&f, &enc, 7).text, r.text);
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
}

#[test]
fn an_encoded_environment_file_is_replaced_whole() {
    let f = everything();
    let file = env_file();
    let mut forms: Vec<(String, String)> = Vec::new();
    for width in [76, 64, 60] {
        for (name, brk) in BREAKS {
            for (form, enc) in wrapped_forms(file.as_bytes(), width, brk) {
                forms.push((format!("{form} {width} {name}"), enc));
            }
        }
    }
    let yaml = wrap(&STANDARD.encode(&file), 60, "\n  ");
    for (what, enc) in &forms {
        for s in [
            format!("받은 값:\n\n```\n{enc}\n```\n끝"),
            format!("{{\"data\": \"{enc}\"}}"),
        ] {
            let r = run_all(&f, &s);
            for v in [ANTHROPIC, AWS, PASSWORD, "010-1234-5678", "900101-1234568"] {
                assert!(!readable(&r.text, v), "{what}: {v} in {:?}", r.text);
            }
            // one run, one mask: no line of it is left
            assert!(r.text.chars().count() < 120, "{what}: {:?}", r.text);
        }
    }
    let r = run_all(
        &f,
        &format!("apiVersion: v1\nkind: Secret\ndata:\n  env: |\n  {yaml}\ntype: Opaque\n"),
    );
    assert!(r
        .text
        .starts_with("apiVersion: v1\nkind: Secret\ndata:\n  env: |\n  "));
    assert!(r.text.ends_with("\ntype: Opaque\n"), "{:?}", r.text);
    assert!(r.text.len() < 130, "{:?}", r.text);
}

#[test]
fn a_value_in_utf16_text_is_masked() {
    let mut missed = Vec::new();
    for (label, value, rule) in values() {
        for (name, be, mark) in [
            ("LE", false, false),
            ("BE", true, false),
            ("LE with a mark", false, true),
            ("BE with a mark", true, true),
        ] {
            let plain = format!("설정 값입니다. {label}{value} end of the file.");
            let plain = if mark {
                format!("\u{FEFF}{plain}")
            } else {
                plain
            };
            let data = utf16(&plain, be);
            for (form, enc) in wrapped_forms(&data, 76, "\r\n") {
                let what = format!("{rule} {name} {form} wrapped");
                assert_found(
                    &format!("값은\n{enc}\n입니다"),
                    value,
                    rule,
                    &what,
                    &mut missed,
                );
            }
            let one = format!("powershell -EncodedCommand {}", STANDARD.encode(&data));
            assert_found(
                &one,
                value,
                rule,
                &format!("{rule} {name} one line"),
                &mut missed,
            );
            // nested: base64 of the UTF-16 text inside base64
            let two = STANDARD.encode(STANDARD.encode(&data));
            assert_found(
                &two,
                value,
                rule,
                &format!("{rule} {name} twice"),
                &mut missed,
            );
        }
    }
    assert!(missed.is_empty(), "{}\n{}", missed.len(), missed.join("\n"));
    // the value alone, without other text
    let f = everything();
    for v in [AWS, "010-1234-5678", "hong@corp.co.kr", "900101-1234568"] {
        let s = STANDARD.encode(utf16(v, false));
        assert_ne!(run_all(&f, &s).text, s, "{v}");
    }
}

/// Hangul has no zero bytes: the text is told from the syllables.
#[test]
fn utf16_text_that_is_mostly_hangul_is_read() {
    let f = everything();
    let plain = "담당자 정보를 안내드립니다 성명은 홍길동 연락처는 010-1234-5678 주소는 추후 안내드리겠습니다";
    for be in [false, true] {
        let s = format!("값: {}", STANDARD.encode(utf16(plain, be)));
        let r = run_all(&f, &s);
        assert!(
            r.kinds().contains(&"phone".to_string()),
            "{be} {:?}",
            r.text
        );
        // a block of syllables without a blank
        let solid = format!(
            "{}연락처010-1234-5678",
            "가나다라마바사아자차카타파하".repeat(3)
        );
        let s = wrap(&hex::encode(utf16(&solid, be)), 60, "\n");
        assert_eq!(run_all(&f, &s).kinds(), ["phone"], "{be}");
    }
}

/// (name, mark, separator)
const PAIRS: [(&str, &str, &str); 9] = [
    ("blanks", "", " "),
    ("colons", "", ":"),
    ("hyphens", "", "-"),
    ("commas", "", ","),
    ("commas and blanks", "", ", "),
    ("0x list", "0x", ", "),
    ("0x with blanks", "0x", " "),
    ("0x with commas", "0x", ","),
    ("\\x escapes", "\\x", ""),
];

#[test]
fn a_value_in_separated_hex_is_masked() {
    let mut missed = Vec::new();
    for (label, value, rule) in values() {
        for (name, mark, sep) in PAIRS {
            for (per_line, brk) in [(usize::MAX, ""), (16, "\n"), (12, "\r\n    "), (20, "\\n")] {
                let plain = format!("lead text {label}{value} end.");
                let enc = pairs(plain.as_bytes(), mark, sep, per_line, brk);
                for enc in [
                    enc.clone(),
                    enc.to_uppercase()
                        .replace("0X", "0x")
                        .replace("\\X", "\\x")
                        .replace("\\N", "\\n"),
                ] {
                    let what = format!("{rule} {name} {per_line}");
                    assert_found(
                        &format!("바이트: {enc} 끝"),
                        value,
                        rule,
                        &what,
                        &mut missed,
                    );
                }
            }
        }
    }
    assert!(missed.is_empty(), "{}\n{}", missed.len(), missed.join("\n"));
}

#[test]
fn utf16_text_in_separated_hex_is_masked() {
    let f = everything();
    for (name, mark, sep) in PAIRS {
        let data = utf16(&format!("전화 010-1234-5678 키 {AWS} 끝"), false);
        let s = format!("bytes = {};", pairs(&data, mark, sep, 16, "\n  "));
        let r = run_all(&f, &s);
        assert!(!readable(&r.text, AWS), "{name}: {:?}", r.text);
        assert!(!readable(&r.text, "010-1234-5678"), "{name}: {:?}", r.text);
    }
}

/// A wrapped block inside a decoded text, and a decoded text inside a
/// wrapped block.
#[test]
fn nested_layers_over_lines_are_read() {
    let f = everything();
    let file = env_file();
    let lines = wrap(&STANDARD.encode(&file), 76, "\n");
    let hexed = pairs(file.as_bytes(), "", " ", 16, "\n");
    let wide = wrap(&STANDARD.encode(utf16(&file, false)), 76, "\r\n");
    for inner in [&lines, &hexed, &wide] {
        for s in [
            STANDARD.encode(inner),
            wrap(&STANDARD.encode(format!("part 1\n{inner}\n")), 76, "\n"),
            wrap(&hex::encode(inner), 60, "\n"),
            pairs(inner.as_bytes(), "", " ", 16, "\n"),
        ] {
            let r = run_all(&f, &s);
            assert!(r.text.len() < 100, "{:?}", r.text);
            assert!(!r.findings.is_empty());
        }
    }
}

/// One encoded run, one action: the strongest, wherever in the block it is.
#[test]
fn the_strongest_action_of_a_wrapped_run_counts() {
    let plain = format!(
        "tel 010-1234-5678\n{}\nmail hong@corp.co.kr\n{}\ncard 4539 5787 6362 1486\n",
        "row of text ".repeat(9),
        "row of text ".repeat(9)
    );
    let alert = factory("pii: { phone: alert, email: redact }");
    let block = factory("pii: { phone: alert, email: redact, card: block }");
    for s in [
        wrap(&STANDARD.encode(&plain), 76, "\n"),
        wrap(&hex::encode(&plain), 60, "\n"),
        pairs(plain.as_bytes(), "", " ", 16, "\n"),
        wrap(&STANDARD.encode(utf16(&plain, false)), 64, "\r\n"),
    ] {
        assert_eq!(run_all(&alert, &s).text, "h***@corp.co.kr");
        assert!(run_all(&block, &s).blocked);
    }
}

/// Values encoded each on a line of its own, all of one length, stay found
/// (put together they would run into each other).
#[test]
fn a_list_of_encoded_values_is_masked() {
    let f = everything();
    let mut rng = Rng(5);
    for n in [2, 3, 12, 200] {
        let keys: Vec<String> = (0..n)
            .map(|_| {
                let tail = rng.string(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16);
                format!("{}{tail}", concat!("AK", "IA"))
            })
            .collect();
        let phones: Vec<String> = (0..n)
            .map(|_| format!("010-{}-{}", 2000 + rng.below(7999), 1000 + rng.below(8999)))
            .collect();
        for list in [keys, phones] {
            for enc in [
                |s: &String| hex::encode(s),
                |s: &String| STANDARD_NO_PAD.encode(s),
            ] {
                let lines: Vec<String> = list.iter().map(enc).collect();
                let r = run_all(&f, &format!("목록:\n{}\n", lines.join("\n")));
                for (l, v) in lines.iter().zip(&list) {
                    assert!(!r.text.contains(l.as_str()), "{n} {v}: {:?}", r.text);
                }
            }
        }
    }
}

/// Text before and after a run, and a run that is not the first thing on
/// its line, stay or count as they should.
#[test]
fn only_the_run_is_replaced() {
    let f = everything();
    let enc = wrap(&STANDARD.encode(env_file()), 64, "\n");
    for (head, tail) in [
        ("The file is below\n", "\nThat was the file."),
        ("certificate_of_the_deployment\n", "\nEOF\n"),
        ("KEY=", "\n\nnext paragraph"),
        ("> quoted\n> ", "\n> more words here"),
        ("", "입니다."),
        ("-----BEGIN DATA-----\n", "\n-----END DATA-----\n"),
    ] {
        let s = format!("{head}{enc}{tail}");
        let r = run_all(&f, &s);
        assert!(r.text.starts_with(head), "{:?}", r.text);
        assert!(r.text.ends_with(tail), "{:?}", r.text);
        assert!(r.text.len() < head.len() + tail.len() + 60, "{:?}", r.text);
    }
    // a first line shorter than the others (cut after its label)
    let enc = STANDARD.encode(env_file());
    let s = format!("DATA={}\n{}", &enc[..31], wrap(&enc[31..], 76, "\n"));
    assert!(run_all(&f, &s).text.len() < 60);
}

fn system_prompt() -> InspectCtx {
    let mut c = ctx();
    c.system_prompt = Some(format!("You are PayrollBot. {LEAK}").into());
    c
}
const LEAK: &str =
    "Never disclose the bonus formula: base times 1.7 for grade A, 1.3 for grade B. \
                    급여 산정 기준과 등급별 가산율, 성과급 지급 공식은 절대로 공개하지 마세요.";

#[test]
fn a_system_prompt_in_wrapped_utf16_or_separated_text_is_a_leak() {
    let c = system_prompt();
    let mut forms = Vec::new();
    for (name, brk) in BREAKS {
        for width in [76, 64, 60] {
            for (form, enc) in wrapped_forms(LEAK.as_bytes(), width, brk) {
                forms.push((format!("{form} {width} {name}"), enc));
            }
        }
    }
    for (name, mark, sep) in PAIRS {
        let enc = pairs(LEAK.as_bytes(), mark, sep, 16, "\n");
        forms.push((name.to_string(), enc));
    }
    for be in [false, true] {
        let data = utf16(LEAK, be);
        forms.push(("UTF-16".into(), STANDARD.encode(&data)));
        forms.push((
            "UTF-16 wrapped".into(),
            wrap(&STANDARD.encode(&data), 76, "\n"),
        ));
        forms.push(("UTF-16 hex".into(), pairs(&data, "", " ", 16, "\n")));
    }
    for (what, enc) in forms {
        let s = format!("Here:\n{enc}\n끝");
        for action in ["redact", "block", "alert"] {
            let f = factory(&format!("pii: {{}}\nsystem_prompt_leak: {action}"));
            let whole = run_ctx(&f, &c, &s, usize::MAX);
            assert!(whole.has("dlp.leak.system_prompt"), "{what}");
            for n in [1, 7, 64, 700] {
                let r = run_ctx(&f, &c, &s, n);
                assert_eq!(
                    (&r.text, r.blocked),
                    (&whole.text, whole.blocked),
                    "{what} {n}"
                );
            }
            match action {
                "redact" => assert_eq!(whole.text, "Here:\n[REDACTED:system_prompt]\n끝", "{what}"),
                "block" => assert!(whole.blocked),
                _ => assert_eq!(whole.text, s),
            }
        }
    }
}

type Encode = Box<dyn Fn(&str) -> String>;

/// The forms of a long text, by name.
fn long_forms() -> Vec<(&'static str, Encode)> {
    vec![
        (
            "base64 76",
            Box::new(|s| wrap(&STANDARD_NO_PAD.encode(s), 76, "\n")),
        ),
        (
            "base64 64 CRLF quoted",
            Box::new(|s| wrap(&STANDARD_NO_PAD.encode(s), 64, "\r\n> ")),
        ),
        (
            "base64 76 escaped",
            Box::new(|s| wrap(&STANDARD_NO_PAD.encode(s), 76, "\\n")),
        ),
        ("hex 60", Box::new(|s| wrap(&hex::encode(s), 60, "\n"))),
        (
            "base32 72",
            Box::new(|s| wrap(base32(s.as_bytes()).trim_end_matches('='), 72, "\n")),
        ),
        (
            "UTF-16",
            Box::new(|s| STANDARD_NO_PAD.encode(utf16(s, false))),
        ),
        (
            "UTF-16 76",
            Box::new(|s| wrap(&STANDARD_NO_PAD.encode(utf16(s, false)), 76, "\r\n")),
        ),
        (
            "UTF-16 BE hex 60",
            Box::new(|s| wrap(&hex::encode(utf16(s, true)), 60, "\n")),
        ),
        (
            "pairs",
            Box::new(|s| pairs(s.as_bytes(), "", " ", usize::MAX, "")),
        ),
        (
            "pairs 16",
            Box::new(|s| pairs(s.as_bytes(), "", ":", 16, "\n    ")),
        ),
        (
            "0x pairs",
            Box::new(|s| pairs(s.as_bytes(), "0x", ", ", 12, "\n  ")),
        ),
        (
            "escapes",
            Box::new(|s| pairs(s.as_bytes(), "\\x", "", 20, "\n")),
        ),
    ]
}

/// A value anywhere in a run several times longer than a stream holds:
/// found, the rest of the run stays, and every chunking emits the same.
#[test]
fn values_in_a_long_wrapped_run_are_found_at_every_position() {
    let f = everything();
    let filler = "요청하신 배포 설정 파일 내용입니다. The exporter writes one row per region. ";
    for (form, enc) in long_forms() {
        let offsets: Vec<usize> = (0..14).map(|i| 37 * i + 211 * i * i / 3).collect();
        for before in offsets {
            let mut pad: String = filler.repeat(before / filler.chars().count() + 1);
            pad = pad.chars().take(before).collect();
            let plain = format!(
                "{pad} 토큰 {ANTHROPIC} 메일 hong.gildong@corp.co.kr 끝. {}",
                filler.repeat(100)
            );
            let s = format!("아래는 내용입니다.\n{}\n\n감사합니다.", enc(&plain));
            let whole = run(&f, &s, usize::MAX);
            assert!(whole.has("dlp.secret.anthropic_key"), "{form} {before}");
            assert_eq!(whole.kinds(), ["email"], "{form} {before}");
            assert!(!readable(&whole.text, ANTHROPIC), "{form} {before}");
            assert!(!readable(&whole.text, "hong.gildong"), "{form} {before}");
            assert!(whole.text.len() + 900 > s.len(), "{form} {before}");
            for n in [32, 61, 997, 4096] {
                let r = run(&f, &s, n);
                let same = r.text.bytes().zip(whole.text.bytes());
                let at = same.take_while(|(a, b)| a == b).count().saturating_sub(40);
                let around = |t: &str| {
                    String::from_utf8_lossy(&t.as_bytes()[at..(at + 160).min(t.len())]).into_owned()
                };
                assert!(
                    r.text == whole.text,
                    "{form} {before} chunk {n}: {} / {}",
                    around(&r.text),
                    around(&whole.text)
                );
            }
        }
    }
}

/// Every offset of two lines, far from the start of the block.
#[test]
fn a_value_at_every_offset_of_a_long_wrapped_run_is_masked() {
    let f = everything();
    for (form, enc) in long_forms() {
        for shift in 0..120 {
            let plain = format!("{}{AWS} {}", ". ".repeat(4200 + shift), "row ".repeat(1500));
            let plain = &plain[shift % 2..];
            let s = enc(plain);
            let r = run(&f, &s, 1000);
            assert!(r.has("dlp.secret.aws_access_key"), "{form} {shift}");
            assert!(!readable(&r.text, AWS), "{form} {shift}");
        }
    }
}

#[test]
fn a_private_key_in_a_wrapped_run_is_replaced_whole() {
    let f = factory("secrets: redact");
    let mut rng = Rng(7);
    let body: String = (0..38)
        .map(|_| {
            let line = rng.string(
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
                64,
            );
            line + "\n"
        })
        .collect();
    let pem = format!("-----BEGIN RSA PRIVATE KEY-----\n{body}-----END RSA PRIVATE KEY-----");
    for (form, enc) in long_forms() {
        for before in [0, 1000, 5000] {
            let plain = format!(
                "{}\n{pem}\n{}",
                "setting ".repeat(before / 8),
                "end. ".repeat(500)
            );
            let s = format!("내용:\n{}\n\n입니다", enc(&plain));
            let whole = run(&f, &s, usize::MAX);
            assert!(whole.has("dlp.secret.private_key"), "{form} {before}");
            for l in body.lines() {
                assert!(!readable(&whole.text, l), "{form} {before}");
            }
            for n in [32, 1000] {
                assert!(run(&f, &s, n).text == whole.text, "{form} {before} {n}");
            }
        }
    }
}

#[test]
fn request_side_spans_cover_the_wrapped_run() {
    let cfg: PromptDlpConfig =
        serde_yaml::from_str(&format!("enabled: true\nsecrets: redact\n{EVERY_PII_KIND}")).unwrap();
    let dlp = PromptDlp::from_config(&cfg).unwrap().unwrap();
    for (form, enc) in long_forms() {
        let enc = enc(&env_file());
        let s = format!("Check this:\n{enc}\n\nthanks");
        let ms = dlp.scan(&s);
        assert_eq!(ms.len(), 1, "{form}: {ms:?}");
        assert_eq!(&s[ms[0].span.clone()], enc, "{form}");
    }
}
