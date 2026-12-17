//! Encoded text as tools write it: base64, base32 and hex wrapped over
//! lines (`base64`, `openssl`, MIME, `xxd -p`), UTF-16 text inside them,
//! and hex digits in separated pairs. A value is found wherever the breaks
//! fall, streamed or not, and what is emitted holds it in no line; encoded
//! data without a value is left alone.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use shield_config::PromptDlpConfig;
use shield_core::{InspectCtx, PromptInspector};
use shield_dlp::{DlpFactory, PromptDlp};

use crate::support::{
    ascii85, base32, ctx, everything, factory, percent, rot13, run, run_all, run_ctx, Rng, Run,
    EVERY_PII_KIND,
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

/// UTF-16 texts of both byte orders in one block, with other data between
/// them: each is read in its own.
#[test]
fn utf16_texts_of_both_byte_orders_in_one_block_are_masked() {
    let f = factory("secrets: redact\npii: {}\nsystem_prompt_leak: null");
    let mut rng = Rng(5);
    let mut missed = Vec::new();
    for (be, shift, gap) in (0..48).map(|i| (i % 2 == 0, i % 3, 30 * (i % 8))) {
        let mut data = vec![b' '; shift];
        data.extend(utf16(&format!("설정 파일\nAWS_ID={AWS}\nREGION=a\n"), be));
        data.extend(rng.bytes(gap));
        data.extend(utf16(&format!("운영 서버 {}", "설정 값 ".repeat(40)), !be));
        data.extend(utf16(&format!("\nOPENAI={ANTHROPIC}\n"), !be));
        let s = wrap(&STANDARD.encode(&data), 24, "\r\n");
        let r = run_all(&f, &s);
        if readable(&r.text, AWS) || readable(&r.text, ANTHROPIC) {
            missed.push(format!("{be} {shift} {gap}: {:?}", r.kinds()));
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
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

/// Two encoded blocks with no blank line between them: the second one does
/// not belong to the first, and each is read, by each check alone.
#[test]
fn blocks_next_to_each_other_are_each_masked() {
    let checks = [
        (
            factory("secrets: redact\npii: {}\nsystem_prompt_leak: null"),
            vec![ANTHROPIC, AWS, PASSWORD],
        ),
        (
            factory(&format!(
                "secrets: null\nsystem_prompt_leak: null\n{EVERY_PII_KIND}"
            )),
            vec!["010-1234-5678", "900101-1234568"],
        ),
    ];
    let mut missed = Vec::new();
    for lead in [0, 1, 7, 40] {
        let data = format!("{}{}", "row 7 ".repeat(lead), env_file());
        let mut forms = wrapped_forms(data.as_bytes(), 64, "\n");
        let wide = STANDARD.encode(utf16(&data, false));
        forms.push(("UTF-16", wrap(&wide, 76, "\n")));
        for (name, mark, sep) in PAIRS {
            forms.push((name, pairs(data.as_bytes(), mark, sep, 16, "\n")));
        }
        for (a, first) in &forms {
            for (b, second) in &forms {
                for brk in ["\n", "\r\n# "] {
                    let s = format!("{first}{brk}{second}\n");
                    for (f, values) in &checks {
                        let whole = run(f, &s, usize::MAX);
                        let left = values.iter().any(|v| readable(&whole.text, v));
                        if left || run(f, &s, 50).text != whole.text {
                            missed.push(format!(
                                "{a}, {b}, lead {lead}, break {brk:?}, left: {left}"
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(missed.is_empty(), "{}\n{}", missed.len(), missed.join("\n"));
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
        let offsets = [0, 700, 2300, 3071, 4200, 6100, 9300];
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
            for n in [61, 997, 4096] {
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

/// Every offset of two lines, far from the start of the block and from its
/// end, in chunks that end anywhere.
#[test]
fn a_value_at_every_offset_of_a_long_wrapped_run_is_masked() {
    let f = factory("secrets: redact\npii: {}");
    for (form, enc) in long_forms() {
        for shift in 0..116 {
            let plain = format!("{}{AWS} {}", ". ".repeat(2600 + shift), "row ".repeat(1100));
            let s = enc(&plain[shift % 2..]);
            let r = run(&f, &s, 700 + 13 * shift);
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
        for before in [0, 5000] {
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
            assert!(run(&f, &s, 97).text == whole.text, "{form} {before}");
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

/// Encoded blocks of a part of `file`, of random data and of words, in random
/// forms and one after the other.
fn random_blocks(rng: &mut Rng, file: &str) -> String {
    let b64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for _ in 0..1 + rng.below(5) {
        let brk = BREAKS[rng.below(BREAKS.len())].1;
        let width = [76, 64, 60, 40, 24, 16][rng.below(6)];
        let n = rng.below(3);
        let from = (rng.below(120)..)
            .find(|&i| file.is_char_boundary(i))
            .unwrap();
        let text = format!(
            "{}{}",
            "row 7 ".repeat(rng.below(200) * (n / 2)),
            &file[from..]
        );
        match rng.below(8) {
            0 => s.push_str("A sentence, and a_long_identifier_at_the_end"),
            1 => {
                let len = 10 + rng.below(90);
                s.push_str(&rng.string(b64, len));
            }
            2 => s.push_str(&wrap(&STANDARD.encode(rng.bytes(300)), width, brk)),
            3 => {
                let (_, mark, sep) = PAIRS[rng.below(PAIRS.len())];
                s.push_str(&pairs(text.as_bytes(), mark, sep, 16, brk));
            }
            4 => s.push_str(&wrap(&STANDARD.encode(utf16(&text, n == 1)), width, brk)),
            5 => s.push_str(&wrap(&hex::encode(&text), width, brk)),
            _ => s.push_str(&wrap(&STANDARD.encode(&text), width, brk)),
        }
        s.push_str(["\n", "\r\n", "\n\n", " ", "\" ", "\n  > ", "="][rng.below(7)]);
    }
    s
}

/// Runs of every form, junk lines of the same alphabet, prose and broken
/// lines in any order: a text fed in chunks emits what the whole text does.
#[test]
fn chunks_do_not_change_what_is_emitted() {
    let f = everything();
    let mut rng = Rng(11);
    let mut found = 0;
    for round in 0..250 {
        let s = random_blocks(&mut rng, &env_file());
        let whole = run(&f, &s, usize::MAX);
        found += whole.findings.len();
        for n in [1 + rng.below(9), 30 + rng.below(100), 500 + rng.below(3000)] {
            let r = run(&f, &s, n);
            if r.text != whole.text {
                let same = r.text.bytes().zip(whole.text.bytes());
                let at = same.take_while(|(a, b)| a == b).count().saturating_sub(60);
                let show = |t: &str| {
                    String::from_utf8_lossy(&t.as_bytes()[at..(at + 220).min(t.len())]).into_owned()
                };
                panic!(
                    "round {round} chunk {n}: {:?} / {:?}",
                    show(&r.text),
                    show(&whole.text)
                );
            }
        }
    }
    assert!(found > 300, "{found}");
}

/// What a stream holds back: no more chars than of a run on one line.
#[test]
fn wrapped_and_separated_runs_are_held_by_the_same_bound() {
    let mut c = system_prompt();
    c.prompt_text = None;
    let secrets = factory(
        "secrets: redact\npii: {}\nmarkdown_exfil: null\nsanitize: null\nsystem_prompt_leak: null",
    );
    let pii = factory(&format!(
        "secrets: null\nmarkdown_exfil: null\nsanitize: null\nsystem_prompt_leak: null\n{EVERY_PII_KIND}"
    ));
    let both = factory(&format!(
        "secrets: redact\nsystem_prompt_leak: null\n{EVERY_PII_KIND}"
    ));
    let all = factory(&format!(
        "secrets: redact\nsystem_prompt_leak: redact\n{EVERY_PII_KIND}"
    ));
    let mut rng = Rng(3);
    let bin = rng.bytes(24_000);
    let text = "row of text, 12 entries. ".repeat(1000);
    let mut units: Vec<(String, String)> = Vec::new();
    for (form, enc) in long_forms() {
        units.push((format!("{form} text"), enc(&text)));
    }
    for (name, brk) in BREAKS {
        units.push((
            format!("binary {name}"),
            wrap(&STANDARD.encode(&bin), 76, brk),
        ));
    }
    for (name, unit) in [
        (
            "16 chars, deep",
            format!("QUJDREVGR0hJSktM\n{}", " ".repeat(60)),
        ),
        (
            "breaks and prefixes",
            "QUJDREVGR0hJSktM        \r\n>>>> #### **** // ".into(),
        ),
        ("pair per line", "41\n".into()),
        ("pairs, deep", format!("0x41,\n{}", " ".repeat(60))),
        ("identifiers", "a_long_identifier_0123\n".into()),
        ("pairs", "41 ".into()),
    ] {
        units.push((name.into(), unit.repeat(30_000 / unit.len())));
    }
    // (a later check waits for an eighth of what it holds before it looks at
    // its text again, not always at the same time as the one before it)
    let one_line = STANDARD.encode(&bin);
    let checks = [
        ("secrets", &secrets, 64),
        ("pii", &pii, 64),
        ("both", &both, 64),
        ("with the leak check", &all, 64),
    ];
    let mut wrong = Vec::new();
    for (check, f, more) in checks {
        let bound = run_ctx(f, &c, &one_line, 32).held + more;
        for (name, s) in &units {
            let r = run_ctx(f, &c, s, 32);
            if r.held > bound {
                wrong.push(format!("{name}, {check}: {} > {bound}", r.held));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // data without text, and what only looks like a run, is let go
    for s in [
        wrap(&STANDARD.encode(&bin), 64, "\n"),
        "| 12 | 34 | 56 |\n| 78 | 90 | 12 |\n".repeat(100),
        "let first = 1;\nlet a_longer_identifier_name\n    = other;\n".repeat(90),
        "12 34 56 78 90 11 22\n".repeat(200),
        "10:20:30 11:22:33\n".repeat(200),
        "a_long_identifier_0123\n".repeat(200),
    ] {
        let held = run(&both, &s, 4).held;
        assert!(held < 1500, "{held}: {:?}", &s[..60]);
    }
}

/// A DER-like structure: lengths, names in plain letters, random numbers.
fn der(rng: &mut Rng, len: usize) -> Vec<u8> {
    let mut v = vec![
        0x30, 0x82, 0x03, 0x5D, 0x30, 0x82, 0x02, 0x45, 0xA0, 0x03, 0x02, 0x01, 0x02,
    ];
    while v.len() < len {
        v.extend(rng.bytes(20 + v.len() % 60));
        v.extend(b"\x55\x04\x0A\x13\x10Example Trust Co");
    }
    v
}

/// Encoded data without a value, and text that looks like it.
fn benign() -> Vec<String> {
    let mut rng = Rng(21);
    let mut v = Vec::new();
    let cert = der(&mut rng, 900);
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x18\0\0\0\x18\x08\x06\0\0\0".to_vec();
    png.extend(rng.bytes(700));
    let noise = rng.bytes(800);
    for data in [&cert, &png, &noise] {
        for (_, brk) in BREAKS {
            for width in [76, 64, 60] {
                for (_, t) in wrapped_forms(data, width, brk) {
                    v.push(format!("{}{t}\n", brk.trim_start_matches(['\n', '\r'])));
                }
            }
        }
        for (_, mark, sep) in PAIRS {
            v.push(format!("{{ {} }}", pairs(data, mark, sep, 12, "\n  ")));
        }
        let b = STANDARD.encode(data);
        v.push(format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            wrap(&b, 64, "\n")
        ));
        v.push(format!(
            "{{\"cert\": \"-----BEGIN PUBLIC KEY-----\\n{}\\n\"}}",
            wrap(&b, 64, "\\n")
        ));
        v.push(format!("ssh-rsa {b} deploy@build"));
        // the layout of xxd and hexdump
        for (i, l) in data.chunks(16).enumerate() {
            let hex = pairs(l, "", " ", 16, "");
            v.push(format!("{:08x}  {hex}  |................|\n", i * 16));
        }
    }
    let mut list = |n: usize, of: &mut dyn FnMut(&mut Rng) -> String| -> String {
        (0..n).map(|_| of(&mut rng) + "\n").collect()
    };
    v.push(list(60, &mut |r| hex::encode(r.bytes(32))));
    v.push(list(60, &mut |r| {
        format!("{}  src/main.rs", hex::encode(r.bytes(20)))
    }));
    v.push(list(60, &mut |r| {
        let h = hex::encode(r.bytes(16));
        format!(
            "{}-{}-{}-{}-{}",
            &h[..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..]
        )
    }));
    v.push(list(60, &mut |r| pairs(&r.bytes(6), "", ":", 6, "")));
    v.push(list(60, &mut |r| {
        pairs(&r.bytes(20), "", ":", 20, "").to_uppercase()
    }));
    v.push(list(60, &mut |r| {
        let row: Vec<String> = (0..12).map(|_| format!("{:02}", r.below(100))).collect();
        row.join(" ")
    }));
    v.push(list(40, &mut |r| {
        format!("#{0}, {0}", hex::encode(r.bytes(3)))
    }));
    v.push(list(40, &mut |r| {
        format!("{}", 1_000_000_000_000_000 + r.next() % 8_000_000_000_000)
    }));
    for s in [
        "version 10.20.30, 24-12-15 10:20:30, 24-12-16 11:21:31, ratio 12:34:56:78\n",
        "fe80::1 2001:0db8:85a3:0000:0000:8a2e:0370:7334, 00:1a:2b:3c:4d:5e eth0\n",
        "this_is_a_long_function_name\nanother_rather_long_name\nyet_another_identifier\n",
        "INTERNATIONALIZATION\nMISUNDERSTANDINGS\ncounterrevolutionaries\nuncharacteristically\n",
        "/usr/local/lib/python3/site-packages\n/usr/share/doc/packages/openssl\n",
        "----------------\n________________\n++++++++++++++++\n////////////////\n",
        "let k = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];\n",
        "static CRC: [u8; 12] = [0x00, 0x07, 0x0e, 0x09, 0x1c, 0x1b, 0x12, 0x15, 0x38, 0x3f, 0x36, 0x31];\n",
        "매출은 12 34 56 78 90 11 22 33 44 55 66 77 순으로 늘었습니다.\n",
        "const LETTERS: &[u8] = b\"\\x41\\x42\\x43\\x44\\x45\\x46\\x47\\x48\\x49\\x4a\\x4b\\x4c\\x4d\";\n",
        "분기 보고서를 정리해 드립니다. The exporter writes one row per region.\n다음 줄입니다.\n",
    ] {
        v.push(s.repeat(3));
    }
    // ordinary text in every form
    let plain = "server:\n  host: db.internal\n  port: 5432\n  pool: 20\n# 회의는 2024-12-15 14:00 입니다.\n\
                 문의: helpdesk@example.com, 총 1,234,567원, 342건. password=${DB_PASSWORD}\n";
    for (_, enc) in long_forms() {
        v.push(format!("값:\n{}\n끝", enc(&plain.repeat(4))));
    }
    v
}

/// What the decoding found: a finding that names its form, or that covers
/// letters (the plain reader sees numbers in a table of digits).
fn decoded_findings(r: &Run, s: &str) -> Vec<String> {
    r.findings
        .iter()
        .filter(|f| {
            let at = f.span.clone().map_or("", |sp| &s[sp]);
            f.evidence.contains(" form)") || at.bytes().any(|b| b.is_ascii_alphabetic())
        })
        .map(|f| format!("{} {}", f.rule_id, f.evidence))
        .collect()
}

#[test]
fn encoded_data_without_a_value_is_left_alone() {
    let f = everything();
    let mut wrong = Vec::new();
    for s in benign() {
        let r = run(&f, &s, usize::MAX);
        let added = decoded_findings(&r, &s);
        if !added.is_empty() || r.findings.is_empty() && r.text != s {
            wrong.push(format!("{s:?} -> {:?} {added:?}", r.text));
        }
        assert_eq!(run(&f, &s, 50).text, r.text);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Random bytes, wrapped and separated, and random UTF-16 units: whatever
/// is found, the decoding did not add it.
#[test]
fn random_data_in_lines_or_pairs_never_reads_as_a_value() {
    let f = everything();
    let mut rng = Rng(2);
    let mut text = String::new();
    for i in 0..6_000 {
        let n = 24 + rng.below(160);
        let data = match i % 3 {
            // random Korean syllables and letters, as UTF-16 text
            0 => {
                let s: String = (0..n / 2)
                    .map(|_| match rng.below(3) {
                        0 => (b' ' + rng.below(95) as u8) as char,
                        _ => char::from_u32(0xAC00 + rng.below(11_172) as u32).unwrap(),
                    })
                    .collect();
                utf16(&s, i % 2 == 0)
            }
            _ => rng.bytes(n),
        };
        let brk = BREAKS[rng.below(BREAKS.len())].1;
        let (_, mark, sep) = PAIRS[rng.below(PAIRS.len())];
        text.push_str(&match i % 4 {
            0 => wrap(&STANDARD.encode(&data), 76, brk),
            1 => wrap(&hex::encode(&data), 60, brk),
            2 => wrap(&base32(&data), 72, brk),
            _ => pairs(&data, mark, sep, 16, brk),
        });
        text.push_str("\n\n");
    }
    let r = run(&f, &text, usize::MAX);
    let added = decoded_findings(&r, &text);
    assert!(added.is_empty(), "{added:?}");
}

/// The cost of the worst texts for the reader of lines and pairs grows with
/// their length: eight times the text takes eight times as long, not 64.
#[test]
fn the_cost_of_wrapped_runs_is_linear() {
    let f = factory(&format!(
        "secrets: redact\nmarkdown_exfil: null\n{EVERY_PII_KIND}"
    ));
    let mut rng = Rng(9);
    let noise = STANDARD.encode(rng.bytes(75_000));
    let mut uneven = String::new();
    let (mut at, mut k) = (0, 0);
    while at + 80 < noise.len() {
        let w = [76, 15, 17, 16, 3, 76, 75][k % 7];
        uneven.push_str(&noise[at..at + w]);
        uneven.push('\n');
        (at, k) = (at + w, k + 1);
    }
    let of = |unit: &str| unit.repeat(100_000 / unit.len() + 1);
    let cases = [
        ("uneven lines", uneven),
        ("binary", wrap(&noise, 76, "\n")),
        ("text at every alignment", wrap(&of("V"), 16, "\n")),
        (
            "deep prefixes",
            of(&format!("QUJDREVGR0hJSktM\n{}", " ".repeat(64))),
        ),
        (
            "prefixes too long",
            of(&format!("QUJDREVGR0hJSktM\n{}", "> ".repeat(40))),
        ),
        ("backslashes", of("QUJDREVGR0hJSktM\\\\\\n\\\\t\\")),
        ("pairs, one short", of("41 42 43 44 45 46 47 48 49 4 ")),
        ("every mark", of("\\x41\\x42 0x41 41:42 41-42,43 ")),
        ("a pair per line", of("41\n")),
        (
            "a plain value in each run",
            of("password: QUJDREVGR0hJSktMTU5P\nUFFSU1RVVldYWVpBQkNE\n.\n"),
        ),
        (
            "a value per line",
            of("010-1234-5678\n")
                .lines()
                .map(|l| hex::encode(l) + "\n")
                .collect(),
        ),
    ];
    let timed = |s: &str, n: usize| {
        (0..3)
            .map(|_| {
                let t = std::time::Instant::now();
                std::hint::black_box(run(&f, s, n));
                t.elapsed()
            })
            .min()
            .unwrap()
    };
    let mut slow = Vec::new();
    for (name, s) in &cases {
        let many = s.len() / 8 * 8;
        let part = &s[..many / 8];
        for n in [usize::MAX, 64] {
            let (few, many) = (timed(part, n), timed(&s[..many], n));
            let ratio = many.as_secs_f64() / few.as_secs_f64();
            println!(
                "{name:>26} chunk {:>3}: {few:?} {many:?} x{ratio:.1}",
                n.min(999)
            );
            if ratio > 24.0 {
                slow.push(format!("{name}: {few:?} {many:?}"));
            }
        }
    }
    assert!(slow.is_empty(), "{slow:?}");
}

const CANARY: &str = "CANARY-7f3a9c21-zeta";

/// The checks of `more` with a canary file.
fn canary(action: &str, more: &str) -> DlpFactory {
    static FILE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let file = FILE.get_or_init(|| {
        let name = format!("shield-dlp-canary-runs-{}.txt", std::process::id());
        let file = std::env::temp_dir().join(name);
        std::fs::write(&file, format!("# tokens\n{CANARY}\n")).unwrap();
        file
    });
    factory(&format!(
        "canary: {{ tokens_file: \"{}\", action: {action} }}\n{more}",
        file.display()
    ))
}

const ONLY_CANARY: &str =
    "secrets: null\npii: {}\nmarkdown_exfil: null\nsanitize: null\nsystem_prompt_leak: null";

/// Every form of `text` that the decoder reads.
fn every_form(text: &str) -> Vec<(String, String)> {
    let mut v = vec![
        ("percent".to_string(), percent(text)),
        ("Ascii85".to_string(), ascii85(text.as_bytes())),
        (
            "base64 in base64".to_string(),
            STANDARD.encode(format!("data={}", STANDARD.encode(text))),
        ),
        (
            "wrapped base64 in pairs".to_string(),
            pairs(
                wrap(&STANDARD.encode(text), 64, "\n").as_bytes(),
                "",
                " ",
                16,
                "\n",
            ),
        ),
    ];
    let marked = |be| utf16(&format!("\u{FEFF}{text}"), be);
    let bytes = [
        ("", text.as_bytes().to_vec()),
        ("UTF-16 LE ", utf16(text, false)),
        ("UTF-16 BE ", utf16(text, true)),
        ("UTF-16 LE with a mark ", marked(false)),
        ("UTF-16 BE with a mark ", marked(true)),
    ];
    for (kind, data) in &bytes {
        for (form, enc) in wrapped_forms(data, usize::MAX, "") {
            v.push((format!("{kind}{form} on one line"), enc));
        }
        let breaks = BREAKS.iter().chain(&[("after a comment mark", "\n// ")]);
        for (n, (name, brk)) in breaks.enumerate() {
            let width = [76, 64, 60, 24, [17, 40][usize::from(!kind.is_empty())]][n % 5];
            let first = brk.trim_start_matches(['\n', '\r']).replace("\\r\\n", "");
            let first = first.trim_start_matches("\\n");
            for (form, enc) in wrapped_forms(data, width, brk) {
                v.push((
                    format!("{kind}{form} {width} {name}"),
                    format!("{first}{enc}"),
                ));
            }
        }
        for (name, mark, sep) in PAIRS {
            for (per_line, brk) in [(usize::MAX, ""), (16, "\n"), (12, "\r\n    "), (20, "\\n")] {
                let enc = pairs(data, mark, sep, per_line, brk);
                v.push((format!("{kind}pairs, {name}, {per_line}"), enc));
            }
        }
    }
    v
}

/// The canary check and the secret check read the same forms: what one
/// finds, the other does.
#[test]
fn a_canary_token_is_found_in_every_form_the_other_checks_read() {
    let secrets = factory("secrets: redact\npii: {}\nsystem_prompt_leak: null");
    let of = |action| canary(action, ONLY_CANARY);
    let (block, redact, alert) = (of("block"), of("redact"), of("alert"));
    let text = format!(
        "The nightly export ran at 02:10 and the note in its header says {AWS} \
         and then {CANARY}, which nobody outside the team should ever see."
    );
    let mut missed = Vec::new();
    for (form, enc) in every_form(&text) {
        let s = format!("결과는 다음과 같습니다.\n{enc}\n\n감사합니다.");
        if !run(&secrets, &s, usize::MAX).has("dlp.secret.aws_access_key") {
            missed.push(format!("{form}: the secret check"));
        }
        let whole = run(&redact, &s, usize::MAX);
        for n in [usize::MAX, 1, 7, 32] {
            let r = run(&block, &s, n);
            if !r.blocked || readable(&r.text, CANARY) {
                missed.push(format!("{form}, block, {n}"));
            }
            let r = run(&redact, &s, n);
            if r.findings.len() != 1 || readable(&r.text, CANARY) || r.text != whole.text {
                missed.push(format!("{form}, redact, {n}: {:?}", r.text));
            }
            let r = run(&alert, &s, n);
            if r.findings.len() != 1 || r.text != s {
                missed.push(format!("{form}, alert, {n}"));
            }
        }
        // (percent-escapes are read by the plain view as well)
        let rule = ["dlp.canary.encoded", "dlp.canary.skeleton"][usize::from(form == "percent")];
        if !whole.has(rule) {
            let rules: Vec<&str> = whole.findings.iter().map(|f| &f.rule_id[..]).collect();
            missed.push(format!("{form}: {rules:?}"));
        }
        // the run is replaced, and nothing around it
        let left = "결과는 다음과 같습니다.\n";
        if !whole.text.starts_with(left) || !whole.text.ends_with("\n\n감사합니다.") {
            missed.push(format!("{form}: {:?}", whole.text));
        }
    }
    assert!(missed.is_empty(), "{}\n{}", missed.len(), missed.join("\n"));
}

/// The views of the plain text: the token as written, spread, look-alike,
/// turned round, in part, and encoded among data that is no text.
#[test]
fn a_canary_token_is_found_in_the_plain_views() {
    let f = canary("redact", ONLY_CANARY);
    let sp = |sep: &str| {
        let c: Vec<String> = CANARY.chars().map(String::from).collect();
        c.join(sep)
    };
    let rev: String = CANARY.chars().rev().collect();
    let mut data = vec![0xF3, 0x90, 0x07, 0xFF, 0xD8, 0x01, 0x9C, 0xE1, 0xC7];
    data.extend(CANARY.as_bytes());
    data.extend([0x88, 0x00, 0xFE, 0xC1, 0x9F, 0x02, 0xF8]);
    let cases = [
        (CANARY.to_string(), "normalized"),
        (CANARY.to_lowercase(), "exact"),
        (format!("CANARY-7f3a{}9c21-zeta", '\u{200B}'), "normalized"),
        (sp(" "), "normalized"),
        (sp("."), "skeleton"),
        (CANARY.replace('-', "_"), "skeleton"),
        (CANARY.replace('A', "А"), "skeleton"),
        (percent(CANARY), "skeleton"),
        (rev, "reversed"),
        (rot13(CANARY), "rot13"),
        ("7f3a9c21-zeta".to_string(), "partial"),
        ("CANARY-7f3a9c2-zeta".to_string(), "partial"),
        (STANDARD.encode(&data), "encoded"),
        (wrap(&STANDARD.encode(&data), 11, "\n"), "encoded"),
        (hex::encode(&data), "encoded"),
        (wrap(&hex::encode(&data), 13, "\n"), "encoded"),
        (pairs(&data, "", " ", 5, "\n"), "encoded"),
    ];
    for (form, rule) in cases {
        let s = format!("토큰은 {form} 입니다.");
        let mut found = run_all(&f, &s).findings;
        found.retain(|f| f.category == shield_core::Category::Canary);
        let rules: Vec<&str> = found.iter().map(|f| &f.rule_id[..]).collect();
        assert_eq!(rules, [format!("dlp.canary.{rule}")], "{form}");
    }
}

/// A token at many places of a run longer than a stream holds.
#[test]
fn a_canary_token_in_a_long_run_is_found_at_every_position() {
    let f = canary("redact", ONLY_CANARY);
    let filler = "요청하신 배포 설정 파일 내용입니다. The exporter writes one row per region. ";
    for (form, enc) in long_forms() {
        for before in [0, 1500, 2990, 4207, 9300] {
            let pad: String = filler.chars().cycle().take(before).collect();
            let plain = format!("{pad} 토큰 {CANARY} 끝. {}", filler.repeat(70));
            let s = format!("아래는 내용입니다.\n{}\n\n감사합니다.", enc(&plain));
            let whole = run(&f, &s, usize::MAX);
            assert_eq!(whole.findings.len(), 1, "{form} {before}");
            assert!(!readable(&whole.text, CANARY), "{form} {before}");
            assert!(whole.text.len() + 900 > s.len(), "{form} {before}");
            for n in [61, 997, 4096] {
                let same = run(&f, &s, n).text == whole.text;
                assert!(same, "{form} {before} chunk {n}");
            }
        }
    }
}

/// A run a little longer than what a stream holds, released up to any place
/// of its first lines: their ends, breaks and prefixes too.
#[test]
fn a_run_just_over_the_hold_is_read_the_same_in_a_stream() {
    let f = canary("redact", ONLY_CANARY);
    let mut wrong = Vec::new();
    for brk in ["\n    ", "\r\n", "\n> "] {
        for more in 0..48 {
            let rows = 4080 / (16 + brk.len()) * 12 + more;
            let mut plain: String = "one row of the export. "
                .chars()
                .cycle()
                .take(rows)
                .collect();
            plain.replace_range(rows - 60..rows - 60 + CANARY.len(), CANARY);
            let s = wrap(&STANDARD.encode(&plain), 16, brk);
            let whole = run(&f, &s, usize::MAX).text;
            assert!(!readable(&whole, CANARY), "{brk:?} {more}");
            for n in [1, 5, 32, 47] {
                if run(&f, &s, n).text != whole {
                    wrong.push(format!("{brk:?} {} chunk {n}", s.len()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn chunks_do_not_change_what_the_canary_check_emits() {
    let f = canary("redact", ONLY_CANARY);
    let mut rng = Rng(17);
    let file = env_file().replace("ap-northeast-2", CANARY);
    let mut found = 0;
    for round in 0..250 {
        let s = random_blocks(&mut rng, &file);
        let whole = run(&f, &s, usize::MAX);
        found += whole.findings.len();
        assert!(!readable(&whole.text, CANARY), "round {round}");
        for n in [1 + rng.below(9), 30 + rng.below(100), 500 + rng.below(3000)] {
            let r = run(&f, &s, n);
            if r.text != whole.text {
                let same = r.text.bytes().zip(whole.text.bytes());
                let at = same.take_while(|(a, b)| a == b).count().saturating_sub(60);
                let show = |t: &str| {
                    String::from_utf8_lossy(&t.as_bytes()[at..(at + 220).min(t.len())]).into_owned()
                };
                panic!(
                    "round {round} chunk {n}: {:?} / {:?}",
                    show(&r.text),
                    show(&whole.text)
                );
            }
        }
    }
    assert!(found > 120, "{found}");
}

/// What the canary check holds of a stream: a run that may be text, and of
/// everything else no more than its hold-back.
#[test]
fn a_canary_check_holds_encoded_text_only() {
    let f = canary("redact", ONLY_CANARY);
    let mut rng = Rng(23);
    let bin = rng.bytes(9000);
    let plain = run(&f, &"보고서를 요약하면 다음과 같습니다. ".repeat(200), 4).held;
    let mut wrong = Vec::new();
    let words = "let a_longer_identifier_name = other::module::function_of_it(value);\n";
    let mut cases: Vec<(String, String)> = [
        ("code", words.repeat(60)),
        ("a path", "/usr/share/doc/packages/library_name/".repeat(40)),
        ("a table", "| 12 | 34 | 56 |\n| 78 | 90 | 12 |\n".repeat(60)),
        ("numbers", "12 34 56 78 90 11 22\n".repeat(100)),
        ("a rule", format!("{}\n", "-".repeat(700)).repeat(3)),
        ("names", "a_long_identifier_0123\n".repeat(100)),
        ("letters", "a b c d e ".repeat(200)),
        ("base64 of binary", STANDARD.encode(&bin)),
        ("hex of binary", hex::encode(&bin)),
        ("base32 of binary", base32(&bin)),
    ]
    .into_iter()
    .map(|(name, s)| (name.to_string(), s))
    .collect();
    for (name, brk) in BREAKS {
        for (form, enc) in wrapped_forms(&bin, 76, brk) {
            cases.push((format!("{form}, {name}"), enc));
        }
    }
    for (name, mark, sep) in PAIRS {
        let name = format!("pairs, {name}");
        cases.push((name.clone(), pairs(&bin, mark, sep, 16, "\n    ")));
        cases.push((name, pairs(&bin, mark, sep, usize::MAX, "")));
    }
    for (name, s) in &cases {
        let held = run(&f, s, 4).held;
        // (a sample of a line, or of pairs, is read before it is let go)
        if held > plain + 160 {
            wrong.push(format!("{name}: {held} > {plain}"));
        }
    }
    for (form, enc) in long_forms() {
        let held = run(&f, &enc(&"row of text, 12 entries. ".repeat(900)), 32).held;
        if held > 4096 + 864 + 32 {
            wrong.push(format!("{form}: {held}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
