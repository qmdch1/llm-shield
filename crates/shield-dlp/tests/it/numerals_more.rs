//! Numbers written with Korean numerals in further forms: native numerals,
//! glued to the words around them, mixed with ASCII digits, place values.
//! The syllables are among the commonest in Korean, so most of this file
//! is text that must stay as it is, and a measurement on made-up text.

use shield_config::PromptDlpConfig;
use shield_core::{PromptInspector, ResponseInspectorFactory};
use shield_dlp::{validators, PromptDlp};

use crate::support::{ctx, everything, factory, run, run_all, Rng, EVERY_PII_KIND};

const SINO: [&str; 10] = ["공", "일", "이", "삼", "사", "오", "육", "칠", "팔", "구"];
const NATIVE: [&str; 10] = [
    "공", "하나", "둘", "셋", "넷", "다섯", "여섯", "일곱", "여덟", "아홉",
];

/// Four digits with place values: `천이백삼십사`, `오천육`.
fn places(d: &[u8]) -> String {
    let mut s = String::new();
    for (&d, unit) in d.iter().zip(["천", "백", "십", ""]) {
        if d > 1 || d == 1 && unit.is_empty() {
            s += SINO[d as usize];
        }
        if d > 0 {
            s += unit;
        }
    }
    s
}

#[test]
fn numbers_in_more_korean_forms_are_masked() {
    let f = everything();
    let cases: &[(&str, &str, &str)] = &[
        // native numerals, alone and with digit syllables
        (
            "번호는 공일공 하나둘셋넷 다섯여섯일곱여덟 이에요",
            "phone",
            "다섯여섯",
        ),
        (
            "공 하나 공 하나 둘 셋 넷 다섯 여섯 일곱 여덟 입니다",
            "phone",
            "둘 셋 넷",
        ),
        ("010 하나둘셋넷 오육칠팔", "phone", "하나둘"),
        ("공일공-한두세네-다섯여섯일곱여덟", "phone", "한두세네"),
        (
            "주민번호 아홉공공하나공하나-하나둘셋넷다섯여섯여덟",
            "rrn",
            "셋넷다섯",
        ),
        // glued to the Hangul before
        ("번호는공일공일이삼사오육칠팔", "phone", "일이삼사"),
        ("연락처공일공-일이삼사-오육칠팔", "phone", "일이삼사"),
        (
            "회사공일공 일이삼사 오육칠팔 로 주세요",
            "phone",
            "일이삼사",
        ),
        ("주민번호는구공공일공일일이삼사오육팔", "rrn", "일이삼사"),
        // glued to the Hangul after, which starts with a digit syllable
        ("공일공 일이삼사 오육칠팔이에요", "phone", "오육칠팔"),
        ("공일공일이삼사오육칠팔이 맞나요", "phone", "오육칠팔"),
        ("번호는공일공일이삼사오육칠팔이고요", "phone", "오육칠팔"),
        // a few numerals among digits
        ("010-1234-오육78", "phone", "오육78"),
        ("010-1이34-5678", "phone", "1이34"),
        ("공1공-1234-5678", "phone", "1234"),
        ("공10-1234-5678", "phone", "1234"),
        ("900101-일이34568 입니다", "rrn", "34568"),
        ("카드 4532 공151 1283 0366", "card", "1283"),
        // place values
        (
            "공일공 천이백삼십사 오천육백칠십팔",
            "phone",
            "오천육백칠십팔",
        ),
        ("010-천이백삼십사-오천육백칠십팔입니다", "phone", "천이백"),
        (
            "공일공 일천이백삼십사 오천육백칠십팔",
            "phone",
            "이백삼십사",
        ),
        ("공이 삼백사십오 육천칠백팔십구", "phone", "육천칠백"),
        ("공일공천이백삼십사오천육백칠십팔", "phone", "천이백"),
        ("공일공 삼천 오천육백칠", "phone", "오천육백칠"),
    ];
    let mut wrong = Vec::new();
    for (text, kind, secret) in cases {
        let r = run_all(&f, text);
        if !r.kinds().iter().any(|k| k == kind) || r.text.contains(secret) {
            wrong.push(format!("{text:?} -> {:?} {:?}", r.text, r.kinds()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A run that reads as a number in more than one way (ten digits of it
/// are an older mobile number, all eleven a current one) is the number the
/// same digits are in ASCII: masked to its end.
#[test]
fn a_run_is_read_like_the_same_digits_in_ascii() {
    let f = everything();
    let ascii = run_all(&f, "번호: 0 1 0 2 3 4 5 6 7 8 9").text;
    assert_eq!(ascii, "번호: * * * * * * * 6 7 8 9");
    for text in [
        "번호: 공 일 공 이 삼 사 오 육 칠 팔 구",
        "번호: 공 하나 공 둘 셋 넷 다섯 여섯 일곱 여덟 아홉",
        "번호: 공 한 공 두 세 네 다섯 여섯 일곱 여덟 아홉",
    ] {
        assert_eq!(run_all(&f, text).text, ascii, "{text}");
    }
}

/// Counting, amounts, dates, particles after numbers, words of the same
/// syllables.
const BENIGN: &[&str] = &[
    "하나 둘 셋 넷 다섯 여섯 일곱 여덟 아홉 열",
    "하나, 둘, 셋, 넷, 다섯, 여섯, 일곱, 여덟, 아홉",
    "하나 둘 셋 넷 하나 둘 셋 넷 하나 둘 셋 넷 하나 둘 셋 넷",
    "하나 둘 셋 넷 둘 둘 셋 넷 셋 둘 셋 넷 넷 둘 셋 넷",
    "넷 셋 둘 하나 넷 셋 둘 하나 넷 셋 둘 하나 넷 셋 둘 하나",
    "한 두 번 본 사이, 세 네 명이 두 세 번씩 네 다섯 시간",
    "천이백삼십사 원, 오천육백칠십팔 원, 이천이십사년 십이월",
    "천이백 이천삼백 삼천사백 오천육백 순으로 올랐다",
    "가격은 사천오백 오천이백 육천 칠천백 원입니다",
    "공이 천이백 개 이천 개 있습니다",
    "공이 1234 5678 번 튀었다",
    "공이 이천 이천이백 개씩",
    "영이 삼백 이천 원을 냈다",
    "주문번호 021234567이 맞습니다",
    "주문번호 010123456이 맞습니다",
    "코드 010-1234-567이 유효합니다",
    "접수 20241215093045 이 일로 문의",
    "접수번호 1234567890123 이 사람",
    "일련번호 411111111111111이 아닙니다",
    "이 4111 1111 1111 111 번",
    "공일공 일이삼사 오육칠 사이에 들어갈 숫자",
    "이구이구 이사 이사 오이 오이 사이사이 일일이",
    "사이사이 일이 이일 저일 구구절절 오이 사오 이십 개",
    "이사 일정: 이삼일 사오일 육칠일 중에 고르세요",
    "구구단 이일은이 이이는사 이삼은육 이사팔 이오십",
    "오 이 사 이 일 이 이 사 일 이 구 이 육",
    "칠십이 개, 팔백이십 명, 천 명, 백 명, 공 네 개",
];

#[test]
fn ordinary_text_with_numeral_syllables_is_left_alone() {
    let f = everything();
    let mut wrong = Vec::new();
    for s in BENIGN {
        let r = run_all(&f, s);
        if r.text != *s {
            wrong.push(format!("{s:?} -> {:?} {:?}", r.text, r.kinds()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Findings per 1000 lines of `line`.
fn rate(name: &str, n: usize, mut line: impl FnMut(&mut Rng) -> String) -> f64 {
    let f = everything();
    let mut r = Rng(5);
    let (mut found, mut shown) = (0, Vec::new());
    for _ in 0..n {
        let s = line(&mut r);
        let k = run(&f, &s, usize::MAX).kinds();
        if k.iter()
            .any(|k| matches!(k.as_str(), "phone" | "rrn" | "card" | "account" | "brn"))
        {
            found += 1;
            if shown.len() < 3 {
                shown.push(s);
            }
        }
    }
    let rate = found as f64 * 1000.0 / n as f64;
    println!("{name:<40} {rate:8.2} per 1000  {shown:?}");
    rate
}

/// Made-up text, denser in numerals than any real one.
#[test]
fn collisions_on_made_up_text() {
    let n = 4_000;
    let pick = |r: &mut Rng, of: &[&str]| of[r.below(of.len())].to_string();
    let words = [
        "이",
        "일",
        "사",
        "오",
        "구",
        "이사",
        "오이",
        "사이",
        "일이",
        "이일",
        "삼사",
        "이삼",
        "공",
        "공이",
        "영이",
        "사오",
        "한",
        "두",
        "세",
        "네",
        "하나",
        "둘",
        "셋",
        "넷",
        "다섯",
        "천",
        "백",
        "이천",
        "천이백",
        "구이",
        "육",
        "칠",
        "팔",
    ];
    // numeral words in a row, as no sentence has them
    let r = rate("numeral words, blanks between", n, |r| {
        (0..12)
            .map(|_| pick(r, &words))
            .collect::<Vec<_>>()
            .join(" ")
    });
    assert!(r < 3.0);
    // the same with other words between, as sentences are
    let others = ["그", "은", "번", "에서", "정도", "명", "개", "하고", "원"];
    let r = rate("numeral words in sentences", n, |r| {
        (0..16)
            .map(|_| {
                let w = pick(r, &words);
                if r.below(3) == 0 {
                    w + &pick(r, &others)
                } else {
                    w
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    });
    assert!(r < 0.5);
    // lists of four amounts: why place values are read in phones only
    let mut as_card = 0;
    let r = rate("lists of four amounts", n, |r| {
        let d: Vec<u8> = (0..16)
            .map(|i| r.below(10).max(usize::from(i % 4 == 0)) as u8)
            .collect();
        as_card += usize::from(validators::luhn(&d) && validators::card_iin_ok(&d));
        d.chunks(4).map(places).collect::<Vec<_>>().join(" ")
    });
    println!("  {as_card} of {n} would pass as a card number");
    assert!(r < 0.1);
    // ASCII numbers with a particle or a word of numeral syllables
    let after = [
        "이", "이 ", " 이 ", "일 ", " 이사", "이고", " 일이", " 사이", " 오이",
    ];
    for (name, lens) in [
        ("8 to 18 digits and a particle", &[][..]),
        ("3-4-3 digits and a particle", &[3, 4, 3][..]),
        ("4-4-4-3 digits and a particle", &[4, 4, 4, 3][..]),
        ("6-6 digits and a particle", &[6, 6][..]),
    ] {
        // the same numbers without the word: what is found anyway
        let text = |r: &mut Rng, word: bool| {
            let lens = if lens.is_empty() {
                vec![8 + r.below(11)]
            } else {
                lens.to_vec()
            };
            let groups: Vec<String> = lens.iter().map(|&l| r.string(b"0123456789", l)).collect();
            let w = pick(r, &after);
            let sep = if r.below(2) == 0 { "-" } else { " " };
            let w = if word { w } else { " ".into() };
            format!("번호 {}{w}확인", groups.join(sep))
        };
        let with = rate(name, n, |r| text(r, true));
        let without = rate("  the same without it", n, |r| text(r, false));
        assert!(with <= without + 0.5, "{name}: {with} {without}");
    }
}

/// Every phone number is found in each form, whatever its digits.
#[test]
fn random_phone_numbers_are_found_in_every_form() {
    let f = everything();
    let mut r = Rng(9);
    let mut missed = Vec::new();
    for _ in 0..300 {
        let d: Vec<u8> = (0..8)
            .map(|i| r.below(10).max(usize::from(i % 4 == 0)) as u8)
            .collect();
        let of = |words: &[&str; 10], d: &[u8]| -> String {
            d.iter().map(|&d| words[d as usize]).collect()
        };
        let ascii = |d: &[u8]| -> String { d.iter().map(|d| d.to_string()).collect() };
        let (a, b) = d.split_at(4);
        for text in [
            format!("공일공 {} {}", of(&SINO, a), of(&SINO, b)),
            format!("공일공{}{}", of(&SINO, a), of(&SINO, b)),
            format!("번호는공일공{}{}입니다", of(&SINO, a), of(&SINO, b)),
            format!("공하나공 {} {}", of(&NATIVE, a), of(&NATIVE, b)),
            format!("010-{}-{}", of(&SINO, a), ascii(b)),
            format!("010-{}-{}", ascii(a), of(&NATIVE, b)),
        ] {
            if run(&f, &text, 5).kinds() != ["phone"] {
                missed.push(text);
            }
        }
        // (an amount of one syllable, `천`, is a word)
        if a.iter().chain(b).filter(|&&d| d > 0).count() > 4 && a[1] + b[1] > 0 {
            let text = format!("공일공 {} {}", places(a), places(b));
            if run(&f, &text, 5).kinds() != ["phone"] {
                missed.push(text);
            }
        }
    }
    println!("{} missed of 2100: {missed:?}", missed.len());
    assert!(missed.len() < 10, "{missed:?}");
}

/// Text made of numerals that form no number is read in linear time, whole
/// and streamed.
#[test]
fn hostile_numerals_cost_linear_time() {
    let f = everything();
    let pieces = [
        // runs read with every cut at both ends, nothing found
        "가구구구구구구구구구이이 ",
        "가이이이이이이이이이이이이이이이이이이이이이이이이이이이이이이이이이이이이이이 ",
        "구구구구 구구구구 구구구구 구구구구 ",
        // groups joined by words
        "이에 ",
        "1의",
        "1234에 5678 다시 ",
        "가구구구구 다시 구구구구이이에 ",
        "공일공에 공일공의 ",
        "010 다시 1234 다시 5679 다시 ",
        "하이픈 이 하이픈",
        "9,",
        "0.25, 0.015, -1.5, 10, ",
        "010,",
        "공일공, 일이삼사, ",
        "dash 9 ",
        "하나둘셋넷다섯여섯일곱여덟아홉",
        "구천구백구십구",
        "천",
        "한 ",
        "0 - 0 - 0 - 0 - 0 - 0 - 이 ",
        "다다다",
        "이사 오는 세 사람이 ",
    ];
    for p in pieces {
        let of = |bytes: usize| p.repeat(bytes / p.len());
        let time = |s: &str, n: usize| {
            let t = std::time::Instant::now();
            run(&f, s, n);
            t.elapsed()
        };
        let (few, many) = (of(16 << 10), of(128 << 10));
        let a = time(&few, usize::MAX).min(time(&few, usize::MAX));
        let b = time(&many, usize::MAX).min(time(&many, usize::MAX));
        let c = time(&many, 32);
        println!("{p:<40.20} 16K {a:?} 128K {b:?}, in chunks {c:?}");
        assert!(b.as_secs_f64() < 24.0 * a.as_secs_f64(), "{p}: {a:?} {b:?}");
        assert!(c.as_secs() < 30, "{p}: {c:?}");
    }
}

/// Numbers whose groups are joined by a word said for the hyphen or by a
/// comma: the text, the finding, the masked text.
const JOINED: &[(&str, &str, &str)] = &[
    (
        "연락처는 공일공 다시 일이삼사 다시 오육칠팔 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "연락처는 공일공다시일이삼사다시오육칠팔 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "연락처는 공일공에 일이삼사에 오육칠팔 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "연락처는 공일공의 일이삼사의 오육칠팔 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "연락처는 공일공 대시 일이삼사 대시 오육칠팔 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "연락처는 공일공 하이픈 일이삼사 하이픈 오육칠팔 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "연락처는 공일공, 일이삼사, 오육칠팔 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "연락처는 010 다시 1234 다시 5678 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "연락처는 010에 1234에 5678 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "연락처는 010 dash 1234 dash 5678 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "연락처는 010 하이픈 1234 하이픈 5678 입니다.",
        "dlp.pii.phone_mobile",
        "연락처는 ***-****-5678 입니다.",
    ),
    (
        "주민번호는 구공공일공일 다시 일이삼사오육팔 입니다.",
        "dlp.pii.rrn",
        "주민번호는 900101-1****** 입니다.",
    ),
    (
        "주민번호는 900101 다시 1234568 입니다.",
        "dlp.pii.rrn",
        "주민번호는 900101-1****** 입니다.",
    ),
    (
        "전화는 공이 다시 삼사오 다시 육칠팔구 입니다.",
        "dlp.pii.phone_landline",
        "전화는 **-***-6789 입니다.",
    ),
    // glued to the words around, digits one by one, one word only
    (
        "번호는공일공다시일이삼사다시오육칠팔이에요",
        "dlp.pii.phone_mobile",
        "번호는***-****-5678이에요",
    ),
    (
        "공 일 공 다시 일 이 삼 사 다시 오 육 칠 팔",
        "dlp.pii.phone_mobile",
        "* * *-* * * *-5 6 7 8",
    ),
    (
        "번호는010에 1234에 5678이고요",
        "dlp.pii.phone_mobile",
        "번호는***-****-5678이고요",
    ),
    (
        "010 다시 1234-5678로 주세요",
        "dlp.pii.phone_mobile",
        "***-****-5678로 주세요",
    ),
    (
        "call 010 Hyphen 1234 HYPHEN 5678 now",
        "dlp.pii.phone_mobile",
        "call ***-****-5678 now",
    ),
    (
        "공이에 삼사오국에 육칠팔구번",
        "dlp.pii.phone_landline",
        "**-***-6789번",
    ),
    (
        "공일공 다시 천이백삼십사 다시 오천육백칠십팔",
        "dlp.pii.phone_mobile",
        "***-****-5678",
    ),
    (
        "010, 1234, 5678 로 연락 주세요",
        "dlp.pii.phone_mobile",
        "***-****-5678 로 연락 주세요",
    ),
    (
        "공 일 공, 일 이 삼 사, 오 육 칠 팔",
        "dlp.pii.phone_mobile",
        "* * *-* * * *-5 6 7 8",
    ),
    (
        "번호는공일공, 일이삼사, 오육칠팔, 맞나요",
        "dlp.pii.phone_mobile",
        "번호는***-****-5678, 맞나요",
    ),
    // the other kinds
    (
        "주민번호 900101에 1234568",
        "dlp.pii.rrn",
        "주민번호 900101-1******",
    ),
    // (no check digit: only next to the label)
    (
        "주민번호는 900101 다시 1234567",
        "dlp.pii.rrn",
        "주민번호는 900101-1******",
    ),
    (
        "카드 4532 다시 0151 다시 1283 다시 0366 이요",
        "dlp.pii.card",
        "카드 ****-****-****-0366 이요",
    ),
    (
        "카드 사오삼이에 공일오일에 일이팔삼에 공삼육육",
        "dlp.pii.card",
        "카드 ****-****-****-0366",
    ),
    (
        "계좌는 110 다시 123 다시 456789 신한",
        "dlp.pii.account",
        "계좌는 ***-***-***789 신한",
    ),
    (
        "입금 계좌 일일공에 일이삼에 사오육칠팔구",
        "dlp.pii.account",
        "입금 계좌 ***-***-***789",
    ),
    (
        "사업자번호 124 다시 81 다시 00998",
        "dlp.pii.brn",
        "사업자번호 124-**-*****",
    ),
    (
        "사업자는 일이사 다시 팔일 다시 공공구구팔 입니다",
        "dlp.pii.brn",
        "사업자는 124-**-***** 입니다",
    ),
];

#[test]
fn groups_joined_by_a_word_for_the_hyphen_are_masked() {
    let f = everything();
    let mut wrong = Vec::new();
    for (text, rule, masked) in JOINED {
        let n = text.chars().count();
        for size in [1, 5, 32, n] {
            let r = run(&f, text, size);
            if r.text != *masked || r.findings.len() != 1 || !r.has(rule) {
                wrong.push(format!("{size}: {text:?} -> {:?} {:?}", r.text, r.kinds()));
                break;
            }
        }
        // two chunks, split at every place
        for (i, _) in text.char_indices() {
            let mut insp = f.create(&ctx()).unwrap();
            let out = [insp.feed(&text[..i]), insp.feed(&text[i..]), insp.finish()];
            let out: String = out.iter().map(|o| o.emit_text.as_str()).collect();
            if out != *masked {
                wrong.push(format!("split at {i}: {text:?} -> {out:?}"));
                break;
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_request_side_reads_joined_groups_too() {
    let cfg: PromptDlpConfig =
        serde_yaml::from_str(&format!("enabled: true\nsecrets: null\n{EVERY_PII_KIND}")).unwrap();
    let dlp = PromptDlp::from_config(&cfg).unwrap().unwrap();
    let mut wrong = Vec::new();
    for (text, rule, masked) in JOINED {
        let mut out = text.to_string();
        let found = dlp.scan(text);
        for m in found.iter().rev() {
            out.replace_range(m.span.clone(), &m.replacement);
        }
        if out != *masked || found.len() != 1 || found[0].finding.rule_id != *rule {
            wrong.push(format!("{text:?} -> {out:?} {found:?}"));
        }
    }
    for s in BENIGN.iter().chain(JOINED_BENIGN) {
        let found = dlp.scan(s);
        if !found.is_empty() {
            wrong.push(format!("{s:?} -> {found:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The same words and the comma between numbers, for their ordinary
/// meaning.
const JOINED_BENIGN: &[&str] = &[
    "3에 4를 더하면 7, 7에 2를 곱하면 14입니다",
    "2024년에 1200에서 3400으로, 2025년에 5600으로 늘었다",
    "010에 전화했다가 다시 02에 전화했다",
    "010에 다시 1234번, 02에 다시 5678번을 눌렀다",
    "2024년 12월 15일에 1200원, 12월 16일에 3400원",
    "사과 3개에 2000원, 5개에 3000원, 10개에 5000원",
    "010, 1234, 5678, 9012",
    "9, 010, 1234, 5678",
    "01, 1920, 1664",
    "01에 1920에 1664",
    "버전 1.2.3에 12.0.1의 2배, 10.15에 11.2",
    "12의 345의 6789는 없는 말이다",
    "1200의 3400의 5600의 7800",
    "100에 200에 3000을 더하고 다시 400을 더한다",
    "하나에 둘에 셋에 넷에 다섯에 여섯에 일곱에 여덟에 아홉",
    "이에 일이 다시 이사에 사이의 일이 다시 오이에 이르렀다",
    "공이 이천에 삼천에 사천의 값이다",
    "한 번 다시 두 번 다시 세 번 다시 네 번",
    "다시 1234 다시 5678 다시 9012 다시 3456",
    "점수는 10, 200, 3000, 40000 순",
    "지역번호 02, 031, 0505, 070",
    "지역번호 02, 031, 0505",
    "값 01, 012, 0123, 01234",
    "코드 000, 001, 010, 1100, 1010",
    "우편번호 06236에 12345의 67890",
    "2021, 2022, 2023, 2024, 2025년",
    "합계 1,234,567 원과 12,345,678 원",
    "좌표 (010, 120, 37), 단가 4500, 5100, 5200, 5300",
    "카드 5100, 5200, 5300, 5400 포인트",
    "900101에 1234567개를 팔았다",
    "입금 1200에 3400, 출금 5600의 7800",
    "은행에 110에 123에 400",
    "입금 1200에 3400에 5600",
    "값 36087에 76119에 59779에 2",
    "range 010 to 1234, dash 5678, and 02 hyphens",
    "사업자 124에 81의 00997",
];

#[test]
fn ordinary_text_with_joining_words_is_left_alone() {
    let f = everything();
    let mut wrong = Vec::new();
    for s in JOINED_BENIGN {
        let r = run_all(&f, s);
        if r.text != *s {
            wrong.push(format!("{s:?} -> {:?} {:?}", r.text, r.kinds()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// How often numbers joined by the words and the comma for their ordinary
/// meaning pass for a personal number.
#[test]
fn collisions_of_joining_words_on_made_up_text() {
    let n = 4_000;
    let pick = |r: &mut Rng, of: &[&str]| of[r.below(of.len())].to_string();
    let number = |r: &mut Rng| {
        let len = 1 + r.below(5);
        (1 + r.below(9)).to_string() + &r.string(b"0123456789", len - 1)
    };
    // sentences: an amount with or without a counter, a word, the next one
    let counters = [
        "", "", "", "원", "개", "명", "년", "월", "일", "번", "시", "호",
    ];
    let words = [
        "에 ",
        "에 ",
        "의 ",
        "에서 ",
        " 다시 ",
        "에 다시 ",
        ", ",
        ", ",
        "을 ",
        "로 ",
        " 대시 ",
        " ",
        "-",
    ];
    let sentence = |r: &mut Rng, numeral: bool| {
        let mut s = pick(r, &["값은 ", "입금 ", "은행 ", "번호 ", "주민번호 ", "총 "]);
        for _ in 0..8 {
            let d = number(r);
            s += &if numeral && d.len() == 4 && r.below(2) == 0 {
                places(&d.bytes().map(|b| b - b'0').collect::<Vec<_>>())
            } else if numeral {
                d.bytes().map(|b| SINO[usize::from(b - b'0')]).collect()
            } else {
                d
            };
            s += &pick(r, &counters);
            s += &pick(r, &words);
        }
        s
    };
    let r = rate("amounts and joining words", n, |r| sentence(r, false));
    assert!(r < 1.0, "{r}");
    let r = rate("the same in numerals", n, |r| sentence(r, true));
    assert!(r < 1.0, "{r}");
    // the same word throughout, as no sentence has it
    for w in ["에 ", "의 ", " 다시 ", " dash ", ", "] {
        let row = |r: &mut Rng, label: &str, k: usize| {
            let row: Vec<String> = (0..k).map(|_| number(r)).collect();
            format!("{label} {} 이다", row.join(w))
        };
        let r = rate(&format!("rows joined by {w:?}"), n, |r| {
            let k = 2 + r.below(4);
            row(r, "값", k)
        });
        assert!(r < 1.0, "{w}: {r}");
        let r = rate(&format!("  after a bank, {w:?}"), n, |r| row(r, "은행", 3));
        assert!(
            r < if w.trim().chars().count() == 1 {
                2.0
            } else {
                15.0
            },
            "{w}: {r}"
        );
    }
    // numbers padded with zeros
    let padded = |r: &mut Rng, w: &str| {
        let row: Vec<String> = (0..3 + r.below(3))
            .map(|_| {
                let len = 2 + r.below(3);
                r.string(b"0123456789", len)
            })
            .collect();
        format!("값 {} 이다", row.join(w))
    };
    for w in [", ", ",", "에 ", " 다시 ", "-", " "] {
        let r = rate(&format!("padded rows joined by {w:?}"), n, |r| padded(r, w));
        assert!(r < 20.0, "{w}: {r}");
    }
    // four groups of four digits: the comma is not read in cards, the
    // words pass as often as a hyphen does
    for (w, limit) in [(", ", 0.1), ("에 ", 45.0), (" 다시 ", 45.0), ("-", 45.0)] {
        let r = rate(&format!("4-4-4-4 digits joined by {w:?}"), n, |r| {
            let row: Vec<String> = (0..4).map(|_| r.string(b"0123456789", 4)).collect();
            format!("값 {} 이다", row.join(w))
        });
        assert!(r < limit, "{w}: {r}");
    }
}

/// Any chunking of text made of numerals, digits and joining words gives
/// the output of the whole text.
#[test]
fn joined_groups_are_read_alike_in_every_chunking() {
    let f = factory(EVERY_PII_KIND);
    let pieces = [
        "010",
        "공일공",
        "02",
        "공이",
        "1234",
        "일이삼사",
        "5678",
        "오육칠팔",
        "345국",
        "삼사오",
        "900101",
        "1234568",
        "구공공일공일",
        "일이삼사오육팔",
        "4532",
        "0151",
        "1283",
        "0366",
        "110",
        "123",
        "456789",
        "계좌 ",
        "주민번호 ",
        "124",
        "81",
        "00998",
        "이",
        "일",
        "사이",
        "천이백",
        "번호는",
        "입니다 ",
        "3",
    ];
    let words = [
        " ",
        " ",
        "-",
        " 다시 ",
        " 다시 ",
        "다시",
        "에 ",
        "에 ",
        "의 ",
        ", ",
        ", ",
        " 하이픈 ",
        " dash ",
        "",
        "   ",
        "  에   ",
        "    ",
        "\n",
    ];
    let mut r = Rng(11);
    let (mut found, mut wrong) = (0, Vec::new());
    for _ in 0..1500 {
        let mut s = String::new();
        for _ in 0..3 + r.below(40) {
            s += pieces[r.below(pieces.len())];
            s += words[r.below(words.len())];
        }
        let whole = run(&f, &s, usize::MAX);
        found += whole.findings.len();
        for n in [1, 5, 32] {
            let out = run(&f, &s, n).text;
            if out != whole.text {
                wrong.push(format!("{n}: {s:?}\n   {:?}\n   {out:?}", whole.text));
                break;
            }
        }
    }
    println!("{found} findings, {} texts differ", wrong.len());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A number at the start of a long run is not held until the run ends.
#[test]
fn what_is_held_of_a_long_run_is_bounded() {
    let f = factory(EVERY_PII_KIND);
    let (mut base, mut worst) = (None, 0);
    for (name, head, more) in [
        // (what the other checks hold of any text)
        ("prose", "번호 ", "그리고 다시 이야기에 "),
        ("numerals", "공일공 일이삼사 오육칠팔 ", "일이 "),
        (
            "native numerals",
            "공일공 일이삼사 오육칠팔 ",
            "하나 - 둘 - ",
        ),
        ("words", "공일공 다시 일이삼사 다시 오육칠팔 ", "일이 다시 "),
        ("digits and words", "010 다시 1234 다시 5678 ", "12에 "),
        ("digits", "010-1234-5678 ", "12 "),
    ] {
        let r = run(&f, &format!("{head}{}", more.repeat(4000)), 32);
        println!("{name:<20} at most {} chars held, {:?}", r.held, r.kinds());
        base = base.or(Some(r.held));
        worst = worst.max(r.held);
    }
    assert!(worst <= base.unwrap_or(0) + 200, "{base:?} {worst}");
}
