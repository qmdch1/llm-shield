//! Numbers written with Korean numerals in further forms: native numerals,
//! glued to the words around them, mixed with ASCII digits, place values.
//! The syllables are among the commonest in Korean, so most of this file
//! is text that must stay as it is, and a measurement on made-up text.

use shield_dlp::validators;

use crate::support::{everything, run, run_all, Rng};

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
            .any(|k| matches!(k.as_str(), "phone" | "rrn" | "card"))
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
