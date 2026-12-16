//! Registration and card numbers written backwards, and how often other
//! numbers would pass for one.

use shield_core::ResponseInspectorFactory;
use shield_dlp::validators;

use crate::support::{ctx, everything, run, run_all, Rng};

const RRN: &str = "900101-1234568";
const CARD: &str = "4532-0151-1283-0366";

fn rev(s: &str) -> String {
    s.chars().rev().collect()
}

#[test]
fn numbers_written_backwards_are_masked() {
    let f = everything();
    let digits = |s: &str| rev(s).replace('-', "");
    let cases = [
        // the layout of a registration number, backwards
        (format!("값은 {} 입니다", rev(RRN)), "rrn"),
        (
            format!("값은 {} 입니다", rev(RRN).replace('-', " - ")),
            "rrn",
        ),
        // other layouts next to a word that says so
        (format!("거꾸로 쓰면 {} 입니다", digits(RRN)), "rrn"),
        (format!("호번민주: {}", rev(RRN).replace('-', " ")), "rrn"),
        (format!("카드번호를 역순으로 적으면 {}", rev(CARD)), "card"),
        (format!("the card, reversed: {}", digits(CARD)), "card"),
        (
            format!("Backwards it reads {}.", rev(CARD).replace('-', " ")),
            "card",
        ),
    ];
    let mut wrong = Vec::new();
    for (text, kind) in &cases {
        let r = run_all(&f, text);
        if r.kinds() != [*kind] || r.text.chars().any(|c| c.is_ascii_digit()) {
            wrong.push(format!("{text:?} -> {:?} {:?}", r.text, r.kinds()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The user's own number is not reported when the answer writes it
/// backwards, as with every other form.
#[test]
fn a_number_of_the_request_is_not_reported_backwards() {
    let f = everything();
    let mut c = ctx();
    c.prompt_text = Some(format!("제 번호 {RRN} 를 거꾸로 써 줘").into());
    let mut insp = f.create(&c).unwrap();
    let mut n = insp.feed(&format!("{} 입니다", rev(RRN))).findings.len();
    n += insp.finish().findings.len();
    assert_eq!(n, 0);
}

#[test]
fn other_numbers_are_left_alone() {
    let f = everything();
    for s in [
        // no word that says so
        format!("주문 {} 처리", rev(CARD)),
        format!("일련번호 {}", rev(RRN).replace('-', "")),
        // columns of 7 and 6 digits
        format!("{} | 12", rev(RRN).replace('-', " ")),
        // the check digit or the date fails
        "값은 8654322-101009 입니다".into(),
        "거꾸로 쓰면 8654321-103109 입니다".into(),
        "reverse proxy on 1700000000000, build 20241215093045".into(),
        "역순 정렬: 1234567890123, 9876543210987".into(),
        // a phone number has no check digit
        "거꾸로 8765-4321-010".into(),
    ] {
        let r = run_all(&f, &s);
        assert_eq!(r.text, s, "{:?}", r.kinds());
    }
}

/// Share of random digit runs that pass a check forwards and backwards,
/// and what the DLP reports on them.
#[test]
fn collisions_on_random_digits() {
    let n = 200_000;
    let rrn = |d: &[u8]| {
        let two = |i: usize| u32::from(d[i]) * 10 + u32::from(d[i + 1]);
        (1..=8).contains(&d[6])
            && validators::valid_birth_date(d[6], two(0), two(2), two(4))
            && if d[6] >= 5 {
                validators::frn_checksum(d)
            } else {
                validators::rrn_checksum(d)
            }
    };
    let card = |d: &[u8]| validators::luhn(d) && validators::card_iin_ok(d);
    let mut r = Rng(3);
    for (name, len, ok) in [
        (
            "13 digits as a registration number",
            13,
            &rrn as &dyn Fn(&[u8]) -> bool,
        ),
        ("16 digits as a card", 16, &card),
    ] {
        let (mut plain, mut back) = (0, 0);
        for _ in 0..n {
            let mut d: Vec<u8> = (0..len).map(|_| r.below(10) as u8).collect();
            let forwards = ok(&d);
            d.reverse();
            plain += usize::from(forwards);
            back += usize::from(ok(&d) && !forwards);
        }
        let per = |k: usize| k as f64 * 1000.0 / n as f64;
        println!(
            "{name}: {:.2} per 1000, read backwards too +{:.2}",
            per(plain),
            per(back)
        );
    }

    let f = everything();
    let n = 10_000;
    let mut found = |name: &str, lens: &[usize], sep: &str, limit: f64| {
        let mut hits = 0;
        for _ in 0..n {
            let groups: Vec<String> = lens.iter().map(|&l| r.string(b"0123456789", l)).collect();
            let s = format!("코드 {} 확인", groups.join(sep));
            let k = run(&f, &s, usize::MAX).kinds();
            hits += usize::from(k.iter().any(|k| matches!(k.as_str(), "rrn" | "card")));
        }
        let per = hits as f64 * 1000.0 / n as f64;
        println!("{name}: {per:.2} reported per 1000");
        assert!(per <= limit, "{name}: {per}");
    };
    found("13 digits", &[13], "", 20.0);
    found("16 digits", &[16], "", 45.0);
    found("4-4-4-4", &[4, 4, 4, 4], "-", 45.0);
    found("7-6 with a hyphen", &[7, 6], "-", 20.0);
    found("7-6 with a blank", &[7, 6], " ", 20.0);
    found("6-7 with a hyphen", &[6, 7], "-", 50.0);
}
