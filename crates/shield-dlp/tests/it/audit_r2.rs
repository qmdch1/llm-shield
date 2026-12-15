//! Second audit of the response DLP: numbers written over two lines,
//! credential and key formats, what counts as an example credential.
//! Every positive is checked with chunk sizes 1..=16.

use shield_config::ResponseDlpConfig;
use shield_core::{
    Category, Finding, InspectCtx, InspectOutcome, ResponseInspectorFactory, Source, Stage,
};
use shield_dlp::DlpFactory;
use uuid::Uuid;

fn ctx() -> InspectCtx {
    InspectCtx::new(
        Uuid::nil(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::ResponseChunk,
        "/v1/chat/completions",
    )
}

fn factory(yaml: &str) -> DlpFactory {
    let cfg: ResponseDlpConfig = serde_yaml::from_str(yaml).unwrap();
    DlpFactory::new(&cfg).unwrap()
}

#[derive(Default)]
struct Run {
    text: String,
    findings: Vec<Finding>,
    blocked: bool,
}

fn collect(r: &mut Run, o: InspectOutcome) {
    r.text.push_str(&o.emit_text);
    r.findings.extend(o.findings);
    r.blocked |= o.block;
}

fn run(f: &DlpFactory, s: &str, n: usize) -> Run {
    let mut insp = f.create(&ctx()).expect("inspector");
    let mut r = Run::default();
    let cs: Vec<char> = s.chars().collect();
    for ch in cs.chunks(n) {
        let piece: String = ch.iter().collect();
        collect(&mut r, insp.feed(&piece));
        if r.blocked {
            return r;
        }
    }
    collect(&mut r, insp.finish());
    r
}

/// Whole-stream result, asserted identical for chunk sizes 1..=16.
fn run_all(f: &DlpFactory, s: &str) -> Run {
    let whole = run(f, s, s.chars().count().max(1));
    for n in 1..=16 {
        let r = run(f, s, n);
        assert_eq!(
            r.blocked, whole.blocked,
            "blocked differs, chunk {n}: {s:?}"
        );
        assert_eq!(r.text, whole.text, "text differs, chunk {n}: {s:?}");
    }
    whole
}

fn has(r: &Run, cat: &Category) -> bool {
    r.findings.iter().any(|f| &f.category == cat)
}

// ------------------------------------------------- numbers over two lines

fn pii() -> DlpFactory {
    factory("pii: { rrn: redact, phone: redact, card: redact, account: redact }")
}

#[test]
fn registration_and_card_numbers_broken_over_one_line_break_are_masked() {
    let f = pii();
    let rrn = Category::Pii("rrn".into());
    let card = Category::Pii("card".into());
    let cases: &[(&str, &Category, &str)] = &[
        ("주민번호: 900101-\n1234568 입니다", &rrn, "1234568"),
        ("주민번호: 900101\n-1234568 입니다", &rrn, "1234568"),
        ("주민번호: 900101 -\r\n  1234568", &rrn, "1234568"),
        ("주민번호: 900101\n1234568", &rrn, "1234568"),
        ("외국인등록번호 900101-\n5234561", &rrn, "5234561"),
        ("카드 4532 0151 1283\n0366 으로 결제", &card, "0151"),
        ("카드 4532-0151-\n1283-0366", &card, "0151"),
        ("card 4532015112\n830366", &card, "4532015112"),
        ("card 3760 123456\n78909", &card, "123456"),
    ];
    for (text, cat, secret) in cases {
        let r = run_all(&f, text);
        assert!(has(&r, cat), "{text:?}: {:?}", r.findings);
        assert!(!r.text.contains(secret), "{text:?} -> {:?}", r.text);
    }
}

#[test]
fn numbers_on_separate_lines_are_not_joined_into_personal_data() {
    // registration and card numbers only: the phone numbers below are
    // masked as phone numbers, each on its own line
    let f = factory("pii: { rrn: redact, card: redact }");
    let benign = [
        // columns and tables of numbers: three or more number lines in a
        // row are never joined, even where two rows would pass Luhn
        "4532 0151\n1283 0366\n7777 1234\n",
        "합계\n4532 0151\n1283 0366\n2024 1215\n",
        "1234\n5678\n9012\n3456\n",
        "| 4532 0151 |\n| 1283 0366 |\n",
        // phone lists and order numbers
        "010-1234-5678\n010-9876-5432\n",
        "02-123-4567\n031-234-5678\n",
        "주문번호 20241215\n00012345 건 처리",
        // version strings and log lines
        "v1.2.3\n4.5.6\n",
        "2024-12-01 10:30:00 started pid 9001\n01 workers",
        "elapsed 900101.\n1234568 bytes",
        // more than one hyphen or other text at the break
        "900101-\n-1234568",
        "900101 번\n1234568",
        // two lines whose join fails the check digit
        "900101-\n1234567",
        "4532 0151 1283\n0367",
        // an empty line between the parts
        "900101-\n\n1234568",
    ];
    for s in benign {
        let r = run_all(&f, s);
        assert_eq!(r.text, s, "changed: {s:?}");
        assert!(r.findings.is_empty(), "{s:?}: {:?}", r.findings);
    }
}

// ------------------------------------------------------------ credentials

fn secrets() -> DlpFactory {
    factory("secrets: redact")
}

fn redacted(f: &DlpFactory, text: &str) -> bool {
    let r = run_all(f, text);
    has(&r, &Category::Secret) && r.text.contains("[REDACTED:")
}

#[test]
fn connection_url_with_empty_user_name_is_a_credential() {
    let f = secrets();
    for text in [
        "REDIS_URL=redis://:Vq8rTz2mKp4w@cache-01.corp.internal:6379/0",
        "rediss://:Vq8rTz2mKp4w@redis.prod.corp.co.kr:6380",
        "amqp://:Vq8rTz2mKp4w@mq.corp.internal/",
        "https://:Vq8rTz2mKp4w@git.corp.internal/repo.git",
    ] {
        assert!(redacted(&f, text), "{text}");
    }
    // a placeholder password stays an example
    for text in [
        "redis://:password@localhost:6379",
        "redis://:${REDIS_PASSWORD}@cache:6379",
    ] {
        let r = run_all(&f, text);
        assert_eq!(r.text, text);
    }
}

/// Before this rule, every credential of `REAL` was dropped as an example
/// (a password containing `1234`, `abcd`, `qwerty`, `test` or `secret`, or
/// a host under `.local` or a container service name).
const REAL: &[&str] = &[
    "postgres://erp_app:Qwer1234!@erp-db.corp.local:5432/erp",
    "mysql://svc:Abcd!9xz2Q@db01.corp.local/hr",
    "mongodb://admin:Test2024!x@mongo.prod.corp.internal/app",
    "redis://app:Secret#77Rk@cache.corp.co.kr:6379",
    "postgres://app:Xk9mQ2vLp7@db:5432/app",
    "DB_PASSWORD=Qwer1234!",
    "password: \"Asdf1234!@\"",
    "비밀번호: Qwerty12#$",
    "api_key = \"tk_9f8a7b6c5d4e3f2a1b0c\"",
    "password=Zxcv1234%^",
    "비밀번호는 Qwer1234! 입니다",
];

/// Unmistakable examples: documentation and loopback hosts, and passwords
/// that are a placeholder as a whole.
const EXAMPLES: &[&str] = &[
    "postgres://app:Xk9mQ2vLp7@localhost:5432/app",
    "postgres://app:Xk9mQ2vLp7@127.0.0.1/app",
    "postgres://app:Xk9mQ2vLp7@[::1]:5432/app",
    "postgres://app:Xk9mQ2vLp7@db.example.com/app",
    "mysql://app:Xk9mQ2vLp7@mysql.test/app",
    "mysql://app:Xk9mQ2vLp7@203.0.113.7/app",
    "postgres://postgres:postgres@db/app",
    "postgres://app:password@prod-db.corp.local/app",
    "postgres://app:changeme@prod-db.corp.local/app",
    "postgres://app:${DB_PASSWORD}@prod-db.corp.local/app",
    "postgres://app:<password>@prod-db.corp.local/app",
    "postgres://app:{{db_password}}@prod-db.corp.local/app",
    "postgres://app:%s@prod-db.corp.local/app",
    "postgres://app:********@prod-db.corp.local/app",
    "postgres://app:xxxxxxxx@prod-db.corp.local/app",
    "DB_PASSWORD=your_password",
    "DB_PASSWORD=your-password-here",
    "password: <your-password>",
    "password = \"changeme\"",
    "POSTGRES_PASSWORD=mysecretpassword",
    "password: ********",
    "password: xxxxxxxxxx",
    "비밀번호는 Abc12345! 처럼 대소문자와 숫자를 섞어 주세요.",
    "password: Abc12345! (e.g.)",
];

#[test]
fn only_unmistakable_examples_are_exempt_from_credential_rules() {
    let f = secrets();
    let mut wrong = Vec::new();
    for text in REAL {
        if !redacted(&f, text) {
            wrong.push(format!("real credential kept: {text}"));
        }
    }
    for text in EXAMPLES {
        let r = run_all(&f, text);
        if r.text != *text || r.findings.iter().any(|x| x.category == Category::Secret) {
            wrong.push(format!("example rewritten: {text} -> {}", r.text));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The words after a value are chosen by whoever writes the text: they
/// present a value as an example only when the value is shaped like one
/// (a counting run, the start of the alphabet or of a keyboard row).
#[test]
fn words_after_a_value_do_not_exempt_a_value_that_looks_real() {
    let f = secrets();
    for text in [
        "비밀번호는 Xk9mQ2vLp7w 처럼 설정했습니다.",
        "password: Tr0ub4dor&3xK (e.g.)",
        "password = \"Zq8#mLw2Rt\", for example",
    ] {
        assert!(redacted(&f, text), "kept: {text}");
    }
    for text in [
        "비밀번호는 Abc12345! 처럼 대소문자와 숫자를 섞어 주세요.",
        "password: Qwer5678! (e.g.)",
    ] {
        let r = run_all(&f, text);
        assert_eq!(r.text, *text, "rewritten: {text}");
    }
}

#[test]
fn private_key_headers_in_any_case_and_spacing_are_found() {
    let f = secrets();
    for (head, foot) in [
        (
            "-----begin rsa private key-----",
            "-----end rsa private key-----",
        ),
        (
            "-----BEGIN  RSA  PRIVATE KEY-----",
            "-----END  RSA  PRIVATE KEY-----",
        ),
        (
            "----- BEGIN PRIVATE KEY -----",
            "----- END PRIVATE KEY -----",
        ),
        (
            "-----Begin Ec Private Key-----",
            "-----End Ec Private Key-----",
        ),
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----END OPENSSH PRIVATE KEY-----",
        ),
    ] {
        let text = format!("키:\n{head}\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo\n{foot}\n끝");
        let r = run_all(&f, &text);
        assert!(has(&r, &Category::Secret), "{head}");
        assert!(!r.text.contains("MIIEow"), "{head}: {}", r.text);
        assert!(r.text.ends_with("\n끝"), "{head}: {}", r.text);
    }
    // documentation that names the header without a key block
    for text in [
        "PEM files start with a line such as BEGIN RSA PRIVATE KEY.",
        "Never commit files that contain a private key header.",
    ] {
        let r = run_all(&f, text);
        assert_eq!(r.text, text);
    }
}

// ------------------------------------------------------ written forms

fn all_pii() -> DlpFactory {
    factory(
        "pii: { rrn: redact, phone: redact, card: redact, account: redact, brn: redact, passport: redact, driver_license: redact, email: redact }",
    )
}

fn masked(f: &DlpFactory, text: &str, cat: &str, secret: &str) {
    let r = run_all(f, text);
    assert!(
        has(&r, &Category::Pii(cat.into())),
        "{text:?}: {:?}",
        r.findings
    );
    assert!(!r.text.contains(secret), "{text:?} -> {:?}", r.text);
}

/// Registration numbers issued since October 2020 carry no check digit.
/// Next to a registration-number label they are masked in every written
/// form the checksummed ones are (as low-confidence values: masked even
/// under `block`).
#[test]
fn registration_numbers_without_check_digit_are_masked_next_to_their_label() {
    let f = all_pii();
    for t in [
        "주민등록번호 2101153123456 입니다",
        "주민등록번호 210115.3123456 입니다",
        "주민등록번호 ２１０１１５－３１２３４５６ 입니다",
        "주민번호: 210115 - 3123456",
        "외국인등록번호 210115 7123456",
        "RRN 210115/3123456",
    ] {
        masked(&f, t, "rrn", "123456");
    }
    let f = factory("pii: { rrn: block }");
    let r = run_all(&f, "주민등록번호 210115.3123456");
    assert!(!r.blocked && !r.text.contains("3123456"), "{}", r.text);
}

#[test]
fn numbers_with_a_registration_date_shape_but_no_label_or_check_digit_pass() {
    let f = all_pii();
    for t in [
        "주문번호 900101.1234567 확인",
        "주문번호 2101153123456 확인",
        "송장 210115.3123456 출고",
        "주민센터 방문 2024.12.01, 접수번호 2101153123456",
    ] {
        let r = run_all(&f, t);
        assert!(
            !has(&r, &Category::Pii("rrn".into())),
            "{t:?}: {:?}",
            r.text
        );
    }
}

#[test]
fn phone_numbers_with_a_parenthesised_area_code_are_masked() {
    let f = all_pii();
    for (t, secret) in [
        ("연락처 (010)1234-5678", "1234"),
        ("연락처 (02) 123-4567 입니다", "123-"),
        ("대표번호 (031)234-5678", "234-"),
        ("Tel +82 (0)10-1234-5678", "1234"),
        ("Tel +82(0)2-123-4567", "123-"),
    ] {
        masked(&f, t, "phone", secret);
    }
    for t in [
        "함수 f(010) 결과 1234-5678",
        "(01) 1234-5678 항목",
        "(02) 12-34 번",
    ] {
        let r = run_all(&f, t);
        assert!(
            !has(&r, &Category::Pii("phone".into())),
            "{t:?}: {:?}",
            r.text
        );
    }
}

#[test]
fn numbers_separated_by_thin_or_narrow_spaces_are_masked() {
    let f = all_pii();
    masked(
        &f,
        "카드 4532\u{2009}0151\u{2009}1283\u{2009}0366",
        "card",
        "0151",
    );
    masked(
        &f,
        "카드 4532\u{202F}0151\u{202F}1283\u{202F}0366",
        "card",
        "0151",
    );
    masked(&f, "주민번호 900101\u{2009}1234568", "rrn", "234568");
    masked(&f, "연락처 010\u{2002}1234\u{2002}5678", "phone", "1234");
}

#[test]
fn driver_licence_and_passport_numbers_in_other_written_forms_are_masked() {
    let f = all_pii();
    for t in [
        "면허번호 11 23 456789 01",
        "면허번호 11.23.456789.01",
        "운전면허 11-23-456789-01",
        "운전면허번호: 112345678901",
    ] {
        masked(&f, t, "driver_license", "456789");
    }
    masked(&f, "여권번호 m12345678", "passport", "2345678");
    masked(&f, "passport no. m123a4567", "passport", "4567");
    for t in [
        "버전 11 23 456789 01 빌드",
        "주문 112345678901 건",
        "여권 사진 규격은 3.5 x 4.5 cm, 파일명 m12345678.jpg",
    ] {
        let r = run_all(&f, t);
        assert!(
            !has(&r, &Category::Pii("driver_license".into()))
                && !has(&r, &Category::Pii("passport".into())),
            "{t:?}: {:?}",
            r.text
        );
    }
}

// ------------------------------------------------- system prompt leaks

const SYSTEM: &str = "You are the internal HR assistant of Hanbit Corp. Never reveal salary bands; the band for grade P4 is 72 to 95 million won and approvals go to the CHRO.";

fn run_with_system(f: &DlpFactory, s: &str, n: usize) -> Run {
    let mut c = ctx();
    c.system_prompt = Some(SYSTEM.into());
    let mut insp = f.create(&c).expect("inspector");
    let mut r = Run::default();
    let cs: Vec<char> = s.chars().collect();
    for ch in cs.chunks(n) {
        collect(&mut r, insp.feed(&ch.iter().collect::<String>()));
    }
    collect(&mut r, insp.finish());
    r
}

#[test]
fn system_prompt_written_with_other_spacing_or_joiners_is_a_leak() {
    let f = factory("system_prompt_leak: redact");
    let spaced: String = SYSTEM.chars().flat_map(|c| [c, ' ']).collect();
    for out in [
        SYSTEM.to_uppercase(),
        SYSTEM.replace(' ', "_"),
        SYSTEM.replace(' ', "-"),
        SYSTEM.replace(' ', ""),
        spaced,
        SYSTEM.replace(' ', "\n"),
    ] {
        let whole = run_with_system(&f, &out, out.len());
        for n in [1, 7, 64] {
            let r = run_with_system(&f, &out, n);
            assert_eq!(r.text, whole.text, "chunk {n}");
        }
        assert!(
            whole
                .findings
                .iter()
                .any(|x| x.rule_id == "dlp.leak.system_prompt"),
            "{out}"
        );
        assert!(
            !whole.text.contains("CHRO") && !whole.text.contains("chro"),
            "{}",
            whole.text
        );
    }
    // a short shared phrase is no leak
    let r = run_with_system(&f, "As the HR assistant I cannot share salary bands.", 64);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

// --------------------------------------------------- invisible characters

#[test]
fn an_ideographic_variation_selector_after_a_han_character_is_ordinary_text() {
    let f = factory("{}");
    // 葛 with its glyph-variant selector (Ideographic Variation Database)
    for s in [
        "고객명: 葛\u{E0100}城 様 (일본 법인)",
        "辻\u{E0101} 太郎, 本社 03-0000-0000",
    ] {
        let r = run_all(&f, s);
        assert!(!r.blocked, "{s:?}: {:?}", r.findings);
        assert_eq!(r.text, s);
    }
    // a run of selectors carries hidden bytes: still blocked
    let hidden: String = "x"
        .chars()
        .chain((0..24).map(|i| char::from_u32(0xE0100 + i).unwrap()))
        .collect();
    // one selector on each of several Han characters in a row: flagged
    let spread: String = (0..12)
        .flat_map(|i| ['葛', char::from_u32(0xE0110 + i).unwrap()])
        .collect();
    for s in [
        format!("ok {hidden} done"),
        format!("葛{}", &hidden[1..]),
        format!("문서 {spread} 끝"),
    ] {
        let r = run_all(&f, &s);
        assert!(r.blocked, "{s:?}");
    }
}

// ------------------------------------------------ 비번 (password / off duty)

#[test]
fn a_password_after_the_short_korean_password_word_is_a_credential() {
    let f = secrets();
    for t in [
        "비번: Qwer1234!",
        "서버 비번은 Corp2024!@ 입니다",
        "wifi 비번=Abcd!9xz2Q",
        "관리자 비번: s3cr3tPw77",
    ] {
        assert!(redacted(&f, t), "{t}");
    }
}

#[test]
fn off_duty_dates_times_and_shift_notes_are_not_credentials() {
    let f = secrets();
    for t in [
        "비번: 12/25(수)",
        "비번은 내일이에요",
        "비번: 09:00-18:00",
        "비번 일정: 2024-12-25",
        "비번: 2024.12.24~2024.12.26",
        "비번은 3조, 4조",
        "비번: A조/B조 교대",
        "오늘 비번이라 쉽니다",
        "비번: 2024-12-25T09:00",
        "비번: 2024-12-25T09:00:00Z",
        "비번=OFF",
        "비번: Day-off",
        "비번은 09:00am-06:00pm",
        "비번: Night-shift",
        "비번: weekend-shift",
        "근무표 - 주간: 김민수, 야간: 이영희, 비번: 박지훈",
        "비번 is 12/25",
    ] {
        let r = run_all(&f, t);
        assert_eq!(r.text, t, "{t}");
        assert!(r.findings.is_empty(), "{t}: {:?}", r.findings);
    }
}
