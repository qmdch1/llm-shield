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
