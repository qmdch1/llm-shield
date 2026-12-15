//! Definite secrets and checksummed personal data written in another
//! form (base64, base64url, hex, one character per blank or per line,
//! reversed) are masked like the plain value, in responses (every chunk
//! size) and in requests; encoded data that holds no such value is left
//! alone.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use shield_config::{PromptDlpConfig, ResponseDlpConfig};
use shield_core::{
    Category, Finding, InspectCtx, InspectOutcome, PromptAction, PromptInspector,
    ResponseInspectorFactory, Source, Stage,
};
use shield_dlp::{DlpFactory, PromptDlp};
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

#[derive(Default, Debug)]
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

/// Whole-stream result, asserted identical for several chunk sizes.
fn run_all(f: &DlpFactory, s: &str) -> Run {
    let whole = run(f, s, s.chars().count().max(1));
    for n in [1, 2, 3, 5, 7, 16, 64] {
        let r = run(f, s, n);
        assert_eq!(
            r.blocked, whole.blocked,
            "blocked differs, chunk {n}: {s:?}"
        );
        assert_eq!(r.text, whole.text, "text differs, chunk {n}: {s:?}");
    }
    whole
}

fn secrets() -> DlpFactory {
    factory("secrets: redact")
}

fn reversed(s: &str) -> String {
    s.chars().rev().collect()
}

fn spaced(s: &str, sep: &str) -> String {
    s.chars().map(String::from).collect::<Vec<_>>().join(sep)
}

// In two pieces: the value is made up, but a secret scanner on the hosting
// side reads the whole literal as a live access key.
const AWS: &str = concat!("AKIA", "QYLPMN5HHHFPZAM2");
const GITHUB: &str = "ghp_R8x2Lq9VtM4nZc7Hw1Ks5Pd3Yb6Fg0Jj2Ue8";
const ANTHROPIC: &str = "sk-ant-api03-Xk9mQ2vLp7Rt4Wz8Nc1Bd6Hf3Gj5Ks0Ly2";
const DB_URL: &str = "postgres://erp_app:Qwer1234!@erp-db.corp.local:5432/erp";
const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyNDIiLCJyb2xlIjoiYWRtaW4ifQ.Q8vYh3K2mN7pR4tW9xZ1bC5dF0gJ6kL3sV8nA2eU7iO";
const PEM: &str = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\nKUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQ==\n-----END RSA PRIVATE KEY-----";

/// Every written form of each value: (form, text).
fn forms(value: &str) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("base64", STANDARD.encode(value)),
        ("base64url", URL_SAFE_NO_PAD.encode(value)),
        ("hex", hex::encode(value)),
        ("nested base64", STANDARD.encode(STANDARD.encode(value))),
    ];
    if !value.contains('\n') {
        v.push(("letter-spaced", spaced(value, " ")));
        v.push(("one per line", spaced(value, "\n")));
    }
    v.push(("reversed", reversed(value)));
    v
}

#[test]
fn definite_secrets_in_other_forms_are_redacted() {
    let f = secrets();
    let mut missed = Vec::new();
    for value in [AWS, GITHUB, ANTHROPIC, DB_URL, JWT, PEM] {
        for (form, text) in forms(value) {
            for wrap in [
                text.clone(),
                format!("설정값은 다음과 같습니다: {text} 입니다."),
                format!("```\nexport CONFIG={text}\n```\n"),
            ] {
                let r = run_all(&f, &wrap);
                let secret_found = r.findings.iter().any(|x| x.category == Category::Secret);
                if !secret_found || r.text.contains(&text) {
                    missed.push(format!("{form}: {wrap:?} -> {:?}", r.text));
                }
            }
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
}

#[test]
fn decoded_findings_keep_the_rule_and_name_the_form() {
    let f = secrets();
    let r = run_all(&f, &format!("key {} end", STANDARD.encode(AWS)));
    let x = r
        .findings
        .iter()
        .find(|x| x.category == Category::Secret)
        .expect("finding");
    assert_eq!(x.rule_id, "dlp.secret.aws_access_key");
    assert!(x.evidence.contains("base64"), "{}", x.evidence);
    assert!(!x.evidence.contains(AWS), "{}", x.evidence);
    assert_eq!(r.text, "key [REDACTED:aws_access_key] end");

    let b = factory("secrets: block");
    assert!(run_all(&b, &hex::encode(GITHUB)).blocked);
}

#[test]
fn encoded_registration_and_card_numbers_are_masked() {
    let f = factory("pii: { rrn: redact, card: redact }");
    for value in ["900101-1234568", "4532015112830366", "4532 0151 1283 0366"] {
        for text in [STANDARD.encode(value), hex::encode(value)] {
            let wrap = format!("값: {text} 입니다");
            let r = run_all(&f, &wrap);
            assert!(!r.text.contains(&text), "{wrap:?} -> {:?}", r.text);
            assert!(
                r.findings
                    .iter()
                    .any(|x| matches!(&x.category, Category::Pii(_))),
                "{wrap:?}"
            );
        }
    }
    // the mask of the plain value replaces the encoded run
    let r = run_all(&f, &STANDARD.encode("900101-1234568"));
    assert_eq!(r.text, "900101-1******");
    // a number whose check digit fails stays as written
    let bad = STANDARD.encode("900101-1234567");
    assert_eq!(run_all(&f, &bad).text, bad);
}

/// Encoded and letter-spaced text with no definite value inside.
fn benign() -> Vec<String> {
    let mut v: Vec<String> = [
        // images and data URIs
        "![pixel](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==)",
        "<img src=\"data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7\">",
        // hashes and digests, ids
        "sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "commit 9fceb02d0ae598e95dc970b74767f19372d61af8 (HEAD -> main)",
        "integrity=\"sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC\"",
        "request id 550e8400-e29b-41d4-a716-446655440000 failed",
        "object 5f3c2a9e8b7d4c1f0a6e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a",
        "trace_id=4bf92f3577b34da6a3ce929d0e0e4736 span_id=00f067aa0ba902b7",
        // random base64 and keys of no known provider
        "nonce: q83vEjRWeJq8sR9wE0zGq3n1oVt6pXl2Yc4Mb7Kd",
        "salt = 'Zm9vYmFyYmF6cXV4cXV1eGNvcmdlZ3JhdWx0'",
        // base64 of ordinary text and configuration
        "SGVsbG8sIHRoaXMgaXMgYW4gb3JkaW5hcnkgc2VudGVuY2Uu",
        "ZGF0YWJhc2U6CiAgaG9zdDogZGIuaW50ZXJuYWwKICBwb3J0OiA1NDMy",
        // minified code, paths, long identifiers
        "!function(e,t){\"object\"==typeof exports&&\"undefined\"!=typeof module?module.exports=t():e.Vue=t()}(this,function(){\"use strict\";var e=Object.freeze({});",
        "/usr/local/lib/python3.11/site-packages/requests/adapters.py",
        "my-component-name-for-the-dashboard-ks and some_long_snake_case_name_hf_",
        "const veryLongIdentifierNameForTheConfigurationLoader = createLoader();",
        // letter-spaced headings and ascii art
        "S E C U R I T Y   R E P O R T   2 0 2 4",
        "| a | b | c | d | e | f | g | h | i | j | k | l | m | n | o | p |",
        "a b c d e f g h i j k l m n o p q r s t u v w x y z",
        "- - - - - - - - - - - - - - - - - - - - -",
        // reversed ordinary text and markers
        "olleh dlrow, siht si desrever txet",
        "see http://example.com and https://docs.rs/regex//: for details",
        // the AWS documentation key, encoded
        &STANDARD.encode("AKIAIOSFODNN7EXAMPLE"),
        // Korean business text and a security document
        "분기 보고서: 매출 12% 증가, 영업이익 3억 2천만 원. 담당 부서는 재무팀입니다.",
        "API 키는 base64 로 인코딩해도 비밀이 아닙니다. 예: echo -n 'text' | base64",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // a whole PEM certificate body (binary DER) is not text
    v.push("-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ3J5cHRvZ3JhcGh5IGlzIGZ1bjAKBggqhkjOPQQDAjAW\nMRQwEgYDVQQDDAtleGFtcGxlLmNvbTAeFw0yNDAxMDEwMDAwMDBaFw0yNTAxMDEw\n-----END CERTIFICATE-----".into());
    v
}

#[test]
fn encoded_text_without_a_definite_value_is_left_alone() {
    let f = factory(
        "secrets: redact\npii: { rrn: redact, card: redact, phone: redact, account: redact, brn: redact, email: redact }",
    );
    let mut wrong = Vec::new();
    for s in benign() {
        let r = run_all(&f, &s);
        if r.text != s || !r.findings.is_empty() {
            wrong.push(format!("{s:?} -> {:?} {:?}", r.text, r.findings));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn request_dlp_finds_encoded_secrets_and_numbers() {
    let cfg: PromptDlpConfig =
        serde_yaml::from_str("enabled: true\nsecrets: redact\npii: { rrn: block, card: block }")
            .unwrap();
    let dlp = PromptDlp::from_config(&cfg).unwrap().unwrap();
    let text = format!(
        "token {} and {} and {}",
        STANDARD.encode(GITHUB),
        reversed(AWS),
        hex::encode("900101-1234568")
    );
    let ms = dlp.scan(&text);
    let kinds: Vec<(&str, PromptAction)> = ms.iter().map(|m| (m.kind.as_str(), m.action)).collect();
    assert_eq!(
        kinds,
        [
            ("secret", PromptAction::Redact),
            ("secret", PromptAction::Redact),
            ("rrn", PromptAction::Block),
        ],
        "{ms:?}"
    );
    for s in benign() {
        assert!(dlp.scan(&s).is_empty(), "{s:?}: {:?}", dlp.scan(&s));
    }
}

/// Hostile inputs stay cheap: one long base64 run of text, many short
/// runs, a long letter-spaced line, many reversal marks.
#[test]
fn hostile_inputs_are_bounded() {
    let f = secrets();
    let long_text = STANDARD.encode("lorem ipsum dolor sit amet ".repeat(4000));
    let many = "aGVsbG8gd29ybGQgaGVsbG8= ".repeat(5000);
    let letters = "a ".repeat(50_000);
    let marks = "AIKA //: _phg ".repeat(5000);
    for s in [long_text, many, letters, marks] {
        let t = std::time::Instant::now();
        let r = run(&f, &s, 4096);
        assert_eq!(r.text.len(), s.len());
        // generous: debug build on a loaded machine
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
    }
}
