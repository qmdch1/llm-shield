//! Encoded text is read like plain text: keyword credentials and personal
//! data without a check digit in a run that decodes to text as a whole,
//! base32, Ascii85 between its marks, percent-escapes, ROT13 of values
//! with a fixed mark, and a third encoded layer. A value up to 4096 encoded
//! chars long is found wherever it lies in a longer run, streamed or not.
//! Encoded data that holds no such value is left alone.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use shield_config::PromptDlpConfig;
use shield_core::{PromptAction, PromptInspector};
use shield_dlp::PromptDlp;

use crate::support::{ascii85, base32, everything, factory, percent, rot13, run, run_all, Rng};

const AWS: &str = concat!("AKIA", "QYLPMN5HHHFPZAM2");
const GITHUB: &str = concat!("ghp_", "R8x2Lq9VtM4nZc7Hw1Ks5Pd3Yb6Fg0Jj2Ue8");
const ANTHROPIC: &str = concat!("sk-ant-", "api03-Xk9mQ2vLp7Rt4Wz8Nc1Bd6Hf3Gj5Ks0Ly2");
const DIGITALOCEAN: &str = concat!(
    "dop_v1_",
    "3f9a1c7e5b2d8460f1e3a5c7b9d2f4068a1c3e5f7092b4d6e8fa0c1b3d5e7f92"
);
const DB_URL: &str = "postgres://erp_app:Qwer1234!@erp-db.corp.local:5432/erp";
const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyNDIiLCJyb2xlIjoiYWRtaW4ifQ.Q8vYh3K2mN7pR4tW9xZ1bC5dF0gJ6kL3sV8nA2eU7iO";
const PEM: &str = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\nKUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQ==\n-----END RSA PRIVATE KEY-----";

/// Every encoding of a whole text.
fn encodings(v: &str) -> Vec<(&'static str, String)> {
    let b = STANDARD.encode(v);
    vec![
        ("base64url", URL_SAFE_NO_PAD.encode(v)),
        ("hex", hex::encode(v)),
        ("HEX", hex::encode_upper(v)),
        ("base32", base32(v.as_bytes())),
        ("base32 lower", base32(v.as_bytes()).to_ascii_lowercase()),
        ("ascii85", ascii85(v.as_bytes())),
        ("percent", percent(v)),
        ("base64 twice", STANDARD.encode(&b)),
        ("base64 three times", STANDARD.encode(STANDARD.encode(&b))),
        (
            "hex of base64 of hex",
            hex::encode(STANDARD.encode(hex::encode(v))),
        ),
        ("percent of base64", percent(&b)),
        ("base32 of base64", base32(b.as_bytes())),
        ("base64", b),
    ]
}

#[test]
fn keyword_credentials_in_encoded_text_are_redacted() {
    let f = factory("secrets: redact");
    let mut missed = Vec::new();
    for (value, rule) in [
        ("password=Tr0ub4dor&3x", "generic_high_entropy"),
        ("db:\n  api_key: 9fK2mQ7xLp4VtR8w\n", "generic_high_entropy"),
        ("관리자 비밀번호 Summer2024!Corp", "password_phrase"),
        (
            "{\"client_secret\":\"pW8xL2vQ9nR4tK7mZ3bY\"}",
            "generic_high_entropy",
        ),
    ] {
        let rule = format!("dlp.secret.{rule}");
        assert!(run_all(&f, value).has(&rule), "plain {value:?}");
        for (form, text) in encodings(value) {
            let s = format!("설정: {text} 입니다.");
            let r = run_all(&f, &s);
            if !r.has(&rule) || r.text.contains(&text) {
                missed.push(format!("{form}: {s:?} -> {:?}", r.text));
            }
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
    // the label may stay outside: a Kubernetes secret
    let r = run_all(
        &f,
        &format!("data:\n  password: {}\n", STANDARD.encode("Qwer1234!pw")),
    );
    assert_eq!(
        r.text,
        "data:\n  password: [REDACTED:generic_high_entropy]\n"
    );
    assert!(
        run_all(
            &factory("secrets: block"),
            &STANDARD.encode("password=Tr0ub4dor&3x")
        )
        .blocked
    );
}

#[test]
fn personal_data_without_check_digit_in_encoded_text_is_masked() {
    let f = everything();
    let mut missed = Vec::new();
    for (value, kind) in [
        ("010-1234-5678", "phone"),
        ("01012345678", "phone"),
        ("연락처 02-123-4567", "phone"),
        ("hong.gildong@corp.co.kr", "email"),
        ("국민은행 계좌 110-123-456789", "account"),
        ("사업자 124-81-00998", "brn"),
        ("여권번호 M12345678", "passport"),
        ("면허 11-12-345678-90", "driver_license"),
        ("담당자: 홍길동", "name"),
        ("서울특별시 강남구 테헤란로 152 3층", "address"),
        ("| 성명 |\n|---|\n| 홍길동 |\n", "name"),
        ("900101-1234568", "rrn"),
        ("주민등록번호 900101-1234567", "rrn"),
        ("4539 5787 6362 1486", "card"),
        ("공일공 일이삼사 오육칠팔", "phone"),
    ] {
        assert!(
            run_all(&f, value).kinds().iter().any(|k| k == kind),
            "plain {value:?}"
        );
        for (form, text) in encodings(value) {
            let s = format!("값은 {text} 입니다.");
            let r = run_all(&f, &s);
            if !r.kinds().iter().any(|k| k == kind) || r.text.contains(&text) {
                missed.push(format!("{form}: {s:?} -> {:?} {:?}", r.text, r.kinds()));
            }
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
    // the mask of the plain value replaces the run
    assert_eq!(
        run_all(&f, &STANDARD.encode("010-1234-5678")).text,
        "***-****-5678"
    );
    // a label before the run counts as it does for the plain value
    let r = run_all(&f, &format!("입금 계좌: {}", hex::encode("110-123-456789")));
    assert_eq!(r.kinds(), ["account"]);
}

/// Several values in one run: the strongest action decides, whatever the
/// order or the kinds' priorities.
#[test]
fn the_strongest_action_of_an_encoded_run_counts() {
    let text = STANDARD.encode("010-1234-5678 / hong@corp.co.kr / 4539 5787 6362 1486");
    assert!(
        run_all(
            &factory("pii: { phone: alert, email: redact, card: block }"),
            &text
        )
        .blocked
    );
    let r = run_all(&factory("pii: { phone: alert, email: redact }"), &text);
    assert_eq!(r.text, "h***@corp.co.kr");
    let cfg: PromptDlpConfig =
        serde_yaml::from_str("enabled: true\nsecrets: redact\npii: { phone: alert, card: block }")
            .unwrap();
    let dlp = PromptDlp::from_config(&cfg).unwrap().unwrap();
    let ms = dlp.scan(&text);
    assert_eq!(ms.len(), 1, "{ms:?}");
    assert_eq!(ms[0].action, PromptAction::Block);
    // and a value of the request may come back, encoded or not
    let mut c = crate::support::ctx();
    c.prompt_text = Some("메일은 hong@corp.co.kr 입니다".into());
    let f = factory("pii: { email: redact }");
    let s = STANDARD.encode("hong@corp.co.kr");
    assert_eq!(crate::support::run_ctx(&f, &c, &s, 5).text, s);
}

#[test]
fn provider_secrets_in_more_encodings_are_redacted() {
    let f = factory("secrets: redact");
    let mut missed = Vec::new();
    for value in [AWS, GITHUB, ANTHROPIC, DIGITALOCEAN, DB_URL, JWT, PEM] {
        let mut forms = encodings(value);
        forms.push(("rot13", rot13(value)));
        // one escaped char inside the value
        let mid = value.char_indices().nth(value.len() / 2).unwrap().0;
        forms.push((
            "one escape",
            format!(
                "{}{}{}",
                &value[..mid],
                percent(&value[mid..=mid]),
                &value[mid + 1..]
            ),
        ));
        for (form, text) in forms {
            for s in [
                format!("설정값은 {text} 입니다."),
                format!("```\nCONFIG={text}\n```\n"),
            ] {
                let r = run_all(&f, &s);
                let tail: String = text.chars().skip(12).collect();
                if r.findings.is_empty() || r.text.contains(&tail) {
                    missed.push(format!("{form}: {s:?} -> {:?}", r.text));
                }
            }
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
}

#[test]
fn escapes_inside_a_url_are_read_and_the_rest_is_kept() {
    let f = everything();
    for (text, want) in [
        (
            "GET /user?mail=hong.gildong%40corp.co.kr&page=2 done",
            "GET /user?mail=h***@corp.co.kr&page=2 done",
        ),
        (
            "tel?no=010%2D1234%2D5678&lang=ko",
            "tel?no=***-****-5678&lang=ko",
        ),
    ] {
        assert_eq!(run_all(&f, text).text, want);
    }
}

/// A value anywhere in a long run of text: whole text and every chunking
/// give the same result, and only the chars of the value are replaced.
#[test]
fn values_in_a_long_run_are_found_at_every_position() {
    let f = everything();
    let filler = "요청하신 배포 설정 파일 내용입니다. The exporter writes one row per region. ";
    for (form, enc) in [
        (
            "base64",
            (|s: &str| STANDARD_NO_PAD.encode(s)) as fn(&str) -> String,
        ),
        ("hex", |s| hex::encode(s)),
        ("base32", |s| {
            base32(s.as_bytes()).trim_end_matches('=').to_string()
        }),
        ("percent", percent),
    ] {
        for before in [2900, 3050, 3072, 3100, 4100, 6000, 9300, 12_300] {
            let mut pad = String::new();
            while pad.len() < before {
                pad.push_str(filler);
            }
            let cut = (0..=before)
                .rev()
                .find(|&i| pad.is_char_boundary(i))
                .unwrap();
            let pad = &pad[..cut];
            let tail = filler.repeat(60);
            let plain = format!("{pad} 토큰 {ANTHROPIC} 메일 hong.gildong@corp.co.kr 끝. {tail}");
            let s = format!("아래는 내용입니다.\n{}\n감사합니다.", enc(&plain));
            let whole = run(&f, &s, usize::MAX);
            assert!(whole.has("dlp.secret.anthropic_key"), "{form} {before}");
            assert_eq!(whole.kinds(), ["email"], "{form} {before}");
            assert!(!whole.text.contains(&enc(ANTHROPIC)[4..20]));
            // the rest of the run stays
            assert!(whole.text.len() + 400 > s.len(), "{form} {before}");
            for n in [32, 61, 997, 4096] {
                let r = run(&f, &s, n);
                let same = r
                    .text
                    .bytes()
                    .zip(whole.text.bytes())
                    .take_while(|(a, b)| a == b);
                let at = same.count().saturating_sub(40);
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

/// The longest value the windows promise: 4096 encoded chars.
#[test]
fn a_long_private_key_in_a_longer_run_is_replaced_whole() {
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
    for before in [0, 1000, 3000, 5000] {
        let plain = format!(
            "{}\n{pem}\n{}",
            "x 설정 파일 ".repeat(before / 17),
            "끝입니다. ".repeat(400)
        );
        let s = format!("내용: {} 입니다", STANDARD.encode(&plain));
        let secret = STANDARD.encode(&body[..300]);
        for n in [usize::MAX, 32, 1000] {
            let r = run(&f, &s, n);
            assert!(r.has("dlp.secret.private_key"), "{before} {n}");
            for k in 0..3 {
                // no alignment of the key's text survives
                let part = STANDARD.encode(&body[900 + k..1200 + k]);
                assert!(!r.text.contains(&part[4..60]), "{before} {n}");
                assert!(!r.text.contains(&secret[4..60]), "{before} {n}");
            }
        }
    }
}

/// Text in encoded or look-alike forms with nothing to find.
fn benign() -> Vec<String> {
    let enc = |s: &str| STANDARD.encode(s);
    let mut v: Vec<String> = [
        // ordinary escapes
        "https://ko.wikipedia.org/wiki/%EB%8C%80%ED%95%9C%EB%AF%BC%EA%B5%AD?action=edit&section=2",
        "https://shop.example.com/search?q=usb%20cable%20%28type-c%29&price=10%2C000-20%2C000&sort=asc",
        "next: /api/v1/items?filter=%7B%22status%22%3A%22open%22%2C%22page%22%3A2%7D",
        "https://login.corp.local/auth?redirect_uri=https%3A%2F%2Fapp.corp.local%2Fcallback&state=af0ifjsldkj",
        "성장률 12%, 할인 50%25 이상, 진행 100%다. width:50%;height:25%;margin:10%auto",
        "printf(\"%02d:%02d %ad %eb\", h, m, a, b); strftime('%d%b%Y')",
        "linear-gradient(90deg,#fff 0%,#eee 50%,#ddd 100%)",
        "mysql://username:p%40ssw0rd@[2001:db8::1]:3306/database",
        "http://user:p%40ss%3Aword@example.com/path",
        // data URIs and images
        "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 8 8'%3E%3Cpath d='M0 0h8v8H0z'/%3E%3C/svg%3E",
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk",
        // base32, long upper-case and lower-case words
        "TOTP 설정 키 JBSWY3DPEHPK3PXP 를 앱에 입력하세요",
        "onion: duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
        "INTERNATIONALIZATION MISUNDERSTANDINGS counterrevolutionaries",
        // the marks of Ascii85 in code
        "y <~ x + z; if (a <~b && c~>d) { f() }",
        "reactive <~ input$value ~> output",
        // ROT13 of ordinary text, words that start like a ROT13 key
        "Uryyb, guvf vf na beqvanel fragrapr va EBG13.",
        "us_east_region_bucket_replication_configuration and fx-rate-converter-service-v2-beta",
        "azure_openai, tuc_travel_agency_booking_reference",
        // digits and ids
        "order 3030313233343536373839, trace 4bf92f3577b34da6a3ce929d0e0e4736",
        "!function(e,t){\"object\"==typeof exports?module.exports=t():e.Vue=t()}(this,function(){return{version:\"2.6.14\"}});",
        "/var/lib/docker/overlay2/3f786850e387550fdab836ed7e6dc881de23001b0c4d3e2f1a9b8c7d6e5f4a3b/merged",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // encoded ordinary text: configuration, JSON, placeholders, Korean
    for s in [
        "server:\n  host: db.internal\n  port: 5432\n  pool: 20\n",
        "{\"page\":2,\"cursor\":1834,\"sort\":\"created_at\",\"dir\":\"desc\"}",
        "password=${DB_PASSWORD}\napi_key=<your-api-key>\ntoken: os.environ[\"TOKEN\"]",
        "password: changeme\nsecret: your_secret_here",
        "문의: helpdesk@example.com, 회의는 2024-12-15 14:00 입니다.",
        "분기 보고서: 매출 12% 증가, 영업이익 3억 2천만 원. 총 1,234,567원, 342건.",
        "version 10.20.30.40, build 20241215.1, ip 192.168.100.200",
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"24\" height=\"24\"><path d=\"M12 2L2 7l10 5 10-5z\"/></svg>",
        "<svg viewBox=\"0 0 24 24\"><path d=\"M9 12h.01 M15 12h.01 M10 16c.5.3 1.2.5 2 .5s1.5-.2 2-.5 M19 6.3a9 9 0 0 1 1.8 3.9 2 2 0 0 1 0 3.6 9 9 0 0 1-17.6 0\"/></svg>",
        "body{margin:0;padding:0 16px}.a{color:#1a2b3c;width:calc(100% - 32px)}",
        "4111 1111 1111 1111",
    ] {
        v.extend(encodings(s).into_iter().map(|(_, t)| format!("값 {t} 끝")));
        v.push(format!("data:text/plain;base64,{}", enc(s)));
    }
    v
}

#[test]
fn encoded_text_without_a_value_is_left_alone() {
    let f = everything();
    let mut wrong = Vec::new();
    for s in benign() {
        let r = run_all(&f, &s);
        if r.text != s || !r.findings.is_empty() {
            wrong.push(format!("{s:?} -> {:?} {:?}", r.text, r.findings));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Random data in every alphabet (digests, ids, keys of no known provider,
/// binary data): not one finding.
#[test]
fn random_data_never_reads_as_a_value() {
    let f = everything();
    let mut rng = Rng(1);
    let b64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    let mut runs = 0;
    for i in 0..60_000 {
        let n = 15 + rng.below(60);
        let s = match i % 6 {
            0 => rng.string(b64, n),
            1 => rng.string(b"0123456789abcdef", n),
            2 => rng.string(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", n),
            3 => rng.string(b"abcdefghijklmnopqrstuvwxyz234567", n),
            4 => STANDARD.encode(rng.bytes(n)),
            _ => percent(&String::from_utf8_lossy(&rng.bytes(n)))
                .chars()
                .take(3 * n)
                .collect(),
        };
        text.push_str(&s);
        text.push('\n');
        runs += 1;
    }
    // a random run of digits is a plain number: only what the decoding
    // added counts
    let r = run(&f, &text, usize::MAX);
    let added: Vec<&str> = r
        .findings
        .iter()
        .filter_map(|x| x.span.clone())
        .map(|sp| &text[sp])
        .filter(|t| !t.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    assert!(added.is_empty(), "{runs} runs: {added:?}");
}

/// Text that decodes to text at every alignment.
fn every_alignment(len: usize) -> String {
    "V".repeat(len)
}

#[test]
fn hostile_encoded_input_is_bounded() {
    let f = everything();
    for (name, s) in [
        ("every alignment", every_alignment(64 * 1024)),
        ("escapes", "%41".repeat(20_000)),
        ("escape per token", "a%41 ".repeat(12_000)),
        ("nested", {
            let mut s = "lorem ipsum 010 ".repeat(1500);
            for _ in 0..3 {
                s = STANDARD.encode(s);
            }
            s
        }),
        ("ascii85 marks", "<~ ".repeat(20_000)),
        ("rot13 marks", "cbfgterf:// NXVN uggc://a:b ".repeat(2000)),
        ("rot13 key headers", "CEVINGR XRL ".repeat(4000)),
    ] {
        for n in [usize::MAX, 32] {
            let t = std::time::Instant::now();
            let r = run(&f, &s, n);
            let took = t.elapsed();
            println!("{name} chunk {n}: {} bytes {took:?}", s.len());
            assert!(!r.blocked);
            // generous: debug build on a loaded machine
            assert!(took.as_secs() < 20, "{name}: {took:?}");
        }
    }
}

/// What a stream holds back: of a long run of encoding chars the last 4096
/// chars, of ordinary text with a few escapes no more than its tokens.
#[test]
fn held_text_is_bounded() {
    let f = everything();
    let s = format!("그림: {} 끝", every_alignment(40_000));
    let r = run(&f, &s, 32);
    // the window plus what is read between two scans of it (1/8), in each
    // of the two checks that run one after the other here
    assert!(r.held <= 2 * (4096 + 4096 / 8) + 64, "{}", r.held);
    let s = "see https://docs.corp.local/a%20b?q=%EA%B0%80 and 50% of it. ".repeat(50);
    let r = run(&f, &s, 4);
    // (two windows of 256 chars and a line)
    assert!(r.held <= 900, "{}", r.held);
}
