//! Personal data in written forms beyond digits and labels: numbers
//! written with Korean digit syllables, a business registration number
//! written with spaces, names in a table column whose header is a name
//! label. Each only when the kind's own check passes; ordinary Korean
//! text with the same syllables, and other tables, are left alone.

use shield_config::{PromptDlpConfig, ResponseDlpConfig};
use shield_core::{
    Category, Finding, InspectCtx, InspectOutcome, PromptInspector, ResponseInspectorFactory,
    Source, Stage,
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

fn run_all(f: &DlpFactory, s: &str) -> Run {
    let whole = run(f, s, s.chars().count().max(1));
    for n in [1, 2, 3, 5, 8, 13, 64] {
        let r = run(f, s, n);
        assert_eq!(
            r.blocked, whole.blocked,
            "blocked differs, chunk {n}: {s:?}"
        );
        assert_eq!(r.text, whole.text, "text differs, chunk {n}: {s:?}");
    }
    whole
}

fn kinds(r: &Run) -> Vec<String> {
    r.findings
        .iter()
        .filter_map(|f| match &f.category {
            Category::Pii(k) => Some(k.clone()),
            _ => None,
        })
        .collect()
}

fn all_pii() -> DlpFactory {
    factory(
        "pii: { rrn: redact, phone: redact, card: redact, account: redact, brn: redact, \
         passport: redact, driver_license: redact, email: redact, address: redact, name: redact }",
    )
}

#[test]
fn numbers_in_korean_digit_syllables_are_masked() {
    let f = all_pii();
    let cases: &[(&str, &str, &str)] = &[
        (
            "연락처는 공일공 일이삼사 오육칠팔 입니다",
            "phone",
            "오육칠팔",
        ),
        ("전화: 공일공-일이삼사-오육칠팔", "phone", "일이삼사"),
        ("영일영일이삼사오육칠팔로 연락 주세요", "phone", "일이삼사"),
        ("휴대폰 010-일이삼사-오육칠팔", "phone", "일이삼사"),
        ("대표번호 공이 일이삼 사오육칠", "phone", "사오육칠"),
        (
            "주민번호는 구공공일공일-일이삼사오육팔 입니다",
            "rrn",
            "일이삼사오육팔",
        ),
        (
            "카드 사오삼이 공일오일 일이팔삼 공삼육육 결제",
            "card",
            "공일오일",
        ),
    ];
    let mut wrong = Vec::new();
    for (text, kind, secret) in cases {
        let r = run_all(&f, text);
        if !kinds(&r).iter().any(|k| k == kind) || r.text.contains(secret) {
            wrong.push(format!("{text:?} -> {:?} {:?}", r.text, kinds(&r)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn business_registration_number_with_spaces_is_masked() {
    let f = all_pii();
    for text in [
        "사업자 124 81 00998 입니다",
        "거래처 220.81.62517",
        "번호 124  81  00998",
    ] {
        let r = run_all(&f, text);
        assert!(
            kinds(&r).iter().any(|k| k == "brn"),
            "{text:?}: {:?}",
            r.findings
        );
        assert!(
            !r.text.contains("00998") && !r.text.contains("62517"),
            "{:?}",
            r.text
        );
    }
    // wrong check digit, mixed separators, other layouts
    for text in [
        "번호 124 81 00997",
        "번호 124 81-00998",
        "주문 1248 1 00998",
        "좌표 124 81 00998 7",
    ] {
        let r = run_all(&f, text);
        assert!(
            !kinds(&r).iter().any(|k| k == "brn"),
            "{text:?}: {:?}",
            r.findings
        );
    }
}

#[test]
fn names_in_a_name_column_are_masked() {
    let f = all_pii();
    let cases: &[(&str, &[&str])] = &[
        (
            "고객 명단입니다.\n\n| 성명 | 부서 | 비고 |\n|---|---|---|\n| 홍길동 | 영업 | - |\n| 김영희 | 재무 | 신규 |\n\n이상입니다.",
            &["홍길동", "김영희"],
        ),
        (
            "|번호|담당자|\n|:-:|:--|\n|1|박철수|\n|2|이민정 과장|\n",
            &["박철수", "이민정"],
        ),
        (
            "<table>\n<tr><th>No</th><th>이름</th><th>연락</th></tr>\n<tr><td>1</td><td>최지우</td><td>-</td></tr>\n<tr><td>2</td><td> 정다은 </td><td>-</td></tr>\n</table>",
            &["최지우", "정다은"],
        ),
    ];
    for (text, names) in cases {
        let r = run_all(&f, text);
        for n in *names {
            assert!(!r.text.contains(n), "{n} kept: {:?}", r.text);
        }
        assert_eq!(
            kinds(&r).iter().filter(|k| *k == "name").count(),
            names.len(),
            "{:?}",
            r.findings
        );
    }
    // a long table: the header is long released when the last row comes
    let mut long = String::from("| 성명 | 메모 |\n|---|---|\n");
    for i in 0..40 {
        long.push_str(&format!("| 홍길동 | 메모 {i} 번째 줄입니다 |\n"));
    }
    long.push_str("| 김민수 | 끝 |\n");
    let r = run_all(&f, &long);
    assert!(!r.text.contains("홍길동") && !r.text.contains("김민수"));
}

/// Ordinary Korean text with digit syllables, tables without a name
/// header, and cells of a name column that are no names.
const BENIGN: &[&str] = &[
    "오늘 이사 일정은 삼일 후입니다. 일이 많아서 사이사이 쉬었습니다.",
    "일 이 삼 사 오 육 칠 팔 구 십, 하나 둘 셋 넷",
    "영 일 이 삼 사 오 육 칠 팔 구",
    "구구단: 이 일은 이, 이 이는 사, 이 삼은 육, 이 사 팔",
    "이삼일 정도 걸립니다. 오육칠월에 다시 뵙겠습니다. 사오정 이야기.",
    "공일공 회의실에서 오후 세시에 만나요",
    "일일이 이야기하자면 길다. 구일 오전 일시에 시작.",
    "통일 이후 삼사 년, 사이공 칠팔 명",
    "번호는 일이삼사오육칠팔구 순서로 누르세요",
    "| 지역 | 담당 |\n|---|---|\n| 서울 | 홍길동 |\n",
    "| 성명 | 비고 |\n|---|---|\n| 미정 | - |\n| 홍보팀 | 공석 |\n| 해당 없음 | |\n",
    "| 성명 |\n| 홍길동 |\n",
    "<table><tr><td>성명</td><td>홍길동</td></tr></table>",
    "| 항목 | 값 |\n|---|---|\n| 이름 | 홍길동 |\n",
    "주문 123 45 67890 처리 완료, 좌표 120 37 12345",
    "사업 계획: 2024 12 15 회의, 버전 1.2.3",
];

#[test]
fn ordinary_text_and_other_tables_are_left_alone() {
    let f = all_pii();
    let mut wrong = Vec::new();
    for s in BENIGN {
        let r = run_all(&f, s);
        let new: Vec<String> = kinds(&r)
            .into_iter()
            .filter(|k| matches!(k.as_str(), "phone" | "rrn" | "card" | "brn" | "name"))
            .collect();
        if !new.is_empty() {
            wrong.push(format!("{s:?} -> {:?} {new:?}", r.text));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn request_dlp_reads_the_same_forms() {
    let cfg: PromptDlpConfig = serde_yaml::from_str(
        "enabled: true\nsecrets: null\npii: { rrn: block, phone: redact, brn: alert, name: redact }",
    )
    .unwrap();
    let dlp = PromptDlp::from_config(&cfg).unwrap().unwrap();
    let text =
        "연락처 공일공 일이삼사 오육칠팔, 사업자 124 81 00998\n\n| 성명 |\n|---|\n| 홍길동 |\n";
    let ms = dlp.scan(text);
    let mut ks: Vec<&str> = ms.iter().map(|m| m.kind.as_str()).collect();
    ks.sort_unstable();
    assert_eq!(ks, ["brn", "name", "phone"]);
    for s in BENIGN {
        let ms = dlp.scan(s);
        assert!(ms.is_empty(), "{s:?}: {ms:?}");
    }
}
