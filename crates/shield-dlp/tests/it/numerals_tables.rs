//! Personal data in written forms beyond digits and labels: numbers
//! written with Korean digit syllables, a business registration number
//! written with spaces, names in a table column whose header is a name
//! label. Each only when the kind's own check passes; ordinary Korean
//! text with the same syllables, and other tables, are left alone.

use std::time::{Duration, Instant};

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

/// The name behind its label in a row of a form is masked, in a response and
/// in a request. (These rows stood among the texts that are left alone until
/// the rows of forms were read.)
#[test]
fn a_name_behind_its_label_in_a_row_is_masked() {
    let cases: &[(&str, &[&str], &[&str])] = &[
        (
            "<table><tr><td>성명</td><td>홍길동</td></tr></table>",
            &["홍길동"],
            &["<td>성명</td>"],
        ),
        (
            "| 항목 | 값 |\n|---|---|\n| 이름 | 홍길동 |\n",
            &["홍길동"],
            &["| 항목 | 값 |", "| 이름 | "],
        ),
        ("이름 | 홍길동\n", &["홍길동"], &["이름 | "]),
    ];
    assert_names(&all_pii(), cases);
    let cfg: PromptDlpConfig =
        serde_yaml::from_str("enabled: true\nsecrets: null\npii: { name: redact }").unwrap();
    let dlp = PromptDlp::from_config(&cfg).unwrap().unwrap();
    for (text, _, _) in cases {
        let ms = dlp.scan(text);
        let ks: Vec<&str> = ms.iter().map(|m| m.kind.as_str()).collect();
        assert_eq!(ks, ["name"], "{text:?}");
    }
}

/// Each case: the text, the names to be masked, and text that must survive
/// (markup and neighbouring cells).
fn assert_names(f: &DlpFactory, cases: &[(&str, &[&str], &[&str])]) {
    let mut wrong = Vec::new();
    for (text, names, kept) in cases {
        let r = run_all(f, text);
        let found = kinds(&r).iter().filter(|k| *k == "name").count();
        if names.iter().any(|n| r.text.contains(n))
            || kept.iter().any(|k| !r.text.contains(k))
            || found != names.len()
        {
            wrong.push(format!("{text:?} -> {:?} ({found} names)", r.text));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// No name in any of the texts, and the text is unchanged.
fn assert_untouched(f: &DlpFactory, texts: &[&str]) {
    let mut wrong = Vec::new();
    for text in texts {
        let r = run_all(f, text);
        if r.text != *text || kinds(&r).iter().any(|k| k == "name") {
            wrong.push(format!("{text:?} -> {:?}", r.text));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn markdown_tables_without_outer_pipes_are_read() {
    let f = all_pii();
    assert_names(
        &f,
        &[
            (
                "이름 | 연락처\n--- | ---\n홍길동 | -\n김영희 | -\n\n끝",
                &["홍길동", "김영희"],
                &["이름 | 연락처\n--- | ---\n", "| -", "끝"],
            ),
            (
                "번호|성명|부서\n:--|:-:|--:\n1|박철수|영업\n2|이민정|재무",
                &["박철수", "이민정"],
                &["|영업", "|재무"],
            ),
            // one of the outer pipes only, at the end of the text too
            (
                "| 부서 | 성명\n|---|---\n| 영업 | 홍길동",
                &["홍길동"],
                &["| 영업 | "],
            ),
            (
                "부서 | 성명 |\n---|---|\n영업 | 최지우 |\n",
                &["최지우"],
                &["영업 | "],
            ),
            // an escaped pipe does not split a cell
            (
                "값 \\| 비고 | 성명\n---|---\na \\| b | 정다은\n",
                &["정다은"],
                &["a \\| b | "],
            ),
            // quoted tables
            (
                "> | 성명 |\n> |---|\n> | 홍길동 |\n",
                &["홍길동"],
                &["> |---|"],
            ),
            (
                "> 성명 | 부서\n> ---|---\n> 김영희 | 재무\n",
                &["김영희"],
                &["> ---|---", "재무"],
            ),
            // a row without a pipe is still a row (GFM)
            (
                "성명 | 부서\n---|---\n홍길동 | 영업\n김영희\n박철수 과장\n",
                &["홍길동", "김영희", "박철수"],
                &["과장"],
            ),
        ],
    );
    // a long table: the header is long released when the last row comes
    let mut long = String::from("성명 | 메모\n---|---\n");
    for i in 0..40 {
        long.push_str(&format!("홍길동 | 메모 {i} 번째 줄입니다\n"));
    }
    long.push_str("김민수 | 끝");
    let r = run_all(&f, &long);
    assert!(!r.text.contains("홍길동") && !r.text.contains("김민수"));
}

#[test]
fn pipes_outside_tables_and_ended_tables_are_left_alone() {
    let f = all_pii();
    assert_untouched(
        &f,
        &[
            "cat 명단.txt | grep 홍길동 | sort | uniq -c\n",
            "성명 | 부서\n홍길동 | 영업\n",
            "if a || b {\n    run(홍길동)\n}\n",
            "선택지는 A | B 입니다.\n홍길동\n",
            "awk -F'|' '{print $1}' 명단.txt | grep 홍길동\n",
            "```rust\nlet mask = READ | WRITE;\nlet 성명 = a | b;\n```\n",
            // a rule or heading underline, not a delimiter row
            "성명 | 부서\n---\n홍길동 | 영업\n",
            // cell counts differ
            "성명 | 부서\n---|\n홍길동 | 영업\n",
            // blank line, heading, list and another quote level end the table
            "성명 | 부서\n---|---\n\n홍길동 | 영업\n",
            "성명 | 부서\n---|---\n# 홍길동\n홍길동 | 영업\n",
            "성명 | 부서\n---|---\n- 홍길동\n",
            "성명 | 부서\n---|---\n1. 홍길동\n",
            "> 성명 | 부서\n> ---|---\n홍길동 | 영업\n",
            // prose right behind a table is no name
            "| 성명 |\n|---|\n박수 부탁드립니다\n",
            "| 성명 |\n|---|\n이상입니다.\n",
            // a table that follows such prose has its own header
            "| 성명 |\n|---|\n다음은 지역 현황입니다.\n| 지역 | 인원 |\n|---|---|\n| 마포 | 3 |\n",
        ],
    );
}

#[test]
fn names_in_cells_with_markup_are_masked() {
    let f = all_pii();
    let md = "| 성명 | 비고 |\n|---|---|\n";
    let cases: &[(&str, &[&str], &[&str])] = &[
        ("**홍길동**", &["홍길동"], &["**"]),
        ("__홍길동__", &["홍길동"], &["__"]),
        ("_홍길동_", &["홍길동"], &["_"]),
        ("~~홍길동~~", &["홍길동"], &["~~"]),
        (
            "[홍길동](https://intra.example.com/people/1234567890)",
            &["홍길동"],
            &["](https://intra.example.com/people/1234567890)"],
        ),
        (
            "**[홍길동](#a)** 과장",
            &["홍길동"],
            &["**[", "](#a)** 과장"],
        ),
        ("<b>홍길동</b>", &["홍길동"], &["<b>", "</b>"]),
        (
            "<span style=\"color: #333333; font-weight: bold\">홍길동</span>",
            &["홍길동"],
            &[
                "<span style=\"color: #333333; font-weight: bold\">",
                "</span>",
            ],
        ),
        ("홍길동<br>과장", &["홍길동"], &["<br>과장"]),
        ("홍길동<br/>김영희", &["홍길동", "김영희"], &["<br/>"]),
        ("영업1팀<br />홍길동", &["홍길동"], &["영업1팀<br />"]),
        ("<b>홍길동</b>님", &["홍길동"], &["<b>", "</b>님"]),
    ];
    let mut texts = Vec::new();
    for (cell, _, _) in cases {
        texts.push(format!("{md}| {cell} | - |\n"));
    }
    let full: Vec<(&str, &[&str], &[&str])> = texts
        .iter()
        .zip(cases)
        .map(|(t, (_, n, k))| (t.as_str(), *n, *k))
        .collect();
    assert_names(&f, &full);
    let html = "<table><tr><th><b>성명</b></th><th>비고</th></tr>";
    // in HTML a link is an element; a long Markdown link there is literal text
    let anchor: (&str, &[&str], &[&str]) = (
        "<a href=\"https://intra.example.com/people/1234567890\">홍길동</a>",
        &["홍길동"],
        &[
            "<a href=\"https://intra.example.com/people/1234567890\">",
            "</a>",
        ],
    );
    let html_cases: Vec<(&str, &[&str], &[&str])> = cases
        .iter()
        .copied()
        .filter(|(cell, _, _)| !cell.contains("](https"))
        .chain([anchor])
        .collect();
    let texts: Vec<String> = html_cases
        .iter()
        .map(|(cell, _, _)| format!("{html}<tr><td>{cell}</td><td>-</td></tr></table>"))
        .collect();
    let full: Vec<(&str, &[&str], &[&str])> = texts
        .iter()
        .zip(&html_cases)
        .map(|(t, (_, n, k))| (t.as_str(), *n, *k))
        .collect();
    assert_names(&f, &full);
    assert_names(
        &f,
        &[(
            "<table><tr><th>이름</th></tr><tr><td>\n  <p><strong>홍길동</strong></p>\n  <span>과장</span>\n</td></tr></table>",
            &["홍길동"],
            &["<p><strong>", "<span>과장</span>"],
        )],
    );
}

#[test]
fn a_name_in_a_code_span_of_a_cell_follows_the_code_policy() {
    let text = "| 성명 |\n|---|\n| `홍길동` |\n";
    // found; by default what lies in code is reported, not rewritten
    let r = run_all(&all_pii(), text);
    assert_eq!(kinds(&r), ["name"]);
    assert_eq!(r.text, text);
    let r = run_all(
        &factory("redact_in_code: redact\npii: { name: redact }"),
        text,
    );
    assert!(r.text.contains("| `홍*동` |"), "{:?}", r.text);
}

#[test]
fn length_limits_count_the_line_not_its_padding() {
    let f = all_pii();
    // cells padded to align the columns
    let pad = " ".repeat(60);
    assert_names(
        &f,
        &[(
            &format!("| 성명{pad}| 비고 |\n|---|---|\n| 홍길동{pad}| - |\n"),
            &["홍길동"],
            &["| - |"],
        )],
    );
    // a Korean name is read in a line of at most 32 chars, as before
    assert_untouched(
        &f,
        &["| 성명 |\n|---|\n| 홍길동 (영업본부 해외영업 일팀 서울 지점 상담 창구 책임) |\n"],
    );
}

#[test]
fn markup_in_cells_that_hold_no_name_is_left_alone() {
    let f = all_pii();
    assert_untouched(
        &f,
        &[
            "| 성명 |\n|---|\n| **미정** |\n| `-` |\n| [홍보팀](#t) |\n| <b>공석</b> |\n| 영업팀<br>재무팀 |\n",
            // a replacement never runs across markup
            "| 성명 |\n|---|\n| <b>신</b>제품 |\n",
            // a link target is no cell text
            "| 성명 |\n|---|\n| [-](https://example.com/홍길동) |\n",
            "<table><tr><th>성명</th></tr><tr><td><a href=\"/u/홍길동\">-</a></td></tr></table>",
        ],
    );
}

#[test]
fn latin_full_names_under_person_name_headers_are_masked() {
    let f = all_pii();
    assert_names(
        &f,
        &[
            (
                "| Full Name | City |\n|---|---|\n| Maria del Carmen Fernández-Rodríguez | Seoul |\n",
                &["Maria del Carmen Fernández-Rodríguez"],
                &["| M**** d** C***** F********-R******** | Seoul |"],
            ),
            (
                "Customer Name | Plan\n--- | ---\nJohn F. Kennedy | basic\nDr. Jane O'Brien | pro\nSmith, Anna Marie | pro\nHong Gil-dong | basic\n",
                &["John F. Kennedy", "Jane O'Brien", "Smith, Anna Marie", "Hong Gil-dong"],
                &["J*** F. K******", "Dr. J*** O'****", "S****, A*** M****", "H*** G**-d*** | basic"],
            ),
            (
                "| 성명 |\n|---|\n| **Alexander Christopher Montgomery** |\n",
                &["Alexander Christopher Montgomery"],
                &["| **A******** C********** M*********** |"],
            ),
            (
                "<table><tr><th>Contact name</th></tr><tr><td>Sophie van der Berg</td></tr></table>",
                &["Sophie van der Berg"],
                &["<td>S***** v** d** B***</td>"],
            ),
            (
                "| account_holder |\n|---|\n| Min Su Park |\n",
                &["Min Su Park"],
                &["| account_holder |\n|---|\n| M** S* P*** |"],
            ),
        ],
    );
}

#[test]
fn latin_cells_that_are_no_names_are_left_alone() {
    let f = all_pii();
    let cells = [
        "Customer Service Team",
        "Sales Department",
        "Acme Corporation",
        "Hyundai Motor Company",
        "Samsung Electronics Co., Ltd.",
        "Seoul National University",
        "New York",
        "Not Assigned",
        "On Hold",
        "Pending",
        "Cher",
        "iPhone 15 Pro",
        "report_final.pdf",
        "john.smith@example.com",
        "NOT AVAILABLE",
        "Ready for review by the whole group",
        "Same As Above",
        "Not Provided",
        "Adelaide Bartholomew Christabel Desdemona Evangeline Frederica Guinevere",
        // over the length limit for a Latin name
        "Bartholomew-Maximilian Christabella-Evangeline Montgomery Fitzwilliam",
    ];
    let mut texts: Vec<String> = cells
        .iter()
        .map(|c| format!("| Full Name | 담당자 |\n|---|---|\n| {c} | - |\n"))
        .collect();
    // headers that also head things other than persons read no Latin names
    for header in [
        "Name",
        "이름",
        "담당자",
        "Sender",
        "Product",
        "File name",
        "Username",
    ] {
        texts.push(format!(
            "| {header} |\n|---|\n| Galaxy Ultra |\n| Visual Studio |\n"
        ));
    }
    let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
    assert_untouched(&f, &texts);
}

#[test]
fn business_header_labels_for_person_names_are_read() {
    let f = all_pii();
    let headers = [
        "고객명",
        "담당자",
        "담당자명",
        "신청인",
        "신청자",
        "대표자",
        "대표자명",
        "예금주",
        "예금주명",
        "수취인",
        "수취인명",
        "수령인",
        "받는 분",
        "받는 사람",
        "보내는 분",
        "보내는 사람",
        "계약자",
        "계약자명",
        "피보험자",
        "가입자",
        "회원명",
        "직원명",
        "사원명",
        "환자명",
        "보호자",
        "학생명",
        "성 명",
        "성명(한글)",
        "**담당자** (정)",
        "Customer Name",
        "customer_name",
        "Full name",
        "Contact Name",
        "Account Holder",
        "Beneficiary",
        "Recipient",
        "Sender",
        "Applicant",
        "Representative",
        "Employee",
        "Patient",
        "Patient Name",
        "Employee name",
    ];
    let mut wrong = Vec::new();
    for h in headers {
        for text in [
            format!("| 번호 | {h} |\n|---|---|\n| 1 | 홍길동 |\n"),
            format!("<table><tr><th>{h}</th></tr><tr><td>홍길동</td></tr></table>"),
        ] {
            let r = run_all(&f, &text);
            if r.text.contains("홍길동") {
                wrong.push(text);
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn columns_without_person_names_are_left_alone() {
    let f = all_pii();
    // headers that usually head something else
    let mut texts: Vec<String> = [
        "사용자명",
        "Username",
        "상호",
        "업체명",
        "회사명",
        "제품명",
        "품명",
        "파일명",
        "부서",
        "담당부서",
        "지역",
        "상태",
        "Name",
        "Company",
        "상품명",
        "품목",
        "Product name",
        "File name",
        "User name",
        "Company name",
    ]
    .iter()
    .map(|h| format!("| {h} |\n|---|\n| 홍길동 |\n"))
    .collect();
    // departments, companies, places, states, roles and numbers in a
    // column that does take names
    let cells = [
        "영업팀",
        "인사팀",
        "총무부",
        "지원부",
        "심사부",
        "관리실",
        "법무실",
        "고객센터",
        "한빛상사",
        "신한은행",
        "삼성전자",
        "현대건설",
        "서울",
        "성남",
        "안양",
        "강릉",
        "원주",
        "천안",
        "마포",
        "송파",
        "노원",
        "완료",
        "진행중",
        "대기",
        "승인",
        "반려",
        "연기",
        "미정",
        "공석",
        "해당없음",
        "본인",
        "법인",
        "주주",
        "유족",
        "장남",
        "차녀",
        "원고",
        "임차인",
        "임대인",
        "신청인",
        "소계",
        "합계",
        "1,200",
        "010",
        "-",
        "N/A",
        "성남시",
        "마포구",
        "노트북",
        "아메리카노",
        "report.pdf",
        "main.rs",
        "v1.2.3",
        "2026-12-16",
        "₩12,000",
        "50%",
    ];
    for h in ["담당자", "대표자", "신청인", "수취인", "계약자", "고객명"] {
        let rows: String = cells.iter().map(|c| format!("| {c} |\n")).collect();
        texts.push(format!("| {h} |\n|---|\n{rows}"));
    }
    let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
    assert_untouched(&f, &texts);
}

/// Chars held back at most while `text` arrives in 32-char chunks, and
/// chars only `finish()` released.
fn max_held(f: &DlpFactory, text: &str) -> (usize, usize) {
    max_held_in(f, &ctx(), text)
}

/// [`max_held`] for a request with this context.
fn max_held_in(f: &DlpFactory, c: &InspectCtx, text: &str) -> (usize, usize) {
    let mut insp = f.create(c).expect("inspector");
    let cs: Vec<char> = text.chars().collect();
    let (mut fed, mut out, mut worst) = (0usize, 0usize, 0usize);
    for ch in cs.chunks(32) {
        let o = insp.feed(&ch.iter().collect::<String>());
        fed += ch.len();
        out += o.emit_text.chars().count();
        worst = worst.max(fed - out.min(fed));
    }
    let tail = insp.finish().emit_text.chars().count();
    (worst, tail)
}

const NAME_TABLE: &str = "| 성명 | 값 |\n|---|---|\n| ";
const NAME_CELL: &str = "<table><tr><th>성명</th></tr><tr><td>";

/// Text that once held, or could hold, a stream: a lead-in and a unit that
/// repeats behind it for as long as the response goes on.
fn unending() -> Vec<(&'static str, String, &'static str)> {
    let prose = "그리고 설명이 계속 이어지는 문장입니다. ";
    let case = |label, lead: &str, unit| (label, lead.to_string(), unit);
    vec![
        case("plain prose", "", prose),
        case("a<b", "if a<b then we continue. ", prose),
        case("<x", "see <x for details. ", prose),
        case("<td in a table", "| 이름 | 값 |\n|---|---|\n| <td ", prose),
        case("<div", "결과는 <div ", prose),
        case("open Markdown cell", NAME_TABLE, prose),
        case("open HTML cell", NAME_CELL, prose),
        case("unclosed quote", "<td title=\"", prose),
        case(
            "unclosed quote in a table",
            "<table><tr><th>성명</th></tr><tr><td title=\"",
            prose,
        ),
        case("tag in a cell", &format!("{NAME_CELL}<span "), prose),
        case("< in a cell", &format!("{NAME_CELL}3 < "), prose),
        case("many <", "", "<"),
        case("many <td", "", "<td "),
        case("many < in a cell", NAME_CELL, "<"),
        case("endless row", "| a ", "| b "),
        case("endless name row", NAME_TABLE, "| 홍길동 "),
        case("endless name cell", NAME_TABLE, "가 "),
        case("blank cell", NAME_TABLE, " "),
        case("rows without pipes", "성명 | 값\n---|---\n", "가"),
        case("nested tables", "", "<table><tr><th>성명</th></tr><tr><td>"),
        case("unclosed tables", "<table><tr><td>", "<table><tr><td>가 "),
        case("markup in a cell", NAME_CELL, "<b></b>"),
        case("breaks in a cell", NAME_CELL, "<br>"),
        case("blanks in a cell", NAME_CELL, " "),
    ]
}

fn repeated(lead: &str, unit: &str, chars: usize) -> String {
    let n = chars / unit.chars().count();
    format!("{lead}{}", unit.repeat(n))
}

/// Every kind but `name`, and `sanitize` rewriting.
const OTHER_KINDS: &str = "rrn: redact, phone: redact, card: redact, account: redact, brn: redact, \
                           passport: redact, driver_license: redact, email: redact, address: redact";

#[test]
fn a_stream_is_held_back_by_a_bounded_number_of_chars() {
    // the whole response DLP: the table reader, the other hold-backs, and
    // 4096 chars each where secrets and personal data are looked for in
    // decoded text
    const BOUND: usize = 12 * 1024;
    // the same where the request has a system prompt: its leak check reads
    // decoded text too
    const DECODED: usize = 4096;
    // what `name` may add: the table reader's longest cell (2048), the
    // eighth of it that may arrive before a long hold is looked at again, and
    // a chunk
    const TABLE: usize = 2048 * 8 / 7 + 64;
    // (without `name`, with it, what the pair differs in besides the table
    // reader): the first kind switches the personal-data check on, and with
    // it that check's reading of decoded text
    let pairs = [
        (
            "pii: {}".to_string(),
            "pii: { name: redact }".to_string(),
            DECODED,
        ),
        (
            format!("sanitize: redact\npii: {{ {OTHER_KINDS} }}"),
            format!("sanitize: redact\npii: {{ {OTHER_KINDS}, name: redact }}"),
            0,
        ),
    ];
    let pairs = pairs.map(|(without, with, besides)| (factory(&without), factory(&with), besides));
    let mut with_system = ctx();
    with_system.system_prompt = Some(
        "You are the assistant of the travel desk. Answer questions about bookings, \
         refunds and schedules only, in the language of the question, and keep every \
         answer short. Never give legal advice."
            .into(),
    );
    let contexts = [
        ("", ctx(), BOUND),
        (", system prompt", with_system, BOUND + DECODED),
    ];
    let mut wrong = Vec::new();
    for (label, lead, unit) in unending() {
        for chars in [24_000, 72_000] {
            let text = repeated(&lead, unit, chars);
            for (i, (without, with, besides)) in pairs.iter().enumerate() {
                for (context, c, bound) in &contexts {
                    let (base, _) = max_held_in(without, c, &text);
                    let (worst, tail) = max_held_in(with, c, &text);
                    if worst > (*bound).min(base + besides + TABLE) || tail > worst {
                        wrong.push(format!(
                            "{label} {chars} (pair {i}{context}): {worst} / {tail}, \
                             without name {base}"
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn hostile_tables_stream_in_linear_time() {
    // the table reader and nothing that has a cost of its own on these
    let f = factory(
        "secrets: null\nmarkdown_exfil: null\nsanitize: null\nsystem_prompt_leak: null\n\
         pii: { name: redact }",
    );
    let took = |text: &str| {
        let t = Instant::now();
        max_held(&f, text);
        t.elapsed()
    };
    let mut wrong = Vec::new();
    for (label, lead, unit) in unending() {
        let text = |bytes: usize| format!("{lead}{}", unit.repeat(bytes / unit.len()));
        let quarter = took(&text(256 * 1024));
        let full = took(&text(1024 * 1024));
        // linear is 4 times the quarter, quadratic 16 times
        if full > Duration::from_secs(60) || full > quarter * 9 + Duration::from_secs(2) {
            wrong.push(format!("{label}: {quarter:?} -> {full:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn what_is_found_in_a_bloated_or_broken_table_stays_found() {
    let f = all_pii();
    let style = "mso-style: x; ".repeat(60);
    let marks = "<b></b>".repeat(400);
    let head = "<table><tr><th>성명</th></tr><tr>";
    assert_names(
        &f,
        &[
            // long attributes, as pasted office documents write them
            (
                &format!("{head}<td style=\"{style}\">홍길동</td></tr></table>"),
                &["홍길동"],
                &["mso-style", "</td></tr></table>"],
            ),
            (
                &format!(
                    "{head}<td><p style=\"{style}\"><span style=\"{style}\">홍길동</span></p></td>"
                ),
                &["홍길동"],
                &["</span></p></td>"],
            ),
            // markup in front of the name, however much of it
            (
                &format!("{head}<td>{marks}{marks}<b>홍길동</b></td></tr></table>"),
                &["홍길동"],
                &["<b></b>", "</b></td></tr></table>"],
            ),
            // a cell that goes on and on is judged on what it showed
            (
                &format!("{head}<td>홍길동{marks}</td></tr></table>"),
                &["홍길동"],
                &["</td></tr></table>"],
            ),
            (
                &format!("{head}<td><b>홍길동</b> <span {}", "x ".repeat(2000)),
                &["홍길동"],
                &["<span x x"],
            ),
            // a `<` that opens no table tag does not hide the table behind it
            (
                &format!("a<b and c < d\n{head}<td>홍길동</td></tr></table>"),
                &["홍길동"],
                &["a<b and c < d"],
            ),
            (
                &format!(
                    "<td title=\"{}\n\n| 성명 |\n|---|\n| 김영희 |\n",
                    "x ".repeat(2000)
                ),
                &["김영희"],
                &["<td title="],
            ),
        ],
    );
}

#[test]
fn streamed_output_equals_the_output_of_the_whole_text() {
    // the personal-data checks, what this file's table reader is part of,
    // and the link check before them
    let f = factory(&format!(
        "secrets: null\nsanitize: null\nsystem_prompt_leak: null\n\
         pii: {{ {OTHER_KINDS}, name: redact }}"
    ));
    let style = "a: b; ".repeat(200);
    let marks = "<b></b>".repeat(320);
    let long = "가나다라 마바사 ".repeat(20);
    let parts: &[&str] = &[
        "성명 | 부서\n---|---\n",
        "| 성명 | 비고 |\n|---|---|\n",
        "| Full Name |\n|---|\n",
        "\n",
        "\n",
        "| 홍길동 | x |\n",
        "**홍길동** | 영업\n",
        "| [홍길동](http://a.b/c(d)) |",
        "|      홍길동      |\n",
        "김영희\n",
        "| Dr. Jane Doe |\n",
        "Smith, Anna | 1\n",
        "| 영업팀<br>박철수 |\n",
        "> ",
        "> 성명|x\n> -|-\n",
        "<table><tr><th>이름</th></tr>",
        "<tr><td>최지우</td></tr>",
        "<tr><td> <b>정다은</b> 과장</td></tr>",
        "</table>",
        "<td>",
        "<td ",
        "<span ",
        "<br>",
        "</td>",
        "a<b ",
        "3 < 4 ",
        "|",
        "\\",
        "-",
        " ",
        "`",
        "```\n",
        "(",
        ")",
        "[",
        "]",
        "<",
        ">",
        "\"",
        "#",
        "홍길동",
        "é",
        "1. ",
        "- ",
        "&nbsp;",
        "\r\n",
        &long,
    ];
    // past the bounds of a tag and of a cell
    let rare: [&str; 2] = [&style, &marks];
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut pick = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    for round in 0..600 {
        let mut text = String::new();
        for _ in 0..2 + pick(40) {
            if pick(100) == 0 {
                text.push_str(rare[pick(rare.len())]);
            } else {
                text.push_str(parts[pick(parts.len())]);
            }
        }
        let whole = run(&f, &text, text.chars().count());
        for chunk in [1, 7, 32, 101] {
            let r = run(&f, &text, chunk);
            assert_eq!(r.blocked, whole.blocked, "round {round}: {text:?}");
            // a stream has sent what came before the block
            if !whole.blocked {
                assert_eq!(r.text, whole.text, "round {round}, chunk {chunk}: {text:?}");
            }
        }
    }
}
