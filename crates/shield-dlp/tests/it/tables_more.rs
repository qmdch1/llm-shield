//! Names in table columns (`pii.name`): lists of names in a cell, full names
//! in capitals, text behind a full name, header rows of `<td>` cells, tables
//! behind a list marker and delimited text.

use std::time::{Duration, Instant};

use shield_core::ResponseInspectorFactory;
use shield_dlp::DlpFactory;

use crate::support::{ctx, factory, run, Rng, Run};

fn names() -> DlpFactory {
    factory(
        "secrets: null\nmarkdown_exfil: null\nsanitize: null\nsystem_prompt_leak: null\n\
         pii: { name: redact }",
    )
}

fn found(r: &Run) -> usize {
    r.kinds().iter().filter(|k| *k == "name").count()
}

/// The output of the whole text, asserted identical for chunks of 1, 5 and 64
/// chars and, for a short text, for a split at every char.
fn output(f: &DlpFactory, s: &str) -> Run {
    let n = s.chars().count().max(1);
    let whole = run(f, s, n);
    for chunk in [1, 5, 64] {
        assert_eq!(run(f, s, chunk).text, whole.text, "chunk {chunk}: {s:?}");
    }
    if n <= 120 {
        for (at, _) in s.char_indices().skip(1) {
            let mut insp = f.create(&ctx()).expect("inspector");
            let mut text = insp.feed(&s[..at]).emit_text;
            text.push_str(&insp.feed(&s[at..]).emit_text);
            text.push_str(&insp.finish().emit_text);
            assert_eq!(text, whole.text, "split at {at}: {s:?}");
        }
    }
    whole
}

/// Cells and what comes out, each in a GFM and in an HTML table under
/// `header`.
fn assert_cells(header: &str, cases: &[(&str, &str, usize)]) {
    let f = names();
    let mut wrong = Vec::new();
    for (cell, want, count) in cases {
        for (front, back) in [
            (format!("| {header} |\n|---|\n| "), " |\n"),
            (
                format!("<table><tr><th>{header}</th></tr><tr><td>"),
                "</td></tr></table>",
            ),
        ] {
            let r = output(&f, &format!("{front}{cell}{back}"));
            if r.text != format!("{front}{want}{back}") || found(&r) != *count {
                wrong.push(format!("{cell:?} -> {:?} ({})", r.text, found(&r)));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn assert_cells_untouched(header: &str, cells: &[&str]) {
    let cases: Vec<(&str, &str, usize)> = cells.iter().map(|c| (*c, *c, 0)).collect();
    assert_cells(header, &cases);
}

#[test]
fn every_name_of_a_list_in_a_cell_is_masked() {
    let cases = [
        ("홍길동, 김철수", "홍*동, 김*수", 2),
        ("홍길동/김철수", "홍*동/김*수", 2),
        ("홍길동·김철수", "홍*동·김*수", 2),
        ("홍길동、김철수", "홍*동、김*수", 2),
        ("홍길동; 김철수", "홍*동; 김*수", 2),
        ("홍길동 및 김철수", "홍*동 및 김*수", 2),
        ("홍길동과 김철수", "홍*동과 김*수", 2),
        ("김민지와 김철수", "김*지와 김*수", 2),
        ("홍길동 & 김철수", "홍*동 & 김*수", 2),
        ("홍길동 과장, 김철수 대리", "홍*동 과장, 김*수 대리", 2),
        ("홍길동(팀장), 김철수(대리)", "홍*동(팀장), 김*수(대리)", 2),
        (
            "홍길동/영업팀, 김철수/개발팀",
            "홍*동/영업팀, 김*수/개발팀",
            2,
        ),
        ("홍길동, 김철수 외 2명", "홍*동, 김*수 외 2명", 2),
        ("**홍길동**, **김철수**", "**홍*동**, **김*수**", 2),
        ("홍길동<br>김철수, 이영희", "홍*동<br>김*수, 이*희", 3),
        // longer than the line one name is read in
        (
            "홍길동, 김철수, 이영희, 박민수, 최지우, 정다은, 강하늘, 윤서연",
            "홍*동, 김*수, 이*희, 박*수, 최*우, 정*은, 강*늘, 윤*연",
            8,
        ),
    ];
    for header in ["성명", "담당자"] {
        assert_cells(header, &cases);
    }
    assert_cells(
        "Full Name",
        &[
            ("John Smith, Anna Lee", "J*** S****, A*** L**", 2),
            ("John Smith and Anna Lee", "J*** S**** and A*** L**", 2),
            ("John Smith & Anna Lee", "J*** S**** & A*** L**", 2),
            (
                "John Smith, Anna Lee, and Bob Ray",
                "J*** S****, A*** L**, and B** R**",
                3,
            ),
            (
                "John Smith (manager); Anna Lee (sales)",
                "J*** S**** (manager); A*** L** (sales)",
                2,
            ),
            ("Smith, John; Lee, Anna", "S****, J***; L**, A***", 2),
            ("홍길동, John Smith", "홍*동, J*** S****", 2),
        ],
    );
}

#[test]
fn a_cell_that_is_no_list_of_names_gives_its_first_name_only() {
    assert_cells(
        "성명",
        &[
            ("홍길동 과장", "홍*동 과장", 1),
            ("홍길동, 이상 징후 없음", "홍*동, 이상 징후 없음", 1),
            ("홍길동, 영업팀", "홍*동, 영업팀", 1),
            (
                "홍길동과 협의 후 김철수 확인",
                "홍*동과 협의 후 김철수 확인",
                1,
            ),
            ("영업팀, 관리팀", "영업팀, 관리팀", 0),
            ("서울, 부산, 강남", "서울, 부산, 강남", 0),
        ],
    );
    // a role header reads Korean names only
    assert_cells(
        "담당자",
        &[
            ("홍길동, John Smith", "홍*동, John Smith", 1),
            ("John Smith, Anna Lee", "John Smith, Anna Lee", 0),
            ("JOHN SMITH", "JOHN SMITH", 0),
        ],
    );
    assert_cells_untouched("recipient", &["John Smith (manager)", "HONG GILDONG"]);
}

#[test]
fn full_names_in_capitals_are_masked() {
    let cases = [
        ("JOHN SMITH", "J*** S****", 1),
        ("KIM, MINSU", "K**, M****", 1),
        ("HONG GILDONG", "H*** G******", 1),
        ("HONG GIL-DONG", "H*** G**-D***", 1),
        ("JOHN F. SMITH", "J*** F. S****", 1),
        ("JOHN F SMITH", "J*** F S****", 1),
        ("DE LA CRUZ, JUAN", "D* L* C***, J***", 1),
        ("DR. JOHN SMITH", "DR. J*** S****", 1),
        ("HONG/GILDONG MR", "H***/G****** MR", 1),
        ("KIM Minsu", "K** M****", 1),
        ("SMITH, John", "S****, J***", 1),
        ("John SMITH", "J*** S****", 1),
        ("SMITH John", "S**** J***", 1),
        ("John F. SMITH", "J*** F. S****", 1),
        ("Minsu KIM", "M**** K**", 1),
        ("Gil-dong HONG", "G**-d*** H***", 1),
        ("JOHN SMITH, ANNA LEE", "J*** S****, A*** L**", 2),
        ("JOHN SMITH (SALES)", "J*** S**** (SALES)", 1),
    ];
    for header in ["Full Name", "성명", "customer_name"] {
        assert_cells(header, &cases);
    }
}

#[test]
fn capitals_that_are_no_names_are_left_alone() {
    assert_cells_untouched(
        "Full Name",
        &[
            // states and sums
            "N/A",
            "TBD",
            "NONE",
            "UNKNOWN",
            "TOTAL",
            "GRAND TOTAL",
            "NOT AVAILABLE",
            "ON HOLD",
            "SOLD OUT",
            "DUPLICATE ENTRY",
            "TBC XXX",
            // companies, roles, goods and places
            "ACME INC",
            "ACME CORP",
            "SMITH TRADING CO LTD",
            "HANBIT CO",
            "API Key",
            "Key API",
            "JSON Schema",
            "Open SSL",
            "ACME Widgets Limited",
            "Samsung TV",
            "Sales TEAM",
            "Galaxy TAB",
            "SMITH & SONS",
            "SMITH BARNEY, INC.",
            "SALES MANAGER",
            "SENIOR ANALYST",
            "VICE CHAIRMAN",
            "IT HR",
            "GALAXY ULTRA",
            "IPHONE 15 PRO",
            "SEOUL KOREA",
            "NEW YORK",
            "HONG KONG",
            "UNITED KINGDOM",
            "AUSTIN, TEXAS",
            // one word, and all lowercase
            "MADONNA",
            "john smith",
        ],
    );
}

#[test]
fn text_behind_a_latin_full_name_stays() {
    assert_cells(
        "Full Name",
        &[
            ("John Smith (manager)", "J*** S**** (manager)", 1),
            ("John Smith, PhD", "J*** S****, PhD", 1),
            ("John Smith PhD", "J*** S**** PhD", 1),
            ("Dr. John Smith, MD, MBA", "Dr. J*** S****, MD, MBA", 1),
            ("John Smith, Nurse", "J*** S****, Nurse", 1),
            ("John Smith Consultant", "J*** S**** Consultant", 1),
            ("John Smith Junior", "J*** S**** J*****", 1),
            ("John Smith - Sales", "J*** S**** - Sales", 1),
            ("John Smith, Sales", "J*** S****, Sales", 1),
            ("John Smith / Sales", "J*** S**** / Sales", 1),
            ("John Smith: absent", "J*** S****: absent", 1),
            ("Smith, John (manager)", "S****, J*** (manager)", 1),
            ("**John Smith** (manager)", "**J*** S****** (manager)", 1),
            (
                "John Smith (Senior Vice President of Regional Business Development)",
                "J*** S**** (Senior Vice President of Regional Business Development)",
                1,
            ),
            // a name that goes on behind the comma
            ("Smith, Anna Marie", "S****, A*** M****", 1),
            ("Garcia Lopez, Maria", "G***** L****, M****", 1),
        ],
    );
    assert_cells_untouched(
        "Full Name",
        &[
            "John Smith & Sons",
            "Smith Barney, Inc.",
            "Red, Green, Blue",
            "Sales (John)",
            "Customer Service - Seoul",
            "John Smith is on leave",
        ],
    );
}

/// Whole texts and what comes out, with the number of names.
fn assert_texts(cases: &[(&str, &str, usize)]) {
    let f = names();
    let mut wrong = Vec::new();
    for (text, want, count) in cases {
        let r = output(&f, text);
        if r.text != *want || found(&r) != *count {
            wrong.push(format!("{text:?} -> {:?} ({})", r.text, found(&r)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn assert_texts_untouched(texts: &[&str]) {
    let cases: Vec<(&str, &str, usize)> = texts.iter().map(|t| (*t, *t, 0)).collect();
    assert_texts(&cases);
}

#[test]
fn a_header_row_of_td_cells_heads_the_table() {
    assert_texts(&[
        (
            "<table><tr><td>성명</td><td>부서</td></tr><tr><td>홍길동</td><td>영업</td></tr></table>",
            "<table><tr><td>성명</td><td>부서</td></tr><tr><td>홍*동</td><td>영업</td></tr></table>",
            1,
        ),
        (
            "<table><tr><td><b>성 명</b></td></tr><tr><td><p>홍길동</p></td></tr></table>",
            "<table><tr><td><b>성 명</b></td></tr><tr><td><p>홍*동</p></td></tr></table>",
            1,
        ),
        (
            "<table><thead><tr><td>성명</td></tr></thead><tbody><tr><td>홍길동</td></tr></tbody></table>",
            "<table><thead><tr><td>성명</td></tr></thead><tbody><tr><td>홍*동</td></tr></tbody></table>",
            1,
        ),
        // every row of <thead>
        (
            "<table><thead><tr><td>인적사항</td><td>비고</td></tr><tr><td>부서</td><td>성명</td></tr></thead>\
             <tr><td>영업</td><td>홍길동</td></tr></table>",
            "<table><thead><tr><td>인적사항</td><td>비고</td></tr><tr><td>부서</td><td>성명</td></tr></thead>\
             <tr><td>영업</td><td>홍*동</td></tr></table>",
            1,
        ),
        // a title over the table, and end tags left out
        (
            "<table><tr><td colspan=\"2\">고객 명단<tr><td>No<td>성명<tr><td>1<td>홍길동</table>",
            "<table><tr><td colspan=\"2\">고객 명단<tr><td>No<td>성명<tr><td>1<td>홍*동</table>",
            1,
        ),
        // the header repeated further down is data and changes nothing
        (
            "<table><tr><td>성명</td><td>지급일</td></tr><tr><td>홍길동</td><td>1</td></tr>\
             <tr><td>성명</td><td>지급일</td></tr><tr><td>김철수</td><td>2</td></tr></table>",
            "<table><tr><td>성명</td><td>지급일</td></tr><tr><td>홍*동</td><td>1</td></tr>\
             <tr><td>성명</td><td>지급일</td></tr><tr><td>김*수</td><td>2</td></tr></table>",
            2,
        ),
        (
            "<table><tr><td>Full Name</td><td>Start Date</td></tr><tr><td>JOHN SMITH</td><td>-</td></tr>\
             <tr><td>FULL NAME</td><td>START DATE</td></tr></table>",
            "<table><tr><td>Full Name</td><td>Start Date</td></tr><tr><td>J*** S****</td><td>-</td></tr>\
             <tr><td>FULL NAME</td><td>START DATE</td></tr></table>",
            1,
        ),
    ]);
}

#[test]
fn td_cells_that_head_nothing_are_data() {
    assert_texts_untouched(&[
        // the first row is data
        "<table><tr><td>영업</td><td>1</td></tr><tr><td>홍길동</td><td>2</td></tr></table>",
        // and so is every later row
        "<table><tr><td>영업</td><td>1</td></tr><tr><td>성명</td><td>2</td></tr><tr><td>홍길동</td><td>3</td></tr></table>",
        // a label inside a sentence
        "<table><tr><td>성명을 적어 주세요</td><td>-</td></tr><tr><td>홍길동</td><td>-</td></tr></table>",
        "<table><tr><td>고객 성명 및 연락처</td></tr><tr><td>홍길동</td></tr></table>",
        // a form whose value is no name, or is still to come
        "<table><tr><td>성명</td><td></td></tr><tr><td>지원분야</td><td></td></tr></table>",
        "<table><tr><td>담당자</td><td>010-0000-0000</td></tr><tr><td>고객사</td><td>-</td></tr></table>",
        // a column that ended with its table
        "<table><tr><td>성명</td></tr></table><table><tr><td>지역</td></tr><tr><td>홍길동</td></tr></table>",
        // no table at all
        "<tr><td>성명</td></tr><tr><td>홍길동</td></tr>",
        // what a name column holds besides names
        "<table><tr><td>성명</td></tr><tr><td>영업팀</td></tr><tr><td>서울</td></tr><tr><td>팀장</td></tr>\
         <tr><td>합계</td></tr><tr><td>1,200</td></tr><tr><td>2026-12-16</td></tr></table>",
        // a role header reads no Latin names
        "<table><tr><td>담당자</td></tr><tr><td>John Smith</td></tr><tr><td>JOHN SMITH</td></tr></table>",
    ]);
}

#[test]
fn names_in_delimited_text_are_masked() {
    assert_texts(&[
        (
            "성명,부서\n홍길동,영업\n김철수,개발\n",
            "성명,부서\n홍*동,영업\n김*수,개발\n",
            2,
        ),
        (
            "성명\t부서\n홍길동\t영업\n김철수\t개발",
            "성명\t부서\n홍*동\t영업\n김*수\t개발",
            2,
        ),
        // blanks and CRLF; text in front and behind
        (
            "명단입니다.\r\n\r\n부서, 성명\r\n영업, 홍길동 과장\r\n\r\n이상입니다.",
            "명단입니다.\r\n\r\n부서, 성명\r\n영업, 홍*동 과장\r\n\r\n이상입니다.",
            1,
        ),
        // quoted fields
        (
            "No,\"Full Name\",City\n1,\"Smith, John\",\"a, \"\"b\"\"\"\n2,JOHN SMITH,Seoul\n",
            "No,\"Full Name\",City\n1,\"S****, J***\",\"a, \"\"b\"\"\"\n2,J*** S****,Seoul\n",
            2,
        ),
        (
            "부서,담당자\n영업,\"홍길동, 김철수\"\n",
            "부서,담당자\n영업,\"홍*동, 김*수\"\n",
            2,
        ),
        // the last line of an output that breaks off
        (
            "성명,부서,비고\n홍길동,영업,-\n김철수,개",
            "성명,부서,비고\n홍*동,영업,-\n김*수,개",
            2,
        ),
        // a line with another number of fields ends the table
        (
            "성명,부서\n홍길동,영업\n이상, 끝, -\n김철수,개발\n",
            "성명,부서\n홍*동,영업\n이상, 끝, -\n김철수,개발\n",
            1,
        ),
    ]);
    // in a code block: reported, not rewritten
    assert_texts(&[(
        "```csv\n성명,부서\n홍길동,영업\n```\n",
        "```csv\n성명,부서\n홍길동,영업\n```\n",
        1,
    )]);
}

#[test]
fn lines_with_commas_that_are_no_table_are_left_alone() {
    assert_texts_untouched(&[
        // no line of data, or not as many fields
        "성명,부서\n",
        "성명,부서\n\n홍길동,영업\n",
        "성명,부서\n홍길동,영업,과장\n",
        "성명,부서\n홍길동\n",
        // no label of a name column
        "지역,담당\n서울,홍길동\n",
        "Name,City\nJohn Smith,Seoul\n",
        // a header of sentences, or of a label and its value
        "성명, 부서, 연락처를 모두 적어 주세요.\n홍길동, 김철수, 이영희\n",
        "회의에는 담당자, 팀장이 참석했습니다.\n홍길동, 영업\n",
        "성명,홍길동\n지원분야,영업\n",
        // prose, addresses, numbers, source code and log lines
        "홍길동, 김철수, 이영희가 참석했습니다.\n사과, 배, 감\n",
        "서울시 중구 세종대로 110, 5층\n부산시 해운대구, 3층\n",
        "1,200,300\n4,500,600\n",
        "fn send(sender, recipient) {\n    홍길동, 김철수\n",
        "SELECT customer_name, amount FROM t\nJohn Smith, 30\n",
        "  sender,\n  recipient,\n  홍길동,\n",
        "2026-12-16 12:00:00, INFO, recipient\n2026-12-16 12:00:01, INFO, 홍길동\n",
        // what is no name in a name column, and a name with text behind it
        "성명,부서\n영업팀,서울\n합계,3\n2026-12-16,1\n홍길동 이름이 적힌 건,-\n",
        "담당자,부서\nJohn Smith,Sales\n",
    ]);
}

#[test]
fn a_table_on_the_line_of_a_list_marker_is_read() {
    assert_texts(&[
        (
            "- | 성명 | 부서 |\n  |---|---|\n  | 홍길동 | 영업 |\n",
            "- | 성명 | 부서 |\n  |---|---|\n  | 홍*동 | 영업 |\n",
            1,
        ),
        (
            "1. | 부서 | 성명 |\n   |---|---|\n   | 영업 | 홍길동 |\n",
            "1. | 부서 | 성명 |\n   |---|---|\n   | 영업 | 홍*동 |\n",
            1,
        ),
        // the same cell in a table without outer pipes is a cell
        (
            "* | 성명\n---|---\n1 | 홍길동\n",
            "* | 성명\n---|---\n1 | 홍*동\n",
            1,
        ),
    ]);
}

/// A lead-in and a unit that repeats behind it for as long as the response
/// goes on.
fn unending() -> Vec<(&'static str, &'static str, &'static str)> {
    let prose = "그리고 설명이 계속 이어지는 문장입니다. ";
    vec![
        ("<td> row without end", "<table><tr>", "<td>성명</td>"),
        (
            "<td> header tables",
            "",
            "<table><tr><td>성명</td><td>부서</td></tr><tr><td>홍길동</td><td>-</td></tr>",
        ),
        (
            "<td> rows in <thead>",
            "<table><thead>",
            "<tr><td>성명</td><td>부서</td></tr>",
        ),
        (
            "open cell under a <td> header",
            "<table><tr><td>성명</td></tr><tr><td>",
            prose,
        ),
        ("Markdown list of names", "| 성명 |\n|---|\n| ", "홍길동, "),
        (
            "HTML list of names",
            "<table><tr><td>Full Name</td></tr><tr><td>",
            "JOHN SMITH (a), ",
        ),
        (
            "rows of lists",
            "| 성명 |\n|---|\n",
            "| 홍길동 과장, 김철수(팀장) 및 이영희, 박민수 외 2명 |\n",
        ),
        (
            "rows of Latin lists",
            "| Full Name |\n|---|\n",
            "| John Smith, Anna Lee (sales); Bob Ray and Tom Fox - HR |\n",
        ),
        (
            "rows in capitals",
            "| Full Name |\n|---|\n",
            "| HONG GILDONG |\n| KIM, MINSU |\n",
        ),
        ("delimited lines", "성명,부서\n", "홍길동,영업\n"),
        ("delimited line without end", "성명,부서\n", prose),
        ("delimited name without end", "성명,부서\n홍길동,", prose),
        ("commas without end", "성명,부서\n", ","),
        ("quotes without end", "성명,부서\n", "\""),
        ("quoted field without end", "성명,부서\n\"", "홍길동, "),
        ("header lines", "", "성명,부서,비고\n"),
        ("header line without end", "", "성명,"),
        ("form rows", "", "| 성명 | 홍길동 | 부서 | 영업 |\n"),
        ("form row without end", "", "| 성명 | 홍길동 "),
        ("cells behind a form value", "| 성명 | 홍길동 |", " 가 |"),
        ("cell behind a form value", "| 성명 | 홍길동 | ", prose),
        ("open cell of a form", "| 성명 | 홍길동", prose),
        (
            "delimiter cells behind a form row",
            "| 성명 | 홍길동 |\n",
            "|---",
        ),
        (
            "cell below a form row",
            "| 성명 | 홍길동 |\n|---|---|\n",
            "부서 ",
        ),
        (
            "HTML form rows",
            "<table>",
            "<tr><th>성명</th><td>홍길동</td><td>담당자</td><td>김철수</td></tr>",
        ),
        (
            "open HTML cell of a form",
            "<table><tr><th>성명</th><td>",
            prose,
        ),
        ("definition list", "<dl>", "<dt>성명</dt><dd>홍길동</dd>"),
        ("terms without end", "<dl><dt>", "성명<dd>"),
    ]
}

/// The most chars held back while `text` arrives in 32-char chunks.
fn held(f: &DlpFactory, text: &str) -> usize {
    run(f, text, 32).held
}

#[test]
fn a_stream_is_held_back_by_a_bounded_number_of_chars() {
    // the longest HTML cell (2048), the eighth of it that may arrive before a
    // long hold is looked at again, and a chunk
    const TABLE: usize = 2048 * 8 / 7 + 64;
    // the longest line of delimited text (1024)
    const LINE: usize = 1024 * 8 / 7 + 64;
    let f = names();
    let mut wrong = Vec::new();
    for (label, lead, unit) in unending() {
        let bound = if ["cell", "list", "form"].iter().any(|w| label.contains(w)) {
            TABLE
        } else {
            LINE
        };
        let text = |chars: usize| format!("{lead}{}", unit.repeat(chars / unit.chars().count()));
        let (short, long) = (held(&f, &text(24_000)), held(&f, &text(72_000)));
        // (the inspector holds back 512 chars of any text at least)
        if short.max(long) > 512 + bound {
            wrong.push(format!("{label}: {short} / {long}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn unending_tables_stream_in_linear_time() {
    let f = names();
    let took = |text: &str| {
        let t = Instant::now();
        run(&f, text, 32);
        t.elapsed()
    };
    let mut wrong = Vec::new();
    for (label, lead, unit) in unending() {
        let text = |bytes: usize| format!("{lead}{}", unit.repeat(bytes / unit.len()));
        let quarter = took(&text(128 * 1024));
        let full = took(&text(512 * 1024));
        // linear is 4 times the quarter, quadratic 16 times
        if full > quarter * 9 + Duration::from_secs(2) {
            wrong.push(format!("{label}: {quarter:?} -> {full:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn streamed_output_equals_the_output_of_the_whole_text() {
    let f = names();
    let long = "가나다라 마바사 ".repeat(90);
    let parts: &[&str] = &[
        "성명,부서\n",
        "부서\t담당자\n",
        "No,\"Full Name\"\r\n",
        "홍길동,영업\n",
        "영업\t홍길동, 김철수\n",
        "1,\"Smith, John\"\r\n",
        "JOHN SMITH,",
        "| Full Name | 성명 |\n|---|---|\n",
        "| JOHN SMITH (a), Anna Lee | 홍길동 및 김철수 |\n",
        "- | 성명 |\n  |---|\n",
        "  | 홍길동/영업팀, 김철수 |\n",
        "<table><tr><td>성명</td><td>부서</td></tr>",
        "<table><thead><tr><td>Full Name</td></tr></thead>",
        "<table><tr><td colspan=2>명단</td></tr><tr><td>",
        "<tr><td>홍길동, 김철수</td><td>영업</td></tr>",
        "<tr><td>KIM, MINSU</td>",
        "</table>",
        "<tbody>",
        "<td>",
        "성명",
        "</td>",
        "홍길동",
        "김철수 과장",
        " 및 ",
        "과 ",
        ", ",
        ",",
        "\t",
        "\"",
        "\n",
        "\r\n",
        "(",
        ")",
        " - ",
        "/",
        "&",
        " and ",
        "John Smith",
        "(Hong Gildong)",
        "(洪吉童)",
        "John SMITH",
        "ANNA LEE",
        "PhD",
        "| ",
        "**",
        "| 성명 | 홍길동 |\n",
        "| 성명 | 홍길동 | 담당자 | 김철수 |\n",
        "Full Name | John Smith\n",
        "|---|---|\n",
        "--- | ---\n",
        "|---|",
        "> ",
        "|",
        "-",
        "이름 | ",
        "<tr><th>성명</th><td>홍길동</td>",
        "<tr><td>담당자</td><td>",
        "<dl><dt>성명</dt><dd>홍길동",
        "<dt>",
        "<dd>",
        "</dl>",
        "<br>",
        &long,
    ];
    let mut rng = Rng(7);
    for round in 0..1500 {
        let n = 2 + rng.below(24);
        let text: String = (0..n).map(|_| parts[rng.below(parts.len())]).collect();
        let whole = run(&f, &text, text.chars().count());
        for chunk in [1, 5, 64] {
            let r = run(&f, &text, chunk);
            assert_eq!(r.text, whole.text, "round {round}, chunk {chunk}: {text:?}");
        }
    }
}

#[test]
fn a_name_behind_its_label_in_a_form_row_is_masked() {
    assert_texts(&[
        (
            "| 항목 | 내용 |\n|---|---|\n| 성명 | 홍길동 |\n| 연락처 | 010-1234-5678 |\n",
            "| 항목 | 내용 |\n|---|---|\n| 성명 | 홍*동 |\n| 연락처 | 010-1234-5678 |\n",
            1,
        ),
        // no header row
        (
            "| 성명 | 홍길동 |\n| 부서 | 영업 |\n",
            "| 성명 | 홍*동 |\n| 부서 | 영업 |\n",
            1,
        ),
        ("| 성명 | 홍길동 |", "| 성명 | 홍*동 |", 1),
        // no outer pipes, quoted, in a list item
        (
            "성명 | 홍길동\n부서 | 영업\n",
            "성명 | 홍*동\n부서 | 영업\n",
            1,
        ),
        (
            "> | 부서 | 영업 |\n> | **성 명** | **홍길동** |\n",
            "> | 부서 | 영업 |\n> | **성 명** | **홍*동** |\n",
            1,
        ),
        (
            "- | 성명 | 홍길동 |\n  | 부서 | 영업 |\n",
            "- | 성명 | 홍*동 |\n  | 부서 | 영업 |\n",
            1,
        ),
        // two pairs in a row, and a label in front of a label
        (
            "| 성명 | 홍길동 | 부서 | 영업 |\n| 직위 | 과장 | 담당자 | 김철수 |\n",
            "| 성명 | 홍*동 | 부서 | 영업 |\n| 직위 | 과장 | 담당자 | 김*수 |\n",
            2,
        ),
        (
            "| 신청인 | 성명 | 홍길동 과장, 김철수 |\n",
            "| 신청인 | 성명 | 홍*동 과장, 김*수 |\n",
            2,
        ),
        // the first row in the place of the header
        (
            "| 성명 | 홍길동 |\n|---|---|\n| 지원분야 | 영업 |\n",
            "| 성명 | 홍*동 |\n|---|---|\n| 지원분야 | 영업 |\n",
            1,
        ),
        (
            "| 성명 | 이유진 |\n|---|---|\n\n",
            "| 성명 | 이*진 |\n|---|---|\n\n",
            1,
        ),
        // Latin names
        (
            "| Field | Value |\n|---|---|\n| Full Name | John Smith |\n| Email | a@example.com |\n",
            "| Field | Value |\n|---|---|\n| Full Name | J*** S**** |\n| Email | a@example.com |\n",
            1,
        ),
        (
            "| Customer Name | John Smith |\n| Plan | Pro |\n",
            "| Customer Name | J*** S**** |\n| Plan | Pro |\n",
            1,
        ),
        (
            "| 구분 | 값 |\n|---|---|\n| 성명 | HONG GILDONG (sales) |\n",
            "| 구분 | 값 |\n|---|---|\n| 성명 | H*** G****** (sales) |\n",
            1,
        ),
        // a name of two syllables where the row can be no header
        (
            "| 부서 | 영업 |\n| 성명 | 김훈 |\n",
            "| 부서 | 영업 |\n| 성명 | 김* |\n",
            1,
        ),
        // a seal or a signature behind the name
        (
            "| 부서 | 영업 |\n| 성명 | 홍길동 (인) |\n| 대표자 | 김철수 서명 |\n",
            "| 부서 | 영업 |\n| 성명 | 홍*동 (인) |\n| 대표자 | 김*수 서명 |\n",
            2,
        ),
    ]);
    assert_texts(&[
        (
            "<table><tr><th>성명</th><td>홍길동</td></tr><tr><th>부서</th><td>영업</td></tr></table>",
            "<table><tr><th>성명</th><td>홍*동</td></tr><tr><th>부서</th><td>영업</td></tr></table>",
            1,
        ),
        (
            "<table><tr><td>성명</td><td>홍길동</td><td>생년월일</td><td>1990-01-01</td></tr></table>",
            "<table><tr><td>성명</td><td>홍*동</td><td>생년월일</td><td>1990-01-01</td></tr></table>",
            1,
        ),
        (
            "<table><tr><th>No</th><td>1</td><th>성명</th><td><b>김훈</b></td></tr></table>",
            "<table><tr><th>No</th><td>1</td><th>성명</th><td><b>김*</b></td></tr></table>",
            1,
        ),
        (
            "<table><tr><td>부서</td><td>영업</td></tr><tr><td>Full Name</td><td>JOHN SMITH</td></tr></table>",
            "<table><tr><td>부서</td><td>영업</td></tr><tr><td>Full Name</td><td>J*** S****</td></tr></table>",
            1,
        ),
        // the labels below a form row are no names
        (
            "<table><tr><td>성명</td><td>홍길동</td></tr><tr><td>지원분야</td><td>영업</td></tr></table>",
            "<table><tr><td>성명</td><td>홍*동</td></tr><tr><td>지원분야</td><td>영업</td></tr></table>",
            1,
        ),
        // definition lists
        (
            "<dl><dt>성명</dt><dd>홍길동</dd><dt>담당자</dt><dd>미정</dd></dl>",
            "<dl><dt>성명</dt><dd>홍*동</dd><dt>담당자</dt><dd>미정</dd></dl>",
            1,
        ),
    ]);
}

#[test]
fn a_header_row_is_no_form_row() {
    assert_texts(&[
        // a label that is shaped like a name
        (
            "| 성명 | 고유명 |\n|---|---|\n| 홍길동 | - |\n",
            "| 성명 | 고유명 |\n|---|---|\n| 홍*동 | - |\n",
            1,
        ),
        (
            "| 성명 | 주인공 |\n|---|---|\n| 홍길동 | - |\n",
            "| 성명 | 주인공 |\n|---|---|\n| 홍*동 | - |\n",
            1,
        ),
        (
            "| Full Name | Pink Elephant |\n|---|---|\n| John Smith | - |\n",
            "| Full Name | Pink Elephant |\n|---|---|\n| J*** S**** | - |\n",
            1,
        ),
        (
            "| 성명 | 전공 |\n|---|---|\n| 미정 | - |\n| 홍길동 | - |\n",
            "| 성명 | 전공 |\n|---|---|\n| 미정 | - |\n| 홍*동 | - |\n",
            1,
        ),
        // in a table with a name column the column goes first; the header
        // repeated in it stays
        (
            "| 구분 | 성명 | 비고 |\n|---|---|---|\n| 담당자 | 홍길동 | - |\n| - | 성명 | 주인공 |\n",
            "| 구분 | 성명 | 비고 |\n|---|---|---|\n| 담당자 | 홍*동 | - |\n| - | 성명 | 주인공 |\n",
            1,
        ),
        // a form row beside the name column
        (
            "| 성명 | 구분 | 비고 |\n|---|---|---|\n| 홍길동 | 보호자 | 김철수 |\n",
            "| 성명 | 구분 | 비고 |\n|---|---|---|\n| 홍*동 | 보호자 | 김*수 |\n",
            2,
        ),
    ]);
    assert_texts_untouched(&[
        "| 성명 | 부서 |\n",
        "| 이름 | 가격 |\n| 노트북 | 1000 |\n",
        "| 성명 | 전공 | 지급일 |\n| - | - | - |\n",
        "<table><tr><th>성명</th><th>주인공</th></tr></table>",
        "<table><tr><td>성명</td><td>전공</td><td>지급일</td></tr></table>",
    ]);
}

#[test]
fn values_of_forms_that_are_no_names_are_left_alone() {
    let values = [
        "",
        "-",
        "N/A",
        "미정",
        "필수",
        "선택",
        "공석",
        "서울",
        "성남시",
        "영업팀",
        "지원부",
        "팀장",
        "합계",
        "1,200",
        "2026-12-16",
        "010-1234-5678",
        "문자열",
        "string",
        "한글 2~4자",
        "최대 10자",
        "사용자의 이름",
        "공백 없이 입력",
        "주문한 사람의 이름",
        "변수명으로 쓰입니다",
        "변수명",
        "고객사",
        "최종학력",
        "영문 이름을 적습니다.",
        "성명 변경 절차",
        "First and last name",
        "The name of the customer",
        "Required",
        "Not Available",
        "ACME INC",
        "john smith",
    ];
    let mut texts = Vec::new();
    for label in ["성명", "이름", "담당자", "Full Name"] {
        for value in values {
            texts.push(format!(
                "| 항목 | 설명 |\n|---|---|\n| {label} | {value} |\n"
            ));
            texts.push(format!("| {label} | {value} |\n| 부서 | - |\n"));
            texts.push(format!(
                "<table><tr><th>{label}</th><td>{value}</td></tr></table>"
            ));
        }
    }
    let mut texts: Vec<&str> = texts.iter().map(String::as_str).collect();
    texts.extend([
        // a label in a longer text, at the end of a row, or of something else
        "| 성명 변경 절차 | 홍길동 |\n",
        "| 홍길동 | 성명 |\n| 부서 | - |\n",
        "| 성명 | | 홍길동 |\n",
        "| Name | John Smith |\n| 제품명 | 홍길동 |\n",
        // a role label reads Korean names only
        "| 담당자 | John Smith |\n| recipient | JOHN SMITH |\n",
        // the label ends with its row
        "| 부서 | 성명 |\n홍길동\n",
        "<table><tr><th>성명</th></tr></table><td>홍길동</td>",
    ]);
    assert_texts_untouched(&texts);
}

#[test]
fn the_same_name_in_a_second_script_is_masked() {
    let both = [
        ("홍길동(Hong Gildong)", "홍*동(H*** G******)", 2),
        ("홍길동 (HONG GILDONG)", "홍*동 (H*** G******)", 2),
        ("홍길동 / Hong Gildong", "홍*동 / H*** G******", 2),
        ("홍길동(洪吉童)", "홍*동(洪*童)", 2),
        ("이영희 (Younghee LEE)", "이*희 (Y******* L**)", 2),
        (
            "홍길동 과장(Hong Gildong), 김철수(KIM, CHULSOO)",
            "홍*동 과장(H*** G******), 김*수(K**, C******)",
            4,
        ),
        (
            "**홍길동** (**Hong Gildong**)",
            "**홍*동** (**H*** G********)",
            2,
        ),
        // a role or a remark stays
        ("홍길동(팀장)", "홍*동(팀장)", 1),
        ("홍길동(Sales Team)", "홍*동(Sales Team)", 1),
        ("홍길동(營業)", "홍*동(營業)", 1),
    ];
    for header in ["성명", "담당자"] {
        assert_cells(header, &both);
    }
    assert_cells(
        "Full Name",
        &[
            ("Hong Gildong (홍길동)", "H*** G****** (홍*동)", 2),
            ("Hong Gildong / 홍길동", "H*** G****** / 홍*동", 2),
            ("홍길동<br>(Hong Gildong)", "홍*동<br>(H*** G******)", 2),
            ("John Smith (manager)", "J*** S**** (manager)", 1),
            ("John Smith (팀장)", "J*** S**** (팀장)", 1),
            ("John Smith (신입생)", "J*** S**** (신입생)", 1),
            ("John Smith (조교수)", "J*** S**** (조교수)", 1),
            ("John Smith (영업)", "J*** S**** (영업)", 1),
        ],
    );
    // under a role header the family names have to agree
    assert_cells(
        "담당자",
        &[
            ("홍길동(Samsung Securities)", "홍*동(Samsung Securities)", 1),
            ("홍길동 / Galaxy Securities", "홍*동 / Galaxy Securities", 1),
            ("Hong Gildong (홍길동)", "Hong Gildong (홍길동)", 0),
        ],
    );
    assert_texts(&[
        (
            "| 부서 | 영업 |\n| 성명 | 홍길동(Hong Gildong) |\n",
            "| 부서 | 영업 |\n| 성명 | 홍*동(H*** G******) |\n",
            2,
        ),
        (
            "<table><tr><th>담당자</th><td>홍길동 (HONG GILDONG)</td></tr></table>",
            "<table><tr><th>담당자</th><td>홍*동 (H*** G******)</td></tr></table>",
            2,
        ),
        (
            "성명,부서\n홍길동(Hong Gildong),영업\n",
            "성명,부서\n홍*동(H*** G******),영업\n",
            2,
        ),
    ]);
}
