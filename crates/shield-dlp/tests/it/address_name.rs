//! `address` and `name` PII kinds: what is found, what is not, masks, both
//! DLP directions, streaming. All names and addresses are made up.

use shield_config::{PromptDlpConfig, ResponseDlpConfig};
use shield_core::{
    Category, Finding, InspectCtx, InspectOutcome, PromptAction, PromptInspector,
    ResponseInspectorFactory, Source, Stage,
};
use shield_dlp::{DlpFactory, PromptDlp};
use uuid::Uuid;

// ---------------------------------------------------------------- helpers

fn engine(yaml: &str) -> PromptDlp {
    let cfg: PromptDlpConfig = serde_yaml::from_str(yaml).unwrap();
    PromptDlp::from_config(&cfg).unwrap().unwrap()
}

fn request(kind: &str) -> PromptDlp {
    engine(&format!(
        "enabled: true\nsecrets: null\npii: {{ {kind}: redact }}"
    ))
}

/// The matched substrings.
fn found<'a>(dlp: &PromptDlp, text: &'a str) -> Vec<&'a str> {
    dlp.scan(text).into_iter().map(|m| &text[m.span]).collect()
}

#[track_caller]
fn assert_found(dlp: &PromptDlp, cases: &[(&str, &str)]) {
    for (text, value) in cases {
        assert_eq!(found(dlp, text), [*value], "{text}");
    }
}

#[track_caller]
fn assert_clean(dlp: &PromptDlp, cases: &[&str]) {
    let hits: Vec<_> = cases
        .iter()
        .filter_map(|t| {
            let f = found(dlp, t);
            (!f.is_empty()).then(|| format!("{t:?} -> {f:?}"))
        })
        .collect();
    assert!(hits.is_empty(), "false positives:\n{}", hits.join("\n"));
}

fn response(yaml: &str) -> DlpFactory {
    let cfg: ResponseDlpConfig = serde_yaml::from_str(yaml).unwrap();
    DlpFactory::new(&cfg).unwrap()
}

fn ctx() -> InspectCtx {
    InspectCtx::new(
        Uuid::nil(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::ResponseChunk,
        "/v1/chat/completions",
    )
}

#[derive(Default)]
struct Run {
    text: String,
    findings: Vec<Finding>,
    blocked: bool,
}

impl Run {
    fn take(&mut self, o: InspectOutcome) {
        self.text.push_str(&o.emit_text);
        self.findings.extend(o.findings);
        self.blocked |= o.block;
    }
}

fn run_pieces<'a>(f: &DlpFactory, c: &InspectCtx, pieces: impl Iterator<Item = &'a str>) -> Run {
    let mut insp = f.create(c).expect("inspector");
    let mut r = Run::default();
    for p in pieces {
        r.take(insp.feed(p));
        if r.blocked {
            return r;
        }
    }
    r.take(insp.finish());
    r
}

fn chunks(s: &str, n: usize) -> Vec<String> {
    let cs: Vec<char> = s.chars().collect();
    cs.chunks(n).map(|c| c.iter().collect()).collect()
}

/// Whole-text result, asserted identical for chunk sizes 1..=40.
#[track_caller]
fn stream(f: &DlpFactory, s: &str) -> Run {
    let whole = run_pieces(f, &ctx(), std::iter::once(s));
    for n in 1..=40 {
        let parts = chunks(s, n);
        let r = run_pieces(f, &ctx(), parts.iter().map(String::as_str));
        assert_eq!(r.blocked, whole.blocked, "chunk {n}: {s:?}");
        assert_eq!(r.text, whole.text, "chunk {n}: {s:?}");
        assert_eq!(r.findings.len(), whole.findings.len(), "chunk {n}: {s:?}");
    }
    whole
}

// ---------------------------------------------------------------- address

#[test]
fn address_examples_are_found() {
    let dlp = request("address");
    for a in [
        "서울특별시 강남구 테헤란로 123",
        "서울 강남구 테헤란로7길 12-3 4층",
        "경기도 성남시 분당구 판교역로 235",
        "부산 해운대구 센텀중앙로 79",
        "서울시 강남구 역삼동 123-45",
        "경기도 화성시 봉담읍 와우리 12번지",
    ] {
        assert_eq!(found(&dlp, a), [a], "{a}");
        let in_sentence = format!("배송지는 {a} 입니다.");
        assert_eq!(found(&dlp, &in_sentence), [a], "{in_sentence}");
    }
}

#[test]
fn address_variants() {
    let dlp = request("address");
    let cases: &[(&str, &str)] = &[
        // without 시/도
        ("강남구 한빛로 12로 보내 주세요", "강남구 한빛로 12"),
        (
            "성남시 분당구 새솔로 7에 있습니다",
            "성남시 분당구 새솔로 7",
        ),
        ("해운대구 가람길 33-1", "해운대구 가람길 33-1"),
        // detail
        (
            "서울특별시 마포구 한빛로 45 101동 1203호 앞으로",
            "서울특별시 마포구 한빛로 45 101동 1203호",
        ),
        (
            "인천 연수구 가람로 8, 3층에서 회의",
            "인천 연수구 가람로 8, 3층",
        ),
        ("대전 유성구 새솔길 19 B1 창고", "대전 유성구 새솔길 19 B1"),
        (
            "서울 송파구 한빛로 100 (가람동) 방문",
            "서울 송파구 한빛로 100 (가람동)",
        ),
        (
            "수원시 영통구 새솔로 21 (가람동, 한빛빌딩)",
            "수원시 영통구 새솔로 21 (가람동, 한빛빌딩)",
        ),
        (
            "고양시 일산동구 한빛로 3 가람아파트 102동 304호",
            "고양시 일산동구 한빛로 3 가람아파트 102동 304호",
        ),
        (
            "광주 북구 가람로 5 A동 201호실",
            "광주 북구 가람로 5 A동 201호",
        ),
        // road forms
        (
            "경기 성남시 분당구 판교역로192번길 12",
            "경기 성남시 분당구 판교역로192번길 12",
        ),
        ("서울 관악구 가람로 14길 7-2", "서울 관악구 가람로 14길 7-2"),
        (
            "대구광역시 수성구 달구벌대로 2450",
            "대구광역시 수성구 달구벌대로 2450",
        ),
        ("서울 종로구 종로 51", "서울 종로구 종로 51"),
        (
            "서울 강남구 강남대로 지하 396",
            "서울 강남구 강남대로 지하 396",
        ),
        (
            "세종특별자치시 한누리대로 2130",
            "세종특별자치시 한누리대로 2130",
        ),
        ("세종시 조치원읍 새내로 9", "세종시 조치원읍 새내로 9"),
        (
            "강원특별자치도 춘천시 중앙로 1",
            "강원특별자치도 춘천시 중앙로 1",
        ),
        (
            "제주특별자치도 서귀포시 가람로 22",
            "제주특별자치도 서귀포시 가람로 22",
        ),
        // lot numbers
        ("서울 성동구 성수동2가 273-1", "서울 성동구 성수동2가 273-1"),
        ("중구 을지로3가 12번지 일대", "중구 을지로3가 12번지"),
        (
            "충청남도 아산시 배방읍 가람리 산 12-3",
            "충청남도 아산시 배방읍 가람리 산 12-3",
        ),
        (
            "경기도 양평군 서종면 문호리 45에 거주",
            "경기도 양평군 서종면 문호리 45",
        ),
        (
            "전북특별자치도 전주시 완산구 효자동 55-6 2층",
            "전북특별자치도 전주시 완산구 효자동 55-6 2층",
        ),
        // spacing, full-width, glued
        (
            "서울특별시 강남구 테헤란로 １２３",
            "서울특별시 강남구 테헤란로 １２３",
        ),
        (
            "서울  강남구  역삼동  １２３－４５",
            "서울  강남구  역삼동  １２３－４５",
        ),
        (
            "서울\u{3000}중구\u{00A0}한빛로 5",
            "서울\u{3000}중구\u{00A0}한빛로 5",
        ),
        ("서울시강남구테헤란로123", "서울시강남구테헤란로123"),
        (
            "경남 창원시 마산합포구 3·15대로 210",
            "경남 창원시 마산합포구 3·15대로 210",
        ),
        ("서울 성북구 가람로34다길 2", "서울 성북구 가람로34다길 2"),
        // position
        ("한빛시 말고 군포시 가람로 4", "군포시 가람로 4"),
        ("주소(서울 은평구 새솔길 6)로 발송", "서울 은평구 새솔길 6"),
        ("- 주소: 부산 남구 가람로 17, 우편", "부산 남구 가람로 17"),
        ("고객은 파주시 새솔로 88이 맞다고 했다", "파주시 새솔로 88"),
    ];
    assert_found(&dlp, cases);
}

#[test]
fn several_addresses_in_one_text() {
    let dlp = request("address");
    let text = "출발: 서울 강남구 테헤란로 123\n도착: 부산 해운대구 센텀중앙로 79, \
                반품지는 경기도 화성시 봉담읍 와우리 12번지 입니다.";
    assert_eq!(
        found(&dlp, text),
        [
            "서울 강남구 테헤란로 123",
            "부산 해운대구 센텀중앙로 79",
            "경기도 화성시 봉담읍 와우리 12번지",
        ]
    );
}

#[test]
fn address_negatives() {
    let dlp = request("address");
    assert_clean(
        &dlp,
        &[
            "3번 출구로 5분 걸립니다",
            "서울시 정책 로드맵 2024",
            "강남구 맛집 10선",
            "부산시 인구는 330만 명",
            "경기도 성남시에서 열린 행사",
            "버전 1.2.3 릴리스, 빌드 2024.12.01",
            "회의는 2024-12-01 10:30 에 시작합니다",
            // ordinary business Korean
            "강남구 방향으로 5분 정도 이동",
            "강남구 직원으로 3명 충원",
            "서초구 예정대로 3 단계 착수",
            "마포구 이메일로 3회 안내했습니다",
            "중구 목표대로 2024년 달성",
            "중구청으로 3월 중 제출",
            "송파구 봉사활동 3회 진행",
            "강남구 민원처리 12건 완료",
            "노원구 시설관리 2명 배치",
            "종로구 평가 결과 3위",
            "수원시 도로 3차로 확장 공사",
            "성남시 판교 테크노밸리 2단계",
            "테헤란로 123 건물 리모델링",
            "중앙로 12 구간 통제",
            "연구 목적으로 3개 샘플 수집",
            "도구 경로 2번을 확인",
            "당시 계획대로 5억 집행",
            "// 입구 처리: 최대로 3 재시도",
            "# 친구 목록 정렬: 순서대로 10개씩",
            "제품 규격은 가로 120 세로 80 입니다",
            "해운대구 한빛로 3.5 km 구간",
            "고양시 대화로 1,200명 참여",
            "강남구 테헤란로 2호선 역삼역 3번 출구",
            "안양시 새로 4층 건물이 들어섭니다",
            "용인시 수동 3 모드로 전환",
            "남구 합리 1 안과 합리 2 안",
            "서울 중구 소재 3개 지점",
            "경기도 광주시 조례 제12호",
            "부산광역시 동구 의회 제3차 정례회",
            "address: 123 Teheran-ro, Gangnam-gu, Seoul",
            "동작구 도보로 3",
            "용산구 기차길 3",
            "북구 오르막길 2",
            "은평구 지름길 3",
        ],
    );
}

#[test]
fn address_masks() {
    let text = "주소: 서울특별시 강남구 테헤란로 123 4층";
    let m = &request("address").scan(text)[0];
    assert_eq!(m.replacement, "서울특별시 강남구 ***");
    assert_eq!(m.finding.evidence, "서울특별시 강남구 ***");
    assert_eq!(m.finding.rule_id, "dlp.pii.address");
    assert_eq!(m.finding.category, Category::Pii("address".into()));
    assert_eq!(m.kind, "address");
    let m = &request("address").scan("성남시 분당구 판교역로 235")[0];
    assert_eq!(m.replacement, "성남시 분당구 ***");
    let full = engine("enabled: true\nsecrets: null\npii: { address: redact }\npii_mask: full");
    let m = &full.scan(text)[0];
    assert_eq!(m.replacement, "***");
    assert_eq!(m.finding.evidence, "***");
}

#[test]
fn very_long_detail_is_cut_at_the_cap() {
    let dlp = request("address");
    let text = format!(
        "서울특별시 강남구 테헤란로 123{}",
        " 가람아파트 101동".repeat(20)
    );
    let m = &dlp.scan(&text)[0];
    assert!(text[m.span.clone()].chars().count() <= 80);
}

// ---------------------------------------------------------------- name

#[test]
fn name_examples_are_found() {
    let dlp = request("name");
    assert_found(
        &dlp,
        &[
            ("이름: 홍길동입니다", "홍길동"),
            ("성명 홍길동", "홍길동"),
            ("성함：홍길동 님", "홍길동"),
            ("고객명=홍길동", "홍길동"),
        ],
    );
    for label in [
        "성명",
        "이름",
        "성함",
        "고객명",
        "담당자",
        "담당자명",
        "수신인",
        "수령인",
        "신청인",
        "신청자",
        "환자명",
        "대표자",
        "대표자명",
        "예금주",
        "보호자",
        "작성자",
    ] {
        for sep in [": ", "：", " = ", " "] {
            let text = format!("{label}{sep}홍길동");
            assert_eq!(found(&dlp, &text), ["홍길동"], "{text}");
        }
    }
}

#[test]
fn name_variants() {
    let dlp = request("name");
    let cases: &[(&str, &str)] = &[
        ("담당자: 김민수 과장", "김민수"),
        ("담당자 김민수과장에게 문의", "김민수"),
        ("담당자 김훈 과장", "김훈"),
        ("담당자 김훈님", "김훈"),
        ("성명: 김구", "김구"),
        ("이름: 남궁민수", "남궁민수"),
        ("이름: 황보은", "황보은"),
        ("수령인 제갈공명씨", "제갈공명"),
        ("신청인: 선우진 (남, 45세)", "선우진"),
        ("환자명: 박영희, 병동 3", "박영희"),
        ("보호자 이순희 010-0000-0000", "이순희"),
        ("작성자: 최지우입니다.", "최지우"),
        ("대표자명: 정해인", "정해인"),
        ("예금주 정지원", "정지원"),
        ("고객명: 이상민", "이상민"),
        ("이름: 홍길동이며 서울 거주", "홍길동"),
        ("이름: 홍길동이고 나이는 30", "홍길동"),
        ("담당자: 홍길동은 휴가", "홍길동"),
        ("담당자: 홍길동이 확인", "홍길동"),
        ("수신인: 홍길동의 대리인", "홍길동"),
        ("신청자: 강서연께서 방문", "강서연"),
        ("신청자: 조민준에게서 접수", "조민준"),
        ("담당자: 윤하늘를 지정", "윤하늘"),
        ("성함 : 한지민 님", "한지민"),
        ("**담당자: 오세영**", "오세영"),
        ("(작성자: 신동엽)", "신동엽"),
        ("// 작성자: 문태준 2024-12-01", "문태준"),
        ("회의록 담당자 서지원, 참석 4명", "서지원"),
        ("담당자\t류현진", "류현진"),
        ("성명:홍길동.", "홍길동"),
        ("담당자: 홍길동에게 전달", "홍길동"),
        ("담당자: 홍길동에 대한 평가", "홍길동"),
        ("담당자: 홍길동에는 연락함", "홍길동"),
        ("담당자: 김훈까지 참석", "김훈"),
    ];
    assert_found(&dlp, cases);
}

/// Tool results and retrieved records are usually JSON: quoted labels and
/// values are labelled names too, and the address inside quotes is found
/// as anywhere else.
#[test]
fn names_and_addresses_in_json() {
    let d = request("name");
    assert_found(
        &d,
        &[
            (r#"{"성명": "홍길동", "부서": "영업1팀"}"#, "홍길동"),
            (r#"{"이름":"김민수"}"#, "김민수"),
            ("{'담당자': '박서준'}", "박서준"),
            (r#"고객명: "이하늘""#, "이하늘"),
            (r#"{ "예금주" : "남궁민수" }"#, "남궁민수"),
            ("“성명”: “최지우”", "최지우"),
        ],
    );
    assert_clean(
        &d,
        &[
            r#"{"이름": "미정"}"#,
            r#"{"담당자": "변경 안내"}"#,
            r#"{"성명": ""}"#,
            r#"{"이름": null}"#,
            // a quote that closes the label needs the colon
            r#""이름" 홍길동"#,
            r#"{"name": "John"}"#,
            r#"{"담당자": "정보보호팀"}"#,
        ],
    );
    let a = request("address");
    assert_found(
        &a,
        &[(
            r#"{"성명": "홍길동", "주소": "서울특별시 강남구 테헤란로 123"}"#,
            "서울특별시 강남구 테헤란로 123",
        )],
    );
    // Both kinds in one record, masked in place.
    let both = engine("enabled: true\nsecrets: null\npii: { name: redact, address: redact }");
    let text = r#"{"성명": "홍길동", "주소": "서울특별시 강남구 테헤란로 123"}"#;
    let mut masked = text.to_string();
    let mut ms = both.scan(text);
    ms.sort_by_key(|m| std::cmp::Reverse(m.span.start));
    for m in ms {
        masked.replace_range(m.span.clone(), &m.replacement);
    }
    assert_eq!(
        masked,
        r#"{"성명": "홍*동", "주소": "서울특별시 강남구 ***"}"#
    );
}

#[test]
fn several_names_in_one_text() {
    let dlp = request("name");
    let text = "작성자: 홍길동\n수신인: 김영희 님\n담당자 박철수 대리";
    assert_eq!(found(&dlp, text), ["홍길동", "김영희", "박철수"]);
}

#[test]
fn name_negatives() {
    let dlp = request("name");
    assert_clean(
        &dlp,
        &[
            "이름: 미정",
            "담당자: 없음",
            "성명 불상",
            "담당자 변경 안내",
            "이름을 입력하세요",
            "대표자 회의",
            "name: John",
            // ordinary business Korean
            "담당자 전화번호를 확인하세요",
            "담당자 연락처: 내선 12",
            "담당자 이메일로 회신 바랍니다",
            "담당자 지정 필요",
            "담당자 지정해 주세요",
            "담당자 변경 시 공유",
            "담당자 변경된 경우",
            "담당자 부재중",
            "담당자 서명란",
            "담당자 정보가 없습니다",
            "담당자: 추후 지정",
            "담당자: 인사팀",
            "담당자: 마케팅팀",
            "담당자: 전산실",
            "담당자: 김대리",
            "담당자 이과장 확인",
            "작성자 이외에는 수정 불가",
            "작성자: 관리자",
            "신청인 정보 입력",
            "신청자 주민번호 뒷자리",
            "신청자 연령 제한 없음",
            "수신인: 전체",
            "수신인: 전 직원",
            "수령인 서명 후 보관",
            "환자명 확인 절차",
            "대표자 변경 신고서",
            "예금주: 주식회사 한빛",
            "예금주: 한국전력공사",
            "보호자 동의서 제출",
            "보호자 연락 요망",
            "고객명 및 연락처",
            "이름: 선택 항목",
            "성명 기재란",
            "성명: 공란",
            "파일 이름 변경 방법",
            "변수 이름 정리: user_name",
            "// 작성자 표시 기능",
            "제품 이름 정해진 후 공지",
            "신청자 현황 조회",
            "담당자 방문 예정일",
            "담당자: 홍 길 동",
            "이름: 홍길동A123",
            "담당자 안내 데스크",
            "담당자 정상적으로 처리",
            "담당자: 안정성 검토",
            "담당자: 전문성 필요",
            "담당자: 정보실",
            "담당자 마스킹 처리",
            "담당자: 진행자",
            "수신인: 서명자",
            "수신인: 여러분",
            "수신인: 지점장",
            "작성자: 장애대응",
            "담당자: 연구개발",
            "고객명: 한빛상사",
            "이름 정하고 시작",
            "이름 하나만 입력",
            "담당자 지난주 퇴사",
            "담당자 배정받은 건",
            "담당자 여러명",
            "담당자 안에서 결정",
            "담당자 우선 양식 작성",
            "담당자 한빛 군청 방문",
            "담당자 서면 씨앗 목록",
        ],
    );
}

#[test]
fn name_masks() {
    for (value, partial) in [("홍길", "홍*"), ("홍길동", "홍*동"), ("남궁민수", "남**수")]
    {
        let text = format!("성명: {value}");
        let m = &request("name").scan(&text)[0];
        assert_eq!(&text[m.span.clone()], value);
        assert_eq!(m.replacement, partial);
        assert_eq!(m.finding.evidence, partial);
        assert_eq!(m.finding.rule_id, "dlp.pii.name");
        assert_eq!(m.finding.category, Category::Pii("name".into()));
        assert_eq!(m.kind, "name");
        let full = engine("enabled: true\nsecrets: null\npii: { name: redact }\npii_mask: full");
        let m = &full.scan(&text)[0];
        assert_eq!(m.replacement, "***");
        assert_eq!(m.finding.evidence, "***");
    }
}

// ---------------------------------------------------------------- directions

#[test]
fn request_actions() {
    let text = "성명: 홍길동, 주소: 서울특별시 강남구 테헤란로 123";
    for (cfg, action) in [
        ("block", PromptAction::Block),
        ("redact", PromptAction::Redact),
        ("alert", PromptAction::Alert),
    ] {
        let dlp = engine(&format!(
            "enabled: true\nsecrets: null\npii: {{ address: {cfg}, name: {cfg} }}"
        ));
        let ms = dlp.scan(text);
        assert_eq!(ms.len(), 2, "{ms:?}");
        for m in &ms {
            // No checksum, yet `block` blocks as configured.
            assert_eq!(m.action, action);
            assert!(!m.finding.evidence.contains(&text[m.span.clone()]));
        }
    }
}

const PROSE: &str = "고객 응대 결과를 정리했습니다. 상세 내용은 아래와 같습니다. ";

#[test]
fn response_redact_alert_block() {
    let text = format!(
        "{PROSE}성명: 홍길동 님, 주소는 서울특별시 강남구 테헤란로 123 4층 입니다. {PROSE}"
    );
    let f = response("pii: { address: redact, name: redact }");
    let r = stream(&f, &text);
    assert_eq!(
        r.text,
        format!("{PROSE}성명: 홍*동 님, 주소는 서울특별시 강남구 *** 입니다. {PROSE}")
    );
    let rules: Vec<_> = r.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(rules, ["dlp.pii.name", "dlp.pii.address"]);
    for fi in &r.findings {
        assert!(!fi.evidence.contains("길동") && !fi.evidence.contains("테헤란"));
        let span = fi.span.clone().unwrap();
        assert!(["홍길동", "서울특별시 강남구 테헤란로 123 4층"].contains(&&text[span]));
    }

    let r = stream(&response("pii: { address: alert, name: alert }"), &text);
    assert_eq!(r.text, text);
    assert_eq!(r.findings.len(), 2);

    for yaml in ["pii: { address: block }", "pii: { name: block }"] {
        let r = stream(&response(yaml), &text);
        assert!(r.blocked, "{yaml}");
        assert!(!r.text.contains("홍길동") && !r.text.contains("테헤란"));
    }
}

#[test]
fn response_split_at_every_position() {
    let f = response("pii: { address: redact, name: redact }");
    // Long enough for the hold-back to release text before the values.
    let head = PROSE.repeat(5);
    let tail = PROSE.repeat(5);
    for (value, masked) in [
        (
            "경기도 성남시 분당구 판교역로192번길 12-3 한빛아파트 101동 1203호 (가람동)",
            "경기도 성남시 분당구 ***",
        ),
        ("담당자명 ： 남궁민수입니다", "담당자명 ： 남**수입니다"),
        ("서울 중구 을지로3가 12번지", "서울 중구 ***"),
        ("담당자 김훈 과장", "담당자 김* 과장"),
    ] {
        let text = format!("{head}{value} {tail}");
        let want = format!("{head}{masked} {tail}");
        for (at, _) in text.char_indices().skip(1) {
            let (a, b) = text.split_at(at);
            let r = run_pieces(&f, &ctx(), [a, b].into_iter());
            assert_eq!(r.text, want, "split at {at}");
        }
        stream(&f, &text);
    }
}

/// The scanner holds back at least 96 characters whatever
/// `response_dlp.holdback_chars` says, enough for the longest address.
#[test]
fn a_small_holdback_setting_still_catches_split_values() {
    let f = response("holdback_chars: 1\npii: { address: redact, name: redact }");
    let head = PROSE.repeat(5);
    let long = "전남광주통합특별시 영암군 삼호읍 가람한빛새솔가람한빛길 12345-12345 \
                가람한빛새솔아파트 1010동 12030호";
    assert!(long.chars().count() <= 80);
    let text = format!("{head}{long} 입니다. 담당자: 홍길동입니다 {head}");
    let want = format!("{head}전남광주통합특별시 영암군 *** 입니다. 담당자: 홍*동입니다 {head}");
    assert_eq!(stream(&f, &text).text, want);
}

#[test]
fn far_away_words_do_not_depend_on_chunking() {
    let f = response("pii: { name: redact }");
    let text = format!("{PROSE}담당자 김훈{}과장 {PROSE}", " ".repeat(150));
    assert_eq!(stream(&f, &text).text, text);
}

#[test]
fn response_negatives_stream_unchanged() {
    let f = response("pii: { address: redact, name: redact }");
    for s in [
        "3번 출구로 5분 걸립니다. 서울시 정책 로드맵 2024, 강남구 맛집 10선",
        "담당자 변경 안내: 대표자 회의는 연기, 이름을 입력하세요. 이름: 미정",
    ] {
        let r = stream(&f, s);
        assert_eq!(r.text, s);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
    }
}

#[test]
fn response_values_from_the_request_are_allowed() {
    let f = response("pii: { address: redact, name: redact }");
    let mut c = ctx();
    c.prompt_text = Some("성명: 홍길동, 서울 강남구 테헤란로 123 으로 안내문 작성".into());
    let text = "수신인: 홍길동 (서울 강남구 테헤란로 123), 담당자: 김영희";
    let r = run_pieces(&f, &c, std::iter::once(text));
    assert_eq!(
        r.text,
        "수신인: 홍길동 (서울 강남구 테헤란로 123), 담당자: 김*희"
    );
}

/// Without a checksum a match is never certain: inside code the default
/// (`high_confidence`) only reports it, like phone numbers.
#[test]
fn response_inside_code_is_only_reported() {
    let text = "예시:\n```\n# 작성자: 홍길동\naddr = \"서울 강남구 테헤란로 123\"\n```\n끝";
    let r = stream(&response("pii: { address: redact, name: redact }"), text);
    assert_eq!(r.text, text);
    assert_eq!(r.findings.len(), 2);
    let r = stream(
        &response("pii: { address: redact, name: redact }\nredact_in_code: redact"),
        text,
    );
    assert!(r.text.contains("홍*동") && r.text.contains("서울 강남구 ***"));
}

#[test]
fn full_mask_in_responses() {
    let f = response("pii: { address: redact, name: redact }\npii_mask: full");
    let r = stream(&f, "성명: 홍길동 / 주소: 서울 강남구 테헤란로 123");
    assert_eq!(r.text, "성명: *** / 주소: ***");
}

#[test]
fn inert_when_not_configured() {
    let text = format!("{PROSE}성명: 홍길동, 주소: 서울특별시 강남구 테헤란로 123 {PROSE}");
    for yaml in [
        "{}",
        "pii: { rrn: redact, phone: redact, card: block, account: redact, email: redact }",
    ] {
        let r = stream(&response(yaml), &text);
        assert_eq!(r.text, text);
        assert!(
            r.findings
                .iter()
                .all(|f| !matches!(&f.category, Category::Pii(k) if k == "name" || k == "address")),
            "{:?}",
            r.findings
        );
    }
    let dlp = engine("enabled: true");
    assert!(dlp.scan(&text).is_empty());
    // Each kind alone finds only its own values.
    assert_eq!(found(&request("name"), &text), ["홍길동"]);
    assert_eq!(
        found(&request("address"), &text),
        ["서울특별시 강남구 테헤란로 123"]
    );
}

#[test]
fn large_and_hostile_inputs_are_quick() {
    let dlp = engine("enabled: true\nsecrets: null\npii: { address: redact, name: redact }");
    for unit in [
        "강남구 ",
        "강남구 로로로로로로로로로로로로로로로 ",
        "담당자 ",
        "담당자: 가",
        "서울 중구 한빛로 1 101동 ",
        "일반 업무 텍스트 12345 ",
    ] {
        let text = unit.repeat(20_000);
        let t = std::time::Instant::now();
        let _ = dlp.scan(&text);
        assert!(t.elapsed() < std::time::Duration::from_secs(20), "{unit}");
    }
}
