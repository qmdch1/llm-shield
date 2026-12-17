//! Personal names next to a label (`Kind::Name`).
//!
//! A name is reported only when a label says it is one: 성명, 이름, 성함,
//! 고객명, 담당자, 담당자명, 수신인, 수령인, 신청인, 신청자, 환자명, 대표자,
//! 대표자명, 예금주, 보호자 or 작성자, then `:` `：` `=` or spaces, then 2 to
//! 4 Hangul syllables that start with a common Korean family name, ending at
//! the end of the text, a space, punctuation, a particle (`홍길동은`,
//! `홍길동입니다`), an honorific or a job title (`홍길동님`, `홍길동 과장`).
//!
//! A table column says it too: see [`column_of`] for the header cells that
//! do (more than the labels above: they only head a column), and
//! [`crate::tables`] for the tables read.
//!
//! **Names in free text are not found, on purpose**: a bare three-syllable
//! word cannot be told from an ordinary word. Also not found: a name written
//! with spaces (`홍 길 동`), foreign and Latin-script names (except full names
//! in some table columns), very rare family names, the second and later names
//! of a list (except in table columns, [`names_in`]), and a label whose value
//! is on the next line. Quoted labels and values as in JSON
//! (`"이름": "홍길동"`) are found: tool results and retrieved records look
//! like that.
//!
//! To keep ordinary words after a label out (`담당자 변경 안내`):
//!
//! * words from a stop list, family name + job title (`김대리`) and words with
//!   a syllable that does not occur in given names are not names;
//! * after a label with spaces only (no `:` / `=`), a two-syllable name needs
//!   an honorific or title behind it (`담당자 김훈 과장`);
//! * a four-syllable name with a one-syllable family name needs `:` / `=` or
//!   an honorific.
//!
//! In responses a name that the request also carried behind a label is not
//! reported (like every PII kind).
//!
//! The list is not complete: an ordinary word that starts like a family name
//! and is not on it can still be taken for a name. Where a particle cannot be
//! told from the last syllable (`김훈은`), the longer reading wins.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};
use shield_core::Method;

use crate::address::{is_gap, is_hangul};
use crate::pii::{Cand, Kind, RULE_NAME};
use crate::util::look_back;

/// Characters after a name that the decision may have looked at.
const LOOK_AHEAD: usize = 16;
/// Longest Hangul word that is still read as name + ending.
const MAX_WORD: usize = 10;

#[rustfmt::skip]
pub(crate) const LABELS: &[&str] = &[
    "담당자명", "대표자명", "성명", "이름", "성함", "고객명", "담당자", "수신인", "수령인",
    "신청인", "신청자", "환자명", "대표자", "예금주", "보호자", "작성자",
];

#[rustfmt::skip]
const DOUBLE_SURNAMES: &[&str] = &[
    "남궁", "황보", "제갈", "선우", "서문", "독고", "사공", "동방",
];

/// Common family names. Very rare ones that start many ordinary words
/// (사, 부, 인, 어, 예, 경, 용, 은, 시, ...) are left out.
const SURNAMES: &str = "김이박최정강조윤장임한오서신권황안송전홍유고문양손배백허남심노하곽성차주우구\
                        민류나진지엄채원천방공현함변염여추도소석선설마길연위표명기반라왕금옥육맹제모\
                        탁편봉국빈태";

/// Syllables that (practically) never occur in a given name.
const NOT_GIVEN: &str = "를는었겠됩습합했된될됨팀업및없있량률액락메케팅객직접획급력템트크프즈즉확\
                         퇴칙책법료증등처번할함못몇또각낸낼격과당속절침받";

#[rustfmt::skip]
const TITLES: &[&str] = &[
    "과장", "대리", "부장", "팀장", "차장", "사원", "주임", "매니저", "선생", "교수",
    "연구원", "실장", "본부장", "이사", "상무", "전무", "대표", "사장", "원장", "간호사",
    "의사", "변호사", "담당", "선임", "책임", "수석", "파트장", "고객", "군", "양",
];

/// Endings that cannot be part of a name: the name ends in front of them.
#[rustfmt::skip]
const CLEAR_ENDINGS: &[&str] = &[
    "님", "씨", "입니", "이에요", "예요", "이고", "이며", "이라고", "이라는", "에게", "께",
    "한테",
];

/// Endings accepted behind a name when the word is longer than a name.
#[rustfmt::skip]
const ENDINGS: &[&str] = &[
    "은", "는", "이", "가", "의", "을", "를", "도", "만", "과", "와", "로", "으로", "임",
    "이다", "라고", "라는", "에", "에는", "에도", "에서", "에서는", "으로부터", "로부터", "부터",
    "까지", "랑", "이랑", "하고", "처럼", "보다", "와의", "과의", "이었", "였", "이라", "이신",
];

/// Last words of organisation names (`고객명: 한빛상사`).
#[rustfmt::skip]
const ORGANISATION: &[&str] = &[
    "상사", "전자", "건설", "산업", "물산", "상회", "기업", "그룹", "은행", "병원", "학교",
    "대학", "공사", "화학", "제약", "식품", "통상", "테크", "유통", "해운", "증권", "보험",
];

#[rustfmt::skip]
const STOP: &[&str] = &[
    "이름", "이메일", "이전", "이후", "이상", "이하", "이내", "이유", "이용", "이력", "이동",
    "이번", "이관", "이송", "이직", "이슈", "이미지", "이력서", "이용자", "이사회", "이해",
    "이벤트", "이어서", "이외", "박람회", "박스", "최종", "최신", "최대", "최소", "최초",
    "최근", "최고", "최선", "최우선", "정보", "정리", "정기", "정상", "정산", "정식", "정책",
    "정지", "정확", "정정", "정원", "정도", "정해진", "정부", "정규직", "강사", "강의",
    "강남", "강북", "강원", "강화", "강조", "강제", "강당", "조직", "조치", "조회", "조정",
    "조건", "조사", "조합", "조회수", "조만간", "윤리", "장소", "장애", "장비", "장치",
    "장기", "장부", "장관", "장점", "장학금", "임시", "임원", "임명", "임직원", "임대",
    "임의", "임차", "임금", "임박", "한국", "한글", "한번", "한도", "한정", "한시", "한편",
    "한글명", "한국어", "오류", "오전", "오후", "오늘", "오직", "오픈", "오기", "오타",
    "서류", "서명", "서비스", "서울", "서버", "서식", "서면", "서약", "서점", "서술",
    "서명란", "서울시", "신청", "신규", "신분", "신고", "신원", "신입", "신상", "신청서",
    "신청일", "신분증", "신청란", "신속", "신뢰", "신설", "권한", "권장", "권고", "권리",
    "황색", "안내", "안전", "안건", "안녕", "안심", "안과", "안정", "안내문", "안내원",
    "안되", "송부", "송신", "송금", "송장", "송달", "송년", "전화", "전체", "전원", "전산",
    "전달", "전송", "전자", "전문", "전반", "전용", "전년", "전월", "전일", "전결", "전담",
    "전환", "전부", "전후", "전산팀", "전산실", "전화로", "전문가", "홍보", "홍수",
    "홍보실", "유지", "유선", "유효", "유무", "유관", "유의", "유형", "유첨", "유료",
    "유예", "유출", "유선상", "고객", "고지", "고정", "고유", "고려", "고장", "고급",
    "고민", "고용", "문의", "문서", "문제", "문자", "문구", "문장", "문화", "문의처",
    "문서화", "양식", "양호", "양쪽", "양해", "양도", "양수", "양측", "손해", "손실",
    "손님", "배정", "배송", "배포", "배경", "배치", "배우", "배상", "배우자", "배송지",
    "배달", "백업", "백지", "허용", "허가", "허위", "남성", "남녀", "남자", "남은", "심사",
    "심의", "심각", "노력", "노동", "노출", "노트", "노후", "하여", "하다", "하는", "하기",
    "하단", "하루", "하반기", "하위", "하락", "성명", "성함", "성별", "성공", "성과",
    "성인", "성격", "성적", "성장", "성별란", "차장", "차량", "차단", "차후", "차이",
    "차례", "차액", "차감", "주소", "주말", "주간", "주요", "주문", "주의", "주체", "주관",
    "주민", "주차", "주택", "주식", "주최", "주세요", "주신", "주기", "주식회사", "우선",
    "우편", "우수", "우리", "우측", "우대", "우려", "우편물", "구분", "구성", "구매",
    "구체", "구두", "구역", "구청", "구축", "구독", "구직", "구입", "구비", "구간", "구조",
    "민원", "민간", "민감", "나중", "나머지", "나이", "진행", "진료", "진단", "진상",
    "진위", "진술", "진짜", "진급", "지정", "지원", "지급", "지시", "지역", "지점", "지난",
    "지금", "지속", "지연", "지출", "지침", "지도", "지원자", "지원팀", "지정서", "지사",
    "엄격", "채용", "채널", "채권", "채무", "원본", "원인", "원칙", "원래", "원활", "원격",
    "원무과", "원하", "방문", "방법", "방식", "방향", "방안", "방지", "방화", "방송",
    "공유", "공지", "공고", "공통", "공동", "공문", "공석", "공란", "공개", "공사", "공급",
    "공식", "공단", "공인", "공휴일", "현재", "현황", "현장", "현금", "현업", "현행",
    "현지", "현대", "함께", "함수", "변경", "변동", "변호", "변수", "변환", "변제", "변상",
    "염려", "여부", "여권", "여성", "여러", "여기", "여유", "여신", "추가", "추후", "추천",
    "추진", "추석", "추정", "추출", "도움", "도착", "도입", "도로", "도면", "도서", "도장",
    "도메인", "소속", "소개", "소유", "소재", "소통", "소득", "소송", "소관", "소요",
    "소지", "석식", "선택", "선임", "선정", "선생", "선발", "선착순", "선물", "선호",
    "선배", "설명", "설정", "설계", "설문", "설치", "마감", "마지막", "마스터", "마감일",
    "마트", "길이", "연락", "연락처", "연결", "연구", "연봉", "연도", "연령", "연휴",
    "연장", "연체", "연동", "연구소", "연차", "위임", "위치", "위원", "위험", "위반",
    "위탁", "위생", "표시", "표기", "표준", "표현", "표지", "명단", "명확", "명칭", "명시",
    "명절", "명의", "명함", "명단표", "기재", "기존", "기준", "기간", "기타", "기업",
    "기관", "기본", "기록", "기획", "기술", "기능", "기한", "기입", "기안", "기사", "기부",
    "기장", "기기", "기재란", "반드시", "반영", "반환", "반려", "반송", "반장", "라인",
    "왕복", "금액", "금일", "금융", "금지", "금년", "옥상", "육아", "육성", "맹점", "제출",
    "제외", "제공", "제목", "제품", "제안", "제한", "제휴", "제거", "제발", "제반", "모두",
    "모든", "모집", "모름", "모바일", "모임", "모니터", "탁월", "탁송", "편의", "편리",
    "편집", "편지", "봉사", "봉투", "국내", "국가", "국적", "국민", "국장", "빈칸", "빈번",
    "태그", "태도", "부재중", "홍보부", "진료비", "방문일", "변경일", "마감란", "마스킹",
    "정상적", "하나만", "지난주", "여러명", "정보란", "진행자", "서명자", "여러분", "지점장", "점장", "장애대응", "연구개발", "주최자",
    "주관자", "수신자", "발신자", "신청자", "수령자", "작성자", "방문자", "이용자", "전달자",
    "지정자", "주문자", "구매자", "구독자", "권리자", "기안자", "기록자", "제보자", "제출자",
    "제공자", "설계자", "조사자", "조회자", "편집자", "심사자", "상속자", "정하기", "정해서",
    "명세", "명세서", "현황표", "연락망", "조합원", "정규직", "서비스",
];

/// Stop words that real names begin with (`정지원`, `이상원`, `이해인`): they
/// only count as a whole word.
#[rustfmt::skip]
const WHOLE_ONLY: &[&str] = &[
    "이상", "이해", "이동", "이전", "정지", "정원", "정도", "정상", "조정", "지원",
];

/// Grammatical syllables that turn a stop word into a longer form of itself.
const WORD_FORMS: &str = "해한할함하된될됨되중별등가이은의을도만과와로에적성실부";

/// Header cells of a column of persons' names, written without blanks, `_`
/// and capitals. They say "name of a person", so a full name in Latin script
/// is read under them too.
#[rustfmt::skip]
const NAME_HEADERS: &[&str] = &[
    "성명", "성함", "고객명", "담당자명", "대표자명", "환자명", "회원명", "직원명", "사원명",
    "학생명", "보호자명", "예금주", "예금주명", "수취인명", "수령인명", "수신인명", "신청인명",
    "신청자명", "계약자명", "가입자명", "피보험자명",
    "fullname", "customername", "contactname", "employeename", "patientname", "membername",
    "studentname", "recipientname", "sendername", "applicantname", "beneficiaryname",
    "representativename", "accountholder", "accountholdername",
];

/// Header cells that usually head persons, but may head a department, a
/// company or a thing: only Korean name shapes are read under them.
#[rustfmt::skip]
const PERSON_HEADERS: &[&str] = &[
    "이름", "담당자", "수신인", "수령인", "수취인", "신청인", "신청자", "대표자", "보호자",
    "작성자", "받는분", "받는사람", "보내는분", "보내는사람", "계약자", "피보험자", "가입자",
    "beneficiary", "recipient", "sender", "applicant", "representative", "employee", "patient",
];

/// What the cells under a header cell are read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Column {
    #[default]
    Other,
    /// Korean names.
    Korean,
    /// Korean names and full names in Latin script.
    KoreanOrLatin,
}

/// The column a header cell (its text, without markup) heads. Blanks
/// (`성 명`), `_` (`customer_name`), capitals, emphasis marks, a colon and
/// one trailing parenthesis (`성명(한글)`) do not count.
pub(crate) fn column_of(header: &str) -> Column {
    let mark = |c: char| c.is_whitespace() || "*_`~[]:：".contains(c);
    let header = header.replace("&nbsp;", " ");
    let mut t = header.trim_matches(mark);
    if t.ends_with([')', '）']) {
        if let Some(open) = t.rfind(['(', '（']) {
            t = t[..open].trim_matches(mark);
        }
    }
    let key: String = t
        .chars()
        .filter(|&c| !mark(c))
        .flat_map(char::to_lowercase)
        .collect();
    if NAME_HEADERS.contains(&key.as_str()) {
        Column::KoreanOrLatin
    } else if PERSON_HEADERS.contains(&key.as_str()) {
        Column::Korean
    } else {
        Column::Other
    }
}

/// Words of column labels that names have too (`Unit Price`, `Last Day`).
#[rustfmt::skip]
const LABEL_WORDS: &[&str] = &[
    "class", "colour", "color", "day", "dietary", "favorite", "favourite", "field", "grade",
    "group", "hourly", "level", "needs", "no", "page", "price", "rate", "room", "shift", "shirt",
    "shoe", "size", "town",
];

/// A cell right of a label (`성명`, `Full Name`) that holds its value, so that
/// the two are a field of a form and not two header cells: nothing but a
/// placeholder, a person's name, an address, a number or a sentence.
pub(crate) fn is_value(text: &str) -> bool {
    let t = text[marks(text)..].trim_end_matches(is_mark);
    if t.chars().count() > MAX_HEADER || t.contains('@') {
        return true;
    }
    if !t.chars().any(char::is_alphabetic) {
        let digits = t.chars().filter(char::is_ascii_digit).count();
        return digits > 4 || digits == 0 && !t.contains(['#', '%', '₩', '$', '№', '€']);
    }
    if t.chars().all(|c| matches!(c, 'O' | 'X' | 'ㅇ')) {
        return true;
    }
    is_person(t)
}

/// Whether `text` starts with what is clearly a person's name and no column
/// label: of a Korean one three syllables (four with a family name of two).
/// `전공` and `최종학력` are labels, as is [`label_like`].
pub(crate) fn is_person(text: &str) -> bool {
    let t = &text[marks(text)..];
    if t.starts_with(is_hangul) {
        return parse_cell(t).is_some_and(|c| {
            let double = DOUBLE_SURNAMES.iter().any(|d| c.canon.starts_with(d));
            c.canon.chars().count() == if double { 4 } else { 3 } && !label_like(&c.canon)
        });
    }
    let label = |w: &str| LABEL_WORDS.contains(&w.to_lowercase().as_str());
    !t.split(' ').any(label) && latin_person(t, 0).is_some()
}

/// A stop word with the last syllable of a label (`지급일`, `고객사`,
/// `변수명`). Names begin with stop words too (`이유진`, `유지민`).
fn label_like(name: &str) -> bool {
    let Some(last) = name.chars().next_back() else {
        return false;
    };
    "명일지처률율액금증란값비료자사서실번형팀기권건객군층점생".contains(last)
        && STOP.contains(&&name[..name.len() - last.len_utf8()])
}

/// Longest header cell (chars) that is not taken for a sentence.
const MAX_HEADER: usize = 24;

/// Whether `text`, a field of delimited text, can be a column label: at most
/// [`MAX_HEADER`] chars in up to three words, without the punctuation of
/// sentences and source code.
pub(crate) fn is_label(text: &str) -> bool {
    let t = text.trim_matches(is_mark);
    t.contains(|c: char| c.is_alphabetic() || c == '#')
        && t.chars().count() <= MAX_HEADER
        && t.split_whitespace().count() <= 3
        && t.chars()
            .all(|c| c.is_alphanumeric() || " _-/()%#&".contains(c))
        || t.eq_ignore_ascii_case("no.")
}

/// Whether a row that only its place shows to be a header is one: a cell is a
/// label of a column of names, and what stands right of such a cell is not
/// its value ([`is_value`], the second part of each pair).
pub(crate) fn heads(row: &[(Column, bool)]) -> bool {
    row.iter().any(|c| c.0 != Column::Other)
        && !row.windows(2).any(|w| w[0].0 != Column::Other && w[1].1)
}

/// Words that stand in a column of names without being one: places, states,
/// roles, sums. Whole words only, and only in table cells.
#[rustfmt::skip]
const NOT_IN_CELL: &[&str] = &[
    // states and sums
    "연기", "연체", "선납", "우량", "소계",
    // roles and relations
    "주주", "유족", "원고", "임차인", "임대인", "민원인", "이용객", "하청", "원청", "원생",
    "장남", "장녀", "차남", "차녀", "손자", "손녀", "조카", "조부", "조모", "모친", "부친",
    "장인", "장모", "처남", "고모", "이모", "신랑", "신부", "선수", "심판", "선장", "조장",
    "방장", "소장", "노인", "유아", "남아", "여아", "주치의",
    // labels and goods
    "강의실", "공급가", "공급자", "구주소", "국문명", "기숙사", "선수명", "신주소", "연월일", "원산지",
    "원자재", "이사일", "이수일", "이체일", "전소속", "전임자", "전입일", "전주소", "전직장", "전출일",
    "전화기", "주거지", "주성분", "주원료", "주전공", "주특기", "차대번", "한문명", "한자명", "현소속",
    "현위치", "현주소", "현직장",
    // types and forms of a value
    "고유값", "고정값", "공백", "문자값", "문자열", "문자형", "배열", "변수", "변수값", "상수", "임의값",
    "정규식", "정수", "정수값", "정수형",
];

/// Cities and counties that start like a family name. Alone or with `시` /
/// `군` / `구` they are places.
#[rustfmt::skip]
const PLACES: &[&str] = &[
    "강남", "강동", "강서", "강북", "강릉", "고양", "고성", "고창", "고흥", "곡성", "광명",
    "광주", "구례", "구리", "구미", "금산", "금천", "김제", "김천", "김포", "김해", "나주",
    "남양주", "남원", "남해", "노원", "마포", "문경", "서산", "서천", "서초", "성남", "성동",
    "성북", "송파", "순창", "순천", "신안", "안동", "안산", "안성", "안양", "양구", "양산",
    "양양", "양주", "양천", "양평", "여수", "여주", "연천", "오산", "옥천", "원주", "장성",
    "장흥", "전남", "전북", "전주", "정읍", "제주", "제천", "진도",
    "진안", "진천", "천안", "태백", "태안", "하남", "하동", "함안", "함양", "함평", "홍성",
    "홍천",
];

/// First two syllables of department names that start like a family name or
/// stand in front of `부` / `실` / `처` and so on.
#[rustfmt::skip]
const DEPARTMENTS: &[&str] = &[
    "지원", "기획", "심사", "조사", "전산", "전략", "정보", "정책", "홍보", "유통", "주택",
    "조달", "방재", "송무", "여신", "노무", "문화", "안전", "원무", "민원", "고객", "서무",
];

/// Whether the name shape `word` is a place, a department or another word
/// for a table cell that is no person.
fn no_person(word: &str) -> bool {
    let Some(last) = word.chars().next_back() else {
        return true;
    };
    let stem = &word[..word.len() - last.len_utf8()];
    NOT_IN_CELL.contains(&word)
        || PLACES.contains(&word)
        || ("시군구".contains(last) && PLACES.contains(&stem))
        || ("부과실팀처국점소".contains(last) && DEPARTMENTS.contains(&stem))
        || column_of(word) != Column::Other
}

/// Words that show a capitalised phrase is no person: organisations, goods,
/// places and states.
#[rustfmt::skip]
const LATIN_STOP: &[&str] = &[
    "above", "absent", "academy", "account", "accounting", "active", "address", "admin",
    "administration", "agency", "air", "alaska", "all", "amount", "analytics", "and", "annual",
    "anonymous", "api", "app", "applicable", "apps", "are", "argentina", "arizona", "as", "asap",
    "assigned", "association", "assurance", "at", "attendee", "attendees", "audit", "available",
    "average", "bangladesh", "bank", "banned", "base", "be", "beijing", "belgium", "below",
    "beverage", "birth", "blank", "board", "brazil", "bureau", "busan", "business", "by",
    "california", "canada", "canceled", "cancelled", "capital", "care", "category", "center",
    "central", "centre", "ceo", "cfo", "chemical", "chief", "city", "client", "clinic", "closed",
    "cloud", "club", "co", "code", "coffee", "college", "colombia", "colorado", "comment",
    "comments", "commerce", "committee", "company", "confidential", "confirmed", "construction",
    "consulting", "contact", "coo", "corp", "corporation", "correct", "council", "county",
    "created", "cto", "currency", "customer", "data", "database", "date", "deceased", "deleted",
    "delivery", "demo", "denmark", "department", "dept", "description", "design", "desk",
    "determined", "developer", "development", "device", "digital", "director", "district",
    "division", "draft", "duplicate", "edition", "education", "egypt", "electric", "electronics",
    "email", "emirates", "employee", "employment", "empty", "end", "energy", "engineer",
    "engineering", "enterprise", "enterprises", "entertainment", "entry", "error", "europe",
    "example", "executive", "expired", "expiry", "express", "factory", "false", "female", "finance",
    "financial", "finland", "first", "florida", "food", "foods", "for", "foundation", "france",
    "free", "from", "full", "function", "galaxy", "gateway", "gender", "general", "germany",
    "global", "gmbh", "government", "grand", "greece", "group", "guest", "hawaii", "health",
    "heavy", "help", "helpdesk", "hire", "hired", "hold", "holding", "holdings", "home", "hospital",
    "hotel", "human", "id", "illinois", "in", "inactive", "inapplicable", "inc", "incheon",
    "incorporated", "incorrect", "index", "indonesia", "industrial", "industries", "industry",
    "information", "institute", "insurance", "international", "invalid", "investment", "iowa",
    "ipad", "iphone", "is", "island", "italy", "item", "japan", "joined", "kansas", "kentucky",
    "keyboard", "kingdom", "korea", "korean", "lab", "laboratory", "labs", "laptop", "last",
    "layer", "leader", "left", "legal", "life", "limited", "llc", "llp", "location", "logistics",
    "louisiana", "ltd", "macbook", "mail", "main", "malaysia", "male", "management", "manager",
    "manual", "manufacturing", "marital", "marketing", "massachusetts", "media", "medical",
    "member", "mexico", "michigan", "middle", "mini", "ministry", "minnesota", "missing", "mobile",
    "model", "monitor", "morocco", "motor", "motors", "multiple", "museum", "name", "national",
    "nationality", "nebraska", "netherlands", "network", "nevada", "new", "nigeria", "no", "none",
    "norway", "not", "notebook", "notes", "null", "number", "occupation", "of", "office", "officer",
    "ohio", "oklahoma", "on", "online", "open", "operation", "operations", "optional", "order",
    "oregon", "osaka", "other", "others", "out", "package", "pakistan", "part", "partner",
    "partners", "passport", "pay", "payment", "pending", "pennsylvania", "person", "peru",
    "philippines", "phone", "pieces", "planning", "platform", "plaza", "plc", "poland", "portal",
    "portugal", "position", "premium", "president", "printer", "private", "pro", "processing",
    "procurement", "product", "production", "project", "province", "pte", "pty", "public",
    "quality", "quantity", "queue", "read", "ready", "redacted", "ref", "reference", "region",
    "registry", "rejected", "relation", "relationship", "remark", "remarks", "removed", "republic",
    "required", "research", "reserved", "resigned", "resources", "result", "results", "retail",
    "retired", "review", "road", "role", "russia", "salary", "sales", "same", "sample", "school",
    "science", "score", "secretary", "security", "see", "seoul", "series", "server", "service",
    "services", "shanghai", "shipping", "shop", "signature", "singapore", "society", "software",
    "sold", "solution", "solutions", "somebody", "someone", "spain", "special", "staff", "standard",
    "state", "states", "station", "status", "store", "studio", "subtotal", "supervisor", "supply",
    "support", "surname", "sweden", "switzerland", "system", "systems", "table", "tablet", "taiwan",
    "tax", "tbd", "team", "tech", "technologies", "technology", "telecom", "temp", "temporary",
    "tennessee", "terminated", "test", "texas", "thailand", "the", "time", "title", "to", "tokyo",
    "total", "tower", "trade", "trading", "training", "travel", "true", "trust", "turkey", "type",
    "uk", "ukraine", "ultra", "unassigned", "undefined", "union", "unit", "united", "university",
    "unknown", "unnamed", "unspecified", "usa", "user", "utah", "vacant", "valid", "value",
    "various", "version", "vice", "vietnam", "view", "visa", "visitor", "visitors", "visual",
    "warehouse", "web", "wisconsin", "with", "withheld", "without", "work", "works", "yes", "zip",
];

/// Lowercase words inside a Latin name.
const PARTICLES: &[&str] = &[
    "al", "bin", "da", "das", "de", "del", "den", "der", "di", "dos", "du", "el", "la", "le",
    "van", "von", "y",
];

/// Two-word places that consist of words names have too.
#[rustfmt::skip]
const LATIN_PLACES: &[&str] = &[
    "abu dhabi", "buenos aires", "cape town", "costa rica", "el salvador", "hong kong",
    "kuala lumpur", "las vegas", "los angeles", "mexico city", "puerto rico", "rio de janeiro",
    "san diego", "san francisco", "san jose", "sao paulo", "saudi arabia", "south africa",
    "south korea", "sri lanka", "tel aviv",
];

/// Acronyms and commands that can be read as a word, as in `JSON Schema`.
#[rustfmt::skip]
const ACRONYMS: &[&str] = &[
    "ACPI", "AJAX", "AMOLED", "ANSI", "ASCII", "ASEAN", "AUTH", "AUTO", "BASIC", "BIOS", "CAPTCHA",
    "CELT", "CERN", "CERT", "CMOS", "COBOL", "CONNECT", "CORS", "CRUD", "CUDA", "CUPS", "DELETE",
    "EBITDA", "EEPROM", "EPUB", "ESMTP", "EXIF", "FIFO", "FIPS", "GATT", "GIMP", "GPIO", "GUID",
    "HDMI", "HELO", "EHLO", "HIPAA", "IANA", "ICANN", "IEEE", "IETF", "IMAP", "INSERT", "ISBN",
    "JPEG", "JSON", "LAPACK", "LDAP", "LIFO", "LORA", "MIDI", "MIME", "MODBUS", "NASA", "NATO",
    "NAND", "NFKC", "NUMA", "NVIDIA", "NVME", "OASIS", "OAUTH", "OCSP", "OECD", "OLED", "OSHA",
    "OWASP", "PATCH", "POSIX", "POST", "PCIE", "QLED", "RADIUS", "RAID", "README", "REST", "RISC",
    "SAML", "SASL", "SATA", "SCSI", "SEPA", "SELECT", "SILK", "SIMD", "SMIME", "SOAP", "SONAR",
    "SPARC", "SRAM", "DRAM", "STEM", "TOEFL", "TOEIC", "TODO", "TOML", "UART", "UEFI", "UNESCO",
    "UNICEF", "UNIX", "UPDATE", "USAGE", "USIM", "UUID", "VISA", "VOIP", "WASM", "WIFI", "YAML",
];

/// Common Korean family names as passports write them.
#[rustfmt::skip]
const KOREAN_FAMILY_NAMES: &[&str] = &[
    "AHN", "AN", "BAE", "BAEK", "BAK", "CHA", "CHAE", "CHANG", "CHO", "CHOE", "CHOI", "CHUN", "CHUNG",
    "GANG", "GIM", "GO", "GWON", "HA", "HAN", "HEO", "HONG", "HWANG", "IM", "JANG", "JEON", "JEONG",
    "JI", "JIN", "JO", "JOO", "JU", "JUNG", "KANG", "KIM", "KO", "KU", "KWAK", "KWON", "LEE", "LIM",
    "MIN", "MOON", "NA", "NAM", "NOH", "OH", "PAIK", "PARK", "RHEE", "ROH", "RYU", "SEO", "SHIN", "SIM",
    "SIN", "SOHN", "SON", "SONG", "SUH", "UM", "WOO", "YANG", "YEO", "YI", "YOO", "YOON", "YU", "YUN",
];

/// What stands behind a name and is no part of it: degrees, and the titles
/// that tickets put there.
#[rustfmt::skip]
const LATIN_TAIL: &[&str] = &[
    "PhD", "Ph.D", "Ph.D.", "MD", "M.D.", "DDS", "DVM", "RN", "JD", "J.D.", "LLM", "LL.M.", "MBA",
    "M.B.A.", "MSc", "BSc", "M.Sc.", "B.Sc.", "MPH", "CPA", "CFA", "PMP", "Esq", "Esq.", "MR",
    "MRS", "MS", "MISS", "MSTR", "DR",
];

/// Occupations: no name ends in one (`Senior Analyst`), but one may stand in
/// front of a name or behind it.
#[rustfmt::skip]
const LATIN_ROLES: &[&str] = &[
    "accountant", "analyst", "assistant", "chairman", "consultant", "contractor", "doctor",
    "driver", "employer", "intern", "lawyer", "nurse", "owner", "professor", "specialist",
    "student", "teacher", "technician", "trainee",
];

/// A degree, a title or an occupation behind a name.
fn latin_tail(word: &str) -> bool {
    LATIN_TAIL.contains(&word) || LATIN_ROLES.contains(&word.to_lowercase().as_str())
}

/// Words behind `,`, `&` or `and` that make the words in front of them the
/// name of a company.
#[rustfmt::skip]
const COMPANY_FORMS: &[&str] = &[
    "ag", "associates", "bros", "brothers", "bv", "co", "company", "corp", "corporation",
    "daughters", "gmbh", "group", "inc", "incorporated", "kg", "limited", "llc", "llp", "lp", "ltd",
    "nv", "partners", "plc", "pte", "pty", "sa", "sarl", "sons",
];

fn latin_letter(c: char) -> bool {
    c.is_ascii_alphabetic()
        || (matches!(c, '\u{00C0}'..='\u{024F}' | '\u{1E00}'..='\u{1EFF}') && c.is_alphabetic())
}

/// How a name word is written.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Written {
    /// `Maria`, `O'Brien`, `McDonald`, `Gil-dong`.
    Capitalised,
    /// `MARIA`, `O'BRIEN`, `GIL-DONG`.
    Capitals,
}

/// A name word in Latin script. All lowercase is none.
fn latin_word(word: &str) -> Option<Written> {
    let letters = |p: &str| {
        p.chars()
            .all(|c| latin_letter(c) || matches!(c, '\'' | '’'))
            && p.chars().next_back().is_some_and(latin_letter)
    };
    if !word.split('-').all(letters) || !word.chars().next().is_some_and(char::is_uppercase) {
        None
    } else if word.chars().any(char::is_lowercase) {
        Some(Written::Capitalised)
    } else {
        (word.chars().filter(|&c| latin_letter(c)).count() > 1).then_some(Written::Capitals)
    }
}

/// A word of [`LATIN_STOP`], or a hyphenated word with one of three letters or
/// more (`In-sook` is a given name).
fn latin_stop(word: &str) -> bool {
    word.split('-')
        .filter(|p| p.len() > 2 || p.len() == word.len())
        .any(|p| LATIN_STOP.contains(&p.to_lowercase().as_str()))
}

/// Whether `name` is a full name in Latin script: two to six words, each a
/// capitalised name word, an initial (`F.`), a particle between them or a
/// suffix at the end, with at most one comma (`Smith, Anna`), and none a word
/// of [`LATIN_STOP`].
///
/// Words in capitals are read in a name that is all capitals (`HONG
/// GILDONG`): at least one of them has three letters, and one that long has a
/// vowel (`HR IT` and `TBC XXX` are no names). Beside capitalised words, one in
/// front is read as the family name if a comma follows (`SMITH, John`), and
/// one at either end of two or three words if it is a Korean family name
/// (`KIM Minsu`) or has four letters and is no word of [`ACRONYMS`]
/// (`John SMITH`, but not `API Key` and `JSON Schema`).
fn latin_full_name(name: &str) -> bool {
    let words: Vec<&str> = name.split(' ').filter(|w| !w.is_empty()).take(7).collect();
    if !(2..=6).contains(&words.len()) || name.chars().count() > crate::tables::MAX_LATIN {
        return false;
    }
    let mut commas = 0;
    let mut capitalised = 0;
    // position, and whether the word is long enough to tell
    let mut capitals: Vec<(usize, bool)> = Vec::new();
    for (i, &word) in words.iter().enumerate() {
        let last = i + 1 == words.len();
        let word = match word.strip_suffix(',') {
            Some(w) if i < 3 && !last => {
                commas += 1;
                w
            }
            Some(_) => return false,
            None => word,
        };
        let letter = |w: &str| w.chars().count() == 1 && w.chars().all(char::is_uppercase);
        // `John F Kennedy`, `SMITH, JOHN F`
        let bare = letter(word) && i > 0 && (!last || commas == 1 && i > 1);
        let initial = bare || word.strip_suffix('.').is_some_and(letter);
        let suffix = last
            && [
                "Jr", "Jr.", "Sr", "Sr.", "JR", "JR.", "SR", "SR.", "II", "III", "IV",
            ]
            .contains(&word);
        let particle = i > 0 && !last && PARTICLES.contains(&word);
        if initial || suffix || particle {
            continue;
        }
        if latin_stop(word) || last && LATIN_ROLES.contains(&word.to_lowercase().as_str()) {
            return false;
        }
        match latin_word(word) {
            Some(Written::Capitalised) => capitalised += 1,
            Some(Written::Capitals) => {
                let long = word.chars().filter(|&c| latin_letter(c)).count() > 2;
                let vowel = word.chars().any(|c| "AEIOUY".contains(c) || !c.is_ascii());
                if long && !vowel {
                    return false;
                }
                capitals.push((i, long));
            }
            None => return false,
        }
    }
    let shape = match capitals[..] {
        [] => capitalised > 0,
        [(i, long)] if capitalised > 0 => {
            let word = words[i].trim_end_matches(',');
            let end = i == 0 || i + 1 == words.len();
            let letters = word.chars().filter(|&c| latin_letter(c)).count();
            !ACRONYMS.contains(&word)
                && (long && words[i].ends_with(',')
                    || end
                        && words.len() <= 3
                        && (KOREAN_FAMILY_NAMES.contains(&word) || letters > 3))
        }
        _ => capitalised == 0 && capitals.iter().any(|&(_, long)| long),
    };
    shape && commas <= 1 && !LATIN_PLACES.contains(&name.replace(',', "").to_lowercase().as_str())
}

/// The name candidate `line[start..end]`, every letter but the first of each
/// word masked.
fn latin_cand(line: &str, start: usize, end: usize) -> Cand {
    let name = &line[start..end];
    let mut first = true;
    let masked = name
        .chars()
        .map(|c| {
            let keep = first || !latin_letter(c);
            first = matches!(c, ' ' | '-' | '/');
            if keep {
                c
            } else {
                '*'
            }
        })
        .collect();
    Cand {
        kind: Kind::Name,
        rule: RULE_NAME,
        start,
        end,
        reach: end,
        score: 0.7,
        method: Method::Probabilistic,
        canon: name.to_string(),
        masked,
        prio: 45,
        low: false,
    }
}

/// Emphasis, code marks, link brackets and blanks around the text of a cell.
fn is_mark(c: char) -> bool {
    c.is_whitespace() || "*_`~[]".contains(c)
}

/// Bytes of [`is_mark`] chars (and `&nbsp;`) at the start of `s`.
fn marks(s: &str) -> usize {
    let mut rest = s;
    loop {
        let t = rest.trim_start_matches(is_mark);
        let t = t.strip_prefix("&nbsp;").unwrap_or(t);
        if t.len() == rest.len() {
            return s.len() - t.len();
        }
        rest = t;
    }
}

/// Bytes of a parenthesis (`(팀장)`) at the start of `s`, marks in front of it
/// included; 0 without one.
fn parenthesis(s: &str) -> usize {
    let at = marks(s);
    if !s[at..].starts_with(['(', '（']) {
        return 0;
    }
    s[at..].find([')', '）']).map_or(0, |i| {
        at + i + s[at + i..].chars().next().map_or(0, char::len_utf8)
    })
}

/// Where the text of a full name (with a comma or not) must end: at a
/// bracket, a separator of names other than `,`, a colon or a dash between
/// blanks.
fn latin_end(s: &str) -> usize {
    s.char_indices()
        .find(|&(i, c)| {
            let behind = &s[i + c.len_utf8()..];
            match c {
                '(' | '（' | '[' | ';' | '；' | '/' | '／' | '&' | '＆' | '·' | 'ㆍ' | '・'
                | '、' | '，' | ':' | '：' | '|' => true,
                '-' | '–' | '—' => {
                    s[..i].ends_with(char::is_whitespace)
                        && (behind.is_empty() || behind.starts_with(char::is_whitespace))
                }
                ' ' => ["and ", "및 "].iter().any(|w| behind.starts_with(w)),
                _ => false,
            }
        })
        .map_or(s.len(), |(i, _)| i)
}

/// The full name in Latin script at byte `at` of `line` (the text of a cell
/// of a [`Column::KoreanOrLatin`] column), and where what belongs to it ends:
/// degrees (`, PhD`), a parenthesis (`(manager)`) and text behind a dash
/// (` - Sales`). These stay as they are, like an honorific in front.
fn latin_person(line: &str, at: usize) -> Option<(Cand, usize)> {
    let at = at + marks(&line[at..]);
    let at = [
        "Mr", "Mrs", "Ms", "Miss", "Dr", "Prof", "MR", "MRS", "MS", "MISS", "DR", "PROF",
    ]
    .iter()
    .find_map(|h| {
        let rest = line[at..].strip_prefix(h)?;
        let rest = rest.strip_prefix('.').unwrap_or(rest).strip_prefix(' ')?;
        Some(line.len() - rest.len())
    })
    .unwrap_or(at);
    if let Some(n) = ticket_name(&line[at..]) {
        return Some((latin_cand(line, at, at + n), line.len()));
    }
    let core = &line[at..at + latin_end(&line[at..])];
    let n = latin_len(core)?;
    let mut end = at + n;
    let company = separator_of_names(&line[end..]).is_some_and(|n| {
        let rest = &line[end + n..];
        let word = &rest[..rest
            .find(|c: char| !latin_letter(c) && c != '-')
            .unwrap_or(rest.len())];
        COMPANY_FORMS.contains(&word.to_lowercase().as_str())
    });
    if company {
        return None;
    }
    let name = latin_cand(line, at, end);
    loop {
        let rest = &line[end..];
        let comma = marks(rest);
        let comma = comma + usize::from(rest[comma..].starts_with(','));
        let word = comma + marks(&rest[comma..]);
        let len = rest[word..]
            .find(|c: char| !latin_letter(c) && c != '.')
            .unwrap_or(rest.len() - word);
        if word == 0 || !latin_tail(&rest[word..word + len]) {
            break;
        }
        end += word + len;
    }
    end += parenthesis(&line[end..]);
    let dash = end + marks(&line[end..]);
    if line[dash..].starts_with(['-', '–', '—']) {
        end = line[dash..]
            .find([',', ';', '/', '&', '、', '·'])
            .map_or(line.len(), |i| dash + i);
    }
    Some((name, end))
}

/// Bytes of the name in `s`, written as tickets do: `HONG/GILDONG MR`.
fn ticket_name(s: &str) -> Option<usize> {
    let s = s.trim_end_matches(is_mark);
    let (name, title) = s.rsplit_once(' ')?;
    let (family, given) = name.split_once('/')?;
    let capitals = |w: &str| latin_word(w) == Some(Written::Capitals) && !latin_stop(w);
    (["MR", "MRS", "MS", "MISS", "MSTR", "DR"].contains(&title)
        && s.len() <= crate::tables::MAX_LATIN
        && [family, given].iter().all(|p| p.split(' ').all(capitals)))
    .then_some(name.len())
}

/// Bytes of the full name at the start of `core`, text up to a
/// [`latin_end`]: all of it, or the part in front of a comma.
fn latin_len(core: &str) -> Option<usize> {
    let trimmed = |s: &str| s.trim_end_matches(is_mark).len();
    let mut parts = core.split(',');
    let first = parts.next()?;
    let Some(second) = parts.next() else {
        // `John Smith PhD`
        let mut n = trimmed(core);
        while let Some((front, word)) = core[..n].rsplit_once(' ') {
            if !latin_tail(word) || !front.trim_end().contains(' ') {
                break;
            }
            n = trimmed(front);
        }
        return latin_full_name(&core[..n]).then_some(n);
    };
    let third = parts.next();
    let one = trimmed(first);
    let both = trimmed(&core[..first.len() + 1 + second.len()]);
    let word = |p: &str| {
        let p = p.trim_matches(is_mark);
        !p.contains(' ') && !latin_tail(p) && latin_word(p).is_some() && !latin_stop(p)
    };
    if let Some(n) = latin_len(first) {
        if n < one {
            return Some(n);
        }
        // `Garcia Lopez, Maria` and `John Smith, Jr.`, but not
        // `John Smith, Sales`
        let more = third.is_none() && !latin_full_name(second.trim_matches(is_mark));
        let tail = latin_tail(second.trim_matches(is_mark));
        return Some(if more && !tail && latin_full_name(&core[..both]) {
            both
        } else {
            one
        });
    }
    // `Smith, Anna`; `Red, Green, Blue` is a list of single words
    (latin_full_name(&core[..both]) && !third.is_some_and(word)).then_some(both)
}

/// Titles read in a list of names besides [`TITLES`].
#[rustfmt::skip]
const MORE_TITLES: &[&str] = &[
    "박사", "주무관", "사무관", "조교", "위원", "위원장", "회장", "부회장", "강사", "학생", "인턴",
    "센터장", "국장", "처장", "총장", "학장", "소장", "지점장", "기사", "간사", "총무", "팀원",
];

/// Ends of the words for a part of an organisation.
const UNITS: &[&str] = &["팀", "부", "실", "과", "본부", "센터", "파트", "지점"];

/// The Hangul word at the start of `s`.
fn hangul_word(s: &str) -> &str {
    &s[..s.find(|c: char| !is_hangul(c)).unwrap_or(s.len())]
}

/// `과장`, `선임연구원`, `팀장님`, `씨`.
fn is_title(word: &str) -> bool {
    let t = word.strip_suffix("님").unwrap_or(word);
    matches!(t, "" | "씨" | "군" | "양")
        || TITLES
            .iter()
            .chain(MORE_TITLES)
            .any(|e| e.chars().count() > 1 && t.ends_with(e))
}

/// Bytes of the job title behind a name at the start of `s` (`과장`,
/// ` 영업팀 과장님`): up to three words, the last a title and none a name or a
/// word that joins names. 0 without one.
fn title(s: &str) -> usize {
    let (mut at, mut end) = (0, 0);
    for _ in 0..3 {
        at += marks(&s[at..]);
        let word = hangul_word(&s[at..]);
        if word.is_empty()
            || word.chars().count() > MAX_WORD
            || ["및", "와", "과", "그리고"].contains(&word)
        {
            break;
        }
        if is_title(word) {
            end = at + word.len();
        } else if parse_cell(word).is_some() {
            break;
        }
        at += word.len();
    }
    end
}

/// How the common family names are written in Latin script (lowercase).
#[rustfmt::skip]
const ROMANISED: &[(&str, &[&str])] = &[
    ("김", &["kim", "gim"]), ("이", &["lee", "yi", "rhee", "ri"]), ("박", &["park", "bak", "pak"]),
    ("최", &["choi", "choe"]), ("정", &["jung", "jeong", "chung", "cheong"]),
    ("강", &["kang", "gang"]), ("조", &["cho", "jo"]), ("윤", &["yoon", "yun"]),
    ("장", &["jang", "chang"]), ("임", &["lim", "im"]), ("한", &["han"]), ("오", &["oh", "o"]),
    ("서", &["seo", "suh"]), ("신", &["shin", "sin"]), ("권", &["kwon", "gwon"]),
    ("황", &["hwang"]), ("안", &["ahn", "an"]), ("송", &["song"]), ("전", &["jeon", "chun", "jun"]),
    ("홍", &["hong"]), ("유", &["yoo", "yu", "ryu"]), ("고", &["ko", "go", "koh"]),
    ("문", &["moon", "mun"]), ("양", &["yang"]), ("손", &["son", "sohn"]),
    ("배", &["bae", "pae"]), ("백", &["baek", "paik"]), ("허", &["heo", "hur", "huh"]),
    ("남", &["nam"]), ("심", &["shim", "sim"]), ("노", &["noh", "roh", "no"]), ("하", &["ha"]),
    ("곽", &["kwak", "gwak"]), ("성", &["sung", "seong"]), ("차", &["cha"]),
    ("주", &["joo", "ju"]), ("우", &["woo", "wu"]), ("구", &["koo", "ku", "gu"]),
    ("민", &["min"]), ("류", &["ryu", "yoo"]), ("나", &["na", "ra"]), ("진", &["jin", "chin"]),
    ("지", &["ji", "chi"]), ("엄", &["um", "eom"]), ("채", &["chae"]), ("원", &["won"]),
    ("천", &["cheon", "chun"]), ("방", &["bang"]), ("공", &["kong", "gong"]),
    ("현", &["hyun", "hyeon"]), ("함", &["ham"]), ("변", &["byun", "byeon"]),
    ("남궁", &["namgung", "namkoong"]), ("황보", &["hwangbo"]), ("제갈", &["jegal"]),
    ("선우", &["sunwoo", "seonwoo"]),
];

/// Whether the Latin name has the family name of the Korean one as a word.
fn same_family(korean: &str, latin: &str) -> bool {
    ROMANISED.iter().any(|(family, forms)| {
        korean.starts_with(family)
            && latin
                .split(|c: char| !latin_letter(c))
                .any(|w| forms.contains(&w.to_lowercase().as_str()))
    })
}

/// The name behind byte `end` of `line` that writes the name `first` in
/// another script, and where what belongs to it ends: in a parenthesis
/// (`홍길동(Hong Gildong)`, `Hong Gildong (홍길동)`, `홍길동(洪吉童)`) or behind a
/// `/`. In a column of Korean names only, a Latin name must have the same
/// family name.
fn second_script(line: &str, first: &Cand, end: usize, latin: bool) -> Option<(Cand, usize)> {
    let at = end + marks(&line[end..]);
    let open = line[at..].chars().next()?;
    let from = at + open.len_utf8();
    let korean = first.canon.starts_with(is_hangul);
    // text of the other script, and where the first is read on
    let (to, next) = match open {
        '(' | '（' => {
            let n = line[from..].find([')', '）'])?;
            (from + n, end + parenthesis(&line[end..]))
        }
        // (in a column of both scripts this is a list of two names)
        '/' | '／' if korean => (line.len(), line.len()),
        _ => return None,
    };
    let text = line[from..to].trim_end_matches(is_mark);
    let start = from + marks(&line[from..to]);
    let mut c = if !korean {
        // the whole parenthesis, and no role
        let c = parse_cell(text.get(start - from..)?)?;
        let clear = c.canon.len() == text.len() - (start - from);
        if !clear || !is_person(&c.canon) || is_title(&c.canon) {
            return None;
        }
        c
    } else if text.get(start - from..)?.chars().all(is_han) {
        let han = &line[start..from + text.len()];
        if han.chars().count() != first.canon.chars().count() {
            return None;
        }
        han_cand(han)
    } else {
        let (c, _) = latin_person(&line[..to], start)?;
        if !latin && !same_family(&first.canon, &c.canon) {
            return None;
        }
        return Some((c, next));
    };
    c.start += start;
    c.end += start;
    Some((c, next))
}

fn is_han(c: char) -> bool {
    matches!(c, '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}')
}

/// A name in Chinese characters, masked like a Korean one.
fn han_cand(name: &str) -> Cand {
    let last = name.chars().count() - 1;
    let masked = name
        .chars()
        .enumerate()
        .map(|(i, c)| {
            let keep = i == 0 || i == last && last > 1;
            if keep {
                c
            } else {
                '*'
            }
        })
        .collect();
    Cand {
        masked,
        ..latin_cand(name, 0, name.len())
    }
}

/// The Korean or (if `latin`) Latin name at byte `at` of `line`, the same name
/// in another script behind it, and where the title and the parenthesis
/// behind it end.
fn person(line: &str, at: usize, latin: bool) -> Option<(Vec<Cand>, usize)> {
    let (name, end) = one_person(line, at, latin)?;
    let mut name_end = name.end;
    if name.canon.starts_with(is_hangul) {
        name_end += title(&line[name_end..]);
    }
    Some(match second_script(line, &name, name_end, latin) {
        Some((second, next)) => {
            let next = next + title(&line[next..]);
            (vec![name, second], next.max(end))
        }
        None => (vec![name], end),
    })
}

fn one_person(line: &str, at: usize, latin: bool) -> Option<(Cand, usize)> {
    let at = at + marks(&line[at..]);
    if !line[at..].starts_with(is_hangul) {
        return latin.then(|| latin_person(line, at)).flatten();
    }
    let mut c = parse_cell(&line[at..])?;
    c.start += at;
    c.end += at;
    let end = behind(line, c.end);
    Some((c, end))
}

/// Where the title and the parenthesis behind a Korean name end.
fn behind(line: &str, mut end: usize) -> usize {
    end += title(&line[end..]);
    end += parenthesis(&line[end..]);
    end + title(&line[end..])
}

/// Bytes of what separates two names at the start of `s`, marks included.
fn separator_of_names(s: &str) -> Option<usize> {
    let word = |s: &str| {
        ["및", "그리고", "와", "과", "and"]
            .iter()
            .find(|w| {
                s.strip_prefix(**w)
                    .is_some_and(|r| r.starts_with(char::is_whitespace))
            })
            .map(|w| w.len())
    };
    let at = marks(s);
    let rest = &s[at..];
    let n = [
        "&amp;", ",", "，", "、", ";", "；", "/", "／", "·", "ㆍ", "・", "&", "＆",
    ]
    .iter()
    .find(|p| rest.starts_with(**p))
    .map(|p| p.len())
    .or_else(|| word(rest))?;
    let mut end = at + n;
    end += marks(&s[end..]);
    // `A, B, and C`
    if let Some(n) = word(&s[end..]) {
        end += n;
        end += marks(&s[end..]);
    }
    Some(end)
}

/// Bytes of a title, a role or a part of an organisation that stands between
/// the separators of a list of names (`홍길동/영업팀, 김철수/개발팀`).
fn role(s: &str) -> usize {
    let word = hangul_word(s);
    if !word.is_empty() {
        let known = is_title(word) || UNITS.iter().any(|u| word.ends_with(u) && word != *u);
        return if known && word.chars().count() <= MAX_WORD {
            word.len()
        } else {
            0
        };
    }
    let n = s.find(|c: char| !latin_letter(c)).unwrap_or(s.len());
    if n > 0 && latin_stop(&s[..n]) {
        n
    } else {
        0
    }
}

/// Nothing is left behind a list of names, or how many more there are
/// (`외 2명`, `등`).
fn list_end(s: &str) -> bool {
    let t = s.trim_matches(is_mark).trim_end_matches('.');
    t.is_empty()
        || ["외", "등"].iter().any(|w| {
            t.strip_prefix(w).is_some_and(|n| {
                let n = n.trim().trim_end_matches(['명', '인', '여']).trim_end();
                n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit())
            })
        })
}

/// The names of a line that is nothing but a list of two or more names, with
/// their titles and parentheses.
fn list_of_names(line: &str, latin: bool) -> Option<Vec<Cand>> {
    let mut names = Vec::new();
    let mut at = 0;
    loop {
        if let Some((name, end)) = person(line, at, latin) {
            names.extend(name);
            at = end;
        } else {
            let n = if names.is_empty() {
                0
            } else {
                role(&line[at..])
            };
            if n == 0 {
                return None;
            }
            at += n;
        }
        if list_end(&line[at..]) {
            break;
        }
        at += separator_of_names(&line[at..])?;
        if at == line.len() {
            break;
        }
    }
    (names.len() > 1).then_some(names)
}

/// What a line of a table is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Line {
    /// A line of a cell: text may follow the name.
    #[default]
    Cell,
    /// A row of one cell, which is often prose: nothing but Korean names.
    Row,
    /// A field of delimited text: a Korean name stands alone in it.
    Field,
    /// The cell behind a label in a form row. Tables of options look the
    /// same (`이름 | 공백 없이 입력`), so behind a Korean name only a title, a
    /// parenthesis, a remark of [`REMARKS`] or other than Hangul may follow.
    Form,
}

/// What forms put behind a name: a seal, a signature, the sex.
const REMARKS: &[&str] = &["인", "남", "여", "본인", "서명", "귀하", "외"];

/// Whether the Korean name `c` of `line` is one as a value of a form.
fn form_value(line: &str, c: &Cand) -> bool {
    let name = c.canon.as_str();
    let n = name.chars().count();
    let double = DOUBLE_SURNAMES.iter().any(|d| name.starts_with(d));
    if label_like(name) || n == 4 && !double {
        return false;
    }
    let rest = &line[behind(line, c.end)..];
    let rest = &rest[marks(rest)..];
    let word = hangul_word(rest);
    if n == 2 {
        rest.is_empty()
    } else {
        word.is_empty() || REMARKS.contains(&word)
    }
}

/// The names in `line`, text of a cell under a header cell read as `column`:
/// every one if the line is a list of names, otherwise the one it starts
/// with. Offsets are relative to `line`.
pub(crate) fn names_in(line: &str, column: Column, kind: Line) -> Vec<Cand> {
    if column == Column::Other {
        return Vec::new();
    }
    let latin = column == Column::KoreanOrLatin && kind != Line::Row;
    if let Some(names) = list_of_names(line, latin) {
        let label = |c: &Cand| c.canon.starts_with(is_hangul) && label_like(&c.canon);
        if kind != Line::Form || !names.iter().any(label) {
            return names;
        }
    }
    let at = marks(line);
    // `홍길동<br>(Hong Gildong)`
    let inner = line[at..]
        .strip_prefix('(')
        .and_then(|t| t.trim_end_matches(is_mark).strip_suffix(')'))
        .filter(|t| matches!(kind, Line::Cell | Line::Form) && !t.contains('(') && is_person(t));
    if let Some(inner) = inner {
        let mut names = names_in(inner, column, kind);
        for c in &mut names {
            c.start += at + 1;
            c.end += at + 1;
        }
        return names;
    }
    let korean = line[at..].starts_with(is_hangul);
    if korean && line.trim_end().chars().count() > crate::tables::MAX_CELL {
        return Vec::new();
    }
    let Some((names, _)) = person(line, at, latin) else {
        return Vec::new();
    };
    let alone = !korean
        || match kind {
            Line::Cell => true,
            Line::Row | Line::Field => name_alone(&line[names[0].end..]),
            Line::Form => form_value(line, &names[0]),
        };
    if alone {
        names
    } else {
        Vec::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Follow {
    /// An honorific or a job title: certainly a person.
    Person,
    /// Anything else that may follow a name.
    Other,
}

fn labels() -> &'static AhoCorasick {
    static R: OnceLock<AhoCorasick> = OnceLock::new();
    R.get_or_init(|| {
        AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(LABELS)
            .expect("name labels")
    })
}

/// Bytes of the separator between a label and a name, and whether it holds
/// `:` / `=`. `None` without any separator.
///
/// Quoted forms are separators too, because tool results and retrieved
/// records are usually JSON: `"이름": "홍길동"`, `'성명': '홍길동'`,
/// `담당자: "홍길동"`. A quote that closes the label needs the `:` / `=`
/// behind it (`"이름" 홍길동` is not a labelled name).
fn separator(s: &str) -> Option<(usize, bool)> {
    let gaps = |s: &str| -> usize {
        s.chars()
            .take(5)
            .take_while(|&c| is_gap(c))
            .map(char::len_utf8)
            .sum()
    };
    let quote = |s: &str| -> usize {
        s.chars()
            .next()
            .filter(|c| matches!(c, '"' | '\'' | '“' | '”' | '‘' | '’'))
            .map_or(0, char::len_utf8)
    };
    let closing = quote(s);
    let mut n = closing + gaps(&s[closing..]);
    let colon = s[n..]
        .chars()
        .next()
        .filter(|c| matches!(c, ':' | '：' | '﹕' | '=' | '＝'));
    match colon {
        Some(c) => {
            n += c.len_utf8();
            n += gaps(&s[n..]);
            n += quote(&s[n..]);
        }
        None if closing > 0 => return None,
        None => {}
    }
    (n > 0).then_some((n, colon.is_some()))
}

/// `s` starts with an honorific or a job title that is a word of its own
/// (`씨가`, `과장님`), not the start of one (`양식`, `군청`).
fn person_ending(s: &str) -> bool {
    ["님", "씨"]
        .iter()
        .chain(TITLES)
        .filter_map(|t| s.strip_prefix(t))
        .any(|after| {
            after
                .chars()
                .next()
                .is_none_or(|c| !is_hangul(c) || one_particle(c) || "님께입한".contains(c))
        })
}

/// Whether `rest` (behind the syllables of a name) starts an ending that
/// cannot belong to the name.
fn clear_ending(rest: &str) -> bool {
    CLEAR_ENDINGS.iter().any(|e| rest.starts_with(e))
        // `양` / `군` are also given-name syllables
        || TITLES
            .iter()
            .any(|t| t.chars().count() > 1 && rest.starts_with(t))
}

fn one_particle(c: char) -> bool {
    "이가은는의을를도만과와로께임라에랑".contains(c)
}

fn is_stop(name: &str) -> bool {
    if STOP.contains(&name) {
        return true;
    }
    // `변경해`, `정보가`
    let Some(last) = name.chars().next_back() else {
        return false;
    };
    let stem = &name[..name.len() - last.len_utf8()];
    WORD_FORMS.contains(last) && STOP.contains(&stem) && !WHOLE_ONLY.contains(&stem)
}

/// Whether `name` (family name of `family` syllables) reads as a person.
fn plausible(name: &str, family: usize) -> bool {
    let n = name.chars().count();
    if !(2..=4).contains(&n) || n <= family {
        return false;
    }
    let given: String = name.chars().skip(family).collect();
    !given.chars().any(|c| NOT_GIVEN.contains(c))
        && !TITLES.contains(&given.as_str())
        && !TITLES.contains(&name)
        && !is_stop(name)
        && !(n == 4 && family == 1 && ORGANISATION.iter().any(|o| name.ends_with(o)))
}

/// Family-name lengths `word` may start with, longest first.
fn family_lengths(word: &str) -> impl Iterator<Item = usize> {
    let double = DOUBLE_SURNAMES.iter().any(|s| word.starts_with(s));
    let single = word.chars().next().is_some_and(|c| SURNAMES.contains(c));
    [(double, 2), (single, 1)]
        .into_iter()
        .filter_map(|(ok, n)| ok.then_some(n))
}

/// Syllables of the name at the start of the Hangul word `word`.
fn name_len(word: &str, family: usize) -> Option<usize> {
    let ends: Vec<usize> = word
        .char_indices()
        .map(|(i, _)| i)
        .chain([word.len()])
        .collect();
    let n = ends.len() - 1;
    // an honorific, title or `입니다` marks the end
    if let Some(k) = (2..=4.min(n)).find(|&k| k > family && clear_ending(&word[ends[k]..])) {
        return Some(k);
    }
    let last = word.chars().next_back()?;
    match n {
        0 | 1 => None,
        4 if family == 1
            && [
                "에서", "에는", "에도", "까지", "부터", "으로", "라고", "라는", "하고",
            ]
            .iter()
            .any(|e| word.ends_with(e)) =>
        {
            Some(2)
        }
        4 if family == 1 && one_particle(last) => Some(3),
        // `안에서`, `정하고`: what is left is no name
        3 if ["에서", "까지", "부터", "하고"]
            .iter()
            .any(|e| word.ends_with(e)) =>
        {
            None
        }
        3 | 4 if matches!(last, '를' | '는') => Some(n - 1),
        2..=4 => Some(n),
        _ => [family + 2, 4, 3, 2]
            .into_iter()
            .find(|&k| k <= 4 && k > family && ENDINGS.contains(&&word[ends[k]..])),
    }
}

/// The name that starts at byte `start`; `strong` = the label had `:` / `=`.
fn parse(buf: &str, start: usize, strong: bool) -> Option<Cand> {
    let tail = &buf[start..];
    let mut word_end = 0;
    let mut chars = 0;
    for c in tail.chars() {
        if !is_hangul(c) {
            break;
        }
        chars += 1;
        if chars > MAX_WORD {
            return None;
        }
        word_end += c.len_utf8();
    }
    let word = &tail[..word_end];
    // `홍길동A`, `김1`: not a word boundary
    if tail[word_end..]
        .chars()
        .next()
        .is_some_and(char::is_alphanumeric)
    {
        return None;
    }
    for family in family_lengths(word) {
        let Some(k) = name_len(word, family) else {
            continue;
        };
        let len: usize = word.chars().take(k).map(char::len_utf8).sum();
        let name = &word[..len];
        if !plausible(name, family) {
            continue;
        }
        let rest = &tail[len..];
        // bounded, so the answer does not depend on how the text is chunked
        let gap: usize = rest
            .chars()
            .take(5)
            .take_while(|&c| is_gap(c))
            .map(char::len_utf8)
            .sum();
        let spaced = &rest[gap..];
        let follow = if person_ending(spaced) {
            Follow::Person
        } else {
            Follow::Other
        };
        let n = name.chars().count();
        let introduced = clear_ending(rest);
        if !strong && n == 2 && follow != Follow::Person && !introduced {
            continue;
        }
        if n == 4 && family == 1 && !strong && follow != Follow::Person && !introduced {
            continue;
        }
        let end = start + len;
        let reach = end
            + buf[end..]
                .chars()
                .take(LOOK_AHEAD)
                .map(char::len_utf8)
                .sum::<usize>();
        let first = name.chars().next()?;
        let masked = if n == 2 {
            format!("{first}*")
        } else {
            let last = name.chars().next_back()?;
            format!("{first}{}{last}", "*".repeat(n - 2))
        };
        return Some(Cand {
            kind: Kind::Name,
            rule: RULE_NAME,
            start,
            end,
            reach,
            score: 0.7,
            method: Method::Probabilistic,
            canon: name.to_string(),
            masked,
            prio: 45,
            low: false,
        });
    }
    None
}

/// The Korean name at the start of `value`, read as the value behind a label
/// with `:` (a cell of a name column, see [`crate::tables`]), unless the
/// word is one of the things a column of names also holds ([`no_person`]).
/// Offsets are relative to `value`.
pub(crate) fn parse_cell(value: &str) -> Option<Cand> {
    parse(value, 0, true).filter(|c| !no_person(&c.canon))
}

/// Whether nothing but markup, punctuation or an honorific or job title is
/// left behind a name: `rest` of a cell that must be the name alone.
pub(crate) fn name_alone(rest: &str) -> bool {
    let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || "*_`~]".contains(c));
    rest.is_empty() || person_ending(rest)
}

/// Labelled names starting at or after byte `from` (the label may lie before
/// it, in already released look-behind text).
pub(crate) fn find(buf: &str, from: usize, out: &mut Vec<Cand>) {
    let scan = from - look_back(buf, from, 24).len();
    for m in labels().find_iter(&buf[scan..]) {
        let label_end = scan + m.end();
        let Some((sep, strong)) = separator(&buf[label_end..]) else {
            continue;
        };
        let start = label_end + sep;
        if start < from {
            continue;
        }
        if let Some(c) = parse(buf, start, strong) {
            out.push(c);
        }
    }
}
