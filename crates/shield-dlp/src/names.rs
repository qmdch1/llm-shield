//! Personal names next to a label (`Kind::Name`).
//!
//! A name is reported only when a label says it is one: 성명, 이름, 성함,
//! 고객명, 담당자, 담당자명, 수신인, 수령인, 신청인, 신청자, 환자명, 대표자,
//! 대표자명, 예금주, 보호자 or 작성자, then `:` `：` `=` or spaces, then 2 to
//! 4 Hangul syllables that start with a common Korean family name, ending at
//! the end of the text, a space, punctuation, a particle (`홍길동은`,
//! `홍길동입니다`), an honorific or a job title (`홍길동님`, `홍길동 과장`).
//!
//! **Names in free text are not found, on purpose**: a bare three-syllable
//! word cannot be told from an ordinary word. Also not found: a name written
//! with spaces (`홍 길 동`), foreign and Latin-script names, very rare family
//! names, the second and later names of a list, and a label whose value is
//! on the next line or in a table cell. Quoted labels and values as in JSON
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

/// The name at the start of `value`, read as the value behind a label
/// with `:` (a cell of a name column, see [`crate::tables`]); offsets are
/// relative to `value`.
pub(crate) fn parse_value(value: &str) -> Option<Cand> {
    parse(value, 0, true)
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
