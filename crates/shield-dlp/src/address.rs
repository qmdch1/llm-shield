//! Korean postal addresses (`Kind::Address`).
//!
//! An address is found around a 시 / 군 / 구 name from a built-in list of
//! Korean districts (세종 has none, so `세종시` / `세종특별자치시` count as
//! one), in this order:
//!
//! 1. optional 시/도 (`서울특별시`, `서울시`, `서울`, `경기도`, ...);
//! 2. one district, optionally followed by a second 구 / 군
//!    (`성남시 분당구`);
//! 3. optional 읍 / 면;
//! 4. either a road name ending in 대로 / 로 / 길 (also `…로7길`,
//!    `…로12번길`) and a building number, or a 동 / 리 / 가 name and a lot
//!    number (`123-45`, `산 12`, `12번지`);
//! 5. optional detail directly after it: `101동`, `1203호`, `4층`, `B1`,
//!    `(역삼동)`, a building name ending in 아파트 / 빌딩 / 타워 / ... in
//!    front of one of these.
//!
//! Parts may touch or be separated by up to three spaces (also no-break,
//! ideographic and zero-width ones); digits and the number's hyphen may be
//! full-width. The whole match is at most [`MAX_CHARS`] characters, which
//! keeps it inside the response scanner's hold-back, so a value split
//! over stream chunks is found like an unsplit one.
//!
//! Not found: an address without a district name (`테헤란로 123`), with a
//! district missing from the list or without its 시 / 군 / 구 ending
//! (`강남 테헤란로 1`), without a number, broken over lines, with commas
//! between its parts, with a space inside a road name, or written in
//! English. A building name that is not followed by 동 / 층 / 호 is not
//! part of the match.
//!
//! There is no checksum: a match is a good guess, never a certainty. The
//! main risk of a false one is a district name followed by an ordinary word
//! that happens to end in 로 / 길 / 동 / 리 and a bare number; common such
//! words and number units are excluded.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};
use regex::Regex;
use shield_core::Method;

use crate::pii::{Cand, Kind, RULE_ADDRESS};
use crate::util::{any_byte, char_before, look_back};

/// Longest address (characters) that is reported.
const MAX_CHARS: usize = 80;
/// Characters after a match that the decision may have looked at.
const LOOK_AHEAD: usize = 12;

#[rustfmt::skip]
const SIDO: &[&str] = &[
    "서울특별시", "서울시", "서울", "부산광역시", "부산시", "부산", "대구광역시", "대구시", "대구",
    "인천광역시", "인천시", "인천", "광주광역시", "광주시", "광주", "대전광역시", "대전시", "대전",
    "울산광역시", "울산시", "울산", "세종특별자치시", "세종시", "세종", "경기도", "경기",
    "강원특별자치도", "강원도", "강원", "충청북도", "충북", "충청남도", "충남", "전북특별자치도",
    "전라북도", "전북", "전라남도", "전남", "전남광주통합특별시", "경상북도", "경북", "경상남도",
    "경남", "제주특별자치도", "제주도", "제주",
];

/// 시 / 군 / 구 names (current ones and recently renamed ones).
#[rustfmt::skip]
const DISTRICTS: &[&str] = &[
    // 서울
    "종로구", "중구", "용산구", "성동구", "광진구", "동대문구", "중랑구", "성북구", "강북구",
    "도봉구", "노원구", "은평구", "서대문구", "마포구", "양천구", "강서구", "구로구", "금천구",
    "영등포구", "동작구", "관악구", "서초구", "강남구", "송파구", "강동구",
    // 광역시
    "서구", "동구", "영도구", "부산진구", "동래구", "남구", "북구", "해운대구", "사하구",
    "금정구", "연제구", "수영구", "사상구", "기장군", "수성구", "달서구", "달성군", "군위군",
    "미추홀구", "연수구", "남동구", "부평구", "계양구", "강화군", "옹진군", "제물포구",
    "영종구", "서해구", "검단구", "광산구", "유성구", "대덕구", "울주군",
    "세종특별자치시", "세종시",
    // 경기
    "수원시", "성남시", "의정부시", "안양시", "부천시", "광명시", "평택시", "동두천시",
    "안산시", "고양시", "과천시", "구리시", "남양주시", "오산시", "시흥시", "군포시", "의왕시",
    "하남시", "용인시", "파주시", "이천시", "안성시", "김포시", "화성시", "광주시", "양주시",
    "포천시", "여주시", "연천군", "가평군", "양평군", "장안구", "권선구", "팔달구", "영통구",
    "수정구", "중원구", "분당구", "만안구", "동안구", "원미구", "소사구", "오정구", "상록구",
    "단원구", "덕양구", "일산동구", "일산서구", "처인구", "기흥구", "수지구", "만세구",
    "효행구", "병점구", "동탄구",
    // 강원, 충청
    "춘천시", "원주시", "강릉시", "동해시", "태백시", "속초시", "삼척시", "홍천군", "횡성군",
    "영월군", "평창군", "정선군", "철원군", "화천군", "양구군", "인제군", "고성군", "양양군",
    "청주시", "상당구", "서원구", "흥덕구", "청원구", "충주시", "제천시", "보은군", "옥천군",
    "영동군", "증평군", "진천군", "괴산군", "음성군", "단양군", "천안시", "동남구", "서북구",
    "공주시", "보령시", "아산시", "서산시", "논산시", "계룡시", "당진시", "금산군", "부여군",
    "서천군", "청양군", "홍성군", "예산군", "태안군",
    // 전라
    "전주시", "완산구", "덕진구", "군산시", "익산시", "정읍시", "남원시", "김제시", "완주군",
    "진안군", "무주군", "장수군", "임실군", "순창군", "고창군", "부안군", "목포시", "여수시",
    "순천시", "나주시", "광양시", "담양군", "곡성군", "구례군", "고흥군", "보성군", "화순군",
    "장흥군", "강진군", "해남군", "영암군", "무안군", "함평군", "영광군", "장성군", "완도군",
    "진도군", "신안군",
    // 경상, 제주
    "포항시", "경주시", "김천시", "안동시", "구미시", "영주시", "영천시", "상주시", "문경시",
    "경산시", "의성군", "청송군", "영양군", "영덕군", "청도군", "고령군", "성주군", "칠곡군",
    "예천군", "봉화군", "울진군", "울릉군", "창원시", "의창구", "성산구", "마산합포구",
    "마산회원구", "진해구", "진주시", "통영시", "사천시", "김해시", "밀양시", "거제시",
    "양산시", "의령군", "함안군", "창녕군", "남해군", "하동군", "산청군", "함양군", "거창군",
    "합천군", "제주시", "서귀포시",
];

/// Words ending in 로 / 길 that are not road names.
#[rustfmt::skip]
const ROAD_STOP: &[&str] = &[
    "새로", "바로", "서로", "별로", "따로", "주로", "홀로", "스스로", "함부로", "실제로",
    "대체로", "진짜로", "정말로", "추가로", "무료로", "유료로", "최초로", "최대로", "최소로",
    "최고로", "별도로", "실시간로", "수시로", "임시로", "단독으로", "참고로", "실시로",
    "이메일로", "메일로", "문자로", "팩스로", "전화로", "택배로", "카드로", "계좌로",
    "대표로", "담당자로", "대상자로", "후보로", "기준로", "차로", "도로", "선로", "회로",
    "경로", "진로", "통로", "난로", "미로", "대로", "즐길", "남길", "맡길", "옮길", "생길",
    "넘길", "챙길", "당길", "새길", "잠길", "감길", "숨길", "손길", "눈길", "발길", "갈길",
    "도보로", "버스로", "택시로", "기차로", "지하철로", "자동차로", "자전거로", "고속도로",
    "순환도로", "간선도로", "산책로", "기찻길", "기차길", "산책길", "자전거길", "오르막길",
    "내리막길", "지름길",
];

/// 대로 words that are not roads, matched as word endings.
#[rustfmt::skip]
const ROAD_STOP_SUFFIX: &[&str] = &[
    "그대로", "제대로", "예정대로", "일정대로", "계획대로", "마음대로", "순서대로", "차례대로",
    "반대로", "원칙대로", "규정대로", "지시대로", "이대로", "안내대로", "요청대로", "설명대로",
];

/// Words ending in 동 / 리 / 가 that are not 동 / 리 names.
#[rustfmt::skip]
const DONG_STOP: &[&str] = &[
    "자동", "수동", "행동", "공동", "운동", "가동", "연동", "구동", "노동", "감동", "아동",
    "협동", "부동", "소동", "충동", "정리", "수리", "거리", "자리", "분리", "대리", "우리",
    "요리", "논리", "심리", "권리", "합리", "원리", "유리", "소리", "머리", "다리", "지리",
    "비리", "무리", "일리", "추리",
];

/// The same, matched as word endings (`봉사활동`, `민원처리`).
#[rustfmt::skip]
const DONG_STOP_SUFFIX: &[&str] = &["활동", "처리", "관리", "이동", "변동", "작동"];

/// Units that make the number before them a count, not a house number.
#[rustfmt::skip]
const COUNTERS: &[&str] = &[
    "분", "명", "건", "개월", "개", "원", "회", "년", "월", "일", "억", "만", "천", "곳",
    "%", "시간", "시", "가지", "단계", "퍼센트", "미터", "km", "m", "차", "배", "위", "인",
    "점", "장",
];

/// What may directly follow a house number or a unit.
#[rustfmt::skip]
const PARTICLES: &[&str] = &[
    "에", "의", "은", "는", "을", "를", "으로", "로", "와", "과", "까지", "부터", "임", "입",
    "이", "번지",
];

/// Spacing between the parts of an address or between a label and a name.
pub(crate) fn is_gap(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\u{00A0}' | '\u{3000}' | '\u{00AD}' | '\u{200B}'
            ..='\u{200D}' | '\u{2060}' | '\u{FEFF}'
    )
}

pub(crate) fn is_hangul(c: char) -> bool {
    matches!(c, '\u{AC00}'..='\u{D7A3}')
}

fn is_number(c: char) -> bool {
    c.is_ascii_digit() || matches!(c, '０'..='９')
}

/// Bytes of up to `max` leading gap characters.
fn gap_len(s: &str, max: usize) -> usize {
    s.chars()
        .take(max)
        .take_while(|&c| is_gap(c))
        .map(char::len_utf8)
        .sum()
}

/// `s` without up to `max` trailing gap characters.
fn trim_gap_end(s: &str, max: usize) -> &str {
    let n: usize = s
        .chars()
        .rev()
        .take(max)
        .take_while(|&c| is_gap(c))
        .map(char::len_utf8)
        .sum();
    &s[..s.len() - n]
}

struct Res {
    districts: AhoCorasick,
    lot: Regex,
    road: Regex,
    unit: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| {
        let gap = r"[ \t\x{00A0}\x{3000}\x{00AD}\x{200B}-\x{200D}\x{2060}\x{FEFF}]{0,3}";
        let digit = "[0-9０-９]";
        let num = format!(
            r"(?P<num>{digit}{{1,5}}(?:[-\x{{2010}}-\x{{2015}}\x{{2212}}\x{{FF0D}}]{digit}{{1,5}})?)(?P<bunji>{gap}번지)?"
        );
        let eupmyeon = format!("(?:[가-힣]{{1,5}}[읍면]{gap})?");
        let lot = format!(
            "^{eupmyeon}(?P<dong>[가-힣]{{1,6}}?{digit}{{0,2}}[동리](?:{digit}{{1,2}}가)?|[가-힣]{{1,6}}{digit}{{1,2}}가)\
             (?:{gap}(?P<ri>[가-힣]{{1,5}}?{digit}{{0,2}}리))?{gap}(?:산{gap})?{num}"
        );
        let road = format!(
            "^{eupmyeon}(?P<road>(?:[0-9]{{1,2}}[·.][0-9]{{1,2}}|[가-힣])[가-힣0-9·]{{0,14}}?(?:대로|로|길))\
             (?:{gap}{digit}{{1,5}}[가-힣]{{0,3}}길)?{gap}(?:지하{gap})?{num}"
        );
        let building = "[가-힣A-Za-z0-9]{1,12}?(?:아파트|빌딩|타워|오피스텔|맨션|빌라|프라자|플라자|센터)";
        let unit = format!(
            "^{gap}[,，]?{gap}(?:(?P<paren>\\([가-힣0-9·]{{1,10}}[동리가읍면](?:[,，][^()\\r\\n]{{0,20}})?\\))|\
             (?:{building}{gap})?(?:(?:{digit}{{1,4}}|[A-Za-z]|[가나다라마바])동|\
             (?:지하{gap})?(?:{digit}{{1,3}}층|[Bb]{digit}{{1,2}}층?)|[A-Za-z]?{digit}{{1,5}}호))"
        );
        Res {
            districts: AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(DISTRICTS)
                .expect("district names"),
            lot: crate::util::new_regex(&lot).expect("lot pattern"),
            road: crate::util::new_regex(&road).expect("road pattern"),
            unit: crate::util::new_regex(&unit).expect("unit pattern"),
        }
    })
}

fn starts_with_particle(s: &str) -> bool {
    !["이상", "이하", "이내", "이후", "이전"]
        .iter()
        .any(|w| s.starts_with(w))
        && PARTICLES.iter().any(|p| s.starts_with(p))
}

/// ` 5 분`, ` 3 명`: a spaced unit after the number.
fn spaced_counter(rest: &str) -> bool {
    let g = gap_len(rest, 3);
    if g == 0 {
        return false;
    }
    COUNTERS.iter().any(|w| {
        rest[g..].strip_prefix(w).is_some_and(|after| {
            after
                .chars()
                .next()
                .is_none_or(|c| !is_hangul(c) && !c.is_ascii_alphabetic())
                || starts_with_particle(after)
        })
    })
}

/// Whether the text after a house / lot number lets it be one.
fn number_follow_ok(rest: &str, bunji: bool) -> bool {
    let mut it = rest.chars();
    let Some(c) = it.next() else {
        return true;
    };
    if c.is_ascii_alphanumeric() || is_number(c) || matches!(c, '%' | '％') {
        return false;
    }
    // `1.2`, `3,000`, `10:30`, `3/4`, `2024-03-01`, `3~4`
    let joins = matches!(
        c,
        '.' | ',' | ':' | '/' | '~' | '-' | '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FF0D}'
    );
    if joins && it.next().is_some_and(is_number) {
        return false;
    }
    if is_hangul(c) {
        return bunji || starts_with_particle(rest);
    }
    !spaced_counter(rest)
}

fn unit_follow_ok(rest: &str) -> bool {
    match rest.chars().next() {
        Some(c) if c.is_ascii_alphanumeric() || is_number(c) => false,
        // `1203호실` yes, `2호선` / `3층짜리` no
        Some(c) if is_hangul(c) => starts_with_particle(rest) || rest.starts_with('실'),
        _ => true,
    }
}

fn road_ok(road: &str) -> bool {
    !road.ends_with("으로")
        && !ROAD_STOP.contains(&road)
        && !ROAD_STOP_SUFFIX.iter().any(|s| road.ends_with(s))
}

fn dong_ok(dong: &str) -> bool {
    !DONG_STOP.contains(&dong) && !DONG_STOP_SUFFIX.iter().any(|s| dong.ends_with(s))
}

/// End (relative to `tail`) of the road or lot part at the start of `tail`.
fn street(tail: &str) -> Option<usize> {
    let r = res();
    for (re, names) in [(&r.lot, ["dong", "ri"]), (&r.road, ["road", ""])] {
        let Some(c) = re.captures(tail) else {
            continue;
        };
        let words_ok = names.iter().all(|n| {
            c.name(n).is_none_or(|w| {
                if *n == "road" {
                    road_ok(w.as_str())
                } else {
                    dong_ok(w.as_str())
                }
            })
        });
        let end = c.get(0).map_or(0, |m| m.end());
        if words_ok && number_follow_ok(&tail[end..], c.name("bunji").is_some()) {
            return Some(end);
        }
    }
    None
}

/// 시/도 that ends right before byte `pos` (spacing aside): its start.
fn sido_start(buf: &str, pos: usize) -> Option<usize> {
    let head = trim_gap_end(&buf[..pos], 3);
    SIDO.iter()
        .filter(|s| head.ends_with(**s))
        .map(|s| head.len() - s.len())
        .filter(|&i| !char_before(buf, i).is_some_and(is_hangul))
        .min()
}

/// The address around the district name at `ms..me`.
fn parse(buf: &str, ms: usize, me: usize, from: usize) -> Option<Cand> {
    let sido = sido_start(buf, ms);
    if sido.is_none() && char_before(buf, ms).is_some_and(is_hangul) {
        return None;
    }
    let start = sido.filter(|&s| s >= from).unwrap_or(ms);
    if start < from {
        return None;
    }
    let mut district_end = me;
    let second = me + gap_len(&buf[me..], 3);
    if let Some(d) = DISTRICTS
        .iter()
        .filter(|d| (d.ends_with('구') || d.ends_with('군')) && buf[second..].starts_with(**d))
        .max_by_key(|d| d.len())
    {
        district_end = second + d.len();
    }
    let tail = district_end + gap_len(&buf[district_end..], 3);
    let mut end = tail + street(&buf[tail..])?;
    if buf[start..end].chars().count() > MAX_CHARS {
        return None;
    }
    for _ in 0..5 {
        let Some(c) = res().unit.captures(&buf[end..]) else {
            break;
        };
        let next = end + c.get(0).map_or(0, |m| m.end());
        if (c.name("paren").is_none() && !unit_follow_ok(&buf[next..]))
            || buf[start..next].chars().count() > MAX_CHARS
        {
            break;
        }
        end = next;
    }
    let reach = end
        + buf[end..]
            .chars()
            .take(LOOK_AHEAD)
            .map(char::len_utf8)
            .sum::<usize>();
    let canon = buf[start..end]
        .chars()
        .filter(|&c| !is_gap(c))
        .map(|c| match c {
            '０'..='９' => char::from(b'0' + (u32::from(c) - u32::from('０')) as u8),
            _ => c,
        })
        .collect();
    Some(Cand {
        kind: Kind::Address,
        rule: RULE_ADDRESS,
        start,
        end,
        reach,
        score: 0.8,
        method: Method::Probabilistic,
        canon,
        masked: format!("{} ***", &buf[start..district_end]),
        prio: 40,
        low: false,
    })
}

/// Addresses starting at or after byte `from`.
pub(crate) fn find(buf: &str, from: usize, out: &mut Vec<Cand>) {
    // Every address has a number: ASCII, or full-width (lead byte 0xEF).
    if !any_byte(buf.as_bytes(), |b| b.is_ascii_digit() || b == 0xEF) {
        return;
    }
    // Start a little earlier so `from` inside a word does not change how the
    // district names are read.
    let scan = from - look_back(buf, from, 12).len();
    let mut consumed = from;
    for m in res().districts.find_iter(&buf[scan..]) {
        let (ms, me) = (scan + m.start(), scan + m.end());
        if ms < consumed {
            continue;
        }
        if let Some(c) = parse(buf, ms, me, from) {
            consumed = c.end;
            out.push(c);
        }
    }
}
