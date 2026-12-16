//! Korean PII response inspector (docs/05 D57).
//!
//! Kinds: `rrn` (resident / foreigner registration number), `phone`, `card`,
//! `account`, `brn` (business registration number), `passport`,
//! `driver_license`, `email`, `address`, `name`.
//!
//! `address` (Korean postal addresses) and `name` (personal names next to a
//! label such as `성명:`) have no checksum and no fixed format, so a match is
//! a good guess: like phone numbers they are only reported, not rewritten,
//! inside code under `redact_in_code: high_confidence`.
//!
//! * `address`: [시/도] + 시/군/구 from a built-in list + [읍/면] + road name
//!   and building number, or 동/리 and lot number, + [동 / 호 / 층 detail].
//!   Masks: `partial` keeps 시/도 and 시/군/구 (`서울특별시 강남구 ***`), `full`
//!   is `***`. Addresses written in English, without a district name or
//!   without a number are not found.
//! * `name`: only behind a label (성명, 이름, 담당자, 고객명, ... then `:`,
//!   `=` or spaces), 2 to 4 syllables starting with a common Korean family
//!   name. Masks: `partial` keeps the first and last syllable (`홍*동`, `홍*`,
//!   `남**수`), `full` is `***`. Names without a label (free text) are not
//!   found, on purpose: a bare word of three syllables cannot be told from an
//!   ordinary word.
//!
//! Besides the strict ASCII regexes, a tolerant "digit view" finds numbers
//! written with fullwidth / other-script digits and with arbitrary separators
//! (spaces, dots, hyphens, slashes, middle dots, mixed, digit-by-digit). The
//! tolerant pass keeps every checksum (RRN, Luhn + IIN) and, where there is no
//! checksum (phone, account), restricts the accepted group layouts.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use regex::Regex;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};
use crate::util::{char_at, char_before, look_back, mask_digits, trailing_run_start, Taken};
use crate::validators as v;

pub const DETECTOR: &str = "dlp.pii";
pub const RULE_RRN: &str = "dlp.pii.rrn";
pub const RULE_FRN: &str = "dlp.pii.frn";
pub const RULE_PHONE_MOBILE: &str = "dlp.pii.phone_mobile";
pub const RULE_PHONE_LANDLINE: &str = "dlp.pii.phone_landline";
pub const RULE_CARD: &str = "dlp.pii.card";
pub const RULE_ACCOUNT: &str = "dlp.pii.account";
pub const RULE_BRN: &str = "dlp.pii.brn";
pub const RULE_PASSPORT: &str = "dlp.pii.passport";
pub const RULE_DRIVER_LICENSE: &str = "dlp.pii.driver_license";
pub const RULE_EMAIL: &str = "dlp.pii.email";
pub const RULE_ADDRESS: &str = "dlp.pii.address";
pub const RULE_NAME: &str = "dlp.pii.name";
pub const RULE_BULK: &str = "dlp.pii.bulk_exposure";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Rrn,
    Phone,
    Card,
    Account,
    Brn,
    Passport,
    DriverLicense,
    Email,
    /// Korean postal address (see the module documentation for the limits).
    Address,
    /// Personal name next to a label; names in free text are not found.
    Name,
}

impl Kind {
    /// Every supported PII kind.
    pub const ALL: [Kind; 10] = [
        Kind::Rrn,
        Kind::Phone,
        Kind::Card,
        Kind::Account,
        Kind::Brn,
        Kind::Passport,
        Kind::DriverLicense,
        Kind::Email,
        Kind::Address,
        Kind::Name,
    ];

    /// The kinds with a fixed format (numbers with separators or check
    /// digits, e-mail addresses): every kind but `address` and `name`.
    /// Those two are sentence-like, less precise and meant to be chosen
    /// deliberately, so one-word settings that mean "all personal data"
    /// (`shield set output mask`) cover this list.
    pub const FIXED_FORMAT: [Kind; 8] = [
        Kind::Rrn,
        Kind::Phone,
        Kind::Card,
        Kind::Account,
        Kind::Brn,
        Kind::Passport,
        Kind::DriverLicense,
        Kind::Email,
    ];

    pub fn from_key(k: &str) -> Option<Kind> {
        Some(match k {
            "rrn" | "frn" => Kind::Rrn,
            "phone" => Kind::Phone,
            "card" => Kind::Card,
            "account" => Kind::Account,
            "brn" | "business_registration" => Kind::Brn,
            "passport" => Kind::Passport,
            "driver_license" | "license" => Kind::DriverLicense,
            "email" => Kind::Email,
            "address" => Kind::Address,
            "name" => Kind::Name,
            _ => return None,
        })
    }

    pub fn key(self) -> &'static str {
        match self {
            Kind::Rrn => "rrn",
            Kind::Phone => "phone",
            Kind::Card => "card",
            Kind::Account => "account",
            Kind::Brn => "brn",
            Kind::Passport => "passport",
            Kind::DriverLicense => "driver_license",
            Kind::Email => "email",
            Kind::Address => "address",
            Kind::Name => "name",
        }
    }
}

struct Res {
    rrn: Regex,
    mobile: Regex,
    landline: Regex,
    paren_phone: Regex,
    card: Regex,
    account_fmt: Regex,
    account_plain: Regex,
    brn_dash: Regex,
    brn_plain: Regex,
    passport: Regex,
    license: Regex,
    email: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| Res {
        rrn: crate::util::new_regex(r"[0-9]{6}[- ]?[1-8][0-9]{6}").unwrap(),
        mobile: crate::util::new_regex(r"(?:\+82[- ]?0?|0)1[016789][- ]?[0-9]{3,4}[- ]?[0-9]{4}").unwrap(),
        landline: crate::util::new_regex(
            r"(?:\+82[- ]?0?|0)(?:2|3[1-3]|4[1-4]|5[1-5]|6[1-4]|70)[- .][0-9]{3,4}[- .][0-9]{4}",
        )
        .unwrap(),
        // `(02) 123-4567`, `(010)1234-5678`, `+82 (0)10-1234-5678`
        paren_phone: crate::util::new_regex(
            r"(?:\+82[- ]?\(0\)[- ]?|\(0)(?:1[016789]|2|3[1-3]|4[1-4]|5[1-5]|6[1-4]|70)\)?[- ]?[0-9]{3,4}[- .][0-9]{4}|\(01[016789]\)[- ]?[0-9]{3,4}[- .]?[0-9]{4}",
        )
        .unwrap(),
        card: crate::util::new_regex(r"[0-9](?:[ -]?[0-9]){12,18}").unwrap(),
        account_fmt: crate::util::new_regex(r"[0-9]{2,6}(?:-[0-9]{2,7}){2,3}").unwrap(),
        account_plain: crate::util::new_regex(
            r"(?i)(?:계좌(?:번호)?|account(?: number| no\.?)?)\s{0,3}[:：은는이가]?\s{0,3}([0-9]{10,14})",
        )
        .unwrap(),
        brn_dash: crate::util::new_regex(r"[0-9]{3}-[0-9]{2}-[0-9]{5}").unwrap(),
        brn_plain: crate::util::new_regex(r"(?i)사업자(?:등록)?(?:번호)?\s{0,3}[:：은는이가]?\s{0,3}([0-9]{10})").unwrap(),
        // letters in either case (`m12345678` typed in chat)
        passport: crate::util::new_regex(r"(?i:[MSROD][0-9]{8}|[MS][0-9]{3}[A-Z][0-9]{4})").unwrap(),
        license: crate::util::new_regex(r"(?:1[1-9]|2[0-6]|28)-[0-9]{2}-[0-9]{6}-[0-9]{2}").unwrap(),
        email: crate::util::new_regex(
            r"[A-Za-z0-9._%+-]{1,64}[@＠][A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,24}",
        )
        .unwrap(),
    })
}

const ACCOUNT_KEYWORDS: &[&str] = &[
    "계좌",
    "입금",
    "송금",
    "이체",
    "은행",
    "뱅크",
    "account",
    "acct",
    "bank",
    "국민",
    "신한",
    "우리",
    "하나",
    "농협",
    "기업",
    "카카오",
    "토스",
    "새마을",
    "우체국",
    "수협",
];
const PASSPORT_KEYWORDS: &[&str] = &["여권", "passport"];
/// Labels of a registration number: a 13-digit value next to one is masked
/// even without a valid check digit (numbers issued since October 2020
/// have none).
const RRN_KEYWORDS: &[&str] = &[
    "주민등록",
    "주민번호",
    "외국인등록",
    "외국인번호",
    "rrn",
    "resident registration",
    "resident no",
    "registration number",
    "registration no",
];
const LICENSE_KEYWORDS: &[&str] = &["면허", "license", "licence"];

/// Known hyphenated account layouts (digit group lengths).
const ACCOUNT_FORMATS: &[&[usize]] = &[
    &[6, 2, 6],
    &[3, 2, 6],
    &[3, 3, 6],
    &[4, 3, 6],
    &[3, 6, 5],
    &[3, 4, 4, 2],
    &[3, 6, 2, 3],
    &[4, 2, 7],
    &[4, 4, 4],
    &[3, 2, 7],
];

/// A raw candidate before the action is applied.
#[derive(Debug, Clone)]
pub struct Cand {
    pub kind: Kind,
    pub rule: &'static str,
    pub start: usize,
    pub end: usize,
    pub reach: usize,
    pub score: f32,
    pub method: Method,
    pub canon: String,
    pub masked: String,
    pub prio: u8,
    pub low: bool,
}

impl Cand {
    /// Personal data that is real-looking beyond doubt, redacted even
    /// inside code under `redact_in_code: high_confidence`: a resident /
    /// foreigner registration number whose checksum and birth date are
    /// valid, and a card number passing Luhn and the IIN check (published
    /// test numbers never get here). Phone numbers, account-like runs,
    /// e-mail addresses, passport / driver licence numbers (no checksum)
    /// and business registration numbers (public, not personal) are
    /// usually fixtures in code: reported only. So are addresses and names
    /// (no checksum).
    pub fn high_confidence(&self) -> bool {
        !self.low
            && self.method == Method::Deterministic
            && self.score >= 1.0
            && matches!(self.kind, Kind::Rrn | Kind::Card)
    }
}

fn kw_before(buf: &str, pos: usize, kws: &[&str], n: usize) -> bool {
    let w = look_back(buf, pos, n).to_lowercase();
    kws.iter().any(|k| w.contains(k))
}

fn not_digit_before(buf: &str, s: usize) -> bool {
    !char_before(buf, s).is_some_and(|c| c.is_ascii_digit())
}

fn not_digit_after(buf: &str, e: usize) -> bool {
    !char_at(buf, e).is_some_and(|c| c.is_ascii_digit())
}

/// Regex driver: tries every start position at or after `from`; accepted
/// candidates consume their range.
fn drive(
    re: &Regex,
    buf: &str,
    from: usize,
    mut accept: impl FnMut(regex::Captures<'_>) -> Option<Cand>,
    out: &mut Vec<Cand>,
) {
    let mut pos = from;
    while pos <= buf.len() {
        let Some(caps) = re.captures_at(buf, pos) else {
            break;
        };
        let m = caps.get(0).expect("group 0");
        let (ms, me) = (m.start(), m.end());
        match accept(caps) {
            Some(mut c) => {
                c.reach = c.reach.max(me).max(c.end);
                pos = c.end.max(ms + 1);
                out.push(c);
            }
            None => {
                pos = ms + buf[ms..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
}

/// Byte index `n` chars before `pos` (for patterns whose keyword prefix may lie
/// in already released look-behind text).
fn lb_start(buf: &str, pos: usize, n: usize) -> usize {
    pos - look_back(buf, pos, n).len()
}

fn canon_phone(d: &str) -> String {
    match d.strip_prefix("82") {
        Some(rest) if d.len() >= 10 => {
            if rest.starts_with('0') {
                rest.to_string()
            } else {
                format!("0{rest}")
            }
        }
        _ => d.to_string(),
    }
}

fn digit_str(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

// ---------------------------------------------------------------------------
// tolerant digit view

/// Decimal value of ASCII, fullwidth, Arabic-Indic and mathematical digits.
fn digit_val(c: char) -> Option<u8> {
    let cp = c as u32;
    let base = match cp {
        0x30..=0x39 => 0x30,
        0xFF10..=0xFF19 => 0xFF10,
        0x0660..=0x0669 => 0x0660,
        0x06F0..=0x06F9 => 0x06F0,
        0x1D7CE..=0x1D7FF => return Some(((cp - 0x1D7CE) % 10) as u8),
        _ => return None,
    };
    Some((cp - base) as u8)
}

fn is_sep(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '.' | '-' | '_' | '/' | '\u{00A0}' | '\u{00B7}' | '\u{2022}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{2010}'
            ..='\u{2015}'
                | '\u{2212}'
                | '\u{3000}'
                | '\u{FF0D}'
                | '\u{FF0E}'
                | '\u{FF0F}'
                | '\u{FF65}'
                | '\u{30FB}'
    )
}

/// Zero-width / formatting chars that are skipped without ending a group.
fn is_skip(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
    )
}

fn is_digitish(c: char) -> bool {
    digit_val(c).is_some() || is_sep(c) || is_skip(c)
}

const MAX_SEP: usize = 3;
const MAX_GROUPS: usize = 40;
const MAX_RUN_CHARS: usize = 120;

#[derive(Debug, Clone)]
struct Group {
    s: usize,
    e: usize,
    digits: Vec<u8>,
}

/// A maximal digit/separator run, as digit groups.
#[derive(Debug, Clone)]
struct Run {
    groups: Vec<Group>,
    /// End of the run including trailing separators.
    reach: usize,
}

/// Splits `buf[start..]` into runs. `start` must not be inside a run.
fn digit_runs(buf: &str, start: usize) -> Vec<Run> {
    let mut runs = Vec::new();
    let mut cur: Vec<Group> = Vec::new();
    let mut sep = 0usize;
    let mut run_chars = 0usize;
    let mut open_group = false;
    let mut last_end = start;
    let flush = |cur: &mut Vec<Group>, reach: usize, runs: &mut Vec<Run>| {
        if !cur.is_empty() {
            runs.push(Run {
                groups: std::mem::take(cur),
                reach,
            });
        }
    };
    for (i, c) in buf[start..].char_indices() {
        let i = start + i;
        let len = c.len_utf8();
        if let Some(d) = digit_val(c) {
            if !open_group {
                if !cur.is_empty() && (sep == 0 || sep > MAX_SEP) {
                    flush(&mut cur, last_end, &mut runs);
                    run_chars = 0;
                }
                if cur.len() >= MAX_GROUPS || run_chars > MAX_RUN_CHARS {
                    flush(&mut cur, last_end, &mut runs);
                    run_chars = 0;
                }
                cur.push(Group {
                    s: i,
                    e: i + len,
                    digits: vec![d],
                });
                open_group = true;
            } else if let Some(g) = cur.last_mut() {
                g.e = i + len;
                g.digits.push(d);
            }
            sep = 0;
            last_end = i + len;
            run_chars += 1;
        } else if is_skip(c) {
            if open_group {
                last_end = i + len;
            }
        } else if is_sep(c) && !cur.is_empty() {
            open_group = false;
            sep += 1;
            run_chars += 1;
            last_end = i + len;
        } else {
            open_group = false;
            let reach = last_end;
            flush(&mut cur, reach, &mut runs);
            sep = 0;
            run_chars = 0;
        }
    }
    let reach = last_end;
    flush(&mut cur, reach, &mut runs);
    runs
}

/// Start of the digit/separator run that touches `pos` from the left (so runs
/// that begin in already released look-behind text are seen whole).
fn run_back_start(buf: &str, pos: usize) -> usize {
    let mut start = pos;
    let mut n = 0;
    for (i, c) in buf[..pos].char_indices().rev() {
        if !is_digitish(c) {
            break;
        }
        n += 1;
        if n > MAX_RUN_CHARS {
            break;
        }
        start = i;
    }
    // begin at a digit, not at a separator
    while start < pos {
        match buf[start..].chars().next() {
            Some(c) if digit_val(c).is_some() => break,
            Some(c) => start += c.len_utf8(),
            None => break,
        }
    }
    start
}

/// Start (first digit) of a digit/separator run that ends at the end of `buf`.
fn digit_tail_start(buf: &str) -> Option<usize> {
    let mut start = buf.len();
    for (n, (i, c)) in buf.char_indices().rev().enumerate() {
        if !is_digitish(c) || n >= MAX_RUN_CHARS {
            break;
        }
        start = i;
    }
    while start < buf.len() {
        let c = buf[start..].chars().next()?;
        if digit_val(c).is_some() {
            return Some(start);
        }
        start += c.len_utf8();
    }
    None
}

fn mask_any(s: &str, keep_prefix: usize, keep_suffix: usize) -> String {
    let total = s.chars().filter(|c| digit_val(*c).is_some()).count();
    let mut seen = 0;
    s.chars()
        .filter(|c| !is_skip(*c))
        .map(|c| {
            if digit_val(c).is_some() {
                seen += 1;
                if seen <= keep_prefix || seen > total.saturating_sub(keep_suffix) {
                    char::from(b'0' + digit_val(c).unwrap_or(0))
                } else {
                    '*'
                }
            } else {
                c
            }
        })
        .collect()
}

fn ascii_digits(d: &[u8]) -> String {
    d.iter().map(|x| char::from(b'0' + x)).collect()
}

fn phone_layout_ok(lens: &[usize], d: &[u8]) -> bool {
    let all_single = lens.iter().all(|&l| l == 1);
    match lens {
        [a, b, c] => (2..=3).contains(a) && (3..=4).contains(b) && *c == 4,
        // `010 12345678` / `02 12345678`
        [a, b] => (2..=3).contains(a) && (7..=8).contains(b),
        _ => all_single && lens.len() >= 9 && d.starts_with(&[0, 1, 0]),
    }
}

fn phone_digits_ok(d: &[u8]) -> bool {
    let t = ascii_digits(d);
    let n = t.len();
    if t.starts_with("01") {
        return matches!(
            t.as_bytes().get(2),
            Some(b'0' | b'1' | b'6' | b'7' | b'8' | b'9')
        ) && (10..=11).contains(&n);
    }
    let area = [
        "02", "031", "032", "033", "041", "042", "043", "044", "051", "052", "053", "054", "055",
        "061", "062", "063", "064", "070",
    ];
    area.iter()
        .any(|a| t.starts_with(a) && (n == a.len() + 7 || n == a.len() + 8))
}

fn card_layout_ok(lens: &[usize], whole_run: bool) -> bool {
    if whole_run {
        return true;
    }
    matches!(
        lens,
        [4, 4, 4, 4] | [4, 4, 4, 4, 3] | [4, 6, 5] | [4, 6, 4] | [16] | [15]
    )
}

/// Chars scanned on either side of a line break when deciding whether two
/// digit runs are the two halves of one number (spaces and a hyphen only).
const MAX_BREAK_PAD: usize = 8;

fn is_break_hyphen(c: char) -> bool {
    matches!(c, '-' | '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FF0D}')
}

fn is_break_pad(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\u{00A0}' | '\u{3000}') || is_skip(c)
}

/// The text between two digit runs of one number written over two lines:
/// exactly one line break (`\n`, `\r\n` or `\r`) and otherwise only spaces
/// and at most one hyphen.
fn single_line_break(gap: &str) -> bool {
    if gap.chars().count() > 2 * MAX_BREAK_PAD + 2 {
        return false;
    }
    let (mut breaks, mut hyphens) = (0, 0);
    let mut chars = gap.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => breaks += 1,
            c if is_break_hyphen(c) => hyphens += 1,
            c if is_break_pad(c) => {}
            _ => return false,
        }
    }
    breaks == 1 && hyphens <= 1
}

/// True when another digit run sits on the line directly before `pos`
/// (`pos` starts a line, the line above ends with a digit), so the run at
/// `pos` is a row of a table or column of numbers.
fn digit_line_before(buf: &str, pos: usize) -> bool {
    let mut it = buf[..pos].chars().rev().peekable();
    let mut n = 0;
    while let Some(&c) = it.peek() {
        if !(is_break_pad(c) || is_break_hyphen(c)) || n > MAX_BREAK_PAD {
            break;
        }
        it.next();
        n += 1;
    }
    match it.next() {
        Some('\n') => {
            if it.peek() == Some(&'\r') {
                it.next();
            }
        }
        Some('\r') => {}
        _ => return false,
    }
    for (n, c) in it.enumerate() {
        if digit_val(c).is_some() {
            return true;
        }
        if !(is_break_pad(c) || is_break_hyphen(c) || c == '|') || n > MAX_BREAK_PAD {
            return false;
        }
    }
    false
}

/// Like [`digit_line_before`] for the line after `pos` (`pos` ends a line).
/// Also returns the end of the text the answer depended on, so a stream
/// keeps the number open until the next line has started.
fn digit_line_after(buf: &str, pos: usize) -> (bool, usize) {
    let mut seen_break = false;
    let mut n = 0;
    for (i, c) in buf[pos..].char_indices() {
        let i = pos + i;
        if digit_val(c).is_some() {
            return (seen_break, i + c.len_utf8());
        }
        match c {
            '\r' | '\n' if !seen_break => {
                seen_break = true;
                n = 0;
            }
            '\n' if buf[..i].ends_with('\r') && n == 0 => {}
            c if (is_break_pad(c) || is_break_hyphen(c) || c == '|') && n <= MAX_BREAK_PAD => {
                n += 1
            }
            _ => return (false, i + c.len_utf8()),
        }
    }
    (false, buf.len())
}

/// Registration and card numbers written over two lines (`900101-` /
/// `1234568`): two whole digit runs separated by exactly one line break
/// (spaces and one hyphen allowed there), joined only when the joined
/// number passes its full check (birth date and check digit; length,
/// issuer range and Luhn) as a whole. A card number is not joined from rows
/// of a table or column of numbers (a number line directly above or
/// below), where pairs of rows pass Luhn by chance.
fn find_line_broken(
    want_rrn: bool,
    want_card: bool,
    buf: &str,
    from: usize,
    runs: &[Run],
) -> Vec<Cand> {
    let mut out = Vec::new();
    for pair in runs.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        let (Some(a0), Some(a_last), Some(b0), Some(b_last)) = (
            a.groups.first(),
            a.groups.last(),
            b.groups.first(),
            b.groups.last(),
        ) else {
            continue;
        };
        if a0.s < from || !single_line_break(&buf[a_last.e..b0.s]) {
            continue;
        }
        let digits: Vec<u8> = a
            .groups
            .iter()
            .chain(&b.groups)
            .flat_map(|g| g.digits.iter().copied())
            .collect();
        let n = digits.len();
        if !(13..=19).contains(&n) {
            continue;
        }
        let (s, e) = (a0.s, b_last.e);
        let text = &buf[s..e];
        let mk = |kind, rule, masked, reach: usize| Cand {
            kind,
            rule,
            start: s,
            end: e,
            reach: reach.max(b.reach).max(e),
            score: 1.0,
            method: Method::Deterministic,
            canon: ascii_digits(&digits),
            masked,
            prio: if kind == Kind::Rrn { 90 } else { 70 },
            low: false,
        };
        if want_rrn
            && n == 13
            && a.groups.len() == 1
            && b.groups.len() == 1
            && a0.digits.len() == 6
            && (1..=8).contains(&digits[6])
        {
            let (yy, mm, dd) = (
                u32::from(digits[0]) * 10 + u32::from(digits[1]),
                u32::from(digits[2]) * 10 + u32::from(digits[3]),
                u32::from(digits[4]) * 10 + u32::from(digits[5]),
            );
            let foreign = digits[6] >= 5;
            let ok = v::valid_birth_date(digits[6], yy, mm, dd)
                && if foreign {
                    v::frn_checksum(&digits)
                } else {
                    v::rrn_checksum(&digits)
                };
            if ok {
                let rule = if foreign { RULE_FRN } else { RULE_RRN };
                out.push(mk(Kind::Rrn, rule, mask_any(text, 7, 0), e));
            }
        }
        if want_card && v::luhn(&digits) && v::card_iin_ok(&digits) && !digit_line_before(buf, a0.s)
        {
            let (below, reach) = digit_line_after(buf, b_last.e);
            if !below {
                out.push(mk(Kind::Card, RULE_CARD, mask_any(text, 0, 4), reach));
            }
        }
    }
    out
}

/// Candidates found through the tolerant digit view.
fn find_tolerant(kinds: &HashSet<Kind>, buf: &str, from: usize) -> Vec<Cand> {
    let want_rrn = kinds.contains(&Kind::Rrn);
    let want_phone = kinds.contains(&Kind::Phone);
    let want_card = kinds.contains(&Kind::Card);
    let want_acct = kinds.contains(&Kind::Account);
    let want_lic = kinds.contains(&Kind::DriverLicense);
    let want_brn = kinds.contains(&Kind::Brn);
    if !(want_rrn || want_phone || want_card || want_acct || want_lic || want_brn) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let begin = run_back_start(buf, from).min(from);
    let runs = digit_runs(buf, begin);
    if want_rrn || want_card {
        out.extend(find_line_broken(want_rrn, want_card, buf, from, &runs));
    }
    for run in runs {
        let g = &run.groups;
        if g.last().is_none_or(|l| l.e <= from) {
            continue;
        }
        for i in 0..g.len() {
            if g[i].s < from {
                continue;
            }
            let mut digits: Vec<u8> = Vec::new();
            let mut lens: Vec<usize> = Vec::new();
            for (j, grp) in g.iter().enumerate().skip(i) {
                digits.extend_from_slice(&grp.digits);
                lens.push(grp.digits.len());
                if digits.len() > 19 {
                    break;
                }
                let whole_run = i == 0 && j + 1 == g.len();
                let (s, e) = (g[i].s, grp.e);
                let text = &buf[s..e];
                let n = digits.len();
                let mk = |kind: Kind,
                          rule: &'static str,
                          score: f32,
                          method: Method,
                          masked: String,
                          prio: u8| Cand {
                    kind,
                    rule,
                    start: s,
                    end: e,
                    reach: run.reach.max(e),
                    score,
                    method,
                    canon: ascii_digits(&digits),
                    masked,
                    prio,
                    low: false,
                };
                if want_rrn
                    && n == 13
                    && (whole_run || lens == [6, 7])
                    && (1..=8).contains(&digits[6])
                {
                    let (yy, mm, dd) = (
                        u32::from(digits[0]) * 10 + u32::from(digits[1]),
                        u32::from(digits[2]) * 10 + u32::from(digits[3]),
                        u32::from(digits[4]) * 10 + u32::from(digits[5]),
                    );
                    let foreign = digits[6] >= 5;
                    let date = v::valid_birth_date(digits[6], yy, mm, dd);
                    let ok = date
                        && if foreign {
                            v::frn_checksum(&digits)
                        } else {
                            v::rrn_checksum(&digits)
                        };
                    let rule = if foreign { RULE_FRN } else { RULE_RRN };
                    if ok {
                        out.push(mk(
                            Kind::Rrn,
                            rule,
                            1.0,
                            Method::Deterministic,
                            mask_any(text, 7, 0),
                            90,
                        ));
                    } else if date
                        && (lens == [6, 7] || lens == [13])
                        && kw_before(buf, s, RRN_KEYWORDS, 30)
                    {
                        // no check digit (issued since October 2020):
                        // low confidence, masked even under `block`
                        let mut c = mk(
                            Kind::Rrn,
                            rule,
                            0.5,
                            Method::Probabilistic,
                            mask_any(text, 7, 0),
                            90,
                        );
                        c.low = true;
                        out.push(c);
                    }
                }
                // `124 81 00998`: the 3-2-5 layout with one separator
                // written twice, as a whole run, and the check digit
                if want_brn
                    && n == 10
                    && whole_run
                    && lens == [3, 2, 5]
                    && buf[g[i].e..g[i + 1].s] == buf[g[i + 1].e..g[i + 2].s]
                    && v::brn_checksum(&digits)
                {
                    out.push(mk(
                        Kind::Brn,
                        RULE_BRN,
                        0.9,
                        Method::Deterministic,
                        mask_any(text, 3, 0),
                        65,
                    ));
                }
                if want_lic && n == 12 {
                    let region = u32::from(digits[0]) * 10 + u32::from(digits[1]);
                    let region_ok = matches!(region, 11..=26 | 28);
                    // hyphenated licence numbers are found without a label
                    // (strict pattern); other written forms need one
                    let laid_out = lens == [2, 2, 6, 2];
                    if region_ok
                        && (laid_out || lens == [12])
                        && kw_before(buf, s, LICENSE_KEYWORDS, 30)
                    {
                        out.push(mk(
                            Kind::DriverLicense,
                            RULE_DRIVER_LICENSE,
                            if laid_out { 0.85 } else { 0.7 },
                            if laid_out {
                                Method::Deterministic
                            } else {
                                Method::Probabilistic
                            },
                            mask_any(text, 2, 0),
                            62,
                        ));
                    }
                }
                if want_card
                    && (13..=19).contains(&n)
                    && card_layout_ok(&lens, whole_run)
                    && v::luhn(&digits)
                    && v::card_iin_ok(&digits)
                {
                    out.push(mk(
                        Kind::Card,
                        RULE_CARD,
                        1.0,
                        Method::Deterministic,
                        mask_any(text, 0, 4),
                        70,
                    ));
                }
                if want_phone
                    && (9..=11).contains(&n)
                    && digits[0] == 0
                    && (whole_run || lens.len() >= 2)
                    && phone_layout_ok(&lens, &digits)
                    && phone_digits_ok(&digits)
                {
                    let mobile = digits[1] == 1;
                    out.push(mk(
                        Kind::Phone,
                        if mobile {
                            RULE_PHONE_MOBILE
                        } else {
                            RULE_PHONE_LANDLINE
                        },
                        if mobile { 0.9 } else { 0.7 },
                        Method::Deterministic,
                        mask_any(text, 0, 4),
                        80,
                    ));
                }
                if want_acct && (10..=14).contains(&n) && kw_before(buf, s, ACCOUNT_KEYWORDS, 30) {
                    let all_single = lens.iter().all(|&l| l == 1) && lens.len() >= 10;
                    let layout = lens.len() >= 3 && ACCOUNT_FORMATS.contains(&lens.as_slice());
                    let wide_single = lens.len() == 1 && !text.is_ascii();
                    if layout || (whole_run && all_single) || wide_single {
                        out.push(mk(
                            Kind::Account,
                            RULE_ACCOUNT,
                            if layout { 0.85 } else { 0.7 },
                            Method::Probabilistic,
                            mask_any(text, 0, 3),
                            60,
                        ));
                    }
                }
            }
        }
    }
    out
}

/// Finds all candidates of the enabled kinds starting at or after `from`.
/// Names in table columns are read from the start of `buf` (see
/// [`crate::tables`]).
pub fn find_all(kinds: &HashSet<Kind>, buf: &str, from: usize) -> Vec<Cand> {
    let (mut out, _) = find_all_at(kinds, buf, from, true, 0);
    add_names(&mut out, table_names(kinds, buf), from);
    out
}

/// Names in the table columns of a whole text.
fn table_names(kinds: &HashSet<Kind>, text: &str) -> Vec<Cand> {
    let mut names = Vec::new();
    if kinds.contains(&Kind::Name) {
        crate::tables::Tables::default().feed(text, 0, Some(&mut names));
    }
    names
}

/// Adds table-column names at or after `from` that no other name covers.
fn add_names(out: &mut Vec<Cand>, names: Vec<Cand>, from: usize) {
    if names.is_empty() {
        return;
    }
    let known = out.iter().filter(|o| o.kind == Kind::Name);
    let mut taken = Taken::new(known.map(|o| (o.start, o.end)));
    for c in names {
        if c.start >= from && taken.claim(c.start, c.end) {
            out.push(c);
        }
    }
}

/// Every candidate but the names in table columns, in text `depth` encoded
/// layers deep (see [`crate::decoded`]), and which of them
/// [`find_decoded`] found.
fn find_all_at(
    kinds: &HashSet<Kind>,
    buf: &str,
    from: usize,
    final_: bool,
    depth: u8,
) -> (Vec<Cand>, std::ops::Range<usize>) {
    // every kind holds a digit, an `@` or a char outside ASCII: a decoded
    // text without one is only searched for a further encoded layer
    let may_hold = |b: u8| b.is_ascii_digit() || b == b'@' || b >= 0x80;
    if depth > 0 && !buf.as_bytes()[from..].iter().any(|&b| may_hold(b)) {
        let mut out = Vec::new();
        find_decoded(kinds, buf, from, final_, depth, &mut out);
        let n = out.len();
        return (out, 0..n);
    }
    let mut out = find_strict(kinds, buf, from);
    let tolerant = find_tolerant(kinds, buf, from);
    if !tolerant.is_empty() {
        let key = |c: &Cand| (c.kind, c.start, c.end);
        let mut seen: HashSet<_> = out.iter().map(key).collect();
        out.extend(tolerant.into_iter().filter(|c| seen.insert(key(c))));
    }
    let plain = out.len();
    find_decoded(kinds, buf, from, final_, depth, &mut out);
    let decoded = plain..out.len();
    find_korean_numerals(kinds, buf, from, &mut out);
    (out, decoded)
}

/// Value of a Korean digit syllable (`공` / `영` 0, `일` 1, ... `구` 9).
fn korean_digit(c: char) -> Option<u8> {
    Some(match c {
        '공' | '영' => 0,
        '일' => 1,
        '이' => 2,
        '삼' => 3,
        '사' => 4,
        '오' => 5,
        '육' | '륙' => 6,
        '칠' => 7,
        '팔' => 8,
        '구' => 9,
        _ => return None,
    })
}

/// Fewest Korean digit syllables in a run read as a number.
const MIN_KOREAN_DIGITS: usize = 4;
/// Fewest digits in such a run (a landline number without area code has
/// 9 with it).
const MIN_RUN_DIGITS: usize = 9;

/// Phone, registration and card numbers written with Korean digit
/// syllables (`공일공 일이삼사 오육칠팔`). Those syllables are among the
/// commonest in Korean, so a run is read only when it is made of digits
/// (Korean or ASCII) and separators alone, has at least
/// [`MIN_KOREAN_DIGITS`] Korean ones and [`MIN_RUN_DIGITS`] digits, and
/// is not glued to other Hangul before it (`통일`); a word glued after it
/// (a particle) needs three digit syllables in the last group. The run is
/// read with the ASCII finders, and a number counts only when its kind's
/// own check passes: check digits for registration and card numbers, the
/// layout and prefixes for phone numbers, with at least
/// [`MIN_KOREAN_DIGITS`] Korean digits inside the number.
fn find_korean_numerals(kinds: &HashSet<Kind>, buf: &str, from: usize, out: &mut Vec<Cand>) {
    let kinds_of = [Kind::Rrn, Kind::Phone, Kind::Card];
    if !kinds_of.iter().any(|k| kinds.contains(k)) {
        return;
    }
    let regions = numeral_regions(buf, from);
    if regions.is_empty() {
        return;
    }
    let want: HashSet<Kind> = kinds_of.into_iter().filter(|k| kinds.contains(k)).collect();
    let mut taken = Taken::new(out.iter().map(|o| (o.start, o.end)));
    for (rs, re) in regions {
        numerals_in(&want, buf, rs, re, &mut taken, out);
    }
}

/// Bit per Hangul syllable (U+AC00..=U+D7A3) that is a Korean digit.
static KOREAN_DIGIT_BITS: [u64; 175] = {
    let mut t = [0u64; 175];
    let digits = [
        '공', '영', '일', '이', '삼', '사', '오', '육', '륙', '칠', '팔', '구',
    ];
    let mut k = 0;
    while k < digits.len() {
        let i = digits[k] as usize - 0xAC00;
        t[i / 64] |= 1 << (i % 64);
        k += 1;
    }
    t
};

/// Bytes before and after a cluster of Korean digits that the run
/// analysis reads (a run holds at most 19 digits and their separators).
const NUMERAL_MARGIN: usize = 96;

/// Parts of `buf[from..]` around [`MIN_KOREAN_DIGITS`] Korean digit
/// syllables close together (one byte loop; the run analysis is far
/// costlier per char and runs only there).
fn numeral_regions(buf: &str, from: usize) -> Vec<(usize, usize)> {
    let b = buf.as_bytes();
    let mut pos: Vec<usize> = Vec::new();
    let mut i = from;
    while i + 2 < b.len() {
        let b0 = b[i];
        if b0.wrapping_sub(0xEA) < 4 {
            let cp = (usize::from(b0 & 0x0F) << 12)
                | (usize::from(b[i + 1] & 0x3F) << 6)
                | usize::from(b[i + 2] & 0x3F);
            if let Some(k) = cp.checked_sub(0xAC00).filter(|&k| k < 11172) {
                if KOREAN_DIGIT_BITS[k / 64] >> (k % 64) & 1 != 0 {
                    pos.push(i);
                }
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut regions: Vec<(usize, usize)> = Vec::new();
    // four digit syllables with at most three separators between each
    let span = MIN_KOREAN_DIGITS * 3 + (MIN_KOREAN_DIGITS - 1) * 3;
    for w in pos.windows(MIN_KOREAN_DIGITS) {
        if w[MIN_KOREAN_DIGITS - 1] - w[0] > span {
            continue;
        }
        let mut rs = w[0].saturating_sub(NUMERAL_MARGIN).max(from);
        while !buf.is_char_boundary(rs) {
            rs += 1;
        }
        let mut re = (w[MIN_KOREAN_DIGITS - 1] + 3 + NUMERAL_MARGIN).min(buf.len());
        while !buf.is_char_boundary(re) {
            re -= 1;
        }
        match regions.last_mut() {
            Some(last) if rs <= last.1 => last.1 = last.1.max(re),
            _ => regions.push((rs, re)),
        }
    }
    regions
}

/// The run analysis of [`find_korean_numerals`] over `buf[from..to]`.
fn numerals_in(
    want: &HashSet<Kind>,
    buf: &str,
    from: usize,
    to: usize,
    taken: &mut Taken,
    out: &mut Vec<Cand>,
) {
    // runs: (start, end, korean digits, all digits)
    let mut runs: Vec<(usize, usize, usize, usize)> = Vec::new();
    let mut cur: Option<(usize, usize, usize, usize)> = None;
    let mut seps = 0usize;
    // Korean digits of the current group, and whether the group is glued
    // to Hangul before it
    let mut group = 0usize;
    let mut prev: Option<char> = buf[..from].chars().next_back();
    let close = |cur: &mut Option<(usize, usize, usize, usize)>, runs: &mut Vec<_>| {
        if let Some(r) = cur.take() {
            if r.2 >= MIN_KOREAN_DIGITS && r.3 >= MIN_RUN_DIGITS {
                runs.push(r);
            }
        }
    };
    for (i, c) in buf[from..to].char_indices() {
        let at = from + i;
        let end = at + c.len_utf8();
        let kd = korean_digit(c);
        if kd.is_some() || c.is_ascii_digit() {
            let glued_before = group == 0
                && seps == 0
                && cur.is_none()
                && prev.is_some_and(|p| is_hangul_syllable(p) && korean_digit(p).is_none());
            if glued_before {
                prev = Some(c);
                continue;
            }
            if seps > MAX_SEP {
                close(&mut cur, &mut runs);
            }
            let r = cur.get_or_insert((at, end, 0, 0));
            r.1 = end;
            r.2 += usize::from(kd.is_some());
            r.3 += 1;
            group += usize::from(kd.is_some());
            seps = 0;
        } else if is_sep(c) && cur.is_some() {
            seps += 1;
            group = 0;
        } else {
            if is_hangul_syllable(c) && group > 0 && group < 3 {
                // `...사이` / `오이`: a glued word, not a particle after a
                // number; drop the run
                cur = None;
            }
            close(&mut cur, &mut runs);
            seps = 0;
            group = 0;
            // a non-digit glued word: the next digits are part of it
            if is_hangul_syllable(c) {
                prev = Some(c);
                // skip the rest of this word
                continue;
            }
        }
        prev = Some(c);
    }
    close(&mut cur, &mut runs);
    for (s, e, _, _) in runs {
        // the run with ASCII digits, and the source of every byte
        let mut text = String::new();
        let mut map: Vec<(usize, usize, bool)> = Vec::new();
        for (i, c) in buf[s..e].char_indices() {
            let (a, b) = (s + i, s + i + c.len_utf8());
            match korean_digit(c) {
                Some(d) => {
                    text.push(char::from(b'0' + d));
                    map.push((a, b, true));
                }
                None => {
                    let before = text.len();
                    text.push(c);
                    for _ in before..text.len() {
                        map.push((a, b, false));
                    }
                }
            }
        }
        let mut found = find_strict(want, &text, 0);
        found.extend(find_tolerant(want, &text, 0));
        for c in found {
            let korean = map[c.start..c.end].iter().filter(|m| m.2).count();
            let checked = match c.kind {
                Kind::Rrn | Kind::Card => c.high_confidence(),
                Kind::Phone => true,
                _ => false,
            };
            if !checked || korean < MIN_KOREAN_DIGITS {
                continue;
            }
            let (cs, ce) = (map[c.start].0, map[c.end - 1].1);
            if !taken.claim(cs, ce) {
                continue;
            }
            out.push(Cand {
                start: cs,
                end: ce,
                reach: ce.max(e),
                ..c
            });
        }
    }
}

#[inline]
fn is_hangul_syllable(c: char) -> bool {
    matches!(c, '\u{AC00}'..='\u{D7A3}')
}

/// Whether the digits of a value stand in groups: at most one digit on its
/// own (`+82 (0)10-...`). A number without a check digit written digit by
/// digit is not read in decoded text: the path data of an encoded SVG image
/// is made of such digits (one icon in forty of an icon set held a
/// "phone number").
fn grouped(value: &str) -> bool {
    let digit = |c: char| digit_val(c).is_some();
    value
        .split(|c| !digit(c))
        .filter(|g| g.chars().count() == 1)
        .count()
        <= 1
}

/// Personal data in other written forms ([`crate::decoded`]: base64,
/// base32, hex, Ascii85, percent-escapes). The decoded text is read with
/// every kind, like the plain text, together with the plain text before
/// its run (a label there counts); a candidate covers the encoded run (the
/// chars of the value in a long run or with percent-escapes), with the
/// mask of the plain value.
///
/// What a run must be:
///
/// * a registration or card number whose check digits pass counts in every
///   run that decodes to text;
/// * the kinds without a check digit (phone, e-mail, account, passport,
///   licence, address, name) count when the run decodes to text as a
///   whole: ids, digests and images practically never do, so the collision
///   rate is the one of the plain kind on real text
///   (`tests/it/encoded_more.rs`, `corpus_dump.rs` measure it); a phone or
///   account number not when its digits stand alone ([`grouped`]);
/// * a registration number whose check digit fails needs a label
///   ([`RRN_KEYWORDS`]), which the plain form needs only without a hyphen.
fn find_decoded(
    kinds: &HashSet<Kind>,
    buf: &str,
    from: usize,
    final_: bool,
    depth: u8,
    out: &mut Vec<Cand>,
) {
    if depth >= crate::decoded::MAX_DEPTH {
        return;
    }
    let found = crate::decoded::find(
        buf,
        from,
        final_,
        crate::decoded::Forms {
            encoded: true,
            spaced: false,
            reversed: false,
            depth,
        },
        &crate::decoded::Marks::default(),
    );
    if found.list.is_empty() {
        return;
    }
    let plain = Taken::new(out.iter().map(|o| (o.start, o.end)));
    for d in found.list {
        let (text, at) = d.with_context(buf);
        let (mut inner, nested) = find_all_at(kinds, &text, at, true, depth + 1);
        let checked = inner.len();
        // tables are read from the start of the decoded text
        let names = table_names(kinds, &d.text).into_iter().map(|c| Cand {
            start: c.start + at,
            end: c.end + at,
            reach: c.reach + at,
            ..c
        });
        add_names(&mut inner, names.collect(), at);
        for (i, c) in inner.into_iter().enumerate() {
            let labelled = || {
                !(c.low && c.kind == Kind::Rrn)
                    || nested.contains(&i)
                    || i >= checked
                    || kw_before(&text, c.start, RRN_KEYWORDS, 30)
            };
            let laid_out = || {
                !matches!(c.kind, Kind::Phone | Kind::Account)
                    || nested.contains(&i)
                    || grouped(&text[c.start..c.end])
            };
            if !(c.high_confidence() || d.whole && labelled() && laid_out()) {
                continue;
            }
            let (s, e) = d.source(c.start - at, c.end - at);
            if s < from || plain.overlaps(s, e) {
                continue;
            }
            out.push(Cand {
                start: s,
                end: e,
                reach: d.reach(e, c.reach - at, buf.len()),
                ..c
            });
        }
    }
}

fn find_strict(kinds: &HashSet<Kind>, buf: &str, from: usize) -> Vec<Cand> {
    let r = res();
    let mut out = Vec::new();

    if kinds.contains(&Kind::Rrn) {
        drive(
            &r.rrn,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                    return None;
                }
                let d = v::digits(m.as_str());
                let (yy, mm, dd) = (
                    u32::from(d[0]) * 10 + u32::from(d[1]),
                    u32::from(d[2]) * 10 + u32::from(d[3]),
                    u32::from(d[4]) * 10 + u32::from(d[5]),
                );
                if !v::valid_birth_date(d[6], yy, mm, dd) {
                    return None;
                }
                let foreign = d[6] >= 5;
                let ok = if foreign {
                    v::frn_checksum(&d)
                } else {
                    v::rrn_checksum(&d)
                };
                let sep = m.as_str().len() > 13;
                if !ok && !sep {
                    return None;
                }
                Some(Cand {
                    kind: Kind::Rrn,
                    rule: if foreign { RULE_FRN } else { RULE_RRN },
                    start: s,
                    end: e,
                    reach: e,
                    score: if ok { 1.0 } else { 0.5 },
                    method: if ok {
                        Method::Deterministic
                    } else {
                        Method::Probabilistic
                    },
                    canon: digit_str(m.as_str()),
                    masked: mask_digits(m.as_str(), 7, 0),
                    prio: 90,
                    low: !ok,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Phone) {
        for (re, rule, score) in [
            (&r.mobile, RULE_PHONE_MOBILE, 0.9),
            (&r.landline, RULE_PHONE_LANDLINE, 0.7),
        ] {
            drive(
                re,
                buf,
                from,
                |c| {
                    let m = c.get(0)?;
                    let (s, e) = (m.start(), m.end());
                    if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                        return None;
                    }
                    if char_before(buf, s) == Some('+') && !m.as_str().starts_with('+') {
                        return None;
                    }
                    Some(Cand {
                        kind: Kind::Phone,
                        rule,
                        start: s,
                        end: e,
                        reach: e,
                        score,
                        method: Method::Deterministic,
                        canon: canon_phone(&digit_str(m.as_str())),
                        masked: mask_digits(m.as_str(), 0, 4),
                        prio: 80,
                        low: false,
                    })
                },
                &mut out,
            );
        }
        drive(
            &r.paren_phone,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                    return None;
                }
                let canon = canon_phone(&digit_str(m.as_str()));
                let mobile = canon.starts_with("01");
                Some(Cand {
                    kind: Kind::Phone,
                    rule: if mobile {
                        RULE_PHONE_MOBILE
                    } else {
                        RULE_PHONE_LANDLINE
                    },
                    start: s,
                    end: e,
                    reach: e,
                    score: if mobile { 0.9 } else { 0.7 },
                    method: Method::Deterministic,
                    canon,
                    masked: mask_digits(m.as_str(), 0, 4),
                    prio: 80,
                    low: false,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Card) {
        drive(
            &r.card,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) {
                    return None;
                }
                let text = m.as_str();
                // end offset (relative) after the n-th digit
                let ends: Vec<usize> = text
                    .char_indices()
                    .filter(|(_, ch)| ch.is_ascii_digit())
                    .map(|(i, _)| i + 1)
                    .collect();
                for n in [16usize, 15, 14, 13, 19, 18, 17] {
                    if n > ends.len() {
                        continue;
                    }
                    let end_abs = s + ends[n - 1];
                    if !not_digit_after(buf, end_abs) {
                        continue;
                    }
                    let slice = &text[..ends[n - 1]];
                    let d = v::digits(slice);
                    if v::luhn(&d) && v::card_iin_ok(&d) {
                        return Some(Cand {
                            kind: Kind::Card,
                            rule: RULE_CARD,
                            start: s,
                            end: end_abs,
                            reach: e,
                            score: 1.0,
                            method: Method::Deterministic,
                            canon: digit_str(slice),
                            masked: mask_digits(slice, 0, 4),
                            prio: 70,
                            low: false,
                        });
                    }
                }
                None
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Account) {
        drive(
            &r.account_fmt,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                    return None;
                }
                if char_before(buf, s) == Some('-') || char_at(buf, e) == Some('-') {
                    return None;
                }
                if !kw_before(buf, s, ACCOUNT_KEYWORDS, 30) {
                    return None;
                }
                let groups: Vec<usize> = m.as_str().split('-').map(str::len).collect();
                let total: usize = groups.iter().sum();
                if !(10..=14).contains(&total) {
                    return None;
                }
                let known = ACCOUNT_FORMATS.contains(&groups.as_slice());
                Some(Cand {
                    kind: Kind::Account,
                    rule: RULE_ACCOUNT,
                    start: s,
                    end: e,
                    reach: e,
                    score: if known { 0.85 } else { 0.7 },
                    method: Method::Probabilistic,
                    canon: digit_str(m.as_str()),
                    masked: mask_digits(m.as_str(), 0, 3),
                    prio: 60,
                    low: false,
                })
            },
            &mut out,
        );
        drive(
            &r.account_plain,
            buf,
            lb_start(buf, from, 24),
            |c| {
                let g = c.get(1)?;
                let (s, e) = (g.start(), g.end());
                if s < from || !not_digit_after(buf, e) {
                    return None;
                }
                Some(Cand {
                    kind: Kind::Account,
                    rule: RULE_ACCOUNT,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.7,
                    method: Method::Probabilistic,
                    canon: g.as_str().to_string(),
                    masked: mask_digits(g.as_str(), 0, 3),
                    prio: 60,
                    low: false,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Brn) {
        drive(
            &r.brn_dash,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                    return None;
                }
                if char_before(buf, s) == Some('-') || char_at(buf, e) == Some('-') {
                    return None;
                }
                if !v::brn_checksum(&v::digits(m.as_str())) {
                    return None;
                }
                Some(Cand {
                    kind: Kind::Brn,
                    rule: RULE_BRN,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.9,
                    method: Method::Deterministic,
                    canon: digit_str(m.as_str()),
                    masked: mask_digits(m.as_str(), 3, 0),
                    prio: 65,
                    low: false,
                })
            },
            &mut out,
        );
        drive(
            &r.brn_plain,
            buf,
            lb_start(buf, from, 24),
            |c| {
                let g = c.get(1)?;
                let (s, e) = (g.start(), g.end());
                if s < from || !not_digit_after(buf, e) || !v::brn_checksum(&v::digits(g.as_str()))
                {
                    return None;
                }
                Some(Cand {
                    kind: Kind::Brn,
                    rule: RULE_BRN,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.9,
                    method: Method::Deterministic,
                    canon: g.as_str().to_string(),
                    masked: mask_digits(g.as_str(), 3, 0),
                    prio: 65,
                    low: false,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Passport) {
        drive(
            &r.passport,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if char_before(buf, s).is_some_and(|c| c.is_ascii_alphanumeric())
                    || char_at(buf, e).is_some_and(|c| c.is_ascii_alphanumeric())
                {
                    return None;
                }
                // a file name (`m12345678.jpg`) is not a passport number
                let ext = buf[e..].strip_prefix('.').and_then(|r| r.chars().next());
                if ext.is_some_and(|c| c.is_ascii_alphabetic()) {
                    return None;
                }
                if !kw_before(buf, s, PASSPORT_KEYWORDS, 30) {
                    return None;
                }
                let t = m.as_str();
                Some(Cand {
                    kind: Kind::Passport,
                    rule: RULE_PASSPORT,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.7,
                    method: Method::Probabilistic,
                    canon: t.to_ascii_uppercase(),
                    masked: format!("{}{}", &t[..1], "*".repeat(t.len() - 1)),
                    prio: 55,
                    low: false,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::DriverLicense) {
        drive(
            &r.license,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                    return None;
                }
                if char_before(buf, s) == Some('-') || char_at(buf, e) == Some('-') {
                    return None;
                }
                Some(Cand {
                    kind: Kind::DriverLicense,
                    rule: RULE_DRIVER_LICENSE,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.85,
                    method: Method::Deterministic,
                    canon: digit_str(m.as_str()),
                    masked: mask_digits(m.as_str(), 2, 0),
                    prio: 62,
                    low: false,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Email) {
        drive(
            &r.email,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                let local_char = |ch: char| ch.is_ascii_alphanumeric() || "._%+-".contains(ch);
                if char_before(buf, s).is_some_and(local_char)
                    || char_at(buf, e).is_some_and(|ch| ch.is_ascii_alphanumeric())
                {
                    return None;
                }
                // fullwidth `＠` reads as `@` (canonical form, mask)
                let t = m.as_str().replace('＠', "@");
                let (local, domain) = t.split_once('@')?;
                let first: String = local.chars().take(1).collect();
                Some(Cand {
                    kind: Kind::Email,
                    rule: RULE_EMAIL,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.9,
                    method: Method::Deterministic,
                    canon: t.to_lowercase(),
                    masked: format!("{first}***@{domain}"),
                    prio: 50,
                    low: false,
                })
            },
            &mut out,
        );
    }
    if kinds.contains(&Kind::Address) {
        crate::address::find(buf, from, &mut out);
    }
    if kinds.contains(&Kind::Name) {
        crate::names::find(buf, from, &mut out);
    }
    out
}

/// One encoded run can hold several values, all reported on the same range:
/// the one with the strongest action stands for the run (then the highest
/// priority), so a kind that is only reported never hides one that is
/// masked or blocked.
fn strongest_per_run(mut hits: Vec<Hit>) -> Vec<Hit> {
    let strength = |h: &Hit| match h.act {
        Act::Block => 2,
        Act::Replace(_) => 1,
        Act::Alert => 0,
    };
    hits.sort_by_key(|h| (h.start, h.end, std::cmp::Reverse((strength(h), h.prio))));
    hits.dedup_by(|b, a| a.start == b.start && a.end == b.end);
    hits
}

/// How much of a redacted PII value is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PiiMask {
    /// Keep the non-identifying part (RRN birth date + gender digit, last
    /// four card / phone digits, first letter of an e-mail, the district of
    /// an address, the first and last syllable of a name ...). Default.
    #[default]
    Partial,
    /// Mask every digit (and the whole e-mail local part, address or name).
    Full,
}

/// Applies [`PiiMask::Full`] to a partially masked value.
pub(crate) fn mask_fully(kind: Kind, masked: &str) -> String {
    if matches!(kind, Kind::Address | Kind::Name) {
        return "***".into();
    }
    if kind == Kind::Email {
        return match masked.split_once('@') {
            Some((_, domain)) => format!("***@{domain}"),
            None => "***".into(),
        };
    }
    masked
        .chars()
        .map(|c| if c.is_ascii_digit() { '*' } else { c })
        .collect()
}

/// Request-scoped PII scanner.
pub struct PiiScanner {
    mask: PiiMask,
    actions: Arc<HashMap<Kind, DlpAction>>,
    kinds: Arc<HashSet<Kind>>,
    /// (kind, canonical value) pairs present in the user's request.
    allowed: HashSet<(Kind, String)>,
    bulk_threshold: usize,
    count: usize,
    /// Table state of the released text (only with `name`).
    tables: Option<crate::tables::Tables>,
}

impl PiiScanner {
    fn new(
        actions: Arc<HashMap<Kind, DlpAction>>,
        kinds: Arc<HashSet<Kind>>,
        prompt: Option<&str>,
        bulk_threshold: usize,
        mask: PiiMask,
    ) -> Self {
        let tables = kinds
            .contains(&Kind::Name)
            .then(crate::tables::Tables::default);
        let mut allowed = HashSet::new();
        if let Some(p) = prompt {
            for c in find_all(&kinds, p, 0) {
                allowed.insert((c.kind, c.canon));
            }
        }
        Self {
            mask,
            actions,
            kinds,
            allowed,
            bulk_threshold,
            count: 0,
            tables,
        }
    }
}

impl Scanner for PiiScanner {
    fn holdback(&self) -> usize {
        // longest tolerant candidate: 19 digits with up to 3 separators each;
        // it also covers an address (at most `address::MAX_CHARS` = 80) or a
        // labelled name together with the text behind it that decides it
        96
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let mut hits = Vec::new();
        // hits in encoded runs
        let mut in_run: Vec<Hit> = Vec::new();
        let (mut cands, decoded) = find_all_at(&self.kinds, buf, from, final_, 0);
        // names in table columns: the state of the released text, then
        // the held text
        let mut table_open = None;
        if let Some(t) = &self.tables {
            let mut t = t.clone();
            let mut names = Vec::new();
            t.feed(&buf[from..], from, Some(&mut names));
            add_names(&mut cands, names, from);
            table_open = t.open_cell();
        }
        for (i, mut c) in cands.into_iter().enumerate() {
            if self.allowed.contains(&(c.kind, c.canon.clone())) {
                continue;
            }
            // published test card numbers and reserved example domains
            let example = match c.kind {
                Kind::Card => crate::examples::test_card(&c.canon),
                Kind::Email => crate::examples::example_email(&c.canon),
                _ => false,
            };
            if example {
                continue;
            }
            if self.mask == PiiMask::Full {
                c.masked = mask_fully(c.kind, &c.masked);
            }
            let action = self.actions[&c.kind];
            let act = match action {
                DlpAction::Redact => Act::Replace(c.masked.clone()),
                DlpAction::Block if c.low => Act::Replace(c.masked.clone()),
                DlpAction::Block => Act::Block,
                DlpAction::Alert => Act::Alert,
            };
            let f = Finding::new(
                DETECTOR,
                c.rule,
                Category::Pii(c.kind.key().into()),
                c.method,
                c.score,
            )
            .with_evidence(&c.masked);
            let h = Hit::new(c.start, c.end, c.prio, act, f)
                .with_reach(c.reach)
                .with_sensitive(c.high_confidence());
            if decoded.contains(&i) {
                in_run.push(h);
            } else {
                hits.push(h);
            }
        }
        hits.extend(strongest_per_run(in_run));
        let open_from = if final_ {
            None
        } else {
            let a = trailing_run_start(buf, 320, |c| !c.is_whitespace());
            let b = digit_tail_start(buf);
            // a value may be written encoded (see [`find_decoded`])
            let c = crate::decoded::hold_from(buf);
            [a, b, c, table_open].into_iter().flatten().min()
        };
        Scan { hits, open_from }
    }

    fn released(&mut self, text: &str) {
        if let Some(t) = &mut self.tables {
            t.feed(text, 0, None);
        }
    }

    fn on_final(&mut self, hit: &mut Hit) -> Option<Vec<Finding>> {
        self.count += 1;
        if self.bulk_threshold == 0 || self.count < self.bulk_threshold {
            return Some(Vec::new());
        }
        hit.finding.score = hit.finding.score.max(0.95);
        if self.count == self.bulk_threshold {
            let f = Finding::new(
                DETECTOR,
                RULE_BULK,
                Category::Pii("bulk".into()),
                Method::Probabilistic,
                0.95,
            )
            .with_evidence(format!(
                "{} PII values not present in the request",
                self.count
            ));
            return Some(vec![f]);
        }
        Some(Vec::new())
    }
}

/// Builds the PII inspector factory. Returns `None` when no kind is enabled.
#[allow(clippy::type_complexity)]
pub fn factory(
    actions: HashMap<Kind, DlpAction>,
    holdback: usize,
    bulk_threshold: usize,
) -> Option<ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync>> {
    factory_with(actions, holdback, bulk_threshold, PiiMask::Partial)
}

/// Like [`factory`], with the masking style for redacted values.
#[allow(clippy::type_complexity)]
pub fn factory_with(
    actions: HashMap<Kind, DlpAction>,
    holdback: usize,
    bulk_threshold: usize,
    mask: PiiMask,
) -> Option<ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync>> {
    if actions.is_empty() {
        return None;
    }
    let kinds: Arc<HashSet<Kind>> = Arc::new(actions.keys().copied().collect());
    let actions = Arc::new(actions);
    Some(ScanFactory::new("dlp.pii", holdback, move |ctx| {
        Some(Box::new(PiiScanner::new(
            actions.clone(),
            kinds.clone(),
            ctx.prompt_text.as_deref(),
            bulk_threshold,
            mask,
        )))
    }))
}
