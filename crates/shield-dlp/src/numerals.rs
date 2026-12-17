//! Phone, registration and card numbers written with Korean numerals:
//! digit syllables (`공일공 일이삼사 오육칠팔`), native numerals (`하나 둘
//! 셋 넷`), place values (`천이백삼십사` for 1234), also mixed with ASCII
//! digits.
//!
//! The syllables are among the commonest in Korean text (`이`, `일`, `사`,
//! `한`, `세` are particles, parts of words and counters), so:
//!
//! * a run holds numerals, digits and separators alone, and
//!   [`MIN_RUN_DIGITS`] digits (a landline number without area code has 9
//!   with it);
//! * it is read with the ASCII finders, and a number counts only when its
//!   kind's own check passes: check digits for registration and card
//!   numbers, the layout and prefixes for phone numbers;
//! * one or two numerals at the edge of a number that is ASCII otherwise
//!   are more likely a word than digits (`... 이 번호`, `...567이`), see
//!   [`prose_at_edge`];
//! * a word glued after the number needs three numerals in its last group,
//!   so that `...칠 사이` is not read as a digit;
//! * a run glued to the Hangul before it needs [`MIN_GLUED`] numerals;
//! * place values are read in phone numbers only: the group of zeros in
//!   front sets those apart from amounts, while three in a hundred lists
//!   of four amounts pass as a card number (`tests/it/numerals_more.rs`
//!   measures both).
//!
//! The groups of a number may also be joined by a word that is said for the
//! hyphen (`공일공 다시 일이삼사 다시 오육칠팔`, `010에 1234에 5678`), in
//! numerals and in ASCII digits; see [`Join`] for the words and
//! [`joined_number`] for what each kind needs. The mask has a `-` for the
//! word.

use std::collections::HashSet;

use crate::pii::{
    account_layout, digit_val, find_strict, find_tolerant, is_sep, rrn_label_before, Cand, Kind,
    MAX_SEP,
};
use crate::util::{look_back, Taken};

/// Fewest digits in a run.
const MIN_RUN_DIGITS: usize = 9;
/// Fewest numerals in a number glued to the Hangul before it.
const MIN_GLUED: usize = 4;
/// Runs up to this many digits are also read without the syllables at
/// their ends that may belong to a word.
const MAX_TRIMMED_RUN: usize = 40;
/// Chars before the first numeral that are searched for digits.
const LOOK_BEHIND: usize = 64;
/// Most chars of a number joined by words: the scanner holds 96 back, so
/// such a number is whole in one window of a stream.
const MAX_JOINED_CHARS: usize = 90;
/// Chars before a joined run that are searched for a label.
const LABEL_CHARS: usize = 30;

/// What stands between two groups of a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Join {
    /// A name of the sign, or `다시`, which is how it is read aloud.
    Hyphen,
    /// The particles that join the groups of a spoken phone number, also
    /// after `국`, the exchange (`02에 345국에 6789`).
    Particle,
    Comma,
}

/// The words, longest first where one starts another.
const JOINS: [(&str, Join); 12] = [
    ("다시", Join::Hyphen),
    ("대시", Join::Hyphen),
    ("대쉬", Join::Hyphen),
    ("하이픈", Join::Hyphen),
    ("작대기", Join::Hyphen),
    ("dash", Join::Hyphen),
    ("hyphen", Join::Hyphen),
    ("에", Join::Particle),
    ("의", Join::Particle),
    ("국에", Join::Particle),
    ("국의", Join::Particle),
    (",", Join::Comma),
];

/// What a run is read for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    /// Numerals, with signs and blanks between the groups.
    Numerals,
    /// Groups joined by words.
    Words,
    /// Groups joined by commas.
    Commas,
}

/// The word or comma between two groups at the start of `s`, and its
/// length.
fn join(s: &str, read: Read) -> Option<(Join, usize)> {
    if read == Read::Numerals {
        return None;
    }
    let b = s.as_bytes();
    let wanted = |j| (j == Join::Comma) == (read == Read::Commas);
    JOINS.iter().filter(|w| wanted(w.1)).find_map(|&(w, j)| {
        let same = b.get(..w.len())?.eq_ignore_ascii_case(w.as_bytes());
        same.then_some((j, w.len()))
    })
}

/// Value of a digit syllable.
fn sino(c: char) -> Option<u8> {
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

const NATIVE: [(&str, u8); 13] = [
    ("하나", 1),
    ("다섯", 5),
    ("여섯", 6),
    ("일곱", 7),
    ("여덟", 8),
    ("아홉", 9),
    ("둘", 2),
    ("셋", 3),
    ("넷", 4),
    // the counting forms
    ("한", 1),
    ("두", 2),
    ("세", 3),
    ("네", 4),
];

/// Bit per Hangul syllable (U+AC00..=U+D7A3) that occurs in a numeral.
static NUMERAL_BITS: [u64; 175] = {
    let mut t = [0u64; 175];
    let all = [
        '공', '영', '일', '이', '삼', '사', '오', '육', '륙', '칠', '팔', '구', '하', '나', '다',
        '섯', '여', '곱', '덟', '아', '홉', '둘', '셋', '넷', '한', '두', '세', '네', '천', '백',
        '십',
    ];
    let mut k = 0;
    while k < all.len() {
        let i = all[k] as usize - 0xAC00;
        t[i / 64] |= 1 << (i % 64);
        k += 1;
    }
    t
};

fn is_numeral_syllable(c: char) -> bool {
    (c as usize)
        .checked_sub(0xAC00)
        .is_some_and(|k| k < 11172 && NUMERAL_BITS[k / 64] >> (k % 64) & 1 != 0)
}

#[inline]
fn is_hangul_syllable(c: char) -> bool {
    matches!(c, '\u{AC00}'..='\u{D7A3}')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Written {
    /// An ASCII (or fullwidth) digit.
    Digit,
    /// One numeral: one digit.
    Numeral,
    /// A group with place values: its digits.
    Places,
    Sep,
    /// A word or comma that joins two groups, with the blanks around it.
    Joined(Join),
}

#[derive(Debug, Clone, Copy)]
struct Token {
    start: usize,
    end: usize,
    written: Written,
    /// The digits, `len` of them; the separator as ASCII `-` or blank.
    digits: [u8; 4],
    len: usize,
}

impl Token {
    fn korean(&self) -> bool {
        matches!(self.written, Written::Numeral | Written::Places)
    }

    /// Whether this stands between groups.
    fn gap(&self) -> bool {
        matches!(self.written, Written::Sep | Written::Joined(_))
    }
}

/// `천이백삼십사`: the digits and the byte length of a group with a
/// thousands or hundreds place at the start of `s`. A lone `천` or `백` is
/// a word.
fn places(s: &str) -> Option<([u8; 4], usize, usize)> {
    let mut cs = s.chars().peekable();
    let mut digits = [0u8; 4];
    let mut first = None;
    let (mut len, mut read) = (0, 0);
    for (i, unit) in ['천', '백', '십'].into_iter().enumerate() {
        let mut ahead = cs.clone();
        let factor = ahead.peek().and_then(|&c| sino(c)).filter(|&d| d > 0);
        if factor.is_some() {
            ahead.next();
        }
        if ahead.next() != Some(unit) {
            continue;
        }
        digits[i] = factor.unwrap_or(1);
        read += 1 + usize::from(factor.is_some());
        len = 3 * read;
        first.get_or_insert(i);
        cs = ahead;
    }
    let first = first.filter(|&i| i < 2)?;
    if let Some(d) = cs.peek().and_then(|&c| sino(c)).filter(|&d| d > 0) {
        digits[3] = d;
        read += 1;
        len += 3;
    }
    let mut out = [0u8; 4];
    out[..4 - first].copy_from_slice(&digits[first..]);
    (read > 1).then_some((out, 4 - first, len))
}

/// The token at the start of `s` (which begins at `at`).
fn token(s: &str, at: usize) -> Option<Token> {
    let c = s.chars().next()?;
    let one = |written, digit, len: usize| Token {
        start: at,
        end: at + len,
        written,
        digits: [digit, 0, 0, 0],
        len: 1,
    };
    if let Some(d) = digit_val(c) {
        return Some(one(Written::Digit, b'0' + d, c.len_utf8()));
    }
    if is_sep(c) {
        let b = if c.is_whitespace() { b' ' } else { b'-' };
        return Some(one(Written::Sep, b, c.len_utf8()));
    }
    if !is_numeral_syllable(c) {
        return None;
    }
    if let Some((d, n, len)) = places(s) {
        return Some(Token {
            start: at,
            end: at + len,
            written: Written::Places,
            digits: d.map(|d| b'0' + d),
            len: n,
        });
    }
    if let Some((w, d)) = NATIVE.iter().find(|(w, _)| s.starts_with(w)) {
        return Some(one(Written::Numeral, b'0' + d, w.len()));
    }
    sino(c).map(|d| one(Written::Numeral, b'0' + d, c.len_utf8()))
}

/// Adds the numbers written with Korean numerals or joined by words in
/// `buf[from..]` that overlap nothing found so far.
pub(crate) fn find(kinds: &HashSet<Kind>, buf: &str, from: usize, out: &mut Vec<Cand>) {
    let all = [Kind::Rrn, Kind::Phone, Kind::Card, Kind::Account, Kind::Brn];
    for (kinds_of, joined) in [(&all[..3], false), (&all[..], true)] {
        if !kinds_of.iter().any(|k| kinds.contains(k)) {
            continue;
        }
        let parts = if joined {
            joined_stretches(buf)
        } else {
            stretches(buf)
        };
        if parts.is_empty() {
            continue;
        }
        let want: HashSet<Kind> = kinds_of
            .iter()
            .filter(|k| kinds.contains(k))
            .copied()
            .collect();
        let mut taken = Taken::new(out.iter().map(|o| (o.start, o.end)));
        for (s, e, read) in parts.into_iter().filter(|p| p.1 > from) {
            for run in runs(buf, s, e, read) {
                read_run(&want, buf, from, &run, e, &mut taken, out);
            }
        }
    }
}

/// Parts of `buf` made of numeral syllables, digits, separators and
/// [`JOINS`] that may hold [`MIN_RUN_DIGITS`] digits, such a word between
/// two digits among them. The words are looked for first: one between two
/// digits is far rarer than either. Not so the comma, so it counts only
/// after a first group that can start a phone number, and a fourth group is
/// enough to see that the row is longer than one.
fn joined_stretches(buf: &str) -> Vec<(usize, usize, Read)> {
    let b = buf.as_bytes();
    let member = |c: char| digit_val(c).is_some() || is_numeral_syllable(c);
    let mut out = Vec::new();
    let mut i = 0;
    // end of the stretch with words before: none is read by two of them
    let mut done = 0;
    while i < b.len() {
        let read = match b[i] {
            b',' => Read::Commas,
            // (a word stands after a digit, a blank or a syllable)
            b'd' | b'D' | b'h' | b'H' if i > 0 && !b[i - 1].is_ascii_alphabetic() => Read::Words,
            0xEA..=0xED if starts_a_word(&b[i..]) => Read::Words,
            0xEA..=0xED => {
                i += 3;
                continue;
            }
            _ => {
                i += 1;
                continue;
            }
        };
        let Some((_, len)) = join(&buf[i..], read) else {
            i += if b[i] < 0x80 { 1 } else { 3 };
            continue;
        };
        let mut before = buf[done..i].chars().rev().skip_while(|c| c.is_whitespace());
        let mut after = buf[i + len..].chars().skip_while(|c| c.is_whitespace());
        if !before.next().is_some_and(member)
            || !after.next().is_some_and(member)
            || read == Read::Commas && !starts_with_zero(&buf[..i])
        {
            i += len;
            continue;
        }
        let (mut start, mut most) = (i, 0);
        for (j, c) in buf[done..i].char_indices().rev().take(LOOK_BEHIND) {
            if member(c) {
                // (`천` is four digits: see [`stretches`])
                most += 4;
            } else if !is_sep(c) {
                break;
            }
            start = done + j;
        }
        let (mut end, mut joins) = (i, 0);
        while let Some(c) = buf[end..].chars().next() {
            // (the words first: `다` and `하` also start numerals)
            end += if let Some((_, len)) = join(&buf[end..], read) {
                joins += 1;
                if read == Read::Commas && joins > 3 {
                    break;
                }
                len
            } else if member(c) {
                most += if matches!(c, '천' | '백') { 4 } else { 1 };
                c.len_utf8()
            } else if is_sep(c) {
                c.len_utf8()
            } else {
                break;
            };
        }
        if most >= MIN_RUN_DIGITS {
            out.push((start, end, read));
        }
        i = end;
        if read == Read::Words {
            done = end;
        }
    }
    out
}

/// Whether the syllable at the start of `b` starts one of [`JOINS`]: nearly
/// every syllable of a text stops here.
#[inline]
fn starts_a_word(b: &[u8]) -> bool {
    const FIRST: [[u8; 3]; 7] = {
        let s = "에의다대하작국".as_bytes();
        let mut t = [[0; 3]; 7];
        let mut i = 0;
        while i < s.len() {
            t[i / 3][i % 3] = s[i];
            i += 1;
        }
        t
    };
    b.first_chunk::<3>().is_some_and(|c| FIRST.contains(c))
}

/// Whether `s` ends with a group of digits that can start a phone number:
/// it starts with a zero, perhaps after the end of a word in numeral
/// syllables, and has no comma before it.
fn starts_with_zero(s: &str) -> bool {
    let zero = |c: char| digit_val(c).or_else(|| sino(c)) == Some(0);
    let mut cs = s.chars().rev().take(LOOK_BEHIND).peekable();
    while cs.next_if(|c| c.is_whitespace()).is_some() {}
    let (mut first, mut any) = (None, false);
    while let Some(c) = cs.next_if(|&c| digit_val(c).is_some() || is_numeral_syllable(c)) {
        first = Some(c);
        any |= zero(c);
    }
    first.is_some_and(|c| zero(c) || any && digit_val(c).is_none())
        && cs.find(|c| !c.is_whitespace()) != Some(',')
}

/// Parts of `buf` made of numeral syllables, digits and separators alone
/// that may hold [`MIN_RUN_DIGITS`] digits, a numeral among them: one loop
/// over the bytes, as the syllables are too common for anything costlier.
fn stretches(buf: &str) -> Vec<(usize, usize, Read)> {
    let b = buf.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    // end of the stretch before: no byte is read by two of them
    let mut done = 0;
    while i + 2 < b.len() {
        if b[i].wrapping_sub(0xEA) >= 4 {
            i += 1;
            continue;
        }
        let cp = (usize::from(b[i] & 0x0F) << 12)
            | (usize::from(b[i + 1] & 0x3F) << 6)
            | usize::from(b[i + 2] & 0x3F);
        let k = cp.wrapping_sub(0xAC00);
        if k >= 11172 || NUMERAL_BITS[k / 64] >> (k % 64) & 1 == 0 {
            i += 3;
            continue;
        }
        // digits before the numeral
        let (mut start, mut most) = (i, 0);
        for (j, c) in buf[done..i].char_indices().rev().take(LOOK_BEHIND) {
            if digit_val(c).is_some() {
                most += 1;
            } else if !is_sep(c) {
                break;
            }
            start = done + j;
        }
        // most digits the syllables can stand for
        let mut end = buf.len();
        for (j, c) in buf[i..].char_indices() {
            most += match c {
                '천' => 4,
                '백' => 3,
                c if is_numeral_syllable(c) || digit_val(c).is_some() => 1,
                c if is_sep(c) => 0,
                _ => {
                    end = i + j;
                    break;
                }
            };
        }
        if most >= MIN_RUN_DIGITS {
            out.push((start, end, Read::Numerals));
        }
        i = end;
        done = end;
    }
    out
}

/// A run of tokens that starts and ends with a digit.
struct NumeralRun {
    tokens: Vec<Token>,
    /// Hangul directly before and after.
    glued: bool,
    followed: bool,
}

/// The runs in `buf[from..to]` that hold what they are read for.
fn runs(buf: &str, from: usize, to: usize, read: Read) -> Vec<NumeralRun> {
    let hangul = |c: Option<char>| c.is_some_and(is_hangul_syllable);
    let mut out = Vec::new();
    let mut cur: Vec<Token> = Vec::new();
    let mut seps = 0;
    let mut close = |cur: &mut Vec<Token>, seps: &mut usize| {
        cur.truncate(cur.len() - *seps);
        *seps = 0;
        let tokens = std::mem::take(cur);
        let digits: usize = tokens.iter().filter(|t| !t.gap()).map(|t| t.len).sum();
        let wanted = |t: &Token| match read {
            Read::Numerals => t.korean(),
            _ => matches!(t.written, Written::Joined(_)),
        };
        if digits < MIN_RUN_DIGITS || !tokens.iter().any(wanted) {
            return;
        }
        out.push(NumeralRun {
            glued: hangul(buf[..tokens[0].start].chars().next_back()),
            followed: hangul(buf[tokens[tokens.len() - 1].end..].chars().next()),
            tokens,
        });
    };
    let mut at = from;
    while at < to {
        if let Some((j, len)) = join(&buf[at..to], read) {
            // one separator with the blanks around it, after a digit
            let blank = |t: &Token| t.written == Written::Sep && t.digits[0] == b' ';
            while cur.last().is_some_and(blank) {
                cur.pop();
                seps -= 1;
            }
            let start = at;
            at += len;
            if cur.is_empty() || seps > 0 {
                close(&mut cur, &mut seps);
                continue;
            }
            for c in buf[at..to].chars().take(MAX_SEP) {
                if !c.is_whitespace() || !is_sep(c) {
                    break;
                }
                at += c.len_utf8();
            }
            cur.push(Token {
                start,
                end: at,
                written: Written::Joined(j),
                digits: [b'-', 0, 0, 0],
                len: 1,
            });
            seps = 1;
            continue;
        }
        match token(&buf[at..], at) {
            Some(t) if t.written == Written::Sep => {
                if !cur.is_empty() {
                    cur.push(t);
                    seps += 1;
                    if seps > MAX_SEP {
                        close(&mut cur, &mut seps);
                    }
                }
                at = t.end;
            }
            Some(t) => {
                cur.push(t);
                seps = 0;
                at = t.end;
            }
            None => {
                close(&mut cur, &mut seps);
                at += buf[at..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
    close(&mut cur, &mut seps);
    out
}

/// Reads one run. `part_end` is the end of its stretch: what follows may
/// change when that is the end of the text so far.
fn read_run(
    want: &HashSet<Kind>,
    buf: &str,
    from: usize,
    run: &NumeralRun,
    part_end: usize,
    taken: &mut Taken,
    out: &mut Vec<Cand>,
) {
    let tokens = &run.tokens;
    let n = tokens.len();
    let joined = tokens
        .iter()
        .any(|t| matches!(t.written, Written::Joined(_)));
    let syllable = |i: usize| tokens[i].written == Written::Numeral;
    // ends of a word before the run (`회사공일공...`) and of one after it
    // (`...오육칠팔이에요`, `...오육칠팔이 맞나요`) that are numerals
    let (mut heads, mut tails) = (1, 1);
    if n <= 2 * MAX_TRIMMED_RUN {
        if run.glued {
            heads += (0..2).take_while(|&i| syllable(i)).count();
        }
        let ending = |i: usize| matches!(&buf[tokens[i].start..tokens[i].end], "이" | "일");
        if syllable(n - 1) && ending(n - 1) {
            tails = 2;
        }
        if run.followed && syllable(n - 1) && syllable(n - 2) && ending(n - 2) {
            tails = 3;
        }
    }
    let mut cuts: Vec<(usize, usize)> = (0..heads)
        .flat_map(|h| (0..tails).map(move |t| (h, t)))
        .collect();
    cuts.sort_by_key(|(h, t)| h + t);
    // what comes later decides no more once this much of the run is there
    let reach = |last: usize| match tokens.get(last + 2 * MAX_TRIMMED_RUN) {
        Some(t) => t.end,
        None if part_end == buf.len() => part_end,
        None => tokens[n - 1].end,
    };
    // a label before the run (without its digits, which are not the run's)
    let label: String = if joined {
        look_back(buf, tokens[0].start, LABEL_CHARS)
            .chars()
            .map(|c| if digit_val(c).is_some() { '#' } else { c })
            .chain([' '])
            .collect()
    } else {
        String::new()
    };
    for (head, tail) in cuts {
        // the run with ASCII digits, and the token of every byte
        let mut text = label.clone();
        let at = text.len();
        let mut map: Vec<usize> = vec![0; at];
        for (i, t) in tokens.iter().enumerate().take(n - tail).skip(head) {
            for &d in &t.digits[..t.len] {
                text.push(char::from(d));
                map.push(i);
            }
        }
        let mut found = find_strict(want, &text, at);
        found.extend(find_tolerant(want, &text, at));
        // of readings that overlap, the one the engine keeps for ASCII
        // digits: leftmost, highest priority, longest
        found.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then(b.prio.cmp(&a.prio))
                .then(b.end.cmp(&a.end))
        });
        for c in found {
            let (a, b) = (map[c.start], map[c.end - 1]);
            let number = &tokens[a..=b];
            let (s, e) = (tokens[a].start, tokens[b].end);
            let places = number.iter().any(|t| t.written == Written::Places);
            let checked = match c.kind {
                Kind::Rrn if joined && c.low => !places && rrn_label_before(&text, c.start),
                Kind::Rrn | Kind::Card => c.high_confidence() && !places,
                Kind::Phone => true,
                _ => joined && !places,
            };
            let korean = number.iter().filter(|t| t.korean());
            let korean: usize = korean.map(|t| t.len).sum();
            let glued = (run.glued && a == 0 || a == head && head > 0)
                && !(joined && tokens[a].written == Written::Digit);
            // digit syllables alone, as a word of their own
            let plain = !glued
                && korean >= 4
                && number
                    .iter()
                    .all(|t| !t.korean() || buf[t.start..t.end].chars().all(|c| sino(c).is_some()));
            let followed = run.followed && b + 1 == n || b + 1 + tail == n && tail > 0;
            // the groups around the number are joined to it as well
            let more = [a.checked_sub(1), Some(b + 1)]
                .into_iter()
                .flatten()
                .filter_map(|i| tokens.get(i))
                .any(|t| matches!(t.written, Written::Joined(_)));
            if !checked
                || joined && !joined_number(c.kind, number, more)
                || joined && buf[s..e].chars().count() > MAX_JOINED_CHARS
                || korean == 0 && !joined
                || s < from
                || glued && korean < MIN_GLUED
                || !plain && matches!(c.kind, Kind::Rrn | Kind::Card) && !even_groups(number)
                || places && amounts(number)
                || prose_at_edge(number)
                || followed && ends_like_a_word(number)
                || !taken.claim(s, e)
            {
                continue;
            }
            out.push(Cand {
                start: s,
                end: e,
                reach: reach(b).max(e),
                ..c
            });
        }
    }
}

/// The digits of each group, and what joins it to the next one (`None`: a
/// blank or a sign). Digits with blanks between them (`공 일 공 다시 ...`)
/// are one group when words join the others.
fn groups(number: &[Token]) -> (Vec<usize>, Vec<Option<Join>>) {
    let (mut lens, mut joins) = (Vec::new(), Vec::new());
    for part in number.split_inclusive(|t| matches!(t.written, Written::Joined(_))) {
        let of: Vec<usize> = part
            .split(Token::gap)
            .map(|g| g.iter().map(|t| t.len).sum())
            .filter(|&n| n > 0)
            .collect();
        if of.iter().all(|&n| n == 1) {
            lens.push(of.len());
        } else {
            joins.extend(of.iter().skip(1).map(|_| None));
            lens.extend(of);
        }
        if let Some(Written::Joined(j)) = part.last().map(|t| t.written) {
            joins.push(Some(j));
        }
    }
    (lens, joins)
}

/// Whether a number whose groups are joined by words is written as one of
/// its `kind`; `more`: the group before or after it is joined to it too.
/// The words and the comma are common, so besides the check of the kind:
///
/// * a card, account or business number is joined by them throughout, in
///   its own layout and not part of a longer row; three groups of four
///   digits after a word like `입금` may be amounts, so particles do not
///   make an account number of them;
/// * a particle or a comma joins the three groups of a phone number, or
///   the two of a registration number whose check digit passes. A row of
///   numbers with commas is common, so a comma is read in a phone number
///   only, joined by commas throughout, with nothing else in the row and
///   no zero in front of the second group (`02, 031, 0505`).
fn joined_number(kind: Kind, number: &[Token], more: bool) -> bool {
    let (lens, joins) = groups(number);
    if !joins.iter().any(Option::is_some) {
        return false;
    }
    let comma = joins.contains(&Some(Join::Comma));
    let throughout = joins.iter().all(Option::is_some);
    match kind {
        Kind::Phone => {
            let hyphens = joins.iter().all(|j| matches!(j, None | Some(Join::Hyphen)));
            let second = number.iter().skip_while(|t| !t.gap()).find(|t| !t.gap());
            // (`02` is the only prefix of two digits: not `01, 1920, 1664`)
            let mut digits = number.iter().filter(|t| !t.gap());
            let seoul = digits.nth(1).is_some_and(|t| t.digits[0] == b'2');
            let prefix = lens[0] != 2 || seoul;
            prefix
                && (hyphens || matches!(lens[..], [2..=3, 3..=4, 4]))
                && (!comma
                    || joins == [Some(Join::Comma); 2]
                        && !more
                        && second.is_some_and(|t| t.digits[0] != b'0'))
        }
        Kind::Rrn => !comma && lens == [6, 7],
        Kind::Card => {
            let layout = matches!(
                lens[..],
                [4, 4, 4, 4] | [4, 4, 4, 4, 3] | [4, 6, 5] | [4, 6, 4]
            );
            !comma && throughout && !more && layout
        }
        Kind::Brn => !comma && throughout && !more && lens == [3, 2, 5],
        Kind::Account => {
            let amounts = lens == [4, 4, 4] && joins.contains(&Some(Join::Particle));
            !comma && throughout && !more && account_layout(&lens) && !amounts
        }
        _ => false,
    }
}

/// Whether a number with other digits starts or ends with one or two
/// numerals that stand like a word: before a blank (`공이 123...`), after
/// one (`... 이`), or a single one right after a digit (a particle).
fn prose_at_edge(number: &[Token]) -> bool {
    let digit = |t: &Token| t.written == Written::Digit;
    if !number.iter().any(digit) {
        return false;
    }
    let edge = |it: &mut dyn Iterator<Item = &Token>| {
        let (mut few, mut blank) = (0, false);
        for t in it {
            match t.written {
                Written::Digit => break,
                Written::Sep | Written::Joined(_) => blank = t.digits[0] == b' ',
                Written::Numeral => {
                    few += 1;
                    blank = false;
                }
                Written::Places => few += 3,
            }
        }
        (few, blank)
    };
    let (first, blank) = edge(&mut number.iter());
    if (1..3).contains(&first) && blank {
        return true;
    }
    let (last, blank) = edge(&mut number.iter().rev());
    last == 1 || last == 2 && blank
}

/// Whether the digits of a check-digit number stand in groups as such a
/// number is written: groups of one length but for a shorter last one, or
/// 6-7 and 4-6-5. A tenth of all digits pass the check of a card, so words
/// of numeral syllables in a row would do too often.
fn even_groups(number: &[Token]) -> bool {
    let lens: Vec<usize> = number
        .split(Token::gap)
        .map(|g| g.iter().map(|t| t.len).sum())
        .filter(|&n| n > 0)
        .collect();
    let (first, last) = (lens[0], lens[lens.len() - 1]);
    matches!(lens[..], [6, 7] | [4, 6, 5])
        || last <= first && lens[..lens.len() - 1].iter().all(|&n| n == first)
}

/// Whether the groups with place values are amounts after a word (`공이
/// 이천 이천이백 개`): `공이` and `영이` are words too.
fn amounts(number: &[Token]) -> bool {
    let blank = number.iter().position(Token::gap);
    blank == Some(2)
        && number[2].digits[0] == b' '
        && number
            .iter()
            .any(|t| t.written == Written::Places && t.end - t.start < 5 * 3)
}

/// Whether the last group of a number is too short to tell it from the
/// start of the word glued to it (`...칠 사이`).
fn ends_like_a_word(number: &[Token]) -> bool {
    if !number.last().is_some_and(Token::korean) {
        return false;
    }
    let group = number.iter().rev().take_while(|t| !t.gap());
    let korean = group.filter(|t| t.korean()).map(|t| t.len);
    korean.sum::<usize>() < 3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_hangul_word_passes_the_first_look() {
        for (w, _) in JOINS.iter().filter(|(w, _)| !w.is_ascii()) {
            assert!(starts_a_word(w.as_bytes()), "{w}");
        }
        assert!(!starts_a_word("가".as_bytes()) && !starts_a_word(b"a"));
    }
}
