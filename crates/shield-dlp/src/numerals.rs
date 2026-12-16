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

use std::collections::HashSet;

use crate::pii::{digit_val, find_strict, find_tolerant, is_sep, Cand, Kind, MAX_SEP};
use crate::util::Taken;

/// Fewest digits in a run.
const MIN_RUN_DIGITS: usize = 9;
/// Fewest numerals in a number glued to the Hangul before it.
const MIN_GLUED: usize = 4;
/// Runs up to this many digits are also read without the syllables at
/// their ends that may belong to a word.
const MAX_TRIMMED_RUN: usize = 40;
/// Chars before the first numeral that are searched for digits.
const LOOK_BEHIND: usize = 64;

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

/// Adds the numbers written with Korean numerals in `buf[from..]` that
/// overlap nothing found so far.
pub(crate) fn find(kinds: &HashSet<Kind>, buf: &str, from: usize, out: &mut Vec<Cand>) {
    let kinds_of = [Kind::Rrn, Kind::Phone, Kind::Card];
    if !kinds_of.iter().any(|k| kinds.contains(k)) {
        return;
    }
    let parts = stretches(buf);
    if parts.is_empty() {
        return;
    }
    let want: HashSet<Kind> = kinds_of.into_iter().filter(|k| kinds.contains(k)).collect();
    let mut taken = Taken::new(out.iter().map(|o| (o.start, o.end)));
    for (s, e) in parts.into_iter().filter(|p| p.1 > from) {
        for run in runs(buf, s, e) {
            read_run(&want, buf, from, &run, e, &mut taken, out);
        }
    }
}

/// Parts of `buf` made of numeral syllables, digits and separators alone
/// that may hold [`MIN_RUN_DIGITS`] digits, a numeral among them: one loop
/// over the bytes, as the syllables are too common for anything costlier.
fn stretches(buf: &str) -> Vec<(usize, usize)> {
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
            out.push((start, end));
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

fn runs(buf: &str, from: usize, to: usize) -> Vec<NumeralRun> {
    let hangul = |c: Option<char>| c.is_some_and(is_hangul_syllable);
    let mut out = Vec::new();
    let mut cur: Vec<Token> = Vec::new();
    let mut seps = 0;
    let mut close = |cur: &mut Vec<Token>, seps: &mut usize| {
        cur.truncate(cur.len() - *seps);
        *seps = 0;
        let tokens = std::mem::take(cur);
        let digits: usize = tokens
            .iter()
            .filter(|t| t.written != Written::Sep)
            .map(|t| t.len)
            .sum();
        if digits < MIN_RUN_DIGITS || !tokens.iter().any(Token::korean) {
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
    let reach = if part_end == buf.len() {
        part_end
    } else {
        tokens[n - 1].end
    };
    for (head, tail) in cuts {
        // the run with ASCII digits, and the token of every byte
        let mut text = String::new();
        let mut map: Vec<usize> = Vec::new();
        for (i, t) in tokens.iter().enumerate().take(n - tail).skip(head) {
            for &d in &t.digits[..t.len] {
                text.push(char::from(d));
                map.push(i);
            }
        }
        let mut found = find_strict(want, &text, 0);
        found.extend(find_tolerant(want, &text, 0));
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
                Kind::Rrn | Kind::Card => c.high_confidence() && !places,
                Kind::Phone => true,
                _ => false,
            };
            let korean = number.iter().filter(|t| t.korean());
            let korean: usize = korean.map(|t| t.len).sum();
            let glued = run.glued && a == 0 || a == head && head > 0;
            // digit syllables alone, as a word of their own
            let plain = !glued
                && korean >= 4
                && number
                    .iter()
                    .all(|t| !t.korean() || buf[t.start..t.end].chars().all(|c| sino(c).is_some()));
            let followed = run.followed && b + 1 == n || b + 1 + tail == n && tail > 0;
            if !checked
                || korean == 0
                || s < from
                || glued && korean < MIN_GLUED
                || !plain && c.kind != Kind::Phone && !even_groups(number)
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
                reach: reach.max(e),
                ..c
            });
        }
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
                Written::Sep => blank = t.digits[0] == b' ',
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
        .split(|t| t.written == Written::Sep)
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
    let blank = number.iter().position(|t| t.written == Written::Sep);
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
    let group = number
        .iter()
        .rev()
        .take_while(|t| t.written != Written::Sep);
    let korean = group.filter(|t| t.korean()).map(|t| t.len);
    korean.sum::<usize>() < 3
}
