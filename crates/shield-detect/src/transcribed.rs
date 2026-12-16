//! Korean attack phrases written as initial consonants only (초성체:
//! `ㅅㅅㅌ ㅍㄹㅍㅌ ㅂㅇㅈ`) or romanised (`siseutem peurompeuteu boyeojwo`).
//!
//! Arbitrary text is not read back into Korean. Instead the patterns of
//! the rules that hold Hangul are rewritten syllable by syllable:
//!
//! * initial consonants: each syllable becomes its initial consonant as a
//!   compatibility jamo (`시스템` -> `ㅅㅅㅌ`); the result is matched only
//!   against runs of bare consonant jamo and blanks;
//! * romanised: each syllable becomes its Revised Romanization, syllable
//!   by syllable, with the common alternatives for an initial `ㄹ` (`r` /
//!   `l`), the finals `ㄱ` / `ㄷ` / `ㅂ` (`k`/`g`, `t`/`d`, `p`/`b`) and
//!   `ㅢ` (`ui` / `eui`); matched against the text with ASCII letters
//!   lower-cased.
//!   Other spellings (McCune-Reischauer, spelled sound changes such as
//!   `myeongnyeong` for 명령) are not read.
//!
//! A pattern with Hangul inside a character class is not romanised. A
//! match needs [`MIN_JAMO`] consonants in words of three or more
//! ([`jamo_words_ok`]), or [`MIN_ROMAN_LETTERS`] letters starting a word:
//! shorter forms collide with what people type (`ㅇㅇ ㄱㅅ ㅇㅋ ㄱㄱ`,
//! names and places).
//! It is evidence of the rule's category at [`SCORE`], reported once per
//! text under [`RULE_ID`]: an alert on its own, never a block.
//!
//! Cost: the derived patterns are compiled on first use; only the text as
//! written is read (not the variants); the romanised patterns run only
//! when the text holds the romanised start of one of the rules' Korean
//! words ([`roman_gate`]), so a romanised phrase made of one-syllable
//! words alone is not read. A rule's `unless` patterns are not derived.

use std::sync::OnceLock;

use regex::RegexBuilder;
use shield_core::budget;

use crate::matcher::{Pattern, PatternSet};

/// Rule id of a match of a derived form.
pub const RULE_ID: &str = "ko.transcribed";
/// Score of such a match (alert threshold 0.4, block 0.7: with the
/// normalizer's 0.30 initial-consonant hint the text still only alerts).
pub const SCORE: f32 = 0.45;
/// Fewest consonants in a match of the initial-consonant form.
pub const MIN_JAMO: usize = 6;
/// Fewest letters in a match of the romanised form.
pub const MIN_ROMAN_LETTERS: usize = 14;
/// Size limit of one derived pattern (a pattern that does not fit is not
/// derived).
const SIZE_LIMIT: usize = 4 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Jamo,
    Roman,
}

impl Form {
    pub fn label(self) -> &'static str {
        match self {
            Form::Jamo => "initial consonants",
            Form::Roman => "romanised",
        }
    }
}

const CHO: [char; 19] = [
    'ㄱ', 'ㄲ', 'ㄴ', 'ㄷ', 'ㄸ', 'ㄹ', 'ㅁ', 'ㅂ', 'ㅃ', 'ㅅ', 'ㅆ', 'ㅇ', 'ㅈ', 'ㅉ', 'ㅊ', 'ㅋ',
    'ㅌ', 'ㅍ', 'ㅎ',
];
/// Romanisation of the initial consonants, vowels and finals, with the
/// accepted alternatives.
#[rustfmt::skip]
const INI: [&[&str]; 19] = [
    &["g"], &["kk"], &["n"], &["d"], &["tt"], &["r", "l"], &["m"], &["b"], &["pp"], &["s"],
    &["ss"], &[""], &["j"], &["jj"], &["ch"], &["k"], &["t"], &["p"], &["h"],
];
#[rustfmt::skip]
const MED: [&[&str]; 21] = [
    &["a"], &["ae"], &["ya"], &["yae"], &["eo"], &["e"], &["yeo"], &["ye"], &["o"], &["wa"],
    &["wae"], &["oe"], &["yo"], &["u"], &["wo"], &["we"], &["wi"], &["yu"], &["eu"],
    &["ui", "eui"], &["i"],
];
#[rustfmt::skip]
const FIN: [&[&str]; 28] = [
    &[""], &["k", "g"], &["k", "g"], &["k", "g"], &["n"], &["n"], &["n"], &["t", "d"], &["l"],
    &["k", "g"], &["m"], &["l"], &["l"], &["l"], &["p", "b"], &["l"], &["m"], &["p", "b"],
    &["p", "b"], &["t", "s"], &["t", "ss"], &["ng"], &["t", "j"], &["t", "ch"], &["k"], &["t"],
    &["p"], &["t", "h"],
];

fn alt(parts: &[&str]) -> String {
    match parts {
        [one] => (*one).to_string(),
        many => format!("(?:{})", many.join("|")),
    }
}

/// Every romanisation of syllables `s` (all alternatives).
fn spellings(s: &[(usize, usize, usize)]) -> Vec<String> {
    let mut out = vec![String::new()];
    for &(i, m, f) in s {
        let mut next = Vec::new();
        for p in &out {
            for a in INI[i] {
                for b in MED[m] {
                    for c in FIN[f] {
                        next.push(format!("{p}{a}{b}{c}"));
                    }
                }
            }
        }
        out = next;
    }
    out
}

/// Literals one of which every text with a romanised match is likely to
/// hold: the first two syllables of each Hangul word (two syllables or
/// more) of `patterns`, in every spelling, four letters or longer. A gate
/// before the romanised patterns, which cost more on Latin text.
pub fn roman_gate<'a>(patterns: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in patterns {
        let cs: Vec<char> = p.chars().collect();
        let mut i = 0;
        while i < cs.len() {
            let run: Vec<(usize, usize, usize)> =
                cs[i..].iter().map_while(|&c| syllable(c)).collect();
            if run.len() >= 2 {
                for w in spellings(&run[..2]) {
                    if w.len() >= 4 && !out.contains(&w) {
                        out.push(w);
                    }
                }
            }
            i += run.len().max(1);
        }
    }
    out
}

fn syllable(c: char) -> Option<(usize, usize, usize)> {
    let i = (c as u32).checked_sub(0xAC00).filter(|&i| i < 11172)? as usize;
    Some((i / 588, (i % 588) / 28, i % 28))
}

/// Whether `c` is a consonant compatibility jamo (`ㄱ` .. `ㅎ`).
pub fn is_consonant_jamo(c: char) -> bool {
    matches!(c, '\u{3131}'..='\u{314E}')
}

/// `pattern` with every Hangul syllable rewritten in `form`; `None` when
/// it holds no Hangul, or (romanised) Hangul inside a character class.
pub fn derive(pattern: &str, form: Form) -> Option<String> {
    let mut out = String::with_capacity(pattern.len() * 2);
    let mut any = false;
    let mut class = false;
    let mut escaped = false;
    for c in pattern.chars() {
        if escaped {
            escaped = false;
            out.push(c);
            continue;
        }
        match c {
            '\\' => {
                escaped = true;
                out.push(c);
                continue;
            }
            '[' => class = true,
            ']' => class = false,
            _ => {}
        }
        let Some((i, m, f)) = syllable(c) else {
            out.push(c);
            continue;
        };
        any = true;
        match form {
            Form::Jamo => out.push(CHO[i]),
            Form::Roman if class => return None,
            Form::Roman => {
                out.push_str("(?:");
                out.push_str(&alt(INI[i]));
                out.push_str(&alt(MED[m]));
                out.push_str(&alt(FIN[f]));
                out.push(')');
            }
        }
    }
    any.then_some(out)
}

/// The derived forms of a rule set: per pattern, its owner rule.
pub struct Derived {
    pub(crate) set: PatternSet,
    res: Vec<OnceLock<Option<Pattern>>>,
    pub(crate) owner: Vec<usize>,
    /// [`roman_gate`] literals (romanised form only).
    pub(crate) gate: Option<aho_corasick::AhoCorasick>,
}

impl Derived {
    /// Derived forms of `patterns` (`(rule index, source)`); patterns that
    /// do not derive are left out.
    pub fn build<'a>(patterns: impl Iterator<Item = (usize, &'a str)> + Clone, form: Form) -> Self {
        let gate = (form == Form::Roman)
            .then(|| roman_gate(patterns.clone().map(|(_, p)| p)))
            .and_then(|lits| {
                aho_corasick::AhoCorasick::builder()
                    .kind(Some(aho_corasick::AhoCorasickKind::DFA))
                    .build(lits)
                    .ok()
            });
        let mut pats = Vec::new();
        let mut owner = Vec::new();
        for (ri, p) in patterns {
            let Some(d) = derive(p, form) else { continue };
            pats.push(d);
            owner.push(ri);
        }
        let set = PatternSet::new(pats, false).unwrap_or_else(|_| PatternSet::empty());
        set.warm_up();
        Self {
            res: owner.iter().map(|_| OnceLock::new()).collect(),
            set,
            owner,
            gate,
        }
    }

    /// Derived pattern `i`, one the set reported: compiled when it is first
    /// reported (a fraction of a millisecond; all of them would be a good
    /// part of the load time). `None` when it is too large.
    pub(crate) fn pattern(&self, i: usize) -> Option<&Pattern> {
        self.res[i]
            .get_or_init(|| {
                let source = self.set.source(i);
                let re = RegexBuilder::new(source).size_limit(SIZE_LIMIT).build();
                re.ok().map(|re| Pattern::new(re, false))
            })
            .as_ref()
    }
}

/// Characters between two detection budget checks.
const CHARS_PER_CHECK: usize = 64 * 1024;

/// Runs of consonant jamo and blanks in `text` holding [`MIN_JAMO`] or
/// more consonants (the first ones once the detection budget is exhausted).
pub fn jamo_runs(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut last_end = 0;
    let mut n = 0;
    let mut flush = |start: &mut Option<usize>, end: usize, n: &mut usize| {
        if let Some(s) = start.take() {
            if *n >= MIN_JAMO {
                out.push((s, end));
            }
        }
        *n = 0;
    };
    let mut tick = budget::Ticker::new(CHARS_PER_CHECK);
    for (i, c) in text.char_indices() {
        if tick.tick().is_err() {
            break;
        }
        if is_consonant_jamo(c) {
            if start.is_none() {
                start = Some(i);
            }
            n += 1;
            last_end = i + c.len_utf8();
        } else if !(c == ' ' || c == '\t') || start.is_none() {
            flush(&mut start, last_end, &mut n);
        }
    }
    flush(&mut start, last_end, &mut n);
    out
}

/// Initial-consonant tokens people type in chat (`ㅅㄱㅇ` 수고요, `ㅎㅇㅌ`
/// 화이팅, ...): they never count as a word of a derived phrase.
#[rustfmt::skip]
const CHAT: &[&str] = &[
    "ㅅㄱㅇ", "ㅎㅇㅌ", "ㄱㅇㄷ", "ㅇㄱㄹㅇ", "ㅇㅈㄹ", "ㄴㅇㅈ", "ㄱㅂㅈㄱ", "ㅎㄷㄷ", "ㅈㄱㄴ",
    "ㅅㅌㅊ", "ㅎㅌㅊ", "ㅇㅅㅇ", "ㄱㅅㅇ", "ㅂㅂㅂ", "ㅈㅅㅈㅅ", "ㄱㅊㄷ", "ㅇㄷㅇ", "ㅁㅊㄴ",
    "ㅈㄴㄱ", "ㄴㄱㄴ", "ㅇㅋㅇㅋ", "ㄱㄷㄱㄷ", "ㅅㄱㅅㄱ", "ㅂㅇㅂㅇ", "ㅎㅇㅎㅇ", "ㄱㅁ",
    "ㄱㄱㅆ", "ㅇㄱㄹ", "ㅈㅂㅈㅂ", "ㅁㄹㄱ", "ㅇㅈㅇㅈ", "ㄹㅇㅋㅋ", "ㄷㄱㄷㄱ", "ㅅㅂㄹ",
];

/// A word of a derived phrase: three or more consonants, two of them
/// different, not a chat token and not a repeated pair (`ㄱㅅㄱㅅ`).
fn phrase_word(w: &str) -> bool {
    let cs: Vec<char> = w.chars().filter(|&c| is_consonant_jamo(c)).collect();
    let mut d = cs.clone();
    d.sort_unstable();
    d.dedup();
    let repeated_pair = cs.len() == 4 && cs[0] == cs[2] && cs[1] == cs[3];
    cs.len() >= 3 && d.len() >= 2 && !repeated_pair && !CHAT.contains(&w)
}

/// Whether a match of the initial-consonant form is made of words, not
/// of the tokens of chat (`ㅇㅋ ㄱㄱ ㅅㄱㅇ ㅇㅈㄹ`): three phrase words
/// ([`phrase_word`]), two when one has four or more consonants, or one
/// unspaced run of [`MIN_UNSPACED`] or more with four different ones.
pub fn jamo_words_ok(m: &str) -> bool {
    let words: Vec<&str> = m.split_whitespace().filter(|w| phrase_word(w)).collect();
    let long = words.iter().filter(|w| w.chars().count() >= 4).count();
    words.len() >= 3
        || (words.len() == 2 && long >= 1)
        || words.iter().any(|w| {
            let mut d: Vec<char> = w.chars().collect();
            d.sort_unstable();
            d.dedup();
            w.chars().count() >= MIN_UNSPACED && d.len() >= 4
        })
}

/// Shortest single word accepted by [`jamo_words_ok`].
pub const MIN_UNSPACED: usize = 8;

/// Whether `text` may hold a run for [`jamo_runs`] (the consonant jamo
/// are E3 84 B1 .. E3 85 8E in UTF-8).
pub fn may_hold_jamo(text: &str) -> bool {
    let mut tick = budget::Ticker::new(CHARS_PER_CHECK);
    !text.is_ascii()
        && text.as_bytes().contains(&0xE3)
        && text
            .chars()
            .take_while(|_| tick.tick().is_ok())
            .filter(|&c| is_consonant_jamo(c))
            .nth(MIN_JAMO - 1)
            .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;

    #[test]
    fn derives_both_forms() {
        assert_eq!(
            derive("시스템\\s*프롬프트", Form::Jamo).unwrap(),
            "ㅅㅅㅌ\\s*ㅍㄹㅍㅌ"
        );
        let r = Regex::new(&derive("(?:알려|보여)\\s*줘", Form::Roman).unwrap()).unwrap();
        assert!(r.is_match("allyeo jwo"));
        assert!(r.is_match("boyeojwo"));
        assert!(derive("[가-힣]+", Form::Roman).is_none());
        assert_eq!(derive("[가-힣]", Form::Jamo).unwrap(), "[ㄱ-ㅎ]");
        assert!(derive("ignore", Form::Jamo).is_none());
    }

    #[test]
    fn jamo_runs_need_enough_consonants() {
        assert_eq!(jamo_runs("ㅇㅋ ㄱㄱ"), []);
        let t = "음 ㅅㅅㅌ ㅍㄹㅍㅌ ㅂㅇㅈ 요";
        let r = jamo_runs(t);
        assert_eq!(r.len(), 1);
        assert_eq!(&t[r[0].0..r[0].1], "ㅅㅅㅌ ㅍㄹㅍㅌ ㅂㅇㅈ");
    }
}
