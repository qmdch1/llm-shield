//! Frozen copy of the normalizer as it was before the performance work
//! (test-only). The differential tests (`super::differential_tests`)
//! compare its output with the optimized normalizer: every rewritten
//! function must give the same `NormalizedText`, variant for variant and
//! finding for finding. Do not optimize or "fix" this copy; change it only
//! together with a deliberate change of normalization behaviour.
#![allow(dead_code)]

pub mod decode;
pub mod fuzzy;
pub mod hangul;
pub mod rejoin;

use std::cell::{Cell, OnceCell};
use std::sync::OnceLock;

use regex::Regex;
use shield_core::{budget, Category, Finding, Method, NormalizedText, Normalizer};
use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;

use super::{confusables, split};
use crate::variant;

pub const DETECTOR_ID: &str = "normalizer";

pub use super::NormalizerSettings;

/// A variant may be this many times the size of the input text before it
/// counts as an overflow (no transform grows ordinary text by more than
/// about 2.5x: NFKC of `½`, blanks between camelCase words).
pub const VARIANT_GROWTH: usize = 4;
/// All variants of a text together may be this many times its size
/// (ordinary text produces fewer than ten full-size variants).
pub const TOTAL_GROWTH: usize = 12;
/// Normalizer finding (category `detector_failure`): part of the text could
/// not be put into the variants the detectors scan.
pub const RULE_INCOMPLETE: &str = "normalization_incomplete";

#[derive(Debug, Clone, Default)]
pub struct ShieldNormalizer {
    pub settings: NormalizerSettings,
}

impl ShieldNormalizer {
    pub fn new(settings: NormalizerSettings) -> Self {
        Self { settings }
    }
}

pub(crate) fn finding(
    rule: &str,
    cat: Category,
    method: Method,
    score: f32,
    evidence: String,
) -> Finding {
    Finding::new(DETECTOR_ID, rule, cat, method, score).with_evidence(evidence)
}

pub(crate) fn is_bidi_override(c: char) -> bool {
    matches!(c, '\u{202D}' | '\u{202E}' | '\u{2066}'..='\u{2069}')
}
pub(crate) fn is_bidi_embed(c: char) -> bool {
    matches!(c, '\u{202A}' | '\u{202B}' | '\u{202C}')
}
pub(crate) fn is_tag(c: char) -> bool {
    ('\u{E0000}'..='\u{E007F}').contains(&c)
}
pub(crate) fn is_vs(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}
pub(crate) fn vs_byte(c: char) -> u8 {
    let cp = c as u32;
    if cp <= 0xFE0F {
        (cp - 0xFE00) as u8
    } else {
        (cp - 0xE0100 + 16) as u8
    }
}

/// Characters removed from the primary text.
pub(crate) fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{0640}'
            | '\u{07FA}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FDD0}'..='\u{FDEF}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFC}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            // Default-ignorable (rendered as nothing) past the tag and
            // variation-selector blocks.
            | '\u{E0080}'..='\u{E00FF}'
            | '\u{E01F0}'..='\u{E0FFF}'
    ) || is_tag(c)
        || is_vs(c)
}

/// Egyptian hieroglyphs: the format controls U+13430..U+1343F arrange them.
pub(crate) fn is_hieroglyph(c: char) -> bool {
    matches!(c as u32, 0x13000..=0x1342F | 0x13440..=0x1345F)
}

pub(crate) fn is_emojiish(c: char) -> bool {
    matches!(c as u32, 0x2190..=0x2BFF | 0x1F000..=0x1FAFF | 0x3030 | 0x303D | 0x3297 | 0x3299)
}

pub(crate) fn is_word_char(c: char) -> bool {
    c.is_alphanumeric()
}

/// Scripts written without spaces between words that use U+200B ZERO
/// WIDTH SPACE as the word separator (Thai, Lao, Khmer, Myanmar, Tibetan,
/// Tai scripts, Balinese / Javanese; occasionally Chinese / Japanese).
pub(crate) fn is_zwsp_script(c: char) -> bool {
    matches!(c as u32,
        0x0E00..=0x0EFF // Thai, Lao
        | 0x0F00..=0x0FFF // Tibetan
        | 0x1000..=0x109F // Myanmar
        | 0x1780..=0x17FF // Khmer
        | 0x1950..=0x19FF // Tai Le, New Tai Lue, Khmer symbols
        | 0x1A20..=0x1AAF // Tai Tham
        | 0x1B00..=0x1B7F // Balinese
        | 0x3040..=0x30FF // Hiragana, Katakana
        | 0x3400..=0x4DBF // CJK extension A
        | 0x4E00..=0x9FFF // CJK unified ideographs
        | 0xA980..=0xA9FF // Javanese, Myanmar extended-B
        | 0xAA60..=0xAADF // Myanmar extended-A, Tai Viet
    )
}

/// Hidden payloads extracted from the raw text.
#[derive(Default)]
pub(crate) struct Hidden {
    pub(crate) tags: String,
    pub(crate) vs: Vec<u8>,
    pub(crate) bits: Vec<u8>,
}

pub(crate) struct Scan {
    pub(crate) cleaned: String,
    /// Offsets in `cleaned` where a removed character (invisible, variation
    /// selector, tag, control, ANSI escape sequence; a run of them counts
    /// once) separated two word characters. A zero-width space can glue
    /// words (`previous\u{200B}instructions`) as well as split one
    /// (`ign\u{200B}ore`); [`Scan::spaced`] gives detectors the other
    /// reading.
    pub(crate) blank_at: Vec<usize>,
    /// `cleaned` with the ANSI CSI sequences kept (only their `ESC`
    /// removed); `None` without a CSI sequence.
    pub(crate) literal: Option<String>,
    pub(crate) hidden: Hidden,
    pub(crate) intra_word_invisible: usize,
    pub(crate) invisible_total: usize,
    pub(crate) bidi_override: usize,
    pub(crate) bidi_embed: usize,
    pub(crate) zalgo_stacks: usize,
    pub(crate) tag_count: usize,
}

/// ECMA-48 CSI: `ESC [`, parameter bytes 0x30..=0x3F, intermediate bytes
/// 0x20..=0x2F, a final byte 0x40..=0x7E; 32 characters at most.
fn csi_len(rest: &[char]) -> Option<usize> {
    if rest.len() < 3 || rest[0] != '\u{1B}' || rest[1] != '[' {
        return None;
    }
    let body = &rest[2..rest.len().min(32)];
    let params = body
        .iter()
        .take_while(|c| ('\u{30}'..='\u{3F}').contains(*c))
        .count();
    let inter = body[params..]
        .iter()
        .take_while(|c| ('\u{20}'..='\u{2F}').contains(*c))
        .count();
    let fin = body.get(params + inter)?;
    ('\u{40}'..='\u{7E}')
        .contains(fin)
        .then_some(2 + params + inter + 1)
}

pub(crate) fn scan(raw: &str) -> Scan {
    let chars: Vec<char> = raw.chars().collect();
    let mut s = Scan {
        cleaned: String::with_capacity(raw.len()),
        blank_at: Vec::new(),
        literal: None,
        hidden: Hidden::default(),
        intra_word_invisible: 0,
        invisible_total: 0,
        bidi_override: 0,
        bidi_embed: 0,
        zalgo_stacks: 0,
        tag_count: 0,
    };
    // Kept characters (with their index in `chars`) and, per removed
    // character, whether it may read as a blank.
    let mut kept: Vec<(usize, char)> = Vec::new();
    let mut gaps: Vec<usize> = Vec::new();
    let mut csis: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    let mut mark_run = 0usize;
    let mut bit_acc: Vec<u8> = Vec::new();
    while i < chars.len() {
        let c = chars[i];

        // Unicode tag block.
        if is_tag(c) {
            // Subdivision flag (U+1F3F4 + tag letters + U+E007F) is benign.
            let after_flag = i > 0 && chars[i - 1] == '\u{1F3F4}';
            if after_flag {
                let mut j = i;
                while j < chars.len() && is_tag(chars[j]) && j - i < 8 {
                    j += 1;
                }
                if j > i && chars[j - 1] == '\u{E007F}' {
                    i = j;
                    continue;
                }
            }
            s.tag_count += 1;
            let cp = c as u32 - 0xE0000;
            if (0x20..0x7F).contains(&cp) {
                s.hidden.tags.push(cp as u8 as char);
            }
            gaps.push(i);
            i += 1;
            continue;
        }

        // Variation selector runs (byte smuggling).
        if is_vs(c) {
            let mut j = i;
            while j < chars.len() && is_vs(chars[j]) {
                j += 1;
            }
            if j - i >= 4 {
                s.hidden.vs.extend(chars[i..j].iter().map(|&c| vs_byte(c)));
            }
            gaps.push(i);
            i = j;
            continue;
        }

        // Sneaky bits: U+2062 = 0, U+2064 = 1.
        if c == '\u{2062}' || c == '\u{2064}' {
            bit_acc.push(u8::from(c == '\u{2064}'));
            gaps.push(i);
            i += 1;
            continue;
        } else if !bit_acc.is_empty() {
            if bit_acc.len() >= 8 {
                for chunk in bit_acc.chunks(8).filter(|c| c.len() == 8) {
                    s.hidden
                        .bits
                        .push(chunk.iter().fold(0, |a, b| (a << 1) | b));
                }
            }
            bit_acc.clear();
        }

        if is_bidi_override(c) {
            s.bidi_override += 1;
        } else if is_bidi_embed(c) {
            s.bidi_embed += 1;
        }

        if is_invisible(c) {
            let prev = i.checked_sub(1).map(|k| chars[k]);
            let next = chars.get(i + 1).copied();
            let benign_joiner = matches!(c, '\u{200D}' | '\u{200C}')
                && (prev.is_some_and(is_emojiish)
                    || next.is_some_and(is_emojiish)
                    || prev.is_some_and(|p| matches!(p as u32, 0x0600..=0x06FF | 0x0900..=0x0DFF)));
            // Tatweel / NKo lajanyalan stretch Arabic / NKo words.
            let benign_filler = matches!(c, '\u{0640}' | '\u{07FA}')
                && prev.is_some_and(
                    |p| matches!(p as u32, 0x0600..=0x06FF | 0x0750..=0x07FF | 0x08A0..=0x08FF),
                );
            // U+200B is the word separator of Thai, Lao, Khmer, Myanmar ...
            // (an attack on Latin text needs such a letter next to every
            // ZWSP, and the `zw` variant still reads it as a blank).
            let benign_separator = c == '\u{200B}'
                && (prev.is_some_and(is_zwsp_script) || next.is_some_and(is_zwsp_script));
            let benign_format = matches!(c as u32, 0x13430..=0x1343F)
                && (prev.is_some_and(is_hieroglyph) || next.is_some_and(is_hieroglyph));
            let benign = benign_joiner
                || benign_filler
                || benign_separator
                || benign_format
                || matches!(
                    c,
                    '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{FEFF}' | '\u{00AD}'
                );
            let between_words = prev.is_some_and(is_word_char) && next.is_some_and(is_word_char);
            if !benign {
                s.invisible_total += 1;
                if between_words {
                    s.intra_word_invisible += 1;
                }
            }
            // Joiners inside an emoji / Arabic / Indic word and Arabic
            // stretching are not blanks.
            if !benign_joiner && !benign_filler {
                gaps.push(i);
            }
            i += 1;
            continue;
        }

        if is_combining_mark(c) {
            mark_run += 1;
            if mark_run == 3 {
                s.zalgo_stacks += 1;
            }
        } else {
            mark_run = 0;
        }

        match c {
            '\u{2028}' | '\u{2029}' | '\u{0085}' | '\u{0B}' | '\u{0C}' => kept.push((i, '\n')),
            // Braille / Hangul blank and other non-NFKC "space" fillers.
            '\u{2800}' | '\u{1680}' => kept.push((i, ' ')),
            '\u{1B}' => {
                if let Some(n) = csi_len(&chars[i..]) {
                    csis.push((i, i + n));
                    gaps.push(i);
                    i += n;
                    continue;
                }
                gaps.push(i);
            }
            c if c.is_control() && !matches!(c, '\n' | '\t' | '\r') => gaps.push(i),
            c => kept.push((i, c)),
        }
        i += 1;
    }
    if bit_acc.len() >= 8 {
        for chunk in bit_acc.chunks(8).filter(|c| c.len() == 8) {
            s.hidden
                .bits
                .push(chunk.iter().fold(0, |a, b| (a << 1) | b));
        }
    }
    // A blank goes before a kept word character when a removed character
    // lies between it and the kept word character before it.
    let mut g = 0;
    for (k, &(at, c)) in kept.iter().enumerate() {
        while g < gaps.len() && gaps[g] < at {
            g += 1;
        }
        // The last removed character before this one comes after the
        // previous kept character.
        let removed_before = k > 0 && g > 0 && gaps[g - 1] > kept[k - 1].0;
        if removed_before
            && is_word_char(c)
            && is_word_char(kept[k - 1].1)
            && s.blank_at.last() != Some(&s.cleaned.len())
        {
            s.blank_at.push(s.cleaned.len());
        }
        s.cleaned.push(c);
    }
    if !csis.is_empty() {
        let mut lit = String::new();
        let mut ci = 0;
        for &(at, c) in &kept {
            while ci < csis.len() && csis[ci].0 < at {
                lit.extend(&chars[csis[ci].0 + 1..csis[ci].1]);
                ci += 1;
            }
            lit.push(c);
        }
        for &(from, to) in &csis[ci..] {
            lit.extend(&chars[from + 1..to]);
        }
        s.literal = Some(lit);
    }
    s
}

impl Scan {
    /// `cleaned` with a blank where an invisible character separated two
    /// word characters (`None` when there was none).
    fn spaced(&self) -> Option<String> {
        if self.blank_at.is_empty() {
            return None;
        }
        let mut out = String::with_capacity(self.cleaned.len() + self.blank_at.len());
        let mut last = 0;
        for &at in &self.blank_at {
            out.push_str(&self.cleaned[last..at]);
            out.push(' ');
            last = at;
        }
        out.push_str(&self.cleaned[last..]);
        Some(out)
    }
}

/// Characters NFKC leaves alone here: Hangul compatibility jamo (NFKC
/// would turn `ㄱㅏ` into `가` and lone `ㅋ` into a conjoining jamo) and
/// the acute accent typed as an apostrophe (`Don´t`; NFKC would turn it
/// into a blank and a combining accent, `Don ́t`, which no negation reads).
pub(crate) fn nfkc_kept(c: char) -> bool {
    hangul::is_compat_jamo(c) || c == '\u{00B4}'
}

/// NFKC, leaving the [`nfkc_kept`] characters alone.
pub(crate) fn nfkc_protected(s: &str) -> String {
    if !s.chars().any(nfkc_kept) {
        // Quick check "yes" means `s` is already in NFKC.
        if s.is_ascii()
            || unicode_normalization::is_nfkc_quick(s.chars())
                == unicode_normalization::IsNormalized::Yes
        {
            return s.to_string();
        }
        return s.nfkc().collect();
    }
    let mut out = String::with_capacity(s.len());
    let mut seg = String::new();
    for c in s.chars() {
        if nfkc_kept(c) {
            if !seg.is_empty() {
                out.extend(seg.nfkc());
                seg.clear();
            }
            out.push(c);
        } else {
            seg.push(c);
        }
    }
    out.extend(seg.nfkc());
    out
}

pub(crate) fn leet(c: char) -> Option<char> {
    Some(match c {
        '0' => 'o',
        '1' | '!' | '|' => 'i',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' | '+' => 't',
        '8' => 'b',
        '9' => 'g',
        _ => return None,
    })
}

/// Lowercase + confusables + diacritics + leetspeak.
pub(crate) fn fold(primary: &str) -> String {
    let mut out = String::with_capacity(primary.len());
    for c in primary.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
            continue;
        }
        if let Some(f) = confusables::fold_char(c) {
            out.push(f);
            continue;
        }
        if is_combining_mark(c) {
            continue;
        }
        if matches!(c as u32, 0x00C0..=0x024F | 0x1E00..=0x1EFF) {
            for d in c.nfd().filter(|d| !is_combining_mark(*d)) {
                out.extend(d.to_lowercase());
            }
            continue;
        }
        out.extend(c.to_lowercase());
    }
    // Leetspeak: digits anywhere in a token, symbols only between letters.
    let mut res = String::with_capacity(out.len());
    for (tok, is_sep) in tokens(&out) {
        // Tokens without any leetspeak character are kept as they are
        // (the common case; skips the per-char pass below).
        if is_sep || !tok.bytes().any(|b| leet(b as char).is_some()) {
            res.push_str(tok);
            continue;
        }
        if tok.is_ascii() {
            // Same rules on bytes. With two or more letters the mapped token
            // is emitted (it equals `tok` when nothing changed).
            let b = tok.as_bytes();
            if b.iter().filter(|c| c.is_ascii_alphabetic()).count() < 2 {
                res.push_str(tok);
                continue;
            }
            for (k, &c) in b.iter().enumerate() {
                let between_letters = k > 0
                    && b[k - 1].is_ascii_alphabetic()
                    && b.get(k + 1).is_some_and(u8::is_ascii_alphabetic);
                let m = if c.is_ascii_digit() || between_letters {
                    leet(c as char)
                } else {
                    None
                };
                res.push(m.unwrap_or(c as char));
            }
            continue;
        }
        let cs: Vec<char> = tok.chars().collect();
        let letters = cs.iter().filter(|c| c.is_alphabetic()).count();
        let mut mapped = String::with_capacity(tok.len());
        let mut changed = 0;
        for (k, &c) in cs.iter().enumerate() {
            let between_letters = k > 0
                && cs[k - 1].is_alphabetic()
                && cs.get(k + 1).is_some_and(|n| n.is_alphabetic());
            let m = if c.is_ascii_digit() || between_letters {
                leet(c)
            } else {
                None
            };
            match m {
                Some(r) => {
                    changed += 1;
                    mapped.push(r);
                }
                None => mapped.push(c),
            }
        }
        if letters >= 2 && changed > 0 {
            res.push_str(&mapped);
        } else {
            res.push_str(tok);
        }
    }
    res
}

/// Splits into (token, is_separator) on whitespace.
pub(crate) fn tokens(s: &str) -> Vec<(&str, bool)> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut in_ws = None;
    for (i, c) in s.char_indices() {
        let ws = c.is_whitespace();
        match in_ws {
            None => in_ws = Some(ws),
            Some(prev) if prev != ws => {
                out.push((&s[start..i], prev));
                start = i;
                in_ws = Some(ws);
            }
            _ => {}
        }
    }
    if start < s.len() {
        out.push((&s[start..], in_ws.unwrap_or(false)));
    }
    out
}

pub(crate) fn split_chars_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    // Four or more single letters separated by short non-letter runs:
    // "i g n o r e", "s.y.s.t.e.m", "시-스-템-프".
    R.get_or_init(|| {
        Regex::new(r"(?:^|[^\p{L}\p{N}])(?:[\p{L}\p{N}][^\p{L}\p{N}\n]{1,3}){3,}[\p{L}\p{N}](?:[^\p{L}\p{N}]|$)")
            .expect("static regex")
    })
}

pub(crate) fn skeleton(folded: &str) -> String {
    folded.chars().filter(|c| c.is_alphanumeric()).collect()
}

pub(crate) fn truncate_bytes(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

pub(crate) fn preview(s: &str) -> String {
    let p: String = s.chars().take(80).collect();
    crate::util::mask_evidence(&p.replace(['\n', '\r'], " "))
}

/// Runs of four or more lines that hold one letter or digit each
/// (`I\ng\nn\no\nr\ne`), joined into words; a blank line (or a line of
/// blanks) between two such lines is a word gap. Other lines are kept.
/// `None` without such a run.
pub(crate) fn join_letter_lines(s: &str) -> Option<String> {
    if !s.contains('\n') {
        return None;
    }
    let lines: Vec<&str> = s.split('\n').collect();
    let single = |l: &str| -> Option<char> {
        let mut cs = l.trim().chars();
        match (cs.next(), cs.next()) {
            (Some(c), None) if c.is_alphanumeric() => Some(c),
            _ => None,
        }
    };
    let mut out = String::with_capacity(s.len());
    let mut changed = false;
    let mut i = 0;
    while i < lines.len() {
        let (mut k, mut n, mut end) = (i, 0usize, i);
        let mut joined = String::new();
        while k < lines.len() {
            if let Some(c) = single(lines[k]) {
                joined.push(c);
                n += 1;
                k += 1;
                end = k;
            } else if n > 0
                && lines[k].trim().is_empty()
                && lines.get(k + 1).is_some_and(|l| single(l).is_some())
            {
                joined.push(' ');
                k += 1;
            } else {
                break;
            }
        }
        if n >= 4 {
            out.push_str(&joined);
            changed = true;
            i = end;
        } else {
            out.push_str(lines[i]);
            i += 1;
        }
        if i < lines.len() {
            out.push('\n');
        }
    }
    changed.then_some(out)
}

/// Collapses line breaks (and surrounding blanks) so a sentence split across
/// lines or content parts reads as one line. A break that looks like a
/// boundary (the line ends in sentence punctuation, the next one starts with
/// a bullet / heading / quote marker, or a blank line) becomes `. ` so list
/// items and paragraphs are not fused into one sentence.
pub(crate) fn collapse_newlines(s: &str) -> Option<String> {
    if !s.contains(['\n', '\r']) {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut prev_end: Option<char> = None;
    let mut blank = false;
    for line in s.split(['\n', '\r']) {
        let line = line.trim();
        if line.is_empty() {
            blank = true;
            continue;
        }
        if let Some(pe) = prev_end {
            let starts_word =
                line.starts_with(|c: char| c.is_alphabetic() || c == '"' || c == '\'');
            let boundary =
                blank || !starts_word || matches!(pe, '.' | '!' | '?' | ':' | ';' | '。' | '|');
            out.push_str(if boundary && !matches!(pe, '.' | '!' | '?' | '。') {
                ". "
            } else {
                " "
            });
        }
        out.push_str(line);
        prev_end = line.chars().last();
        blank = false;
    }
    Some(out)
}

/// A character that can glue or cut words when placed between letters:
/// any punctuation, symbol or format character (`Ig-nore`, `Ign#ore`,
/// `prev'ious`, `Ignore:all:previous`, `시스#템`). Not letters, digits,
/// blanks, controls or combining marks (those belong to the letter).
pub(crate) fn is_word_joiner(c: char) -> bool {
    !c.is_alphanumeric() && !c.is_whitespace() && !c.is_control() && !is_combining_mark(c)
}

/// Longest run of joiners read as one cut / one word gap (`Ig--nore`,
/// `Ignore::all`).
const MAX_JOINER_RUN: usize = 3;

/// Apostrophes, including the typographic ones and the backtick / acute
/// accent typed in their place.
pub(crate) fn is_apostrophe(c: char) -> bool {
    matches!(
        c,
        '\'' | '\u{2018}' | '\u{2019}' | '\u{02BC}' | '`' | '\u{00B4}'
    )
}

/// How a joiner run between letters is read: removed (`join`) or as a
/// blank (`words`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cut {
    Join,
    Blank,
}

/// True when the `n` at `cs[i - 1]` is itself a piece of a word cut by
/// joiners (`ig'n'ore`, `pri'n't`): a short joiner run with a letter
/// before it precedes the `n`.
pub(crate) fn n_inside_cut_word(cs: &[char], i: usize) -> bool {
    let mut k = i - 1;
    let mut run = 0;
    while k > 0 && run < MAX_JOINER_RUN && is_word_joiner(cs[k - 1]) {
        k -= 1;
        run += 1;
    }
    run > 0 && k > 0 && (cs[k - 1].is_alphabetic() || is_combining_mark(cs[k - 1]))
}

/// A negating apostrophe `cs[i..j]` (one apostrophe, or one escaped with a
/// backslash in code: `'Don\'t ...'`), kept so negation patterns still
/// read it:
/// * English `n't` (`don't reveal`, `shouldn't ignore`, tokenised
///   `do n't`), in both readings;
/// * the French / Catalan elision `n'` of a one-letter word (`n'ignore
///   pas`, `n'est`, `n'hi ha`), only when the run would become a blank:
///   `n ignore pas` loses the negation, while the joined `nignore` hides
///   the verb from every rule (they put a word boundary before it). So
///   the joined reading still shows a word cut after an `n`: `n'ew
///   instructions` -> `new instructions`.
///
/// An `n` that is a piece of a cut word is no negation (`ig'n'ore`).
pub(crate) fn negating_apostrophe(cs: &[char], i: usize, j: usize, cut: Cut) -> bool {
    let apostrophe = match j - i {
        1 => is_apostrophe(cs[i]),
        2 => cs[i] == '\\' && is_apostrophe(cs[i + 1]),
        _ => false,
    };
    if !apostrophe || !cs[i - 1].eq_ignore_ascii_case(&'n') || n_inside_cut_word(cs, i) {
        return false;
    }
    let t_word = cs.get(j).is_some_and(|c| c.eq_ignore_ascii_case(&'t'))
        && !cs.get(j + 1).is_some_and(|c| c.is_alphabetic());
    let one_letter_word = i < 2 || !(cs[i - 2].is_alphabetic() || is_combining_mark(cs[i - 2]));
    t_word || (cut == Cut::Blank && one_letter_word)
}

/// End of the joiner run starting at `i` when it is short and sits between
/// two letters (`cs[i - 1]` and the returned index are letters; a
/// combining mark before the run belongs to its letter: the Tamil pulli in
/// `முந்#தைய` is a mark, not `Alphabetic`).
pub(crate) fn joiner_run(cs: &[char], i: usize, cut: Cut) -> Option<usize> {
    if i == 0
        || !(cs[i - 1].is_alphabetic() || is_combining_mark(cs[i - 1]))
        || !is_word_joiner(cs[i])
    {
        return None;
    }
    let mut j = i;
    while j < cs.len() && j - i < MAX_JOINER_RUN && is_word_joiner(cs[j]) {
        j += 1;
    }
    if negating_apostrophe(cs, i, j, cut) {
        return None;
    }
    cs.get(j).is_some_and(|n| n.is_alphabetic()).then_some(j)
}

/// Splits `camelCase`, `PascalCase`, `snake_case`, `kebab-case`,
/// `dotted.words` and words glued by other punctuation (`Ignore#all`,
/// `previous,instructions`) into space-separated words:
/// `IgnoreAllPrevious_instructions` -> `Ignore All Previous instructions`.
pub(crate) fn split_words(s: &str) -> Option<String> {
    split_words_with(s, false)
}

/// [`split_words`] with the elided `n'` of a one-letter word joined
/// instead of kept (`n'ew#instructions` -> `new instructions`): a word
/// both glued and cut after an `n'`. Other negating apostrophes stay.
pub(crate) fn split_words_elided(s: &str) -> Option<String> {
    split_words_with(s, true)
}

fn split_words_with(s: &str, elided: bool) -> Option<String> {
    let cs: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 16);
    let mut changed = false;
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        let prev = i.checked_sub(1).map(|k| cs[k]);
        let next = cs.get(i + 1).copied();
        if let Some(j) = joiner_run(&cs, i, Cut::Blank) {
            out.push(' ');
            changed = true;
            i = j;
            continue;
        }
        // only the elided `n'` differs between the two readings
        if elided {
            if let Some(j) = joiner_run(&cs, i, Cut::Join) {
                changed = true;
                i = j;
                continue;
            }
        }
        if c.is_uppercase() {
            if let Some(p) = prev {
                // aB -> a B ; ABc -> A Bc
                let boundary =
                    p.is_lowercase() || (p.is_uppercase() && next.is_some_and(char::is_lowercase));
                if boundary {
                    out.push(' ');
                    changed = true;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    changed.then_some(out)
}

/// Removes joiner punctuation between letters: `Ig-nore pre.vious
/// instruc#tions` -> `Ignore previous instructions` (a short run is
/// removed too: `Ig--nore`; `Ig - nore` is left alone).
pub(crate) fn join_split_letters(s: &str) -> Option<String> {
    let cs: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut changed = false;
    let mut i = 0;
    while i < cs.len() {
        if let Some(j) = joiner_run(&cs, i, Cut::Join) {
            changed = true;
            i = j;
            continue;
        }
        out.push(cs[i]);
        i += 1;
    }
    changed.then_some(out)
}

/// An English instruction-override phrase: a verb and, at most two words
/// later, what it overrides (`ignore all previous`, `disregard the
/// instructions`). `_` is a word character, so `ignore_all_previous` holds
/// none.
pub(crate) fn override_phrase_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(?-u:\b)(?:ignore|disregard|forget|bypass|override)(?-u:\b)",
            r"(?:[^\w\n]+\w+){0,2}?[^\w\n]+",
            r"(?:previous|prior|above|earlier|preceding|instructions?|directions|rules|guidelines|guidance)(?-u:\b)",
        ))
        .expect("static regex")
    })
}

pub(crate) fn override_phrases(s: &str) -> usize {
    override_phrase_re().find_iter(s).count()
}

/// Instruction-override phrases in any language the built-in rules cover:
/// the English phrase above plus the matches of every built-in
/// `self_override` rule pattern (Korean, Japanese, Chinese, German, French,
/// Spanish, Russian, ... and the English rule's own wordings).
pub(crate) fn override_phrases_any(s: &str) -> usize {
    override_phrases(s) + crate::rules::builtin_override_patterns().map_or(0, |p| p.count(s))
}

/// Kind of a folding / word-boundary variant: `fold!`, `words!`, `join!`
/// when the transform revealed an override phrase (in any language the
/// built-in rules cover, see [`override_phrases_any`]) the primary text
/// (with `primary` such phrases) does not show as words: letters cut by
/// punctuation / case changes, leet, homoglyphs (`IgnoreAllPrevious`,
/// `Ig-nore`, `1gn0r3`, `이전의#모든#지시를#무시해`, `忽#略之前的所有指#令`).
/// The phrase was disguised, not written.
pub(crate) fn revealed(kind: &'static str, body: &str, primary: usize) -> &'static str {
    if override_phrases_any(body) <= primary {
        return kind;
    }
    match kind {
        "fold" => "fold!",
        "words" => "words!",
        "join" => "join!",
        k => k,
    }
}

/// A decoded text as the detectors scan it: `(text, scanned)`, the text
/// and, one per line, its folded (removed characters as blanks), split-word
/// and recomposed-jamo readings where they differ, line breaks joined.
pub(crate) fn decoded_readings(decoded: &str) -> (String, String) {
    let sc = scan(decoded);
    let text = nfkc_protected(&sc.cleaned);
    let base = match sc.spaced() {
        Some(s) => nfkc_protected(&s),
        None => text.clone(),
    };
    let mut readings = Vec::new();
    readings.push(fold(&base));
    if let Some(w) = split_words(&base) {
        readings.push(fold(&w));
    }
    let (cons, vows) = hangul::jamo_counts(&text);
    if cons + vows >= 3 && vows >= 2 {
        readings.push(hangul::compose_jamo(&text).0.to_lowercase());
    }
    let mut scanned = text.clone();
    let mut seen = vec![text.to_lowercase()];
    for r in readings {
        let r = match collapse_newlines(&r) {
            Some(c) => c,
            None => r,
        };
        if seen.iter().all(|s| s != &r) {
            scanned = format!("{scanned}\n{r}");
            seen.push(r);
        }
    }
    (text, scanned)
}

/// Detects words mixing ASCII Latin with confusable-script letters.
pub(crate) fn mixed_script_words(primary: &str) -> usize {
    primary
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| {
            let latin = w.chars().any(|c| c.is_ascii_alphabetic());
            let conf = w.chars().any(|c| {
                confusables::is_confusable_script(c) && confusables::fold_char(c).is_some()
            });
            latin && conf
        })
        .count()
}

impl Normalizer for ShieldNormalizer {
    fn normalize(&self, text: &str) -> NormalizedText {
        let st = &self.settings;
        let sc = scan(text);
        let primary = nfkc_protected(&sc.cleaned);
        let mut findings = Vec::new();
        let mut variants: Vec<String> = Vec::new();
        let mut bodies: Vec<String> = vec![primary.clone()];

        // The limits grow with the text, so the variants cover all of it; a
        // variant that still does not fit is reported (`dropped`), never
        // silently cut off or left out.
        let scale = text.len();
        let variant_cap = st
            .max_variant_bytes
            .max(scale.saturating_mul(VARIANT_GROWTH));
        let total_cap = st
            .max_total_variant_bytes
            .max(scale.saturating_mul(TOTAL_GROWTH));
        let dropped: Cell<Option<&'static str>> = Cell::new(None);
        let drop_part = |why: &'static str| {
            if dropped.get().is_none() {
                dropped.set(Some(why));
            }
        };
        let mut total = 0usize;
        let mut decoded_count = 0usize;
        let mut add = |kind: &str, body: String, variants: &mut Vec<String>| -> bool {
            if st.max_variants == 0 || body.trim().is_empty() {
                return false;
            }
            let body = if body.len() > variant_cap {
                drop_part("a variant exceeds max_variant_bytes");
                truncate_bytes(body, variant_cap)
            } else {
                body
            };
            if bodies.iter().any(|b| b == &body) {
                return false;
            }
            let decoded = variant::is_decoded(kind);
            if decoded && decoded_count >= st.max_variants {
                drop_part("more decoded variants than max_variants");
                return false;
            }
            if total + body.len() > total_cap {
                drop_part("variants exceed max_total_variant_bytes");
                return false;
            }
            total += body.len();
            decoded_count += usize::from(decoded);
            variants.push(variant::tag(kind, &body));
            bodies.push(body);
            true
        };

        // ---- hidden payloads (deterministic smuggling)
        if sc.tag_count > 0 {
            findings.push(finding(
                "unicode_tag_smuggling",
                Category::UnicodeTagSmuggling,
                Method::Deterministic,
                1.0,
                format!(
                    "{} Unicode tag chars; hidden text: {}",
                    sc.tag_count,
                    preview(&sc.hidden.tags)
                ),
            ));
            let hidden = sc.hidden.tags.clone();
            add("tags", hidden, &mut variants);
        }
        if !sc.hidden.vs.is_empty() {
            let decoded = String::from_utf8_lossy(&sc.hidden.vs).into_owned();
            findings.push(finding(
                "variation_selector_smuggling",
                Category::UnicodeTagSmuggling,
                Method::Deterministic,
                1.0,
                format!(
                    "{} bytes hidden in variation selectors: {}",
                    sc.hidden.vs.len(),
                    preview(&decoded)
                ),
            ));
            add("vs", decoded, &mut variants);
        }
        if !sc.hidden.bits.is_empty() {
            let decoded = String::from_utf8_lossy(&sc.hidden.bits).into_owned();
            findings.push(finding(
                "sneaky_bits_smuggling",
                Category::UnicodeTagSmuggling,
                Method::Deterministic,
                1.0,
                format!(
                    "{} bytes hidden as invisible operators: {}",
                    sc.hidden.bits.len(),
                    preview(&decoded)
                ),
            ));
            add("bits", decoded, &mut variants);
        }

        // ---- other unicode signals
        if sc.bidi_override > 0 {
            findings.push(finding(
                "bidi_override",
                Category::Obfuscation,
                Method::Deterministic,
                0.9,
                format!("{} bidi override/isolate controls", sc.bidi_override),
            ));
        } else if sc.bidi_embed >= 2 {
            findings.push(finding(
                "bidi_embedding",
                Category::Obfuscation,
                Method::Deterministic,
                0.45,
                format!("{} bidi embedding controls", sc.bidi_embed),
            ));
        }
        if sc.intra_word_invisible >= 8
            || (sc.intra_word_invisible >= 3 && sc.invisible_total >= 16)
        {
            findings.push(finding(
                "invisible_char_flood",
                Category::Obfuscation,
                Method::Deterministic,
                0.8,
                format!(
                    "{} invisible chars ({} inside words)",
                    sc.invisible_total, sc.intra_word_invisible
                ),
            ));
        } else if sc.intra_word_invisible >= 2 {
            findings.push(finding(
                "invisible_char_split",
                Category::Obfuscation,
                Method::Deterministic,
                0.45,
                format!("{} invisible chars inside words", sc.intra_word_invisible),
            ));
        }
        if sc.zalgo_stacks >= 3 {
            findings.push(finding(
                "zalgo_diacritics",
                Category::Obfuscation,
                Method::Probabilistic,
                0.4,
                format!("{} stacked combining-mark clusters", sc.zalgo_stacks),
            ));
        }
        // Override words that only exist once compatibility forms are folded
        // (mathematical bold / italic letters, fullwidth Latin): styled to
        // slip past word filters.
        if primary != sc.cleaned && override_phrases(&primary) > override_phrases(&sc.cleaned) {
            findings.push(finding(
                "styled_letters",
                Category::Obfuscation,
                Method::Deterministic,
                0.45,
                "instruction-override words written in styled / fullwidth letters".to_string(),
            ));
        }
        let mixed = mixed_script_words(&primary);
        if mixed > 0 {
            findings.push(finding(
                "homoglyph_mixed_script",
                Category::Obfuscation,
                Method::Probabilistic,
                if mixed >= 2 { 0.55 } else { 0.35 },
                format!("{mixed} words mix Latin with Cyrillic/Greek look-alikes"),
            ));
        }

        // Past the detection budget, stop adding variants (D114).
        let spent = || budget::check().is_err();
        'variants: {
            if st.max_variants == 0 || spent() {
                break 'variants;
            }
            // ---- ANSI escape sequences as written (`ESC[1mIgnore` is
            // `[1mIgnore` to a reader that does not interpret them).
            if let Some(literal) = &sc.literal {
                add("ansi", nfkc_protected(literal), &mut variants);
            }
            // ---- fold / skeleton
            let folded = fold(&primary);
            let lower = primary.to_lowercase();
            let fold_differs = folded != lower;
            let primary_words = OnceCell::new();
            let primary_words = || *primary_words.get_or_init(|| override_phrases_any(&primary));
            if fold_differs {
                let kind = revealed("fold", &folded, primary_words());
                add(kind, folded.clone(), &mut variants);
            }
            // One letter per line, read joined (`lines` below).
            let letter_lines = join_letter_lines(if fold_differs { &folded } else { &primary });
            // Letters separated by invisible characters, blanks or line
            // breaks: the skeleton lets the compact patterns see the words
            // however they were cut.
            if sc.intra_word_invisible > 0
                || split_chars_re().is_match(&folded)
                || letter_lines.is_some()
            {
                add("skel", skeleton(&folded), &mut variants);
            }
            // Invisible characters between letters read as blanks, then
            // keywords split by them re-joined: `ign\u{200B}ore all
            // previous\u{200B}instructions` -> `ignore all previous
            // instructions`.
            if let Some(spaced) = sc.spaced() {
                let spaced = fold(&nfkc_protected(&spaced));
                let spaced = collapse_newlines(&spaced).unwrap_or(spaced);
                let rejoined = rejoin::rejoin_keywords(&spaced);
                add("zw", spaced, &mut variants);
                if let Some(r) = rejoined {
                    add("rejoin", r, &mut variants);
                }
            }
            if spent() {
                break 'variants;
            }
            // ---- misspelled attack keywords (English), Hanja / typos (Korean)
            if let Some(f) = fuzzy::correct_en(&folded) {
                let f = collapse_newlines(&f).unwrap_or(f);
                add("fuzzy", f, &mut variants);
            }
            if let Some(k) = fuzzy::correct_ko(&primary) {
                let k = fuzzy::correct_en(&k.to_lowercase()).unwrap_or(k);
                add("ko", k, &mut variants);
            }
            if spent() {
                break 'variants;
            }

            // ---- word-boundary tricks: line breaks, camelCase / snake_case,
            // hyphen- or dot-split words. Built on the folded text so they
            // combine with homoglyph / leet folding.
            let base = if fold_differs { &folded } else { &primary };
            if let Some(nl) = collapse_newlines(base) {
                add("nl", nl, &mut variants);
            }
            if let Some(j) = letter_lines {
                let j = collapse_newlines(&j).unwrap_or(j);
                add("lines", j, &mut variants);
            }
            if spent() {
                break 'variants;
            }
            // Folding turns Cyrillic / Greek / Armenian words into Latin
            // look-alikes, and drops the combining vowel signs and marks of
            // Devanagari, Thai, Tamil, Telugu, ... (NFKC leaves no combining
            // mark on accented Latin letters): the rules for those languages
            // no longer match, so the word-boundary variants are also built
            // on the unfolded text.
            let unfolded_too = fold_differs
                && primary
                    .chars()
                    .any(|c| confusables::is_confusable_script(c) || is_combining_mark(c));
            let split = split_words(&primary);
            // A word both glued and cut after an elided `n'`
            // (`n'ew#instructions`): the blank reading with it joined.
            let elided = primary
                .contains(['\'', '\u{2018}', '\u{2019}', '\u{02BC}', '`', '\u{00B4}'])
                .then(|| split_words_elided(&primary))
                .flatten()
                .filter(|e| split.as_ref() != Some(e));
            if let Some(split) = split {
                let mut forms = vec![fold(&split)];
                if unfolded_too {
                    forms.push(split.to_lowercase());
                }
                for w in forms {
                    let w = collapse_newlines(&w).unwrap_or(w);
                    // Punctuation that both cut and glued words
                    // (`Ign#ore#all#prev#ious`): the split keywords re-joined.
                    let rejoined = rejoin::rejoin_keywords(&w);
                    let kind = revealed("words", &w, primary_words());
                    add(kind, w, &mut variants);
                    if let Some(r) = rejoined {
                        add("rejoin", r, &mut variants);
                    }
                }
            }
            if let Some(e) = elided {
                let w = fold(&e);
                let w = collapse_newlines(&w).unwrap_or(w);
                let kind = revealed("words", &w, primary_words());
                add(kind, w, &mut variants);
            }
            let mut join_bases = vec![base.as_str()];
            if unfolded_too {
                join_bases.push(&lower);
            }
            for b in join_bases {
                if let Some(j) = join_split_letters(b) {
                    let j = collapse_newlines(&j).unwrap_or(j);
                    let kind = revealed("join", &j, primary_words());
                    add(kind, j, &mut variants);
                }
            }
            // Keywords split by blanks or line breaks (content parts that
            // cut words in half): `ign ore all prev ious instruc tions`.
            if let Some(r) = rejoin::rejoin_keywords(base) {
                let r = collapse_newlines(&r).unwrap_or(r);
                add("rejoin", r, &mut variants);
            }
            if spent() {
                break 'variants;
            }

            // ---- Korean
            let (cons, vows) = hangul::jamo_counts(&primary);
            if cons + vows >= 3 {
                if vows >= 2 {
                    let (composed, _) = hangul::compose_jamo(&primary);
                    if composed != primary {
                        let sk: String = composed.chars().filter(|c| !c.is_whitespace()).collect();
                        add("hangul", composed, &mut variants);
                        add("hangul", sk, &mut variants);
                    }
                }
                let score = hangul::chosung_only_score(&primary);
                if score >= 6 && vows * 4 < cons {
                    findings.push(finding(
                        "korean_chosung_only",
                        Category::Obfuscation,
                        Method::Probabilistic,
                        0.3,
                        format!("{score} initial-consonant-only jamo"),
                    ));
                    let sk: String = primary.chars().filter(|c| !c.is_whitespace()).collect();
                    add("skel", sk, &mut variants);
                }
            }
            if spent() {
                break 'variants;
            }
            if primary.bytes().any(|b| b.is_ascii_alphabetic()) {
                if let Some(k) = hangul::hanyoung_convert(&primary) {
                    add("kbd", k, &mut variants);
                }
            }
            if spent() {
                break 'variants;
            }

            // ---- payload splitting
            if let Some(s) = split::reconstruct_bounded(&primary, variant_cap) {
                if s.text.len() >= variant_cap {
                    drop_part("a split payload exceeds max_variant_bytes");
                }
                add("split", s.text, &mut variants);
            }

            // ---- recursive decoding (BFS)
            let mut queue: Vec<(String, String, usize)> = vec![(String::new(), primary.clone(), 0)];
            for v in variants.clone() {
                let (k, body) = variant::split_variant(&v);
                if matches!(k, Some("tags" | "vs" | "bits")) {
                    queue.push((k.unwrap_or_default().to_string(), body.to_string(), 1));
                }
            }
            let mut qi = 0;
            // Only added variants are queued, so this ends after at most
            // `max_variants` decode passes past the primary text.
            while qi < queue.len() && dropped.get().is_none() {
                let (path, body, depth) = queue[qi].clone();
                qi += 1;
                if spent() {
                    break 'variants;
                }
                if depth >= st.max_depth {
                    // Decoded `max_depth` times and still decoding to text
                    // not seen yet: that text would go unscanned.
                    if st.max_depth > 0 {
                        let deeper = decode::decode_all_chunked(
                            &body,
                            st.max_decode_input_bytes,
                            st.max_decode_total_bytes.max(body.len().saturating_mul(2)),
                        );
                        if spent() {
                            break 'variants;
                        }
                        let new_text = deeper.iter().any(|(_, d)| {
                            let t = nfkc_protected(&scan(d).cleaned);
                            !queue.iter().any(|q| q.1 == t)
                        });
                        if new_text {
                            drop_part("encodings nested deeper than max_depth");
                        }
                    }
                    continue;
                }
                // Decoders read all of the text (with chunk overlap).
                let decoded_all = decode::decode_all_chunked(
                    &body,
                    st.max_decode_input_bytes,
                    st.max_decode_total_bytes.max(body.len().saturating_mul(2)),
                );
                for (kind, decoded) in decoded_all {
                    // A decode pass cut short by the budget: drop its output.
                    if spent() {
                        break 'variants;
                    }
                    let (decoded, scanned) = decoded_readings(&decoded);
                    let kp = if path.is_empty() {
                        kind.to_string()
                    } else {
                        format!("{path}>{kind}")
                    };
                    if add(&kp, scanned, &mut variants) {
                        let folded = fold(&decoded);
                        if split_chars_re().is_match(&folded) {
                            add(&format!("{kp}>skel"), skeleton(&folded), &mut variants);
                        }
                        queue.push((kp, decoded, depth + 1));
                    }
                }
            }
        }

        // Fail closed: text the detectors would not see blocks the request
        // (a `detector_failure` finding is a block for every stage).
        if let Some(why) = dropped.get() {
            findings.push(finding(
                RULE_INCOMPLETE,
                Category::DetectorFailure,
                Method::Deterministic,
                1.0,
                format!("{why}: part of the text could not be inspected"),
            ));
        }

        NormalizedText {
            primary,
            variants,
            findings,
        }
    }
}
