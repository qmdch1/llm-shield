//! Fast Unicode property checks for the normalizer's per-character loops.
//!
//! `char::is_alphabetic` / `is_alphanumeric` / `is_lowercase` ... answer
//! ASCII from a fast path but every other character with a search through
//! compressed tables (`core::unicode::unicode_data::*::lookup_slow`). On
//! Korean text, where nearly every character is a Hangul syllable, that
//! search was the largest single cost of inbound inspection.
//!
//! The functions here give exactly the same answers: ASCII is answered
//! inline, every other Basic Multilingual Plane character (Hangul, CJK,
//! kana, Cyrillic, ...) from a 64 KiB table of property bits, and the rare
//! characters above U+FFFF by the original function. The table is not a
//! hand-written copy of the Unicode data: it is filled once, lazily, by
//! calling the original functions for every BMP code point, so it cannot
//! drift from the toolchain's (or `unicode-normalization`'s /
//! `regex-syntax`'s) Unicode version. A test compares every function with
//! its original for every `char`.

use std::sync::OnceLock;

use crate::pace::pieces;

const ALPHABETIC: u8 = 1 << 0;
const NUMERIC: u8 = 1 << 1;
const WHITESPACE: u8 = 1 << 2;
const LOWERCASE: u8 = 1 << 3;
const UPPERCASE: u8 = 1 << 4;
const COMBINING: u8 = 1 << 5;
const WORD: u8 = 1 << 6;
/// `char::to_lowercase` yields the character itself.
const LOWER_SELF: u8 = 1 << 7;

fn flags_of(c: char) -> u8 {
    let mut f = 0;
    if c.is_alphabetic() {
        f |= ALPHABETIC;
    }
    if c.is_numeric() {
        f |= NUMERIC;
    }
    if c.is_whitespace() {
        f |= WHITESPACE;
    }
    if c.is_lowercase() {
        f |= LOWERCASE;
    }
    if c.is_uppercase() {
        f |= UPPERCASE;
    }
    if unicode_normalization::char::is_combining_mark(c) {
        f |= COMBINING;
    }
    if regex_syntax::is_word_character(c) {
        f |= WORD;
    }
    let mut lower = c.to_lowercase();
    if lower.next() == Some(c) && lower.next().is_none() {
        f |= LOWER_SELF;
    }
    f
}

/// Property bits of every BMP code point (surrogates: 0).
fn table() -> &'static [u8] {
    static T: OnceLock<Box<[u8]>> = OnceLock::new();
    T.get_or_init(|| {
        (0u32..=0xFFFF)
            .map(|cp| char::from_u32(cp).map_or(0, flags_of))
            .collect()
    })
}

/// Bits of a non-ASCII character (`None` above the BMP).
#[inline]
fn bmp(c: char) -> Option<u8> {
    let cp = c as u32;
    if cp <= 0xFFFF {
        Some(table()[cp as usize])
    } else {
        None
    }
}

/// Builds the table now (otherwise built on first use).
pub fn warm_up() {
    let _ = table();
}

/// Same as [`char::is_alphabetic`].
#[inline]
pub fn is_alphabetic(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphabetic();
    }
    match bmp(c) {
        Some(f) => f & ALPHABETIC != 0,
        None => c.is_alphabetic(),
    }
}

/// Same as [`char::is_alphanumeric`].
#[inline]
pub fn is_alphanumeric(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    match bmp(c) {
        Some(f) => f & (ALPHABETIC | NUMERIC) != 0,
        None => c.is_alphanumeric(),
    }
}

/// Same as [`char::is_whitespace`].
#[inline]
pub fn is_whitespace(c: char) -> bool {
    if c.is_ascii() {
        // `char::is_whitespace` on ASCII: '\t' '\n' '\x0B' '\x0C' '\r' ' '.
        return matches!(c, '\t'..='\r' | ' ');
    }
    match bmp(c) {
        Some(f) => f & WHITESPACE != 0,
        None => c.is_whitespace(),
    }
}

/// Same as [`char::is_lowercase`].
#[inline]
pub fn is_lowercase(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_lowercase();
    }
    match bmp(c) {
        Some(f) => f & LOWERCASE != 0,
        None => c.is_lowercase(),
    }
}

/// Same as [`char::is_uppercase`].
#[inline]
pub fn is_uppercase(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_uppercase();
    }
    match bmp(c) {
        Some(f) => f & UPPERCASE != 0,
        None => c.is_uppercase(),
    }
}

/// Same as [`char::is_control`] (general category `Cc`: C0, DEL, C1).
#[inline]
pub fn is_control(c: char) -> bool {
    matches!(c, '\0'..='\x1f' | '\x7f'..='\u{9f}')
}

/// True when [`char::to_lowercase`] of `c` is `c` itself.
#[inline]
pub fn lowercase_is_self(c: char) -> bool {
    if c.is_ascii() {
        return !c.is_ascii_uppercase();
    }
    match bmp(c) {
        Some(f) => f & LOWER_SELF != 0,
        None => {
            let mut l = c.to_lowercase();
            l.next() == Some(c) && l.next().is_none()
        }
    }
}

/// Same as [`str::to_lowercase`]. Characters that have no lowercase
/// mapping (Hangul, CJK, digits, punctuation, lowercase letters) are
/// copied without a case-table search.
pub fn lowercase(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for piece in pieces(s) {
        for c in piece.chars() {
            if c.is_ascii() {
                out.push(c.to_ascii_lowercase());
            } else if lowercase_is_self(c) {
                out.push(c);
            } else if c == '\u{03A3}' {
                // Capital sigma depends on its context (final form); leave the
                // whole text to the standard library.
                return s.to_lowercase();
            } else {
                out.extend(c.to_lowercase());
            }
        }
    }
    out
}

/// Same as [`unicode_normalization::char::is_combining_mark`].
#[inline]
pub fn is_combining_mark(c: char) -> bool {
    if c.is_ascii() {
        return false;
    }
    match bmp(c) {
        Some(f) => f & COMBINING != 0,
        None => unicode_normalization::char::is_combining_mark(c),
    }
}

/// Punctuation, symbol or format character: not alphanumeric, not
/// whitespace, not a control, not a combining mark (the normalizer's
/// word joiners). One table lookup instead of four.
#[inline]
pub fn is_joiner_class(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_punctuation();
    }
    match bmp(c) {
        Some(f) => f & (ALPHABETIC | NUMERIC | WHITESPACE | COMBINING) == 0 && !is_control(c),
        None => {
            !c.is_alphanumeric()
                && !c.is_whitespace()
                && !c.is_control()
                && !unicode_normalization::char::is_combining_mark(c)
        }
    }
}

/// Same as [`regex_syntax::is_word_character`] (Unicode `\w`).
#[inline]
pub fn is_word_character(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '_';
    }
    match bmp(c) {
        Some(f) => f & WORD != 0,
        None => regex_syntax::is_word_character(c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every function against its original, for every `char`.
    #[test]
    fn identical_to_std_for_every_char() {
        let mut checked = 0u32;
        for c in (0u32..=0x10FFFF).filter_map(char::from_u32) {
            assert_eq!(is_alphabetic(c), c.is_alphabetic(), "alphabetic {c:?}");
            assert_eq!(is_alphanumeric(c), c.is_alphanumeric(), "alnum {c:?}");
            assert_eq!(is_whitespace(c), c.is_whitespace(), "whitespace {c:?}");
            assert_eq!(is_lowercase(c), c.is_lowercase(), "lower {c:?}");
            assert_eq!(is_uppercase(c), c.is_uppercase(), "upper {c:?}");
            assert_eq!(is_control(c), c.is_control(), "control {c:?}");
            assert_eq!(
                lowercase_is_self(c),
                c.to_lowercase().eq(std::iter::once(c)),
                "lowercase_is_self {c:?}"
            );
            let s = c.to_string();
            assert_eq!(lowercase(&s), s.to_lowercase(), "lowercase {c:?}");
            assert_eq!(
                is_combining_mark(c),
                unicode_normalization::char::is_combining_mark(c),
                "combining {c:?}"
            );
            assert_eq!(
                is_joiner_class(c),
                !c.is_alphanumeric()
                    && !c.is_whitespace()
                    && !c.is_control()
                    && !unicode_normalization::char::is_combining_mark(c),
                "joiner {c:?}"
            );
            assert_eq!(
                is_word_character(c),
                regex_syntax::is_word_character(c),
                "word {c:?}"
            );
            checked += 1;
        }
        // Every scalar value: 0x110000 minus the 2048 surrogates.
        assert_eq!(checked, 0x110000 - 0x800);
    }

    /// The context-dependent sigma and mixed strings.
    #[test]
    fn lowercase_matches_std_on_strings() {
        for s in [
            "",
            "ABC def",
            "ΟΔΥΣΣΕΥΣ Σ ΑΣ ΣΑ",
            "İstanbul ǅ ǈ K Å ẞ",
            "분산 시스템 ABC",
            "\u{10400}\u{1E900}x",
        ] {
            assert_eq!(lowercase(s), s.to_lowercase(), "{s:?}");
        }
    }
}
