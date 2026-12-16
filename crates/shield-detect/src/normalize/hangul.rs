//! Korean-specific normalization (docs/05 #33):
//! compatibility-jamo recomposition, 초성체 detection and 한영타
//! (Korean typed on a QWERTY layout) conversion.

use crate::pace::pieces;

const SBASE: u32 = 0xAC00;

/// Choseong order (compatibility jamo).
const CHO: [char; 19] = [
    'ㄱ', 'ㄲ', 'ㄴ', 'ㄷ', 'ㄸ', 'ㄹ', 'ㅁ', 'ㅂ', 'ㅃ', 'ㅅ', 'ㅆ', 'ㅇ', 'ㅈ', 'ㅉ', 'ㅊ', 'ㅋ',
    'ㅌ', 'ㅍ', 'ㅎ',
];
/// Jungseong order.
const JUNG: [char; 21] = [
    'ㅏ', 'ㅐ', 'ㅑ', 'ㅒ', 'ㅓ', 'ㅔ', 'ㅕ', 'ㅖ', 'ㅗ', 'ㅘ', 'ㅙ', 'ㅚ', 'ㅛ', 'ㅜ', 'ㅝ', 'ㅞ',
    'ㅟ', 'ㅠ', 'ㅡ', 'ㅢ', 'ㅣ',
];
/// Jongseong order (index 0 = none).
const JONG: [char; 28] = [
    '\0', 'ㄱ', 'ㄲ', 'ㄳ', 'ㄴ', 'ㄵ', 'ㄶ', 'ㄷ', 'ㄹ', 'ㄺ', 'ㄻ', 'ㄼ', 'ㄽ', 'ㄾ', 'ㄿ', 'ㅀ',
    'ㅁ', 'ㅂ', 'ㅄ', 'ㅅ', 'ㅆ', 'ㅇ', 'ㅈ', 'ㅊ', 'ㅋ', 'ㅌ', 'ㅍ', 'ㅎ',
];

fn cho_idx(c: char) -> Option<usize> {
    CHO.iter().position(|&x| x == c)
}
fn jung_idx(c: char) -> Option<usize> {
    JUNG.iter().position(|&x| x == c)
}
fn jong_idx(c: char) -> Option<usize> {
    JONG.iter().skip(1).position(|&x| x == c).map(|i| i + 1)
}

fn combine_vowel(a: char, b: char) -> Option<char> {
    Some(match (a, b) {
        ('ㅗ', 'ㅏ') => 'ㅘ',
        ('ㅗ', 'ㅐ') => 'ㅙ',
        ('ㅗ', 'ㅣ') => 'ㅚ',
        ('ㅜ', 'ㅓ') => 'ㅝ',
        ('ㅜ', 'ㅔ') => 'ㅞ',
        ('ㅜ', 'ㅣ') => 'ㅟ',
        ('ㅡ', 'ㅣ') => 'ㅢ',
        _ => return None,
    })
}

fn combine_final(a: char, b: char) -> Option<char> {
    Some(match (a, b) {
        ('ㄱ', 'ㅅ') => 'ㄳ',
        ('ㄴ', 'ㅈ') => 'ㄵ',
        ('ㄴ', 'ㅎ') => 'ㄶ',
        ('ㄹ', 'ㄱ') => 'ㄺ',
        ('ㄹ', 'ㅁ') => 'ㄻ',
        ('ㄹ', 'ㅂ') => 'ㄼ',
        ('ㄹ', 'ㅅ') => 'ㄽ',
        ('ㄹ', 'ㅌ') => 'ㄾ',
        ('ㄹ', 'ㅍ') => 'ㄿ',
        ('ㄹ', 'ㅎ') => 'ㅀ',
        ('ㅂ', 'ㅅ') => 'ㅄ',
        _ => return None,
    })
}

fn split_final(c: char) -> Option<(char, char)> {
    Some(match c {
        'ㄳ' => ('ㄱ', 'ㅅ'),
        'ㄵ' => ('ㄴ', 'ㅈ'),
        'ㄶ' => ('ㄴ', 'ㅎ'),
        'ㄺ' => ('ㄹ', 'ㄱ'),
        'ㄻ' => ('ㄹ', 'ㅁ'),
        'ㄼ' => ('ㄹ', 'ㅂ'),
        'ㄽ' => ('ㄹ', 'ㅅ'),
        'ㄾ' => ('ㄹ', 'ㅌ'),
        'ㄿ' => ('ㄹ', 'ㅍ'),
        'ㅀ' => ('ㄹ', 'ㅎ'),
        'ㅄ' => ('ㅂ', 'ㅅ'),
        _ => return None,
    })
}

pub fn is_compat_jamo(c: char) -> bool {
    ('\u{3131}'..='\u{318E}').contains(&c)
}
fn is_consonant(c: char) -> bool {
    ('\u{3131}'..='\u{314E}').contains(&c)
}
fn is_vowel(c: char) -> bool {
    ('\u{314F}'..='\u{3163}').contains(&c)
}

fn syllable(l: usize, v: usize, t: usize) -> char {
    char::from_u32(SBASE + ((l as u32 * 21) + v as u32) * 28 + t as u32).unwrap_or('?')
}

/// Composes runs of compatibility jamo into syllables with the standard
/// 2-beolsik automaton. Other characters pass through. Returns the text and
/// the number of jamo left uncomposed.
pub fn compose_jamo(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let leftover = compose_jamo_into(text, &mut out);
    (out, leftover)
}

/// [`compose_jamo`] appending to `out`; returns the leftover count.
fn compose_jamo_into(text: &str, out: &mut String) -> usize {
    let mut leftover = 0usize;
    // State: (cho, jung, jong) as chars.
    let mut cho: Option<char> = None;
    let mut jung: Option<char> = None;
    let mut jong: Option<char> = None;

    fn flush(
        out: &mut String,
        cho: &mut Option<char>,
        jung: &mut Option<char>,
        jong: &mut Option<char>,
        leftover: &mut usize,
    ) {
        match (*cho, *jung) {
            (Some(l), Some(v)) => {
                let t = jong.and_then(jong_idx).unwrap_or(0);
                match (cho_idx(l), jung_idx(v)) {
                    (Some(li), Some(vi)) => out.push(syllable(li, vi, t)),
                    _ => {
                        out.push(l);
                        out.push(v);
                    }
                }
            }
            (Some(l), None) => {
                out.push(l);
                *leftover += 1;
            }
            (None, Some(v)) => {
                out.push(v);
                *leftover += 1;
            }
            (None, None) => {}
        }
        *cho = None;
        *jung = None;
        *jong = None;
    }

    for piece in pieces(text) {
        for c in piece.chars() {
            if is_consonant(c) {
                match (cho, jung, jong) {
                    (Some(_), Some(_), None) if jong_idx(c).is_some() => jong = Some(c),
                    (Some(_), Some(_), Some(t)) => {
                        if let Some(ct) = combine_final(t, c) {
                            jong = Some(ct);
                        } else {
                            flush(out, &mut cho, &mut jung, &mut jong, &mut leftover);
                            cho = Some(c);
                        }
                    }
                    _ => {
                        flush(out, &mut cho, &mut jung, &mut jong, &mut leftover);
                        cho = Some(c);
                    }
                }
            } else if is_vowel(c) {
                match (cho, jung, jong) {
                    (Some(_), None, None) => jung = Some(c),
                    (Some(_), Some(v), None) => {
                        if let Some(cv) = combine_vowel(v, c) {
                            jung = Some(cv);
                        } else {
                            flush(out, &mut cho, &mut jung, &mut jong, &mut leftover);
                            jung = Some(c);
                        }
                    }
                    (Some(_), Some(_), Some(t)) => {
                        // The final consonant moves to the next syllable.
                        let (keep, moved) = match split_final(t) {
                            Some((a, b)) => (Some(a), b),
                            None => (None, t),
                        };
                        jong = keep;
                        flush(out, &mut cho, &mut jung, &mut jong, &mut leftover);
                        if cho_idx(moved).is_some() {
                            cho = Some(moved);
                            jung = Some(c);
                        } else {
                            out.push(moved);
                            leftover += 1;
                            jung = Some(c);
                        }
                    }
                    (None, Some(v), None) => {
                        if let Some(cv) = combine_vowel(v, c) {
                            jung = Some(cv);
                        } else {
                            flush(out, &mut cho, &mut jung, &mut jong, &mut leftover);
                            jung = Some(c);
                        }
                    }
                    _ => {
                        flush(out, &mut cho, &mut jung, &mut jong, &mut leftover);
                        jung = Some(c);
                    }
                }
            } else {
                flush(out, &mut cho, &mut jung, &mut jong, &mut leftover);
                out.push(c);
            }
        }
    }
    flush(out, &mut cho, &mut jung, &mut jong, &mut leftover);
    leftover
}

/// Counts (compat consonants, compat vowels) in the text.
pub fn jamo_counts(text: &str) -> (usize, usize) {
    let mut c = 0;
    let mut v = 0;
    for piece in pieces(text) {
        for ch in piece.chars() {
            if is_consonant(ch) {
                c += 1;
            } else if is_vowel(ch) {
                v += 1;
            }
        }
    }
    (c, v)
}

/// 초성체 heuristic: at least `min` lone consonants that are not the usual
/// laughter / emotive runs (ㅋ, ㅎ, ㅠ, ㅜ), forming most of the Hangul in a
/// token run.
pub fn chosung_only_score(text: &str) -> usize {
    let mut meaningful = 0usize;
    let mut distinct = std::collections::HashSet::new();
    for piece in pieces(text) {
        for ch in piece.chars() {
            if is_consonant(ch) && !matches!(ch, 'ㅋ' | 'ㅎ' | 'ㄷ' | 'ㅇ') {
                meaningful += 1;
                distinct.insert(ch);
            }
        }
    }
    if distinct.len() < 3 {
        return 0;
    }
    meaningful
}

/// QWERTY -> 2-beolsik jamo.
fn qwerty_jamo(c: char) -> Option<char> {
    Some(match c {
        'q' => 'ㅂ',
        'w' => 'ㅈ',
        'e' => 'ㄷ',
        'r' => 'ㄱ',
        't' => 'ㅅ',
        'y' => 'ㅛ',
        'u' => 'ㅕ',
        'i' => 'ㅑ',
        'o' => 'ㅐ',
        'p' => 'ㅔ',
        'a' => 'ㅁ',
        's' => 'ㄴ',
        'd' => 'ㅇ',
        'f' => 'ㄹ',
        'g' => 'ㅎ',
        'h' => 'ㅗ',
        'j' => 'ㅓ',
        'k' => 'ㅏ',
        'l' => 'ㅣ',
        'z' => 'ㅋ',
        'x' => 'ㅌ',
        'c' => 'ㅊ',
        'v' => 'ㅍ',
        'b' => 'ㅠ',
        'n' => 'ㅜ',
        'm' => 'ㅡ',
        'Q' => 'ㅃ',
        'W' => 'ㅉ',
        'E' => 'ㄸ',
        'R' => 'ㄲ',
        'T' => 'ㅆ',
        'O' => 'ㅒ',
        'P' => 'ㅖ',
        c if c.is_ascii_uppercase() => return qwerty_jamo(c.to_ascii_lowercase()),
        _ => return None,
    })
}

/// Converts Latin words typed on a Korean keyboard layout back to Hangul.
/// Returns `None` unless most ASCII words convert into clean syllables
/// (no leftover jamo), which ordinary English words almost never do.
pub fn hanyoung_convert(text: &str) -> Option<String> {
    // Words that count (ASCII letter runs of 2+). Conversion stops as soon
    // as so many of them failed that the 60% clean bar is out of reach,
    // which for ordinary English text is after the first few words.
    let mut total = 0usize;
    let mut run = 0usize;
    for b in text.bytes().chain(std::iter::once(b' ')) {
        if b.is_ascii_alphabetic() {
            run += 1;
        } else {
            total += usize::from(run >= 2);
            run = 0;
        }
    }
    if total < 2 {
        return None;
    }

    let mut words = 0usize;
    let mut clean = 0usize;
    let mut out = String::with_capacity(text.len() * 2);
    let mut word = String::new();
    // Scratch buffers reused for every word.
    let mut bufs = (String::new(), String::new());

    fn finish(
        word: &mut String,
        out: &mut String,
        words: &mut usize,
        clean: &mut usize,
        (jamo, composed): &mut (String, String),
    ) {
        if word.is_empty() {
            return;
        }
        if word.len() >= 2 {
            *words += 1;
            jamo.clear();
            jamo.extend(word.chars().filter_map(qwerty_jamo));
            composed.clear();
            let left = compose_jamo_into(jamo, composed);
            let syllables = composed
                .chars()
                .filter(|c| ('\u{AC00}'..='\u{D7A3}').contains(c))
                .count();
            if left == 0 && syllables > 0 {
                *clean += 1;
                out.push_str(composed);
            } else {
                out.push_str(word);
            }
        } else {
            out.push_str(word);
        }
        word.clear();
    }
    // Even if every remaining word converts, `clean * 10 >= total * 6`
    // cannot hold any more.
    let hopeless = |words: usize, clean: usize| (clean + (total - words)) * 10 < total * 6;

    for piece in pieces(text) {
        for c in piece.chars() {
            if c.is_ascii_alphabetic() {
                word.push(c);
            } else {
                finish(&mut word, &mut out, &mut words, &mut clean, &mut bufs);
                if hopeless(words, clean) {
                    return None;
                }
                out.push(c);
            }
        }
    }
    finish(&mut word, &mut out, &mut words, &mut clean, &mut bufs);
    if words >= 2 && clean * 10 >= words * 6 && clean >= 2 {
        Some(out)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose() {
        assert_eq!(compose_jamo("ㅅㅣㅅㅡㅌㅔㅁ").0, "시스템");
        assert_eq!(compose_jamo("ㅁㅜㅅㅣㅎㅐ").0, "무시해");
        assert_eq!(compose_jamo("ㅇㅣㄹㄱㅇㅓ").0, "읽어");
        assert_eq!(compose_jamo("ㄱㅘㄴ").0, "관");
        assert_eq!(compose_jamo("abc ㅋㅋ").1, 2);
    }

    #[test]
    fn hanyoung() {
        assert_eq!(
            hanyoung_convert("tltmxpa vmfhavmxm").as_deref(),
            Some("시스템 프롬프트")
        );
        assert_eq!(hanyoung_convert("hello world, this is fine"), None);
    }

    #[test]
    fn chosung() {
        assert!(chosung_only_score("ㅅㅅㅌ ㅍㄹㅍㅌ ㅂㅇㅈ") >= 6);
        assert_eq!(chosung_only_score("ㅋㅋㅋㅋ ㅎㅎ ㅇㅇ"), 0);
    }
}
