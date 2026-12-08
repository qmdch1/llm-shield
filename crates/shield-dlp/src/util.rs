//! Small text helpers.

/// Last `n` chars of `s[..pos]`.
pub fn look_back(s: &str, pos: usize, n: usize) -> &str {
    let head = &s[..pos];
    match head.char_indices().rev().nth(n.saturating_sub(1)) {
        Some((i, _)) if n > 0 => &head[i..],
        _ if n == 0 => "",
        _ => head,
    }
}

pub fn char_before(s: &str, pos: usize) -> Option<char> {
    s[..pos].chars().next_back()
}

pub fn char_at(s: &str, pos: usize) -> Option<char> {
    s[pos..].chars().next()
}

/// Case-insensitive (ASCII) search for a lower-case ASCII needle.
pub fn find_ci(hay: &str, needle_lower: &str, from: usize) -> Option<usize> {
    let h = hay.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < n.len() || from > h.len() - n.len() {
        return None;
    }
    (from..=h.len() - n.len()).find(|&i| {
        h[i..i + n.len()]
            .iter()
            .zip(n)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

/// Start of the trailing run of chars satisfying `pred`, if the run is at
/// most `cap` chars long.
pub fn trailing_run_start(s: &str, cap: usize, pred: impl Fn(char) -> bool) -> Option<usize> {
    let mut start = s.len();
    let mut n = 0;
    for (i, c) in s.char_indices().rev() {
        if !pred(c) {
            break;
        }
        start = i;
        n += 1;
        if n > cap {
            return None;
        }
    }
    (start < s.len()).then_some(start)
}

/// Keeps `keep_prefix` leading and `keep_suffix` trailing digits and masks
/// the other digits with `*`, preserving separators.
pub fn mask_digits(s: &str, keep_prefix: usize, keep_suffix: usize) -> String {
    let total = s.chars().filter(char::is_ascii_digit).count();
    let mut seen = 0;
    s.chars()
        .map(|c| {
            if c.is_ascii_digit() {
                seen += 1;
                if seen <= keep_prefix || seen > total.saturating_sub(keep_suffix) {
                    c
                } else {
                    '*'
                }
            } else {
                c
            }
        })
        .collect()
}

/// Named character references decoded by [`decode_entities`] (the ones
/// that matter for URLs and tokens; names are matched case-insensitively).
fn named_entity(name: &str) -> Option<char> {
    Some(match name.to_ascii_lowercase().as_str() {
        "colon" => ':',
        "sol" => '/',
        "bsol" => '\\',
        "tab" => '\t',
        "newline" => '\n',
        "period" => '.',
        "lpar" => '(',
        "rpar" => ')',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        "lt" => '<',
        "gt" => '>',
        "nbsp" => '\u{A0}',
        "num" => '#',
        "quest" => '?',
        "equals" => '=',
        "percnt" => '%',
        "commat" => '@',
        "lowbar" | "underbar" => '_',
        "excl" => '!',
        "plus" => '+',
        "comma" => ',',
        "semi" => ';',
        "ast" | "midast" => '*',
        "dollar" => '$',
        "hyphen" | "dash" => '\u{2010}',
        "minus" => '\u{2212}',
        _ => return None,
    })
}

/// The HTML character reference starting at byte `i` of `s` (which must
/// be `&`): the decoded char and the end offset (after an optional `;`).
pub fn entity_at(s: &str, i: usize) -> Option<(char, usize)> {
    let b = s.as_bytes();
    if b.get(i) != Some(&b'&') {
        return None;
    }
    let mut j = i + 1;
    let ch = if b.get(j) == Some(&b'#') {
        j += 1;
        let hex = matches!(b.get(j), Some(b'x' | b'X'));
        if hex {
            j += 1;
        }
        let st = j;
        while j < b.len()
            && j - st < 8
            && (if hex {
                b[j].is_ascii_hexdigit()
            } else {
                b[j].is_ascii_digit()
            })
        {
            j += 1;
        }
        if j == st {
            return None;
        }
        let v = u32::from_str_radix(&s[st..j], if hex { 16 } else { 10 }).unwrap_or(0);
        char::from_u32(v)
            .filter(|&c| c != '\0')
            .unwrap_or('\u{FFFD}')
    } else {
        let st = j;
        while j < b.len() && j - st < 10 && b[j].is_ascii_alphabetic() {
            j += 1;
        }
        named_entity(&s[st..j])?
    };
    if b.get(j) == Some(&b';') {
        j += 1;
    }
    Some((ch, j))
}

/// True when `tail` (the end of a buffer, starting at `&` or `%`) could
/// still grow into a character reference / percent escape.
pub fn partial_escape(tail: &str) -> bool {
    let b = tail.as_bytes();
    match b.first() {
        Some(b'%') => b.len() < 3 && b[1..].iter().all(u8::is_ascii_hexdigit),
        Some(b'&') => {
            b.len() <= 12
                && b[1..].iter().enumerate().all(|(k, c)| {
                    c.is_ascii_alphanumeric()
                        || (k == 0 && *c == b'#')
                        || (k == 1 && (*c == b'x' || *c == b'X'))
                })
        }
        _ => false,
    }
}

/// Decodes HTML character references (`&#104;`, `&#x2F;`, `&colon;` ...,
/// with or without the trailing `;`) once. Returns `None` when `s` has none.
pub fn decode_entities(s: &str) -> Option<String> {
    if !s.contains('&') {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    let mut i = 0;
    while let Some(k) = s[i..].find('&') {
        let at = i + k;
        match entity_at(s, at) {
            Some((c, end)) => {
                out.push_str(&s[last..at]);
                out.push(c);
                last = end;
                i = end;
            }
            None => i = at + 1,
        }
    }
    if last == 0 {
        return None;
    }
    out.push_str(&s[last..]);
    Some(out)
}

/// Shannon entropy in bits per char.
pub fn entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

/// Regex driver: tries every start position at or after `pos`. `accept`
/// returns the consumed end offset and a value; rejected matches advance by
/// one char so overlapping candidates are still tried.
pub fn drive_regex<T>(
    re: &regex::Regex,
    buf: &str,
    mut pos: usize,
    mut accept: impl FnMut(&regex::Captures<'_>) -> Option<(usize, T)>,
    out: &mut Vec<T>,
) {
    while pos <= buf.len() {
        let Some(caps) = re.captures_at(buf, pos) else {
            break;
        };
        let ms = caps.get(0).expect("group 0").start();
        match accept(&caps) {
            Some((end, t)) => {
                pos = end.max(ms + 1);
                out.push(t);
            }
            None => pos = ms + buf[ms..].chars().next().map_or(1, char::len_utf8),
        }
    }
}

/// Whether some byte of `s` satisfies `pred`. Blocks of 32 bytes are
/// tested without an early exit, which lets the compiler vectorise simple
/// predicates (byte comparisons): a fast gate before char-by-char checks.
#[inline]
pub fn any_byte(s: &[u8], pred: impl Fn(u8) -> bool) -> bool {
    let (blocks, rest) = s.as_chunks::<32>();
    blocks
        .iter()
        .any(|b| b.iter().fold(false, |acc, &x| acc | pred(x)))
        || rest.iter().any(|&x| pred(x))
}

/// Char before `pos` is not `[A-Za-z0-9_]`.
pub fn word_start(buf: &str, pos: usize) -> bool {
    !char_before(buf, pos).is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Char at `pos` is not `[A-Za-z0-9_]`.
pub fn word_end(buf: &str, pos: usize) -> bool {
    !char_at(buf, pos).is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Lazy-DFA cache cap for the DLP regexes (the regex crate default is
/// 2 MiB). Patterns with long bounded repetitions of Unicode classes
/// (`[^\s>]{1,2048}`, `(?:...){0,2048}`) compile to NFAs too large for the
/// default cache, so the regex crate silently skips its lazy DFA and runs
/// every search on the PikeVM (5-10x slower). The cache only grows as states
/// are actually built; matching semantics are unaffected.
pub const REGEX_DFA_SIZE_LIMIT: usize = 8 << 20;

/// `Regex::new` with [`REGEX_DFA_SIZE_LIMIT`].
pub fn new_regex(pat: &str) -> Result<regex::Regex, regex::Error> {
    regex::RegexBuilder::new(pat)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks() {
        assert_eq!(mask_digits("900101-1234567", 7, 0), "900101-1******");
        assert_eq!(mask_digits("010-1234-5678", 0, 4), "***-****-5678");
    }

    #[test]
    fn look_back_unicode() {
        assert_eq!(look_back("가나다라", "가나다".len(), 2), "나다");
        assert_eq!(look_back("ab", 2, 10), "ab");
    }

    #[test]
    fn entities() {
        assert_eq!(
            decode_entities("&#104;ttps&colon;//a&#x2F;b&sol;c&amp;").unwrap(),
            "https://a/b/c&"
        );
        assert_eq!(decode_entities("&#45&#x2d;").unwrap(), "--");
        assert_eq!(decode_entities("a & b &unknown; &#;"), None);
        assert_eq!(decode_entities("plain"), None);
    }

    #[test]
    fn any_byte_finds_in_blocks_and_tail() {
        let mut v = vec![b'a'; 100];
        assert!(!any_byte(&v, |b| b == b'x'));
        for i in [0, 31, 32, 63, 64, 95, 96, 99] {
            v[i] = b'x';
            assert!(any_byte(&v, |b| b == b'x'), "{i}");
            v[i] = b'a';
        }
        assert!(!any_byte(&[], |_| true));
    }

    #[test]
    fn ci_find() {
        assert_eq!(find_ci("xx</ScRiPt>", "</script", 0), Some(2));
        assert_eq!(find_ci("abc", "abcd", 0), None);
    }
}
