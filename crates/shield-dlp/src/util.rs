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
    fn ci_find() {
        assert_eq!(find_ci("xx</ScRiPt>", "</script", 0), Some(2));
        assert_eq!(find_ci("abc", "abcd", 0), None);
    }
}
