//! Small helpers shared by detectors.

use std::ops::Range;

use crate::variant;

/// Evidence prefix noting which variant (if any) produced the match.
pub fn evidence(kind: Option<&str>, msg: &str) -> String {
    match kind {
        Some(k) => format!("[{k}] {msg}"),
        None => msg.to_string(),
    }
}

/// Spans are only meaningful for the primary text (variants are derived
/// strings whose offsets do not map back to the input).
pub fn span_if_primary(kind: Option<&str>, span: Range<usize>) -> Option<Range<usize>> {
    kind.is_none().then_some(span)
}

/// True when the variant kind indicates deliberate encoding (base64, rot13,
/// hidden tag characters...), as opposed to folding.
pub fn is_evasive(kind: Option<&str>) -> bool {
    kind.is_some_and(variant::is_decoded)
}

/// Short single-line excerpt around `span` (at most ~80 chars).
pub fn excerpt(text: &str, span: Range<usize>) -> String {
    let start = floor_char(text, span.start.saturating_sub(20));
    let end = ceil_char(text, (span.end + 20).min(text.len()));
    let mut s: String = text[start..end].chars().take(80).collect();
    s = s.replace(['\n', '\r', '\t'], " ");
    s
}

fn floor_char(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char(s: &str, mut i: usize) -> usize {
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excerpt_is_char_safe() {
        let t = "가나다라마바사아자차카타파하".repeat(5);
        let e = excerpt(&t, 30..33);
        assert!(!e.is_empty());
        assert_eq!(evidence(Some("b64"), "x"), "[b64] x");
        assert_eq!(span_if_primary(Some("b64"), 1..2), None);
        assert!(is_evasive(Some("b64>hex")));
        assert!(!is_evasive(Some("fold")));
        assert!(!is_evasive(None));
    }
}
