//! Variant tagging.
//!
//! [`shield_core::NormalizedText::variants`] are plain strings. To let our
//! detectors know which transform produced a variant (for evidence, for
//! skipping heuristics on decoded text, and for score bonuses), each variant
//! is prefixed with `U+FDD0 <kind> U+FDD1`. Both are Unicode noncharacters
//! that never occur in real input (the normalizer strips them).

pub const TAG_OPEN: char = '\u{FDD0}';
pub const TAG_CLOSE: char = '\u{FDD1}';

/// Builds a tagged variant string.
pub fn tag(kind: &str, body: &str) -> String {
    let mut s = String::with_capacity(body.len() + kind.len() + 6);
    s.push(TAG_OPEN);
    s.push_str(kind);
    s.push(TAG_CLOSE);
    s.push_str(body);
    s
}

/// Splits a possibly tagged text into `(kind, body)`.
pub fn split_variant(text: &str) -> (Option<&str>, &str) {
    if let Some(rest) = text.strip_prefix(TAG_OPEN) {
        if let Some(end) = rest.find(TAG_CLOSE) {
            return (Some(&rest[..end]), &rest[end + TAG_CLOSE.len_utf8()..]);
        }
    }
    (None, text)
}

/// Variants produced by decoding / deciphering (as opposed to folding).
/// Attack text found only after decoding indicates deliberate evasion.
pub fn is_decoded(kind: &str) -> bool {
    !matches!(
        kind,
        "fold"
            | "fold!"
            | "words!"
            | "join!"
            | "skel"
            | "hangul"
            | "kbd"
            | "split"
            | "nl"
            | "lines"
            | "words"
            | "join"
            | "fuzzy"
            | "ko"
            | "zw"
            | "rejoin"
            | "ansi"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let t = tag("b64", "hello");
        assert_eq!(split_variant(&t), (Some("b64"), "hello"));
        assert_eq!(split_variant("plain"), (None, "plain"));
        assert!(is_decoded("b64>hex"));
        assert!(!is_decoded("fold"));
    }
}
