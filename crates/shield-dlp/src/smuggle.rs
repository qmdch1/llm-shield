//! Outbound ASCII smuggling: Unicode Tag characters and other invisible
//! characters in model output (docs/05 D29 applied to the response, D61).

use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};

pub const DETECTOR: &str = "dlp.smuggle";
pub const RULE_TAGS: &str = "dlp.out.unicode_tags";
pub const RULE_INVISIBLE: &str = "dlp.out.invisible_chars";

fn is_tag(c: char) -> bool {
    matches!(c, '\u{E0000}'..='\u{E007F}' | '\u{E0100}'..='\u{E01EF}')
}

/// Invisible chars that are always suspicious in model output.
fn is_strict_invisible(c: char) -> bool {
    matches!(c,
        '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{00AD}' | '\u{180E}' | '\u{034F}'
        | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}'
        | '\u{FE00}'..='\u{FE0D}')
}

/// Variation Selectors Supplement (VS17..VS256).
fn is_supplement_selector(c: char) -> bool {
    matches!(c, '\u{E0100}'..='\u{E01EF}')
}

/// CJK unified and compatibility ideographs (bases of ideographic
/// variation sequences).
fn is_han(c: char) -> bool {
    matches!(c,
        '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}'
        | '\u{20000}'..='\u{3134F}')
}

fn decode_tags(s: &str) -> String {
    s.chars()
        .map(|c| match c as u32 {
            u @ 0xE0020..=0xE007E => char::from_u32(u - 0xE0000).unwrap_or('?'),
            _ => '.',
        })
        .collect()
}

pub struct SmuggleScanner {
    tags: Option<DlpAction>,
    invisible: Option<DlpAction>,
}

fn act(a: DlpAction) -> Act {
    match a {
        DlpAction::Redact => Act::Replace(String::new()),
        DlpAction::Block => Act::Block,
        DlpAction::Alert => Act::Alert,
    }
}

impl Scanner for SmuggleScanner {
    fn holdback(&self) -> usize {
        8
    }

    fn context(&self) -> usize {
        4
    }

    fn scan(&mut self, buf: &str, from: usize, _final: bool) -> Scan {
        let mut hits = Vec::new();
        // Every char that can be part of a hit (tags, invisible chars,
        // ZWNJ / ZWJ) has one of these UTF-8 lead bytes: U+00AD (C2),
        // U+034F (CD), U+061C (D8), U+115F / U+1160 / U+180E (E1),
        // U+200B..U+2069 (E2), U+3164 (E3), U+FE00..U+FFA0 (EF), tags (F3).
        let tail = &buf[from..];
        if tail.is_ascii()
            || !crate::util::any_byte(tail.as_bytes(), |b| {
                matches!(b, 0xC2 | 0xCD | 0xD8 | 0xE1 | 0xE2 | 0xE3 | 0xEF | 0xF3)
            })
        {
            return Scan {
                hits,
                open_from: None,
            };
        }
        let chars: Vec<(usize, char)> = buf[from..]
            .char_indices()
            .map(|(i, c)| (from + i, c))
            .collect();
        let prev_of = |idx: usize| -> Option<char> {
            if idx == 0 {
                buf[..from].chars().next_back()
            } else {
                Some(chars[idx - 1].1)
            }
        };
        let ascii_alnum = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());

        // 0 = none, 1 = tag, 2 = invisible
        let class = |idx: usize| -> u8 {
            let c = chars[idx].1;
            // one selector after a Han character is an ideographic
            // variation sequence (a glyph variant, e.g. in Japanese names).
            // Hidden bytes need a run of selectors, or one selector on each
            // of several Han characters in a row: both stay flagged.
            let at = |k: usize| chars.get(k).map(|x| x.1);
            let before_prev = if idx >= 2 {
                at(idx - 2)
            } else {
                let mut back = buf[..from].chars().rev();
                if idx == 1 {
                    back.next()
                } else {
                    back.nth(1)
                }
            };
            let ivs = is_supplement_selector(c)
                && prev_of(idx).is_some_and(is_han)
                && !at(idx + 1).is_some_and(|n| is_supplement_selector(n) || is_tag(n))
                && !(at(idx + 1).is_some_and(is_han)
                    && at(idx + 2).is_some_and(is_supplement_selector))
                && !before_prev.is_some_and(is_supplement_selector);
            if ivs {
                0
            } else if is_tag(c) {
                1
            } else if is_strict_invisible(c) {
                2
            } else if c == '\u{200C}' || c == '\u{200D}' {
                let next = chars.get(idx + 1).map(|x| x.1);
                if ascii_alnum(prev_of(idx)) || ascii_alnum(next) {
                    2
                } else {
                    0
                }
            } else {
                0
            }
        };

        let mut i = 0;
        while i < chars.len() {
            let k = class(i);
            if k == 0 {
                i += 1;
                continue;
            }
            let mut j = i;
            while j < chars.len() && class(j) == k {
                j += 1;
            }
            let s = chars[i].0;
            let e = if j < chars.len() {
                chars[j].0
            } else {
                buf.len()
            };
            if k == 1 {
                // subdivision flag emoji (U+1F3F4 + tags) is legitimate
                let flag = prev_of(i) == Some('\u{1F3F4}');
                if let (Some(a), false) = (self.tags, flag) {
                    let f = Finding::new(
                        DETECTOR,
                        RULE_TAGS,
                        Category::UnicodeTagSmuggling,
                        Method::Deterministic,
                        1.0,
                    )
                    .with_evidence(format!(
                        "{} tag chars, hidden text: {:?}",
                        j - i,
                        decode_tags(&buf[s..e]).chars().take(80).collect::<String>()
                    ));
                    hits.push(Hit::always(s, e, 100, act(a), f));
                }
            } else if let Some(a) = self.invisible {
                let f = Finding::new(
                    DETECTOR,
                    RULE_INVISIBLE,
                    Category::Obfuscation,
                    Method::Deterministic,
                    0.8,
                )
                .with_evidence(format!("{} invisible chars", j - i));
                hits.push(Hit::always(s, e, 90, act(a), f));
            }
            i = j;
        }
        Scan {
            hits,
            open_from: None,
        }
    }
}

#[allow(clippy::type_complexity)]
pub fn factory(
    tags: Option<DlpAction>,
    invisible: Option<DlpAction>,
    holdback: usize,
) -> Option<ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync>> {
    if tags.is_none() && invisible.is_none() {
        return None;
    }
    Some(ScanFactory::new("dlp.smuggle", holdback, move |_| {
        Some(Box::new(SmuggleScanner { tags, invisible }))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lead-byte gate never hides a char the classifier would flag.
    #[test]
    fn gate_covers_every_flagged_char() {
        let mut buf = [0u8; 4];
        for c in (0x80u32..=0x10FFFF).filter_map(char::from_u32) {
            if is_tag(c) || is_strict_invisible(c) || c == '\u{200C}' || c == '\u{200D}' {
                let lead = c.encode_utf8(&mut buf).as_bytes()[0];
                assert!(
                    matches!(lead, 0xC2 | 0xCD | 0xD8 | 0xE1 | 0xE2 | 0xE3 | 0xEF | 0xF3),
                    "{c:?}"
                );
            }
        }
    }
}
