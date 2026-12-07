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
            if is_tag(c) {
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
