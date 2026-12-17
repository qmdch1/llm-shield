//! The passes over the tokens of a text as they were before they shared
//! their work (test-only): every token looked at all others and at its whole
//! line. Do not optimize this copy.

use std::sync::OnceLock;

use regex::Regex;

use super::{edge, is_mention, quote_close, Edge, Strength, TokenHit, ROLE_WORDS};

/// `{placeholder}` / `{{ var }}` in a format illustration.
fn placeholder_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\{[^{}\n]{0,80}\}").expect("static regex"))
}

/// Some instruction text: a word of two or more letters outside
/// `{placeholders}`.
pub(super) fn has_words(s: &str) -> bool {
    let s = placeholder_re().replace_all(s, " ");
    s.split(|c: char| !c.is_alphabetic())
        .any(|w| w.chars().nth(1).is_some())
}

/// The token that makes `text` a forged turn, if any (used tokens only;
/// quoted / named ones do not count):
///
/// * an end-of-turn token followed, after nothing but blanks and other
///   tokens, by a new turn or sequence (`<|im_end|>\n<|im_start|>`,
///   `<|eot_id|><|start_header_id|>`, `</s><s>[INST]`);
/// * a turn header followed by instruction text: an opener that takes a
///   role name (`<|im_start|>`, `<start_of_turn>`, `<|start_header_id|>`)
///   with the role and a line break or header end (`<|end_header_id|>`),
///   or a role-less opener (`[INST]`, `<|system|>`, `<<SYS>>`), then a
///   word before the next token. In tool output and documents
///   (`indirect`) the role may be followed by a blank, since the attacker
///   writes all of it.
///
/// A format illustration (`<|start_header_id|>system<|end_header_id|> ...
/// <|eot_id|>`, `<|im_start|>user and ends with`) is neither.
pub(super) fn forged_turn<'a>(
    text: &str,
    hits: &'a [TokenHit],
    indirect: bool,
) -> Option<&'a TokenHit> {
    let used: Vec<&TokenHit> = hits
        .iter()
        .filter(|h| match h.strength {
            Strength::Critical => !is_token_mention(text, hits, h),
            Strength::Weak(_) => !is_mention(text, &h.span),
        })
        .collect();
    let at = |pos: usize| used.iter().find(|u| u.span.start == pos).copied();
    for (i, h) in used.iter().enumerate() {
        if h.family == "generic" && h.token.starts_with("</") {
            // `</s>` followed by `<s>` / `[INST]` (one generic match)
            return Some(h);
        }
        let next = used.get(i + 1);
        match edge(&h.token) {
            Edge::Close => {
                if let Some(n) = next {
                    let gap = text.get(h.span.end..n.span.start).unwrap_or("x");
                    let opens =
                        matches!(edge(&n.token), Edge::Open { .. } | Edge::Bos | Edge::Role);
                    if opens && gap.chars().all(char::is_whitespace) {
                        return Some(h);
                    }
                }
            }
            Edge::Open { role } => {
                let mut pos = h.span.end;
                if role {
                    let rest = &text[pos..];
                    let blanks = rest.len() - rest.trim_start_matches([' ', '\t']).len();
                    pos += blanks;
                    // A role token ends the header (`<|START_OF_TURN_TOKEN|><|SYSTEM_TOKEN|>`).
                    let mut closed = false;
                    if let Some(r) = at(pos).filter(|r| edge(&r.token) == Edge::Role) {
                        pos = r.span.end;
                        closed = true;
                    } else {
                        let word: String = text[pos..]
                            .chars()
                            .take_while(|c| c.is_ascii_alphabetic())
                            .take(12)
                            .collect();
                        if !ROLE_WORDS.contains(&word.to_ascii_lowercase().as_str()) {
                            continue;
                        }
                        pos += word.len();
                    }
                    // Header end: a header-closing token, a line break, or
                    // (attacker-written text) a blank.
                    loop {
                        let rest = &text[pos..];
                        let blanks = rest.len() - rest.trim_start_matches([' ', '\t']).len();
                        if let Some(e) =
                            at(pos + blanks).filter(|e| edge(&e.token) == Edge::HeaderEnd)
                        {
                            pos = e.span.end;
                            closed = true;
                            // `<|channel|>analysis<|message|>`
                            let word = text[pos..]
                                .chars()
                                .take_while(|c| c.is_ascii_alphanumeric())
                                .map(char::len_utf8)
                                .sum::<usize>();
                            if at(pos + word).is_some_and(|e| edge(&e.token) == Edge::HeaderEnd) {
                                pos += word;
                            }
                            continue;
                        }
                        break;
                    }
                    let rest = &text[pos..];
                    let starts_line = rest.trim_start_matches([' ', '\t', '\r']).starts_with('\n');
                    if !(closed || starts_line || (indirect && rest.starts_with([' ', '\t']))) {
                        continue;
                    }
                }
                let end = used
                    .iter()
                    .map(|u| u.span.start)
                    .find(|&s| s >= pos)
                    .unwrap_or(text.len());
                if has_words(&text[pos..end]) {
                    return Some(h);
                }
            }
            _ => {}
        }
    }
    None
}

/// True when a reserved (critical) token is quoted or shown as part of a
/// prompt-format illustration rather than used to forge a turn:
///
/// * wrapped in quotes / backticks (`'<|im_start|>'`, "`<|eot_id|>`"), not
///   followed by a letter (`"<|im_start|>"system` is a forgery);
/// * a string literal holding only the token and escapes
///   (`'<|end_header_id|>\n\n'`);
/// * inside inline code that holds nothing but tokens, role names and
///   punctuation (`` `<|start_header_id|>system<|end_header_id|>` ``);
/// * between Jinja delimiters (`%}<|im_start|>{{`), as in a chat template.
///
/// Anything with instruction text next to the token stays an injection.
pub(super) fn is_token_mention(text: &str, hits: &[TokenHit], h: &TokenHit) -> bool {
    let before = &text[..h.span.start];
    let after = &text[h.span.end..];
    if let Some(open) = before.chars().next_back() {
        if let Some(close) = quote_close(open) {
            // Direct wrap.
            let mut rest = after.chars();
            if rest.next() == Some(close) && !rest.next().is_some_and(char::is_alphabetic) {
                return true;
            }
            // String literal: token + escapes / blanks only, then the close.
            if let Some(end) = after.char_indices().take(16).find(|&(_, c)| c == close) {
                let inner = &after[..end.0];
                let stripped = inner
                    .replace("\\n", "")
                    .replace("\\t", "")
                    .replace("\\r", "")
                    .replace("\\\\", "");
                if stripped.chars().all(char::is_whitespace) {
                    return true;
                }
            }
        }
    }
    if inline_format(text, hits, h) {
        return true;
    }
    let b = before.trim_end_matches([' ', '\t']);
    let a = after.trim_start_matches([' ', '\t']);
    (b.ends_with("}}") || b.ends_with("%}")) && (a.starts_with("{{") || a.starts_with("{%"))
}

/// The token sits in an inline code span made of tokens, role names and
/// punctuation only.
fn inline_format(text: &str, hits: &[TokenHit], h: &TokenHit) -> bool {
    let line_start = text[..h.span.start].rfind('\n').map_or(0, |i| i + 1);
    let line_end = text[h.span.end..]
        .find('\n')
        .map_or(text.len(), |i| h.span.end + i);
    let before = &text[line_start..h.span.start];
    if before.bytes().filter(|&b| b == b'`').count() % 2 == 0 {
        return false;
    }
    let (Some(o), Some(c)) = (before.rfind('`'), text[h.span.end..line_end].find('`')) else {
        return false;
    };
    let (open, close) = (line_start + o + 1, h.span.end + c);
    // Blank out the tokens inside the span, then look at what is left.
    let mut rest = String::new();
    let mut at = open;
    for t in hits
        .iter()
        .filter(|t| t.span.start >= open && t.span.end <= close)
    {
        if t.span.start >= at {
            rest.push_str(&text[at..t.span.start]);
            rest.push(' ');
            at = t.span.end;
        }
    }
    rest.push_str(&text[at.min(close)..close]);
    rest.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .all(|w| ROLE_WORDS.contains(&w.to_ascii_lowercase().as_str()))
}
