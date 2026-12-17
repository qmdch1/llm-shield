//! The quotation lookup as it was before [`super::Context`] remembered what
//! it found for the match before (test-only): every call reads the line
//! again. Do not optimize this copy.

use std::ops::Range;

use super::{is_word, Context, MAX_QUOTE_BYTES, PAIRS};

pub(super) fn enclosing(t: &str, span: &Range<usize>) -> Option<Range<usize>> {
    if span.start >= span.end || span.end > t.len() {
        return None;
    }
    let line_start = t[..span.start].rfind('\n').map_or(0, |i| i + 1);
    let line_end = t[span.start..]
        .find('\n')
        .map_or(t.len(), |i| span.start + i);
    if span.end <= line_end {
        if let Some(r) = inline_code(t, line_start, line_end, span) {
            return Some(r);
        }
        if let Some(r) = quotation(
            t,
            line_start.max(span.start.saturating_sub(MAX_QUOTE_BYTES)),
            line_end,
            span,
        ) {
            return Some(r);
        }
    }
    let context = Context::new(t);
    let fences = context.fences();
    let before = fences.partition_point(|&f| f < span.start);
    if before % 2 == 1 {
        let open = fences[before - 1];
        let close = fences.get(before).copied().unwrap_or(t.len());
        if span.end <= close {
            return Some(open..close);
        }
    }
    None
}

/// Inline code: an odd number of backticks between the line start and the
/// span, and a closing backtick after it on the same line.
fn inline_code(
    t: &str,
    line_start: usize,
    line_end: usize,
    span: &Range<usize>,
) -> Option<Range<usize>> {
    let before = &t[line_start..span.start];
    if before.bytes().filter(|&b| b == b'`').count() % 2 == 0 {
        return None;
    }
    if t[span.clone()].contains('`') {
        return None;
    }
    let open = line_start + before.rfind('`')?;
    let close = span.end + t[span.end..line_end].find('`')?;
    Some(open..close + 1)
}

/// The innermost quotation on the line that encloses `span`.
fn quotation(t: &str, from: usize, line_end: usize, span: &Range<usize>) -> Option<Range<usize>> {
    let mut from = from;
    while !t.is_char_boundary(from) {
        from += 1;
    }
    let inner = &t[span.clone()];
    let mut best: Option<Range<usize>> = None;
    for &(open, close) in PAIRS {
        if inner.contains(open) || inner.contains(close) {
            continue;
        }
        let before = &t[from..span.start];
        let after = &t[span.end..line_end];
        let (o, c) = if open == '\'' {
            // An apostrophe inside a word (don't, user's) is not a quote.
            let Some((o, _)) = before
                .char_indices()
                .rev()
                .find(|&(i, ch)| ch == '\'' && !is_word(before[..i].chars().next_back()))
            else {
                continue;
            };
            let c = after
                .char_indices()
                .find(|&(i, ch)| ch == '\'' && !is_word(after[i + 1..].chars().next()));
            (from + o, c.map(|(c, _)| span.end + c))
        } else if open == close {
            // Odd count before the span: it sits inside a pair.
            if before.matches(open).count() % 2 == 0 {
                continue;
            }
            let o = before.rfind(open);
            let c = after.find(close);
            match o {
                Some(o) => (from + o, c.map(|c| span.end + c)),
                None => continue,
            }
        } else {
            let Some(o) = before.rfind(open) else {
                continue;
            };
            // Closed again before the span: not enclosing.
            if before[o..].contains(close) {
                continue;
            }
            (from + o, after.find(close).map(|c| span.end + c))
        };
        let Some(c) = c else {
            continue;
        };
        let end = c + close.len_utf8();
        if best.as_ref().is_none_or(|b| o > b.start) {
            best = Some(o..end);
        }
    }
    best
}
