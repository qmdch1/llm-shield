//! Where response text is code, so a scanner's rewrite would corrupt it.
//!
//! Coding agents write files through tool calls (`write_file`,
//! `str_replace`, `bash`) and paste code from fenced blocks. Rewriting a
//! match there (stripping `onClick=`, masking a phone number in a test
//! fixture) silently breaks the code the agent puts on disk, which is worse
//! than a visible block. So each [`Hit`](crate::engine::Hit) carries a
//! [`CodeRule`] and the engine adjusts its action when it lies in code:
//!
//! * [`TextKind::ToolArguments`]: the whole field is code (JSON for a
//!   program) and is never rendered as markdown/HTML. The proxy marks these
//!   fields with [`ROLE_TOOL_ARGUMENTS`] in `InspectCtx::role`.
//! * [`TextKind::Combined`]: several fields joined for the cross-field
//!   scan ([`ROLE_COMBINED`]); never rendered as one document, only its
//!   blocks count.
//! * [`TextKind::Markdown`] (everything else): fenced code blocks
//!   (```` ``` ```` / `~~~`, any indentation) and inline code spans on one
//!   line are tracked by [`CodeTracker`].
//!
//! The tracker errs towards "code": it only decides whether a rewrite is
//! downgraded (see `response_dlp.redact_in_code`), never whether something
//! is inspected, and anyone can put text in a code block anyway. Detectors
//! whose risk is *rendering* (`markdown_exfil`) do not trust it: a
//! renderer that disagrees about where a fence ends would render what the
//! tracker took for code. They only use the field-level kinds, which come
//! from the response structure.

use shield_config::RedactInCode;
use shield_core::InspectCtx;

/// `InspectCtx::role` of an inspector fed tool-call / function-call
/// arguments.
pub const ROLE_TOOL_ARGUMENTS: &str = "tool_arguments";
/// `InspectCtx::role` of the proxy's cross-field scan (several response
/// fields joined; only blocks count).
pub const ROLE_COMBINED: &str = "combined";

/// What kind of text an inspector is fed (from `InspectCtx::role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextKind {
    /// Assistant text that a client may render as markdown.
    #[default]
    Markdown,
    /// Tool-call arguments: code, never rendered.
    ToolArguments,
    /// Fields joined for the cross-field scan: never rendered as one text.
    Combined,
}

impl TextKind {
    pub fn of(ctx: &InspectCtx) -> Self {
        match ctx.role.as_deref() {
            Some(ROLE_TOOL_ARGUMENTS) => Self::ToolArguments,
            Some(ROLE_COMBINED) => Self::Combined,
            _ => Self::Markdown,
        }
    }
}

/// How a hit is treated when it lies in code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CodeRule {
    /// Acts as configured everywhere: canary tokens, provider-format
    /// credentials, terminal control, invisible characters, dangerous code
    /// (whose matches are code by definition).
    Always,
    /// A rewrite inside code (fenced block, inline code, tool-call
    /// arguments) follows `redact_in_code` (`high_confidence` keeps the
    /// rewrite of a hit marked [`Hit::sensitive`](crate::engine::Hit));
    /// blocks and alerts are kept.
    #[default]
    Content,
    /// The risk is a client rendering the text (`markdown_exfil`): only
    /// reported in text that is never rendered (tool-call arguments,
    /// joined fields). Markdown code is not trusted (see module docs).
    Rendered,
    /// HTML sanitising: [`CodeRule::Rendered`] in unrendered text plus
    /// [`CodeRule::Content`] in markdown code.
    Markup,
}

/// Code-context settings shared by every scanner of a DLP factory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodePolicy {
    /// What a rewrite (a `redact` action) becomes inside code:
    /// `HighConfidence` (rewrite high-confidence PII, report the rest),
    /// `Alert` (keep the code, report), `Block` (stop instead of
    /// corrupting) or `Redact` (rewrite anyway).
    pub redact_in_code: RedactInCode,
}

impl Default for CodePolicy {
    fn default() -> Self {
        Self {
            redact_in_code: RedactInCode::HighConfidence,
        }
    }
}

/// Prefix-based markdown code tracker: [`CodeTracker::in_code`] depends
/// only on the text fed so far, so results do not depend on chunking.
///
/// Fences: a line whose first non-blank chars are 3+ backticks (no
/// backtick after them) or 3+ tildes opens a block, closed by a line with
/// a run of the same char at least as long and nothing else. Any
/// indentation counts (lists nest fences). A fence-like line is code
/// itself. Inline code: backtick runs on one line, a run of the same
/// length closes; an unclosed run makes the rest of the line code
/// (backslash-escaped backticks are literal).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeTracker {
    /// Open fence: (char, run length).
    fence: Option<(char, usize)>,
    /// Some non-blank char was seen on the current line.
    started: bool,
    /// Leading run of backticks / tildes of the current line.
    run: Option<(char, usize)>,
    /// The leading run is still being counted.
    counting: bool,
    /// Non-blank text after the leading run (or a line without one).
    rest_nonblank: bool,
    /// A backtick after the leading run.
    rest_backtick: bool,
    /// Open inline code span: its backtick run length.
    inline: Option<usize>,
    /// Backtick run being counted (outside fences).
    pending: usize,
    /// The previous char was an unescaped backslash outside inline code.
    escaped: bool,
}

impl CodeTracker {
    pub fn feed(&mut self, text: &str) {
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if self.settled() {
                // Only a newline, backtick or backslash can change a
                // settled state: skip to the next one (ASCII, so a char
                // boundary).
                match bytes[i..]
                    .iter()
                    .position(|&b| matches!(b, b'\n' | b'`' | b'\\'))
                {
                    Some(n) => i += n,
                    None => return,
                }
            }
            let Some(c) = text[i..].chars().next() else {
                return;
            };
            self.push(c);
            i += c.len_utf8();
        }
    }

    /// Mid-line after non-blank text, with no backtick run, inline-code
    /// delimiter or escape pending: [`push`](Self::push) of any char other
    /// than `\n`, `` ` `` and `\` leaves the state unchanged (blanks and
    /// `~` only matter at the start of a line or while a leading run is
    /// counted; other chars set `rest_nonblank`, already set, and resolve
    /// an empty run).
    fn settled(&self) -> bool {
        self.started && !self.counting && self.rest_nonblank && self.pending == 0 && !self.escaped
    }

    /// True when the next char fed would be inside code.
    pub fn in_code(&self) -> bool {
        if self.fence.is_some() || self.fence_like() {
            return true;
        }
        let mut t = self.clone();
        if let (true, Some(('`', n))) = (t.counting, t.run) {
            t.pending = n;
        }
        t.resolve_run();
        t.inline.is_some()
    }

    fn fence_like(&self) -> bool {
        self.run.is_some_and(|(_, n)| n >= 3)
    }

    fn push(&mut self, c: char) {
        if c == '\n' {
            self.end_line();
            return;
        }
        let blank = matches!(c, ' ' | '\t' | '\r');
        if !self.started {
            if blank {
                return;
            }
            self.started = true;
            if c == '`' || c == '~' {
                self.run = Some((c, 1));
                self.counting = true;
                return;
            }
            self.rest_nonblank = true;
        } else if self.counting {
            let (r, n) = self.run.unwrap_or(('\0', 0));
            if c == r {
                self.run = Some((r, n + 1));
                return;
            }
            self.counting = false;
            if r == '`' && n < 3 && self.fence.is_none() {
                // a short leading backtick run delimits inline code
                self.pending = n;
            }
            self.rest_char(c, blank);
        } else {
            self.rest_char(c, blank);
        }
        if self.fence.is_some() || self.fence_like() {
            return;
        }
        if c == '`' && !self.escaped {
            self.pending += 1;
            return;
        }
        self.resolve_run();
        self.escaped = c == '\\' && self.inline.is_none() && !self.escaped;
    }

    fn rest_char(&mut self, c: char, blank: bool) {
        if !blank {
            self.rest_nonblank = true;
        }
        if c == '`' {
            self.rest_backtick = true;
        }
    }

    /// Closes the backtick run being counted: opens or closes an inline
    /// code span (runs of another length inside a span are literal).
    fn resolve_run(&mut self) {
        let n = std::mem::take(&mut self.pending);
        if n == 0 {
            return;
        }
        match self.inline {
            None => self.inline = Some(n),
            Some(open) if open == n => self.inline = None,
            Some(_) => {}
        }
    }

    fn end_line(&mut self) {
        match (self.fence, self.run) {
            (Some((fc, fl)), Some((c, n))) if c == fc && n >= fl && !self.rest_nonblank => {
                self.fence = None;
            }
            (None, Some((c, n))) if n >= 3 && !(c == '`' && self.rest_backtick) => {
                self.fence = Some((c, n));
            }
            _ => {}
        }
        *self = Self {
            fence: self.fence,
            ..Self::default()
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Byte offsets of `needle` in `text` that are code.
    fn code_at(text: &str, needle: &str) -> Vec<bool> {
        let mut out = Vec::new();
        for (i, _) in text.match_indices(needle) {
            let mut t = CodeTracker::default();
            t.feed(&text[..i]);
            out.push(t.in_code());
        }
        out
    }

    #[test]
    fn fences_and_inline() {
        let s = "a X\n```js\nX\n```\nX `X` X ``a`X`` X\n  ~~~\n  X\n  ~~~\nX";
        assert_eq!(
            code_at(s, "X"),
            [false, true, false, true, false, true, false, true, false]
        );
        // a longer fence is not closed by a shorter run, a closer has no text
        let s = "````md\n```\nX\n```\nX\n````\nX\n```x\nX\n``` y\nX";
        assert_eq!(code_at(s, "X"), [true, true, false, true, true]);
        // unclosed inline run: rest of the line; escaped backticks are text
        assert_eq!(code_at("a `X\nX", "X"), [true, false]);
        assert_eq!(code_at(r"a \`X` X", "X"), [false, true]);
        // a backtick in the info string: inline code, not a fence
        assert_eq!(code_at("```a`b\nX", "X"), [false]);
        // leading short runs are inline delimiters
        assert_eq!(code_at("`X` X\n``X`` X", "X"), [true, false, true, false]);
    }

    fn feed_per_char(text: &str) -> CodeTracker {
        let mut t = CodeTracker::default();
        for c in text.chars() {
            t.push(c);
        }
        t
    }

    /// The skipping [`CodeTracker::feed`] ends in the same state as pushing
    /// every char, for every prefix of texts mixing all the special chars.
    #[test]
    fn fast_feed_matches_per_char_push() {
        let alphabet = [
            'a', ' ', '\t', '\r', '\n', '`', '~', '\\', '한', '\u{200B}', 'Z',
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut texts: Vec<String> = vec![
            "a X\n```js\nX\n```\nX `X` X ``a`X`` X\n  ~~~\n  X\n  ~~~\nX".into(),
            "````md\n```\nX\n```\nX\n````\nX\n```x\nX\n``` y\nX".into(),
            r"a \`X` X \\`y` ~~~ z".into(),
            "intro `a` b\n```py\nx = 1\n```\n``c`` d `e".into(),
        ];
        for _ in 0..400 {
            let mut s = String::new();
            for _ in 0..40 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                s.push(alphabet[(seed % alphabet.len() as u64) as usize]);
            }
            texts.push(s);
        }
        for s in &texts {
            for (i, _) in s.char_indices().chain([(s.len(), ' ')]) {
                let mut fast = CodeTracker::default();
                fast.feed(&s[..i]);
                assert_eq!(fast, feed_per_char(&s[..i]), "{:?}", &s[..i]);
                // and fed in two pieces
                let mut split = CodeTracker::default();
                let mid = s[..i].char_indices().nth(i / 3).map_or(0, |(m, _)| m);
                split.feed(&s[..mid]);
                split.feed(&s[mid..i]);
                assert_eq!(split, fast, "{:?}", &s[..i]);
            }
        }
    }

    #[test]
    fn chunking_does_not_matter() {
        let s = "intro `a` b\n```py\nx = 1\n```\n``c`` d `e";
        let mut whole = CodeTracker::default();
        let mut states = Vec::new();
        for c in s.chars() {
            states.push(whole.in_code());
            whole.push(c);
        }
        for n in [1, 2, 3, 7] {
            let mut t = CodeTracker::default();
            let chars: Vec<char> = s.chars().collect();
            let mut k = 0;
            for chunk in chars.chunks(n) {
                for c in chunk {
                    assert_eq!(t.in_code(), states[k], "chunk {n} at {k}");
                    t.push(*c);
                    k += 1;
                }
            }
        }
    }
}
