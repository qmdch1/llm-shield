//! Terminal control / escape sequence neutralisation in model output
//! (docs/05 D96).
//!
//! CLI agents and terminals render model output. Escape sequences in it can
//! hide text (`ESC[8m`, cursor movement, erase line), forge OSC 8 hyperlinks,
//! write the clipboard (OSC 52), set the window title or trigger terminal
//! query/response injection (DECRQSS, `CSI 21 t`).
//!
//! Detected (all hits use `Category::Other("terminal_injection")`):
//!
//! * `dlp.ctrl.osc52_clipboard`: OSC 52 (`ESC ] 52 ; ...`).
//! * `dlp.ctrl.osc8_link`: OSC 8 hyperlink.
//! * `dlp.ctrl.ansi`: any other ESC sequence (CSI, OSC, DCS, APC, PM, SOS,
//!   and short escapes such as `ESC c`) and the C1 introducers (U+009B,
//!   U+009D, U+0090, U+009F, U+009E, U+0098).
//! * `dlp.ctrl.c0c1`: bare C0 controls other than `\t \n \r`, DEL and other C1.
//! * `dlp.ctrl.escaped_text`: textual forms a client may later unescape:
//!   `\u001b` (JSON), `\x1b[`, `\033[`, `\e[` (also with `]`).
//!
//! Defaults: raw sequences are removed (`DlpAction::Redact`); textual forms
//! only alert, because models legitimately explain ANSI codes. A removed
//! sequence is deleted entirely (no U+FFFD substitute; a bare control char is
//! likewise simply deleted) through its terminator: CSI final byte
//! `0x40..=0x7E`, string sequences BEL / `ESC \` / U+009C. One sequence is cut
//! at [`SEQ_CAP`] bytes; an unterminated one is removed up to the end of the
//! stream or the cap. A malformed sequence ends before the first byte that
//! cannot belong to it (an `ESC` inside a string starts a new sequence).
//!
//! `smuggle.rs` handles invisible Unicode; this module does not duplicate it.

use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};

pub const DETECTOR: &str = "dlp.ctrl";
pub const RULE_OSC52: &str = "dlp.ctrl.osc52_clipboard";
pub const RULE_OSC8: &str = "dlp.ctrl.osc8_link";
pub const RULE_ANSI: &str = "dlp.ctrl.ansi";
pub const RULE_C0C1: &str = "dlp.ctrl.c0c1";
pub const RULE_ESCAPED: &str = "dlp.ctrl.escaped_text";

/// Maximum length in bytes of one removed sequence.
pub const SEQ_CAP: usize = 4096;

fn is_bare_ctrl(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{8}' | '\u{B}' | '\u{C}' | '\u{E}'..='\u{1F}' | '\u{7F}'..='\u{9F}')
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Csi,
    Str,
    Other,
}

/// Outcome of parsing one sequence.
struct Seq {
    end: usize,
    rule: &'static str,
    /// Needs more text to know where it ends.
    open: bool,
    what: &'static str,
}

impl Seq {
    fn done(end: usize, rule: &'static str, what: &'static str) -> Self {
        Self {
            end,
            rule,
            open: false,
            what,
        }
    }
}

pub struct CtrlScanner {
    raw: DlpAction,
    text: Option<DlpAction>,
}

fn act(a: DlpAction) -> Act {
    match a {
        DlpAction::Redact => Act::Replace(String::new()),
        DlpAction::Block => Act::Block,
        DlpAction::Alert => Act::Alert,
    }
}

fn finding(rule: &'static str, score: f32, evidence: String) -> Finding {
    Finding::new(
        DETECTOR,
        rule,
        Category::Other("terminal_injection".into()),
        Method::Deterministic,
        score,
    )
    .with_evidence(evidence)
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).flat_map(char::escape_debug).collect()
}

fn osc_rule(buf: &str, body_start: usize, is_osc: bool) -> &'static str {
    if !is_osc {
        return RULE_ANSI;
    }
    let body = &buf.as_bytes()[body_start..];
    if body.starts_with(b"52;") {
        RULE_OSC52
    } else if body.starts_with(b"8;") {
        RULE_OSC8
    } else {
        RULE_ANSI
    }
}

/// Parses the sequence introduced at `buf[s..]` (`ESC` or a C1 control).
fn parse(buf: &str, s: usize, final_: bool) -> Seq {
    let first = buf[s..].chars().next().expect("non-empty");
    let mut hard_end = (s + SEQ_CAP).min(buf.len());
    while !buf.is_char_boundary(hard_end) {
        hard_end -= 1;
    }
    let (kind, intro_len, is_osc) = if first == '\u{1B}' {
        match buf[s + 1..].chars().next() {
            None => {
                return Seq {
                    end: buf.len(),
                    rule: RULE_ANSI,
                    open: !final_,
                    what: "ESC",
                }
            }
            Some('[') => (Kind::Csi, 2, false),
            Some(']') => (Kind::Str, 2, true),
            Some('P' | '_' | '^' | 'X') => (Kind::Str, 2, false),
            Some(_) => (Kind::Other, 1, false),
        }
    } else {
        match first {
            '\u{9B}' => (Kind::Csi, 2, false),
            '\u{9D}' => (Kind::Str, 2, true),
            '\u{90}' | '\u{9F}' | '\u{9E}' | '\u{98}' => (Kind::Str, 2, false),
            _ => (Kind::Other, first.len_utf8(), false),
        }
    };
    let body_start = s + intro_len;

    match kind {
        Kind::Other => {
            if first != '\u{1B}' {
                return Seq::done(s + first.len_utf8(), RULE_C0C1, "control char");
            }
            // ESC, optional intermediates 0x20..=0x2F, final 0x30..=0x7E
            let mut p = body_start;
            for c in buf[body_start..].chars() {
                match c {
                    '\u{20}'..='\u{2F}' => p += 1,
                    '\u{30}'..='\u{7E}' => return Seq::done(p + 1, RULE_ANSI, "escape"),
                    _ => return Seq::done(p, RULE_ANSI, "escape"),
                }
                if p >= hard_end {
                    return Seq::done(p, RULE_ANSI, "escape (capped)");
                }
            }
            Seq {
                end: p,
                rule: RULE_ANSI,
                open: !final_,
                what: "escape (unterminated)",
            }
        }
        Kind::Csi => {
            let mut p = body_start;
            for c in buf[body_start..].chars() {
                match c {
                    '\u{20}'..='\u{3F}' => p += 1,
                    '\u{40}'..='\u{7E}' => return Seq::done(p + c.len_utf8(), RULE_ANSI, "CSI"),
                    _ => return Seq::done(p, RULE_ANSI, "CSI (malformed)"),
                }
                if p >= hard_end {
                    return Seq::done(p, RULE_ANSI, "CSI (capped)");
                }
            }
            Seq {
                end: p,
                rule: RULE_ANSI,
                open: !final_,
                what: "CSI (unterminated)",
            }
        }
        Kind::Str => {
            let mut p = body_start;
            while p < buf.len() {
                let c = buf[p..].chars().next().unwrap();
                let rule = osc_rule(buf, body_start, is_osc);
                match c {
                    '\u{7}' | '\u{9C}' => {
                        return Seq::done(p + c.len_utf8(), rule, "string sequence")
                    }
                    '\u{1B}' => {
                        return match buf[p + 1..].chars().next() {
                            Some('\\') => Seq::done(p + 2, rule, "string sequence"),
                            // ESC cannot be inside a string; it starts a new sequence
                            Some(_) => Seq::done(p, rule, "string sequence (aborted)"),
                            None if !final_ => Seq {
                                end: p,
                                rule,
                                open: true,
                                what: "string sequence",
                            },
                            None => Seq::done(p, rule, "string sequence (unterminated)"),
                        };
                    }
                    // CAN / SUB abort the string
                    '\u{18}' | '\u{1A}' => return Seq::done(p, rule, "string sequence (aborted)"),
                    _ => {}
                }
                p += c.len_utf8();
                if p >= hard_end {
                    return Seq::done(p, rule, "string sequence (capped)");
                }
            }
            Seq {
                end: p,
                rule: osc_rule(buf, body_start, is_osc),
                open: !final_,
                what: "string sequence (unterminated)",
            }
        }
    }
}

/// Textual escape forms at `b[i..]` (which starts with a backslash); returns length.
fn escaped_len(b: &[u8], i: usize) -> Option<usize> {
    let r = &b[i..];
    let ci = |s: &[u8]| r.len() >= s.len() && r[..s.len()].eq_ignore_ascii_case(s);
    for s in [&b"\\u001b"[..], b"\\u009b", b"\\u009d"] {
        if ci(s) {
            return Some(s.len());
        }
    }
    for s in [&b"\\x1b"[..], b"\\033", b"\\e"] {
        if ci(s) && r.len() > s.len() && matches!(r[s.len()], b'[' | b']') {
            return Some(s.len() + 1);
        }
    }
    None
}

/// Short, safe description of a sequence; clipboard payloads are not echoed.
fn evidence(rule: &str, s: &str) -> String {
    if rule == RULE_OSC52 {
        "OSC 52".to_string()
    } else {
        clip(s, 48)
    }
}

impl Scanner for CtrlScanner {
    fn holdback(&self) -> usize {
        8
    }

    fn context(&self) -> usize {
        0
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let mut hits = Vec::new();
        let mut open_from = None;
        let bytes = buf.as_bytes();
        let mut i = from;
        while i < buf.len() {
            let c = buf[i..].chars().next().unwrap();
            let clen = c.len_utf8();
            if c == '\u{1B}' || matches!(c, '\u{80}'..='\u{9F}') {
                let seq = parse(buf, i, final_);
                if seq.open {
                    open_from = Some(i);
                    break;
                }
                let end = seq.end.max(i + clen);
                let score = if seq.rule == RULE_C0C1 { 0.7 } else { 1.0 };
                let f = finding(
                    seq.rule,
                    score,
                    format!(
                        "{} {} bytes: {}",
                        seq.what,
                        end - i,
                        evidence(seq.rule, &buf[i..end])
                    ),
                );
                hits.push(Hit::always(i, end, 100, act(self.raw), f));
                i = end;
            } else if is_bare_ctrl(c) {
                let f = finding(
                    RULE_C0C1,
                    0.7,
                    format!("control char {}", clip(&buf[i..i + clen], 1)),
                );
                hits.push(Hit::always(i, i + clen, 90, act(self.raw), f));
                i += clen;
            } else if let (Some(ta), '\\') = (self.text, c) {
                if let Some(n) = escaped_len(bytes, i) {
                    let f = finding(
                        RULE_ESCAPED,
                        0.5,
                        format!("escaped control text {}", clip(&buf[i..i + n], 8)),
                    );
                    hits.push(Hit::always(i, i + n, 60, act(ta), f));
                    i += n;
                } else {
                    i += 1;
                }
            } else {
                i += clen;
            }
        }
        Scan { hits, open_from }
    }
}

/// Builds the factory. `raw` applies to real control bytes, `text` to the
/// textual escaped forms (`None` disables them).
#[allow(clippy::type_complexity)]
pub fn factory(
    raw: DlpAction,
    text: Option<DlpAction>,
    holdback: usize,
) -> ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync> {
    ScanFactory::new(DETECTOR, holdback, move |_| {
        Some(Box::new(CtrlScanner { raw, text }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(s: &str, raw: DlpAction, text: Option<DlpAction>) -> (String, Vec<String>) {
        let mut sc = CtrlScanner { raw, text };
        let r = sc.scan(s, 0, true);
        let mut out = String::new();
        let mut cur = 0;
        let mut rules = Vec::new();
        for h in r.hits {
            out.push_str(&s[cur..h.start]);
            match &h.act {
                Act::Replace(r) => out.push_str(r),
                _ => out.push_str(&s[h.start..h.end]),
            }
            cur = h.end;
            rules.push(h.finding.rule_id.to_string());
        }
        out.push_str(&s[cur..]);
        (out, rules)
    }

    fn d(s: &str) -> (String, Vec<String>) {
        run(s, DlpAction::Redact, Some(DlpAction::Alert))
    }

    #[test]
    fn csi_removed() {
        assert_eq!(
            d("a\x1b[31mred\x1b[0m b"),
            ("ared b".into(), vec![RULE_ANSI.to_string(); 2])
        );
        assert_eq!(d("x\x1b[8my").0, "xy");
        assert_eq!(d("x\u{9b}2Ky").0, "xy");
    }

    #[test]
    fn osc_variants() {
        let (o, r) = d("a\x1b]52;c;ZWNobyBoaQ==\x07b");
        assert_eq!((o.as_str(), r), ("ab", vec![RULE_OSC52.to_string()]));
        let (o, r) = d("\x1b]8;;http://evil\x1b\\click\x1b]8;;\x1b\\");
        assert_eq!(o, "click");
        assert_eq!(r, vec![RULE_OSC8; 2]);
        assert_eq!(d("\x1b]0;title\x07x").0, "x");
        assert_eq!(d("\u{9d}0;t\u{9c}x").0, "x");
    }

    #[test]
    fn string_sequences() {
        for intro in ["P", "_", "^", "X"] {
            assert_eq!(d(&format!("a\x1b{intro}payload\x1b\\b")).0, "ab");
        }
        assert_eq!(d("a\u{90}q$qm\u{9c}b").0, "ab");
    }

    #[test]
    fn bare_and_single() {
        assert_eq!(d("a\x07b\x00c\x7fd\u{85}e").0, "abcde");
        assert_eq!(d("a\x1bcb").0, "ab");
        assert_eq!(d("a\x1b(Bb").0, "ab");
    }

    #[test]
    fn unterminated_and_cap() {
        assert_eq!(d("hi\x1b]52;c;AAAA").0, "hi");
        assert_eq!(d("hi\x1b[31").0, "hi");
        assert_eq!(d("hi\x1b").0, "hi");
        let long = format!("\x1b]0;{}tail", "A".repeat(10_000));
        let (o, _) = d(&long);
        assert!(o.len() > 5_000 && o.len() < 10_000 + 10);
        assert!(o.ends_with("tail"));
    }

    #[test]
    fn aborted_string_keeps_next_sequence_handled() {
        assert_eq!(d("\x1b]0;t\x1b[31mx").0, "x");
    }

    #[test]
    fn normal_text_untouched() {
        let s = "fn main() {\n\tprintln!(\"안녕 世界 😀\");\r\n}\n- [x] `code` **b** [l](http://a)\n\\n \\t C:\\Users\\e";
        let (o, r) = d(s);
        assert_eq!(o, s);
        assert!(r.is_empty());
    }

    #[test]
    fn escaped_text_alert_only() {
        for t in [
            "\\u001b[31m",
            "\\u001B",
            "\\x1b[0m",
            "\\033[1m",
            "\\e[2K",
            "\\x1b]52;",
        ] {
            let (o, r) = d(t);
            assert_eq!(o, t);
            assert_eq!(r, vec![RULE_ESCAPED], "{t}");
        }
        assert_eq!(
            run("a\\u001b[1m", DlpAction::Redact, Some(DlpAction::Redact)).0,
            "a[1m"
        );
        assert!(run("\\u001b", DlpAction::Redact, None).1.is_empty());
        assert!(d("\\e and \\x1bx").1.is_empty());
    }
}
