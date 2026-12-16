//! Other written forms of values with a definite shape: base64 (standard
//! and URL-safe alphabet, with or without padding), base32 (RFC 4648, in
//! either case), hexadecimal, Ascii85 between its `<~` `~>` marks,
//! percent-escapes (all of a value or some of its chars), one character
//! per blank (`s k - a n t ...`, also one per line), the reversed text and
//! ROT13.
//!
//! [`find`] lists the runs of `buf[from..]` that may hold such a form
//! together with their decoded text; the secret scanner, the PII finder
//! and the leak check read that text with the rules of the plain text and
//! report a match on the encoded run, with the action of the plain value.
//!
//! What a match covers: the whole run, up to [`HOLD_CHARS`] chars; in a
//! longer run the chars that encode the value ([`Map::Scaled`]), so that
//! the result does not depend on how a stream cut the run. Percent-escapes
//! and the one-to-one readings always map back to the chars of the value.
//!
//! Bounded work:
//!
//! * base64 and base32 runs need [`MIN_B64`] chars, hex runs [`MIN_HEX`]; a
//!   run is first decoded over [`SAMPLE`] chars at each of its alignments
//!   (four for base64, two for hex, eight for base32), and only an
//!   alignment whose sample is text (UTF-8 without control characters) is
//!   decoded to the end of the run. Images, digests, UUIDs, ids and random
//!   base64 decode to bytes that are not text and are dropped after the
//!   sample (one more is taken every [`MAX_RUN`] chars);
//! * decoded text is searched again for two more encoded layers at most
//!   ([`MAX_DEPTH`]), at the first alignment that gives text there; the
//!   joined, reversed and ROT13 readings are made of the original text
//!   only;
//! * reversed text is read only on lines that hold the reversed form of a
//!   key prefix or of `://` / `PRIVATE KEY` ([`REVERSED_MARKS`]), and only
//!   [`MAX_LINE`] chars of such a line; ROT13 likewise on tokens that start
//!   with the ROT13 form of a key prefix or of a URL scheme;
//! * every [`CHECK_EVERY`] candidates the job budget is checked
//!   ([`shield_core::budget`]); once it is spent the remaining runs are
//!   not decoded (the caller reports the spent budget).
//!
//! Streaming: a text that ends in a run of encoding characters, or in a
//! run of one-character tokens, is held until the run ends, for at most
//! [`HOLD_CHARS`] chars ([`hold_from`]). Of a longer run the last
//! [`HOLD_CHARS`] chars stay held, so consecutive windows overlap by that
//! much and a value of up to [`HOLD_CHARS`] encoded chars is whole in at
//! least one of them; every window is decoded at each alignment, so the
//! place of the cut does not matter. A private key written in an encoded
//! or reversed form is held from its header until its footer, like a plain
//! one.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};

/// Shortest base64 or base32 run decoded (16 chars = 12 / 10 bytes).
pub(crate) const MIN_B64: usize = 16;
/// Shortest hexadecimal run decoded (24 digits = 12 bytes). Shorter runs
/// hold no value but a 10- or 11-digit number: `MIN_HEX_DIGITS`.
pub(crate) const MIN_HEX: usize = 24;
/// Shortest hexadecimal run decoded when every byte of it is an ASCII
/// digit or a hyphen (a phone or business number: 10 bytes).
const MIN_HEX_DIGITS: usize = 20;
/// Shortest base64 run that is decoded when its text is a number (digits
/// and hyphens): 11 digits, a mobile phone number.
const MIN_B64_DIGITS: usize = 15;
/// Fewest one-character tokens read as one joined value.
pub(crate) const MIN_SPACED: usize = 16;
/// Chars between two samples of a run that did not start with text.
pub(crate) const MAX_RUN: usize = 16 * 1024;
/// Chars of a line read reversed.
pub(crate) const MAX_LINE: usize = 4096;
/// Chars decoded per alignment before deciding whether a run is text.
pub(crate) const SAMPLE: usize = 32;
/// Encoded layers read (a base64 value inside base64 is the second).
pub(crate) const MAX_DEPTH: u8 = 3;
/// Longest run of encoding characters (or one-character tokens) at the
/// end of a stream that is held until it ends, and the chars of a longer
/// run that stay held (see the module docs).
pub(crate) const HOLD_CHARS: usize = 4096;
/// Candidates decoded between two budget checks.
const CHECK_EVERY: usize = 64;
/// Longest reversed private key block (reversed footer to header).
const PEM_CAP: usize = 16 * 1024;
/// Chars of a run before the scanned part that are decoded with it, so
/// that a keyword or a digit before a value is seen (the scanners keep 64
/// chars of released text).
const LOOK_BEHIND: usize = 64;
/// Plain chars before an encoded run that are read with its text: a label
/// (`password: `, `계좌번호 `) counts as it does for the plain value.
const CONTEXT: usize = 48;

/// How a candidate was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    Base64,
    Base32,
    Hex,
    Ascii85,
    /// Percent-escapes, all or some chars.
    Percent,
    /// One character per blank or per line.
    Spaced,
    Reversed,
    Rot13,
}

impl Form {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Form::Base64 => "base64",
            Form::Base32 => "base32",
            Form::Hex => "hex",
            Form::Ascii85 => "ascii85",
            Form::Percent => "percent",
            Form::Spaced => "letter-spaced",
            Form::Reversed => "reversed",
            Form::Rot13 => "rot13",
        }
    }
}

/// Which forms to look for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Forms {
    /// base64, base32, hexadecimal, Ascii85 and percent-escapes.
    pub encoded: bool,
    pub spaced: bool,
    /// Reversed and ROT13 text.
    pub reversed: bool,
    /// Encoded layers above this text (0: the original text).
    pub depth: u8,
}

/// How the decoded text maps back to the source.
#[derive(Debug, Clone)]
pub(crate) enum Map {
    /// A match is reported on the whole run.
    Run,
    /// Every char from source byte `first` on holds `bits` bits of the
    /// text: a match is reported on the chars that encode it.
    Scaled { first: usize, bits: usize },
    /// The source byte range of every byte of the text.
    Bytes(Vec<(usize, usize)>),
}

/// One candidate: the run `start..end` of the scanned text and its
/// decoded text.
#[derive(Debug, Clone)]
pub(crate) struct Decoded {
    pub start: usize,
    pub end: usize,
    pub form: Form,
    pub text: String,
    /// The run is text as a whole (no byte of it was left out).
    pub whole: bool,
    pub map: Map,
    /// The run starts before the scanned part (no label before it).
    cut: bool,
}

impl Decoded {
    /// The source range of `text[s..e]` (`s < e`).
    pub(crate) fn source(&self, s: usize, e: usize) -> (usize, usize) {
        match &self.map {
            Map::Run => (self.start, self.end),
            Map::Scaled { first, bits } => (
                first + s * 8 / bits,
                (first + (e * 8).div_ceil(*bits)).min(self.end),
            ),
            Map::Bytes(m) => {
                let (a, b) = (m[s], m[e - 1]);
                (a.0.min(b.0), a.1.max(b.1))
            }
        }
    }

    /// Whether every match is reported on the whole run.
    pub(crate) fn on_run(&self) -> bool {
        matches!(self.map, Map::Run)
    }

    /// Whether the run was decoded (and is not a one-to-one reading of the
    /// original text).
    pub(crate) fn encoded(&self) -> bool {
        !matches!(self.form, Form::Spaced | Form::Reversed | Form::Rot13)
    }

    /// End of the source text that the match `s..e` (reach `reach`, in
    /// `text`) depended on: the end of the buffer (`len`) while the run is
    /// still being written and the match may grow with it.
    pub(crate) fn reach(&self, e: usize, reach: usize, len: usize) -> usize {
        match self.map {
            Map::Scaled { .. } if self.end < len || reach + 4 < self.text.len() => e,
            Map::Bytes(_)
                if self.form == Form::Percent
                    && (self.end < len || reach + 4 < self.text.len()) =>
            {
                e
            }
            _ => self.end.max(e),
        }
    }

    /// The decoded text after the plain text before its run (at most
    /// [`CONTEXT`] chars), and where it starts: a label there counts as it
    /// does for a plain value.
    pub(crate) fn with_context(&self, buf: &str) -> (String, usize) {
        if self.cut {
            return (self.text.clone(), 0);
        }
        let before = crate::util::look_back(buf, self.start, CONTEXT);
        let mut s = String::with_capacity(before.len() + 1 + self.text.len());
        s.push_str(before);
        if before.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '+' | '/')) {
            s.push(' ');
        }
        let at = s.len();
        s.push_str(&self.text);
        (s, at)
    }
}

/// Result of [`find`].
#[derive(Debug, Default)]
pub(crate) struct Found {
    pub list: Vec<Decoded>,
    /// Start of a reversed private key whose end has not arrived yet.
    pub open_from: Option<usize>,
}

const C_B64: u8 = 1;
const C_BLANK: u8 = 2;
const C_GRAPH: u8 = 4;

/// Byte classes: base64 char (either alphabet), blank, ASCII graphic.
static CLS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        let mut v = 0;
        if c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_') {
            v |= C_B64;
        }
        if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
            v |= C_BLANK;
        }
        if c.is_ascii_graphic() {
            v |= C_GRAPH;
        }
        t[b] = v;
        b += 1;
    }
    t
};

#[inline]
fn class(b: u8) -> u8 {
    CLS[b as usize]
}

#[inline]
fn b64_val(b: u8) -> Option<u8> {
    Some(match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

#[inline]
fn is_b64(b: u8) -> bool {
    class(b) & C_B64 != 0
}

/// Chars of a run that [`hold_from`] keeps open: the base64 alphabets,
/// padding and the dot of a JWT.
#[inline]
fn is_run_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '-' | '=' | '.')
}

/// Lenient base64: both alphabets, padding and a trailing partial group
/// ignored. `s` holds base64 characters only.
fn b64_decode(s: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in s {
        let Some(v) = b64_val(b) else { break };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
}

fn hex_decode(s: &[u8], out: &mut Vec<u8>) {
    out.clear();
    for p in s.as_chunks::<2>().0 {
        let hi = (p[0] as char).to_digit(16);
        let lo = (p[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push((h * 16 + l) as u8),
            _ => break,
        }
    }
}

/// Base32 (RFC 4648) value of a char, in either case.
#[inline]
fn b32_val(b: u8) -> Option<u8> {
    Some(match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a',
        b'2'..=b'7' => b - b'2' + 26,
        _ => return None,
    })
}

/// Lenient base32 (a trailing partial group is ignored).
fn b32_decode(s: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in s {
        let Some(v) = b32_val(b) else { break };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
}

/// Ascii85 without its marks: groups of five chars (`z` is four zero
/// bytes), blanks ignored. `false` when a char is not of the alphabet.
fn a85_decode(s: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    let mut acc: u64 = 0;
    let mut n = 0u32;
    for &b in s {
        match b {
            b' ' | b'\t' | b'\n' | b'\r' => {}
            b'z' if n == 0 => out.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                acc = acc * 85 + u64::from(b - b'!');
                n += 1;
                if n == 5 {
                    let Ok(v) = u32::try_from(acc) else {
                        return false;
                    };
                    out.extend_from_slice(&v.to_be_bytes());
                    (acc, n) = (0, 0);
                }
            }
            _ => return false,
        }
    }
    if n > 1 {
        let v = (n..5).fold(acc, |a, _| a * 85 + 84);
        let Ok(v) = u32::try_from(v) else {
            return false;
        };
        out.extend_from_slice(&v.to_be_bytes()[..n as usize - 1]);
    }
    n != 1
}

fn control(c: char) -> bool {
    c.is_control() && !matches!(c, '\t' | '\n' | '\r')
}

/// Most bytes of a UTF-8 sequence that a cut can leave at either end.
const CUT_BYTES: usize = 3;

/// Leading continuation bytes of a run cut inside a char (by a stream, or
/// by the replacement of a value before it).
fn cut_prefix(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .take(CUT_BYTES)
        .take_while(|&&b| b & 0xC0 == 0x80)
        .count()
}

/// Whether a sample decoded from the start of a run is text all the way
/// (a run of text gives text from its first byte on, or from the first
/// whole char of a run that starts inside one).
fn sample_is_text(bytes: &[u8]) -> bool {
    let bytes = &bytes[cut_prefix(bytes)..];
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        // up to three bytes of a multi-byte char may be cut at the end
        Err(e) if bytes.len() - e.valid_up_to() <= CUT_BYTES && e.error_len().is_none() => {
            std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or("")
        }
        Err(_) => return false,
    };
    !s.is_empty() && !s.chars().any(control)
}

/// `bytes` as text of the same length: every byte that is not part of a
/// valid UTF-8 char, and every control character, becomes a blank, so a
/// byte offset of the text is the offset of the decoded byte. Also whether
/// the bytes were text as a whole (a char cut at either end aside).
fn text_of(bytes: &[u8]) -> (String, bool) {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if !s.chars().any(control) {
            return (s.to_string(), true);
        }
    }
    let lead = cut_prefix(bytes);
    let mut out = String::with_capacity(bytes.len());
    let mut whole = true;
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if control(c) {
                out.extend(std::iter::repeat_n(' ', c.len_utf8()));
                whole = false;
            } else {
                out.push(c);
            }
        }
        let at = out.len();
        let bad = chunk.invalid().len();
        out.extend(std::iter::repeat_n(' ', bad));
        if bad > 0 && at >= lead && at + CUT_BYTES < bytes.len() {
            whole = false;
        }
    }
    (out, whole)
}

/// An encoded run to decode: `run` holds encoding chars only.
struct Run<'a> {
    run: &'a [u8],
    form: Form,
    /// Encoded layers above the text of the run.
    depth: u8,
}

/// The decoded texts of a run: (chars before the first one decoded, text,
/// whether the rest of the run is text as a whole), one per alignment
/// whose sample is text (below the original text: the first such
/// alignment, which bounds nested runs that are text at every alignment).
fn decode_run(r: &Run<'_>, scratch: &mut Vec<u8>, out: &mut Vec<(usize, String, bool)>) {
    let decode: fn(&[u8], &mut Vec<u8>) = match r.form {
        Form::Hex => hex_decode,
        Form::Base32 => b32_decode,
        _ => b64_decode,
    };
    let aligns = match r.form {
        Form::Hex => 2,
        Form::Base32 => 8,
        _ => 4,
    };
    for k in 0..aligns {
        let mut at = k;
        while at + 2 <= r.run.len() {
            let rest = &r.run[at..];
            decode(&rest[..rest.len().min(SAMPLE)], scratch);
            if sample_is_text(scratch) {
                decode(rest, scratch);
                let (text, whole) = text_of(scratch);
                out.push((at, text, whole));
                if r.depth > 0 && whole {
                    return;
                }
                break;
            }
            at += MAX_RUN;
        }
    }
}

/// Reversed key prefixes (`AKIA` is `AIKA`, `ghp_` is `_phg`, ...): a
/// run of base64 chars that ends with one is read reversed. Case-sensitive
/// like the prefixes (a reversed value keeps its case).
pub(crate) const REVERSED_TAILS: &[&str] = &[
    "AIKA",
    "AISA",
    "APGA",
    "ADIA",
    "AORA",
    "APNA",
    "AVNA",
    "APIA", // AWS
    "azIA", // Google API key
    "_phg",
    "_ohg",
    "_uhg",
    "_shg",
    "_rhg",
    "_tap_buhtig", // GitHub
    "-taplg",
    "-ttplg",
    "-trlg",
    "-tdlg",
    "-saolg", // GitLab
    "-axox",
    "-bxox",
    "-exox",
    "-pxox",
    "-rxox",
    "-sxox",
    "-ppax", // Slack
    "_evil_ks",
    "_tset_ks",
    "_evil_kr",
    "_tset_kr",
    "_cehw", // Stripe
    "-ks",
    "Jye",
    "_fh",
    "_mpn",
    "-XPSCOG",
    "_1v_pod",
    "_1v_ood",
    "_1v_rod",
    "0//1",
    "-eliF-yeK-resU-YTTuP", // PuTTY key file
];

/// Reversed prefixes that follow a run of base64 chars (`hvs.` is `.svh`,
/// `AccountKey=` is `=yeKtnuoccA`).
const REVERSED_AFTER: &[&str] = &[
    ".svh",
    ".bvh",
    ".GS",
    ".92ay",
    "=yeKtnuoccA",
    "=gis?",
    "=gis&",
    "==yeKtnuoccA",
];

/// Lines holding one of these are read reversed: `://` reversed (`//:`,
/// connection URLs) and `PRIVATE KEY` reversed (in both cases, as plain
/// headers are found in both). Few and distinctive, so the search runs
/// on its literal prefilter.
pub(crate) const REVERSED_MARKS: &[&str] = &["//:", "YEK ETAVIRP", "yek etavirp"];

/// ROT13 of the ASCII letters of `s`.
pub(crate) fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            c => c,
        })
        .collect()
}

/// Schemes of the connection URL rules: a `://` after the ROT13 form of
/// one marks a ROT13 value.
const URL_SCHEMES: &[&str] = &[
    "postgres",
    "postgresql",
    "mysql",
    "mariadb",
    "mongodb",
    "mongodb+srv",
    "redis",
    "rediss",
    "amqp",
    "amqps",
    "mssql",
    "sqlserver",
    "oracle",
    "http",
    "https",
    "ftp",
    "ftps",
    "sftp",
];

/// Prefixes of values that hold a char outside the base64 alphabet, so
/// that the run of the value starts after them.
const PREFIXES_BEFORE: &[&str] = &[
    "ya29.",
    "hvs.",
    "hvb.",
    "SG.",
    "AccountKey=",
    "?sig=",
    "&sig=",
    "8Q~",
];

fn rot13_list(of: &[&str]) -> Vec<String> {
    of.iter().map(|s| rot13(s)).collect()
}

/// ROT13 forms of [`URL_SCHEMES`].
fn rot13_schemes() -> &'static [String] {
    static H: OnceLock<Vec<String>> = OnceLock::new();
    H.get_or_init(|| rot13_list(URL_SCHEMES))
}

/// ROT13 forms of [`PREFIXES_BEFORE`].
fn rot13_before() -> &'static [String] {
    static H: OnceLock<Vec<String>> = OnceLock::new();
    H.get_or_init(|| rot13_list(PREFIXES_BEFORE))
}

/// The ROT13 forms of the key prefixes of [`REVERSED_TAILS`].
fn rot13_heads() -> &'static [String] {
    static H: OnceLock<Vec<String>> = OnceLock::new();
    H.get_or_init(|| {
        REVERSED_TAILS
            .iter()
            .map(|t| rot13(&t.chars().rev().collect::<String>()))
            // digits only: the plain rule reads it
            .filter(|t| t.bytes().any(|b| b.is_ascii_alphabetic()))
            .collect()
    })
}

/// Patterns of the marks automaton: the reversed marks, `://` and the
/// ROT13 forms of `PRIVATE KEY`. Few and distinctive, so the search runs on
/// its literal prefilter.
fn marks_ac() -> &'static AhoCorasick {
    static A: OnceLock<AhoCorasick> = OnceLock::new();
    A.get_or_init(|| {
        let mut pats: Vec<String> = REVERSED_MARKS.iter().map(|s| s.to_string()).collect();
        pats.push("://".into());
        pats.push(rot13("PRIVATE KEY"));
        pats.push(rot13("private key"));
        AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostFirst)
            .build(pats)
            .expect("marks")
    })
}

/// Marks of the one-to-one readings found in a text ([`marks`]): (start,
/// end) of each occurrence.
#[derive(Debug, Default)]
pub(crate) struct Marks {
    reversed: Vec<(usize, usize)>,
    rot13: Vec<(usize, usize)>,
}

/// Start of the line holding `pos` (not before `floor`, at most
/// [`MAX_LINE`] chars back) and its end (at most [`MAX_LINE`] chars on).
fn line_around(buf: &str, pos: usize, floor: usize) -> (usize, usize) {
    let mut s = pos;
    for (n, (i, c)) in buf[floor..pos].char_indices().rev().enumerate() {
        if c == '\n' || n >= MAX_LINE {
            break;
        }
        s = floor + i;
    }
    let mut e = buf.len();
    for (n, (i, c)) in buf[pos..].char_indices().enumerate() {
        if c == '\n' || n >= MAX_LINE {
            e = pos + i;
            break;
        }
    }
    (s, e)
}

/// `buf[s..e]` reversed char by char, with the source range of every byte.
fn reversed(buf: &str, s: usize, e: usize) -> Decoded {
    let mut text = String::with_capacity(e - s);
    let mut map = Vec::with_capacity(e - s);
    for (i, c) in buf[s..e].char_indices().rev() {
        let (a, b) = (s + i, s + i + c.len_utf8());
        text.push(c);
        for _ in 0..c.len_utf8() {
            map.push((a, b));
        }
    }
    Decoded {
        start: s,
        end: e,
        form: Form::Reversed,
        text,
        whole: true,
        map: Map::Bytes(map),
        cut: false,
    }
}

/// Every mark of a one-to-one reading in `buf[from..]`. The key prefixes
/// are found by [`find`] on its runs.
pub(crate) fn marks(buf: &str, from: usize) -> Marks {
    let mut out = Marks::default();
    for m in marks_ac().find_iter(&buf[from..]) {
        let (s, e) = (from + m.start(), from + m.end());
        match m.pattern().as_usize() {
            i if i < REVERSED_MARKS.len() => out.reversed.push((s, e)),
            i if i == REVERSED_MARKS.len() => {
                // `://:` holds `//:` too (a reversed URL without a user)
                if buf[e..].starts_with(':') {
                    out.reversed.push((s + 1, e + 1));
                }
                let head = &buf[from..s];
                if rot13_schemes().iter().any(|h| ends_with_ci(head, h)) {
                    out.rot13.push((s, e));
                }
            }
            _ => out.rot13.push((s, e)),
        }
    }
    out
}

/// `s` ends with `lower` in any ASCII case.
fn ends_with_ci(s: &str, lower: &str) -> bool {
    let (s, l) = (s.as_bytes(), lower.as_bytes());
    s.len() >= l.len() && s[s.len() - l.len()..].eq_ignore_ascii_case(l)
}

/// The token of non-blank chars around `pos`, at most [`MAX_LINE`] bytes
/// to either side and not before `floor`.
fn token_around(buf: &str, pos: usize, floor: usize) -> (usize, usize) {
    let b = buf.as_bytes();
    let lo = pos.saturating_sub(MAX_LINE).max(floor);
    let hi = (pos + MAX_LINE).min(b.len());
    let mut s = b[lo..pos]
        .iter()
        .rposition(u8::is_ascii_whitespace)
        .map_or(lo, |k| lo + k + 1);
    let mut e = b[pos..hi]
        .iter()
        .position(u8::is_ascii_whitespace)
        .map_or(hi, |k| pos + k);
    while !buf.is_char_boundary(s) {
        s += 1;
    }
    while !buf.is_char_boundary(e) {
        e -= 1;
    }
    (s, e)
}

/// ROT13 readings of the tokens around `marks`; a private key is read from
/// the line of its header to the line of its footer.
fn find_rot13(buf: &str, from: usize, final_: bool, marks: &[(usize, usize)], out: &mut Found) {
    let pem = rot13("private key");
    let mut last_end = from;
    for &(pos, mend) in marks {
        if pos < last_end {
            continue;
        }
        let (s, mut e) = token_around(buf, pos, last_end);
        let mut s = s;
        if buf[pos..mend].eq_ignore_ascii_case(&pem) {
            (s, e) = line_around(buf, pos, last_end);
            let mut cap = (mend + PEM_CAP).min(buf.len());
            while !buf.is_char_boundary(cap) {
                cap -= 1;
            }
            match crate::util::find_ci(&buf[..cap], &pem, mend) {
                Some(p) => e = line_around(buf, p, from).1,
                None if !final_ && buf.len() - s < PEM_CAP => {
                    out.open_from = Some(out.open_from.map_or(s, |o| o.min(s)));
                }
                None => {}
            }
        }
        if e <= s {
            continue;
        }
        last_end = e;
        out.list.push(Decoded {
            start: s,
            end: e,
            form: Form::Rot13,
            text: rot13(&buf[s..e]),
            whole: true,
            map: Map::Scaled { first: s, bits: 8 },
            cut: false,
        });
    }
}

/// Reversed lines of `buf[from..]` around the [`REVERSED_MARKS`]
/// occurrences `marks` (start, end; ascending, found by
/// [`reversed_marks`] or by the caller's own literal search). A reversed
/// private key footer line extends to the line of its reversed header;
/// without one yet, the key is open (`!final_`).
fn find_reversed(buf: &str, from: usize, final_: bool, marks: &[(usize, usize)], out: &mut Found) {
    let mut regions: Vec<(usize, usize)> = Vec::new();
    for &(pos, mend) in marks {
        if pos < from || regions.last().is_some_and(|r| pos < r.1) {
            continue;
        }
        let (s, mut e) = line_around(buf, pos, from);
        if buf[pos..mend].eq_ignore_ascii_case("yek etavirp") {
            // the reversed block starts with the footer and ends with the
            // header: read it whole
            let rest_from = mend;
            let cap = (rest_from + PEM_CAP).min(buf.len());
            let mut cap_b = cap;
            while !buf.is_char_boundary(cap_b) {
                cap_b -= 1;
            }
            match crate::util::find_ci(&buf[..cap_b], "yek etavirp", rest_from) {
                Some(p) => e = line_around(buf, p, from).1,
                None if !final_ && buf.len() - s < PEM_CAP => {
                    out.open_from = Some(out.open_from.map_or(s, |o| o.min(s)));
                }
                None => {}
            }
        }
        regions.push((s, e));
    }
    for (s, e) in regions {
        if e > s {
            out.list.push(reversed(buf, s, e));
        }
    }
}

/// [`is_b64`] with comparisons only (vectorises).
#[inline]
fn b64_cmp(b: u8) -> bool {
    // `|` rather than `||`: no branches
    ((b | 0x20).wrapping_sub(b'a') < 26)
        | (b.wrapping_sub(b'0') < 10)
        | (b == b'+')
        | (b == b'/')
        | (b == b'-')
        | (b == b'_')
}

#[inline]
fn graph_cmp(b: u8) -> bool {
    b.wrapping_sub(0x21) < 94
}

#[inline]
fn blank_cmp(b: u8) -> bool {
    (b == b' ') | (b == b'\t') | (b == b'\n') | (b == b'\r')
}

/// An aligned 8-byte block that may lie inside a run of one-char tokens:
/// graphic chars and blanks only, no two graphic chars side by side, at
/// least two of them.
#[inline]
fn spaced_block(ch: &[u8; 8]) -> bool {
    // quick rejections: non-ASCII bytes, a word in the middle
    if u64::from_le_bytes(*ch) & 0x8080_8080_8080_8080 != 0
        || (graph_cmp(ch[3]) & graph_cmp(ch[4]))
        || (graph_cmp(ch[1]) & graph_cmp(ch[2]))
        || (graph_cmp(ch[5]) & graph_cmp(ch[6]))
    {
        return false;
    }
    let (mut gm, mut km) = (0u8, 0u8);
    for (j, &b) in ch.iter().enumerate() {
        gm |= u8::from(graph_cmp(b)) << j;
        km |= u8::from(blank_cmp(b)) << j;
    }
    (gm | km) == 0xFF && gm & (gm >> 1) == 0 && gm.count_ones() >= 2
}

/// Bytes around a block that [`spaced_block`] accepts that are searched
/// for one-char tokens.
const SPACED_MARGIN: usize = 64;

/// The start of every run of at least [`MIN_B64_DIGITS`] base64 chars in
/// `buf[from..]`, and every one-char token (an ASCII graphic char between
/// blanks, or at either end) when `want_spaced`.
///
/// Both are found from aligned 8-byte blocks: a run of 15 or more base64
/// chars holds a whole block of them, and a run of 15 or more one-char
/// tokens (29 bytes or more) holds a whole block that [`spaced_block`]
/// accepts. The blocks are tested with comparisons only; the text around
/// an accepted block is then read byte by byte.
fn classify(buf: &str, from: usize, want_spaced: bool) -> (Vec<usize>, Vec<usize>) {
    let bytes = &buf.as_bytes()[from..];
    let n = bytes.len();
    let (chunks, _) = bytes.as_chunks::<8>();
    let mut runs = Vec::new();
    let mut covered = 0usize;
    let mut regions: Vec<(usize, usize)> = Vec::new();
    for (ci, ch) in chunks.iter().enumerate() {
        let p = ci * 8;
        let all_b64 = ch.iter().fold(true, |a, &b| a & b64_cmp(b));
        if all_b64 && p >= covered {
            let mut s = p;
            while s > 0 && is_b64(bytes[s - 1]) {
                s -= 1;
            }
            let mut e = p + 8;
            while e < n && is_b64(bytes[e]) {
                e += 1;
            }
            covered = e;
            if e - s >= MIN_B64_DIGITS {
                runs.push(from + s);
            }
        }
        if want_spaced && spaced_block(ch) {
            let (rs, re) = (
                p.saturating_sub(SPACED_MARGIN),
                (p + 8 + SPACED_MARGIN).min(n),
            );
            match regions.last_mut() {
                Some(last) if rs <= last.1 => last.1 = re,
                _ => regions.push((rs, re)),
            }
        }
    }
    let mut singles = Vec::new();
    for (rs, re) in regions {
        for i in rs..re {
            if graph_cmp(bytes[i])
                && (i == 0 || !graph_cmp(bytes[i - 1]))
                && (i + 1 == n || blank_cmp(bytes[i + 1]))
            {
                singles.push(from + i);
            }
        }
    }
    (runs, singles)
}

/// Runs of one-character tokens (`singles`, ascending) separated by one
/// to three blanks with at most one line break, joined. The first char may
/// be glued to punctuation before it (`KEY=A K I A ...`).
fn find_spaced(buf: &str, from: usize, singles: &[usize], out: &mut Found) {
    if singles.len() + 1 < MIN_SPACED {
        return;
    }
    let bytes = buf.as_bytes();
    let gap_ok = |a: usize, b: usize| {
        let gap = &bytes[a + 1..b];
        !gap.is_empty()
            && gap.len() <= 3
            && gap.iter().all(|&c| class(c) & C_BLANK != 0)
            && gap.iter().filter(|&&c| c == b'\n').count() <= 1
    };
    let mut i = 0;
    while i < singles.len() {
        let mut j = i + 1;
        while j < singles.len() && gap_ok(singles[j - 1], singles[j]) {
            j += 1;
        }
        if j - i + 1 < MIN_SPACED {
            i = j;
            continue;
        }
        let mut toks: Vec<usize> = Vec::with_capacity(j - i + 1);
        // a glued first char: the last char of the token before the gap,
        // after punctuation
        let first = singles[i];
        let mut q = first;
        while q > from && first - q < 3 && class(bytes[q - 1]) & C_BLANK != 0 {
            q -= 1;
        }
        if q < first
            && q >= from + 2
            && class(bytes[q - 1]) & C_GRAPH != 0
            && class(bytes[q - 2]) & C_GRAPH != 0
            && !bytes[q - 2].is_ascii_alphanumeric()
            && gap_ok(q - 1, first)
        {
            toks.push(q - 1);
        }
        toks.extend_from_slice(&singles[i..j]);
        if toks.len() >= MIN_SPACED {
            let text: String = toks.iter().map(|&p| bytes[p] as char).collect();
            let map = toks.iter().map(|&p| (p, p + 1)).collect();
            out.list.push(Decoded {
                start: toks[0],
                end: toks[toks.len() - 1] + 1,
                form: Form::Spaced,
                text,
                whole: true,
                map: Map::Bytes(map),
                cut: false,
            });
        }
        i = j;
    }
}

/// The parts of `bytes[s..e]` (a run of base64 chars) between `+`, `/`,
/// `-` and `_` that are hexadecimal or base32 as a whole.
fn plain_parts(bytes: &[u8], s: usize, e: usize) -> Vec<(usize, usize, Form)> {
    let mut out = Vec::new();
    let mut ps = s;
    while ps < e {
        let pe = bytes[ps..e]
            .iter()
            .position(|b| !b.is_ascii_alphanumeric())
            .map_or(e, |k| ps + k);
        if pe - ps >= MIN_B64 {
            let part = &bytes[ps..pe];
            let digits = part
                .strip_prefix(b"0x")
                .or_else(|| part.strip_prefix(b"0X"))
                .unwrap_or(part);
            if digits.len() >= MIN_HEX_DIGITS && digits.iter().all(u8::is_ascii_hexdigit) {
                let number = |p: &[u8; 2]| matches!(p, [b'3', b'0'..=b'9'] | [b'2', b'd' | b'D']);
                if digits.len() >= MIN_HEX || digits.as_chunks::<2>().0.iter().all(number) {
                    out.push((pe - digits.len(), pe, Form::Hex));
                }
            }
            let upper = |b: &u8| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7');
            let lower = |b: &u8| b.is_ascii_lowercase() || matches!(b, b'2'..=b'7');
            if part.iter().all(upper) || part.iter().all(lower) {
                out.push((ps, pe, Form::Base32));
            }
        }
        ps = pe + 1;
    }
    out
}

/// Runs of base64 / base32 / hex chars `spans` (from [`classify`]). A run
/// that starts before `from` was cut by a stream: part of it was released.
fn find_encoded(buf: &str, from: usize, depth: u8, spans: &[(usize, usize)], out: &mut Found) {
    let bytes = buf.as_bytes();
    let mut scratch = Vec::new();
    let mut texts = Vec::new();
    for (n, &(s, run_end)) in spans.iter().enumerate() {
        if n % CHECK_EVERY == CHECK_EVERY - 1 && shield_core::budget::check().is_err() {
            return;
        }
        let mut parts = plain_parts(bytes, s, run_end);
        parts.push((s, run_end, Form::Base64));
        for (ps, pe, form) in parts {
            // `0x` before hex digits is part of the run
            let start = if form == Form::Hex && ps >= s + 2 && matches!(bytes[ps - 1], b'x' | b'X')
            {
                ps - 2
            } else {
                ps
            };
            let pad = match form {
                Form::Base64 => 2,
                Form::Base32 => 6,
                _ => 0,
            };
            let mut end = pe;
            while end < bytes.len() && end - pe < pad && bytes[end] == b'=' {
                end += 1;
            }
            let cut = start < from;
            let long = cut || pe - ps > HOLD_CHARS;
            let run = Run {
                run: &bytes[ps..pe],
                form,
                depth,
            };
            decode_run(&run, &mut scratch, &mut texts);
            for (at, text, whole) in texts.drain(..) {
                let number = |b: u8| b.is_ascii_digit() || b == b'-';
                if form == Form::Base64 && pe - ps < MIN_B64 && !text.bytes().all(number) {
                    continue;
                }
                let map = if long {
                    Map::Scaled {
                        first: ps + at,
                        bits: match form {
                            Form::Hex => 4,
                            Form::Base32 => 5,
                            _ => 6,
                        },
                    }
                } else {
                    Map::Run
                };
                out.list.push(Decoded {
                    start,
                    end,
                    form,
                    text,
                    whole,
                    map,
                    cut,
                });
            }
        }
    }
}

/// Ascii85 between `<~` and `~>` (at most [`HOLD_CHARS`] chars). Without
/// the marks its alphabet is most of printable ASCII, so nothing tells
/// where a run starts: not read.
fn find_ascii85(buf: &str, from: usize, out: &mut Found) {
    if !crate::util::any_byte(&buf.as_bytes()[from..], |b| b == b'~') {
        return;
    }
    let mut scratch = Vec::new();
    let mut pos = from;
    while let Some(s) = buf[pos..].find("<~").map(|k| pos + k) {
        pos = s + 2;
        let body = s + 2;
        let b = buf.as_bytes();
        let cap = (s + HOLD_CHARS).min(b.len());
        // the run ends at its closing mark; `~` is not of the alphabet
        let Some(e) = b[body..cap].iter().position(|&c| c == b'~') else {
            continue;
        };
        let e = body + e;
        if b.get(e + 1) != Some(&b'>') || !a85_decode(&b[body..e], &mut scratch) {
            continue;
        }
        pos = e + 2;
        if !sample_is_text(&scratch[..scratch.len().min(SAMPLE)]) {
            continue;
        }
        let (text, whole) = text_of(&scratch);
        out.list.push(Decoded {
            start: s,
            end: e + 2,
            form: Form::Ascii85,
            text,
            whole,
            map: Map::Run,
            cut: false,
        });
    }
}

/// Two hex digits follow the `%` at `p`.
fn escape_at(b: &[u8], p: usize) -> bool {
    b.get(p + 1).is_some_and(u8::is_ascii_hexdigit)
        && b.get(p + 2).is_some_and(u8::is_ascii_hexdigit)
}

/// Runs of non-blank chars in `buf[from..]` that hold a percent-escape,
/// decoded char by char (a run cut by the stream with the
/// [`LOOK_BEHIND`] bytes before it).
fn find_percent(buf: &str, from: usize, out: &mut Found) {
    let b = buf.as_bytes();
    let mut pos = from;
    let mut n = 0usize;
    while let Some(p) = buf[pos..].find('%').map(|k| pos + k) {
        pos = p + 1;
        if !escape_at(b, p) {
            continue;
        }
        n += 1;
        if n.is_multiple_of(CHECK_EVERY) && shield_core::budget::check().is_err() {
            return;
        }
        let floor = from.saturating_sub(LOOK_BEHIND);
        let mut s = b[floor..p]
            .iter()
            .rposition(u8::is_ascii_whitespace)
            .map_or(floor, |k| floor + k + 1);
        while !buf.is_char_boundary(s) {
            s += 1;
        }
        let end = b[p..]
            .iter()
            .position(u8::is_ascii_whitespace)
            .map_or(b.len(), |k| p + k);
        pos = end;
        // an escape cut at either end of the window is not text
        if s < from {
            let digits = b[s..].iter().take(2).take_while(|c| c.is_ascii_hexdigit());
            let k = digits.count();
            if b.get(s + k) == Some(&b'%') {
                s += k;
            }
        }
        let e = if end == b.len() {
            (1..3)
                .find(|&k| b[end - k] == b'%')
                .map_or(end, |k| end - k)
                .max(s)
        } else {
            end
        };
        let mut bytes = Vec::with_capacity(e - s);
        let mut map = Vec::with_capacity(e - s);
        let mut k = s;
        while k < e {
            if b[k] == b'%' && k + 3 <= e && escape_at(b, k) {
                let v = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
                bytes.push(v(b[k + 1]) * 16 + v(b[k + 2]));
                map.push((k, k + 3));
                k += 3;
            } else {
                // a whole char, so that a match never ends inside one
                let len = buf[k..].chars().next().map_or(1, char::len_utf8);
                for &c in &b[k..k + len] {
                    bytes.push(c);
                    map.push((k, k + len));
                }
                k += len;
            }
        }
        let (text, whole) = text_of(&bytes);
        out.list.push(Decoded {
            start: s,
            end,
            form: Form::Percent,
            text,
            whole,
            map: Map::Bytes(map),
            cut: s < from,
        });
    }
}

/// Candidates in `buf[from..]` (see the module docs). `marks`: the marks
/// of the one-to-one readings when `forms.reversed` (see [`marks`]). A run
/// that a stream cut at `from` is decoded with up to [`LOOK_BEHIND`] of its
/// chars before `from`: the caller drops matches that start before `from`.
pub(crate) fn find(buf: &str, from: usize, final_: bool, forms: Forms, marks: &Marks) -> Found {
    let mut out = Found::default();
    if from >= buf.len() {
        return out;
    }
    let bytes = buf.as_bytes();
    let mut lb = from;
    if is_b64(bytes[from]) {
        while lb > 0 && from - lb < LOOK_BEHIND && is_b64(bytes[lb - 1]) {
            lb -= 1;
        }
    }
    let (runs, mut singles) = classify(buf, lb, forms.spaced);
    singles.retain(|&p| p >= from);
    let spans: Vec<(usize, usize)> = runs
        .iter()
        .map(|&s| {
            let e = s + bytes[s..]
                .iter()
                .position(|&b| !is_b64(b))
                .unwrap_or(bytes.len() - s);
            (s, e)
        })
        .collect();
    if forms.encoded {
        find_encoded(buf, from, forms.depth, &spans, &mut out);
        find_ascii85(buf, from, &mut out);
        find_percent(buf, from, &mut out);
    }
    if forms.spaced {
        find_spaced(buf, from, &singles, &mut out);
    }
    if forms.reversed {
        // runs that end with a reversed key prefix, then the markers
        let mut at: Vec<(usize, usize)> = spans
            .iter()
            .filter(|&&(_, e)| {
                let head = &buf[..e];
                REVERSED_TAILS.iter().any(|t| head.ends_with(t))
                    || REVERSED_AFTER.iter().any(|t| buf[e..].starts_with(t))
            })
            .map(|&(_, e)| (e - 1, e))
            .collect();
        at.extend_from_slice(&marks.reversed);
        at.sort_unstable();
        if !at.is_empty() {
            find_reversed(buf, from, final_, &at, &mut out);
        }
        // runs with a ROT13 key prefix at a word start, then the markers
        let mut at: Vec<(usize, usize)> = Vec::new();
        for &(s, e) in &spans {
            let s = s.max(from);
            if rot13_before()
                .iter()
                .any(|h| buf[..s].ends_with(h.as_str()))
            {
                at.push((s, s + 1));
                continue;
            }
            let starts = |p: &usize| {
                (*p == s || !bytes[*p - 1].is_ascii_alphanumeric())
                    && rot13_heads()
                        .iter()
                        .any(|h| buf[*p..e].starts_with(h.as_str()))
            };
            if let Some(p) = (s..e.saturating_sub(MIN_B64 - 1)).find(starts) {
                at.push((p, p + 1));
            }
        }
        at.extend_from_slice(&marks.rot13);
        at.sort_unstable();
        if !at.is_empty() {
            find_rot13(buf, from, final_, &at, &mut out);
        }
    }
    out
}

/// Start of the trailing run of chars satisfying `pred`; of a run longer
/// than [`HOLD_CHARS`] the last [`HOLD_CHARS`] chars.
fn tail_window(buf: &str, pred: impl Fn(char) -> bool) -> Option<usize> {
    let mut start = None;
    for (n, (i, c)) in buf.char_indices().rev().enumerate() {
        if n >= HOLD_CHARS || !pred(c) {
            break;
        }
        start = Some(i);
    }
    start
}

/// Where a stream that may still be writing an encoded run starts it: a
/// trailing run of encoding chars ([`MIN_B64`] or more), of non-blank chars
/// with a percent-escape, of one-character tokens (four or more) or an open
/// Ascii85 block. Of a longer run the last [`HOLD_CHARS`] chars (see the
/// module docs).
pub(crate) fn hold_from(buf: &str) -> Option<usize> {
    let run = tail_window(buf, is_run_char).filter(|&s| buf.len() - s >= MIN_B64);
    let percent = || {
        let s = tail_window(buf, |c| !c.is_whitespace())?;
        let b = buf.as_bytes();
        // an escape may itself still be written
        buf[s..]
            .match_indices('%')
            .any(|(k, _)| s + k + 3 > b.len() || escape_at(b, s + k))
            .then_some(s)
    };
    let ascii85 = || {
        let mut lo = buf.len().saturating_sub(HOLD_CHARS);
        while !buf.is_char_boundary(lo) {
            lo += 1;
        }
        if !crate::util::any_byte(&buf.as_bytes()[lo..], |b| b == b'~') {
            return None;
        }
        let s = lo + buf[lo..].rfind("<~")?;
        buf.as_bytes()[s + 2..]
            .iter()
            .all(|&c| matches!(c, b'!'..=b'u' | b'z' | b' ' | b'\n' | b'\r' | b'\t'))
            .then_some(s)
    };
    [run, spaced_tail(buf), percent(), ascii85()]
        .into_iter()
        .flatten()
        .min()
}

/// Start of a trailing run of at least four one-character tokens.
fn spaced_tail(buf: &str) -> Option<usize> {
    let bytes = buf.as_bytes();
    let mut i = bytes.len();
    // trailing blanks
    let mut gap = 0;
    while i > 0 && matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b'\r') {
        i -= 1;
        gap += 1;
        if gap > 3 {
            return None;
        }
    }
    let mut count = 0usize;
    let mut start = None;
    let limit = bytes.len().saturating_sub(HOLD_CHARS);
    while i > limit {
        if !bytes[i - 1].is_ascii_graphic() || (i >= 2 && bytes[i - 2].is_ascii_graphic()) {
            break;
        }
        i -= 1;
        count += 1;
        start = Some(i);
        let mut g = 0;
        let mut breaks = 0;
        while i > 0 && matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b'\r') {
            if bytes[i - 1] == b'\n' {
                breaks += 1;
            }
            i -= 1;
            g += 1;
        }
        if g == 0 || g > 3 || breaks > 1 {
            break;
        }
    }
    (count >= 4).then_some(start).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn texts(s: &str) -> Vec<(Form, String)> {
        find(
            s,
            0,
            true,
            Forms {
                encoded: true,
                spaced: true,
                reversed: true,
                depth: 0,
            },
            &marks(s, 0),
        )
        .list
        .into_iter()
        .map(|d| (d.form, d.text))
        .collect()
    }

    #[test]
    fn decodes_each_form() {
        let b = base64::engine::general_purpose::STANDARD.encode("postgres://a:b@c");
        assert!(texts(&format!("x {b} y")).contains(&(Form::Base64, "postgres://a:b@c".into())));
        let h = hex::encode("hello world, again");
        assert!(texts(&h).contains(&(Form::Hex, "hello world, again".into())));
        assert!(texts("a b c d e f g h i j k l m n o p q")
            .contains(&(Form::Spaced, "abcdefghijklmnopq".into())));
        let r = texts("x moc.c@b:a//:sergtsop y");
        assert!(r
            .iter()
            .any(|(f, t)| *f == Form::Reversed && t.contains("postgres://a:b@c.com")));
    }

    #[test]
    fn binary_is_dropped() {
        // a PNG header, a digest, a UUID and random base64 are not text
        for s in [
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "550e8400-e29b-41d4-a716-446655440000",
            "q83vEjRWeJq8sR9wE0zGq3n1oVt6pXl2",
        ] {
            assert!(texts(s).is_empty(), "{s}");
        }
    }

    #[test]
    fn hold_covers_trailing_runs() {
        assert_eq!(hold_from("see aGVsbG8gd29ybGQgaGVsbG8"), Some(4));
        assert_eq!(hold_from("see a b c d"), Some(4));
        assert_eq!(hold_from("ordinary words only"), None);
        assert_eq!(hold_from("a b"), None);
    }
}
