//! Other written forms of values with a definite shape: base64 (standard
//! and URL-safe alphabet, with or without padding), hexadecimal, one
//! character per blank (`s k - a n t ...`, also one per line) and the
//! reversed text.
//!
//! [`find`] lists the runs of `buf[from..]` that may hold such a form
//! together with their decoded text; the secret scanner and the PII finder
//! run their definite rules over that text (provider-format keys, private
//! keys, JWTs, connection URLs with credentials; registration and card
//! numbers whose check digits pass) and report a match on the whole
//! encoded run, with the action of the plain value.
//!
//! Bounded work:
//!
//! * base64 runs need [`MIN_B64`] chars, hex runs [`MIN_HEX`]; a run is
//!   first decoded over its first [`SAMPLE`] chars at each of its four (two
//!   for hex) alignments, and only an alignment whose sample is text
//!   (UTF-8 without control characters) is decoded fully, up to
//!   [`MAX_RUN`] chars (longer runs are taken in pieces of that size).
//!   Images, digests, UUIDs, ids and random base64 decode to bytes that
//!   are not text and are dropped after the sample;
//! * decoded text is searched again for one more encoded layer at most
//!   ([`MAX_DEPTH`]); the joined and reversed readings are made of the
//!   original text only;
//! * reversed text is read only on lines that hold the reversed form of a
//!   key prefix or of `://` / `PRIVATE KEY` ([`REVERSED_MARKS`]), and only
//!   [`MAX_LINE`] chars of such a line;
//! * every [`CHECK_EVERY`] candidates the job budget is checked
//!   ([`shield_core::budget`]); once it is spent the remaining runs are
//!   not decoded (the caller reports the spent budget).
//!
//! Streaming: a text that ends in a run of encoding characters, or in a
//! run of one-character tokens, is held until the run ends, for at most
//! [`HOLD_CHARS`] chars ([`hold_from`]); a reversed private key is held
//! from its reversed footer until its reversed header, like a plain one.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};

/// Shortest base64 run decoded (16 chars = 12 bytes).
pub(crate) const MIN_B64: usize = 16;
/// Shortest hexadecimal run decoded (24 digits = 12 bytes).
pub(crate) const MIN_HEX: usize = 24;
/// Fewest one-character tokens read as one joined value.
pub(crate) const MIN_SPACED: usize = 16;
/// Chars of a run decoded at once; longer runs are decoded in pieces.
pub(crate) const MAX_RUN: usize = 16 * 1024;
/// Chars of a line read reversed.
pub(crate) const MAX_LINE: usize = 4096;
/// Chars decoded per alignment before deciding whether a run is text.
pub(crate) const SAMPLE: usize = 32;
/// Encoded layers read (a base64 value inside base64 is the second).
pub(crate) const MAX_DEPTH: u8 = 2;
/// Longest run of encoding characters (or one-character tokens) at the
/// end of a stream that is held until it ends (see the module docs).
pub(crate) const HOLD_CHARS: usize = 4096;
/// Candidates decoded between two budget checks.
const CHECK_EVERY: usize = 64;
/// Longest reversed private key block (reversed footer to header).
const PEM_CAP: usize = 16 * 1024;

/// How a candidate was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    Base64,
    Hex,
    /// One character per blank or per line.
    Spaced,
    Reversed,
}

impl Form {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Form::Base64 => "base64",
            Form::Hex => "hex",
            Form::Spaced => "letter-spaced",
            Form::Reversed => "reversed",
        }
    }
}

/// Which forms to look for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Forms {
    /// base64 and hexadecimal.
    pub encoded: bool,
    pub spaced: bool,
    pub reversed: bool,
}

/// One candidate: the run `start..end` of the scanned text and its
/// decoded text.
#[derive(Debug, Clone)]
pub(crate) struct Decoded {
    pub start: usize,
    pub end: usize,
    pub form: Form,
    pub text: String,
    /// For [`Form::Spaced`] and [`Form::Reversed`]: the source byte range
    /// of every byte of `text` (a match maps back to its own chars). The
    /// encoded forms are reported on the whole run.
    pub map: Option<Vec<(usize, usize)>>,
}

impl Decoded {
    /// The source range of `text[s..e]` (`s < e`).
    pub(crate) fn source(&self, s: usize, e: usize) -> (usize, usize) {
        match &self.map {
            None => (self.start, self.end),
            Some(m) => {
                let (a, b) = (m[s], m[e - 1]);
                (a.0.min(b.0), a.1.max(b.1))
            }
        }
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

/// The longest prefix of `bytes` that is text: valid UTF-8 (a sequence cut
/// at the end is dropped) without control characters other than tab, line
/// feed and carriage return. `None` when the prefix is shorter than `min`
/// bytes.
fn text_prefix(bytes: &[u8], min: usize) -> Option<&str> {
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => {
            let ok = e.valid_up_to();
            // valid by construction up to `ok`
            std::str::from_utf8(&bytes[..ok]).ok()?
        }
    };
    let end = s
        .char_indices()
        .find(|&(_, c)| (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{FFFD}')
        .map_or(s.len(), |(i, _)| i);
    (end >= min).then(|| &s[..end])
}

/// Whether a sample decoded from the start of a run is text all the way
/// (a run of text gives text from its first byte on).
fn sample_is_text(bytes: &[u8]) -> bool {
    let n = bytes.len();
    // up to three bytes of a multi-byte char may be cut at the end
    text_prefix(bytes, n.saturating_sub(3).max(1)).is_some()
}

/// The decoded text of `run` (encoding chars only) in `form`, at every
/// alignment whose sample is text.
fn decode_run(run: &[u8], form: Form, scratch: &mut Vec<u8>, out: &mut Vec<String>) {
    let (aligns, min_bytes) = match form {
        Form::Hex => (2, MIN_HEX / 2),
        _ => (4, MIN_B64 * 3 / 4),
    };
    for k in 0..aligns {
        if run.len() < k + 2 {
            break;
        }
        let r = &run[k..];
        let sample = &r[..r.len().min(SAMPLE)];
        match form {
            Form::Hex => hex_decode(sample, scratch),
            _ => b64_decode(sample, scratch),
        }
        if scratch.is_empty() || !sample_is_text(scratch) {
            continue;
        }
        match form {
            Form::Hex => hex_decode(r, scratch),
            _ => b64_decode(r, scratch),
        }
        if let Some(t) = text_prefix(scratch, min_bytes.min(scratch.len()).max(1)) {
            out.push(t.to_string());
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

fn reversed_ac() -> &'static AhoCorasick {
    static A: OnceLock<AhoCorasick> = OnceLock::new();
    A.get_or_init(|| {
        AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .build(REVERSED_MARKS)
            .expect("reversed marks")
    })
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
        map: Some(map),
    }
}

/// Every [`REVERSED_MARKS`] occurrence in `buf[from..]`: (start, end).
/// The reversed key prefixes are found by [`find`] on its runs.
pub(crate) fn reversed_marks(buf: &str, from: usize) -> Vec<(usize, usize)> {
    reversed_ac()
        .find_iter(&buf[from..])
        .map(|m| (from + m.start(), from + m.end()))
        .collect()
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

/// The start of every run of at least [`MIN_B64`] base64 chars in
/// `buf[from..]`, and every one-char token (an ASCII graphic char between
/// blanks, or at either end) when `want_spaced`.
///
/// Both are found from aligned 8-byte blocks: a run of 16 or more base64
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
            if e - s >= MIN_B64 {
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
                map: Some(map),
            });
        }
        i = j;
    }
}

/// Runs of base64 / hex chars `spans` (from [`classify`]; a run touching
/// `from` is cut there: the text before it was released).
fn find_encoded(buf: &str, spans: &[(usize, usize)], out: &mut Found) {
    let bytes = buf.as_bytes();
    let mut scratch = Vec::new();
    let mut texts = Vec::new();
    for (n, &(s, run_end)) in spans.iter().enumerate() {
        if n % CHECK_EVERY == CHECK_EVERY - 1 && shield_core::budget::check().is_err() {
            return;
        }
        let mut e = run_end;
        while e < bytes.len() && e - run_end < 2 && bytes[e] == b'=' {
            e += 1;
        }
        let mut ps = s;
        while ps < run_end {
            let pe = (ps + MAX_RUN).min(run_end);
            let piece = &bytes[ps..pe];
            let end = if pe == run_end { e } else { pe };
            let hex = {
                let h = piece
                    .strip_prefix(b"0x")
                    .or_else(|| piece.strip_prefix(b"0X"))
                    .unwrap_or(piece);
                (h.len() >= MIN_HEX && h.iter().all(u8::is_ascii_hexdigit)).then_some(h)
            };
            for (form, input) in [(Form::Hex, hex), (Form::Base64, Some(piece))] {
                let Some(input) = input else { continue };
                decode_run(input, form, &mut scratch, &mut texts);
                for t in texts.drain(..) {
                    out.list.push(Decoded {
                        start: ps,
                        end,
                        form,
                        text: t,
                        map: None,
                    });
                }
            }
            ps = pe;
        }
    }
}

/// Candidates in `buf[from..]` (see the module docs). `marks`: the
/// [`REVERSED_MARKS`] occurrences when `forms.reversed` (see
/// [`reversed_marks`]).
pub(crate) fn find(
    buf: &str,
    from: usize,
    final_: bool,
    forms: Forms,
    marks: &[(usize, usize)],
) -> Found {
    let mut out = Found::default();
    if from >= buf.len() {
        return out;
    }
    let (runs, singles) = classify(buf, from, forms.spaced);
    let bytes = buf.as_bytes();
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
        find_encoded(buf, &spans, &mut out);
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
        at.extend_from_slice(marks);
        at.sort_unstable();
        if !at.is_empty() {
            find_reversed(buf, from, final_, &at, &mut out);
        }
    }
    out
}

/// Where a stream that may still be writing an encoded run starts it: a
/// trailing run of encoding chars ([`MIN_B64`] or more) or of
/// one-character tokens (four or more), up to [`HOLD_CHARS`] chars.
pub(crate) fn hold_from(buf: &str) -> Option<usize> {
    let run = crate::util::trailing_run_start(buf, HOLD_CHARS, is_run_char)
        .filter(|&s| buf.len() - s >= MIN_B64);
    let spaced = spaced_tail(buf);
    match (run, spaced) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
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
            },
            &reversed_marks(s, 0),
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
