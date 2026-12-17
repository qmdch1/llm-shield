//! Other written forms of values with a definite shape: base64 (standard
//! and URL-safe alphabet, with or without padding), base32 (RFC 4648, in
//! either case), hexadecimal, Ascii85 between its `<~` `~>` marks,
//! percent-escapes (all of a value or some of its chars), one character
//! per blank (`s k - a n t ...`, also one per line), the reversed text and
//! ROT13. Base64, base32 and hex are read on one line or wrapped over
//! lines, hex also as separated pairs of digits; the bytes of all three are
//! read as UTF-8 and as UTF-16.
//!
//! [`find`] lists the runs of `buf[from..]` that may hold such a form
//! together with their decoded text; the secret scanner, the PII finder
//! and the leak check read that text with the rules of the plain text and
//! report a match on the encoded run, with the action of the plain value.
//!
//! Runs:
//!
//! * a wrapped run is consecutive lines that hold nothing but encoding
//!   chars, each but the last one at least [`MIN_B64`] of them; the first
//!   line may follow other text, and the last one may be shorter when a
//!   line end, padding or a closing char follows it. Lines need not have the
//!   same width, so one that a label shortened, or that the window of a
//!   stream cut, belongs to the run all the same. Between two lines stand at
//!   most [`MAX_TRAIL`] blanks, the break (LF, CRLF, CR, or its escape in a
//!   JSON string: `\n`, `\r\n`, also escaped again) and a prefix of at most
//!   [`MAX_PREFIX`] chars: blanks, `>`, `#`, `*`, one `//`. A blank line or
//!   padding ends the run ([`gap`]);
//! * separated hex is pairs of digits with the same mark before each (none,
//!   `0x` or `\x`) and the same separator after each (blanks, `:`, `-`, or
//!   `,` with or without a blank; none is needed after `\x`), over one or
//!   more such lines of any length ([`Pairs`]). As many digits are needed as
//!   in joined hex: 12 pairs, or 10 that are all digits and hyphens;
//! * bytes are UTF-16 text after a byte-order mark and four units of any
//!   language. Without the mark every unit of the sample, at least
//!   [`UNITS_MIN`], has to be a [`plain_unit`] in one of the two byte orders:
//!   ASCII, Latin-1, Hangul, or punctuation. Fewer than [`UNITS_SURE`] units
//!   need one of ASCII among them; more may be Hangul only. Text in other
//!   scripts is read with a mark only, because nearly any bytes are a char
//!   of one of them.
//!
//! What a match covers: the whole run (of a wrapped one the lines that are
//! text), up to [`HOLD_CHARS`] chars with its breaks and separators; in a
//! longer run the chars that encode the value ([`Map::Scaled`],
//! [`Map::Pieces`]), so that the result does not depend on how a stream cut
//! the run. Percent-escapes and the one-to-one readings always map back to
//! the chars of the value. A plain match inside a wrapped or separated run
//! saw one line of it: the match in the decoded text takes its place
//! ([`Spread`]).
//!
//! Bounded work:
//!
//! * base64 and base32 runs need [`MIN_B64`] chars, hex runs [`MIN_HEX`]; a
//!   run is first decoded over [`SAMPLE`] chars at each of its alignments
//!   (four for base64, two for hex, eight for base32), and only an
//!   alignment whose sample is text (without control characters) is
//!   decoded to the end of the run. Images, digests, UUIDs, ids and random
//!   base64 decode to bytes that are not text and are dropped after the
//!   sample (one more is taken every [`MAX_RUN`] chars);
//! * of a wrapped run every line is sampled so: a text starts at a line
//!   whose sample is text and ends before one of which more than a third is
//!   none. Each char is decoded at most once per alignment, as on one line;
//! * lines that may be values of their own (a list of encoded keys) are read
//!   a second time with a break after each ([`apart`]);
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
//! Streaming: a text that ends in a run of encoding characters, of separated
//! pairs or of one-character tokens, is held until the run ends, for at most
//! [`HOLD_CHARS`] chars, breaks, prefixes and separators included
//! ([`hold_from`]). Of the lines of a wrapped run only those are held whose
//! text may go on in the last one, so that a block of binary data or a list
//! of names is not. Of a longer run the last [`HOLD_CHARS`] chars stay held,
//! so consecutive windows overlap by that much and a value of up to
//! [`HOLD_CHARS`] encoded chars is whole in at least one of them; every
//! window is decoded at each alignment, so the place of the cut does not
//! matter. A private key written in an encoded or reversed form is held from
//! its header until its footer, like a plain one.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::rc::Rc;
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
/// Longest prefix of a line of a wrapped run (blanks, `>`, `#`, `*`,
/// `//`).
const MAX_PREFIX: usize = 64;
/// Most blanks between the encoding chars of a line and its break.
const MAX_TRAIL: usize = 8;
/// Most backslashes of one escape (`\n` in a JSON string inside another
/// one has two, in a third one four).
const MAX_SLASHES: usize = 4;
/// Longest break between two lines of a run, its prefix included.
const MAX_GAP: usize = MAX_TRAIL + MAX_PREFIX + 4 * MAX_SLASHES;
/// Trailing pairs of separated hex digits from which a stream is held
/// (fewer lie within the hold-back of every check).
const HOLD_PAIRS: usize = 8;
/// Pairs of decimal digits in a row that are taken for numbers when one of
/// them is no text as a byte.
const HOLD_NUMBERS: usize = 24;
/// Lines of a wrapped run up to which all of them are also read one by
/// one (see [`apart`]).
const FEW_LINES: usize = 8;
/// Chars compared to choose between two readings of UTF-16 text.
const UTF16_PROBE: usize = 1024;
/// Units that are no text after which such a reading ends.
const UTF16_END: usize = 8;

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

/// Where a part of the encoding chars of a run stands in the source: char
/// `at` (counted without breaks, prefixes and separators) at byte `src`,
/// the next ones side by side (`stride` 0) or in pairs `stride` apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Piece {
    at: usize,
    src: usize,
    stride: usize,
}

impl Piece {
    fn source(&self, char_: usize) -> usize {
        let d = char_ - self.at;
        if self.stride == 0 {
            self.src + d
        } else {
            self.src + d / 2 * self.stride + d % 2
        }
    }
}

/// How the decoded text maps back to the source.
#[derive(Debug, Clone)]
pub(crate) enum Map {
    /// A match is reported on the whole run.
    Run,
    /// Every char from source byte `first` on holds `bits` bits of the
    /// text: a match is reported on the chars that encode it.
    Scaled { first: usize, bits: usize },
    /// As `Scaled`, for chars that stand in `pieces` (lines, separated
    /// pairs): `first` is the first decoded one. `offs` has the decoded
    /// byte of every byte of the text, and of its end, where the two
    /// differ. A match includes the `lead` chars before its first digit
    /// (`0x`).
    Pieces {
        pieces: Rc<[Piece]>,
        first: usize,
        bits: usize,
        offs: Option<Vec<u32>>,
        /// Decoded bytes before and after a match that belong to it: the
        /// zero byte next to its Latin letters, so that UTF-16 text cut
        /// inside a unit, which reads the same in the other byte order one
        /// byte further on, gives the same range.
        grow: (usize, usize),
        lead: usize,
    },
    /// The source byte range of every byte of the text.
    Bytes(Vec<(usize, usize)>),
}

/// Which part of a decoded text was text as it is (no byte left out).
#[derive(Debug, Clone)]
pub(crate) enum Whole {
    All(bool),
    /// Where the text of each line of a wrapped run starts, and whether
    /// that line is whole.
    Lines(Vec<(usize, bool)>),
}

/// One candidate: the run `start..end` of the scanned text and its
/// decoded text.
#[derive(Debug, Clone)]
pub(crate) struct Decoded {
    pub start: usize,
    pub end: usize,
    pub form: Form,
    pub text: String,
    pub whole: Whole,
    pub map: Map,
    /// The stream may still be writing the run.
    pub open: bool,
    /// The run has line breaks or separators: a plain match inside it saw
    /// a part of it only.
    pub spread: bool,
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
            Map::Pieces {
                pieces,
                first,
                bits,
                offs,
                grow,
                lead,
            } => {
                let (s, e) = match offs {
                    Some(o) => (o[s] as usize, o[e] as usize),
                    None => (s, e),
                };
                let (s, e) = (s.saturating_sub(grow.0), e + grow.1);
                let at = |c: usize| {
                    let i = pieces.partition_point(|p| p.at <= c);
                    pieces[i.saturating_sub(1)].source(c)
                };
                let last = first + (e * 8).div_ceil(*bits);
                (
                    (at(first + s * 8 / bits) - lead).max(self.start),
                    (at(last.saturating_sub(1)) + 1).min(self.end),
                )
            }
            Map::Bytes(m) => {
                let (a, b) = (m[s], m[e - 1]);
                (a.0.min(b.0), a.1.max(b.1))
            }
        }
    }

    /// Whether a part of the text at least is text as it was written: the
    /// rules for plain text apply there ([`Decoded::whole_at`]).
    pub(crate) fn any_whole(&self) -> bool {
        match &self.whole {
            Whole::All(w) => *w,
            Whole::Lines(l) => l.iter().any(|&(_, w)| w),
        }
    }

    /// Whether the run (of a wrapped one the lines that hold `text[s..e]`)
    /// is text as a whole.
    pub(crate) fn whole_at(&self, s: usize, e: usize) -> bool {
        match &self.whole {
            Whole::All(w) => *w,
            Whole::Lines(l) => {
                let a = l.partition_point(|&(at, _)| at <= s).saturating_sub(1);
                let b = l.partition_point(|&(at, _)| at < e).max(a + 1);
                l[a..b].iter().all(|&(_, w)| w)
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
        let done = !self.open || reach + 4 < self.text.len();
        match self.map {
            Map::Scaled { .. } | Map::Pieces { .. } if done => e,
            Map::Bytes(_) if self.form == Form::Percent && done => e,
            _ if self.open => len,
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

/// The matches of the plain rules and those in runs with breaks or
/// separators ([`Decoded::spread`]). A plain match inside such a run saw a
/// part of it (the line after `password:`, a digit sequence in separated
/// hex): the match in the decoded text takes its place, so that the other
/// lines do not stay.
pub(crate) struct Spread {
    /// (start, greatest end so far), ascending.
    plain: Vec<(usize, usize)>,
    runs: Vec<(usize, usize)>,
    /// Ranges claimed (start, end): none overlaps another.
    taken: BTreeMap<usize, usize>,
}

impl Spread {
    pub(crate) fn new(plain: impl Iterator<Item = (usize, usize)>) -> Self {
        let mut plain: Vec<(usize, usize)> = plain.collect();
        plain.sort_unstable();
        let mut most = 0;
        for p in &mut plain {
            most = most.max(p.1);
            p.1 = most;
        }
        Self {
            plain,
            runs: Vec::new(),
            taken: BTreeMap::new(),
        }
    }

    /// Takes `s..e` for a match in a run; where it starts after a plain
    /// match that began before it, `None` when nothing is left.
    pub(crate) fn replace(&mut self, s: usize, e: usize) -> Option<usize> {
        let k = self.plain.partition_point(|p| p.0 < s);
        let s = k.checked_sub(1).map_or(s, |k| s.max(self.plain[k].1));
        (s < e).then(|| {
            self.runs.push((s, e));
            s
        })
    }

    /// [`Spread::replace`], unless another match was taken in `s..e`; for a
    /// match on a whole run (`run`) the part that none was: two runs may
    /// share a line or a pair.
    pub(crate) fn claim(&mut self, s: usize, e: usize, run: bool) -> Option<(usize, usize)> {
        let before = self.taken.range(..=s).next_back();
        let a = before.map_or(s, |(_, &end)| end.max(s));
        if a >= e {
            return None;
        }
        let b = self.taken.range(a..e).next().map_or(e, |(&start, _)| start);
        if (a, b) != (s, e) && (!run || b < a + MIN_B64) {
            return None;
        }
        self.taken.insert(a, b);
        self.replace(a, b).map(|a| (a, b))
    }

    /// Removes the plain matches (the first `n` of `list`) inside the
    /// ranges taken.
    pub(crate) fn drop_covered<T>(
        mut self,
        list: &mut Vec<T>,
        n: usize,
        span: impl Fn(&T) -> (usize, usize),
    ) {
        if self.runs.is_empty() || n == 0 {
            return;
        }
        self.runs.sort_unstable();
        let mut most = 0;
        for r in &mut self.runs {
            most = most.max(r.1);
            r.1 = most;
        }
        let mut i = 0;
        list.retain(|x| {
            i += 1;
            let (s, e) = span(x);
            let k = self.runs.partition_point(|r| r.0 <= s);
            i > n || k == 0 || self.runs[k - 1].1 < e
        });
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
const C_HEX: u8 = 8;
/// `x`, the backslash, separators and breaks between hex digits.
const C_HEX_SEP: u8 = 16;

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
        if c.is_ascii_hexdigit() {
            v |= C_HEX;
        }
        if v & C_BLANK != 0 || matches!(c, b'x' | b'X' | b'\\' | b',' | b':' | b'-') {
            v |= C_HEX_SEP;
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
const fn b64_val(b: u8) -> Option<u8> {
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

/// [`b64_val`] of every byte, 0xFF for the others.
static B64_VALS: [u8; 256] = {
    let mut t = [0xFF; 256];
    let mut b = 0;
    while b < 256 {
        if let Some(v) = b64_val(b as u8) {
            t[b] = v;
        }
        b += 1;
    }
    t
};

/// Lenient base64: both alphabets, padding and a trailing partial group
/// ignored. `s` holds base64 characters only.
fn b64_decode(s: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(s.len() / 4 * 3 + 3);
    let (groups, _) = s.as_chunks::<4>();
    let mut done = 0;
    for g in groups {
        let v = g.map(|b| B64_VALS[b as usize]);
        if v[0] | v[1] | v[2] | v[3] == 0xFF {
            break;
        }
        out.extend_from_slice(&[
            v[0] << 2 | v[1] >> 4,
            v[1] << 4 | v[2] >> 2,
            v[2] << 6 | v[3],
        ]);
        done += 4;
    }
    // fewer than four chars, or those before one that is none
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in s[done..].iter().take(4) {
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

/// The value of every hex digit, 0xFF for the other bytes.
static HEX_VALS: [u8; 256] = {
    let mut t = [0xFF; 256];
    let mut b = 0;
    while b < 256 {
        if let Some(v) = (b as u8 as char).to_digit(16) {
            t[b] = v as u8;
        }
        b += 1;
    }
    t
};

fn hex_decode(s: &[u8], out: &mut Vec<u8>) {
    out.clear();
    for p in s.as_chunks::<2>().0 {
        let [hi, lo] = p.map(|b| HEX_VALS[b as usize]);
        if hi | lo == 0xFF {
            break;
        }
        out.push(hi << 4 | lo);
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
/// byte offset of the text is the offset of the decoded byte. The offsets
/// of these bytes go to `bad` (a char cut at either end aside).
fn text_of(bytes: &[u8], bad: &mut Vec<usize>) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if !s.chars().any(control) {
            return s.to_string();
        }
    }
    let lead = cut_prefix(bytes);
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if control(c) {
                bad.push(out.len());
                out.extend(std::iter::repeat_n(' ', c.len_utf8()));
            } else {
                out.push(c);
            }
        }
        let at = out.len();
        let n = chunk.invalid().len();
        out.extend(std::iter::repeat_n(' ', n));
        if n > 0 && at >= lead && at + CUT_BYTES < bytes.len() {
            bad.extend(at..at + n);
        }
    }
    out
}

/// How the bytes of a run are text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Coding {
    Utf8,
    /// Units start at byte `odd` (1 when a stream cut a unit in two).
    Utf16 {
        odd: usize,
        be: bool,
        /// Told by a byte-order mark.
        marked: bool,
    },
}

/// The UTF-16 units of `bytes`.
fn units(bytes: &[u8], be: bool) -> impl Iterator<Item = u16> + '_ {
    bytes.as_chunks::<2>().0.iter().map(move |&p| {
        if be {
            u16::from_be_bytes(p)
        } else {
            u16::from_le_bytes(p)
        }
    })
}

/// A unit of Korean or English text: ASCII and Latin-1 without control
/// characters, Hangul syllables and letters, general, CJK and full-width
/// punctuation. Two random bytes are one in about one case of six.
fn plain_unit(u: u16) -> bool {
    matches!(
        u,
        0x09 | 0x0A
            | 0x0D
            | 0x20..=0x7E
            | 0xA0..=0xFF
            | 0x2010..=0x205E
            | 0x3000..=0x303F
            | 0x3130..=0x318E
            | 0xAC00..=0xD7A3
            | 0xFF01..=0xFF5E
    )
}

/// A unit that is a char, or half of one, in any language.
fn any_unit(u: u16) -> bool {
    !matches!(u, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F..=0x9F | 0xE000..=0xF8FF | 0xFFFE | 0xFFFF)
}

/// Fewest UTF-16 units of a sample without a byte-order mark; below
/// [`UNITS_SURE`] one of them has to be ASCII.
const UNITS_MIN: usize = 6;
const UNITS_SURE: usize = 8;

/// The UTF-16 reading of a sample that is not UTF-8 text. With a byte-order
/// mark four units of any language are enough. Without one every unit has to
/// be a [`plain_unit`], in one of the two byte orders: text with Latin
/// letters, digits or blanks has its zero bytes there, and Hangul
/// syllables, which have none, fill one sixth of the units, so that the
/// twelve units of a sample (eight in hex) are all of them by chance in one
/// run out of 10^9 (10^6). ASCII and UTF-8 text never pass: two ASCII
/// letters are a unit outside the list.
fn utf16_coding(bytes: &[u8]) -> Option<Coding> {
    let be = match bytes {
        [0xFF, 0xFE, ..] => Some(false),
        [0xFE, 0xFF, ..] => Some(true),
        _ => None,
    };
    if let Some(be) = be {
        let ok = bytes.len() >= 8 && units(&bytes[2..], be).all(any_unit);
        return ok.then_some(Coding::Utf16 {
            odd: 0,
            be,
            marked: true,
        });
    }
    UTF16_ORDERS.into_iter().find_map(|(odd, be)| {
        let part = bytes.get(odd..)?;
        let n = part.len() / 2;
        if n < UNITS_MIN || !units(part, be).all(plain_unit) {
            return None;
        }
        (n >= UNITS_SURE || units(part, be).any(|u| u < 0x80)).then_some(Coding::Utf16 {
            odd,
            be,
            marked: false,
        })
    })
}

/// First byte of a unit and byte order (`true`: big-endian), the likely
/// ones first.
const UTF16_ORDERS: [(usize, bool); 4] = [(0, false), (0, true), (1, false), (1, true)];

/// Whether a sample is text, and how.
fn coding_of(bytes: &[u8]) -> Option<Coding> {
    if sample_is_text(bytes) {
        return Some(Coding::Utf8);
    }
    utf16_coding(bytes)
}

/// UTF-16 text whose letters are all Latin reads the same one byte further
/// on in the other byte order; Hangul tells the two apart. Of the readings
/// of `bytes` the one with the most units of text before [`UTF16_END`] that
/// are none: what follows the text (another one, perhaps) has no say.
fn settle_utf16(bytes: &[u8], c: Coding) -> Coding {
    if !matches!(c, Coding::Utf16 { marked: false, .. }) {
        return c;
    }
    let mut best = (0, c);
    for (odd, be) in UTF16_ORDERS {
        let part = bytes.get(odd..).unwrap_or_default();
        let mut other = 0;
        let n = units(part, be)
            .map(plain_unit)
            .take_while(|&plain| {
                other += usize::from(!plain);
                other < UTF16_END
            })
            .filter(|&plain| plain)
            .count();
        if n > best.0 + usize::from(odd > 0) {
            let marked = false;
            best = (n, Coding::Utf16 { odd, be, marked });
        }
    }
    best.1
}

/// The text of the UTF-16 units from byte `odd` on, with the byte of every
/// byte of the text and of its end. Units that are no char, and control
/// characters, become a blank (their bytes go to `bad`).
fn utf16_text(bytes: &[u8], odd: usize, be: bool, bad: &mut Vec<usize>) -> (String, Vec<u32>) {
    let part = bytes.get(odd..).unwrap_or_default();
    let mut text = String::with_capacity(part.len());
    let mut offs = Vec::with_capacity(part.len() + 1);
    let mut at = odd;
    for r in char::decode_utf16(units(part, be)) {
        let (c, n) = match r {
            Ok(c) => (c, 2 * c.len_utf16()),
            Err(_) => ('\0', 2),
        };
        if c != '\u{FEFF}' || at != odd {
            let c = if control(c) {
                bad.push(at);
                ' '
            } else {
                c
            };
            text.push(c);
            offs.resize(text.len(), at as u32);
        }
        at += n;
    }
    offs.push(at as u32);
    (text, offs)
}

/// A line of a run: its first char is joined char `at` and stands at source
/// byte `src`; `end` is the end of the line in the source (with padding).
#[derive(Debug, Clone, Copy)]
struct Row {
    at: usize,
    src: usize,
    end: usize,
}

/// An encoded run to decode. `chars` holds its encoding chars only, without
/// the breaks, prefixes and separators between them.
struct Run<'a> {
    chars: Cow<'a, [u8]>,
    /// At least one.
    rows: Vec<Row>,
    pieces: Vec<Piece>,
    form: Form,
    /// Chars before the digits of a byte that belong to it (`0x`).
    lead: usize,
    /// The chars come in pairs: the first one starts a byte.
    paired: bool,
    /// Start of the part that is scanned (text before it was released).
    from: usize,
    /// The run starts before `from`, and its start is seen: it shares its
    /// first chars with a run that was released, and was not cut.
    shared: bool,
    open: bool,
}

/// Whether the start `s` of a run before `from` is seen, not cut off by the
/// window: something that is no part of it stands before it.
fn start_seen(b: &[u8], s: usize, from: usize) -> bool {
    if s >= from || from < LOOK_BEHIND {
        return true;
    }
    // (fewer chars may be what the window left of a line or a pair of it)
    let lo = from - LOOK_BEHIND + MIN_B64;
    (lo..s).any(|i| b[i].is_ascii_alphanumeric() && !escape_letter(b, i))
}

/// A stretch of a run that is text: the rows `rows.0..rows.1`, decoded
/// from joined char `first` on.
struct Part {
    first: usize,
    rows: (usize, usize),
    text: String,
    offs: Option<Vec<u32>>,
    /// See [`Map::Pieces`].
    grow: (usize, usize),
    /// Decoded bytes that are not text.
    bad: Vec<usize>,
}

type Decoder = fn(&[u8], &mut Vec<u8>);

impl Run<'_> {
    /// The decoder, the bits of a char and the chars of a whole group.
    fn codec(&self) -> (Decoder, usize, usize) {
        match self.form {
            Form::Hex => (hex_decode, 4, 2),
            Form::Base32 => (b32_decode, 5, 8),
            _ => (b64_decode, 6, 4),
        }
    }

    fn row_end(&self, i: usize) -> usize {
        self.rows.get(i + 1).map_or(self.chars.len(), |n| n.at)
    }

    /// Whether row `i` goes on with the text that started at joined char
    /// `first` in `coding`.
    fn goes_on(&self, i: usize, first: usize, coding: Coding, scratch: &mut Vec<u8>) -> bool {
        let (decode, bits, group) = self.codec();
        let p = self.rows[i].at;
        // base64 text is never a line of hex digits, joined or with `-`:
        // another run begins
        if self.form == Form::Base64 {
            let line = &self.chars[p..self.row_end(i).min(p + SAMPLE)];
            if line.len() >= MIN_B64 && line.iter().all(|&c| c.is_ascii_hexdigit() || c == b'-') {
                return false;
            }
        }
        let at = p + (group - (p - first) % group) % group;
        let end = self.row_end(i).min(at + SAMPLE);
        if at >= end {
            return true;
        }
        decode(&self.chars[at..end], scratch);
        match coding {
            Coding::Utf8 => {
                let mut bad = Vec::new();
                text_of(scratch, &mut bad);
                bad.len() * 3 <= scratch.len()
            }
            Coding::Utf16 { odd, be, marked } => {
                if scratch.len() >= UNITS_MIN && sample_is_text(scratch) {
                    return false;
                }
                let skip = (odd + (at - first) * bits / 8) % 2;
                let part = scratch.get(skip..).unwrap_or_default();
                let ok = |u: &u16| if marked { any_unit(*u) } else { plain_unit(*u) };
                units(part, be).filter(ok).count() * 2 >= part.len() / 2
            }
        }
    }

    /// The stretches that are text, at every alignment: the sample of a row
    /// decides whether text starts there, and the sample of every further
    /// row whether it goes on. Below the original text (`depth`) the first
    /// alignment that gives text all the way is enough, which bounds nested
    /// runs that are text at every alignment.
    fn parts(&self, depth: u8, scratch: &mut Vec<u8>) -> Vec<Part> {
        let (decode, _, group) = self.codec();
        let chars = &self.chars[..];
        let n = self.rows.len();
        let mut out = Vec::new();
        for k in 0..if self.paired { 1 } else { group } {
            // sample points: the start of every row, every `MAX_RUN` chars
            // of a longer one
            let (mut row, mut p) = (0, 0);
            while row < n {
                if row % ROWS_PER_CHECK == ROWS_PER_CHECK - 1
                    && shield_core::budget::check().is_err()
                {
                    return out;
                }
                let row_end = self.row_end(row);
                let at = p + (group + k - p % group) % group;
                let end = if self.paired { chars.len() } else { row_end };
                let enough = row == 0 || row_end - self.rows[row].at >= MIN_B64;
                let coding = if enough && at + 2 <= end {
                    decode(&chars[at..end.min(at + SAMPLE)], scratch);
                    coding_of(scratch)
                } else {
                    None
                };
                let Some(coding) = coding else {
                    if p + MAX_RUN < row_end {
                        p += MAX_RUN;
                    } else {
                        row += 1;
                        p = row_end;
                    }
                    continue;
                };
                let coding = match coding {
                    Coding::Utf16 { .. } => {
                        decode(&chars[at..chars.len().min(at + UTF16_PROBE)], scratch);
                        settle_utf16(scratch, coding)
                    }
                    c => c,
                };
                let mut last = row + 1;
                while last < n && self.goes_on(last, at, coding, scratch) {
                    last += 1;
                }
                let stop = self.row_end(last - 1);
                decode(&chars[at..stop], scratch);
                let mut bad = Vec::new();
                let (text, offs, grow) = match coding {
                    Coding::Utf8 => (text_of(scratch, &mut bad), None, (0, 0)),
                    Coding::Utf16 { odd, be, .. } => {
                        let (t, o) = utf16_text(scratch, odd, be, &mut bad);
                        (t, Some(o), if be { (0, 1) } else { (1, 0) })
                    }
                };
                let all = bad.is_empty() && row == 0 && last == n;
                out.push(Part {
                    first: at,
                    rows: (row, last),
                    text,
                    offs,
                    grow,
                    bad,
                });
                if depth > 0 && all {
                    return out;
                }
                (row, p) = (last, stop);
            }
        }
        out
    }

    /// Where the text of every row of `part` starts, and whether the row is
    /// whole.
    fn row_texts(&self, part: &Part) -> Vec<(usize, bool)> {
        let (_, bits, _) = self.codec();
        // the first byte that starts in the row
        let byte = |i: usize| {
            let at = self.row_end(i - 1).saturating_sub(part.first);
            (at * bits).div_ceil(8)
        };
        let (a, b) = part.rows;
        (a..b)
            .map(|i| {
                let lo = if i == a { 0 } else { byte(i) };
                let hi = if i + 1 == b { usize::MAX } else { byte(i + 1) };
                let k = part.bad.partition_point(|&x| x < lo);
                let whole = part.bad.get(k).is_none_or(|&x| x >= hi);
                let mut at = match &part.offs {
                    Some(o) => o.partition_point(|&x| (x as usize) < lo),
                    None => lo,
                }
                .min(part.text.len());
                while !part.text.is_char_boundary(at) {
                    at += 1;
                }
                (at, whole)
            })
            .collect()
    }

    /// Decodes the run and lists its texts. Every match in rows that are
    /// text and follow each other is reported on all of these rows, when
    /// they are no longer than a stream holds.
    fn read(self, depth: u8, scratch: &mut Vec<u8>, out: &mut Found) {
        let mut parts = self.parts(depth, scratch);
        if parts.is_empty() {
            return;
        }
        parts.sort_by_key(|p| p.rows.0);
        let n = self.rows.len();
        let pieces: Rc<[Piece]> = Rc::from(&self.pieces[..]);
        let mut parts = parts.into_iter().peekable();
        while let Some(first) = parts.next() {
            let (a, mut b) = first.rows;
            let mut group = vec![first];
            while let Some(p) = parts.next_if(|p| p.rows.0 <= b) {
                b = b.max(p.rows.1);
                group.push(p);
            }
            let (start, end) = (self.rows[a].src, self.rows[b - 1].end);
            let chars = if n == 1 {
                self.chars.len()
            } else {
                end - start
            };
            let shared = self.shared && (n > 1 || self.paired);
            let cut = start < self.from && !shared;
            let from = if shared { start.max(self.from) } else { start };
            let long = cut || chars > HOLD_CHARS;
            for part in group {
                self.list(part, (from, end), cut, long, &pieces, out);
            }
        }
    }

    fn list(
        &self,
        part: Part,
        rows_at: (usize, usize),
        cut: bool,
        long: bool,
        pieces: &Rc<[Piece]>,
        out: &mut Found,
    ) {
        let number = |b: u8| b.is_ascii_digit() || b == b'-';
        if self.form == Form::Base64 && self.chars.len() < MIN_B64 && !part.text.bytes().all(number)
        {
            return;
        }
        let n = self.rows.len();
        let (start, end) = if long {
            let (a, b) = part.rows;
            (self.rows[a].src, self.rows[b - 1].end)
        } else {
            rows_at
        };
        let (_, bits, _) = self.codec();
        let map = |offs: Option<Vec<u32>>| {
            if !long {
                Map::Run
            } else if n == 1 && !self.paired && offs.is_none() {
                Map::Scaled {
                    first: self.pieces[0].src + part.first,
                    bits,
                }
            } else {
                Map::Pieces {
                    pieces: pieces.clone(),
                    first: part.first,
                    bits,
                    offs,
                    grow: part.grow,
                    lead: self.lead,
                }
            }
        };
        let of = |text: String, whole: Whole, map: Map| Decoded {
            start,
            end,
            form: self.form,
            text,
            whole,
            map,
            open: self.open && end == self.rows[n - 1].end,
            cut,
            spread: n > 1 || self.paired,
        };
        if part.rows.1 - part.rows.0 == 1 {
            let whole = Whole::All(part.bad.is_empty());
            out.list.push(of(part.text, whole, map(part.offs)));
            return;
        }
        let rows = self.row_texts(&part);
        let few = !long && rows.len() <= FEW_LINES;
        let alone = apart(&part.text, &rows, part.offs.as_deref(), few);
        out.list
            .push(of(part.text, Whole::Lines(rows), map(part.offs)));
        if let Some((text, rows, offs)) = alone {
            out.list.push(of(text, Whole::Lines(rows), map(Some(offs))));
        }
    }
}

/// Rows read between two budget checks.
const ROWS_PER_CHECK: usize = 1024;

/// The rows of a wrapped run that may be values of their own, one per line
/// (a list of encoded keys or numbers): joined without their breaks, a value
/// would run into the next one. They are read a second time with a break
/// after each. Only a row that meets its neighbour in the middle of a word
/// is, when the word there has a digit or an `@` or 16 chars; of a run of a [`few`
/// lines](FEW_LINES) every such row (a list of names).
#[allow(clippy::type_complexity)]
fn apart(
    text: &str,
    rows: &[(usize, bool)],
    offs: Option<&[u32]>,
    few: bool,
) -> Option<(String, Vec<(usize, bool)>, Vec<u32>)> {
    let value = |w: Option<&str>| {
        w.is_some_and(|w| {
            w.len() >= 8 && w.bytes().any(|b| b.is_ascii_digit() || b == b'@')
                || w.chars().nth(15).is_some()
        })
    };
    let off = |i: usize| offs.map_or(i as u32, |o| o[i]);
    let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    let (mut out, mut starts, mut map) = (String::new(), Vec::new(), Vec::new());
    for (i, &(a, whole)) in rows.iter().enumerate() {
        let b = rows.get(i + 1).map_or(text.len(), |r| r.0);
        if a >= b {
            continue;
        }
        let line = &text[a..b];
        let before = word(line.chars().next()) && word(text[..a].chars().next_back());
        let after = word(line.chars().next_back()) && word(text[b..].chars().next());
        if before && (few || value(line.split_whitespace().next()))
            || after && (few || value(line.split_whitespace().next_back()))
        {
            starts.push((out.len(), whole));
            out.push_str(line);
            out.push('\n');
            map.extend((a..=b).map(off));
        }
    }
    map.push(off(text.len()));
    (!out.is_empty()).then_some((out, starts, map))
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
        whole: Whole::All(true),
        open: false,
        spread: false,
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
            whole: Whole::All(true),
            open: e == buf.len(),
            spread: false,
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

/// Whether 8 bytes may lie among separated hex digits: ASCII without the
/// letters `g` to `w` in either case (so nearly no block of a text), all
/// eight tested at once.
#[inline]
fn pairs_block(ch: &[u8; 8]) -> bool {
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let w = u64::from_le_bytes(*ch);
    // (bytes below 0x80: no sum carries into the next one)
    let x = (w & !HIGH) | 0x2020_2020_2020_2020;
    let from_g = x + 0x1919_1919_1919_1919;
    let from_x = x + 0x0808_0808_0808_0808;
    (w | (from_g & !from_x)) & HIGH == 0
}

/// Result of [`classify`].
struct Classes {
    runs: Vec<usize>,
    singles: Vec<usize>,
    /// Blocks that [`pairs_block`] accepts.
    pairs: Vec<usize>,
}

/// The start of every run of at least [`MIN_B64_DIGITS`] base64 chars in
/// `buf[from..]`, and every one-char token (an ASCII graphic char between
/// blanks, or at either end) when `want_spaced`.
///
/// Both are found from aligned 8-byte blocks: a run of 15 or more base64
/// chars holds a whole block of them, and a run of 15 or more one-char
/// tokens (29 bytes or more) holds a whole block that [`spaced_block`]
/// accepts. The blocks are tested with comparisons only; the text around
/// an accepted block is then read byte by byte.
fn classify(buf: &str, from: usize, want_spaced: bool) -> Classes {
    let bytes = &buf.as_bytes()[from..];
    let n = bytes.len();
    let (chunks, _) = bytes.as_chunks::<8>();
    let mut runs = Vec::new();
    let mut pairs = Vec::new();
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
        if pairs_block(ch) {
            pairs.push(from + p);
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
    Classes {
        runs,
        singles,
        pairs,
    }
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
                whole: Whole::All(true),
                open: false,
                spread: false,
                map: Map::Bytes(map),
                cut: false,
            });
        }
        i = j;
    }
}

/// `n` or `r` (or `t`) of an escape is not an encoding char: `\nQUJD`.
fn escape_letter(b: &[u8], i: usize) -> bool {
    matches!(b.get(i), Some(b'n' | b'r' | b't')) && i > 0 && b[i - 1] == b'\\'
}

/// Padding chars at `e`, at most `max`.
fn padding(b: &[u8], e: usize, max: usize) -> usize {
    b[e..].iter().take(max).take_while(|&&c| c == b'=').count()
}

/// What stands after the encoding chars of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gap {
    /// Not a line break.
    No,
    /// The text ends before that is known, or before the next line.
    Open,
    /// A line break; the next line has its first char after the prefix
    /// there.
    Next(usize),
}

/// The line break and the prefix of the next line at `e`: blanks, a line
/// break (LF, CRLF, CR, one of them after a backslash that continues the
/// line, or written as the escapes `\n`, `\r\n`), then the prefix (see the
/// module docs).
fn gap(b: &[u8], e: usize) -> Gap {
    let blank = |i: usize| matches!(b.get(i), Some(b' ' | b'\t'));
    let slashes = |i: usize| {
        b[i..]
            .iter()
            .take(MAX_SLASHES)
            .take_while(|&&c| c == b'\\')
            .count()
    };
    let mut i = e;
    while i - e < MAX_TRAIL && blank(i) {
        i += 1;
    }
    let n = slashes(i);
    let escaped = n > 0 && matches!(b.get(i + n), Some(b'n' | b'r'));
    if escaped {
        i += n + 1;
        if b[i - 1] == b'r' {
            let m = slashes(i);
            match b.get(i + m) {
                None => return Gap::Open,
                Some(b'n') if m > 0 => i += m + 1,
                _ => {}
            }
        }
    } else {
        i += n.min(1);
        match b.get(i) {
            None => return Gap::Open,
            // (more backslashes may come)
            Some(b'\\') if i + slashes(i) == b.len() => return Gap::Open,
            Some(b'\n') => i += 1,
            Some(b'\r') => {
                i += 1;
                if b.get(i) == Some(&b'\n') {
                    i += 1;
                }
            }
            _ => return Gap::No,
        }
    }
    let from = i;
    let mut comment = false;
    while i - from < MAX_PREFIX {
        match b.get(i) {
            None => return Gap::Open,
            Some(b' ' | b'\t' | b'>' | b'#' | b'*') => i += 1,
            Some(b'/')
                if !comment
                    && b.get(i + 1) == Some(&b'/')
                    && (blank(i + 2) || i + 2 == b.len()) =>
            {
                comment = true;
                i += 2;
            }
            Some(b'\\') => {
                let n = slashes(i);
                match b.get(i + n) {
                    None => return Gap::Open,
                    Some(b't') => i += n + 1,
                    _ => break,
                }
            }
            _ => break,
        }
    }
    Gap::Next(i)
}

/// The start of the encoding chars that end at `e`, not before `lo`.
fn line_back(b: &[u8], e: usize, lo: usize) -> usize {
    let mut s = e;
    while s > lo && is_b64(b[s - 1]) {
        s -= 1;
    }
    if s < e && escape_letter(b, s) {
        s += 1;
    }
    s
}

/// The end of the line before `i`, when only a break and a prefix (or the
/// start of them) stand between: the inverse of [`gap`].
fn gap_back(b: &[u8], i: usize, lo: usize) -> Option<usize> {
    let mut e = i;
    while e > lo {
        match b[e - 1] {
            b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'#' | b'*' | b'\\' => e -= 1,
            b'n' | b'r' | b't' if e - 1 > lo && b[e - 2] == b'\\' => e -= 2,
            // a comment mark: a break before it, a blank after it
            b'/' if e - 1 > lo
                && b[e - 2] == b'/'
                && (e == b.len() || matches!(b[e], b' ' | b'\t')) =>
            {
                let p = b[lo..e - 2]
                    .iter()
                    .rposition(|c| !matches!(c, b' ' | b'\t' | b'>' | b'#' | b'*'))
                    .map(|k| lo + k);
                match p {
                    Some(p) if b[p] == b'\n' || b[p] == b'\r' || escape_letter(b, p) => e -= 2,
                    _ => break,
                }
            }
            _ => break,
        }
        if i - e > MAX_GAP {
            return None;
        }
    }
    if e == lo || e == i {
        return None;
    }
    match gap(b, e) {
        Gap::Open => Some(e),
        Gap::Next(n) if n >= i => Some(e),
        _ => None,
    }
}

/// Lines of encoding chars in a row (one, for most runs).
#[derive(Debug)]
struct Lines {
    /// Start and end of the chars of every line.
    at: Vec<(usize, usize)>,
    open: bool,
}

/// Whether `ts..te`, shorter than a run, may be the last line of one: it
/// ends with the line, with padding or before a char that closes a
/// literal. (`true, true`: while the text ends there.) A word of a
/// sentence after the run is none, and no pair of digits with more of them
/// after it.
fn last_line(b: &[u8], ts: usize, te: usize) -> (bool, bool) {
    let pe = te + padding(b, te, 6);
    let pair = |i: usize| matches!(pair_at(b, i), Pair::At(..));
    if b.get(te) == Some(&b',') && te - ts <= 4 && pair(ts) {
        let blanks = b[te + 1..].iter().take_while(|&&c| c == b' ').count();
        if blanks <= 2 && pair(te + 1 + blanks) {
            return (false, false);
        }
    }
    match b.get(pe) {
        None => (true, true),
        _ if pe > te => (true, false),
        Some(c) if !c.is_ascii() => (true, false),
        Some(
            b'\n' | b'\r' | b'\\' | b'"' | b'\'' | b'`' | b'<' | b')' | b']' | b'}' | b',' | b';',
        ) => (true, false),
        Some(b' ' | b'\t') => {
            let blank = |c: &&u8| matches!(c, b' ' | b'\t');
            let n = b[pe..].iter().take(MAX_TRAIL).take_while(blank).count();
            let next = b.get(pe + n);
            (matches!(next, None | Some(b'\n' | b'\r')), next.is_none())
        }
        Some(_) => (false, false),
    }
}

/// The runs `spans` (from [`classify`]) with those that go on over a line
/// break put together.
fn wrapped(b: &[u8], spans: &[(usize, usize)]) -> Vec<Lines> {
    let start = |s: usize| s + usize::from(escape_letter(b, s));
    let mut out = Vec::with_capacity(spans.len());
    let mut i = 0;
    while i < spans.len() {
        let mut at = vec![(start(spans[i].0), spans[i].1)];
        i += 1;
        let open = loop {
            let (s, e) = at[at.len() - 1];
            let pe = e + padding(b, e, 6);
            if pe == b.len() {
                break true;
            }
            if pe > e || e - s < MIN_B64 {
                break false;
            }
            let n = match gap(b, e) {
                Gap::No => break false,
                Gap::Open => break true,
                Gap::Next(n) => n,
            };
            if spans.get(i).is_some_and(|x| start(x.0) == n) {
                at.push((n, spans[i].1));
                i += 1;
                continue;
            }
            let te = n + b[n..].iter().take_while(|&&c| is_b64(c)).count();
            if te == n {
                break false;
            }
            let (last, open) = last_line(b, n, te);
            if last {
                at.push((n, te));
            }
            break open;
        };
        out.push(Lines { at, open });
    }
    out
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
            if digits.iter().all(u8::is_ascii_hexdigit) && enough_hex(digits) {
                out.push((pe - digits.len(), pe, Form::Hex));
            }
            if part.iter().all(b32_upper) || part.iter().all(b32_lower) {
                out.push((ps, pe, Form::Base32));
            }
        }
        ps = pe + 1;
    }
    out
}

fn b32_upper(b: &u8) -> bool {
    b.is_ascii_uppercase() || matches!(b, b'2'..=b'7')
}

fn b32_lower(b: &u8) -> bool {
    b.is_ascii_lowercase() || matches!(b, b'2'..=b'7')
}

/// Enough hex digits to hold a value ([`MIN_HEX`], [`MIN_HEX_DIGITS`]).
fn enough_hex(digits: &[u8]) -> bool {
    let number = |p: &[u8; 2]| matches!(p, [b'3', b'0'..=b'9'] | [b'2', b'd' | b'D']);
    digits.len() >= MIN_HEX
        || digits.len() >= MIN_HEX_DIGITS && digits.as_chunks::<2>().0.iter().all(number)
}

/// The lines `i..j` of `lines` that are one run of `form`: a line that is
/// made of its chars (the first one at its end, after other text), and the
/// next ones as a whole. The start of the first one, and `j`.
fn lines_of(b: &[u8], lines: &[(usize, usize)], i: usize, form: Form) -> Option<(usize, usize)> {
    let (s, e) = lines[i];
    let of: fn(&u8) -> bool = match form {
        Form::Hex => u8::is_ascii_hexdigit,
        _ if b[s..e]
            .iter()
            .rev()
            .take(MIN_B64)
            .any(u8::is_ascii_lowercase) =>
        {
            b32_lower
        }
        _ => b32_upper,
    };
    let from = b[s..e]
        .iter()
        .rposition(|c| !of(c))
        .map_or(s, |k| s + k + 1);
    let hex_mark = from >= s + 2 && matches!(b[from - 1], b'x' | b'X') && b[from - 2] == b'0';
    if e - from < MIN_B64 || from > s && b[from - 1].is_ascii_alphanumeric() && !hex_mark {
        return None;
    }
    let more = lines[i + 1..]
        .iter()
        .take_while(|&&(s, e)| b[s..e].iter().all(of))
        .count();
    (more > 0).then_some((from, i + 1 + more))
}

/// One run of `form` over `lines`.
fn run_of<'a>(b: &'a [u8], lines: &[(usize, usize)], form: Form, from: usize) -> Run<'a> {
    let most = match form {
        Form::Base64 => 2,
        Form::Base32 => 6,
        _ => 0,
    };
    let chars: Cow<'a, [u8]> = match lines {
        &[(s, e)] => Cow::Borrowed(&b[s..e]),
        _ => {
            let mut v = Vec::with_capacity(lines.iter().map(|l| l.1 - l.0).sum());
            lines.iter().for_each(|l| v.extend_from_slice(&b[l.0..l.1]));
            Cow::Owned(v)
        }
    };
    let mut rows = Vec::with_capacity(lines.len());
    let mut pieces = Vec::with_capacity(lines.len());
    let mut at = 0;
    for &(s, e) in lines {
        rows.push(Row { at, src: s, end: e });
        pieces.push(Piece {
            at,
            src: s,
            stride: 0,
        });
        at += e - s;
    }
    // `0x` before hex digits is part of the run
    let s = rows[0].src;
    if form == Form::Hex && s >= 2 && matches!(b[s - 1], b'x' | b'X') && b[s - 2] == b'0' {
        rows[0].src = s - 2;
    }
    let last = rows.len() - 1;
    rows[last].end += padding(b, rows[last].end, most);
    Run {
        chars,
        form,
        lead: 0,
        paired: false,
        from,
        shared: start_seen(b, s, from),
        open: false,
        rows,
        pieces,
    }
}

/// Runs of base64 / base32 / hex chars `spans` (from [`classify`]). A run
/// that starts before `from` was cut by a stream: part of it was released.
fn find_encoded(buf: &str, from: usize, depth: u8, spans: &[(usize, usize)], out: &mut Found) {
    let b = buf.as_bytes();
    let mut scratch = Vec::new();
    let mut read = |mut run: Run<'_>, open: bool, out: &mut Found| {
        run.open = open;
        run.read(depth, &mut scratch, out);
    };
    for (n, l) in wrapped(b, spans).into_iter().enumerate() {
        if n % CHECK_EVERY == CHECK_EVERY - 1 && shield_core::budget::check().is_err() {
            return;
        }
        let lines = &l.at[..];
        let end = lines[lines.len() - 1].1;
        if end <= from {
            continue;
        }
        // (a line of hex digits, or of the base32 alphabet, is one of
        // base64 chars as well)
        let mut taken = [0usize; 2];
        for i in 0..lines.len() {
            if lines.len() > 1 {
                for (taken, form) in taken.iter_mut().zip([Form::Hex, Form::Base32]) {
                    if i < *taken {
                        continue;
                    }
                    let Some((s, j)) = lines_of(b, lines, i, form) else {
                        continue;
                    };
                    *taken = j;
                    let mut part = lines[i..j].to_vec();
                    part[0].0 = s;
                    let run = run_of(b, &part, form, from);
                    if form != Form::Hex || enough_hex(&run.chars) {
                        read(run, l.open && j == lines.len(), out);
                    }
                }
            }
            for (s, e, form) in plain_parts(b, lines[i].0, lines[i].1) {
                if i < taken[usize::from(form == Form::Base32)] {
                    continue;
                }
                let run = run_of(b, &[(s, e)], form, from);
                let ends = run.rows[0].end == b.len();
                read(run, ends || l.open && e == end, out);
            }
        }
        read(run_of(b, lines, Form::Base64, from), l.open, out);
    }
}

/// How the hex digits of a byte are marked in a separated run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    None,
    /// `0x`, `0X`
    Zero,
    /// This many backslashes and an `x`.
    Slash(usize),
}

impl Mark {
    fn len(self) -> usize {
        match self {
            Mark::None => 0,
            Mark::Zero => 2,
            Mark::Slash(n) => n + 1,
        }
    }
}

/// The two hex digits of a byte at `i`, after its mark.
enum Pair {
    No,
    /// The text ends inside it.
    Open,
    At(usize, Mark),
}

fn pair_at(b: &[u8], i: usize) -> Pair {
    let (mark, d) = match b.get(i) {
        None => return Pair::Open,
        Some(b'\\') => {
            let n = b[i..].iter().take(MAX_SLASHES).take_while(|&&c| c == b'\\');
            let n = n.count();
            match b.get(i + n) {
                None => return Pair::Open,
                Some(b'x' | b'X') => (Mark::Slash(n), i + n + 1),
                _ => return Pair::No,
            }
        }
        Some(b'0') if matches!(b.get(i + 1), Some(b'x' | b'X')) => (Mark::Zero, i + 2),
        Some(_) => (Mark::None, i),
    };
    for k in 0..2 {
        match b.get(d + k) {
            None => return Pair::Open,
            Some(c) if c.is_ascii_hexdigit() => {}
            _ => return Pair::No,
        }
    }
    // a longer number or word (after `\x4a` any text may follow)
    let word = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
    if !matches!(mark, Mark::Slash(_)) && b.get(d + 2).is_some_and(word) {
        return Pair::No;
    }
    Pair::At(d, mark)
}

/// Separated pairs of hex digits (see the module docs).
#[derive(Debug, Default)]
struct Pairs {
    digits: Vec<u8>,
    rows: Vec<Row>,
    pieces: Vec<Piece>,
    lead: usize,
    open: bool,
    /// Start of the last pair.
    last: usize,
}

impl Pairs {
    fn push(&mut self, b: &[u8], s: usize, d: usize) {
        let at = self.digits.len();
        self.digits.extend_from_slice(&b[d..d + 2]);
        self.last = s;
        if let Some(r) = self.rows.last_mut() {
            r.end = d + 2;
        }
        match self.pieces.last_mut() {
            // the second pair gives the distance
            Some(p) if p.stride == 0 => p.stride = d - p.src,
            Some(p) if p.source(at) == d => {}
            _ => self.pieces.push(Piece {
                at,
                src: d,
                stride: 0,
            }),
        }
    }

    /// The pairs from `i` on: one mark, one separator (a blank, a colon, a
    /// hyphen or a comma, the comma with or without a blank; none between
    /// `\x4a`), over any number of lines. Two blanks count as one.
    fn parse(&mut self, b: &[u8], i: usize) {
        self.parse_from(b, i);
        if self.rows.last().is_some_and(|r| r.at == self.digits.len()) {
            self.rows.pop();
        }
    }

    fn parse_from(&mut self, b: &[u8], i: usize) {
        self.digits.clear();
        self.rows.clear();
        self.pieces.clear();
        self.open = false;
        let mut at = i;
        let mut kind = None;
        let mut sep = None;
        self.rows.push(Row {
            at: 0,
            src: i,
            end: i,
        });
        loop {
            let d = match pair_at(b, at) {
                Pair::No => return,
                Pair::Open => {
                    self.open = true;
                    return;
                }
                Pair::At(_, m) if kind.is_some_and(|k| k != m) => return,
                Pair::At(d, m) => {
                    kind = Some(m);
                    self.lead = m.len();
                    d
                }
            };
            self.push(b, at, d);
            let e = d + 2;
            let c = match b.get(e) {
                None => {
                    self.open = true;
                    return;
                }
                Some(&c) => c,
            };
            let mark = matches!(c, b',' | b':' | b'-');
            match gap(b, e + usize::from(mark)) {
                Gap::Open => {
                    self.open = true;
                    return;
                }
                Gap::Next(n) => {
                    if matches!(pair_at(b, n), Pair::No) {
                        return;
                    }
                    if n < b.len() {
                        self.rows.push(Row {
                            at: self.digits.len(),
                            src: n,
                            end: n,
                        });
                    }
                    at = n;
                    continue;
                }
                Gap::No => {}
            }
            let blank = |i: usize| usize::from(b.get(i) == Some(&b' '));
            at = match c {
                b' ' => e + 1 + blank(e + 1),
                b',' => e + 1 + blank(e + 1),
                b':' | b'-' => e + 1,
                b'\\' if matches!(kind, Some(Mark::Slash(_))) => e,
                _ => return,
            };
            if *sep.get_or_insert(c) != c {
                return;
            }
        }
    }
}

/// Whether the char at `i` may stand in a run of separated hex digits: the
/// digits and separators, and what a line break and the prefix of the next
/// line may hold ([`gap`]).
fn among_pairs(b: &[u8], i: usize) -> bool {
    class(b[i]) & (C_HEX | C_HEX_SEP) != 0
        || matches!(b[i], b'>' | b'#' | b'*' | b'/')
        || escape_letter(b, i)
}

/// Separated hex digits in `b[lb..]`: every run of enough pairs. It holds a
/// whole aligned block of 8 digits and separators (`blocks`, from
/// [`classify`]).
fn find_pairs(buf: &str, blocks: &[usize], lb: usize, from: usize, depth: u8, out: &mut Found) {
    let b = buf.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut pairs = Pairs::default();
    let mut scratch = Vec::new();
    let mut covered = lb;
    let mut n = 0usize;
    for &p in blocks {
        let ch = &b[p..p + 8];
        if p < covered
            || !(p..p + 8).all(|i| among_pairs(b, i))
            || !ch.iter().any(|&c| class(c) & C_HEX_SEP != 0)
            || !ch.iter().any(|&c| class(c) & C_HEX != 0)
        {
            continue;
        }
        n += 1;
        if n.is_multiple_of(CHECK_EVERY) && shield_core::budget::check().is_err() {
            return;
        }
        let mut i = p;
        while i > covered && among_pairs(b, i - 1) {
            i -= 1;
        }
        let re = (p..b.len())
            .find(|&i| !among_pairs(b, i))
            .unwrap_or(b.len());
        while i < re {
            let starts = match b[i] {
                b'\\' => i == lb || b[i - 1] != b'\\',
                c => c.is_ascii_hexdigit() && (i == 0 || !word(b[i - 1])),
            };
            if !starts || !matches!(pair_at(b, i), Pair::At(..)) {
                i += 1;
                continue;
            }
            pairs.parse(b, i);
            let end = pairs.rows.last().map_or(i + 1, |r| r.end);
            if !enough_hex(&pairs.digits) {
                // the last pair may start a run written in another way (one
                // that was released ended the run before)
                i = match pairs.last {
                    l if l <= i => i + 1,
                    l if l < from => end.max(i + 1),
                    l => l,
                };
                continue;
            }
            if end > from {
                let run = Run {
                    chars: Cow::Borrowed(&pairs.digits),
                    rows: pairs.rows.clone(),
                    pieces: pairs.pieces.clone(),
                    form: Form::Hex,
                    lead: pairs.lead,
                    paired: true,
                    from,
                    shared: start_seen(b, i, from),
                    open: pairs.open,
                };
                run.read(depth, &mut scratch, out);
            }
            i = end;
        }
        covered = i.max(re);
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
        let mut bad = Vec::new();
        let text = text_of(&scratch, &mut bad);
        out.list.push(Decoded {
            start: s,
            end: e + 2,
            form: Form::Ascii85,
            text,
            whole: Whole::All(bad.is_empty()),
            open: e + 2 == buf.len(),
            spread: false,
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
        let mut bad = Vec::new();
        let text = text_of(&bytes, &mut bad);
        out.list.push(Decoded {
            start: s,
            end,
            form: Form::Percent,
            text,
            whole: Whole::All(bad.is_empty()),
            open: end == buf.len(),
            spread: false,
            map: Map::Bytes(map),
            cut: s < from,
        });
    }
}

/// Start of the part of a run of base64 chars before `from`, over line
/// breaks too, at most [`LOOK_BEHIND`] bytes back.
fn run_behind(b: &[u8], from: usize) -> usize {
    let lo = from.saturating_sub(LOOK_BEHIND);
    let mut s = from;
    // (released up to the end of a line: the run goes on after the break)
    if s < b.len() && (is_b64(b[s]) || matches!(gap(b, s), Gap::Next(_) | Gap::Open)) {
        s = line_back(b, s, lo);
    }
    loop {
        match gap_back(b, s, lo) {
            Some(e) => s = line_back(b, e, lo),
            None => return s,
        }
    }
}

/// The same for separated hex digits.
fn pairs_behind(b: &[u8], from: usize) -> usize {
    let lo = from.saturating_sub(LOOK_BEHIND);
    let mut s = from;
    while s > lo && among_pairs(b, s - 1) {
        s -= 1;
    }
    s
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
    let lb = run_behind(bytes, from).min(pairs_behind(bytes, from));
    let Classes {
        runs,
        mut singles,
        pairs,
    } = classify(buf, lb, forms.spaced);
    singles.retain(|&p| p >= from);
    let mut spans: Vec<(usize, usize)> = runs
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
        find_pairs(buf, &pairs, lb, from, forms.depth, &mut out);
        find_ascii85(buf, from, &mut out);
        find_percent(buf, from, &mut out);
    }
    // (a line of a wrapped run that was released)
    spans.retain(|&(_, e)| e > from);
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
    let wrapped = wrapped_tail(buf.as_bytes(), None);
    [run, wrapped, spaced_tail(buf), hold_encoded(buf)]
        .into_iter()
        .flatten()
        .min()
}

/// What a check that reads the encoded forms only ([`Forms::encoded`])
/// holds of a stream: what [`hold_from`] does without the one-character
/// tokens, and of a run on one line only one that is text at its start (or
/// may be, while it is shorter than a sample). Identifiers, paths, digests
/// and binary data are not held.
#[derive(Debug, Default)]
pub(crate) struct TextHold {
    /// The run at the end of the last text was held, and is longer than
    /// what is: of its released part the start is no longer seen.
    cut: bool,
}

impl TextHold {
    /// Where the stream is held from. `from`: start of the part of `buf`
    /// that is scanned.
    pub(crate) fn hold_from(&mut self, buf: &str, from: usize) -> Option<usize> {
        let b = buf.as_bytes();
        let lo = b.len().saturating_sub(HOLD_CHARS);
        let pad = b.iter().rev().take(6).take_while(|&&c| c == b'=').count();
        let e = b.len() - pad;
        let line = &b[line_back(b, e, 0)..e];
        let mut run: Option<usize> = None;
        let mut cut = false;
        let mut scratch = Vec::new();
        if line.len() >= MIN_B64_DIGITS {
            for (decode, group, part) in line_codecs(line) {
                // (a mark before hex digits is part of the run)
                let s = e - part.len();
                let s = s - 2 * usize::from(s >= 2 && matches!(&b[s - 2..s], b"0x" | b"0X"));
                let text = if part.is_empty() {
                    false
                } else if s < from {
                    self.cut
                } else {
                    (0..group.min(part.len())).any(|k| {
                        let sample = &part[k..part.len().min(k + SAMPLE)];
                        decode(sample, &mut scratch);
                        coding_of(&scratch).is_some()
                            || sample.len() < SAMPLE && may_be_text(&scratch)
                    })
                };
                if text {
                    run = Some(run.map_or(s, |r| r.min(s)).max(lo));
                    cut |= s < from.max(lo);
                }
            }
        }
        let wrapped = wrapped_tail(b, Some((from, self.cut)));
        self.cut = cut || lo > 0 && wrapped == Some(lo) || wrapped == Some(from) && self.cut;
        [run, wrapped, hold_encoded(buf)]
            .into_iter()
            .flatten()
            .min()
    }
}

/// Whether more bytes may make a sample of these text ([`coding_of`]).
fn may_be_text(bytes: &[u8]) -> bool {
    let whole = &bytes[cut_prefix(bytes)..];
    let valid = match std::str::from_utf8(whole) {
        Ok(s) => Some(s),
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&whole[..e.valid_up_to()]).ok(),
        Err(_) => None,
    };
    valid.is_some_and(|s| !s.chars().any(control))
        || matches!(bytes, [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..])
        || UTF16_ORDERS.into_iter().any(|(odd, be)| {
            let part = bytes.get(odd..).unwrap_or_default();
            units(part, be).all(plain_unit)
        })
}

/// The part of [`hold_from`] that does not depend on the run of encoding
/// chars at the very end, on one line or wrapped: separated pairs,
/// percent-escapes and Ascii85.
fn hold_encoded(buf: &str) -> Option<usize> {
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
    let b = buf.as_bytes();
    [pairs_tail(b), percent(), ascii85()]
        .into_iter()
        .flatten()
        .min()
}

/// The start of a window for a run held from `s`: `lo` when the window
/// begins inside a break or a pair of it, so that a run longer than the
/// window always holds [`HOLD_CHARS`] chars, whatever its lines.
fn window_start(b: &[u8], s: usize, lo: usize) -> usize {
    let inside =
        |c: &u8| is_b64(*c) || class(*c) & C_HEX_SEP != 0 || matches!(c, b'>' | b'#' | b'*');
    if lo > 0 && s - lo <= MAX_GAP && b[lo..s].iter().all(inside) {
        lo
    } else {
        s
    }
}

/// What the sample of a line says, over all encodings and alignments.
struct LineText {
    /// A text may start at this line.
    starts: bool,
    /// A text that started before may go on in it ([`Run::goes_on`]).
    goes_on: bool,
}

/// The decoders of a line, with their alignments and the part of the line
/// that each reads: hex and base32 may follow other text (`sha-4a6f...`,
/// `0x4a6f...`).
fn line_codecs(line: &[u8]) -> [(Decoder, usize, &[u8]); 4] {
    let end = |of: fn(&u8) -> bool| {
        let s = line.iter().rposition(|c| !of(c)).map_or(0, |k| k + 1);
        let s = if line.len() - s < MIN_B64 {
            line.len()
        } else {
            s
        };
        &line[s..]
    };
    [
        (b64_decode, 4, line),
        (hex_decode, 2, end(u8::is_ascii_hexdigit)),
        (b32_decode, 8, end(b32_upper)),
        (b32_decode, 8, end(b32_lower)),
    ]
}

/// Whether UTF-16 text with a byte-order mark starts with the line: it goes
/// on in any language.
fn marked_line(line: &[u8], scratch: &mut Vec<u8>) -> bool {
    line_codecs(line).into_iter().any(|(decode, _, line)| {
        decode(&line[..line.len().min(8)], scratch);
        matches!(scratch[..], [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..])
    })
}

/// See [`LineText`].
fn line_text(line: &[u8], scratch: &mut Vec<u8>) -> LineText {
    let mut goes_on = false;
    let mut bad = Vec::new();
    for (decode, group, line) in line_codecs(line) {
        for k in 0..group.min(line.len()) {
            decode(&line[k..line.len().min(k + SAMPLE)], scratch);
            if coding_of(scratch).is_some() {
                return LineText {
                    starts: true,
                    goes_on: true,
                };
            }
            goes_on = goes_on || {
                bad.clear();
                text_of(scratch, &mut bad);
                bad.len() * 3 <= scratch.len()
                    || UTF16_ORDERS.into_iter().any(|(odd, be)| {
                        let part = scratch.get(odd..).unwrap_or_default();
                        units(part, be).filter(|&u| plain_unit(u)).count() * 2 >= part.len() / 2
                    })
            };
        }
    }
    LineText {
        starts: false,
        goes_on,
    }
}

/// Start of a run of encoding chars that goes on over a line break and may
/// reach the end of the text: the last line, or the break after it, may
/// still be written. Held is the text that may go on in the last line, from
/// the line it started at (so a block of binary data, or a list of names,
/// is not held); of a longer one the last [`HOLD_CHARS`] chars (all of them
/// ASCII), breaks and prefixes included. `released`: the chars before this
/// place were released, and whether a run that began there was held: if not,
/// no text had started in it.
fn wrapped_tail(b: &[u8], released: Option<(usize, bool)>) -> Option<usize> {
    let lo = b.len().saturating_sub(HOLD_CHARS);
    let mut e = b.len();
    for _ in 0..6 {
        if e > lo && b[e - 1] == b'=' {
            e -= 1;
        }
    }
    let mut s = line_back(b, e, lo);
    let mut lines = Vec::new();
    while let Some(e) = gap_back(b, s, lo) {
        // a last line and blanks after it: a break may follow
        let ends = s == b.len() && b[e..].iter().all(|c| matches!(c, b' ' | b'\t'));
        s = line_back(b, e, lo);
        if e - s >= MIN_B64 || s == lo {
            lines.push((s, e));
        } else if !ends {
            break;
        }
    }
    let first = window_start(b, lines.last()?.0, lo);
    // a text may have started before the window
    let cut = first == lo && lo > 0;
    let mut scratch = Vec::new();
    let (mut open, mut n) = (None, 0);
    while let Some(&(s, e)) = lines.get(n) {
        let oldest = n + 1 == lines.len();
        if let Some((from, held)) = released.filter(|r| s < r.0) {
            if held {
                open = Some(first.max(from));
            }
            break;
        }
        // (a few chars of a line that began before do not tell)
        if !(oldest && cut && e - s < SAMPLE) {
            let line = line_text(&b[s..e], &mut scratch);
            if !line.goes_on {
                break;
            }
            if !line.starts && !(oldest && cut) {
                n += 1;
                continue;
            }
        }
        open = Some(if oldest { first } else { s });
        n += 1;
    }
    let from = released.map_or(0, |r| r.0);
    let older = lines.iter().enumerate().skip(n).rev();
    for (k, &(s, e)) in older.filter(|(_, l)| l.0 >= from) {
        if marked_line(&b[s..e], &mut scratch) {
            return Some(if k + 1 == lines.len() { first } else { s });
        }
    }
    open
}

/// Start of a trailing run of at least [`HOLD_PAIRS`] separated pairs of hex
/// digits, the last one perhaps still written; its last [`HOLD_CHARS`] chars.
/// As of a wrapped run, only the text that may go on at its end is held: a
/// dump of binary data is not ([`pairs_text`]).
fn pairs_tail(b: &[u8]) -> Option<usize> {
    let lo = b.len().saturating_sub(HOLD_CHARS);
    let sep = |c: u8| {
        matches!(
            c,
            b' ' | b'\t' | b'\n' | b'\r' | b',' | b':' | b'-' | b'>' | b'#' | b'*' | b'/' | b'\\'
        )
    };
    // a pair of which only the mark or the first digit is written
    let n = b[lo..]
        .iter()
        .rev()
        .take(4)
        .take_while(|c| c.is_ascii_hexdigit() || matches!(c, b'x' | b'X'))
        .count();
    let part = &b[b.len() - n..];
    let digits = part.iter().rev().take(2).all(u8::is_ascii_hexdigit);
    let whole = match part {
        [_, _] => digits,
        [b'x' | b'X', ..] if n == 3 => digits,
        [b'0', b'x' | b'X', ..] if n == 4 => digits,
        _ => false,
    };
    let mut i = if whole { b.len() } else { b.len() - n };
    let (mut n, mut mark) = (0, None);
    let mut glued = true;
    let (mut numbers, mut odd, mut before) = (0, false, 0);
    // the pairs read, the last one first, and what stands after each
    let mut pairs: Vec<TailPair> = Vec::new();
    let mut kind = None;
    let finish = |pairs: &mut Vec<TailPair>, n: usize| {
        pairs.truncate(n);
        pairs.reverse();
        let first = pairs.first().filter(|_| n >= HOLD_PAIRS)?.at;
        let s = window_start(b, first, lo);
        let k = pairs_text(pairs, s == lo && lo > 0)?;
        Some(if k == 0 { s } else { pairs[k].at })
    };
    loop {
        let mut e = i;
        while e > lo {
            if sep(b[e - 1]) {
                e -= 1;
            } else if e - 1 > lo && escape_letter(b, e - 1) {
                e -= 2;
            } else {
                break;
            }
            if i - e > MAX_GAP {
                return finish(&mut pairs, n);
            }
        }
        if e == i && !glued || e < lo + 2 {
            break;
        }
        let mut d = e - 2;
        if !(b[d].is_ascii_hexdigit() && b[d + 1].is_ascii_hexdigit()) {
            break;
        }
        let x = d > lo && matches!(b[d - 1], b'x' | b'X');
        let m = if x && d > lo + 1 && b[d - 2] == b'0' {
            d -= 2;
            1
        } else if x && d > lo + 1 && b[d - 2] == b'\\' {
            d -= 2;
            while d > lo && b[d - 1] == b'\\' {
                d -= 1;
            }
            2
        } else {
            0
        };
        glued = m == 2;
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        if *mark.get_or_insert(m) != m
            || m < 2 && d > lo && word(b[d - 1]) && !escape_letter(b, d - 1)
        {
            break;
        }
        // numbers of two digits: no text has so many bytes without a hex
        // letter and some that are no text
        let v = |c: u8| HEX_VALS[c as usize] & 0x0F;
        let byte = v(b[e - 2]) * 16 + v(b[e - 1]);
        if b[e - 2].is_ascii_digit() && b[e - 1].is_ascii_digit() {
            numbers += 1;
            odd |= matches!(byte, 0x01..=0x08 | 0x10..=0x19 | 0x80..);
        } else {
            (numbers, odd) = (0, false);
            before = n + 1;
        }
        if odd && numbers >= HOLD_NUMBERS {
            n = before;
            break;
        }
        // another separator: another run begins with this pair or the next
        let gap = &b[e..i];
        let breaks = gap.iter().any(|c| matches!(c, b'\n' | b'\r' | b'n' | b'r'));
        let sep = gap.iter().find(|c| matches!(c, b',' | b':' | b'-'));
        let other = !breaks && kind.replace(sep).is_some_and(|k| k != sep);
        if let Some(next) = pairs.last_mut() {
            next.begins |= breaks || other;
        }
        pairs.push(TailPair {
            at: d,
            byte,
            begins: other,
        });
        n += 1;
        i = d;
    }
    finish(&mut pairs, n)
}

/// A pair of [`pairs_tail`].
struct TailPair {
    at: usize,
    byte: u8,
    /// A line, or a run with another separator, may begin with it.
    begins: bool,
}

/// The first pair of the text that may go on at the end of `pairs`, as
/// [`Run::parts`] reads them: text starts where a line does. `cut`: one may
/// have started before them.
fn pairs_text(pairs: &[TailPair], cut: bool) -> Option<usize> {
    let bytes: Vec<u8> = pairs.iter().map(|p| p.byte).collect();
    let begins = |k: &usize| *k == 0 || pairs[*k].begins;
    let mut open = cut.then_some(0);
    let mut marked = false;
    let mut bad = Vec::new();
    for k in (0..pairs.len()).filter(begins) {
        let sample = &bytes[k..bytes.len().min(k + SAMPLE / 2)];
        let short = sample.len() < SAMPLE / 2;
        if coding_of(sample).is_some() || short && may_be_text(sample) {
            marked |= matches!(sample, [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..]);
            open = open.or(Some(k));
            continue;
        }
        let next = (k + 1..k + sample.len()).find(begins);
        // (a few pairs of a line that began before do not tell)
        if cut && k == 0 && next.is_some() {
            continue;
        }
        bad.clear();
        let row = &bytes[k..next.unwrap_or(k + sample.len())];
        text_of(row, &mut bad);
        let goes_on = marked
            || bad.len() * 3 <= row.len()
            || UTF16_ORDERS.into_iter().any(|(odd, be)| {
                let part = row.get(odd..).unwrap_or_default();
                units(part, be).filter(|&u| plain_unit(u)).count() * 2 >= part.len() / 2
            });
        if !goes_on {
            open = None;
        }
    }
    open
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
    fn blocks_of_separated_hex_are_told_by_their_letters() {
        for c in 0..=255u8 {
            let want = c < 0x80 && !matches!(c, b'g'..=b'w' | b'G'..=b'W');
            for k in 0..8 {
                let mut ch = *b"4a 6f,xX";
                ch[k] = c;
                assert_eq!(pairs_block(&ch), want, "{c} at {k}");
            }
        }
    }

    /// Random texts made of the parts of wrapped and separated runs: a run
    /// that the stream may still be writing is held from its start (its
    /// last [`HOLD_CHARS`] chars), so that no part of it is released before
    /// it is read whole.
    #[test]
    fn an_open_run_is_held_from_its_start() {
        let mut seed = 7u64;
        let mut below = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as usize % n
        };
        let parts = [
            "QUJDREVGR0hJSktMTU5PUFFS",
            "U1RVVldYWVphYmNkZWZnaGlq",
            "a2xtbg",
            "34313432343334343435343634373438",
            "\n",
            "\r\n",
            "\\n",
            "\\r\\n",
            "\\\\n",
            "\\\n",
            "  ",
            " ",
            "\t",
            "> ",
            "# ",
            "// ",
            " * ",
            "//",
            "=",
            "==",
            "word ",
            "가",
            "41 42 43 44 45 46 47 48 49 4a 4b 4c 4d",
            "41:42:43:44:45:46:47:48:49:4a:4b:4c:4d",
            "0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b",
            "\\x41\\x42\\x43\\x44\\x45\\x46\\x47\\x48\\x49\\x4a\\x4b\\x4c",
            ", ",
            ":",
            "0x",
            "\\x",
            "4",
        ];
        let forms = Forms {
            encoded: true,
            spaced: false,
            reversed: false,
            depth: 0,
        };
        let (mut open, mut lines) = (0, 0);
        for _ in 0..60_000 {
            let s: String = (0..1 + below(12))
                .map(|_| parts[below(parts.len())])
                .collect();
            // the text may end inside any part
            let cut = s.len() - below(6).min(s.len());
            let Some(s) = s.get(..cut) else { continue };
            for d in find(s, 0, false, forms, &Marks::default()).list {
                if !d.open || d.form == Form::Percent {
                    continue;
                }
                open += 1;
                lines += usize::from(d.spread);
                let held = hold_from(s);
                assert!(held.is_some_and(|h| h <= d.start), "{s:?}: {d:?} {held:?}");
                let held = TextHold::default().hold_from(s, 0);
                assert!(
                    held.is_some_and(|h| h <= d.start),
                    "{s:?}: {d:?} text {held:?}"
                );
            }
        }
        assert!(open > 5_000 && lines > 2_000, "{open} {lines}");
    }

    #[test]
    fn hold_covers_trailing_runs() {
        assert_eq!(hold_from("see aGVsbG8gd29ybGQgaGVsbG8"), Some(4));
        assert_eq!(hold_from("see a b c d"), Some(4));
        assert_eq!(hold_from("ordinary words only"), None);
        assert_eq!(hold_from("a b"), None);
    }
}
