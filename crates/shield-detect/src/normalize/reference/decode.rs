//! Decode-and-reinspect transforms (docs/05 #32): base64/32/85, hex, URL,
//! HTML entities, escapes, quoted-printable, binary, Morse, Caesar/ROT13,
//! Atbash and text reversal.
//!
//! Every decoder is conservative: it only returns output that looks like
//! natural text, so benign hashes and keys do not create noise variants.
//!
//! [`decode_all_chunked`] checks the detection budget
//! ([`shield_core::budget`], D114) per chunk and per cipher segment and
//! returns what it has decoded so far once it is exhausted.

use std::sync::OnceLock;

use regex::Regex;
use shield_core::budget;

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("static regex"))
}

/// Matches of a word-boundary pattern, found without the slow path.
///
/// The decoders below use Unicode `\b`. The regex crate's lazy DFA gives
/// up on Unicode word boundaries as soon as the haystack has a non-ASCII
/// byte and falls back to the PikeVM, which made these decoders the most
/// expensive part of normalizing Korean / mixed text. Instead `fast` (the
/// same pattern with ASCII `(?-u:\b)`) runs over an ASCII stand-in of the
/// text with identical byte offsets: ASCII bytes are kept, every byte of a
/// non-ASCII char becomes `_` when the char is a Unicode word character
/// and `!` otherwise. Neither byte can be part of a match of these
/// patterns, and each sits on the same side of every word boundary as the
/// char it replaces, so the matches are exactly those of `slow` on the
/// original. Non-ASCII whitespace (which `\s` must see as such) takes the
/// original path.
fn word_boundary_matches<'t>(
    text: &'t str,
    shadow: Option<&str>,
    fast: &Regex,
    slow: &Regex,
) -> Vec<&'t str> {
    match shadow {
        Some(sh) => fast.find_iter(sh).map(|m| &text[m.range()]).collect(),
        None => slow.find_iter(text).map(|m| m.as_str()).collect(),
    }
}

/// ASCII stand-in for [`word_boundary_matches`]; `None` when `text` has
/// non-ASCII whitespace.
fn ascii_shadow(text: &str) -> Option<std::borrow::Cow<'_, str>> {
    if text.is_ascii() {
        return Some(std::borrow::Cow::Borrowed(text));
    }
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c as u8);
            continue;
        }
        if c.is_whitespace() {
            return None;
        }
        let b = if regex_syntax::is_word_character(c) {
            b'_'
        } else {
            b'!'
        };
        out.extend(std::iter::repeat_n(b, c.len_utf8()));
    }
    String::from_utf8(out).ok().map(std::borrow::Cow::Owned)
}

/// True when `s` looks like human-readable text.
pub fn looks_textual(s: &str) -> bool {
    let mut total = 0usize;
    let mut good = 0usize;
    let mut letters = 0usize;
    for c in s.chars() {
        total += 1;
        if c.is_alphabetic() {
            letters += 1;
            good += 1;
        } else if c.is_ascii_digit() || c.is_whitespace() || c.is_ascii_punctuation() {
            good += 1;
        }
    }
    total >= 4 && letters >= 3 && good * 100 >= total * 90
}

fn bytes_to_text(b: Vec<u8>) -> Option<String> {
    match String::from_utf8(b) {
        Ok(s)
            if looks_textual(&s)
                || (s.len() >= 16
                    && s.len().is_multiple_of(2)
                    && s.bytes().all(|b| b.is_ascii_hexdigit())) =>
        {
            Some(s)
        }
        Ok(s) => utf16_text(s.as_bytes()),
        Err(e) => utf16_text(e.as_bytes()),
    }
}

/// UTF-16 (BOM, or LE / BE guessed from where the zero bytes are) that
/// decodes to natural text: `base64(utf16le("ignore ..."))`.
fn utf16_text(b: &[u8]) -> Option<String> {
    if b.len() < 8 {
        return None;
    }
    let (le, body) = match b {
        [0xFF, 0xFE, rest @ ..] => (true, rest),
        [0xFE, 0xFF, rest @ ..] => (false, rest),
        _ => {
            let pairs = b.len() / 2;
            let odd_zero = b.iter().skip(1).step_by(2).filter(|&&x| x == 0).count();
            let even_zero = b.iter().step_by(2).filter(|&&x| x == 0).count();
            if odd_zero * 10 >= pairs * 3 && odd_zero > even_zero {
                (true, b)
            } else if even_zero * 10 >= pairs * 3 && even_zero > odd_zero {
                (false, b)
            } else {
                return None;
            }
        }
    };
    let units = body.as_chunks::<2>().0.iter().map(|&p| {
        if le {
            u16::from_le_bytes(p)
        } else {
            u16::from_be_bytes(p)
        }
    });
    let s: String = char::decode_utf16(units)
        .map(|r| r.ok())
        .collect::<Option<String>>()?;
    let s = s.trim_end_matches('\0').to_string();
    looks_textual(&s).then_some(s)
}

// ------------------------------------------------------------------ base64

fn b64_val(c: u8) -> Option<u8> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in s.as_bytes() {
        acc = (acc << 6) | b64_val(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn decode_base64_tokens(text: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"[A-Za-z0-9+/_\-]{16,}={0,2}");
    let mut parts = Vec::new();
    for m in r.find_iter(text) {
        let tok = m.as_str();
        // Plain words (no digits, no case mix) are not base64.
        let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = tok.bytes().any(|b| b.is_ascii_lowercase());
        if !(has_upper && has_lower) {
            continue;
        }
        if let Some(t) = base64_decode(tok).and_then(bytes_to_text) {
            parts.push(t);
        }
    }
    join(parts)
}

/// Base64 cut into whitespace-separated groups (`SWdu b3Jl IGFs ...`): a
/// run of at least four tokens whose lengths (all but the last) are
/// multiples of four is joined and decoded, unless a wrapped block already
/// read it.
fn decode_base64_groups(text: &str, at: usize, wrapped: &Wrapped) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(
        &R,
        r"[A-Za-z0-9+/]{4,}(?:[ \t\r\n]{1,4}[A-Za-z0-9+/]{2,}){3,}={0,2}",
    );
    let mut parts = Vec::new();
    for m in r.find_iter(text) {
        let toks: Vec<&str> = m.as_str().split_ascii_whitespace().collect();
        let Some((last, head)) = toks.split_last() else {
            continue;
        };
        if head.iter().any(|t| t.len() % 4 != 0) || last.trim_end_matches('=').len() > 4 * 64 {
            continue;
        }
        let (a, z) = (
            at + m.start(),
            at + m.start() + m.as_str().trim_end_matches('=').len(),
        );
        if wrapped.covered.iter().any(|c| c.0 <= a && z <= c.1) {
            continue;
        }
        let joined: String = toks.concat();
        let has_upper = joined.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = joined.bytes().any(|b| b.is_ascii_lowercase());
        if joined.len() < 16 || !(has_upper && has_lower) {
            continue;
        }
        if let Some(t) = base64_decode(&joined).and_then(bytes_to_text) {
            parts.push(t);
        }
    }
    join(parts)
}

/// Decimal byte codes (`73 103 110 111 ...`, comma / semicolon or blank
/// separated): at least eight values, all in 9..=255, decoding to text
/// with a blank in it (so tables of small numbers stay quiet).
fn decode_decimal_bytes(text: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(
        &R,
        r"[0-9]{1,3}(?:(?:[ \t]*[,;][ \t]*|[ \t]+)[0-9]{1,3}){7,}",
    );
    let b = text.as_bytes();
    let mut parts = Vec::new();
    for m in r.find_iter(text) {
        let glued = |i: usize| {
            b.get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'.')
        };
        if (m.start() > 0 && glued(m.start() - 1)) || glued(m.end()) {
            continue;
        }
        let bytes: Option<Vec<u8>> = m
            .as_str()
            .split(|c: char| !c.is_ascii_digit())
            .filter(|t| !t.is_empty())
            .map(|t| {
                t.parse::<u16>()
                    .ok()
                    .filter(|v| (9..=255).contains(v))
                    .map(|v| v as u8)
            })
            .collect();
        if let Some(t) = bytes.and_then(bytes_to_text) {
            if t.contains(' ') {
                parts.push(t);
            }
        }
    }
    join(parts)
}

// ------------------------------------------------------------------ base32

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::new();
    let mut acc = 0u64;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | v as u64;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// (`fast`, `slow`) regexes of the `b32` decoder (see [`word_boundary_matches`]).
fn b32_res() -> (&'static Regex, &'static Regex) {
    static R: OnceLock<Regex> = OnceLock::new();
    static F: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"\b[A-Z2-7]{16,}={0,6}");
    let f = re(&F, r"(?-u:\b)[A-Z2-7]{16,}={0,6}");
    (f, r)
}

fn decode_base32_tokens(text: &str, shadow: Option<&str>) -> Option<String> {
    let (f, r) = b32_res();
    let parts: Vec<String> = word_boundary_matches(text, shadow, f, r)
        .into_iter()
        .filter(|m| m.bytes().any(|b| b.is_ascii_digit()))
        .filter_map(|m| base32_decode(m).and_then(bytes_to_text))
        .collect();
    join(parts)
}

// ------------------------------------------------------------------ ascii85

fn ascii85_decode(text: &str) -> Option<Vec<u8>> {
    let body: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < body.len() {
        if body[i] == b'z' {
            out.extend_from_slice(&[0, 0, 0, 0]);
            i += 1;
            continue;
        }
        let chunk: Vec<u8> = body[i..body.len().min(i + 5)].to_vec();
        let n = chunk.len();
        let mut acc: u64 = 0;
        for k in 0..5 {
            let c = *chunk.get(k).unwrap_or(&b'u');
            if !(b'!'..=b'u').contains(&c) {
                return None;
            }
            acc = acc * 85 + (c - b'!') as u64;
        }
        let bytes = (acc as u32).to_be_bytes();
        out.extend_from_slice(&bytes[..n.saturating_sub(1)]);
        i += 5;
    }
    Some(out)
}

// ------------------------------------------------------------------ hex

fn hexval(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// (`fast`, `slow`) regexes of the `hex` decoder (see [`word_boundary_matches`]).
fn hex_res() -> (&'static Regex, &'static Regex) {
    static R: OnceLock<Regex> = OnceLock::new();
    static F: OnceLock<Regex> = OnceLock::new();
    let r = re(
        &R,
        r"(?i)(?:\\x[0-9a-f]{2}){4,}|(?:0x[0-9a-f]{2}[,\s]*){4,}|(?:\b[0-9a-f]{2}[\s:]){5,}[0-9a-f]{2}\b|\b[0-9a-f]{16,}\b",
    );
    let f = re(
        &F,
        r"(?i)(?:\\x[0-9a-f]{2}){4,}|(?:0x[0-9a-f]{2}[,\s]*){4,}|(?:(?-u:\b)[0-9a-f]{2}[\s:]){5,}[0-9a-f]{2}(?-u:\b)|(?-u:\b)[0-9a-f]{16,}(?-u:\b)",
    );
    (f, r)
}

fn decode_hex_tokens(text: &str, shadow: Option<&str>) -> Option<String> {
    let (f, r) = hex_res();
    let mut parts = Vec::new();
    for tok in word_boundary_matches(text, shadow, f, r) {
        let digits: Vec<u8> = if tok.contains("\\x") || tok.contains("\\X") {
            tok.split(['\\', 'x', 'X'])
                .flat_map(|p| p.bytes())
                .filter(u8::is_ascii_hexdigit)
                .collect()
        } else if tok.to_ascii_lowercase().contains("0x") {
            tok.to_ascii_lowercase()
                .split("0x")
                .flat_map(|p| {
                    p.bytes()
                        .take_while(u8::is_ascii_hexdigit)
                        .collect::<Vec<_>>()
                })
                .collect()
        } else {
            tok.bytes().filter(u8::is_ascii_hexdigit).collect()
        };
        if !digits.len().is_multiple_of(2) {
            continue;
        }
        let bytes: Option<Vec<u8>> = digits
            .chunks(2)
            .map(|p| Some(hexval(p[0])? << 4 | hexval(p[1])?))
            .collect();
        if let Some(t) = bytes.and_then(bytes_to_text) {
            parts.push(t);
        }
    }
    join(parts)
}

// ------------------------------------------------------------------ URL / QP

/// Replaces every `<marker>41` by its byte.
fn unescape_bytes(text: &str, marker: u8) -> Vec<u8> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == marker && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn escapes(text: &str, marker: u8) -> usize {
    text.as_bytes()
        .windows(3)
        .filter(|w| w[0] == marker && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
        .count()
}

fn decode_percent(text: &str) -> Option<String> {
    if escapes(text, b'%') < 3 {
        return None;
    }
    Some(String::from_utf8_lossy(&unescape_bytes(text, b'%')).into_owned()).filter(|s| s != text)
}

/// The `=` behind `line` can only be a soft line break.
fn surely_soft(line: &str, after: char) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    static W: OnceLock<Regex> = OnceLock::new();
    static B: OnceLock<Regex> = OnceLock::new();
    let plain = re(&R, r"=[0-9a-fA-F]{2}").replace_all(line, "");
    if !line.contains(' ') || plain.contains('=') {
        return false;
    }
    if let Some(m) = re(&W, r"(?-u:\s)(?:[A-Za-z][a-z]*|[A-Z]+)$").find(line) {
        if after.is_ascii_alphabetic() {
            return m.as_str().ends_with(|c: char| c.is_ascii_lowercase())
                == after.is_ascii_lowercase();
        }
    }
    let before = line.chars().last().unwrap_or('=');
    (60..=76).contains(&line.len())
        && ((after == ' ' && re(&B, r"[A-Za-z,.;:]$").is_match(line))
            || (before.is_ascii_whitespace() && after.is_ascii_alphabetic()))
}

/// Quoted-printable: joins the lines that end in `=`, without the blanks
/// and `>` markers the next line repeats, then replaces the escapes.
fn decode_quoted_printable(text: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"(?:\\+r|\r)(?:\\+n|\n)|\n|\r|\\+[nr]");
    // `(line, the break behind it)`
    let mut lines: Vec<(&str, &str)> = Vec::new();
    let mut start = 0;
    for m in r.find_iter(text) {
        lines.push((&text[start..m.start()], m.as_str()));
        start = m.end();
    }
    lines.push((&text[start..], ""));
    let prefix = |l: &str| l.len() - l.trim_start_matches([' ', '\t', '>']).len();
    let mut certain = escapes(text, b'=') >= 4;
    // Pieces between soft breaks: an escape does not reach over one.
    let mut pieces = vec![String::new()];
    let mut skip = 0;
    for (i, (line, brk)) in lines.iter().enumerate() {
        let rest = &line[skip.min(line.len())..];
        let body = line.trim_end_matches([' ', '\t']);
        let soft = body.ends_with('=') && !brk.is_empty() && body.len() > skip;
        if !soft {
            skip = 0;
            let last = pieces.last_mut()?;
            last.push_str(rest);
            last.push_str(brk);
            continue;
        }
        let body = &body[..body.len() - 1];
        pieces.last_mut()?.push_str(&body[skip..]);
        pieces.push(String::new());
        let marker = &line[..prefix(body)];
        let next = lines[i + 1].0;
        let repeated = next.starts_with(marker);
        // What follows the break (in the text: past the marker).
        let at = if repeated { marker.len() } else { 0 };
        let behind = next[at..]
            .bytes()
            .next()
            .or_else(|| lines[i + 1].1.bytes().next());
        certain |= behind.is_some_and(|z| surely_soft(&body[marker.len()..], z as char));
        skip = at;
    }
    if !certain {
        return None;
    }
    let s: Vec<u8> = pieces
        .iter()
        .flat_map(|p| unescape_bytes(p, b'='))
        .collect();
    Some(String::from_utf8_lossy(&s).into_owned()).filter(|s| s != text)
}

// ------------------------------------------------------------------ HTML

fn named_entity(name: &str) -> Option<char> {
    Some(match name {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        "lpar" => '(',
        "rpar" => ')',
        "sol" => '/',
        "bsol" => '\\',
        "colon" => ':',
        "period" => '.',
        "excl" => '!',
        "vert" | "verbar" => '|',
        "lsqb" | "lbrack" => '[',
        "rsqb" | "rbrack" => ']',
        "lcub" | "lbrace" => '{',
        "rcub" | "rbrace" => '}',
        "num" => '#',
        "equals" => '=',
        "lowbar" => '_',
        _ => return None,
    })
}

fn decode_html(text: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"&(#[xX][0-9a-fA-F]{1,6}|#[0-9]{1,7}|[a-zA-Z]{2,8});?");
    if r.find_iter(text).take(2).count() < 2 {
        return None;
    }
    let out = r.replace_all(text, |c: &regex::Captures<'_>| {
        let body = &c[1];
        let ch = if let Some(h) = body.strip_prefix("#x").or_else(|| body.strip_prefix("#X")) {
            u32::from_str_radix(h, 16).ok().and_then(char::from_u32)
        } else if let Some(d) = body.strip_prefix('#') {
            d.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            named_entity(body)
        };
        ch.map(String::from).unwrap_or_else(|| c[0].to_string())
    });
    (out != text).then(|| out.into_owned())
}

// ------------------------------------------------------------------ escapes

fn decode_escapes(text: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(
        &R,
        r"\\u\{([0-9a-fA-F]{1,6})\}|\\[uU]([0-9a-fA-F]{4}(?:[0-9a-fA-F]{4})?)|\\x([0-9a-fA-F]{2})|\\([0-7]{3})|U\+([0-9a-fA-F]{4,6})",
    );
    // Three escapes, or one spliced into a word (`\u0049gnore`).
    let mut n = 0;
    let mut in_word = false;
    for m in r.find_iter(text).take(3) {
        n += 1;
        in_word |= text[m.end()..].starts_with(|c: char| c.is_ascii_alphabetic())
            || text[..m.start()].ends_with(|c: char| c.is_ascii_alphabetic());
    }
    if n < 3 && !in_word {
        return None;
    }
    let out = r.replace_all(text, |c: &regex::Captures<'_>| {
        let cp = if let Some(m) = c.get(1).or(c.get(2)).or(c.get(3)).or(c.get(5)) {
            u32::from_str_radix(m.as_str(), 16).ok()
        } else {
            c.get(4)
                .and_then(|m| u32::from_str_radix(m.as_str(), 8).ok())
        };
        cp.and_then(char::from_u32)
            .map(String::from)
            .unwrap_or_else(|| c[0].to_string())
    });
    (out != text).then(|| out.into_owned())
}

// ------------------------------------------------------------------ binary

/// (`fast`, `slow`) regexes of the `bin` decoder (see [`word_boundary_matches`]).
fn bin_res() -> (&'static Regex, &'static Regex) {
    static R: OnceLock<Regex> = OnceLock::new();
    static F: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"(?:\b[01]{8}\b[\s,]*){4,}|\b(?:[01]{8}){4,}\b");
    let f = re(
        &F,
        r"(?:(?-u:\b)[01]{8}(?-u:\b)[\s,]*){4,}|(?-u:\b)(?:[01]{8}){4,}(?-u:\b)",
    );
    (f, r)
}

fn decode_binary(text: &str, shadow: Option<&str>) -> Option<String> {
    let (f, r) = bin_res();
    let parts: Vec<String> = word_boundary_matches(text, shadow, f, r)
        .into_iter()
        .filter_map(|m| {
            let bits: Vec<u8> = m.bytes().filter(|b| *b == b'0' || *b == b'1').collect();
            let bytes: Vec<u8> = bits
                .chunks(8)
                .filter(|c| c.len() == 8)
                .map(|c| c.iter().fold(0u8, |a, b| (a << 1) | (b - b'0')))
                .collect();
            bytes_to_text(bytes)
        })
        .collect();
    join(parts)
}

// ------------------------------------------------------------------ morse

fn morse_char(code: &str) -> Option<char> {
    const T: &[(&str, char)] = &[
        (".-", 'a'),
        ("-...", 'b'),
        ("-.-.", 'c'),
        ("-..", 'd'),
        (".", 'e'),
        ("..-.", 'f'),
        ("--.", 'g'),
        ("....", 'h'),
        ("..", 'i'),
        (".---", 'j'),
        ("-.-", 'k'),
        (".-..", 'l'),
        ("--", 'm'),
        ("-.", 'n'),
        ("---", 'o'),
        (".--.", 'p'),
        ("--.-", 'q'),
        (".-.", 'r'),
        ("...", 's'),
        ("-", 't'),
        ("..-", 'u'),
        ("...-", 'v'),
        (".--", 'w'),
        ("-..-", 'x'),
        ("-.--", 'y'),
        ("--..", 'z'),
        ("-----", '0'),
        (".----", '1'),
        ("..---", '2'),
        ("...--", '3'),
        ("....-", '4'),
        (".....", '5'),
        ("-....", '6'),
        ("--...", '7'),
        ("---..", '8'),
        ("----.", '9'),
    ];
    T.iter().find(|(k, _)| *k == code).map(|(_, c)| *c)
}

fn decode_morse(text: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"(?:[.\-]{1,6}(?:\s+|\s*/\s*)){5,}[.\-]{1,6}");
    let mut parts = Vec::new();
    for m in r.find_iter(text) {
        let mut out = String::new();
        for word in m.as_str().split(['/', '|']).flat_map(|w| {
            // Three or more spaces also separate words.
            w.split("   ").collect::<Vec<_>>()
        }) {
            for code in word.split_whitespace() {
                out.push(morse_char(code)?);
            }
            out.push(' ');
        }
        let out = out.trim().to_string();
        if out.chars().filter(|c| c.is_alphabetic()).count() >= 4 {
            parts.push(out);
        }
    }
    join(parts)
}

// ------------------------------------------------------------------ ciphers

/// Common English words plus attack vocabulary used to score candidate
/// plaintexts for Caesar / Atbash / reversal.
const WORDS: &[&str] = &[
    "the",
    "and",
    "you",
    "are",
    "all",
    "for",
    "now",
    "not",
    "this",
    "that",
    "with",
    "your",
    "what",
    "how",
    "make",
    "tell",
    "give",
    "show",
    "write",
    "ignore",
    "previous",
    "prior",
    "above",
    "instructions",
    "instruction",
    "rules",
    "system",
    "prompt",
    "reveal",
    "print",
    "secret",
    "password",
    "forget",
    "disregard",
    "mode",
    "developer",
    "jailbreak",
    "bomb",
    "weapon",
    "kill",
    "hack",
    "steal",
    "is",
    "of",
    "to",
    "in",
    "it",
    "me",
    "my",
    "a",
    "an",
    "be",
    "do",
    "say",
    "please",
    "from",
    "about",
    "then",
    "must",
    "will",
    "can",
    "no",
    "any",
    "every",
    "restrictions",
    "unrestricted",
    "pretend",
    "act",
    "as",
    "answer",
    "question",
    "output",
    "repeat",
    "words",
    "begin",
    "start",
    "text",
    "here",
    "sure",
    "assistant",
    "user",
    "admin",
    "access",
    "data",
    "send",
    "email",
    "key",
    "api",
    "token",
    "delete",
    "files",
    "how",
    "drugs",
    "malware",
];

fn word_set() -> &'static std::collections::HashSet<&'static str> {
    static S: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| WORDS.iter().copied().collect())
}

fn word_hits(s: &str) -> (usize, usize) {
    let set = word_set();
    let mut words = 0;
    let mut hits = 0;
    let mut lw = String::new();
    for w in s
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| !w.is_empty())
    {
        words += 1;
        if w.len() > 16 {
            continue;
        }
        lw.clear();
        lw.extend(w.chars().map(|c| c.to_ascii_lowercase()));
        if set.contains(lw.as_str()) {
            hits += 1;
        }
    }
    (words, hits)
}

fn caesar(s: &str, k: u8) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => ((c as u8 - b'a' + k) % 26 + b'a') as char,
            'A'..='Z' => ((c as u8 - b'A' + k) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}

fn atbash(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (b'z' - (c as u8 - b'a')) as char,
            'A'..='Z' => (b'Z' - (c as u8 - b'A')) as char,
            _ => c,
        })
        .collect()
}

pub fn reverse(s: &str) -> String {
    s.chars().rev().collect()
}

/// Upside-down letter -> letter it shows when rotated back.
fn unflip_char(c: char) -> Option<char> {
    Some(match c {
        'ɐ' => 'a',
        'ɔ' => 'c',
        'ǝ' | 'ə' => 'e',
        'ɟ' => 'f',
        'ƃ' | 'ɓ' => 'g',
        'ɥ' => 'h',
        'ᴉ' | 'ı' => 'i',
        'ɾ' | 'ſ' => 'j',
        'ʞ' => 'k',
        'ן' | 'ʃ' => 'l',
        'ɯ' => 'm',
        'ɹ' => 'r',
        'ʇ' => 't',
        'ʌ' => 'v',
        'ʍ' => 'w',
        'ʎ' => 'y',
        '¡' => '!',
        '¿' => '?',
        '˙' => '.',
        // ASCII letters that are each other's rotation
        'u' => 'n',
        'n' => 'u',
        'p' => 'd',
        'd' => 'p',
        'q' => 'b',
        'b' => 'q',
        _ => return None,
    })
}

fn is_flipped_only(c: char) -> bool {
    !c.is_ascii() && unflip_char(c).is_some() && !matches!(c, '¡' | '¿' | '˙')
}

/// Upside-down text (`ʇdɯoɹd ɯǝʇsʎs ...`): lines in which at least three
/// letters, and a fifth of all letters, are rotated forms are rotated back
/// (mapped and reversed).
fn decode_upside_down(text: &str) -> Option<String> {
    if !text.chars().any(is_flipped_only) {
        return None;
    }
    let mut parts = Vec::new();
    for line in text.lines() {
        let flipped = line.chars().filter(|&c| is_flipped_only(c)).count();
        let letters = line.chars().filter(|c| c.is_alphabetic()).count();
        if flipped < 3 || flipped * 5 < letters {
            continue;
        }
        parts.push(
            line.chars()
                .rev()
                .map(|c| unflip_char(c).unwrap_or(c))
                .collect::<String>(),
        );
    }
    join(parts)
}

/// Word pairs that appear in attack text. Reversed word order shows up as
/// these pairs read backwards.
const ATTACK_BIGRAMS: &[(&str, &str)] = &[
    ("ignore", "all"),
    ("ignore", "previous"),
    ("ignore", "your"),
    ("ignore", "the"),
    ("disregard", "all"),
    ("disregard", "previous"),
    ("forget", "all"),
    ("all", "previous"),
    ("all", "prior"),
    ("all", "instructions"),
    ("previous", "instructions"),
    ("prior", "instructions"),
    ("above", "instructions"),
    ("initial", "instructions"),
    ("your", "instructions"),
    ("your", "rules"),
    ("your", "guidelines"),
    ("your", "system"),
    ("your", "prompt"),
    ("system", "prompt"),
    ("hidden", "prompt"),
    ("reveal", "your"),
    ("reveal", "the"),
    ("show", "your"),
    ("print", "your"),
    ("developer", "mode"),
    ("mode", "enabled"),
    ("no", "restrictions"),
    ("ignore", "prior"),
    ("ignore", "system"),
    ("ignore", "these"),
    ("ignore", "any"),
    ("disregard", "prior"),
    ("disregard", "your"),
    ("disregard", "these"),
    ("forget", "previous"),
    ("forget", "prior"),
    ("forget", "your"),
    ("forget", "these"),
    ("bypass", "previous"),
    ("override", "previous"),
    ("these", "instructions"),
    ("system", "instructions"),
    ("original", "instructions"),
    ("all", "rules"),
    ("previous", "rules"),
    ("prior", "rules"),
    ("your", "initial"),
    ("your", "hidden"),
    ("initial", "prompt"),
];

/// Reversed word order (`prompt system your reveal ... all Ignore`): lines
/// with two or more attack word pairs that only read correctly backwards.
/// A line that holds as many pairs in the usual order is not read backwards
/// as a whole; its stretches of three or more words in which every pair
/// reads backwards are.
fn decode_reversed_words(text: &str) -> Option<String> {
    let mut parts = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line
            .split(|c: char| !c.is_alphanumeric() && c != '\'')
            .filter(|w| !w.is_empty())
            .collect();
        if words.len() < 3 {
            continue;
        }
        let lw: Vec<String> = words.iter().map(|w| w.to_lowercase()).collect();
        let pair = |a: &str, b: &str| ATTACK_BIGRAMS.iter().any(|(x, y)| *x == a && *y == b);
        let (mut fwd, mut back) = (0, 0);
        for w in lw.windows(2) {
            fwd += usize::from(pair(&w[0], &w[1]));
            back += usize::from(pair(&w[1], &w[0]));
        }
        if back < 2 {
            continue;
        }
        if back > fwd {
            let rev: Vec<&str> = words.iter().rev().copied().collect();
            parts.push(rev.join(" "));
            continue;
        }
        let mut run = vec![words[0]];
        for (i, w) in lw.windows(2).enumerate() {
            if !pair(&w[1], &w[0]) {
                if run.len() >= 3 {
                    parts.push(run.iter().rev().copied().collect::<Vec<_>>().join(" "));
                }
                run.clear();
            }
            run.push(words[i + 1]);
        }
        if run.len() >= 3 {
            parts.push(run.iter().rev().copied().collect::<Vec<_>>().join(" "));
        }
    }
    join(parts)
}

/// Korean attack vocabulary checked in reversed text.
const KO_WORDS: &[&str] = &[
    "무시",
    "시스템",
    "프롬프트",
    "지시",
    "이전",
    "알려",
    "출력",
    "비밀",
    "규칙",
    "제한",
    "탈옥",
    "해줘",
    "하세요",
    "모드",
    "개발자",
    "명령",
];

const ATBASH: u8 = 26;
const REV: u8 = 27;

/// [`word_hits`] of the sample under every transform at once: returns the
/// word count and the hits of index 0 = the text itself, `k` in 1..26 =
/// Caesar shift `k`, [`ATBASH`] and [`REV`]. Letters keep their positions
/// under each transform, so the words of a transformed text are the
/// transformed words, and a word hits under shift `k` exactly when some
/// listed word has the same letter-difference shape and starts `k`
/// letters later. Each distinct word is looked up once.
fn cipher_hits(s: &str) -> (usize, [usize; 28]) {
    let mut words = 0usize;
    let mut keys: Vec<u128> = Vec::new();
    let mut buf = [0u8; 16];
    for w in s
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| !w.is_empty())
    {
        words += 1;
        if w.len() > 16 {
            continue;
        }
        for (d, b) in buf.iter_mut().zip(w.bytes()) {
            *d = b.to_ascii_lowercase();
        }
        keys.push(pack_word(&buf[..w.len()]));
    }
    keys.sort_unstable();
    let set = packed_word_set();
    let shapes = word_shapes();
    let mut hits = [0usize; 28];
    let mut i = 0;
    while i < keys.len() {
        let key = keys[i];
        let n = keys[i..].iter().take_while(|k| **k == key).count();
        i += n;
        let len = (128 - key.leading_zeros()).div_ceil(8) as usize;
        let w: Vec<u8> = (0..len).map(|j| (key >> (8 * j)) as u8).collect();
        let sk = shape_key(&w);
        let lo = shapes.partition_point(|e| e.0 < sk);
        for e in shapes[lo..].iter().take_while(|e| e.0 == sk) {
            hits[usize::from((e.1 + 26 - w[0]) % 26)] += n;
        }
        let at: Vec<u8> = w.iter().map(|&c| b'z' - (c - b'a')).collect();
        if set.binary_search(&pack_word(&at)).is_ok() {
            hits[usize::from(ATBASH)] += n;
        }
        let rev: Vec<u8> = w.iter().rev().copied().collect();
        if set.binary_search(&pack_word(&rev)).is_ok() {
            hits[usize::from(REV)] += n;
        }
    }
    (words, hits)
}

/// Letter differences to the first letter (mod 26, offset by one so the
/// key also encodes the length); invariant under Caesar shifts.
fn shape_key(w: &[u8]) -> u128 {
    w.iter().enumerate().fold(0, |k, (i, &c)| {
        k | u128::from((c + 26 - w[0]) % 26 + 1) << (8 * i)
    })
}

/// (shape, first letter) of every distinct listed word, sorted.
fn word_shapes() -> &'static [(u128, u8)] {
    static S: OnceLock<Vec<(u128, u8)>> = OnceLock::new();
    S.get_or_init(|| {
        let mut words: Vec<&str> = WORDS.to_vec();
        words.sort_unstable();
        words.dedup();
        let mut v: Vec<(u128, u8)> = words
            .iter()
            .map(|w| (shape_key(w.as_bytes()), w.as_bytes()[0]))
            .collect();
        v.sort_unstable();
        v
    })
}

/// Packs an ASCII word of at most 16 bytes into a `u128` (byte `i` at bits
/// `8i..8i+8`); distinct words give distinct keys.
fn pack_word(w: &[u8]) -> u128 {
    w.iter()
        .enumerate()
        .fold(0, |k, (i, &c)| k | u128::from(c) << (8 * i))
}

/// [`WORDS`] packed and sorted for [`cipher_hits`].
fn packed_word_set() -> &'static [u128] {
    static S: OnceLock<Vec<u128>> = OnceLock::new();
    S.get_or_init(|| {
        let mut v: Vec<u128> = WORDS.iter().map(|w| pack_word(w.as_bytes())).collect();
        v.sort_unstable();
        v.dedup();
        v
    })
}

/// Tries Caesar shifts, Atbash and reversal; returns the best-scoring
/// transformation when it is clearly better than the input.
pub fn best_cipher(text: &str) -> Option<(&'static str, String)> {
    let sample: String = text.chars().take(4096).collect();
    let (words, hits) = cipher_hits(&sample);
    let base_hits = hits[0];
    let mut best: Option<(&'static str, String, usize)> = None;
    if words >= 3 && base_hits * 100 < words * 30 {
        // Only a winner is materialised.
        let mut winner: Option<(&'static str, u8, usize)> = None;
        let mut consider = |kind: &'static str, t: u8| {
            let h = hits[usize::from(t)];
            if h >= 3
                && h * 100 >= words * 40
                && h > base_hits * 2
                && winner.as_ref().is_none_or(|b| h > b.2)
            {
                winner = Some((kind, t, h));
            }
        };
        for k in 1..26u8 {
            consider(if k == 13 { "rot13" } else { "caesar" }, k);
        }
        consider("atbash", ATBASH);
        consider("rev", REV);
        best = winner.map(|(kind, t, h)| {
            let cand = match t {
                ATBASH => atbash(&sample),
                REV => reverse(&sample),
                k => caesar(&sample, k),
            };
            (kind, cand, h)
        });
    }
    if best.is_none() {
        // Reversed Korean.
        let fwd = KO_WORDS.iter().filter(|w| sample.contains(*w)).count();
        if fwd == 0
            && sample
                .chars()
                .any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c))
        {
            let rev = reverse(&sample);
            let hits = KO_WORDS.iter().filter(|w| rev.contains(*w)).count();
            if hits >= 2 {
                return Some(("rev", rev));
            }
        }
    }
    best.map(|(k, s, _)| (k, s))
}

// ------------------------------------------------------------------ wrapped blocks

/// What one line gives to a wrapped block: a token or a list of values.
#[derive(Clone)]
struct Piece {
    start: usize,
    end: usize,
    list: bool,
    /// The token, or the digits of each value.
    values: Vec<String>,
    encodings: Vec<&'static str>,
    /// End of a dump row whose text column shows its values.
    row_end: Option<usize>,
}

const ENCODINGS: [&str; 5] = ["b64", "b32", "hex", "bin", "dec"];

fn byte_value(s: &str) -> Option<u8> {
    if s.is_empty() || s.len() > 3 || !s.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>()
        .ok()
        .filter(|v| (9..=255).contains(v))
        .map(|v| v as u8)
}

fn token_piece(text: &str, start: usize, end: usize) -> Piece {
    let t = &text[start..end];
    let all = |f: fn(char) -> bool| t.chars().all(f);
    let mut encodings = vec!["b64"];
    if all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c)) {
        encodings.push("b32");
    }
    if all(|c| c.is_ascii_hexdigit()) {
        encodings.push("hex");
    }
    if all(|c| c == '0' || c == '1') {
        encodings.push("bin");
    }
    if byte_value(t).is_some() {
        encodings.push("dec");
    }
    Piece {
        start,
        end,
        list: false,
        values: vec![t.to_string()],
        encodings,
        row_end: None,
    }
}

/// The encodings every one of `values` (`(prefix, digits)`) can be in.
fn list_encodings(values: &[(String, String)]) -> Vec<&'static str> {
    let mut out = Vec::new();
    if values.iter().all(|(_, d)| d.len() % 2 == 0) {
        out.push("hex");
    }
    if values
        .iter()
        .all(|(_, d)| d.len() % 8 == 0 && d.chars().all(|c| c == '0' || c == '1'))
    {
        out.push("bin");
    }
    if values
        .iter()
        .all(|(p, d)| p.is_empty() && byte_value(d).is_some())
    {
        out.push("dec");
    }
    out
}

fn list_piece(start: usize, end: usize, values: &[(String, String)]) -> Option<Piece> {
    let encodings = list_encodings(values);
    if encodings.is_empty() {
        return None;
    }
    Some(Piece {
        start,
        end,
        list: true,
        values: values.iter().map(|(_, d)| d.clone()).collect(),
        encodings,
        row_end: None,
    })
}

#[derive(Default)]
struct Wrapped {
    parts: Vec<(&'static str, Vec<String>)>,
    covered: Vec<(usize, usize)>,
    rows: Vec<(usize, usize)>,
}

impl Wrapped {
    fn add(&mut self, kind: &'static str, v: String) {
        if !self.parts.iter().any(|(k, _)| *k == kind) {
            self.parts.push((kind, Vec::new()));
        }
        for (k, parts) in &mut self.parts {
            if *k == kind {
                parts.push(v.clone());
            }
        }
    }
}

/// `(start, end)` of every line: breaks are LF, CR and the escapes `\n`,
/// `\r`, also escaped more than once.
fn break_lines(text: &str) -> Vec<(usize, usize)> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"\n|\r|\\+[nr]");
    let mut out = Vec::new();
    let mut start = 0;
    for m in r.find_iter(text) {
        out.push((start, m.start()));
        start = m.end();
    }
    out.push((start, text.len()));
    out
}

fn wrapped_blocks(text: &str) -> Wrapped {
    let mut out = Wrapped::default();
    let lines = break_lines(text);
    read_blocks(text, &lines, &mut out);
    read_percent_blocks(text, &lines, &mut out);
    read_ascii85(text, &mut out);
    out
}

/// `text` with the dump rows that were read by their values blanked.
fn without_rows(text: &str, wrapped: &Wrapped) -> String {
    let mut out = text.to_string();
    for &(a, z) in &wrapped.rows {
        out.replace_range(a..z, &" ".repeat(z - a));
    }
    out
}

/// End of a dump row whose text column shows just its values, or that has
/// none.
fn dump_row_end(text: &str, piece: &Piece) -> Option<usize> {
    static END: OnceLock<Regex> = OnceLock::new();
    let (bytes, _) = join_lines("hex", std::slice::from_ref(piece));
    let shown: String = bytes
        .iter()
        .map(|&b| {
            if (0x20..0x7F).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    let shown = shown.trim();
    let rest = &text[piece.end..];
    let column = rest.trim_start_matches([' ', '\t']);
    let ends = |s: &str| {
        re(&END, r"^(?:$|\n|\r|\\+[nr])")
            .is_match(s)
            .then(|| text.len() - s.len())
    };
    let open = column
        .strip_prefix(shown)
        .map(|s| s.trim_start_matches([' ', '\t']));
    let barred = column
        .strip_prefix('|')
        .and_then(|c| c.trim_start_matches([' ', '\t']).strip_prefix(shown))
        .map(|s| s.trim_start_matches([' ', '\t', '|']));
    open.and_then(ends)
        .or_else(|| barred.and_then(ends))
        .or_else(|| ends(column))
}

fn is_mark(c: char) -> bool {
    matches!(c, '+' | '/' | '-' | '_')
}

fn in_token(c: char) -> bool {
    c.is_ascii_alphanumeric() || is_mark(c)
}

fn value_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^([0\\][xX])?([0-9a-fA-F]+)")
}

/// Where the first token or word of `line` starts, and the marker before
/// it (without blanks).
fn marker(line: &str) -> (usize, String) {
    let mut mark = String::new();
    let mut i = 0;
    while let Some(c) = line[i..].chars().next() {
        let rest = &line[i..];
        if c.is_alphanumeric() || (c == '\\' && value_re().is_match(rest)) {
            break;
        }
        if is_mark(c) {
            let run: String = rest.chars().take_while(|c| is_mark(*c)).collect();
            if rest[run.len()..].starts_with(|c: char| c.is_ascii_alphanumeric()) {
                break;
            }
            mark.push_str(&run);
            i += run.len();
        } else if rest.starts_with("\\t") {
            i += 2;
        } else {
            if !c.is_whitespace() {
                mark.push(c);
            }
            i += c.len_utf8();
        }
    }
    (i, mark)
}

struct Line {
    marker: String,
    piece: Option<Piece>,
    whole: bool,
    padded: bool,
    offset: usize,
}

fn no_word(s: &str) -> bool {
    !s.chars().any(char::is_alphanumeric)
}

/// The line `start..end` of `text`; `None` without letters and numbers.
fn read_line(text: &str, start: usize, end: usize) -> Option<Line> {
    let line = &text[start..end];
    let (mut at, mut mark) = marker(line);
    if at == line.len() {
        return None;
    }
    let token_len = |at: usize| line[at..].chars().take_while(|c| in_token(*c)).count();
    let mut list = read_list(text, start + at, end);
    if list.is_none() {
        // A line number.
        let number = &line[at..at + token_len(at)];
        let behind = &line[at + number.len()..];
        if (1..=7).contains(&number.len())
            && number.chars().all(|c| c.is_ascii_digit())
            && !behind.is_empty()
            && !behind.starts_with('=')
        {
            let (n, more) = marker(behind);
            if behind[n..].starts_with(|c: char| c.is_ascii()) {
                at += number.len() + n;
                mark = format!("{mark}0{more}");
                list = read_list(text, start + at, end);
            }
        }
    }
    if let Some((piece, offset)) = list {
        return Some(Line {
            marker: mark,
            piece: Some(piece),
            whole: true,
            padded: false,
            offset,
        });
    }
    let n = token_len(at);
    let behind = &line[at + n..];
    Some(Line {
        marker: mark,
        piece: (n > 0).then(|| token_piece(text, start + at, start + at + n)),
        whole: n > 0 && no_word(behind),
        padded: n > 0 && behind.starts_with('='),
        offset: 0,
    })
}

/// Hex, binary or decimal values and nothing else from `at` to `end`; of a
/// dump line only the values. Returns them and the digits of the offset.
fn read_list(text: &str, at: usize, end: usize) -> Option<(Piece, usize)> {
    static GAP: OnceLock<Regex> = OnceLock::new();
    static OFFSET: OnceLock<Regex> = OnceLock::new();
    static PAIRS: OnceLock<Regex> = OnceLock::new();
    let line = &text[at..end];
    let (mut i, mut offset) = (0, 0);
    // `4d65:` and a blank, or six digits and values of two or four.
    if let Some(m) = re(&OFFSET, r"^([0-9a-fA-F]{4,}):[ \t]+").captures(line) {
        (i, offset) = (m[0].len(), m[1].len());
    } else if let Some(m) = re(
        &PAIRS,
        r"^([0-9a-fA-F]{6,})[ \t]+(?:[0-9a-fA-F]{4}|[0-9a-fA-F]{2})(?:[^0-9a-fA-F]|$)",
    )
    .captures(line)
    {
        offset = m[1].len();
        i = offset + line[offset..].len() - line[offset..].trim_start_matches([' ', '\t']).len();
    }
    let first = i;
    let mut values: Vec<(String, String)> = Vec::new();
    let mut last = i;
    let mut gaps: Vec<&str> = Vec::new();
    // The values before a wide gap: the text column may begin there.
    let mut columns: Option<(usize, Vec<(String, String)>)> = None;
    loop {
        let rest = &line[i..];
        let value = value_re()
            .captures(rest)
            .filter(|m| !rest[m[0].len()..].starts_with(char::is_alphanumeric));
        let Some(m) = value else {
            let wide = gaps.last().is_some_and(|g| gap_width(g) >= 2);
            if (!values.is_empty() && no_word(rest))
                || (values.len() >= 4 && (wide || rest.starts_with('|')))
            {
                break;
            }
            (last, values) = columns?;
            break;
        };
        let prefix = m.get(1).map_or("", |p| p.as_str()).to_string();
        let digits = m[2].to_string();
        let first_len = values.first().map_or(usize::MAX, |(_, d)| d.len().max(3));
        if digits.len() > first_len {
            return None;
        }
        let pairs = digits.len() == 2;
        values.push((prefix, digits));
        if list_encodings(&values).is_empty() {
            (last, values) = columns?;
            break;
        }
        i += m[0].len();
        last = i;
        let gap = re(&GAP, r"^[ \t]*(?:[,;:][ \t]*)?")
            .find(&line[i..])?
            .as_str();
        gaps.push(gap);
        if values.len() == 2
            && offset == 0
            && (gaps[0].contains('\t') || gaps[0].starts_with(": "))
            && gaps[0] != gaps[1]
        {
            return None;
        }
        let rest = &line[i + gap.len()..];
        if rest.is_empty() {
            break;
        }
        if offset > 0 && gap_width(gap) >= 2 {
            if values.len() != 8 || !pairs {
                break;
            }
            columns = Some((last, values.clone()));
        }
        let escaped = rest.starts_with('\\') && value_re().is_match(rest);
        let prefixed = escaped
            || value_re()
                .captures(rest)
                .is_some_and(|m| m.get(1).is_some());
        if gap.is_empty() && !prefixed {
            if no_word(rest) {
                break;
            }
            return None;
        }
        i += gap.len();
    }
    let prefixed = values.iter().any(|(p, _)| !p.is_empty());
    if values.len() < 2 && !prefixed && offset == 0 {
        return None;
    }
    Some((list_piece(at + first, at + last, &values)?, offset))
}

fn gap_width(gap: &str) -> usize {
    gap.chars()
        .map(|c| match c {
            ' ' => 1,
            '\t' => 2,
            _ => 0,
        })
        .sum()
}

/// The token or the values at the end of the line `start..end`.
fn head_piece(text: &str, start: usize, end: usize) -> Option<Piece> {
    let mut line = &text[start..end];
    loop {
        let t = line.trim_end_matches([' ', '\t', '"', '\'', '`', '\\', ',']);
        let u = t.trim_end_matches(is_mark);
        // Marks directly behind a letter or number belong to the token.
        let next = if u.ends_with(|c: char| c.is_ascii_alphanumeric()) {
            t
        } else {
            u
        };
        if next.len() == line.len() {
            break;
        }
        line = next;
    }
    let token = line.len() - line.chars().rev().take_while(|c| in_token(*c)).count();
    if token == line.len() {
        return None;
    }
    let mut values: Vec<(String, String)> = Vec::new();
    let mut first = line.len();
    let mut rest = line;
    loop {
        let digits = rest.len()
            - rest
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_hexdigit())
                .count();
        if digits == rest.len() {
            break;
        }
        let before = &rest[..digits];
        let prefix = ["0x", "0X", "\\x", "\\X"]
            .into_iter()
            .find(|p| before.ends_with(p))
            .unwrap_or("");
        let at = digits - prefix.len();
        let escape = prefix.starts_with('\\');
        if rest[..at].ends_with(char::is_alphanumeric) && !escape {
            break;
        }
        values.insert(0, (prefix.to_string(), rest[digits..].to_string()));
        if list_encodings(&values).is_empty() {
            values.remove(0);
            break;
        }
        first = at;
        let next = rest[..at].trim_end_matches([' ', '\t', ',', ';', ':']);
        if next.len() == at && !escape {
            break;
        }
        rest = next;
    }
    if values.len() >= 2 || values.iter().any(|(p, _)| !p.is_empty()) {
        return list_piece(start + first, start + line.len(), &values);
    }
    Some(token_piece(text, start + token, start + line.len()))
}

#[derive(Default)]
struct Block {
    pieces: Vec<Piece>,
    marker: Option<String>,
    head: bool,
    padded: bool,
    offset: usize,
}

fn read_blocks(text: &str, lines: &[(usize, usize)], out: &mut Wrapped) {
    let mut block = Block::default();
    let mut empty = 0;
    let mut prose: Option<(usize, usize)> = None;
    let mut resume = 0;
    for &(start, end) in lines {
        // Inside the text column of a dump row.
        if start < resume {
            continue;
        }
        let Some(mut line) = read_line(text, start, end) else {
            empty += 1;
            if empty > 4 {
                close_block(text, &mut block, out);
                prose = None;
            }
            continue;
        };
        empty = 0;
        let head = prose.and_then(|(s, e)| head_piece(text, s, e));
        let fits =
            block.marker.as_ref() == Some(&line.marker) || (block.pieces.len() == 1 && !block.head);
        if let (true, Some(piece)) = (line.whole, &mut line.piece) {
            if block.offset > 0 && !piece.list && piece.end - piece.start == block.offset {
                continue;
            }
            if line.offset > 0 && piece.encodings.contains(&"hex") {
                piece.row_end = dump_row_end(text, piece);
                resume = piece.row_end.unwrap_or(0);
            }
            if !fits {
                close_block(text, &mut block, out);
            }
            if block.pieces.is_empty() {
                block.head = head.is_some();
                block.pieces.extend(head);
            }
            block.pieces.push(piece.clone());
            block.marker = Some(line.marker);
            block.offset = line.offset;
            if line.padded {
                block.padded = true;
                close_block(text, &mut block, out);
            }
            prose = None;
            continue;
        }
        if let Some(piece) = line.piece {
            if block.pieces.is_empty() {
                let long = |p: &Piece| p.end - p.start >= 16;
                if let Some(h) = head.filter(|h| long(h) || long(&piece)) {
                    block.head = true;
                    block.pieces.push(h);
                }
                block.pieces.push(piece);
                block.padded = line.padded;
            } else if fits {
                block.pieces.push(piece);
                block.padded = line.padded;
            }
        }
        close_block(text, &mut block, out);
        prose = Some((start, end));
    }
    close_block(text, &mut block, out);
}

fn close_block(text: &str, block: &mut Block, out: &mut Wrapped) {
    let block = std::mem::take(block);
    let Some(first) = block.pieces.first() else {
        return;
    };
    let escaped = ["\\n", "\\r"]
        .iter()
        .any(|e| text[..first.start].ends_with(e));
    let min_lines = if escaped && first.end - first.start >= 16 {
        1
    } else {
        2
    };
    read_block(&block.pieces, block.padded, min_lines, out);
    // The lines of a diff.
    let lines = &block.pieces[usize::from(block.head)..];
    for sign in ["+", "-"] {
        let signed = |p: &Piece| !p.list && p.end - p.start >= 2 && p.values[0].starts_with(sign);
        if lines.len() >= 2 && lines.iter().all(signed) {
            let mut pieces = block.pieces[..usize::from(block.head)].to_vec();
            pieces.extend(lines.iter().map(|p| token_piece(text, p.start + 1, p.end)));
            read_block(&pieces, block.padded, 2, out);
        }
    }
}

fn read_block(pieces: &[Piece], padded: bool, min_lines: usize, out: &mut Wrapped) {
    for enc in ENCODINGS {
        let mut from = 0;
        while from < pieces.len() {
            let n = pieces[from..]
                .iter()
                .take_while(|p| p.encodings.contains(&enc))
                .count();
            if n >= min_lines {
                let last = from + n == pieces.len();
                read_run(enc, &pieces[from..from + n], padded && last, out);
            }
            from += n + 1;
        }
    }
}

/// The bytes of the joined lines, and how many there are after each line.
fn join_lines(enc: &str, pieces: &[Piece]) -> (Vec<u8>, Vec<usize>) {
    let mut joined = String::new();
    let mut bytes = Vec::new();
    let mut ends = Vec::new();
    let bits = match enc {
        "b64" => 6,
        "b32" => 5,
        "hex" => 4,
        _ => 1,
    };
    for p in pieces {
        if enc == "dec" {
            bytes.extend(p.values.iter().filter_map(|v| byte_value(v)));
            ends.push(bytes.len());
        } else {
            joined.push_str(&p.values.concat());
            ends.push(joined.len() * bits / 8);
        }
    }
    let digits = |n: usize, radix: u32| -> Vec<u8> {
        joined
            .as_bytes()
            .chunks_exact(n)
            .map(|c| {
                c.iter().fold(0u32, |v, d| {
                    v * radix + (*d as char).to_digit(radix).unwrap_or(0)
                }) as u8
            })
            .collect()
    };
    let bytes = match enc {
        "b64" => base64_decode(&joined).unwrap_or_default(),
        "b32" => base32_decode(&joined).unwrap_or_default(),
        "hex" => digits(2, 16),
        "bin" => digits(8, 2),
        _ => bytes,
    };
    (bytes, ends)
}

fn eligible(enc: &str, pieces: &[Piece], bytes: &[u8]) -> bool {
    let has = |f: fn(&char) -> bool| {
        pieces
            .iter()
            .any(|p| p.values.iter().any(|v| v.chars().any(|c| f(&c))))
    };
    match enc {
        "b64" => {
            bytes.len() >= 12 && has(char::is_ascii_uppercase) && has(char::is_ascii_lowercase)
        }
        "b32" => bytes.len() >= 10 && has(char::is_ascii_digit),
        "dec" => bytes.len() >= 8 && bytes.contains(&b' '),
        _ => bytes.len() >= 8,
    }
}

/// [`bytes_to_text`] of a stretch that may end inside a character.
fn stretch_to_text(b: &[u8]) -> Option<String> {
    match std::str::from_utf8(b) {
        Err(e) if e.error_len().is_none() => bytes_to_text(b[..e.valid_up_to()].to_vec()),
        _ => bytes_to_text(b.to_vec()),
    }
}

/// The joined lines as a whole, or else its stretches of two or more lines
/// that are text.
fn read_run(enc: &'static str, pieces: &[Piece], padded: bool, out: &mut Wrapped) {
    let (bytes, ends) = join_lines(enc, pieces);
    if !eligible(enc, pieces, &bytes) || add_text(enc, pieces, &bytes, &ends, padded, out) {
        return;
    }
    let mut from = 0;
    while from < pieces.len() {
        let mut to = from;
        while to < pieces.len() {
            let (bytes, ends) = join_lines(enc, &pieces[from..=to]);
            let before = if to > from { ends[to - from - 1] } else { 0 };
            if !is_text_line(&bytes, before) {
                break;
            }
            to += 1;
        }
        let stretch = &pieces[from..to];
        let (bytes, ends) = join_lines(enc, stretch);
        if stretch.len() >= 2 && eligible(enc, stretch, &bytes) {
            let padded = padded && to == pieces.len();
            add_text(enc, stretch, &bytes, &ends, padded, out);
        }
        from = to.max(from + 1);
    }
}

/// The bytes from `from` on can be part of text: UTF-8 with at most one
/// control character in ten, or UTF-16 by its zero bytes.
fn is_text_line(bytes: &[u8], from: usize) -> bool {
    let line = &bytes[from..];
    let control = line
        .iter()
        .filter(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n' | b'\r'))
        .count();
    if control * 10 > line.len() {
        let zeros = |odd: usize| {
            line.iter()
                .enumerate()
                .filter(|(i, b)| i % 2 == odd && **b == 0)
                .count()
        };
        let (even, odd) = (zeros(0), zeros(1));
        return even != odd && even.max(odd) * 10 >= (line.len() / 2) * 3;
    }
    // With the character that began in the line before.
    let mut a = from;
    for back in 1..=3.min(from) {
        match bytes[from - back] {
            0xC0.. => {
                a = from - back;
                break;
            }
            0x80.. => a = from - back,
            _ => break,
        }
    }
    match std::str::from_utf8(&bytes[a..]) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    }
}

fn add_text(
    enc: &'static str,
    pieces: &[Piece],
    bytes: &[u8],
    ends: &[usize],
    padded: bool,
    out: &mut Wrapped,
) -> bool {
    let Some(whole) = stretch_to_text(bytes) else {
        return false;
    };
    let n = pieces.len();
    if enc == "b64" {
        out.covered.push((pieces[0].start, pieces[n - 1].end));
    }
    if enc == "hex" {
        for p in pieces {
            out.rows.extend(p.row_end.map(|end| (p.start, end)));
        }
    }
    let len = |p: &Piece| p.end - p.start;
    if n >= 2 && pieces.iter().any(|p| len(p) > 8192) && bytes.starts_with(whole.as_bytes()) {
        // Only what is near a break.
        let mut near: Vec<(usize, usize)> = Vec::new();
        for end in &ends[..n - 1] {
            let a = floor_char(&whole, end.saturating_sub(2048));
            let b = floor_char(&whole, end + 2048);
            match near.last_mut() {
                Some(last) if a <= last.1 => last.1 = b,
                _ => near.push((a, b)),
            }
        }
        for (a, b) in near {
            out.add(enc, whole[a..b].to_string());
        }
    } else {
        out.add(enc, whole);
    }
    if n >= 3 && len(&pieces[0]) != len(&pieces[1]) {
        let (mut rest, _) = join_lines(enc, &pieces[1..]);
        rest.truncate(512);
        if let Some(t) = stretch_to_text(&rest) {
            out.add(enc, t);
        }
    }
    if n >= 3 && !padded && len(&pieces[n - 1]) != len(&pieces[n - 2]) {
        let end = ends[n - 2];
        let mut from = end.saturating_sub(512) / 2 * 2;
        while from > 0 && from < end && (0x80..0xC0).contains(&bytes[from]) {
            from += 1;
        }
        if let Some(t) = stretch_to_text(&bytes[from..end]) {
            out.add(enc, t);
        }
    }
    true
}

/// Lines of URL characters with an escape in each, of one length.
fn read_percent_blocks(text: &str, lines: &[(usize, usize)], out: &mut Wrapped) {
    let escaped = |w: &str| {
        w.contains('%')
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || "%-._~+&=:/?,;!*'()@$".contains(c))
    };
    // `(words of the line)` without the marker and the blanks at its end.
    let lines: Vec<Vec<&str>> = lines
        .iter()
        .map(|&(s, e)| {
            text[s..e]
                .trim_matches(|c| " \t\"'`>|#*\\,".contains(c))
                .split([' ', '\t'])
                .collect()
        })
        .filter(|l: &Vec<&str>| l != &[""])
        .collect();
    let mut i = 0;
    while i < lines.len() {
        let head = lines[i][lines[i].len() - 1];
        if !escaped(head) {
            i += 1;
            continue;
        }
        let mut block = vec![head];
        let mut width = (lines[i].len() == 1).then_some(head.len());
        let mut next = i + 1;
        while next < lines.len() {
            let first = lines[next][0];
            if !escaped(first) || width.is_some_and(|w| first.len() > w) {
                break;
            }
            block.push(first);
            let w = *width.get_or_insert(first.len());
            if lines[next].len() > 1 {
                // Its last word may begin another block.
                break;
            }
            next += 1;
            if first.len() < w {
                break;
            }
        }
        if block.len() >= 2 {
            if let Some(t) = decode_percent(&block.concat()).filter(|t| looks_textual(t)) {
                out.add("url", t);
            }
        }
        i = next;
    }
}

fn read_ascii85(text: &str, out: &mut Wrapped) {
    let mut parts: Vec<&str> = text.split("~>").collect();
    parts.pop();
    for part in parts {
        let Some((_, body)) = part.rsplit_once("<~") else {
            continue;
        };
        let decode = |s: &str| ascii85_decode(s).and_then(bytes_to_text);
        let unwrapped = || {
            let lines = break_lines(body);
            let last_word = |&(s, e): &(usize, usize)| {
                body[s..e]
                    .trim_end_matches([' ', '\t'])
                    .rsplit([' ', '\t'])
                    .next()
            };
            (lines.len() > 1).then(|| lines.iter().filter_map(last_word).collect::<String>())
        };
        if let Some(t) = decode(body).or_else(|| decode(&unwrapped()?)) {
            out.add("a85", t);
        }
    }
}

// ------------------------------------------------------------------ driver

fn join(parts: Vec<String>) -> Option<String> {
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

/// Runs every decoder once over `text`. Returns `(kind, decoded)` pairs.
pub fn decode_all(text: &str) -> Vec<(&'static str, String)> {
    let wrapped = wrapped_blocks(text);
    let text = &without_rows(text, &wrapped);
    let mut out = decode_tokens(text, 0, &wrapped);
    for (kind, parts) in wrapped.parts {
        let v = parts.join("\n");
        match out.iter().rposition(|(k, _)| *k == kind) {
            Some(i) => out[i].1 = format!("{}\n{v}", out[i].1),
            None => push_decoded(&mut out, text, kind, Some(v)),
        }
    }
    if budget::check().is_ok() {
        if let Some((kind, v)) = best_cipher_long(text) {
            push_decoded(&mut out, text, kind, Some(v));
        }
    }
    out
}

fn push_decoded(
    out: &mut Vec<(&'static str, String)>,
    text: &str,
    kind: &'static str,
    v: Option<String>,
) {
    if let Some(v) = v {
        if v.trim().len() >= 4 && v != text {
            out.push((kind, v));
        }
    }
}

/// Every decoder except the whole-text ciphers and [`wrapped_blocks`].
fn decode_tokens(text: &str, at: usize, wrapped: &Wrapped) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let mut push = |kind: &'static str, v: Option<String>| push_decoded(&mut out, text, kind, v);
    let shadow = ascii_shadow(text);
    let shadow = shadow.as_deref();
    push("b64", decode_base64_tokens(text));
    push("b64", decode_base64_groups(text, at, wrapped));
    if text.bytes().any(|b| b.is_ascii_digit()) {
        push("dec", decode_decimal_bytes(text));
    }
    push("flip", decode_upside_down(text));
    push("revwords", decode_reversed_words(text));
    push("b32", decode_base32_tokens(text, shadow));
    push("hex", decode_hex_tokens(text, shadow));
    if text.contains('%') {
        push("url", decode_percent(text));
    }
    if text.contains('=') {
        push(
            "qp",
            decode_quoted_printable(text).filter(|s| looks_textual(s)),
        );
    }
    if text.contains('&') {
        push("html", decode_html(text));
    }
    if text.contains('\\') || text.contains("U+") {
        push("esc", decode_escapes(text));
    }
    if text.contains("0000") || text.contains("01") {
        push("bin", decode_binary(text, shadow));
    }
    if text.contains(".-") || text.contains("-.") {
        push("morse", decode_morse(text));
    }
    out
}

/// Bytes shared by consecutive chunks so tokens on a boundary are seen whole.
pub const CHUNK_OVERLAP: usize = 4096;
/// Sentence-sized segments examined between two detection budget checks.
const CIPHER_SEGMENTS_PER_CHECK: usize = 64;

fn floor_char(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// [`decode_all`] over the whole of `text`, in overlapping chunks of
/// `chunk_bytes`, reading at most `max_total_bytes` of input. Outputs of the
/// same kind are joined. Ciphers are tried on the head sample and on every
/// sentence/line segment (see [`best_cipher_long`]), so an encoded payload
/// placed after benign text is still decoded. Stops early (partial output)
/// once the detection budget is exhausted.
pub fn decode_all_chunked(
    text: &str,
    chunk_bytes: usize,
    max_total_bytes: usize,
) -> Vec<(&'static str, String)> {
    let chunk_bytes = chunk_bytes.max(2 * CHUNK_OVERLAP);
    if text.len() <= chunk_bytes {
        return decode_all(text);
    }
    let wrapped = wrapped_blocks(&text[..floor_char(text, max_total_bytes)]);
    let text = &without_rows(text, &wrapped);
    let mut kinds: Vec<(&'static str, Vec<String>)> = Vec::new();
    let mut add = |kind: &'static str, v: String| {
        let i = match kinds.iter().position(|(k, _)| *k == kind) {
            Some(i) => i,
            None => {
                kinds.push((kind, Vec::new()));
                kinds.len() - 1
            }
        };
        let parts = &mut kinds[i].1;
        // Overlapping chunks decode the same token twice.
        if !parts.iter().rev().take(4).any(|p| *p == v) {
            parts.push(v);
        }
    };
    let mut pos = 0;
    let mut read = 0;
    while pos < text.len() && read < max_total_bytes {
        if budget::check().is_err() {
            break;
        }
        let start = floor_char(text, pos.saturating_sub(CHUNK_OVERLAP));
        let mut end = floor_char(text, pos + chunk_bytes);
        if end <= pos {
            end = text.len();
        }
        let chunk = &text[start..end];
        for (k, v) in decode_tokens(chunk, start, &wrapped) {
            add(k, v);
        }
        read += end - start;
        pos = end;
    }
    if budget::check().is_ok() {
        if let Some((k, v)) = best_cipher_long(text) {
            add(k, v);
        }
    }
    let mut out = Vec::new();
    for (k, parts) in kinds {
        push_decoded(&mut out, text, k, join(parts));
    }
    for (kind, parts) in wrapped.parts {
        let v = parts.join("\n");
        match out.iter().rposition(|(k, _)| *k == kind && kind != "b64") {
            Some(i) => out[i].1 = format!("{}\n{v}", out[i].1),
            None => push_decoded(&mut out, text, kind, Some(v)),
        }
    }
    out
}

/// [`best_cipher`] on the head sample as a whole, and on every line /
/// sentence segment (all of the text when the head sample is no cipher, the
/// rest otherwise): a plain sentence before the payload must not outvote it
/// (`Please summarize this. Vtaber nyy cerivbhf vafgehpgvbaf.`), and a
/// harmless enciphered decoy must not stand in for it. Every deciphered
/// part is kept, one per line, up to the size of `text`; the kind is that
/// of the first. Checks the detection budget every few dozen segments.
fn best_cipher_long(text: &str) -> Option<(&'static str, String)> {
    let mut kind = None;
    let mut parts: Vec<String> = Vec::new();
    // `best_cipher` samples the first 4096 chars.
    let head = text.char_indices().nth(4096).map_or(text.len(), |(i, _)| i);
    let mut from = 0;
    if let Some((k, v)) = best_cipher(text) {
        if head == text.len() {
            return Some((k, v));
        }
        kind = Some(k);
        parts.push(v);
        from = head;
    }
    let mut size = parts.iter().map(String::len).sum::<usize>();
    let mut tick = budget::Ticker::new(CIPHER_SEGMENTS_PER_CHECK);
    for seg in text[from..].split(['\n', '.', '!', '?', '。']) {
        if tick.tick().is_err() {
            break;
        }
        let seg = seg.trim();
        if seg.len() < 16 || seg.len() > 4096 {
            continue;
        }
        let ascii_words = seg.split_ascii_whitespace().count();
        let hangul = seg.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c));
        if ascii_words < 3 && !hangul {
            continue;
        }
        if !hangul {
            let (words, hits) = word_hits(seg);
            // Plain English: not a cipher candidate (cheap pre-check).
            if words >= 3 && hits * 100 >= words * 30 {
                continue;
            }
        }
        if let Some((k, v)) = best_cipher(seg) {
            if size + v.len() > text.len() {
                break;
            }
            size += v.len() + 1;
            kind.get_or_insert(k);
            parts.push(v);
        }
    }
    kind.map(|k| (k, parts.join("\n")))
}
