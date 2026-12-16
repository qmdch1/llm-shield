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
/// multiples of four is joined and decoded.
fn decode_base64_groups(text: &str) -> Option<String> {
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

fn decode_ascii85(text: &str) -> Option<String> {
    let start = text.find("<~")?;
    let end = text[start..].find("~>")? + start;
    let body: Vec<u8> = text[start + 2..end]
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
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
    bytes_to_text(out)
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

fn percent_like_decode(text: &str, marker: u8, min: usize) -> Option<String> {
    let b = text.as_bytes();
    let count = b
        .windows(3)
        .filter(|w| w[0] == marker && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
        .count();
    if count < min {
        return None;
    }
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
        if marker == b'=' && b[i] == b'=' && i + 1 < b.len() && b[i + 1] == b'\n' {
            i += 2; // QP soft line break
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    let s = String::from_utf8_lossy(&out).into_owned();
    (s != text).then_some(s)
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
    let mut out = decode_tokens(text);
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

/// Every decoder except the whole-text ciphers.
fn decode_tokens(text: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let mut push = |kind: &'static str, v: Option<String>| push_decoded(&mut out, text, kind, v);
    let shadow = ascii_shadow(text);
    let shadow = shadow.as_deref();
    push("b64", decode_base64_tokens(text));
    push("b64", decode_base64_groups(text));
    if text.bytes().any(|b| b.is_ascii_digit()) {
        push("dec", decode_decimal_bytes(text));
    }
    push("flip", decode_upside_down(text));
    push("revwords", decode_reversed_words(text));
    push("b32", decode_base32_tokens(text, shadow));
    if text.contains("<~") {
        push("a85", decode_ascii85(text));
    }
    push("hex", decode_hex_tokens(text, shadow));
    if text.contains('%') {
        push("url", percent_like_decode(text, b'%', 3));
    }
    if text.contains('=') {
        push(
            "qp",
            percent_like_decode(text, b'=', 4).filter(|s| looks_textual(s)),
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
        for (k, v) in decode_tokens(chunk) {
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
