//! RFC 5322 / MIME messages (`.eml`, `message/rfc822`).
//!
//! * Recognised by content: a header block of `Name: value` lines (an
//!   mbox `From ` line allowed first) with at least two distinct
//!   well-known headers, one of them `From`, `Received`, `MIME-Version`,
//!   `Message-ID` or `Return-Path`. Without that the bytes stay plain text.
//! * Headers are unfolded; RFC 2047 encoded words (`=?charset?B|Q?...?=`)
//!   and RFC 2231 parameters (`filename*=utf-8''...`, continuations) are
//!   decoded with `encoding_rs`; raw 8-bit header bytes are UTF-8 if valid,
//!   else the message's charset.
//! * Bodies: `base64` (lenient: whitespace and stray characters skipped,
//!   as mail clients do), `quoted-printable`, `7bit` / `8bit` / `binary`;
//!   other transfer encodings (uuencode, ...) are not decoded and the part
//!   is not inspected. Text parts decode with their `charset`; text
//!   without one that is not UTF-8 goes through the legacy-encoding
//!   detection of plain text (and is refused when that cannot decide).
//! * Structure: `multipart/*` (alternative, mixed, related, signed, ...;
//!   preamble and epilogue are not shown by mail clients and are dropped),
//!   `message/rfc822` parts as attached messages. Inline `text/plain` and
//!   `text/html` parts without a file name are bodies; every other part is
//!   an attachment. Limits: [`MAX_PARTS`] parts per message, multipart
//!   nesting [`MAX_MULTIPART_DEPTH`], attached messages
//!   [`super::MAX_NESTED_DEPTH`]; decoded bytes count against the
//!   document's decompression budget; the deadline is checked per part.

use encoding_rs::Encoding;

use super::{clean_name, Attachment, Content, Message};
use crate::document::{Ctx, Doc, MAX_NESTED_DEPTH};
use crate::MediaError;

pub(crate) const MIME: &str = "message/rfc822";

/// Most MIME parts per message (all multipart levels).
pub(crate) const MAX_PARTS: usize = 1000;
/// Deepest multipart nesting.
pub(crate) const MAX_MULTIPART_DEPTH: u32 = 16;

const KNOWN: &[&str] = &[
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "date",
    "message-id",
    "mime-version",
    "received",
    "return-path",
    "content-type",
    "reply-to",
    "sender",
    "delivered-to",
    "in-reply-to",
    "references",
    "x-mailer",
];
const STRONG: &[&str] = &[
    "from",
    "received",
    "mime-version",
    "message-id",
    "return-path",
];

/// Whether `b` starts like an RFC 5322 message.
pub(crate) fn looks_like_eml(b: &[u8]) -> bool {
    let head = &b[..b.len().min(64 * 1024)];
    let mut seen: Vec<String> = Vec::new();
    let mut strong = false;
    let mut fields = 0usize;
    let mut first = true;
    let mut consumed = 0usize;
    for raw in head.split(|&c| c == b'\n') {
        consumed += raw.len() + 1;
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.is_empty() {
            return fields >= 2 && seen.len() >= 2 && strong;
        }
        if first && line.starts_with(b"From ") {
            first = false;
            continue;
        }
        first = false;
        if line[0] == b' ' || line[0] == b'\t' {
            if fields == 0 {
                return false;
            }
            continue;
        }
        let Some(colon) = line.iter().position(|&c| c == b':') else {
            return false;
        };
        let name = &line[..colon];
        if name.is_empty() || name.len() > 76 || !name.iter().all(|&c| (33..=126).contains(&c)) {
            return false;
        }
        fields += 1;
        if fields > 2000 {
            return false;
        }
        let lname = String::from_utf8_lossy(name).to_ascii_lowercase();
        if STRONG.contains(&lname.as_str()) {
            strong = true;
        }
        if KNOWN.contains(&lname.as_str()) && !seen.contains(&lname) {
            seen.push(lname);
        }
    }
    // Headers only (no body), all of them read.
    consumed >= b.len() && fields >= 2 && seen.len() >= 2 && strong
}

/// Header block and body of an entity.
fn split(b: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 0usize;
    while i < b.len() {
        let end = b[i..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(b.len(), |j| i + j);
        let line = &b[i..end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            return (&b[..i], b.get(end + 1..).unwrap_or(&[]));
        }
        i = end + 1;
    }
    (b, &[])
}

/// Unfolded header fields `(lower-case name, raw value)`.
fn headers(h: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for raw in h.split(|&c| c == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.is_empty() || line.starts_with(b"From ") && out.is_empty() {
            continue;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if let Some(last) = out.last_mut() {
                if last.1.len() < 64 * 1024 {
                    last.1.push(b' ');
                    last.1.extend_from_slice(line.trim_ascii());
                }
            }
            continue;
        }
        let Some(colon) = line.iter().position(|&c| c == b':') else {
            continue;
        };
        if out.len() >= 4096 {
            break;
        }
        let name = String::from_utf8_lossy(&line[..colon])
            .trim()
            .to_ascii_lowercase();
        out.push((name, line[colon + 1..].trim_ascii().to_vec()));
    }
    out
}

fn get<'h>(h: &'h [(String, Vec<u8>)], name: &str) -> Option<&'h [u8]> {
    h.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_slice())
}

fn label(cs: &str) -> Option<&'static Encoding> {
    let e = Encoding::for_label(cs.trim().trim_matches('"').as_bytes())?;
    // `replacement` / `x-user-defined` decode nothing useful.
    (e != encoding_rs::REPLACEMENT && e != encoding_rs::X_USER_DEFINED).then_some(e)
}

/// Raw header bytes to text (UTF-8 if valid, else `fallback`).
fn header_text(v: &[u8], fallback: &'static Encoding) -> String {
    match std::str::from_utf8(v) {
        Ok(s) => s.to_string(),
        Err(_) => fallback.decode_without_bom_handling(v).0.into_owned(),
    }
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Lenient base64: characters outside the alphabet are skipped, `=` ends
/// a quantum.
pub(crate) fn base64(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc = 0u32;
    let mut n = 0u32;
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => {
                // Padding: flush what the quantum holds, start over.
                match n {
                    2 => out.push((acc >> 4) as u8),
                    3 => {
                        out.push((acc >> 10) as u8);
                        out.push((acc >> 2) as u8);
                    }
                    _ => {}
                }
                acc = 0;
                n = 0;
                continue;
            }
            _ => continue,
        };
        acc = acc << 6 | u32::from(v);
        n += 1;
        if n == 4 {
            out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]);
            acc = 0;
            n = 0;
        }
    }
    match n {
        2 => out.push((acc >> 4) as u8),
        3 => {
            out.push((acc >> 10) as u8);
            out.push((acc >> 2) as u8);
        }
        _ => {}
    }
    out
}

/// Quoted-printable (`header`: `_` is a space, RFC 2047 Q).
pub(crate) fn quoted_printable(s: &[u8], header: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        let c = s[i];
        if c == b'=' {
            // Soft line break.
            let rest = &s[i + 1..];
            let ws = rest
                .iter()
                .take_while(|&&b| b == b' ' || b == b'\t')
                .count();
            match rest.get(ws) {
                Some(b'\n') => {
                    i += 2 + ws;
                    continue;
                }
                Some(b'\r') if rest.get(ws + 1) == Some(&b'\n') => {
                    i += 3 + ws;
                    continue;
                }
                None if ws == rest.len() => break,
                _ => {}
            }
            if let (Some(h), Some(l)) = (
                s.get(i + 1).copied().and_then(hex),
                s.get(i + 2).copied().and_then(hex),
            ) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
            out.push(c);
        } else if header && c == b'_' {
            out.push(b' ');
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

/// Why a `=?` did not start an encoded word.
enum NotAWord {
    /// Malformed before its text (checked without scanning ahead).
    Malformed,
    /// No `?=` after its text: no later `=?` can close either.
    Unclosed,
}

/// Decodes RFC 2047 encoded words in a header value.
///
/// Linear in the length of `v`: the scan for the closing `?=` runs only
/// for a well-formed `=?charset?B|Q?` start, and a scan that finds none
/// ends the decoding (the text of every later `=?` starts at or after
/// this one's, so none of them could close; the rest is kept verbatim).
/// A header line of many unclosed `=?a?b?` starts used to rescan the rest
/// of the line for each of them: quadratic, without a deadline check
/// (minutes of CPU for a few MiB).
pub(crate) fn decode_words(v: &str) -> String {
    let mut out = String::new();
    let mut rest = v;
    let mut last_was_word = false;
    while let Some(start) = rest.find("=?") {
        let (before, after) = rest.split_at(start);
        // `=?charset?enc?text?=`
        let parsed = (|| {
            let body = &after[2..];
            let q1 = body.find('?').ok_or(NotAWord::Malformed)?;
            let cs = &body[..q1];
            let enc = body.get(q1 + 1..q1 + 2).ok_or(NotAWord::Malformed)?;
            if body.get(q1 + 2..q1 + 3) != Some("?") {
                return Err(NotAWord::Malformed);
            }
            let b64 = match enc {
                "B" | "b" => true,
                "Q" | "q" => false,
                _ => return Err(NotAWord::Malformed),
            };
            let text_start = q1 + 3;
            let end = body[text_start..].find("?=").ok_or(NotAWord::Unclosed)? + text_start;
            let text = &body[text_start..end];
            let bytes = if b64 {
                base64(text.as_bytes())
            } else {
                quoted_printable(text.as_bytes(), true)
            };
            let cs = cs.split('*').next().unwrap_or(cs);
            let e = label(cs).unwrap_or(encoding_rs::WINDOWS_1252);
            let s = e.decode_without_bom_handling(&bytes).0.into_owned();
            Ok((s, 2 + end + 2))
        })();
        match parsed {
            Err(NotAWord::Unclosed) => {
                // What every later `=?` would give: the text verbatim.
                out.push_str(rest);
                return out;
            }
            Ok((s, len)) => {
                // Whitespace between adjacent encoded words is dropped.
                if !(last_was_word && before.trim().is_empty()) {
                    out.push_str(before);
                }
                out.push_str(&s);
                rest = &after[len..];
                last_was_word = true;
            }
            Err(NotAWord::Malformed) => {
                out.push_str(before);
                out.push_str("=?");
                rest = &after[2..];
                last_was_word = false;
            }
        }
    }
    out.push_str(rest);
    out
}

/// `type/subtype` and parameters of a `Content-Type` / disposition value.
fn params(v: &str) -> (String, Vec<(String, String)>) {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in v.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            ';' if !quoted => parts.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
        if parts.len() > 64 {
            break;
        }
    }
    parts.push(cur);
    let value = parts[0].trim().to_ascii_lowercase();
    let mut raw: Vec<(String, String)> = Vec::new();
    for p in parts.iter().skip(1) {
        let Some((k, v)) = p.split_once('=') else {
            continue;
        };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|x| x.strip_suffix('"'))
            .unwrap_or(v);
        raw.push((k, v.replace("\\\"", "\"").replace("\\\\", "\\")));
    }
    // RFC 2231: name*0*, name*1, ... and name*=charset'lang'%xx.
    let mut out: Vec<(String, String)> = Vec::new();
    let mut extended: Vec<(String, u32, bool, String)> = Vec::new();
    for (k, v) in raw {
        if let Some((base, rest)) = k.split_once('*') {
            let encoded = rest.ends_with('*') || rest.is_empty();
            let idx = rest.trim_end_matches('*').parse::<u32>().unwrap_or(0);
            extended.push((base.to_string(), idx, encoded, v));
        } else {
            out.push((k, v));
        }
    }
    extended.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    let mut names: Vec<String> = extended.iter().map(|e| e.0.clone()).collect();
    names.dedup();
    for name in names {
        let mut bytes = Vec::new();
        let mut cs: Option<&'static Encoding> = None;
        for (_, idx, encoded, v) in extended.iter().filter(|e| e.0 == name) {
            let mut v = v.as_str();
            if *idx == 0 && *encoded {
                let mut it = v.splitn(3, '\'');
                if let (Some(c), Some(_lang), Some(text)) = (it.next(), it.next(), it.next()) {
                    cs = label(c);
                    v = text;
                }
            }
            if *encoded {
                let b = v.as_bytes();
                let mut i = 0;
                while i < b.len() {
                    if b[i] == b'%' {
                        if let (Some(h), Some(l)) = (
                            b.get(i + 1).copied().and_then(hex),
                            b.get(i + 2).copied().and_then(hex),
                        ) {
                            bytes.push(h << 4 | l);
                            i += 3;
                            continue;
                        }
                    }
                    bytes.push(b[i]);
                    i += 1;
                }
            } else {
                bytes.extend_from_slice(v.as_bytes());
            }
        }
        let e = cs.unwrap_or(encoding_rs::UTF_8);
        out.push((name, e.decode_without_bom_handling(&bytes).0.into_owned()));
    }
    (value, out)
}

fn param<'p>(p: &'p [(String, String)], k: &str) -> Option<&'p str> {
    p.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

/// Parser state of one message.
struct Walk<'c, 'a> {
    cx: &'c mut Ctx<'a>,
    parts: usize,
    msg: Message,
    depth: u32,
}

impl Walk<'_, '_> {
    /// Text of a text part in its charset.
    fn text(&mut self, b: &[u8], charset: Option<&str>) -> Result<String, MediaError> {
        if let Some(e) = charset.and_then(label) {
            if e == encoding_rs::UTF_8 && std::str::from_utf8(b).is_err() {
                // Declared UTF-8 that is not: the plain-text rules decide.
                return self.undeclared(b);
            }
            let (s, errors) = e.decode_without_bom_handling(b);
            if errors {
                self.cx.unmapped += s.chars().filter(|&c| c == '\u{FFFD}').count();
            }
            return Ok(s.into_owned());
        }
        self.undeclared(b)
    }

    fn undeclared(&mut self, b: &[u8]) -> Result<String, MediaError> {
        if let Ok(s) = std::str::from_utf8(b) {
            return Ok(s.to_string());
        }
        let d = crate::document::encoding::decode(b, None)?;
        if let crate::document::encoding::How::DamagedUtf8(n) = d.how {
            self.cx.unmapped += n;
        }
        Ok(d.text)
    }

    fn entity(&mut self, b: &[u8], mp_depth: u32, digest: bool) -> Result<(), MediaError> {
        self.cx.tick("document:mime")?;
        self.parts += 1;
        if self.parts > MAX_PARTS {
            return Err(MediaError::too_large(
                "mime_parts",
                MAX_PARTS as u64,
                self.parts as u64,
            ));
        }
        let (h, body) = split(b);
        let hs = headers(h);
        let ct_raw = get(&hs, "content-type").map(|v| header_text(v, encoding_rs::WINDOWS_1252));
        let (ct, ctp) = match &ct_raw {
            Some(v) => params(v),
            None if digest => ("message/rfc822".into(), Vec::new()),
            None => ("text/plain".into(), Vec::new()),
        };
        let disp_raw =
            get(&hs, "content-disposition").map(|v| header_text(v, encoding_rs::WINDOWS_1252));
        let (disp, dp) = disp_raw.as_deref().map(params).unwrap_or_default();
        let name = param(&dp, "filename")
            .or_else(|| param(&ctp, "name"))
            .map(decode_words);
        let cte = get(&hs, "content-transfer-encoding")
            .map(|v| String::from_utf8_lossy(v).trim().to_ascii_lowercase())
            .unwrap_or_default();
        if let Some(sub) = ct.strip_prefix("multipart/") {
            if mp_depth + 1 > MAX_MULTIPART_DEPTH {
                return Err(MediaError::too_large(
                    "nesting",
                    u64::from(MAX_MULTIPART_DEPTH),
                    u64::from(mp_depth + 1),
                ));
            }
            let Some(boundary) = param(&ctp, "boundary").filter(|b| !b.is_empty()) else {
                self.msg.attachments.push(Attachment {
                    name: name
                        .map(|n| clean_name(&n))
                        .unwrap_or_else(|| "multipart".into()),
                    mime: Some(ct.clone()),
                    content: Content::Unreadable("multipart without a boundary".into()),
                });
                return Ok(());
            };
            let boundary = boundary.to_string();
            for part in multipart(body, boundary.as_bytes()) {
                self.entity(part, mp_depth + 1, sub == "digest")?;
            }
            return Ok(());
        }
        let data = match cte.as_str() {
            "base64" => base64(body),
            "quoted-printable" => quoted_printable(body, false),
            "" | "7bit" | "8bit" | "binary" => body.to_vec(),
            other => {
                let n = name
                    .as_deref()
                    .map(clean_name)
                    .unwrap_or_else(|| ct.clone());
                self.msg.attachments.push(Attachment {
                    name: n,
                    mime: Some(ct.clone()),
                    content: Content::Unreadable(format!(
                        "content transfer encoding {} not decoded",
                        other.chars().take(32).collect::<String>()
                    )),
                });
                return Ok(());
            }
        };
        self.cx.charge(data.len() as u64)?;
        let attachment = disp == "attachment" || name.is_some();
        if ct == "message/rfc822" || ct == "message/global" {
            let n = name
                .as_deref()
                .map(clean_name)
                .unwrap_or_else(|| "message".into());
            let content = if self.depth + 1 > MAX_NESTED_DEPTH {
                Content::Unreadable("attached messages nested too deeply".into())
            } else {
                Content::Message(Box::new(parse(self.cx, &data, self.depth + 1)?))
            };
            self.msg.attachments.push(Attachment {
                name: n,
                mime: Some(ct),
                content,
            });
            return Ok(());
        }
        if !attachment && (ct == "text/plain" || ct == "text/html") {
            let t = self.text(&data, param(&ctp, "charset"))?;
            let slot = if ct == "text/plain" {
                &mut self.msg.plain
            } else {
                &mut self.msg.html
            };
            match slot {
                Some(s) => {
                    s.push('\n');
                    s.push_str(&t);
                }
                None => *slot = Some(t),
            }
            return Ok(());
        }
        let n = self.msg.attachments.len() + 1;
        self.msg.attachments.push(Attachment {
            name: name
                .as_deref()
                .map(clean_name)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("part {n}")),
            mime: Some(ct),
            content: Content::Bytes(data),
        });
        Ok(())
    }
}

/// The parts of a multipart body (between `--boundary` lines, up to
/// `--boundary--`).
fn multipart<'b>(body: &'b [u8], boundary: &[u8]) -> Vec<&'b [u8]> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut i = 0usize;
    while i < body.len() {
        let end = body[i..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(body.len(), |j| i + j);
        let line = &body[i..end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(rest) = line
            .strip_prefix(b"--")
            .and_then(|l| l.strip_prefix(boundary))
        {
            let rest = rest.trim_ascii_end();
            if rest.is_empty() || rest == b"--" {
                if let Some(s) = start {
                    // The line break before the delimiter belongs to it.
                    let mut e = i;
                    if e > s && body[e - 1] == b'\n' {
                        e -= 1;
                        if e > s && body[e - 1] == b'\r' {
                            e -= 1;
                        }
                    }
                    out.push(&body[s..e.max(s)]);
                }
                if rest == b"--" || out.len() >= MAX_PARTS {
                    return out;
                }
                start = Some((end + 1).min(body.len()));
            }
        }
        i = end + 1;
    }
    // A missing close delimiter: the last part runs to the end.
    if let Some(s) = start {
        out.push(&body[s..]);
    }
    out
}

/// Parses one message (`depth`: attached-message nesting).
pub(crate) fn parse(cx: &mut Ctx<'_>, b: &[u8], depth: u32) -> Result<Message, MediaError> {
    let (h, _) = split(b);
    let hs = headers(h);
    // Charset for raw 8-bit header bytes: the top-level content charset.
    let fallback = get(&hs, "content-type")
        .map(|v| params(&String::from_utf8_lossy(v)).1)
        .and_then(|p| param(&p, "charset").and_then(label))
        .unwrap_or(encoding_rs::WINDOWS_1252);
    let mut msg = Message::default();
    for (name, key) in [
        ("From", "from"),
        ("To", "to"),
        ("Cc", "cc"),
        ("Bcc", "bcc"),
        ("Reply-To", "reply-to"),
        ("Date", "date"),
        ("Subject", "subject"),
    ] {
        let vals: Vec<String> = hs
            .iter()
            .filter(|(n, _)| n == key)
            .take(8)
            .map(|(_, v)| decode_words(&header_text(v, fallback)))
            .collect();
        if !vals.is_empty() {
            msg.headers.push((name, vals.join(", ")));
        }
    }
    let mut w = Walk {
        cx,
        parts: 0,
        msg,
        depth,
    };
    w.entity(b, 0, false)?;
    Ok(w.msg)
}

/// Extracts an `.eml` document.
pub(crate) fn extract(cx: &mut Ctx<'_>, b: &[u8]) -> Result<Doc, MediaError> {
    let m = parse(cx, b, cx.depth)?;
    let mut sections = Vec::new();
    super::render(cx, &m, "", &mut sections)?;
    Ok(Doc {
        label: "EML".into(),
        mime: MIME,
        units: (!m.attachments.is_empty()).then_some((m.attachments.len(), "attachments")),
        sections,
    })
}
