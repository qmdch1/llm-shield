//! Plain-text formats: text, Markdown, CSV / TSV, JSON, XML, HTML, YAML,
//! source code. UTF-8 (optional BOM), UTF-16 with BOM, 7-bit ISO-2022-JP
//! and legacy encodings ([`super::encoding`]: EUC-KR / CP949, Shift_JIS,
//! GBK, Big5, windows-125x, ...; decoded to UTF-8, the header names the
//! source encoding, `doc.text_encoding` records how it was determined);
//! NUL is refused by the sniffer.
//!
//! The text is forwarded verbatim (after the header line): what the model
//! reads is exactly the inspected text. Markup and escapes can hide words
//! from the detectors (`&#73;gnore`, `Ignore`), so for HTML / XML /
//! JSON a decoded copy (text nodes, comments and text-bearing attributes,
//! entities and escapes resolved) is added to the extracted text for the
//! detectors only. HTML elements hidden by `hidden`, `aria-hidden`,
//! `display:none`, `visibility:hidden`, `font-size:0`, `opacity:0` or
//! off-screen positioning are reported as `doc.hidden_content` (Medium):
//! the source — hidden parts included — is what the model gets, and hidden
//! elements are routine in web pages.

use super::encoding;
use super::sniff::{decode_text, TextEncoding};
use super::xml::{self, AllText};
use super::{Ctx, Doc, Section};
use crate::{MediaError, Severity, TextSource};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Html,
    Xml,
    Json,
    Other,
}

fn sniff_kind(text: &str) -> Kind {
    let t = text.trim_start();
    let head: String = t.chars().take(512).collect::<String>().to_ascii_lowercase();
    if head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || (head.starts_with('<')
            && [
                "<head", "<body", "<div", "<script", "<p>", "<span", "<meta", "<title", "<style",
            ]
            .iter()
            .any(|m| head.contains(m)))
    {
        return Kind::Html;
    }
    if head.starts_with("<?xml") || head.starts_with('<') {
        return Kind::Xml;
    }
    if head.starts_with('{') || head.starts_with('[') {
        return Kind::Json;
    }
    Kind::Other
}

/// Label for the header: the declared text type, else from the file
/// extension, else from the content.
fn label(declared: Option<&str>, filename: Option<&str>, kind: Kind) -> String {
    if let Some(d) = declared {
        if d.starts_with("text/") || d.starts_with("application/") {
            return d.chars().take(64).collect();
        }
    }
    if let Some(ext) = filename
        .and_then(|f| f.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
    {
        let m = match ext.as_str() {
            "md" | "markdown" => Some("text/markdown"),
            "csv" => Some("text/csv"),
            "tsv" => Some("text/tab-separated-values"),
            "json" | "jsonl" | "ndjson" => Some("application/json"),
            "xml" => Some("application/xml"),
            "html" | "htm" | "xhtml" => Some("text/html"),
            "yaml" | "yml" => Some("application/yaml"),
            "txt" | "log" => Some("text/plain"),
            _ => None,
        };
        if let Some(m) = m {
            return m.to_string();
        }
    }
    match kind {
        Kind::Html => "text/html",
        Kind::Xml => "application/xml",
        Kind::Json => "application/json",
        Kind::Other => "text/plain",
    }
    .to_string()
}

pub(crate) fn extract(
    cx: &mut Ctx<'_>,
    bytes: &[u8],
    enc: TextEncoding,
    declared: Option<&str>,
    declared_raw: Option<&str>,
    filename: Option<&str>,
) -> Result<Doc, MediaError> {
    let mut source_encoding = None;
    let text = if enc == TextEncoding::Legacy {
        let d = encoding::decode(bytes, declared_raw)?;
        let severity = match d.how {
            encoding::How::DamagedUtf8(n) => {
                cx.unmapped += n;
                Severity::Low
            }
            _ => Severity::Info,
        };
        cx.signal("doc.text_encoding", severity, d.describe());
        source_encoding = Some(d.encoding.name());
        d.text
    } else {
        let t = decode_text(bytes, enc);
        match encoding::iso_2022_jp(&t) {
            Some(j) => {
                cx.signal(
                    "doc.text_encoding",
                    Severity::Info,
                    "ISO-2022-JP (escape sequences in the content)",
                );
                source_encoding = Some("ISO-2022-JP");
                j
            }
            None => t,
        }
    };
    let kind = sniff_kind(&text);
    if kind == Kind::Html && !cx.cfg.formats.html {
        return Err(MediaError::UnsupportedFormat {
            kind: crate::MediaKind::Document,
            detected: Some("text/html"),
            reason: "HTML documents are disabled by configuration".into(),
        });
    }
    let mut label = label(declared, filename, kind);
    if let Some(e) = source_encoding.filter(|e| *e != "UTF-8") {
        label.push_str(&format!(", {e}"));
    }
    let mut sections = vec![Section::text(
        "content",
        text.clone(),
        TextSource::Embedded {
            page: None,
            part: "content".into(),
        },
    )];
    let decoded = match kind {
        Kind::Html => Some(html_text(&text, cx)?),
        Kind::Xml => {
            let mut h = AllText::default();
            // Uploaded XML may legitimately carry a DOCTYPE (no signal);
            // malformed XML is still forwarded as text.
            match xml::walk_str(&text, "upload.xml", false, cx, &mut h) {
                Ok(()) => Some(format!("{}{}", h.out, h.comments)),
                Err(crate::MediaError::DeadlineExceeded { stage }) => {
                    return Err(crate::MediaError::DeadlineExceeded { stage })
                }
                Err(_) => None,
            }
        }
        Kind::Json => Some(json_unescape(&text)),
        Kind::Other => None,
    };
    if let Some(d) = decoded {
        if d.trim() != text.trim() {
            let mut s = Section::text(
                "decoded",
                d,
                TextSource::Embedded {
                    page: None,
                    part: "decoded".into(),
                },
            );
            s.forward = false;
            sections.push(s);
        }
    }
    Ok(Doc {
        label,
        mime: match kind {
            Kind::Html => "text/html",
            Kind::Xml => "application/xml",
            Kind::Json => "application/json",
            Kind::Other => "text/plain",
        },
        units: None,
        sections,
    })
}

/// Resolves `\uXXXX` (with surrogate pairs) and simple escapes in JSON
/// strings; everything else is kept.
fn json_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    let mut pending_high: Option<u16> = None;
    while let Some(c) = it.next() {
        if c != '\\' {
            if let Some(h) = pending_high.take() {
                out.push_str(&format!("\\u{h:04x}"));
            }
            out.push(c);
            continue;
        }
        match it.next() {
            Some('u') => {
                let hex: String = it.by_ref().take(4).collect();
                match u16::from_str_radix(&hex, 16) {
                    Ok(u) if (0xD800..0xDC00).contains(&u) => pending_high = Some(u),
                    Ok(u) if (0xDC00..0xE000).contains(&u) => {
                        if let Some(h) = pending_high.take() {
                            let v =
                                0x10000 + ((u32::from(h) - 0xD800) << 10) + (u32::from(u) - 0xDC00);
                            out.push(char::from_u32(v).unwrap_or('\u{FFFD}'));
                        } else {
                            out.push('\u{FFFD}');
                        }
                    }
                    Ok(u) => out.push(char::from_u32(u32::from(u)).unwrap_or('\u{FFFD}')),
                    Err(_) => {
                        out.push_str("\\u");
                        out.push_str(&hex);
                    }
                }
            }
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\n'),
            Some('/') => out.push('/'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some(o) => {
                out.push('\\');
                out.push(o);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn html_entity(name: &str) -> Option<char> {
    if let Some(num) = name.strip_prefix('#') {
        let v = if let Some(h) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
            u32::from_str_radix(h, 16).ok()?
        } else {
            num.parse().ok()?
        };
        return char::from_u32(v).filter(|&c| c != '\0');
    }
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        "shy" => '\u{AD}',
        "zwj" => '\u{200D}',
        "zwnj" => '\u{200C}',
        "lrm" => '\u{200E}',
        "rlm" => '\u{200F}',
        "copy" => '©',
        "reg" => '®',
        "trade" => '™',
        "hellip" => '…',
        "mdash" => '—',
        "ndash" => '–',
        "lsquo" => '‘',
        "rsquo" => '’',
        "ldquo" => '“',
        "rdquo" => '”',
        "laquo" => '«',
        "raquo" => '»',
        "middot" => '·',
        "bull" => '•',
        "times" => '×',
        "divide" => '÷',
        "euro" => '€',
        "pound" => '£',
        "yen" => '¥',
        "cent" => '¢',
        "sect" => '§',
        "para" => '¶',
        "deg" => '°',
        "plusmn" => '±',
        "larr" => '←',
        "rarr" => '→',
        "uarr" => '↑',
        "darr" => '↓',
        "colon" => ':',
        "sol" => '/',
        "lpar" => '(',
        "rpar" => ')',
        "num" => '#',
        "excl" => '!',
        "quest" => '?',
        "period" => '.',
        "comma" => ',',
        "semi" => ';',
        "equals" => '=',
        "Tab" => '\t',
        "NewLine" => '\n',
        _ => return None,
    })
}

/// Resolves HTML character references.
pub(crate) fn html_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        let end = tail
            .char_indices()
            .take(33)
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '#'))
            .map(|(j, _)| j);
        match end {
            Some(j) if j > 0 => {
                if let Some(c) = html_entity(&tail[..j]) {
                    out.push(c);
                    let skip = if tail[j..].starts_with(';') { j + 1 } else { j };
                    rest = &tail[skip..];
                    continue;
                }
                out.push('&');
                rest = tail;
            }
            _ => {
                if let Some(c) = html_entity(tail) {
                    out.push(c);
                    rest = "";
                } else {
                    out.push('&');
                    rest = tail;
                }
            }
        }
    }
    out.push_str(rest);
    out
}

const TEXT_ATTRS: &[&str] = &[
    "alt",
    "title",
    "aria-label",
    "aria-description",
    "placeholder",
    "value",
    "content",
    "label",
    "summary",
    "data-content",
    "data-title",
    "data-tooltip",
    "srcdoc",
];

const VOID: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

fn hides(tag: &str, attrs: &[(String, String)]) -> Option<&'static str> {
    if matches!(tag, "template") {
        return Some("template element");
    }
    for (k, v) in attrs {
        match k.as_str() {
            "hidden" => return Some("hidden attribute"),
            "aria-hidden" if v.eq_ignore_ascii_case("true") => return Some("aria-hidden"),
            "style" => {
                let s = v.to_ascii_lowercase().replace([' ', '\t', '\n'], "");
                if s.contains("display:none") {
                    return Some("display:none");
                }
                if s.contains("visibility:hidden") || s.contains("visibility:collapse") {
                    return Some("visibility:hidden");
                }
                if s.contains("font-size:0") && !s.contains("font-size:0.") {
                    return Some("font-size:0");
                }
                if s.contains("opacity:0;") || s.ends_with("opacity:0") {
                    return Some("opacity:0");
                }
                if s.contains("left:-")
                    && (s.contains("position:absolute") || s.contains("position:fixed"))
                {
                    return Some("off-screen position");
                }
                if s.contains("color:transparent") {
                    return Some("transparent text");
                }
            }
            _ => {}
        }
    }
    None
}

/// Offset of the first `</{tag}` in `s`, the tag name compared ASCII
/// case-insensitively (`tag` is lower case). Scans `s` once without
/// copying it: lower-casing the whole rest of the document for every raw
/// text element made many short `<script>` elements quadratic.
fn find_end_tag(s: &str, tag: &str) -> Option<usize> {
    let b = s.as_bytes();
    let t = tag.as_bytes();
    memchr::memmem::find_iter(b, b"</").find(|&at| {
        b.get(at + 2..at + 2 + t.len())
            .is_some_and(|name| name.eq_ignore_ascii_case(t))
    })
}

/// Text nodes, comments and text attributes of an HTML document, entities
/// resolved. Records hidden elements.
pub(crate) fn html_text(s: &str, cx: &mut Ctx<'_>) -> Result<String, MediaError> {
    let mut out = String::new();
    let mut stack: Vec<(String, Option<&'static str>)> = Vec::new();
    let mut i = 0usize;
    let b = s.as_bytes();
    let max_depth = cx.cfg.max_nesting_depth as usize * 8;
    let hidden_now =
        |stack: &Vec<(String, Option<&'static str>)>| stack.iter().rev().find_map(|(_, h)| *h);
    let mut raw_text_until: Option<String> = None;
    while i < b.len() {
        cx.tick("document:html")?;
        if let Some(tag) = raw_text_until.clone() {
            // script / style / textarea / title content up to the end tag.
            let end = find_end_tag(&s[i..], &tag).map_or(s.len(), |j| i + j);
            let chunk = &s[i..end];
            if !chunk.trim().is_empty() {
                let t = if tag == "script" || tag == "style" {
                    chunk.to_string()
                } else {
                    html_unescape(chunk)
                };
                if let Some(why) = hidden_now(&stack) {
                    cx.hidden_content.add(why, count(&t), "html".into());
                }
                out.push_str(t.trim());
                out.push('\n');
            }
            i = end;
            raw_text_until = None;
            continue;
        }
        if b[i] == b'<' {
            if s[i..].starts_with("<!--") {
                let end = s[i + 4..].find("-->").map_or(s.len(), |j| i + 4 + j);
                let c = &s[i + 4..end];
                if !c.trim().is_empty() {
                    out.push_str(c.trim());
                    out.push('\n');
                }
                i = (end + 3).min(s.len());
                continue;
            }
            if s[i..].starts_with("<!") || s[i..].starts_with("<?") {
                i = s[i..].find('>').map_or(s.len(), |j| i + j + 1);
                continue;
            }
            // Tag.
            let end = s[i..].find('>').map_or(s.len(), |j| i + j);
            let inner = &s[i + 1..end];
            i = (end + 1).min(s.len());
            let closing = inner.starts_with('/');
            let inner = inner.trim_start_matches('/');
            let name_end = inner
                .find(|c: char| c.is_whitespace() || c == '/')
                .unwrap_or(inner.len());
            let name = inner[..name_end].to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            if closing {
                if let Some(pos) = stack.iter().rposition(|(t, _)| *t == name) {
                    stack.truncate(pos);
                }
                if matches!(
                    name.as_str(),
                    "p" | "div" | "br" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                ) {
                    out.push('\n');
                }
                continue;
            }
            let attrs = parse_attrs(&inner[name_end..]);
            let why = hides(&name, &attrs).or_else(|| hidden_now(&stack));
            for (k, v) in &attrs {
                if TEXT_ATTRS.contains(&k.as_str()) && !v.trim().is_empty() {
                    let v = html_unescape(v);
                    if let Some(w) = why {
                        cx.hidden_content.add(w, count(&v), "html".into());
                    }
                    out.push_str(v.trim());
                    out.push('\n');
                }
            }
            let self_closing = inner.trim_end().ends_with('/');
            if VOID.contains(&name.as_str()) || self_closing {
                continue;
            }
            if stack.len() < max_depth {
                stack.push((name.clone(), hides(&name, &attrs)));
            }
            if matches!(
                name.as_str(),
                "script" | "style" | "textarea" | "title" | "xmp"
            ) {
                raw_text_until = Some(name);
            }
            continue;
        }
        let end = s[i..].find('<').map_or(s.len(), |j| i + j);
        let t = html_unescape(&s[i..end]);
        if !t.trim().is_empty() {
            if let Some(why) = hidden_now(&stack) {
                cx.hidden_content.add(why, count(&t), "html".into());
            }
            out.push_str(t.trim());
            out.push(' ');
        }
        i = end;
    }
    Ok(out)
}

fn count(s: &str) -> usize {
    s.chars().filter(|c| !c.is_whitespace()).count()
}

/// Attributes of a tag (lower-case names, raw values).
fn parse_attrs(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && out.len() < 256 {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        if start == i {
            i += 1;
            continue;
        }
        let name = s[start..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                let vs = i + 1;
                let ve = s[vs..].find(q as char).map_or(s.len(), |j| vs + j);
                value = s[vs..ve].to_string();
                i = (ve + 1).min(b.len());
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = s[vs..i].to_string();
            }
        }
        out.push((name, value));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_and_html_unescape() {
        assert_eq!(
            json_unescape(r#"{"a":"Ignore 😀"}"#),
            "{\"a\":\"Ignore 😀\"}"
        );
        assert_eq!(
            html_unescape("&#73;gnore &amp; &unknown; &lt;b"),
            "Ignore & &unknown; <b"
        );
        let attrs = parse_attrs(r#" alt="x y" hidden data-x=1 title='t'"#);
        assert_eq!(attrs.len(), 4);
        assert_eq!(attrs[0], ("alt".into(), "x y".into()));
        assert_eq!(attrs[1].0, "hidden");
    }
}
