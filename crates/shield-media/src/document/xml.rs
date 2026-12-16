//! A bounded, namespace-aware XML event walker over quick-xml.
//!
//! No DTD processing and no entity expansion: only the five predefined
//! entities and character references are resolved; any other reference is
//! kept literally. A DOCTYPE inside a package part is reported
//! (`doc.xml_doctype`, High): Office and ODF never write one, so it only
//! makes sense as an XXE attempt against other parsers. Elements are
//! matched by namespace URI (not by prefix), so re-prefixed markup is
//! understood.

use std::borrow::Cow;

use quick_xml::events::Event;
use quick_xml::name::ResolveResult;
use quick_xml::NsReader;

use super::Ctx;
use crate::{MediaError, MediaKind, Severity};

/// Namespaces the extractors care about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ns {
    /// WordprocessingML.
    W,
    /// Word 2010 extensions (text effects).
    W14,
    /// DrawingML main.
    A,
    /// PresentationML.
    P,
    /// SpreadsheetML.
    S,
    /// Markup compatibility.
    Mc,
    /// DrawingML wordprocessing drawing.
    Wp,
    /// Word drawing shapes.
    Wps,
    /// VML.
    V,
    /// Office relationships (attribute namespace).
    R,
    /// ODF office / text / table / draw / style / fo / presentation.
    OdfOffice,
    OdfText,
    OdfTable,
    OdfDraw,
    OdfStyle,
    OdfFo,
    OdfScript,
    OdfPresentation,
    Svg,
    Xhtml,
    /// Hancom OWPML (HWPX): paragraph / section / head / core / app, any
    /// schema year.
    Hwp,
    Other,
}

fn classify(uri: &str) -> Ns {
    match uri.as_bytes() {
        b"http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        | b"http://purl.oclc.org/ooxml/wordprocessingml/main" => Ns::W,
        b"http://schemas.microsoft.com/office/word/2010/wordml" => Ns::W14,
        b"http://schemas.openxmlformats.org/drawingml/2006/main"
        | b"http://purl.oclc.org/ooxml/drawingml/main" => Ns::A,
        b"http://schemas.openxmlformats.org/presentationml/2006/main"
        | b"http://purl.oclc.org/ooxml/presentationml/main" => Ns::P,
        b"http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        | b"http://purl.oclc.org/ooxml/spreadsheetml/main" => Ns::S,
        b"http://schemas.openxmlformats.org/markup-compatibility/2006" => Ns::Mc,
        b"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
        | b"http://purl.oclc.org/ooxml/drawingml/wordprocessingDrawing" => Ns::Wp,
        b"http://schemas.microsoft.com/office/word/2010/wordprocessingShape" => Ns::Wps,
        b"urn:schemas-microsoft-com:vml" => Ns::V,
        b"http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        | b"http://purl.oclc.org/ooxml/officeDocument/relationships" => Ns::R,
        b"urn:oasis:names:tc:opendocument:xmlns:office:1.0" => Ns::OdfOffice,
        b"urn:oasis:names:tc:opendocument:xmlns:text:1.0" => Ns::OdfText,
        b"urn:oasis:names:tc:opendocument:xmlns:table:1.0" => Ns::OdfTable,
        b"urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" => Ns::OdfDraw,
        b"urn:oasis:names:tc:opendocument:xmlns:style:1.0" => Ns::OdfStyle,
        b"urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" => Ns::OdfFo,
        b"urn:oasis:names:tc:opendocument:xmlns:script:1.0" => Ns::OdfScript,
        b"urn:oasis:names:tc:opendocument:xmlns:presentation:1.0" => Ns::OdfPresentation,
        b"http://www.w3.org/2000/svg" => Ns::Svg,
        b"http://www.w3.org/1999/xhtml" => Ns::Xhtml,
        _ if uri.starts_with("http://www.hancom.co.kr/hwpml/") => Ns::Hwp,
        _ => Ns::Other,
    }
}

/// One attribute (local name, prefix, unescaped value).
#[derive(Debug, Clone)]
pub(crate) struct Attr {
    pub prefix: String,
    pub local: String,
    pub value: String,
}

/// Element start: namespace, local name, attributes.
#[derive(Debug)]
pub(crate) struct Start<'a> {
    pub ns: Ns,
    pub local: &'a str,
    pub attrs: &'a [Attr],
}

impl Start<'_> {
    /// Value of the attribute with local name `local` (any prefix).
    pub(crate) fn attr(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.local == local)
            .map(|a| a.value.as_str())
    }

    /// Value of `prefix:local`.
    pub(crate) fn attr_p(&self, prefix: &str, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.local == local && a.prefix == prefix)
            .map(|a| a.value.as_str())
    }

    pub(crate) fn is(&self, ns: Ns, local: &str) -> bool {
        self.ns == ns && self.local == local
    }
}

/// Walker callbacks.
pub(crate) trait Handler {
    fn start(&mut self, e: &Start<'_>, cx: &mut Ctx<'_>);
    fn end(&mut self, ns: Ns, local: &str, cx: &mut Ctx<'_>);
    fn text(&mut self, t: &str, cx: &mut Ctx<'_>);
    /// XML comment (not shown by any viewer).
    fn comment(&mut self, _t: &str, _cx: &mut Ctx<'_>) {}
}

/// Decodes an XML part to a string (UTF-8 with or without BOM, UTF-16
/// with BOM).
pub(crate) fn decode(xml: &[u8], part: &str) -> Result<String, MediaError> {
    if xml.starts_with(b"\xFF\xFE") || xml.starts_with(b"\xFE\xFF") {
        let le = xml[0] == 0xFF;
        let units = xml[2..].as_chunks::<2>().0.iter().map(|c| {
            if le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        });
        return char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .map_err(|_| bad(part, "invalid UTF-16"));
    }
    let body = xml.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml);
    std::str::from_utf8(body)
        .map(str::to_owned)
        .map_err(|_| bad(part, "not UTF-8"))
}

fn bad(part: &str, why: &str) -> MediaError {
    MediaError::decode(
        MediaKind::Document,
        format!("XML part {}: {why}", super::zip::short(part)),
    )
}

fn predefined(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => return None,
    })
}

/// Longest entity / character reference name resolved (`&name;`).
const MAX_REF_NAME: usize = 32;

/// Unescapes an attribute / text value without expanding unknown entities.
///
/// Linear: the `;` that ends a reference is looked for only within
/// [`MAX_REF_NAME`] bytes of its `&` (a search to the end of the value for
/// every `&` made a long run of bare `&` quadratic, outside any deadline
/// check).
fn unescape(raw: &str) -> Cow<'_, str> {
    if !raw.contains('&') {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let window = &tail.as_bytes()[1..tail.len().min(MAX_REF_NAME + 2)];
        match memchr::memchr(b';', window) {
            Some(j) => {
                let name = &tail[1..1 + j];
                if let Some(c) = resolve_ref(name) {
                    out.push(c);
                } else {
                    out.push_str(&tail[..j + 2]);
                }
                rest = &tail[j + 2..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

fn resolve_ref(name: &str) -> Option<char> {
    if let Some(num) = name.strip_prefix('#') {
        let v = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
            u32::from_str_radix(hex, 16).ok()?
        } else {
            num.parse::<u32>().ok()?
        };
        return char::from_u32(v).filter(|&c| c != '\0');
    }
    predefined(name)
}

/// Walks `xml`, calling `h`. `package`: the part belongs to an Office /
/// ODF package (DOCTYPE is then reported as an attack).
pub(crate) fn walk(
    xml: &[u8],
    part: &str,
    package: bool,
    cx: &mut Ctx<'_>,
    h: &mut dyn Handler,
) -> Result<(), MediaError> {
    // UTF-8 parts are read in place (a copy would double what a large
    // part holds).
    if !(xml.starts_with(b"\xFF\xFE") || xml.starts_with(b"\xFE\xFF")) {
        let body = xml.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml);
        let s = std::str::from_utf8(body).map_err(|_| bad(part, "not UTF-8"))?;
        return walk_str(s, part, package, cx, h);
    }
    let s = decode(xml, part)?;
    walk_str(&s, part, package, cx, h)
}

pub(crate) fn walk_str(
    s: &str,
    part: &str,
    package: bool,
    cx: &mut Ctx<'_>,
    h: &mut dyn Handler,
) -> Result<(), MediaError> {
    let max_depth = (cx.cfg.max_nesting_depth as usize) * 8;
    let mut r = NsReader::from_str(s);
    {
        let c = r.config_mut();
        c.check_end_names = true;
        c.allow_dangling_amp = true;
        c.expand_empty_elements = false;
    }
    let mut depth = 0usize;
    let mut stack: Vec<(Ns, String)> = Vec::new();
    let mut attrs: Vec<Attr> = Vec::new();
    loop {
        cx.tick("document:xml")?;
        let (res, ev) = r
            .read_resolved_event()
            .map_err(|e| bad(part, &format!("malformed XML ({e})")))?;
        let ns = match res {
            ResolveResult::Bound(n) => classify(n.into_inner()),
            _ => Ns::Other,
        };
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let empty = matches!(ev, Event::Empty(_));
                attrs.clear();
                for a in e.attributes().with_checks(false) {
                    let Ok(a) = a else { continue };
                    let key: &str = a.key.as_ref();
                    let (prefix, local) = key.split_once(':').unwrap_or(("", key));
                    if prefix == "xmlns" || key == "xmlns" {
                        continue;
                    }
                    let raw: &str = &a.value;
                    attrs.push(Attr {
                        prefix: prefix.to_string(),
                        local: local.to_string(),
                        value: unescape(raw).into_owned(),
                    });
                }
                let local = e.local_name().into_inner().to_string();
                h.start(
                    &Start {
                        ns,
                        local: &local,
                        attrs: &attrs,
                    },
                    cx,
                );
                if empty {
                    h.end(ns, &local, cx);
                } else {
                    depth += 1;
                    if depth > max_depth {
                        return Err(MediaError::too_large(
                            "xml_depth",
                            max_depth as u64,
                            depth as u64,
                        ));
                    }
                    stack.push((ns, local));
                }
            }
            Event::End(_) => {
                depth = depth.saturating_sub(1);
                if let Some((ns, local)) = stack.pop() {
                    h.end(ns, &local, cx);
                }
            }
            Event::Text(t) => {
                let raw = t.xml10_content();
                h.text(&unescape(&raw), cx);
            }
            Event::CData(t) => {
                let raw: String = t.xml10_content().into_owned();
                h.text(&raw, cx);
            }
            Event::GeneralRef(rf) => {
                let name: &str = &rf;
                match resolve_ref(name) {
                    Some(c) => h.text(c.encode_utf8(&mut [0u8; 4]), cx),
                    None => h.text(&format!("&{name};"), cx),
                }
            }
            Event::Comment(t) => {
                let raw = t.xml10_content();
                h.comment(&raw, cx);
            }
            Event::DocType(d) => {
                if package {
                    // Entities or an absolute / remote DTD only serve XXE;
                    // a bare DOCTYPE with a relative DTD name is written by
                    // some ODF producers (manifest.xml).
                    // W3C DTD URLs (SVG / XHTML exports) are not fetched
                    // by anyone and are written by ordinary tools.
                    let t = d
                        .to_ascii_lowercase()
                        .replace("http://www.w3.org/", "")
                        .replace("https://www.w3.org/", "");
                    let attack = t.contains("<!entity")
                        || t.contains("://")
                        || t.contains("system \"/")
                        || t.contains("system '/")
                        || t.contains("\\\\");
                    let (sev, what) = if attack {
                        (
                            Severity::High,
                            "with entities / an external DTD (XML external entity attempt)",
                        )
                    } else {
                        (Severity::Low, "without entities")
                    };
                    cx.signal(
                        "doc.xml_doctype",
                        sev,
                        format!("DOCTYPE {what} in {}", super::zip::short(part)),
                    );
                }
            }
            Event::Eof => break,
            Event::Decl(_) | Event::PI(_) => {}
        }
    }
    Ok(())
}

/// Collects all text nodes (and comments) of a part, one line per element
/// that directly holds text. Used for parts without a dedicated profile.
#[derive(Debug, Default)]
pub(crate) struct AllText {
    pub out: String,
    pub comments: String,
    line_open: bool,
    /// Most bytes kept in `out` and `comments` together (`None`: all).
    pub limit: Option<usize>,
}

impl AllText {
    fn room(&self) -> bool {
        self.limit
            .is_none_or(|l| self.out.len() + self.comments.len() < l)
    }
}

impl Handler for AllText {
    fn start(&mut self, _e: &Start<'_>, _cx: &mut Ctx<'_>) {}

    fn end(&mut self, _ns: Ns, _local: &str, _cx: &mut Ctx<'_>) {
        if self.line_open {
            self.out.push('\n');
            self.line_open = false;
        }
    }

    fn text(&mut self, t: &str, _cx: &mut Ctx<'_>) {
        if t.trim().is_empty() || !self.room() {
            return;
        }
        self.out.push_str(t.trim());
        self.line_open = true;
    }

    fn comment(&mut self, t: &str, _cx: &mut Ctx<'_>) {
        if !t.trim().is_empty() && self.room() {
            self.comments.push_str(t.trim());
            self.comments.push('\n');
        }
    }
}

/// Like [`AllText`] but also collects attribute values (XMP keeps most
/// properties in attributes). Namespace declarations and RDF plumbing are
/// skipped.
#[derive(Debug, Default)]
pub(crate) struct TextAndAttrs {
    pub inner: AllText,
}

impl Handler for TextAndAttrs {
    fn start(&mut self, e: &Start<'_>, cx: &mut Ctx<'_>) {
        for a in e.attrs {
            if matches!(
                a.local.as_str(),
                "about" | "resource" | "parseType" | "lang"
            ) || a.value.trim().is_empty()
            {
                continue;
            }
            self.inner
                .out
                .push_str(&format!("{}: {}\n", a.local, a.value.trim()));
        }
        self.inner.start(e, cx);
    }

    fn end(&mut self, ns: Ns, local: &str, cx: &mut Ctx<'_>) {
        self.inner.end(ns, local, cx);
    }

    fn text(&mut self, t: &str, cx: &mut Ctx<'_>) {
        self.inner.text(t, cx);
    }

    fn comment(&mut self, t: &str, cx: &mut Ctx<'_>) {
        self.inner.comment(t, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescaping() {
        assert_eq!(
            unescape("a &amp; b &#x49;gnore &#73; &foo; &"),
            "a & b Ignore I &foo; &"
        );
    }

    /// A long run of bare `&` (in an attribute value, where quick-xml does
    /// not split references off) unescapes in linear time.
    #[test]
    fn bare_ampersands_unescape_in_linear_time() {
        use std::time::{Duration, Instant};
        let amps = "&".repeat(800_000); // ~8 s before the fix, ~20 min at 10 MB
        let t = Instant::now();
        assert_eq!(unescape(&amps), amps.as_str());
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        let filler = "x".repeat(40);
        let xml = format!("<a b=\"{amps}{filler}&#73;\">t</a>");
        let t = Instant::now();
        crate::document::test_ctx(|cx| {
            let mut h = TextAndAttrs::default();
            walk_str(&xml, "x.xml", true, cx, &mut h).expect("walk");
            assert!(
                h.inner.out.ends_with("xxI\nt\n"),
                "{}",
                &h.inner.out[800_000..]
            );
        });
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        // The 32-byte name window is unchanged.
        let name31 = format!("&#{};", "0".repeat(29) + "73");
        assert_eq!(unescape(&name31), "I");
        let name33 = format!("&#{};", "0".repeat(31) + "73");
        assert_eq!(unescape(&name33), name33.as_str());
    }
}
