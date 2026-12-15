//! Hancom HWP 5.0 (the public "한글 문서 파일 형식 5.0" specification).
//!
//! * `FileHeader`: version 5.x only; password-protected, distribution
//!   (배포용, `ViewText` encrypted), DRM and certificate-encrypted documents
//!   are refused.
//! * `DocInfo` (records, raw deflate when the document is compressed):
//!   character shapes (for hidden text) and the binary-data table.
//! * `BodyText/SectionN`: every `HWPTAG_PARA_TEXT` record, whatever control
//!   it belongs to (body, tables, text boxes, headers / footers, foot- /
//!   endnotes, memos, hidden comments), UTF-16 with the control characters
//!   of the spec (char / inline / extended controls) mapped or skipped;
//!   equation scripts and form-object strings; the descriptions
//!   (alternative text, 개체 설명문) of pictures, drawings, tables and
//!   equations.
//! * Hidden text: character shapes smaller than 2 pt (base size x relative
//!   size), squeezed below 10 % width, or white without shading are
//!   `doc.hidden_text`; hidden comments (숨은 설명) `doc.hidden_content`.
//! * Structure: scripts with code (`Scripts/DefaultJScript` beyond the
//!   empty event-handler template Hancom writes into every document) are
//!   `doc.script` (High); OLE objects (`BinData` storage items) are
//!   `doc.embedded_object` (High); linked binary data and hyperlinks to
//!   local / network paths are `doc.external_reference`.
//! * `BinData` pictures (PNG / JPEG / GIF / WebP / BMP / TIFF) are OCR'd,
//!   WMF / EMF pictures are read structurally (text records, embedded
//!   bitmaps; see `document/metafile.rs`); `PrvText` (the preview text) is
//!   inspected, not forwarded.

use super::{i32_at, local_path, refuse, u16_at, u32_at, utf16le, Ole};
use crate::document::{Ctx, Doc, Section};
use crate::{MediaError, MediaKind, Severity, TextSource};

const MIME: &str = "application/x-hwp";

const TAG_DOCUMENT_PROPERTIES: u16 = 0x10;
const TAG_BIN_DATA: u16 = 0x12;
const TAG_CHAR_SHAPE: u16 = 0x15;
const TAG_PARA_HEADER: u16 = 0x42;
const TAG_PARA_TEXT: u16 = 0x43;
const TAG_PARA_CHAR_SHAPE: u16 = 0x44;
const TAG_CTRL_HEADER: u16 = 0x47;
const TAG_CTRL_DATA: u16 = 0x57;
const TAG_EQEDIT: u16 = 0x58;
const TAG_FORM_OBJECT: u16 = 0x5B;

/// `MAKE_4CHID` control ids as stored (little-endian u32).
const fn chid(s: &[u8; 4]) -> u32 {
    (s[0] as u32) << 24 | (s[1] as u32) << 16 | (s[2] as u32) << 8 | s[3] as u32
}
const CTRL_HIDDEN_COMMENT: u32 = chid(b"tcmt");
const CTRL_HEADER: u32 = chid(b"head");
const CTRL_FOOTER: u32 = chid(b"foot");
const CTRL_FOOTNOTE: u32 = chid(b"fn  ");
const CTRL_ENDNOTE: u32 = chid(b"en  ");
const CTRL_HYPERLINK: u32 = chid(b"%hlk");
const CTRL_TABLE: u32 = chid(b"tbl ");
const CTRL_DRAWING: u32 = chid(b"gso ");
const CTRL_EQUATION: u32 = chid(b"eqed");
/// Offset of the description (개체 설명문, a WORD length and UTF-16 text)
/// in the common object properties of a control header (spec table
/// "개체 공통 속성": ctrl id, attributes, vertical / horizontal offset,
/// width, height, z-order, four 16-bit margins, instance id, page-break
/// prevention; 46 + 2 len bytes in all). Written from version 5.0.0.5.
const OBJECT_DESCRIPTION_AT: usize = 44;
const VERSION_WITH_DESCRIPTION: u32 = 0x0500_0005;

/// One record.
#[derive(Debug, Clone, Copy)]
struct Rec<'a> {
    tag: u16,
    level: u16,
    data: &'a [u8],
}

/// The records of a stream (a truncated last record ends the list).
fn records(b: &[u8]) -> impl Iterator<Item = Rec<'_>> {
    let mut i = 0usize;
    std::iter::from_fn(move || {
        let h = u32_at(b, i)?;
        i += 4;
        let tag = (h & 0x3FF) as u16;
        let level = ((h >> 10) & 0x3FF) as u16;
        let mut size = (h >> 20) as usize;
        if size == 0xFFF {
            size = u32_at(b, i)? as usize;
            i += 4;
        }
        let data = b.get(i..i.saturating_add(size))?;
        i += size;
        Some(Rec { tag, level, data })
    })
}

/// Inflates a raw-deflate stream within the budgets.
fn inflate(data: &[u8], what: &str, cx: &mut Ctx<'_>) -> Result<Vec<u8>, MediaError> {
    use miniz_oxide::inflate::{decompress_to_vec_with_limit, TINFLStatus};
    let limit = usize::try_from(cx.stream_budget()).unwrap_or(usize::MAX);
    let out = match decompress_to_vec_with_limit(data, limit) {
        Ok(v) => v,
        Err(e) if e.status == TINFLStatus::HasMoreOutput => {
            return Err(MediaError::too_large(
                "decompressed_bytes",
                cx.cfg.max_stream_bytes,
                limit as u64 + 1,
            ))
        }
        Err(_) => {
            return Err(MediaError::decode(
                MediaKind::Document,
                format!("HWP: corrupt compressed stream {what}"),
            ))
        }
    };
    cx.charge(out.len() as u64)?;
    Ok(out)
}

/// Visibility-relevant part of a character shape.
#[derive(Debug, Clone, Copy, Default)]
struct CharShape {
    hidden: Option<&'static str>,
}

fn char_shape(d: &[u8]) -> CharShape {
    let ratio = d
        .get(14..21)
        .map_or(100, |r| r[..2].iter().copied().min().unwrap_or(100));
    let rel = d
        .get(28..35)
        .map_or(100, |r| r[..2].iter().copied().min().unwrap_or(100));
    let base = i32_at(d, 42).unwrap_or(1000);
    let color = u32_at(d, 52).unwrap_or(0);
    let shade = u32_at(d, 60).unwrap_or(0xFFFF_FFFF);
    let rgb = |c: u32| {
        (
            (c & 0xFF) as u8,
            ((c >> 8) & 0xFF) as u8,
            ((c >> 16) & 0xFF) as u8,
        )
    };
    let lum = |c: u32| crate::document::ooxml::luminance(rgb(c));
    let effective = i64::from(base) * i64::from(rel) / 100;
    let hidden = if effective < 200 {
        Some("tiny text (< 2 pt)")
    } else if ratio < 10 {
        Some("text squeezed below 10 % width")
    } else if lum(color) > 0.9 && (shade == 0xFFFF_FFFF || lum(shade) > 0.8) {
        Some("white text")
    } else {
        None
    };
    CharShape { hidden }
}

/// One entry of the binary-data table.
#[derive(Debug, Clone)]
enum BinItem {
    Link(String),
    Embedded { id: u16, compress: Option<bool> },
    Storage { id: u16 },
}

fn wstr(d: &[u8], at: usize) -> Option<(String, usize)> {
    let n = usize::from(u16_at(d, at)?);
    let s = d.get(at + 2..at + 2 + 2 * n)?;
    Some((utf16le(s), at + 2 + 2 * n))
}

fn bin_item(d: &[u8]) -> Option<BinItem> {
    let props = u16_at(d, 0)?;
    let compress = match (props >> 4) & 3 {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    };
    Some(match props & 0xF {
        0 => {
            let (abs, next) = wstr(d, 2)?;
            let (rel, _) = wstr(d, next).unwrap_or_default();
            BinItem::Link(if abs.is_empty() { rel } else { abs })
        }
        1 => BinItem::Embedded {
            id: u16_at(d, 2)?,
            compress,
        },
        2 => BinItem::Storage { id: u16_at(d, 2)? },
        _ => return None,
    })
}

/// Whether HWP / HWPX script source holds code beyond the template Hancom
/// writes into every document (object declarations, empty event handlers,
/// comments).
pub(crate) fn script_has_code(src: &str) -> bool {
    let mut s = String::with_capacity(src.len());
    let mut it = src.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '/' if it.peek() == Some(&'/') => {
                for d in it.by_ref() {
                    if d == '\n' {
                        break;
                    }
                }
            }
            '/' if it.peek() == Some(&'*') => {
                it.next();
                let mut prev = ' ';
                for d in it.by_ref() {
                    if prev == '*' && d == '/' {
                        break;
                    }
                    prev = d;
                }
            }
            c if c.is_whitespace() || c == '\0' => {}
            c => s.push(c),
        }
    }
    // `var X = Documents.Active_XHwpDocument;`, `var B = Document.XHwpForm
    // ...ItemFromName("B");`, `function OnDocument_New(){}`.
    loop {
        let before = s.len();
        for template in [
            "varDocuments=XHwpDocuments;",
            "varDocument=Documents.Active_XHwpDocument;",
        ] {
            s = s.replace(template, "");
        }
        if let Some(i) = s.find("var") {
            if let Some(j) = s[i..].find(';') {
                let decl = &s[i..i + j + 1];
                if decl.contains("=Document.XHwpForm") && decl.contains(".ItemFromName(") {
                    s.replace_range(i..i + j + 1, "");
                }
            }
        }
        if let Some(i) = s.find("function") {
            if let Some(j) = s[i..].find("(){}") {
                let name = &s[i + "function".len()..i + j];
                if name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    s.replace_range(i..i + j + 4, "");
                }
            }
        }
        if s.len() == before {
            break;
        }
    }
    !s.is_empty()
}

/// Where paragraph text goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Bucket {
    Body,
    HeaderFooter,
    Notes,
    HiddenComment,
}

#[derive(Default)]
struct Out {
    body: String,
    header_footer: String,
    notes: String,
    hidden_comments: String,
    field_data: String,
}

impl Out {
    fn get(&mut self, b: Bucket) -> &mut String {
        match b {
            Bucket::Body => &mut self.body,
            Bucket::HeaderFooter => &mut self.header_footer,
            Bucket::Notes => &mut self.notes,
            Bucket::HiddenComment => &mut self.hidden_comments,
        }
    }
}

/// Printable UTF-16 runs (>= 2 characters) of a binary record.
fn utf16_strings(d: &[u8]) -> String {
    let mut out = String::new();
    let mut cur = String::new();
    for ch in char::decode_utf16(
        d.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]])),
    ) {
        match ch {
            Ok(c) if !c.is_control() && c != '\u{FFFD}' => cur.push(c),
            _ => {
                if cur.chars().count() >= 2 {
                    out.push_str(cur.trim());
                    out.push('\n');
                }
                cur.clear();
            }
        }
    }
    if cur.chars().count() >= 2 {
        out.push_str(cur.trim());
        out.push('\n');
    }
    out
}

/// Text of one `HWPTAG_PARA_TEXT`: (unit position, char) pairs.
fn para_chars(d: &[u8]) -> Vec<(u32, char)> {
    // At most 4 Mi units per paragraph (the forwarded text is far smaller).
    let units: Vec<u16> = d
        .as_chunks::<2>()
        .0
        .iter()
        .take(1 << 22)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut out = Vec::with_capacity(units.len());
    let mut i = 0usize;
    while i < units.len() {
        let u = units[i];
        let pos = i as u32;
        match u {
            // Char controls (one unit).
            0 => i += 1,
            10 | 13 => {
                out.push((pos, '\n'));
                i += 1;
            }
            24 => {
                out.push((pos, '-'));
                i += 1;
            }
            30 | 31 => {
                out.push((pos, ' '));
                i += 1;
            }
            25..=29 => i += 1,
            // Inline (tab) and extended controls: eight units.
            9 => {
                out.push((pos, '\t'));
                i += 8;
            }
            1..=8 | 11 | 12 | 14..=23 => i += 8,
            0xD800..=0xDBFF => {
                let lo = units.get(i + 1).copied().unwrap_or(0);
                let c = if (0xDC00..0xE000).contains(&lo) {
                    i += 2;
                    char::from_u32(
                        0x10000 + ((u32::from(u) - 0xD800) << 10) + (u32::from(lo) - 0xDC00),
                    )
                } else {
                    i += 1;
                    None
                };
                out.push((pos, c.unwrap_or('\u{FFFD}')));
            }
            _ => {
                out.push((pos, char::from_u32(u32::from(u)).unwrap_or('\u{FFFD}')));
                i += 1;
            }
        }
    }
    out
}

/// A paragraph waiting for its character shapes.
struct Pending {
    chars: Vec<(u32, char)>,
    bucket: Bucket,
    section: usize,
    /// Inside a table or drawing object, or the document has pictures:
    /// white text may sit on a fill / picture Shield does not model.
    unknown_background: bool,
}

fn flush(
    p: Option<Pending>,
    shapes_runs: &[(u32, u32)],
    shapes: &[CharShape],
    out: &mut Out,
    cx: &mut Ctx<'_>,
) {
    let Some(p) = p else { return };
    let location = format!("section {}", p.section);
    let mut hidden: Vec<(&'static str, usize)> = Vec::new();
    let mut text = String::with_capacity(p.chars.len());
    for (pos, c) in p.chars {
        if !c.is_whitespace() {
            // `shapes_runs` is sorted by start: the run of `pos` is the
            // last one starting at or before it.
            let k = shapes_runs.partition_point(|(start, _)| *start <= pos);
            let id = k.checked_sub(1).map_or(0, |k| shapes_runs[k].1);
            if let Some(why) = shapes.get(id as usize).and_then(|s| s.hidden) {
                match hidden.iter_mut().find(|(w, _)| *w == why) {
                    Some(h) => h.1 += 1,
                    None => hidden.push((why, 1)),
                }
            }
        }
        text.push(c);
    }
    for (why, n) in hidden {
        if why == "white text" && p.unknown_background {
            cx.hidden_content.add(
                "white text with an unknown background (table / shape fill or picture?)",
                n,
                location.clone(),
            );
        } else {
            cx.hidden.add(why, n, location.clone());
        }
    }
    if p.bucket == Bucket::HiddenComment {
        let n = text.chars().filter(|c| !c.is_whitespace()).count();
        cx.hidden_content
            .add("hidden comment (숨은 설명)", n, location.clone());
    }
    let cap = cx.cfg.max_text_bytes.saturating_mul(4);
    let dst = out.get(p.bucket);
    if dst.len() > cap {
        return;
    }
    dst.push_str(&text);
    if !dst.ends_with('\n') {
        dst.push('\n');
    }
}

pub(super) fn extract(cx: &mut Ctx<'_>, ole: &mut Ole<'_>) -> Result<Doc, MediaError> {
    let head = ole.read("FileHeader", cx)?;
    let (Some(version), Some(props)) = (u32_at(&head, 32), u32_at(&head, 36)) else {
        return Err(MediaError::decode(
            MediaKind::Document,
            "HWP: short FileHeader",
        ));
    };
    if version >> 24 != 5 {
        return Err(refuse(
            MIME,
            format!(
                "HWP version {}.x is not supported (5.x only)",
                version >> 24
            ),
        ));
    }
    if props & 0x02 != 0 {
        return Err(refuse(
            MIME,
            "password-protected HWP documents cannot be inspected",
        ));
    }
    if props & 0x04 != 0 || ole.is_storage("ViewText") {
        return Err(refuse(
            MIME,
            "distribution-protected HWP documents (배포용 문서, encrypted ViewText) cannot be inspected",
        ));
    }
    if props & (0x10 | 0x100 | 0x400) != 0 {
        return Err(refuse(
            MIME,
            "DRM- or certificate-encrypted HWP documents cannot be inspected",
        ));
    }
    let compressed = props & 0x01 != 0;
    let read = |ole: &mut Ole<'_>, path: &str, cx: &mut Ctx<'_>| -> Result<Vec<u8>, MediaError> {
        let raw = ole.read(path, cx)?;
        if compressed {
            inflate(&raw, path, cx)
        } else {
            Ok(raw)
        }
    };

    // DocInfo: character shapes and binary data.
    let docinfo = read(ole, "DocInfo", cx)?;
    let mut shapes = Vec::new();
    let mut bins = Vec::new();
    for r in records(&docinfo) {
        cx.tick("hwp:docinfo")?;
        match r.tag {
            TAG_CHAR_SHAPE => shapes.push(char_shape(r.data)),
            TAG_BIN_DATA => bins.push(bin_item(r.data)),
            TAG_DOCUMENT_PROPERTIES => {}
            _ => {}
        }
    }

    let has_pictures = bins
        .iter()
        .any(|b| matches!(b, Some(BinItem::Embedded { .. })));
    // Sections in numeric order.
    let mut sections_list: Vec<(u32, String)> = ole
        .list("BodyText")
        .into_iter()
        .filter(|e| e.stream)
        .filter_map(|e| Some((e.name.strip_prefix("Section")?.parse().ok()?, e.name)))
        .collect();
    sections_list.sort();
    if sections_list.is_empty() {
        return Err(MediaError::decode(
            MediaKind::Document,
            "HWP: no BodyText sections",
        ));
    }
    if sections_list.len() > cx.cfg.max_pages as usize {
        return Err(MediaError::too_large(
            "pages",
            u64::from(cx.cfg.max_pages),
            sections_list.len() as u64,
        ));
    }
    let mut out = Out::default();
    for (n, (_, name)) in sections_list.iter().enumerate() {
        let data = read(ole, &format!("BodyText/{name}"), cx)?;
        let mut ctrls: Vec<(u16, u32)> = Vec::new();
        let mut pending: Option<Pending> = None;
        let mut runs: Vec<(u32, u32)> = Vec::new();
        for r in records(&data) {
            cx.tick("hwp:records")?;
            while ctrls.last().is_some_and(|&(lvl, _)| r.level <= lvl) {
                ctrls.pop();
            }
            let bucket = ctrls
                .iter()
                .rev()
                .find_map(|&(_, id)| match id {
                    CTRL_HIDDEN_COMMENT => Some(Bucket::HiddenComment),
                    CTRL_HEADER | CTRL_FOOTER => Some(Bucket::HeaderFooter),
                    CTRL_FOOTNOTE | CTRL_ENDNOTE => Some(Bucket::Notes),
                    _ => None,
                })
                .unwrap_or(Bucket::Body);
            match r.tag {
                TAG_PARA_HEADER => {
                    flush(pending.take(), &runs, &shapes, &mut out, cx);
                    runs.clear();
                }
                TAG_PARA_TEXT => {
                    flush(pending.take(), &runs, &shapes, &mut out, cx);
                    let boxed = ctrls
                        .iter()
                        .any(|&(_, id)| id == CTRL_TABLE || id == CTRL_DRAWING);
                    pending = Some(Pending {
                        chars: para_chars(r.data),
                        bucket,
                        section: n,
                        unknown_background: boxed || has_pictures,
                    });
                }
                TAG_PARA_CHAR_SHAPE => {
                    runs = r
                        .data
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|c| {
                            (
                                u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
                                u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
                            )
                        })
                        .collect();
                    // Sorted by start (the format writes them so; a stable
                    // sort keeps the record order of equal starts), so
                    // that a character's run is found by binary search.
                    runs.sort_by_key(|r| r.0);
                    flush(pending.take(), &runs, &shapes, &mut out, cx);
                }
                TAG_CTRL_HEADER => {
                    let id = u32_at(r.data, 0).unwrap_or(0);
                    // The description (alternative text) of a picture,
                    // drawing, table or equation.
                    if matches!(id, CTRL_DRAWING | CTRL_TABLE | CTRL_EQUATION)
                        && version >= VERSION_WITH_DESCRIPTION
                    {
                        if let Some((desc, _)) = wstr(r.data, OBJECT_DESCRIPTION_AT) {
                            let desc = desc.trim();
                            if !desc.is_empty() {
                                flush(pending.take(), &runs, &shapes, &mut out, cx);
                                let cap = cx.cfg.max_text_bytes.saturating_mul(4);
                                let dst = out.get(bucket);
                                if dst.len() <= cap {
                                    dst.push_str("alt: ");
                                    dst.push_str(desc);
                                    dst.push('\n');
                                }
                            }
                        }
                    }
                    if id == CTRL_HYPERLINK {
                        if let Some((cmd, _)) = wstr(r.data, 9) {
                            let target = super::hwp_command_target(&cmd);
                            if local_path(&target)
                                || local_path(cmd.split(';').next().unwrap_or(""))
                            {
                                cx.signal(
                                    "doc.external_reference",
                                    Severity::High,
                                    format!("hyperlink to a local / network path {target} (section {n})"),
                                );
                            }
                        }
                    }
                    if ctrls.len() < 64 {
                        ctrls.push((r.level, id));
                    }
                }
                TAG_EQEDIT => {
                    if let Some(len) = u16_at(r.data, 4) {
                        let n2 = usize::from(len) * 2;
                        if let Some(s) = r.data.get(6..6 + n2) {
                            let dst = out.get(bucket);
                            dst.push_str(&format!("[equation] {}\n", utf16le(s)));
                        }
                    }
                }
                TAG_FORM_OBJECT => {
                    let dst = out.get(bucket);
                    dst.push_str(&utf16_strings(r.data));
                }
                TAG_CTRL_DATA => out.field_data.push_str(&utf16_strings(r.data)),
                _ => {}
            }
        }
        flush(pending.take(), &runs, &shapes, &mut out, cx);
    }

    let mut sections = Vec::new();
    let src = |part: &str| TextSource::Embedded {
        page: None,
        part: part.to_string(),
    };
    sections.push(Section::text("body", out.body.clone(), src("BodyText")));
    sections.push(Section::text(
        "headers and footers",
        out.header_footer,
        src("BodyText"),
    ));
    sections.push(Section::text(
        "footnotes and endnotes",
        out.notes,
        src("BodyText"),
    ));
    sections.push(Section::text(
        "hidden comments",
        out.hidden_comments,
        src("BodyText"),
    ));
    let mut fields = Section::text("field data", out.field_data, src("BodyText"));
    fields.forward = false;
    sections.push(fields);
    if let Some(p) = ole.read_opt("PrvText", cx)? {
        let mut s = Section::text("preview text", utf16le(&p), src("PrvText"));
        s.forward = false;
        sections.push(s);
    }

    // Scripts.
    if let Some(raw) = ole.read_opt("Scripts/DefaultJScript", cx)? {
        let data = if compressed {
            inflate(&raw, "Scripts/DefaultJScript", cx).unwrap_or(raw)
        } else {
            raw
        };
        let mut src = String::new();
        let mut i = 0usize;
        while let Some(len) = u32_at(&data, i) {
            let n = len as usize;
            let Some(s) = data.get(i + 4..(i + 4).saturating_add(n.saturating_mul(2))) else {
                break;
            };
            src.push_str(&utf16le(s));
            src.push('\n');
            i += 4 + n * 2;
        }
        if script_has_code(&src) {
            cx.signal(
                "doc.script",
                Severity::High,
                "HWP script (JScript) with code in Scripts/DefaultJScript",
            );
        }
    }

    // Binary data: links, OLE objects, pictures.
    let has_text = sections.iter().filter(|s| s.forward).any(|s| !s.is_empty());
    let entries = ole.list("BinData");
    let mut pictures: Vec<(String, Vec<u8>)> = Vec::new();
    for item in bins.into_iter().flatten() {
        cx.tick("hwp:bindata")?;
        let (id, compress, storage) = match item {
            BinItem::Link(path) => {
                let sev = if local_path(&path) && (path.starts_with("\\\\") || path.contains("://"))
                {
                    Severity::High
                } else {
                    Severity::Medium
                };
                cx.signal(
                    "doc.external_reference",
                    sev,
                    format!("linked binary data {}", crate::document::zip::short(&path)),
                );
                continue;
            }
            BinItem::Storage { id } => (id, compressed, true),
            BinItem::Embedded { id, compress } => (id, compress.unwrap_or(compressed), false),
        };
        let prefix = format!("BIN{id:04X}.");
        let Some(e) = entries
            .iter()
            .find(|e| e.stream && e.name.to_ascii_uppercase().starts_with(&prefix))
        else {
            if storage {
                cx.signal(
                    "doc.embedded_object",
                    Severity::High,
                    format!("OLE object BinData/BIN{id:04X} (stream missing)"),
                );
            }
            continue;
        };
        let path = format!("BinData/{}", e.name);
        let raw = ole.read(&path, cx)?;
        let data = if compress {
            inflate(&raw, &path, cx).unwrap_or(raw)
        } else {
            raw
        };
        let ole_magic = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
        // OLE objects are stored with a 4-byte length prefix.
        let inner = if data.starts_with(ole_magic) {
            Some(&data[..])
        } else if data.get(4..12) == Some(&ole_magic[..]) {
            Some(&data[4..])
        } else {
            None
        };
        if let Some(inner) = inner {
            super::signal_embedded(inner, &path, cx);
            continue;
        }
        if storage || data.starts_with(b"MZ") || data.starts_with(b"\x7FELF") {
            cx.signal(
                "doc.embedded_object",
                Severity::High,
                format!("embedded object {path}"),
            );
            continue;
        }
        pictures.push((path, data));
    }
    // Pictures: PNG / JPEG / GIF / WebP / BMP / TIFF OCR'd, WMF / EMF read
    // structurally; 8-bit metafile text of HWP documents is CP949 unless the
    // font says otherwise.
    cx.codepage = Some(encoding_rs::EUC_KR);
    let mut read_any = false;
    for (path, data) in pictures {
        let location = format!("image {path}");
        read_any |= crate::document::picture::inspect(
            cx,
            &data,
            &location,
            !has_text && !read_any,
            &mut sections,
        )?;
    }
    Ok(Doc {
        label: "HWP".into(),
        mime: MIME,
        units: Some((sections_list.len(), "sections")),
        sections,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_template_is_not_code() {
        let template = "var Documents = XHwpDocuments;\r\nvar Document = Documents.Active_XHwpDocument;\r\nvar ComboBox1 = Document.XHwpFormComboBoxs.ItemFromName(\"ComboBox1\");\r\n\r\nfunction OnDocument_New()\r\n{\r\n\t//todo : \r\n}\r\n\r\nfunction OnDocument_Open()\r\n{\r\n\t/* nothing */\r\n}\r\n";
        assert!(!script_has_code(template));
        assert!(script_has_code(
            "function OnDocument_Open()\r\n{\r\n\tComboBox1.InsertString(\"a\", 0);\r\n}"
        ));
        assert!(script_has_code(
            "new ActiveXObject('WScript.Shell').Run('calc')"
        ));
        assert!(!script_has_code(""));
    }

    #[test]
    fn para_text_controls() {
        let mut d = Vec::new();
        let mut push = |u: u16| d.extend_from_slice(&u.to_le_bytes());
        for c in "가A".encode_utf16() {
            push(c);
        }
        // Extended control (table) of 8 units, a tab (inline, 8 units).
        for u in [11u16, 0x206C, 0x7462, 0, 0, 0, 0, 11] {
            push(u);
        }
        for u in [9u16, 0, 0, 0, 0, 0, 0, 9] {
            push(u);
        }
        push(u16::from(b'B'));
        push(13);
        let s: String = para_chars(&d).into_iter().map(|(_, c)| c).collect();
        assert_eq!(s, "가A\tB\n");
    }

    #[test]
    fn records_and_shapes() {
        // tag 0x43, level 1, size 4; then an extended-size record.
        let mut b = Vec::new();
        b.extend_from_slice(&(0x43u32 | 1 << 10 | 4 << 20).to_le_bytes());
        b.extend_from_slice(b"abcd");
        b.extend_from_slice(&(0x42u32 | 0xFFF << 20).to_le_bytes());
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(b"xyz");
        let r: Vec<Rec<'_>> = records(&b).collect();
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].tag, r[0].level, r[0].data), (0x43, 1, &b"abcd"[..]));
        assert_eq!(r[1].data, b"xyz");
        let mut shape = vec![0u8; 72];
        shape[14..21].fill(100);
        shape[28..35].fill(100);
        shape[42..46].copy_from_slice(&1000i32.to_le_bytes());
        shape[60..64].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert!(char_shape(&shape).hidden.is_none());
        shape[52..56].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        assert_eq!(char_shape(&shape).hidden, Some("white text"));
        shape[52..56].copy_from_slice(&0u32.to_le_bytes());
        shape[42..46].copy_from_slice(&100i32.to_le_bytes());
        assert_eq!(char_shape(&shape).hidden, Some("tiny text (< 2 pt)"));
    }
}
