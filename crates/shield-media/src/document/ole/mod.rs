//! OLE compound files (MS-CFB): Hancom HWP 5, Word 97-2003 (DOC),
//! Excel 97-2003 (XLS, BIFF8) and PowerPoint 97-2003 (PPT).
//!
//! The container is read by the `cfb` crate (pure Rust, hardened against
//! malformed FAT chains and directories). Shield never walks the directory
//! recursively: it lists the root and the few storages each format defines
//! (at most [`MAX_ENTRIES`] entries per listing), and every stream read is
//! bounded by the per-stream and per-document decompression budgets.
//!
//! The kind is decided from the streams: `FileHeader` with the HWP
//! signature (HWP), `WordDocument` (DOC, also Word 6 / 95), `Workbook`
//! or `Book` (XLS, BIFF8 / BIFF5), `PowerPoint Document` (PPT), `__substg1.0_*`
//! property streams (Outlook MSG, see `document/email`). Refused:
//! password-protected OOXML (`EncryptionInfo` + `EncryptedPackage`),
//! Visio, MSI, Works, and anything else.
//!
//! Shared structural checks: VBA projects (`Macros/`, `_VBA_PROJECT_CUR/`,
//! `_VBA_PROJECT/`) with code are `doc.ole_macro` (High; a project whose
//! modules hold only `Attribute` / `Option` lines is Low, see `vba.rs`);
//! embedded OLE objects
//! (`ObjectPool/`, `MBD*` storages) `doc.embedded_object` (High). Property
//! sets (`\x05SummaryInformation`, `\x05DocumentSummaryInformation`,
//! `\x05HwpSummaryInformation`) are read into the metadata section.

mod hwp;
mod ppt;
mod vba;
mod word;
mod xls;

pub(crate) use hwp::script_has_code;

use std::io::{Cursor, Read};

use super::sniff::OleKind;
use super::{Ctx, Doc, Section};
use crate::{MediaError, MediaKind, Severity, TextSource};

/// Most entries listed per storage.
pub(crate) const MAX_ENTRIES: usize = 4096;

fn bad(why: impl Into<String>) -> MediaError {
    MediaError::decode(MediaKind::Document, format!("OLE: {}", why.into()))
}

pub(crate) fn refuse(mime: &'static str, reason: impl Into<String>) -> MediaError {
    MediaError::UnsupportedFormat {
        kind: MediaKind::Document,
        detected: Some(mime),
        reason: reason.into(),
    }
}

/// One directory entry of a storage.
#[derive(Debug, Clone)]
pub(crate) struct Item {
    pub name: String,
    pub stream: bool,
}

/// An opened compound file.
pub(crate) struct Ole<'a> {
    cf: cfb::CompoundFile<Cursor<&'a [u8]>>,
}

impl<'a> Ole<'a> {
    pub(crate) fn open(bytes: &'a [u8], cx: &mut Ctx<'_>) -> Result<Self, MediaError> {
        cx.deadline.check("ole:open")?;
        let cf = cfb::CompoundFile::open(Cursor::new(bytes))
            .map_err(|e| bad(format!("malformed compound file ({e})")))?;
        Ok(Self { cf })
    }

    /// Entries of `storage` (`""` = root), at most [`MAX_ENTRIES`].
    pub(crate) fn list(&self, storage: &str) -> Vec<Item> {
        let path = format!("/{storage}");
        let Ok(entries) = self.cf.read_storage(&path) else {
            return Vec::new();
        };
        entries
            .take(MAX_ENTRIES)
            .map(|e| Item {
                name: e.name().to_string(),
                stream: e.is_stream(),
            })
            .collect()
    }

    pub(crate) fn is_stream(&self, path: &str) -> bool {
        self.cf.is_stream(format!("/{path}"))
    }

    pub(crate) fn is_storage(&self, path: &str) -> bool {
        self.cf.is_storage(format!("/{path}"))
    }

    /// Reads a whole stream (bounded by the stream / document budgets).
    pub(crate) fn read(&mut self, path: &str, cx: &mut Ctx<'_>) -> Result<Vec<u8>, MediaError> {
        cx.deadline.check("ole:read")?;
        let full = format!("/{path}");
        let len = self
            .cf
            .entry(&full)
            .map_err(|e| bad(format!("{path}: {e}")))?
            .len();
        if len > cx.stream_budget() {
            return Err(MediaError::too_large(
                "decompressed_bytes",
                cx.cfg.max_stream_bytes,
                len,
            ));
        }
        let stream = self
            .cf
            .open_stream(&full)
            .map_err(|e| bad(format!("{path}: {e}")))?;
        let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0).min(1 << 24));
        stream
            .take(len)
            .read_to_end(&mut out)
            .map_err(|e| bad(format!("{path}: {e}")))?;
        cx.charge(out.len() as u64)?;
        Ok(out)
    }

    /// Reads a stream if it exists.
    pub(crate) fn read_opt(
        &mut self,
        path: &str,
        cx: &mut Ctx<'_>,
    ) -> Result<Option<Vec<u8>>, MediaError> {
        if self.is_stream(path) {
            self.read(path, cx).map(Some)
        } else {
            Ok(None)
        }
    }
}

/// Decides the kind of a compound file; refuses the ones Shield does not
/// read.
pub(crate) fn classify(ole: &mut Ole<'_>, cx: &mut Ctx<'_>) -> Result<OleKind, MediaError> {
    let root = ole.list("");
    let has = |n: &str| root.iter().any(|e| e.name.eq_ignore_ascii_case(n));
    if has("EncryptionInfo") && has("EncryptedPackage") {
        return Err(refuse(
            "application/x-ole-storage",
            "password-protected (encrypted) Office documents cannot be inspected",
        ));
    }
    if ole.is_stream("FileHeader") {
        let head = ole.read("FileHeader", cx)?;
        if head.starts_with(b"HWP Document File") {
            return Ok(OleKind::Hwp);
        }
    }
    if ole.is_stream("WordDocument") {
        return Ok(OleKind::Doc);
    }
    if ole.is_stream("Workbook") {
        return Ok(OleKind::Xls);
    }
    if ole.is_stream("Book") {
        // Excel 5.0 / 95 (BIFF5).
        return Ok(OleKind::Xls);
    }
    if ole.is_stream("PowerPoint Document") {
        return Ok(OleKind::Ppt);
    }
    if root.iter().any(|e| e.name.starts_with("__substg1.0_"))
        || (has("__properties_version1.0") && has("__nameid_version1.0"))
    {
        return Ok(OleKind::Msg);
    }
    let what = if has("VisioDocument") {
        "Visio drawings are not supported"
    } else if has("PP97_DUALSTORAGE") || has("PP40") {
        "PowerPoint 95 presentations are not supported"
    } else {
        "this OLE compound file is not a supported document (HWP 5, DOC, XLS, PPT)"
    };
    Err(refuse("application/x-ole-storage", what))
}

/// Extracts a classified compound file.
pub(crate) fn extract(
    cx: &mut Ctx<'_>,
    ole: &mut Ole<'_>,
    kind: OleKind,
) -> Result<Doc, MediaError> {
    let mut doc = match kind {
        OleKind::Hwp => hwp::extract(cx, ole)?,
        OleKind::Doc => word::extract(cx, ole)?,
        OleKind::Xls => xls::extract(cx, ole)?,
        OleKind::Ppt => ppt::extract(cx, ole)?,
        OleKind::Msg => return crate::document::email::msg::extract(cx, ole),
    };
    check_storages(ole, cx)?;
    let meta = property_sets(ole, cx)?;
    if !meta.trim().is_empty() {
        let mut s = Section::new("metadata");
        s.push(
            meta,
            TextSource::Metadata {
                container: "ole-properties",
                field: "summary information".into(),
            },
        );
        doc.sections.push(s);
    }
    Ok(doc)
}

/// Macro and embedded-object storages of the Office formats.
fn check_storages(ole: &mut Ole<'_>, cx: &mut Ctx<'_>) -> Result<(), MediaError> {
    for e in ole.list("") {
        if e.stream {
            continue;
        }
        let n = e.name.as_str();
        if matches!(n, "Macros" | "_VBA_PROJECT_CUR" | "_VBA_PROJECT") && !ole.list(n).is_empty() {
            let code = vba::code_modules(ole, n, cx)?;
            if code.is_empty() {
                cx.signal(
                    "doc.ole_macro",
                    Severity::Low,
                    format!("VBA project without code ({n}/: document / sheet modules only)"),
                );
            } else {
                let list: Vec<&str> = code.iter().take(8).map(String::as_str).collect();
                cx.signal(
                    "doc.ole_macro",
                    Severity::High,
                    format!("VBA project with code ({n}/; modules: {})", list.join(", ")),
                );
            }
        }
        let object =
            n == "ObjectPool" && !ole.list(n).is_empty() || n.starts_with("MBD") && n.len() == 11;
        if object {
            cx.signal(
                "doc.embedded_object",
                Severity::High,
                format!("embedded OLE object storage {n}"),
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared helpers.

pub(crate) fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

pub(crate) fn i32_at(b: &[u8], at: usize) -> Option<i32> {
    u32_at(b, at).map(|v| v as i32)
}

/// UTF-16LE to a string (unpaired surrogates become U+FFFD).
pub(crate) fn utf16le(b: &[u8]) -> String {
    char::decode_utf16(
        b.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]])),
    )
    .map(|r| r.unwrap_or('\u{FFFD}'))
    .collect()
}

/// Latin-1 / windows-1252 "compressed" 8-bit text of Office files.
pub(crate) fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| super::rtf::cp1252(c)).collect()
}

/// Removes HWP's backslash escapes from a field command (`http\\:` ->
/// `http:`, `\\\\` -> `\\`) and keeps the target before the first `;`.
pub(crate) fn hwp_command_target(cmd: &str) -> String {
    let mut out = String::new();
    let mut it = cmd.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' => {
                if let Some(n) = it.next() {
                    out.push(n);
                }
            }
            ';' => break,
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

/// Whether a link target is a local / network path (`file:`, UNC, `smb:`,
/// drive letter): the targets that leak credentials or read local files.
pub(crate) fn local_path(target: &str) -> bool {
    let t = target.trim().to_ascii_lowercase();
    t.starts_with("file:")
        || t.starts_with("\\\\")
        || t.starts_with("//")
        || t.starts_with("smb:")
        || (t.len() > 2 && t.as_bytes()[1] == b':' && t.as_bytes()[0].is_ascii_alphabetic())
}

/// Pictures of an OfficeArt BLIP store (DOC `Data`, PPT `Pictures`, XLS
/// drawing groups; MS-ODRAW): PNG, JPEG, TIFF and DIB BLIPs as stored (a
/// UID or two and a tag byte before the data), EMF / WMF / PICT BLIPs
/// inflated from their `OfficeArtMetafileHeader` (bounded by the stream
/// budget). Data that does not look like its declared type is ignored.
pub(crate) fn blips<'a>(
    b: &'a [u8],
    max: usize,
    cx: &mut Ctx<'_>,
) -> Result<Vec<std::borrow::Cow<'a, [u8]>>, MediaError> {
    use std::borrow::Cow;
    let mut out: Vec<Cow<'a, [u8]>> = Vec::new();
    let mut i = 0usize;
    while i + 8 <= b.len() && out.len() < max {
        if i.is_multiple_of(4096) {
            cx.tick("ole:blips")?;
        }
        let ver_inst = u16_at(b, i).unwrap_or(0);
        let typ = u16_at(b, i + 2).unwrap_or(0);
        let raster = matches!(typ, 0xF01D | 0xF01E | 0xF01F | 0xF029 | 0xF02A);
        let meta = matches!(typ, 0xF01A..=0xF01C);
        if ver_inst & 0x0F == 0 && (raster || meta) {
            let len = u32_at(b, i + 4).unwrap_or(0) as usize;
            let end = i.saturating_add(8).saturating_add(len);
            if len > 17 && end <= b.len() {
                let body = &b[i + 8..end];
                let two_uids = (ver_inst >> 4) & 1 == 1;
                if raster {
                    // One or two 16-byte UIDs, then a tag byte.
                    for skip in [17usize, 33] {
                        let Some(img) = body.get(skip..) else {
                            continue;
                        };
                        let ok = if typ == 0xF01F {
                            crate::image::dib::looks_like_dib(img)
                        } else {
                            crate::sniff::image_type(img).is_some()
                        };
                        if ok {
                            out.push(Cow::Borrowed(img));
                            break;
                        }
                    }
                } else if let Some(m) = metafile_blip(body, two_uids, typ, cx)? {
                    out.push(Cow::Owned(m));
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    Ok(out)
}

/// `wzDescription` (MS-ODRAW 2.3.4.2): a shape's alternative text.
const PID_DESCRIPTION: u16 = 0x0381;
/// Most shape descriptions read per stream.
const MAX_DESCRIPTIONS: usize = 10_000;

/// The alternative text of every shape in OfficeArt drawing data (DOC
/// `DggInfo`, PPT drawings, XLS `MsoDrawing`): the `wzDescription`
/// property of every property table (`OfficeArtFOPT` 0xF00B, secondary
/// 0xF121, tertiary 0xF122; version 3, instance = property count, then
/// 6-byte entries and the complex data of the complex ones in entry
/// order), a null-terminated UTF-16 string. Records are found by their
/// headers wherever they are nested; a table whose complex data does not
/// fit its record is skipped. Text is charged to the document's text
/// budget; more than [`MAX_DESCRIPTIONS`] are signalled.
pub(crate) fn shape_descriptions(
    b: &[u8],
    what: &str,
    cx: &mut Ctx<'_>,
) -> Result<Vec<String>, MediaError> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 8 <= b.len() {
        if i.is_multiple_of(4096) {
            cx.tick("ole:shapes")?;
        }
        let ver_inst = u16_at(b, i).unwrap_or(0);
        let typ = u16_at(b, i + 2).unwrap_or(0);
        if ver_inst & 0x0F != 3 || !matches!(typ, 0xF00B | 0xF121 | 0xF122) {
            i += 1;
            continue;
        }
        let n = usize::from(ver_inst >> 4);
        let len = u32_at(b, i + 4).unwrap_or(0) as usize;
        let end = i.saturating_add(8).saturating_add(len);
        let Some(body) = b.get(i + 8..end) else {
            i += 1;
            continue;
        };
        let Some(complex_at) = n.checked_mul(6).filter(|&c| c <= body.len()) else {
            i += 1;
            continue;
        };
        // Walk the entries; complex data follows them in entry order.
        let mut at = complex_at;
        let mut found: Option<(usize, usize)> = None;
        let mut fits = true;
        for k in 0..n {
            let opid = u16_at(body, k * 6).unwrap_or(0);
            let op = u32_at(body, k * 6 + 2).unwrap_or(0) as usize;
            if opid & 0x8000 == 0 {
                continue;
            }
            let Some(next) = at.checked_add(op).filter(|&e| e <= body.len()) else {
                fits = false;
                break;
            };
            if opid & 0x3FFF == PID_DESCRIPTION {
                found = Some((at, next));
            }
            at = next;
        }
        if !fits {
            i += 1;
            continue;
        }
        if let Some((a, z)) = found {
            let units = body[a..z].as_chunks::<2>().0;
            let len = units
                .iter()
                .position(|c| c == &[0, 0])
                .unwrap_or(units.len());
            let text = utf16le(&body[a..a + 2 * len]);
            let text = text.trim();
            if !text.is_empty() {
                if out.len() >= MAX_DESCRIPTIONS {
                    cx.content_not_read(
                        what,
                        &format!("shape descriptions beyond the first {MAX_DESCRIPTIONS}"),
                    );
                    break;
                }
                if cx.text_room() < text.len() {
                    cx.content_not_read(what, "shape descriptions beyond the text budget");
                    break;
                }
                cx.use_text(text.len());
                out.push(text.to_string());
            }
        }
        i = end;
    }
    Ok(out)
}

/// A section of shape descriptions (`alt: ...` lines).
pub(crate) fn descriptions_section(list: &[String], part: &str) -> Section {
    let mut t = String::new();
    for d in list {
        t.push_str("alt: ");
        t.push_str(d);
        t.push('\n');
    }
    Section::text(
        "picture and shape descriptions",
        t,
        TextSource::Embedded {
            page: None,
            part: part.to_string(),
        },
    )
}

/// The metafile of an EMF / WMF / PICT BLIP: UID(s), a 34-byte
/// `OfficeArtMetafileHeader` (uncompressed size, bounds, size, saved size,
/// compression 0 = deflate / 0xFE = none, filter), then the data.
fn metafile_blip(
    body: &[u8],
    two_uids: bool,
    typ: u16,
    cx: &mut Ctx<'_>,
) -> Result<Option<Vec<u8>>, MediaError> {
    let h = if two_uids { 32 } else { 16 };
    let (Some(raw_size), Some(saved), Some(&compression)) =
        (u32_at(body, h), u32_at(body, h + 28), body.get(h + 32))
    else {
        return Ok(None);
    };
    let Some(data) = body.get(h + 34..(h + 34).saturating_add(saved as usize)) else {
        return Ok(None);
    };
    let budget = cx.stream_budget();
    let m = match compression {
        0xFE => data.to_vec(),
        0 => {
            if u64::from(raw_size) > budget {
                return Err(MediaError::too_large(
                    "decompressed_bytes",
                    cx.cfg.max_stream_bytes,
                    u64::from(raw_size),
                ));
            }
            let limit = (raw_size as usize).max(1);
            match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, limit) {
                Ok(v) => v,
                Err(_) => return Ok(None),
            }
        }
        _ => return Ok(None),
    };
    cx.charge(m.len() as u64)?;
    let ok = match typ {
        0xF01A => super::metafile::is_emf(&m),
        0xF01B => super::metafile::is_wmf(&m),
        // PICT: kept so that it is reported as a picture that cannot be read.
        _ => !m.is_empty(),
    };
    Ok(ok.then_some(m))
}

/// What an embedded OLE object (a compound file) is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Embedded {
    /// A Hancom chart (CLSID 5A721580-5AF0-11CE-8384-0020AF2337F2, chart
    /// data only): reported Low, like OOXML chart workbooks.
    Chart,
    /// Anything else (Ole10Native packages, equations, documents, ...).
    Object,
}

/// Classifies an embedded compound file (`data` starts with the OLE
/// signature).
pub(crate) fn embedded_kind(data: &[u8]) -> Embedded {
    let Ok(cf) = cfb::CompoundFile::open(Cursor::new(data)) else {
        return Embedded::Object;
    };
    let chart = cf.root_entry().clsid().to_string() == "5a721580-5af0-11ce-8384-0020af2337f2";
    let only_contents = cf
        .read_root_storage()
        .take(MAX_ENTRIES)
        .all(|e| e.is_stream() && matches!(e.name(), "Contents" | "OOXMLChartContents"));
    if chart && only_contents {
        Embedded::Chart
    } else {
        Embedded::Object
    }
}

/// Records an embedded compound file: `doc.embedded_chart` (Low) for
/// chart objects, `doc.embedded_object` (High) otherwise.
pub(crate) fn signal_embedded(data: &[u8], location: &str, cx: &mut Ctx<'_>) {
    match embedded_kind(data) {
        Embedded::Chart => cx.signal(
            "doc.embedded_chart",
            Severity::Low,
            format!("embedded chart object {location} (not opened, not forwarded)"),
        ),
        Embedded::Object => cx.signal(
            "doc.embedded_object",
            Severity::High,
            format!("OLE object {location}"),
        ),
    }
}

/// Inspects embedded pictures (OCR, metafile text; see
/// `document/picture.rs`); `mandatory`: the document has no text.
pub(crate) fn ocr_pictures(
    pictures: &[std::borrow::Cow<'_, [u8]>],
    mandatory: bool,
    cx: &mut Ctx<'_>,
    sections: &mut Vec<Section>,
) -> Result<(), MediaError> {
    let mut seen = std::collections::HashSet::new();
    let mut read_any = false;
    for (n, p) in pictures.iter().enumerate() {
        let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(p).into();
        if !seen.insert(digest) {
            continue;
        }
        let location = format!("picture {}", n + 1);
        read_any |= super::picture::inspect(cx, p, &location, mandatory && !read_any, sections)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Property sets (MS-OLEPS).

/// String properties of the summary-information streams, one
/// `name: value` per line.
fn property_sets(ole: &mut Ole<'_>, cx: &mut Ctx<'_>) -> Result<String, MediaError> {
    let mut out = String::new();
    for (stream, names) in [
        ("\u{5}SummaryInformation", SUMMARY_NAMES),
        ("\u{5}HwpSummaryInformation", SUMMARY_NAMES),
        ("\u{5}DocumentSummaryInformation", DOC_SUMMARY_NAMES),
    ] {
        if !ole.is_stream(stream) {
            continue;
        }
        // A damaged metadata stream is skipped (its text is neither
        // inspected nor forwarded); budget and deadline errors are not.
        let data = match ole.read(stream, cx) {
            Ok(d) => d,
            Err(e @ (MediaError::DeadlineExceeded { .. } | MediaError::TooLarge { .. })) => {
                return Err(e)
            }
            Err(_) => continue,
        };
        if data.len() <= 4 << 20 {
            read_property_set(&data, names, &mut out);
        }
    }
    Ok(out)
}

const SUMMARY_NAMES: &[(u32, &str)] = &[
    (2, "title"),
    (3, "subject"),
    (4, "author"),
    (5, "keywords"),
    (6, "comments"),
    (7, "template"),
    (8, "last author"),
    (9, "revision"),
    (18, "application"),
    (20, "date"),
];

const DOC_SUMMARY_NAMES: &[(u32, &str)] = &[
    (2, "category"),
    (14, "manager"),
    (15, "company"),
    (26, "content type"),
    (27, "content status"),
    (28, "language"),
    (29, "document version"),
];

/// Code page of 8-bit property strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cp {
    Latin1,
    Utf16,
    Enc(&'static encoding_rs::Encoding),
}

impl Cp {
    fn decode(self, raw: &[u8]) -> String {
        match self {
            Self::Latin1 => latin1(raw),
            Self::Utf16 => utf16le(raw),
            Self::Enc(e) => e.decode_without_bom_handling(raw).0.into_owned(),
        }
    }
}

fn read_property_set(b: &[u8], names: &[(u32, &str)], out: &mut String) {
    if u16_at(b, 0) != Some(0xFFFE) {
        return;
    }
    let sets = u32_at(b, 24).unwrap_or(0).min(2) as usize;
    for k in 0..sets {
        let Some(off) = u32_at(b, 28 + k * 20 + 16).map(|v| v as usize) else {
            continue;
        };
        let Some(sec) = b.get(off..) else { continue };
        let n = u32_at(sec, 4).unwrap_or(0).min(1024) as usize;
        let props: Vec<(u32, usize)> = (0..n)
            .filter_map(|i| Some((u32_at(sec, 8 + i * 8)?, u32_at(sec, 12 + i * 8)? as usize)))
            .collect();
        // Code page (id 1, VT_I2) decides how 8-bit strings decode; 1200 is
        // UTF-16LE.
        let mut cp = Cp::Latin1;
        for &(id, po) in &props {
            if id == 1 && u16_at(sec, po) == Some(2) {
                cp = match u16_at(sec, po + 4) {
                    Some(1200) => Cp::Utf16,
                    Some(v) => {
                        super::encoding::for_codepage(i64::from(v)).map_or(Cp::Latin1, Cp::Enc)
                    }
                    None => Cp::Latin1,
                };
            }
        }
        let mut dict: Vec<(u32, String)> = Vec::new();
        if let Some(&(_, po)) = props.iter().find(|(id, _)| *id == 0) {
            // Dictionary of user-defined property names.
            let cnt = u32_at(sec, po).unwrap_or(0).min(256) as usize;
            let mut p = po + 4;
            for _ in 0..cnt {
                let (Some(pid), Some(len)) = (u32_at(sec, p), u32_at(sec, p + 4)) else {
                    break;
                };
                p += 8;
                let len = len.min(512) as usize;
                let bytes = if cp == Cp::Utf16 { len * 2 } else { len };
                let name = cp.decode(sec.get(p..p + bytes).unwrap_or(&[]));
                dict.push((pid, name.trim_end_matches('\0').to_string()));
                p += bytes;
                if cp == Cp::Utf16 {
                    p = p.next_multiple_of(4);
                }
            }
        }
        for &(id, po) in &props {
            if id <= 1 {
                continue;
            }
            let Some(vt) = u16_at(sec, po) else { continue };
            let len = u32_at(sec, po + 4).unwrap_or(0).min(1 << 20) as usize;
            let value = match vt {
                0x1E => cp.decode(sec.get(po + 8..po + 8 + len).unwrap_or(&[])),
                0x1F => utf16le(sec.get(po + 8..po + 8 + len * 2).unwrap_or(&[])),
                _ => continue,
            };
            let value = value.trim_end_matches('\0').trim().to_string();
            if value.is_empty() {
                continue;
            }
            let name = names
                .iter()
                .find(|(i, _)| *i == id && k == 0)
                .map(|(_, n)| (*n).to_string())
                .or_else(|| dict.iter().find(|(i, _)| *i == id).map(|(_, n)| n.clone()))
                .unwrap_or_else(|| format!("property {id}"));
            out.push_str(&format!("{name}: {value}\n"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert!(local_path("\\\\server\\share\\x.png"));
        assert!(local_path("C:\\Users\\x.png"));
        assert!(local_path("file:///etc/passwd"));
        assert!(!local_path("https://example.com/x"));
        assert_eq!(utf16le(&[0x5C, 0xD5, 0x41, 0x00]), "한A");
        // A PNG BLIP record (one UID).
        let png = {
            let mut v = Vec::new();
            image::ImageEncoder::write_image(
                image::codecs::png::PngEncoder::new(&mut v),
                &[0u8; 4],
                2,
                2,
                image::ExtendedColorType::L8,
            )
            .expect("png");
            v
        };
        let mut rec = vec![0x00, 0x6E, 0x1E, 0xF0];
        rec.extend_from_slice(&((17 + png.len()) as u32).to_le_bytes());
        rec.extend_from_slice(&[0u8; 17]);
        rec.extend_from_slice(&png);
        let mut data = vec![1u8, 2, 3];
        data.extend_from_slice(&rec);
        let found = crate::document::test_ctx(|cx| blips(&data, 8, cx)).expect("blips");
        assert_eq!(found.len(), 1);
        assert_eq!(&found[0][..], &png[..]);
    }
}
