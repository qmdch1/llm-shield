//! PowerPoint 97-2003 presentations (MS-PPT).
//!
//! * The `PowerPoint Document` stream is walked as a record tree (bounded
//!   depth): every text atom (`TextCharsAtom` UTF-16, `TextBytesAtom`
//!   8-bit, `CString`) is read, also from superseded (fast-saved) records.
//!   Placeholder text of `SlideListWithText` goes to "slide N" / "notes N"
//!   sections, other text (text boxes, masters, comments) to "other text".
//! * Encrypted presentations (`CryptSession10Container`,
//!   `EncryptedSummary`) are refused.
//! * Structure: VBA (`VBAInfo`) is `doc.ole_macro` (High); embedded OLE
//!   objects (`ExOleObjStg`) and ActiveX controls
//!   `doc.embedded_object` (High; graph / chart objects Low as
//!   `doc.embedded_chart`); linked OLE objects and hyperlinks to local /
//!   network paths `doc.external_reference` (High), linked media Medium.
//! * Pictures (`Pictures` stream BLIPs) are OCR'd.

use super::{
    blips, descriptions_section, local_path, ocr_pictures, refuse, shape_descriptions, u16_at,
    u32_at, utf16le, Ole,
};
use crate::document::{Ctx, Doc, Section};
use crate::{MediaError, MediaKind, Severity, TextSource};

const MIME: &str = "application/vnd.ms-powerpoint";

const SLIDE_LIST_WITH_TEXT: u16 = 0x0FF0;
const SLIDE_PERSIST_ATOM: u16 = 0x03F3;
const TEXT_CHARS_ATOM: u16 = 0x0FA0;
const TEXT_BYTES_ATOM: u16 = 0x0FA8;
const CSTRING: u16 = 0x0FBA;
const EX_HYPERLINK: u16 = 0x0FD7;
const EX_OLE_OBJ_ATOM: u16 = 0x0FC3;
const EX_OLE_OBJ_STG: u16 = 0x1011;
const EX_OLE_LINK: u16 = 0x0FCE;
const EX_CONTROL: u16 = 0x0FEE;
const VBA_INFO: u16 = 0x03FF;
const CRYPT_SESSION: u16 = 0x2F14;
const EX_MEDIA: [u16; 4] = [0x1006, 0x1007, 0x100E, 0x1010];

/// Where text goes while walking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx2 {
    /// Placeholder text of `SlideListWithText` (presentation order).
    Slide(usize),
    Notes(usize),
    /// Text inside the k-th `SlideContainer` / `NotesContainer`.
    SlideShapes(usize),
    NotesShapes(usize),
    Other,
}

const SLIDE_CONTAINER: u16 = 0x03EE;
const NOTES_CONTAINER: u16 = 0x03F0;
const MAIN_MASTER: u16 = 0x03F8;

struct Walk<'a, 'c> {
    cx: &'a mut Ctx<'c>,
    slides: Vec<String>,
    notes: Vec<String>,
    slide_shapes: Vec<String>,
    notes_shapes: Vec<String>,
    other: String,
    hyperlink: bool,
    media: bool,
    ole_kind: Option<u32>,
    ops: usize,
    slide_count: usize,
    notes_count: usize,
}

fn ppt_text(s: &str) -> String {
    s.replace(['\r', '\u{B}'], "\n")
}

impl Walk<'_, '_> {
    fn push(&mut self, at: Ctx2, text: &str) {
        let text = ppt_text(text);
        let (list, k) = match at {
            Ctx2::Slide(k) => (&mut self.slides, k),
            Ctx2::Notes(k) => (&mut self.notes, k),
            Ctx2::SlideShapes(k) => (&mut self.slide_shapes, k),
            Ctx2::NotesShapes(k) => (&mut self.notes_shapes, k),
            Ctx2::Other => {
                self.other.push_str(text.trim_end());
                self.other.push('\n');
                return;
            }
        };
        if list.len() <= k && k < 100_000 {
            list.resize(k + 1, String::new());
        }
        let dst = list.get_mut(k);
        if let Some(d) = dst {
            d.push_str(text.trim_end());
            d.push('\n');
        }
    }

    /// Walks the records of `b` (one container's children).
    fn walk(
        &mut self,
        b: &[u8],
        depth: usize,
        mut at: Ctx2,
        list: Option<u16>,
    ) -> Result<(), MediaError> {
        if depth > 32 {
            return Ok(());
        }
        let mut i = 0usize;
        let mut slide_no: Option<usize> = None;
        while let (Some(vi), Some(typ), Some(len)) =
            (u16_at(b, i), u16_at(b, i + 2), u32_at(b, i + 4))
        {
            self.ops += 1;
            if self.ops.is_multiple_of(256) {
                self.cx.tick("ppt:records")?;
            }
            let ver = vi & 0x0F;
            let inst = vi >> 4;
            let start = i + 8;
            let end = start.saturating_add(len as usize).min(b.len());
            let data = &b[start..end];
            i = end;
            if typ == CRYPT_SESSION {
                return Err(refuse(
                    MIME,
                    "password-protected (encrypted) PowerPoint presentations cannot be inspected",
                ));
            }
            match typ {
                SLIDE_PERSIST_ATOM if list.is_some() => {
                    let k = slide_no.map_or(0, |n| n + 1);
                    slide_no = Some(k);
                    at = match list {
                        Some(0) => Ctx2::Slide(k),
                        Some(2) => Ctx2::Notes(k),
                        _ => Ctx2::Other,
                    };
                }
                TEXT_CHARS_ATOM => self.push(at, &utf16le(data)),
                TEXT_BYTES_ATOM => {
                    let s: String = data.iter().map(|&c| char::from(c)).collect();
                    self.push(at, &s);
                }
                CSTRING => {
                    let s = utf16le(data);
                    // Programmable tag names (`___PPT10`) are not text.
                    if s.starts_with("___PPT") {
                        continue;
                    }
                    if self.hyperlink && inst == 1 && local_path(&s) {
                        self.cx.signal(
                            "doc.external_reference",
                            Severity::High,
                            format!(
                                "hyperlink to a local / network path {}",
                                crate::document::zip::short(&s)
                            ),
                        );
                    }
                    if self.media && !s.trim().is_empty() {
                        let sev = if local_path(&s) && s.starts_with("\\\\") {
                            Severity::High
                        } else {
                            Severity::Medium
                        };
                        self.cx.signal(
                            "doc.external_reference",
                            sev,
                            format!("linked media {}", crate::document::zip::short(&s)),
                        );
                    }
                    // Hyperlink targets and media paths are inspected but
                    // are not slide text.
                    if !(self.hyperlink && inst != 0) && !self.media {
                        self.push(Ctx2::Other, &s);
                    }
                }
                EX_OLE_OBJ_ATOM => self.ole_kind = u32_at(data, 4),
                EX_OLE_OBJ_STG => {
                    // Graph (4) / Excel chart (14) objects are chart data.
                    match self.ole_kind.take() {
                        Some(4 | 14) => self.cx.signal(
                            "doc.embedded_chart",
                            Severity::Low,
                            "embedded chart object (not opened, not forwarded)",
                        ),
                        _ => self.cx.signal(
                            "doc.embedded_object",
                            Severity::High,
                            "embedded OLE object (ExOleObjStg)",
                        ),
                    }
                }
                EX_OLE_LINK => self.cx.signal(
                    "doc.external_reference",
                    Severity::High,
                    "linked OLE object (ExOleLink)",
                ),
                EX_CONTROL => self.cx.signal(
                    "doc.embedded_object",
                    Severity::High,
                    "ActiveX control (ExControl)",
                ),
                VBA_INFO => {
                    // VBAInfoAtom: persistIdRef, fHasMacros, version.
                    let has_macros = u16_at(data, 2) == Some(0x0400) && u32_at(data, 12) == Some(1);
                    if has_macros {
                        self.cx.signal(
                            "doc.ole_macro",
                            Severity::High,
                            "VBA project (VBAInfo, fHasMacros)",
                        );
                    }
                }
                _ => {}
            }
            if ver == 0x0F {
                let saved = (self.hyperlink, self.media);
                if typ == EX_HYPERLINK {
                    self.hyperlink = true;
                }
                if EX_MEDIA.contains(&typ) {
                    self.media = true;
                }
                let (child_list, child_at) = match typ {
                    SLIDE_LIST_WITH_TEXT => (Some(inst), Ctx2::Other),
                    SLIDE_CONTAINER => {
                        self.slide_count += 1;
                        (None, Ctx2::SlideShapes(self.slide_count - 1))
                    }
                    NOTES_CONTAINER => {
                        self.notes_count += 1;
                        (None, Ctx2::NotesShapes(self.notes_count - 1))
                    }
                    MAIN_MASTER => (None, Ctx2::Other),
                    _ => (None, at),
                };
                self.walk(data, depth + 1, child_at, child_list)?;
                (self.hyperlink, self.media) = saved;
            }
        }
        Ok(())
    }
}

pub(super) fn extract(cx: &mut Ctx<'_>, ole: &mut Ole<'_>) -> Result<Doc, MediaError> {
    if ole.is_stream("EncryptedSummary") {
        return Err(refuse(
            MIME,
            "password-protected (encrypted) PowerPoint presentations cannot be inspected",
        ));
    }
    let doc = ole.read("PowerPoint Document", cx)?;
    if doc.len() < 8 {
        return Err(MediaError::decode(
            MediaKind::Document,
            "PPT: empty document stream",
        ));
    }
    let mut w = Walk {
        cx,
        slides: Vec::new(),
        notes: Vec::new(),
        other: String::new(),
        hyperlink: false,
        media: false,
        ole_kind: None,
        ops: 0,
        slide_count: 0,
        notes_count: 0,
        slide_shapes: Vec::new(),
        notes_shapes: Vec::new(),
    };
    w.walk(&doc, 0, Ctx2::Other, None)?;
    let Walk {
        cx,
        mut slides,
        mut notes,
        slide_shapes,
        notes_shapes,
        mut other,
        ..
    } = w;
    // Without SlideListWithText text (files written by newer PowerPoint),
    // the slides' own shapes are the slide text; otherwise shape text joins
    // the other text.
    for (list, shapes) in [(&mut slides, slide_shapes), (&mut notes, notes_shapes)] {
        if list.iter().all(|s| s.trim().is_empty()) {
            *list = shapes;
        } else {
            for s in shapes {
                other.push_str(&s);
            }
        }
    }
    let dedupe = |t: &str| {
        let mut seen = std::collections::HashSet::new();
        t.lines()
            .filter(|l| l.trim().is_empty() || seen.insert(l.trim().to_string()))
            .map(|l| format!("{l}\n"))
            .collect::<String>()
    };
    let slides: Vec<String> = slides.iter().map(|s| dedupe(s)).collect();
    let notes: Vec<String> = notes.iter().map(|s| dedupe(s)).collect();
    if slides.len() > cx.cfg.max_pages as usize {
        return Err(MediaError::too_large(
            "pages",
            u64::from(cx.cfg.max_pages),
            slides.len() as u64,
        ));
    }
    let mut sections = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (k, t) in slides.iter().enumerate() {
        for line in t.lines() {
            seen.insert(line.trim().to_string());
        }
        sections.push(Section::text(
            format!("slide {}", k + 1),
            t.clone(),
            TextSource::Embedded {
                page: Some(k as u32 + 1),
                part: "PowerPoint Document".into(),
            },
        ));
    }
    for (k, t) in notes.iter().enumerate() {
        sections.push(Section::text(
            format!("notes {}", k + 1),
            t.clone(),
            TextSource::Embedded {
                page: Some(k as u32 + 1),
                part: "PowerPoint Document notes".into(),
            },
        ));
    }
    // Other text, without lines already in the slides (masters repeat
    // their prompts, fast saves keep old copies).
    let mut rest = String::new();
    for line in other.lines() {
        let key = line.trim().to_string();
        if key.is_empty() || !seen.insert(key) {
            continue;
        }
        rest.push_str(line);
        rest.push('\n');
    }
    sections.push(Section::text(
        "other text (text boxes, masters, comments)",
        rest,
        TextSource::Embedded {
            page: None,
            part: "PowerPoint Document".into(),
        },
    ));
    let list = shape_descriptions(&doc, "PowerPoint Document", cx)?;
    sections.push(descriptions_section(&list, "PowerPoint Document"));
    let has_text = sections.iter().any(|s| !s.is_empty());
    let pics = ole.read_opt("Pictures", cx)?.unwrap_or_default();
    let pictures = blips(&pics, 64, cx)?;
    ocr_pictures(&pictures, !has_text, cx, &mut sections)?;
    Ok(Doc {
        label: "PPT".into(),
        mime: MIME,
        units: Some((slides.len(), "slides")),
        sections,
    })
}
