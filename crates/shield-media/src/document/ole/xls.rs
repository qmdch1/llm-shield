//! Excel 97-2003 workbooks (BIFF8, MS-XLS) and Excel 5.0 / 95 workbooks
//! (BIFF5, the `Book` stream) — an own record reader rather
//! than `calamine`, which would turn on quick-xml's `encoding` feature for
//! the whole crate, add a second ZIP implementation and expose only cell
//! values (no comments, headers / footers, formats or sheet states).
//!
//! * `FILEPASS` (XOR / RC4 / CryptoAPI encryption) is refused.
//! * BIFF5 (Excel 5.0 / 95): the same records with 8-bit strings in the
//!   code page of the `CODEPAGE` record (no shared strings): `LABEL`,
//!   `RSTRING`, cached formula `STRING`s, `NOTE` text (split across NOTE
//!   records), `TXO` text, sheet names, headers / footers, number formats,
//!   defined names and `ptgStr` constants; external links are
//!   `EXTERNSHEET` records (DDE / workbook links); VBA module sheets
//!   (`dt` 6) are `doc.ole_macro` (High) like XLM macro sheets. Pictures
//!   of BIFF5 sheets (`IMDATA` bitmaps / metafiles, also read for BIFF8)
//!   go through the picture path.
//! * Text: shared strings (with `CONTINUE` splits), cells (`LABELSST`,
//!   `LABEL`, `RSTRING`, numbers, booleans, cached formula strings) per
//!   sheet in row / column order, headers / footers, comments and text
//!   boxes (`TXO`), defined names and string constants of formulas
//!   (inspected only).
//! * Hidden content: very hidden sheets, `;;;` number formats and white
//!   text on white / no fill are `doc.hidden_text`; hidden sheets, rows and
//!   columns `doc.hidden_content`.
//! * Structure: Excel 4.0 macro sheets (XLM) and VBA projects are
//!   `doc.ole_macro` (High); DDE / OLE links `doc.dde` /
//!   `doc.external_reference`; external workbook links Medium; hyperlinks
//!   to local / network files High.
//! * Pictures (BLIP store of the drawing group) are OCR'd.

use std::collections::BTreeMap;

use super::{
    blips, descriptions_section, local_path, ocr_pictures, refuse, shape_descriptions, u16_at,
    u32_at, Ole,
};
use crate::document::{Ctx, Doc, Section};
use crate::{MediaError, MediaKind, Severity, TextSource};

const MIME: &str = "application/vnd.ms-excel";

const BOF: u16 = 0x0809;
const IMDATA: u16 = 0x007F;
const EOF: u16 = 0x000A;
const CONTINUE: u16 = 0x003C;

/// The cells of one sheet: (row, column, text, XF, visible characters).
/// Text is kept while the workbook's collected text is under `cap`; later
/// cells keep their position and character count only.
struct Cells {
    v: Vec<(u16, u16, String, u16, usize)>,
    bytes: usize,
    cap: usize,
}

impl Cells {
    fn push(&mut self, rw: u16, col: u16, text: String, xf: u16) {
        let n = text.chars().filter(|c| !c.is_whitespace()).count();
        if self.bytes <= self.cap {
            self.bytes += text.len() + 1;
            self.v.push((rw, col, text, xf, n));
        } else {
            self.v.push((rw, col, String::new(), xf, n));
        }
    }

    /// A cell showing `text` (a shared string): copied only while kept.
    fn push_ref(&mut self, rw: u16, col: u16, text: &str, n: usize, xf: u16) {
        if self.bytes <= self.cap {
            self.bytes += text.len() + 1;
            self.v.push((rw, col, text.to_string(), xf, n));
        } else {
            self.v.push((rw, col, String::new(), xf, n));
        }
    }
}

fn bad(why: &str) -> MediaError {
    MediaError::decode(MediaKind::Document, format!("XLS: {why}"))
}

/// One record: type, stream offset, data.
#[derive(Debug, Clone, Copy)]
struct Rec<'a> {
    typ: u16,
    off: usize,
    data: &'a [u8],
}

/// The record list of a stream, 8 bytes per record (type, length, offset).
struct Recs<'a> {
    b: &'a [u8],
    v: Vec<(u16, u16, u32)>,
}

impl<'a> Recs<'a> {
    fn len(&self) -> usize {
        self.v.len()
    }

    fn get(&self, i: usize) -> Rec<'a> {
        let (typ, len, off) = self.v[i];
        let off = off as usize;
        Rec {
            typ,
            off,
            data: &self.b[off + 4..off + 4 + usize::from(len)],
        }
    }
}

fn records(b: &[u8]) -> Recs<'_> {
    let mut v = Vec::new();
    let mut i = 0usize;
    while let (Some(typ), Some(len)) = (u16_at(b, i), u16_at(b, i + 2)) {
        if i + 4 + usize::from(len) > b.len() || u32::try_from(i).is_err() {
            break;
        }
        v.push((typ, len, i as u32));
        i += 4 + usize::from(len);
    }
    Recs { b, v }
}

/// A record's data followed by its `CONTINUE` records, read as one byte
/// sequence where character arrays restart with a flags byte at every
/// fragment boundary (MS-XLS 2.5.293 XLUnicodeRichExtendedString).
struct Frags<'a> {
    f: Vec<&'a [u8]>,
    i: usize,
    pos: usize,
}

impl<'a> Frags<'a> {
    fn new(recs: &Recs<'a>, at: usize) -> Self {
        let mut f = vec![recs.get(at).data];
        f.extend(
            (at + 1..recs.len())
                .map(|k| recs.get(k))
                .take_while(|r| r.typ == CONTINUE)
                .map(|r| r.data),
        );
        Self { f, i: 0, pos: 0 }
    }

    fn at_boundary(&mut self) -> bool {
        while self.i < self.f.len() && self.pos >= self.f[self.i].len() {
            self.i += 1;
            self.pos = 0;
        }
        self.i >= self.f.len()
    }

    fn u8(&mut self) -> Option<u8> {
        if self.at_boundary() {
            return None;
        }
        let b = self.f[self.i][self.pos];
        self.pos += 1;
        Some(b)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.u8()?, self.u8()?]))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes([
            self.u8()?,
            self.u8()?,
            self.u8()?,
            self.u8()?,
        ]))
    }

    fn skip(&mut self, mut n: usize) {
        while n > 0 && !self.at_boundary() {
            let take = n.min(self.f[self.i].len() - self.pos);
            self.pos += take;
            n -= take;
        }
    }

    /// `cch` characters, 8- or 16-bit per the flags, re-read at each
    /// fragment boundary.
    fn chars(&mut self, cch: usize, mut high: bool) -> Option<String> {
        let mut units: Vec<u16> = Vec::with_capacity(cch.min(1 << 16));
        while units.len() < cch {
            if self.pos >= self.f.get(self.i)?.len() {
                self.i += 1;
                self.pos = 0;
                let flags = *self.f.get(self.i)?.first()?;
                self.pos = 1;
                high = flags & 1 != 0;
                continue;
            }
            let frag = self.f[self.i];
            if high {
                let b = frag.get(self.pos..self.pos + 2)?;
                units.push(u16::from_le_bytes([b[0], b[1]]));
                self.pos += 2;
            } else {
                units.push(u16::from(frag[self.pos]));
                self.pos += 1;
            }
        }
        Some(
            char::decode_utf16(units)
                .map(|r| r.unwrap_or('\u{FFFD}'))
                .collect(),
        )
    }

    /// XLUnicodeRichExtendedString (SST entries).
    fn rich_string(&mut self) -> Option<String> {
        let cch = usize::from(self.u16()?);
        let flags = self.u8()?;
        let runs = if flags & 8 != 0 {
            usize::from(self.u16()?)
        } else {
            0
        };
        let ext = if flags & 4 != 0 {
            self.u32()? as usize
        } else {
            0
        };
        let s = self.chars(cch, flags & 1 != 0)?;
        self.skip(runs * 4);
        self.skip(ext);
        Some(s)
    }
}

/// XLUnicodeString within one record (`cch` u16 or u8, flags, chars).
fn xl_string(d: &[u8], at: usize, wide_len: bool) -> Option<(String, usize)> {
    let (cch, mut p) = if wide_len {
        (usize::from(u16_at(d, at)?), at + 2)
    } else {
        (usize::from(*d.get(at)?), at + 1)
    };
    let flags = *d.get(p)?;
    p += 1;
    if flags & 1 != 0 {
        let b = d.get(p..p + cch * 2)?;
        Some((super::utf16le(b), p + cch * 2))
    } else {
        let b = d.get(p..p + cch)?;
        Some((b.iter().map(|&c| char::from(c)).collect(), p + cch))
    }
}

/// String conventions of the workbook version.
#[derive(Clone, Copy)]
struct Biff {
    /// BIFF5: strings without a flags byte, 8-bit in `enc`.
    v5: bool,
    enc: &'static encoding_rs::Encoding,
}

impl Biff {
    /// An XLUnicodeString (BIFF8) / ShortXLString (BIFF5) at `at`.
    fn string(&self, d: &[u8], at: usize, wide_len: bool) -> Option<(String, usize)> {
        if !self.v5 {
            return xl_string(d, at, wide_len);
        }
        let (cch, p) = if wide_len {
            (usize::from(u16_at(d, at)?), at + 2)
        } else {
            (usize::from(*d.get(at)?), at + 1)
        };
        let b = d.get(p..p + cch)?;
        Some((self.bytes(b), p + cch))
    }

    fn bytes(&self, b: &[u8]) -> String {
        self.enc.decode_without_bom_handling(b).0.into_owned()
    }
}

fn rk(v: u32) -> f64 {
    let mut n = if v & 2 != 0 {
        f64::from((v as i32) >> 2)
    } else {
        f64::from_bits(u64::from(v & 0xFFFF_FFFC) << 32)
    };
    if v & 1 != 0 {
        n /= 100.0;
    }
    n
}

fn number(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

/// String constants (`ptgStr`) of a formula's token array.
fn formula_strings(rgce: &[u8], biff: Biff, out: &mut String) {
    let mut i = 0usize;
    while i < rgce.len() {
        if rgce[i] == 0x17 {
            if let Some((s, next)) = biff.string(rgce, i + 1, false) {
                out.push_str(&s);
                out.push('\n');
                i = next;
                continue;
            }
        }
        i += 1;
    }
}

/// The default BIFF8 palette (indices 8..=63, 0xRRGGBB).
const DEFAULT_PALETTE: [u32; 56] = [
    0x000000, 0xFFFFFF, 0xFF0000, 0x00FF00, 0x0000FF, 0xFFFF00, 0xFF00FF, 0x00FFFF, 0x800000,
    0x008000, 0x000080, 0x808000, 0x800080, 0x008080, 0xC0C0C0, 0x808080, 0x9999FF, 0x993366,
    0xFFFFCC, 0xCCFFFF, 0x660066, 0xFF8080, 0x0066CC, 0xCCCCFF, 0x000080, 0xFF00FF, 0xFFFF00,
    0x00FFFF, 0x800080, 0x800000, 0x008080, 0x0000FF, 0x00CCFF, 0xCCFFFF, 0xCCFFCC, 0xFFFF99,
    0x99CCFF, 0xFF99CC, 0xCC99FF, 0xFFCC99, 0x3366FF, 0x33CCCC, 0x99CC00, 0xFFCC00, 0xFF9900,
    0xFF6600, 0x666699, 0x969696, 0x003366, 0x339966, 0x003300, 0x333300, 0x993300, 0x993366,
    0x333399, 0x333333,
];

/// Visibility of a cell format.
#[derive(Debug, Clone, Copy, Default)]
struct Xf {
    font: usize,
    fmt: u16,
    fill: u8,
    fore: u16,
}

pub(super) fn extract(cx: &mut Ctx<'_>, ole: &mut Ole<'_>) -> Result<Doc, MediaError> {
    // A dual Excel 97 / 95 file keeps both streams: BIFF8 wins.
    let wb = if ole.is_stream("Workbook") {
        ole.read("Workbook", cx)?
    } else {
        ole.read("Book", cx)?
    };
    let recs = records(&wb);
    let version = (recs.len() > 0 && recs.get(0).typ == BOF)
        .then(|| u16_at(recs.get(0).data, 0))
        .flatten();
    let mut biff = match version {
        Some(0x0600) => Biff {
            v5: false,
            enc: encoding_rs::WINDOWS_1252,
        },
        Some(0x0500) => Biff {
            v5: true,
            enc: encoding_rs::WINDOWS_1252,
        },
        _ => return Err(refuse(
            MIME,
            "only BIFF8 (Excel 97 and later) and BIFF5 (Excel 5.0 / 95) workbooks are supported",
        )),
    };
    let by_off: BTreeMap<usize, usize> = (0..recs.len())
        .filter(|&i| recs.get(i).typ == BOF)
        .map(|i| (recs.get(i).off, i))
        .collect();
    // Globals substream.
    let mut sst: Vec<String> = Vec::new();
    let mut sheets: Vec<(String, u8, u8, usize)> = Vec::new();
    let mut formats: BTreeMap<u16, String> = BTreeMap::new();
    let mut xfs: Vec<Xf> = Vec::new();
    let mut font_colors: Vec<u16> = Vec::new();
    let mut palette: Vec<u32> = Vec::new();
    let mut names = String::new();
    let mut drawing_group: Vec<u8> = Vec::new();
    let mut drawings: Vec<u8> = Vec::new();
    let mut imdata: Vec<Vec<u8>> = Vec::new();
    let mut i = 1usize;
    while i < recs.len() {
        cx.tick("xls:globals")?;
        let r = recs.get(i);
        let d = r.data;
        match r.typ {
            EOF => break,
            0x002F => {
                return Err(refuse(
                    MIME,
                    "password-protected (encrypted) Excel workbooks cannot be inspected",
                ))
            }
            0x0042 if biff.v5 => {
                // CODEPAGE: 8-bit strings of a BIFF5 workbook (0x8000 = Mac).
                let cp = i64::from(u16_at(d, 0).unwrap_or(1252));
                let cp = if cp == 0x8000 { 10000 } else { cp };
                if let Some(e) = crate::document::encoding::for_codepage(cp) {
                    if e != encoding_rs::UTF_8 {
                        biff.enc = e;
                        cx.codepage = Some(e);
                    }
                }
            }
            0x0085 => {
                if let Some((name, _)) = biff.string(d, 6, false) {
                    let pos = u32_at(d, 0).unwrap_or(0) as usize;
                    sheets.push((
                        name,
                        d.get(4).copied().unwrap_or(0) & 3,
                        d.get(5).copied().unwrap_or(0),
                        pos,
                    ));
                }
            }
            0x00FC => {
                let mut f = Frags::new(&recs, i);
                let _total = f.u32();
                let unique = f.u32().unwrap_or(0) as usize;
                for _ in 0..unique.min(wb.len()) {
                    cx.tick("xls:sst")?;
                    match f.rich_string() {
                        Some(s) => sst.push(s),
                        None => break,
                    }
                }
            }
            0x041E => {
                if let (Some(id), Some((s, _))) = (u16_at(d, 0), biff.string(d, 2, !biff.v5)) {
                    formats.insert(id, s);
                }
            }
            0x00E0 if biff.v5 => {
                // BIFF5 XF: pattern colour in bits 0-6, pattern in bits
                // 16-21 of the u32 at 8.
                let area = u32_at(d, 8).unwrap_or(0);
                xfs.push(Xf {
                    font: usize::from(u16_at(d, 0).unwrap_or(0)),
                    fmt: u16_at(d, 2).unwrap_or(0),
                    fill: ((area >> 16) & 0x3F) as u8,
                    fore: (area & 0x7F) as u16,
                })
            }
            0x00E0 => xfs.push(Xf {
                font: usize::from(u16_at(d, 0).unwrap_or(0)),
                fmt: u16_at(d, 2).unwrap_or(0),
                fill: (u32_at(d, 14).unwrap_or(0) >> 26) as u8,
                fore: u16_at(d, 18).unwrap_or(0) & 0x7F,
            }),
            0x0031 => font_colors.push(u16_at(d, 4).unwrap_or(0x7FFF)),
            0x0092 => {
                let n = usize::from(u16_at(d, 0).unwrap_or(0)).min(56);
                palette = (0..n).filter_map(|k| u32_at(d, 2 + k * 4)).collect();
            }
            0x0018 if biff.v5 => {
                // BIFF5 NAME: 8-bit name at 14, then the formula.
                let cch = usize::from(d.get(3).copied().unwrap_or(0));
                let cce = usize::from(u16_at(d, 4).unwrap_or(0));
                let name = biff.bytes(d.get(14..14 + cch).unwrap_or(&[]));
                if !name.starts_with(|c: char| c.is_control()) {
                    names.push_str(&name);
                    names.push('\n');
                }
                let fs = 14 + cch;
                formula_strings(d.get(fs..fs + cce).unwrap_or(&[]), biff, &mut names);
            }
            0x0017 if biff.v5 => {
                // BIFF5 EXTERNSHEET: an encoded document name.
                let cch = usize::from(d.first().copied().unwrap_or(0));
                let path = biff.bytes(d.get(1..1 + cch).unwrap_or(&[]));
                let shown: String = path.chars().filter(|c| !c.is_control()).collect();
                if path.starts_with('\u{1}') {
                    cx.signal(
                        "doc.external_reference",
                        Severity::Medium,
                        format!(
                            "external workbook link {}",
                            crate::document::zip::short(&shown)
                        ),
                    );
                } else if path.contains('\u{3}') && !path.starts_with(['\u{2}', '\u{4}']) {
                    cx.signal(
                        "doc.dde",
                        Severity::High,
                        format!("DDE link {}", crate::document::zip::short(&shown)),
                    );
                }
            }
            0x0018 => {
                // NAME: the name and the string constants of its formula.
                let cch = usize::from(d.get(3).copied().unwrap_or(0));
                let cce = usize::from(u16_at(d, 4).unwrap_or(0));
                if let Some(&flags) = d.get(14) {
                    let w = if flags & 1 != 0 { 2 } else { 1 };
                    let nb = d.get(15..15 + cch * w).unwrap_or(&[]);
                    let name = if w == 2 {
                        super::utf16le(nb)
                    } else {
                        nb.iter().map(|&c| char::from(c)).collect()
                    };
                    if !name.starts_with(|c: char| c.is_control()) {
                        names.push_str(&name);
                        names.push('\n');
                    }
                    let fs = 15 + cch * w;
                    formula_strings(d.get(fs..fs + cce).unwrap_or(&[]), biff, &mut names);
                }
            }
            0x01AE => {
                // SUPBOOK: 0x0401 = this workbook, 0x3A01 = add-ins.
                let cch = u16_at(d, 2).unwrap_or(0);
                if cch != 0x0401 && cch != 0x3A01 {
                    let path = d
                        .get(4)
                        .and_then(|&flags| {
                            let n = usize::from(cch);
                            let b = d.get(5..5 + if flags & 1 != 0 { n * 2 } else { n })?;
                            Some(if flags & 1 != 0 {
                                super::utf16le(b)
                            } else {
                                b.iter().map(|&c| char::from(c)).collect::<String>()
                            })
                        })
                        .unwrap_or_default();
                    let shown: String = path.chars().filter(|c| !c.is_control()).collect();
                    // DDE links: "application\x03topic" without file path
                    // encoding.
                    let dde = path.contains('\u{3}')
                        && !path.starts_with(['\u{1}', '\u{2}'])
                        && !path.to_ascii_lowercase().contains(".xl");
                    if dde {
                        cx.signal(
                            "doc.dde",
                            Severity::High,
                            format!("DDE link {}", crate::document::zip::short(&shown)),
                        );
                    } else {
                        cx.signal(
                            "doc.external_reference",
                            Severity::Medium,
                            format!(
                                "external workbook link {}",
                                crate::document::zip::short(&shown)
                            ),
                        );
                    }
                }
            }
            0x0023 => {
                // EXTERNNAME with fOle / fOleLink: an OLE link.
                let flags = u16_at(d, 0).unwrap_or(0);
                if flags & 0x0018 != 0 {
                    cx.signal(
                        "doc.external_reference",
                        Severity::High,
                        "OLE link (EXTERNNAME)",
                    );
                }
            }
            0x00EB => {
                let mut f = Frags::new(&recs, i);
                while let Some(b) = f.u8() {
                    if drawing_group.len() >= 64 << 20 {
                        break;
                    }
                    drawing_group.push(b);
                }
            }
            IMDATA => imdata_picture(&recs, i, &mut imdata),
            _ => {}
        }
        i += 1;
    }
    if sheets.len() > cx.cfg.max_pages as usize {
        return Err(MediaError::too_large(
            "pages",
            u64::from(cx.cfg.max_pages),
            sheets.len() as u64,
        ));
    }
    let color = |icv: u16| -> Option<(u8, u8, u8)> {
        let rgb = |v: u32| ((v >> 16) as u8, (v >> 8) as u8, v as u8);
        let le = |v: u32| (v as u8, (v >> 8) as u8, (v >> 16) as u8);
        match icv {
            0 => Some((0, 0, 0)),
            1 => Some((255, 255, 255)),
            8..=63 => palette
                .get(usize::from(icv) - 8)
                .map(|&v| le(v))
                .or_else(|| DEFAULT_PALETTE.get(usize::from(icv) - 8).map(|&v| rgb(v))),
            _ => None,
        }
    };
    let lum = |c: (u8, u8, u8)| crate::document::ooxml::luminance(c);
    // Hiding technique of a cell format.
    let hidden_xf: Vec<Option<&'static str>> = xfs
        .iter()
        .map(|x| {
            if formats
                .get(&x.fmt)
                .is_some_and(|f| f.replace(' ', "") == ";;;")
            {
                return Some("cells with a ;;; number format");
            }
            let fi = if x.font >= 4 { x.font - 1 } else { x.font };
            let white = font_colors
                .get(fi)
                .and_then(|&icv| color(icv))
                .is_some_and(|c| lum(c) > 0.92);
            // As for XLSX: a patterned fill counts as a background unless
            // its colour is known to be light.
            let fill_visible = x.fill != 0 && !color(x.fore).is_some_and(|c| lum(c) > 0.85);
            (white && !fill_visible).then_some("white text in cells")
        })
        .collect();

    let mut sections = Vec::new();
    let mut comments = String::new();
    let mut header_footer = String::new();
    let mut formula_text = String::new();
    let mut text_bytes = 0usize;
    // Visible characters of each shared string (a cell referencing one is
    // classified without copying it).
    let sst_chars: Vec<usize> = sst
        .iter()
        .map(|s| s.chars().filter(|c| !c.is_whitespace()).count())
        .collect();
    for (sheet_no, (name, state, kind, pos)) in sheets.iter().enumerate() {
        cx.deadline.check("xls:sheets")?;
        let location = format!("sheet {}", crate::document::zip::short(name));
        if *kind == 6 && biff.v5 {
            cx.signal(
                "doc.ole_macro",
                Severity::High,
                format!(
                    "Excel 5.0 / 95 VBA module sheet {}",
                    crate::document::zip::short(name)
                ),
            );
        } else if *kind == 1 || *kind == 6 {
            cx.signal(
                "doc.ole_macro",
                Severity::High,
                format!(
                    "Excel 4.0 macro sheet (XLM) {}",
                    crate::document::zip::short(name)
                ),
            );
        }
        let Some(&start) = by_off.get(pos) else {
            continue;
        };
        if recs.get(start).typ != BOF {
            continue;
        }
        if u16_at(recs.get(start).data, 2) == Some(0x0040) {
            cx.signal(
                "doc.ole_macro",
                Severity::High,
                format!(
                    "Excel 4.0 macro sheet (XLM) {}",
                    crate::document::zip::short(name)
                ),
            );
        }
        // Text beyond what can be forwarded is not collected (the
        // forwarded text is cut at max_text_bytes anyway); cells past it
        // are still classified (one shared string can be referenced by
        // every cell of the workbook).
        let cap = cx.cfg.max_text_bytes.saturating_mul(4);
        let mut cells = Cells {
            v: Vec::new(),
            bytes: text_bytes,
            cap,
        };
        let mut hidden_rows = std::collections::HashSet::new();
        let mut hidden_cols: Vec<(u16, u16)> = Vec::new();
        let mut depth = 0usize;
        let mut last_formula: Option<(u16, u16, u16)> = None;
        let mut j = start;
        while j < recs.len() {
            cx.tick("xls:cells")?;
            let r = recs.get(j);
            let d = r.data;
            j += 1;
            let cell = |d: &[u8]| {
                (
                    u16_at(d, 0).unwrap_or(0),
                    u16_at(d, 2).unwrap_or(0),
                    u16_at(d, 4).unwrap_or(0),
                )
            };
            match r.typ {
                BOF => depth += 1,
                EOF => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
                _ if depth > 1 => {}
                0x00FD => {
                    let (rw, col, xf) = cell(d);
                    if let Some(k) = u32_at(d, 6).map(|k| k as usize).filter(|&k| k < sst.len()) {
                        cells.push_ref(rw, col, &sst[k], sst_chars[k], xf);
                    }
                }
                0x0204 | 0x00D6 => {
                    let (rw, col, xf) = cell(d);
                    if let Some((s, _)) = biff.string(d, 6, true) {
                        cells.push(rw, col, s, xf);
                    }
                }
                0x0203 => {
                    let (rw, col, xf) = cell(d);
                    if let Some(b) = d.get(6..14) {
                        let v = f64::from_le_bytes(b.try_into().unwrap_or([0; 8]));
                        cells.push(rw, col, number(v), xf);
                    }
                }
                0x027E => {
                    let (rw, col, xf) = cell(d);
                    cells.push(rw, col, number(rk(u32_at(d, 6).unwrap_or(0))), xf);
                }
                0x00BD => {
                    let rw = u16_at(d, 0).unwrap_or(0);
                    let first = u16_at(d, 2).unwrap_or(0);
                    let n = d.len().saturating_sub(6) / 6;
                    for k in 0..n {
                        let xf = u16_at(d, 4 + k * 6).unwrap_or(0);
                        let v = rk(u32_at(d, 6 + k * 6).unwrap_or(0));
                        cells.push(rw, first.saturating_add(k as u16), number(v), xf);
                    }
                }
                0x0205 => {
                    let (rw, col, xf) = cell(d);
                    if d.get(7) == Some(&0) {
                        let b = if d.get(6) == Some(&1) {
                            "TRUE"
                        } else {
                            "FALSE"
                        };
                        cells.push(rw, col, b.into(), xf);
                    }
                }
                0x0006 => {
                    let (rw, col, xf) = cell(d);
                    let val = d.get(6..14).unwrap_or(&[0; 8]);
                    last_formula = None;
                    if val[6] == 0xFF && val[7] == 0xFF {
                        match val[0] {
                            0 => last_formula = Some((rw, col, xf)),
                            1 => cells.push(
                                rw,
                                col,
                                if val[2] != 0 { "TRUE" } else { "FALSE" }.into(),
                                xf,
                            ),
                            _ => {}
                        }
                    } else {
                        let v = f64::from_le_bytes(val.try_into().unwrap_or([0; 8]));
                        cells.push(rw, col, number(v), xf);
                    }
                    let cce = usize::from(u16_at(d, 20).unwrap_or(0));
                    formula_strings(d.get(22..22 + cce).unwrap_or(&[]), biff, &mut formula_text);
                }
                0x0207 => {
                    if let (Some((rw, col, xf)), Some((s, _))) =
                        (last_formula.take(), biff.string(d, 0, true))
                    {
                        cells.push(rw, col, s, xf);
                    }
                }
                0x0208 => {
                    if u16_at(d, 12).unwrap_or(0) & 0x20 != 0 {
                        hidden_rows.insert(u16_at(d, 0).unwrap_or(0));
                    }
                }
                0x007D => {
                    if u16_at(d, 8).unwrap_or(0) & 1 != 0 {
                        hidden_cols.push((u16_at(d, 0).unwrap_or(0), u16_at(d, 2).unwrap_or(0)));
                    }
                }
                0x0014 | 0x0015 => {
                    if let Some((s, _)) = biff.string(d, 0, !biff.v5) {
                        header_footer.push_str(&format!("[{name}] {s}\n"));
                    }
                }
                0x001C if biff.v5 => {
                    // BIFF5 NOTE: the text itself (continued in NOTE
                    // records with row 0xFFFF).
                    let cch = usize::from(u16_at(d, 4).unwrap_or(0));
                    let t = biff.bytes(d.get(6..(6 + cch).min(d.len())).unwrap_or(&[]));
                    if u16_at(d, 0) != Some(0xFFFF) {
                        comments.push_str(&format!("[{name}] comment:\n"));
                    }
                    comments.push_str(&t);
                    comments.push('\n');
                }
                0x01B6 if biff.v5 => {
                    // BIFF5 TXO: 8-bit text in the CONTINUE records.
                    let cch = usize::from(u16_at(d, 10).unwrap_or(0));
                    let mut text = Vec::new();
                    for k in j..recs.len().min(j + 64) {
                        let r = recs.get(k);
                        if r.typ != CONTINUE || text.len() >= cch {
                            break;
                        }
                        text.extend_from_slice(r.data);
                    }
                    text.truncate(cch);
                    if !text.is_empty() {
                        comments.push_str(&biff.bytes(&text));
                        comments.push('\n');
                    }
                }
                IMDATA => imdata_picture(&recs, j - 1, &mut imdata),
                0x001C => {
                    // NOTE: the author; the text is in the TXO.
                    if let Some((author, _)) = xl_string(d, 8, true) {
                        comments.push_str(&format!("[{name}] comment by {author}:\n"));
                    }
                }
                // Sheet drawings (MsoDrawing): their shapes' descriptions.
                0x00EC => {
                    let mut f = Frags::new(&recs, j - 1);
                    let before = drawings.len();
                    while let Some(b) = f.u8() {
                        if drawings.len() >= 64 << 20 {
                            break;
                        }
                        drawings.push(b);
                    }
                    cx.hold(drawings.len() - before)?;
                }
                0x01B6 => {
                    // TXO: text in the first CONTINUE record(s).
                    let cch = usize::from(u16_at(d, 10).unwrap_or(0));
                    if cch > 0 {
                        let mut f = Frags::new(&recs, j - 1);
                        f.skip(d.len());
                        if let Some(flags) = f.u8() {
                            if let Some(s) = f.chars(cch, flags & 1 != 0) {
                                comments.push_str(&s);
                                comments.push('\n');
                            }
                        }
                    }
                }
                0x01B8 => {
                    // HLINK: file monikers / file: URLs are local targets.
                    let file_moniker = d.windows(16).any(|w| {
                        w == b"\x03\x03\x00\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46"
                    });
                    let text = super::utf16le(d.get(32..).unwrap_or(&[]));
                    let target = text
                        .split(|c: char| c.is_control())
                        .find(|s| s.contains(':') || s.starts_with("\\\\"))
                        .unwrap_or("")
                        .to_string();
                    if file_moniker || local_path(&target) {
                        cx.signal(
                            "doc.external_reference",
                            Severity::High,
                            format!("hyperlink to a local / network file ({location})"),
                        );
                    }
                }
                _ => {}
            }
        }
        text_bytes = cells.bytes;
        let mut cells = cells.v;
        cells.sort_by_key(|c| (c.0, c.1));
        let mut out = String::new();
        let mut row: Option<u16> = None;
        for (rw, col, text, xf, n) in cells {
            if row != Some(rw) {
                if row.is_some() {
                    out.push('\n');
                }
                row = Some(rw);
            } else {
                out.push('\t');
            }
            let col_hidden = hidden_cols.iter().any(|&(a, b)| (a..=b).contains(&col));
            if *state == 2 {
                cx.hidden.add("very hidden sheet", n, location.clone());
            } else if let Some(why) = hidden_xf.get(usize::from(xf)).copied().flatten() {
                cx.hidden.add(why, n, location.clone());
            } else if *state == 1 {
                cx.hidden_content.add("hidden sheet", n, location.clone());
            } else if hidden_rows.contains(&rw) || col_hidden {
                cx.hidden_content
                    .add("hidden row / column", n, location.clone());
            }
            out.push_str(&text);
        }
        let title = match state {
            1 => format!("sheet {} {name} (hidden)", sheet_no + 1),
            2 => format!("sheet {} {name} (very hidden)", sheet_no + 1),
            _ => format!("sheet {} {name}", sheet_no + 1),
        };
        sections.push(Section::text(
            title,
            out,
            TextSource::Embedded {
                page: Some(sheet_no as u32 + 1),
                part: format!("Workbook {name}"),
            },
        ));
    }
    let src = |part: &str| TextSource::Embedded {
        page: None,
        part: part.to_string(),
    };
    sections.push(Section::text(
        "headers and footers",
        header_footer,
        src("Workbook"),
    ));
    sections.push(Section::text(
        "comments and text boxes",
        comments,
        src("Workbook"),
    ));
    let mut n = Section::text("defined names", names, src("Workbook"));
    n.forward = false;
    sections.push(n);
    let mut f = Section::text("formula strings", formula_text, src("Workbook"));
    f.forward = false;
    sections.push(f);
    let list = shape_descriptions(&drawings, "Workbook drawings", cx)?;
    drop(drawings);
    sections.push(descriptions_section(&list, "Workbook"));
    let has_text = sections.iter().filter(|s| s.forward).any(|s| !s.is_empty());
    let mut pictures = blips(&drawing_group, 64, cx)?;
    pictures.extend(imdata.into_iter().map(std::borrow::Cow::Owned));
    ocr_pictures(&pictures, !has_text, cx, &mut sections)?;
    if sections.is_empty() && sheets.is_empty() {
        return Err(bad("no sheets"));
    }
    Ok(Doc {
        label: if biff.v5 {
            "XLS (Excel 5.0 / 95)".into()
        } else {
            "XLS".into()
        },
        mime: MIME,
        units: Some((sheets.len(), "sheets")),
        sections,
    })
}

/// The picture of an `IMDATA` record (and its `CONTINUE` records):
/// `cf` 0x0009 is a DIB (`BITMAPCOREINFO`), 0x0002 a Windows metafile;
/// other formats (native, unknown) are ignored.
fn imdata_picture(recs: &Recs<'_>, at: usize, out: &mut Vec<Vec<u8>>) {
    if out.len() >= 64 {
        return;
    }
    let d = recs.get(at).data;
    let cf = u16_at(d, 0).unwrap_or(0);
    let lcb = u32_at(d, 4).unwrap_or(0) as usize;
    if !matches!(cf, 0x0002 | 0x0009) || lcb == 0 {
        return;
    }
    let mut data = d.get(8..).unwrap_or(&[]).to_vec();
    for k in at + 1..recs.len() {
        let r = recs.get(k);
        if r.typ != CONTINUE || data.len() >= lcb || data.len() >= 64 << 20 {
            break;
        }
        data.extend_from_slice(r.data);
    }
    data.truncate(lcb);
    out.push(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continued_shared_strings() {
        // SST with two strings; the second is split by a CONTINUE that
        // switches from 8-bit to 16-bit characters.
        let mut sst = Vec::new();
        sst.extend_from_slice(&2u32.to_le_bytes());
        sst.extend_from_slice(&2u32.to_le_bytes());
        sst.extend_from_slice(&[3, 0, 0, b'a', b'b', b'c']);
        sst.extend_from_slice(&[4, 0, 0, b'x', b'y']);
        let mut cont = vec![1u8];
        for u in "한글".encode_utf16() {
            cont.extend_from_slice(&u.to_le_bytes());
        }
        let mut b = Vec::new();
        for (typ, data) in [(0x00FCu16, &sst), (CONTINUE, &cont)] {
            b.extend_from_slice(&typ.to_le_bytes());
            b.extend_from_slice(&(data.len() as u16).to_le_bytes());
            b.extend_from_slice(data);
        }
        let recs = records(&b);
        let mut f = Frags::new(&recs, 0);
        f.skip(8);
        assert_eq!(f.rich_string().as_deref(), Some("abc"));
        assert_eq!(f.rich_string().as_deref(), Some("xy한글"));
        assert_eq!(f.rich_string(), None);
    }

    #[test]
    fn rk_values() {
        assert_eq!(rk(0x0000_0006), 1.0); // integer 1
        assert_eq!(rk(0x0000_0007), 0.01); // integer 1 / 100
        assert_eq!(number(1234.0), "1234");
        assert_eq!(number(0.5), "0.5");
    }
}
