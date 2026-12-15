//! Windows metafiles (WMF, EMF, EMF+) embedded in documents, read
//! structurally: pure Rust has no metafile rasteriser, and rasterising
//! would only feed OCR what the records already say in plain text.
//!
//! * **Text records** become document text, located at the picture:
//!   EMF `EMR_EXTTEXTOUTW` / `EMR_EXTTEXTOUTA`, `EMR_POLYTEXTOUTW` /
//!   `EMR_POLYTEXTOUTA`, `EMR_SMALLTEXTOUT`; EMF+ `DrawString` and
//!   `DrawDriverString` (Unicode glyphs) inside `EMR_COMMENT`; WMF
//!   `META_TEXTOUT` and `META_EXTTEXTOUT`. 8-bit strings are decoded with
//!   the code page of the selected font's character set (`lfCharSet`),
//!   else the document's code page. Glyph-index text (`ETO_GLYPH_INDEX`,
//!   EMF+ driver strings without CMAP lookup) has no characters and is
//!   counted as unmapped.
//! * **Bitmaps** become images for OCR: EMF `EMR_BITBLT`,
//!   `EMR_STRETCHBLT`, `EMR_MASKBLT`, `EMR_ALPHABLEND`,
//!   `EMR_TRANSPARENTBLT`, `EMR_STRETCHDIBITS`, `EMR_SETDIBITSTODEVICE`;
//!   EMF+ image objects (compressed PNG / JPEG / ... or 24 / 32-bit
//!   pixels); WMF `META_DIBBITBLT`, `META_DIBSTRETCHBLT`,
//!   `META_STRETCHDIB`, `META_SETDIBTODEV`. DIBs are wrapped into BMP
//!   files ([`crate::image::dib`]).
//! * **Nested metafiles** (an EMF inside a WMF `META_ESCAPE` comment, an
//!   EMF+ metafile image object) are read too, at most
//!   [`MAX_NESTING`] deep.
//! * **Hidden text** (same classes as the other formats): text in white
//!   (or its opaque background colour) with nothing dark drawn before it
//!   is `doc.hidden_text`; white text over a drawn shape or bitmap
//!   (background unknown) `doc.hidden_content`; text smaller than
//!   1/[`TINY_RATIO`] of the picture height, text entirely outside the
//!   picture frame and fully transparent EMF+ text are `doc.hidden_text`.
//!   Geometry follows the mapping mode, window / viewport and world
//!   transform of the records.
//! * A metafile that only draws shapes (text converted to outlines) has
//!   nothing to read: the caller reports it as a picture that was not
//!   inspected.
//!
//! Limits: [`MAX_RECORDS`] records per metafile (all nesting levels),
//! [`MAX_RECORD_BYTES`] per record, [`MAX_NESTING`], at most
//! [`MAX_BITMAPS`] bitmaps per metafile and [`MAX_TEXT`] bytes of text,
//! charged to the document's text budget (a string is decoded only as far
//! as that budget reaches, however many text records point at it); the
//! deadline is checked inside every record loop, and per string of a
//! multi-string text record. Handle-table slots are found without a scan. Malformed records end
//! the walk (what was read so far is kept and the cut is reported).

use encoding_rs::Encoding;

use super::Ctx;
use crate::image::dib;
use crate::MediaError;

/// Most records read per top-level metafile (all nesting levels).
pub(crate) const MAX_RECORDS: usize = 1_000_000;
/// Largest single record.
pub(crate) const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;
/// Deepest nesting of metafiles inside metafiles.
pub(crate) const MAX_NESTING: u32 = 3;
/// Most bitmaps collected per metafile.
pub(crate) const MAX_BITMAPS: usize = 32;
/// Most bytes of text collected per metafile.
pub(crate) const MAX_TEXT: usize = 4 * 1024 * 1024;
/// Text lower than 1/`TINY_RATIO` of the picture height is hidden text.
pub(crate) const TINY_RATIO: f64 = 150.0;

/// What a metafile holds.
#[derive(Debug, Default)]
pub(crate) struct Extract {
    /// Text of the text records, one line per record.
    pub text: String,
    /// Images (BMP / PNG / JPEG / ... bytes) for OCR.
    pub bitmaps: Vec<Vec<u8>>,
    /// Bitmaps or parts that could not be read (for
    /// `doc.image_not_inspected`).
    pub problems: Vec<String>,
    /// Shape / path / line drawing records seen.
    pub drawing: bool,
    /// Glyphs without characters (glyph-index text).
    pub glyph_indices: usize,
    records: usize,
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn i16_at(b: &[u8], at: usize) -> Option<f64> {
    le16(b, at).map(|v| f64::from(v as i16))
}

fn i32_at(b: &[u8], at: usize) -> Option<f64> {
    le32(b, at).map(|v| f64::from(v as i32))
}

fn f32_at(b: &[u8], at: usize) -> Option<f64> {
    le32(b, at)
        .map(|v| f64::from(f32::from_bits(v)))
        .filter(|v| v.is_finite())
}

fn utf16(b: &[u8]) -> String {
    super::ole::utf16le(b)
}

/// `true` when `b` is an EMF (header record type 1 with the `" EMF"`
/// signature).
pub(crate) fn is_emf(b: &[u8]) -> bool {
    le32(b, 0) == Some(1) && le32(b, 40) == Some(0x464D_4520)
}

const PLACEABLE_KEY: u32 = 0x9AC6_CDD7;

/// `true` when `b` is a WMF (placeable header, or a `META_HEADER`).
pub(crate) fn is_wmf(b: &[u8]) -> bool {
    if le32(b, 0) == Some(PLACEABLE_KEY) {
        return true;
    }
    matches!(le16(b, 0), Some(1 | 2))
        && le16(b, 2) == Some(9)
        && matches!(le16(b, 4), Some(0x0100 | 0x0300))
}

/// Code page of a GDI character set (`lfCharSet`); `None` = the
/// document's code page.
fn charset_encoding(cs: u8) -> Option<&'static Encoding> {
    let cp = match cs {
        77 => 10000,
        128 => 932,
        129 => 949,
        134 => 936,
        136 => 950,
        161 => 1253,
        162 => 1254,
        163 => 1258,
        177 => 1255,
        178 => 1256,
        186 => 1257,
        204 => 1251,
        222 => 874,
        238 => 1250,
        _ => return None,
    };
    super::encoding::for_codepage(cp)
}

/// An axis-aligned rectangle (left, top, right, bottom), normalised.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Rect {
    l: f64,
    t: f64,
    r: f64,
    b: f64,
}

impl Rect {
    fn new(a: f64, b: f64, c: f64, d: f64) -> Option<Self> {
        let r = Self {
            l: a.min(c),
            t: b.min(d),
            r: a.max(c),
            b: b.max(d),
        };
        (r.l.is_finite() && r.t.is_finite() && r.r.is_finite() && r.b.is_finite())
            .then_some(r)
            .filter(|r| r.r - r.l > 0.0 && r.b - r.t > 0.0)
    }

    fn height(&self) -> f64 {
        self.b - self.t
    }

    fn intersects(&self, o: &Rect) -> bool {
        self.l <= o.r && o.l <= self.r && self.t <= o.b && o.t <= self.b
    }
}

/// How one text run looks, for the hidden-text checks.
#[derive(Debug, Clone, Copy)]
struct Look {
    /// COLORREF (0x00BBGGRR) of the text.
    color: u32,
    /// Opaque background colour behind the glyphs, if any.
    opaque_bk: Option<u32>,
    /// Fully transparent (EMF+ alpha 0).
    transparent: bool,
    /// Glyph height and reference point in frame units.
    height: Option<f64>,
    pos: Option<(f64, f64)>,
}

fn rgb(c: u32) -> (u8, u8, u8) {
    (c as u8, (c >> 8) as u8, (c >> 16) as u8)
}

fn light(c: u32, threshold: f32) -> bool {
    super::ooxml::luminance(rgb(c)) > threshold
}

fn close(a: u32, b: u32) -> bool {
    let (a, b) = (rgb(a), rgb(b));
    a.0.abs_diff(b.0) <= 16 && a.1.abs_diff(b.1) <= 16 && a.2.abs_diff(b.2) <= 16
}

/// Graphics state of the records read so far (EMF and WMF share it).
#[derive(Debug, Clone)]
struct Dc {
    map_mode: u32,
    win_org: (f64, f64),
    win_ext: (f64, f64),
    vp_org: (f64, f64),
    vp_ext: (f64, f64),
    /// World transform eM11, eM12, eM21, eM22, eDx, eDy (EMF).
    xf: [f64; 6],
    text_color: u32,
    bk_color: u32,
    /// OPAQUE background mode (the GDI default).
    bk_opaque: bool,
    font_height: f64,
    font_charset: u8,
    brush: Brush,
}

impl Default for Dc {
    fn default() -> Self {
        Self {
            map_mode: 1,
            win_org: (0.0, 0.0),
            win_ext: (1.0, 1.0),
            vp_org: (0.0, 0.0),
            vp_ext: (1.0, 1.0),
            xf: [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
            text_color: 0,
            bk_color: 0x00FF_FFFF,
            bk_opaque: true,
            font_height: 0.0,
            font_charset: 1,
            brush: Brush::Solid(0x00FF_FFFF),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Brush {
    Solid(u32),
    Null,
    /// Hatched / pattern / DIB brushes: colour unknown.
    Other,
}

/// A GDI object of the handle table.
#[derive(Debug, Clone, Copy)]
enum Obj {
    Font { height: f64, charset: u8 },
    Brush(Brush),
    Other,
}

/// One metafile reader (shared across nesting levels).
struct Reader<'c, 'a> {
    cx: &'c mut Ctx<'a>,
    loc: String,
    out: Extract,
    default_enc: &'static Encoding,
}

const HIDDEN_WHITE: &str = "white text in a metafile picture";
const HIDDEN_SAME: &str = "text in its background colour in a metafile picture";
const HIDDEN_TINY: &str = "tiny text in a metafile picture";
const HIDDEN_OUTSIDE: &str = "text outside the metafile picture frame";
const HIDDEN_TRANSPARENT: &str = "transparent text in a metafile picture (EMF+)";
const CONTENT_WHITE: &str =
    "white text over a drawn shape or bitmap in a metafile picture (background unknown)";

impl Reader<'_, '_> {
    fn tick(&mut self) -> Result<bool, MediaError> {
        self.cx.tick("document:metafile")?;
        self.out.records += 1;
        if self.out.records > MAX_RECORDS {
            self.problem(format!(
                "more than {MAX_RECORDS} records; the rest was not read"
            ));
            return Ok(false);
        }
        Ok(true)
    }

    fn problem(&mut self, p: String) {
        if self.out.problems.len() < 8 && !self.out.problems.contains(&p) {
            self.out.problems.push(p);
        }
    }

    /// Whether no more text can be kept ([`MAX_TEXT`] per metafile, the
    /// document's text budget): further text records are not decoded
    /// (reported once).
    fn text_full(&mut self) -> bool {
        let full = self.room() == 0;
        if full {
            self.problem("text beyond the text budget not read".into());
        }
        full
    }

    /// Bytes of text that can still be kept.
    fn room(&self) -> usize {
        MAX_TEXT
            .saturating_sub(self.out.text.len())
            .min(self.cx.text_room())
    }

    /// The part of a string's bytes worth decoding: at most two bytes
    /// per byte of text that can still be kept (a decoded character
    /// takes at least one byte), so that a long string is never decoded
    /// beyond the budget, however often it is referenced.
    fn decodable<'b>(&self, raw: &'b [u8]) -> &'b [u8] {
        &raw[..raw.len().min(self.room().saturating_mul(2))]
    }

    /// Records a text run and classifies how it is drawn.
    fn text(&mut self, s: &str, look: Look, frame: Option<Rect>, painted: bool) {
        let s: String = s.chars().filter(|c| *c != '\0').collect();
        let n = s.chars().filter(|c| !c.is_whitespace()).count();
        if n == 0 {
            return;
        }
        let kept = s.trim_end();
        let room = self.room();
        let cut = if kept.len() < room {
            kept.len()
        } else {
            self.problem("text beyond the text budget not read".into());
            super::floor_char_boundary(kept, room.saturating_sub(1))
        };
        if cut > 0 {
            // Charged to the document's text budget like other parts.
            self.cx.use_text(cut + 1);
            self.out.text.push_str(&kept[..cut]);
            self.out.text.push('\n');
        }
        let loc = self.loc.clone();
        if look.transparent {
            self.cx.hidden.add(HIDDEN_TRANSPARENT, n, loc);
            return;
        }
        if let Some(bk) = look.opaque_bk {
            if close(look.color, bk) {
                self.cx.hidden.add(HIDDEN_SAME, n, loc);
                return;
            }
        }
        let on_white = look.opaque_bk.is_none_or(|bk| light(bk, 0.85));
        if light(look.color, 0.92) && on_white {
            if painted && look.opaque_bk.is_none() {
                self.cx.hidden_content.add(CONTENT_WHITE, n, loc);
            } else {
                self.cx.hidden.add(HIDDEN_WHITE, n, loc);
            }
            return;
        }
        let Some(frame) = frame else { return };
        if let Some(h) = look.height.filter(|h| *h > 0.0) {
            if h < frame.height() / TINY_RATIO {
                self.cx.hidden.add(HIDDEN_TINY, n, loc);
                return;
            }
        }
        if let Some((x, y)) = look.pos {
            // A generous box around the reference point, whatever the text
            // alignment: n glyphs of up to one em each.
            let h = look.height.unwrap_or(0.0).abs().max(frame.height() / 50.0);
            let w = h * n as f64;
            let (mx, my) = ((frame.r - frame.l) / 10.0, frame.height() / 10.0);
            let near = Rect {
                l: frame.l - mx,
                t: frame.t - my,
                r: frame.r + mx,
                b: frame.b + my,
            };
            if let Some(r) = Rect::new(x - w, y - 2.0 * h, x + w, y + 2.0 * h) {
                if !r.intersects(&near) {
                    self.cx.hidden.add(HIDDEN_OUTSIDE, n, loc);
                }
            }
        }
    }

    fn bitmap(&mut self, r: Result<std::borrow::Cow<'_, [u8]>, dib::DibError>) {
        match r {
            Ok(b) => {
                if crate::sniff::image_type(&b).is_none() {
                    self.problem("embedded bitmap in an unsupported format".into());
                } else if self.out.bitmaps.len() >= MAX_BITMAPS {
                    self.problem(format!("more than {MAX_BITMAPS} bitmaps"));
                } else if !self.out.bitmaps.iter().any(|x| x[..] == b[..]) {
                    self.out.bitmaps.push(b.into_owned());
                }
            }
            Err(e) => self.problem(e.reason().into()),
        }
    }

    fn decode8(&mut self, raw: &[u8], charset: u8) -> String {
        let enc = charset_encoding(charset).unwrap_or(self.default_enc);
        let (s, errors) = enc.decode_without_bom_handling(raw);
        if errors {
            self.cx.unmapped += s.chars().filter(|&c| c == '\u{FFFD}').count();
        }
        s.into_owned()
    }
}

// ---------------------------------------------------------------- EMF

/// EMF device geometry: pixels per logical unit of the fixed mapping
/// modes come from the reference device (`szlDevice` / `szlMillimeters`).
#[derive(Debug, Clone, Copy)]
struct EmfDevice {
    px_per_mm: (f64, f64),
    frame: Option<Rect>,
}

impl Dc {
    /// Logical (world) point to device units.
    fn to_device(&self, dev: &EmfDevice, x: f64, y: f64) -> Option<(f64, f64)> {
        let [m11, m12, m21, m22, dx, dy] = self.xf;
        let (px, py) = (x * m11 + y * m21 + dx, x * m12 + y * m22 + dy);
        let (sx, sy) = self.scale(dev)?;
        let d = (
            (px - self.win_org.0) * sx + self.vp_org.0,
            (py - self.win_org.1) * sy + self.vp_org.1,
        );
        (d.0.is_finite() && d.1.is_finite()).then_some(d)
    }

    /// Page-to-device scale of the mapping mode.
    fn scale(&self, dev: &EmfDevice) -> Option<(f64, f64)> {
        let mm = |per: f64| Some((dev.px_per_mm.0 * per, -dev.px_per_mm.1 * per));
        let s = match self.map_mode {
            2 => mm(0.1)?,
            3 => mm(0.01)?,
            4 => mm(0.254)?,
            5 => mm(0.0254)?,
            6 => mm(25.4 / 1440.0)?,
            7 | 8 => {
                if self.win_ext.0 == 0.0 || self.win_ext.1 == 0.0 {
                    return None;
                }
                let (sx, sy) = (
                    self.vp_ext.0 / self.win_ext.0,
                    self.vp_ext.1 / self.win_ext.1,
                );
                if self.map_mode == 7 {
                    // Isotropic: the smaller scale on both axes.
                    let m = sx.abs().min(sy.abs());
                    (m.copysign(sx), m.copysign(sy))
                } else {
                    (sx, sy)
                }
            }
            _ => (1.0, 1.0),
        };
        (s.0.is_finite() && s.1.is_finite()).then_some(s)
    }

    /// Height of the selected font in device units.
    fn font_device_height(&self, dev: &EmfDevice) -> Option<f64> {
        if self.font_height == 0.0 {
            return None;
        }
        let [m11, m12, m21, m22, _, _] = self.xf;
        let det = (m11 * m22 - m12 * m21).abs().sqrt();
        let (_, sy) = self.scale(dev)?;
        let h = self.font_height.abs() * det * sy.abs();
        h.is_finite().then_some(h)
    }
}

/// State of an EMF walk.
struct Emf {
    dc: Dc,
    saved: Vec<Dc>,
    objects: std::collections::BTreeMap<u32, Obj>,
    dev: EmfDevice,
    /// Something non-light was filled / drawn as a bitmap before.
    painted: bool,
    /// EMF+ objects being assembled from continued records:
    /// (object id, type, total size, data).
    plus_partial: Option<(u8, u8, usize, Vec<u8>)>,
    plus_brushes: std::collections::BTreeMap<u8, u32>,
}

fn stock(ih: u32) -> Option<Obj> {
    if ih & 0x8000_0000 == 0 {
        return None;
    }
    Some(match ih & 0x7FFF_FFFF {
        0 => Obj::Brush(Brush::Solid(0x00FF_FFFF)),
        1 => Obj::Brush(Brush::Solid(0x00C0_C0C0)),
        2 => Obj::Brush(Brush::Solid(0x0080_8080)),
        3 => Obj::Brush(Brush::Solid(0x0040_4040)),
        4 => Obj::Brush(Brush::Solid(0)),
        5 => Obj::Brush(Brush::Null),
        0x12 => Obj::Brush(Brush::Other),
        0x0A..=0x0E | 0x10 | 0x11 => Obj::Font {
            height: 0.0,
            charset: 1,
        },
        _ => Obj::Other,
    })
}

impl Reader<'_, '_> {
    fn emf(&mut self, b: &[u8], depth: u32) -> Result<(), MediaError> {
        if !is_emf(b) {
            self.problem("malformed EMF header".into());
            return Ok(());
        }
        let hdr_size = le32(b, 4).unwrap_or(0) as usize;
        let bounds = (|| {
            Rect::new(
                i32_at(b, 8)?,
                i32_at(b, 12)?,
                i32_at(b, 16)?,
                i32_at(b, 20)?,
            )
        })();
        let frame01 = (|| {
            Rect::new(
                i32_at(b, 24)?,
                i32_at(b, 28)?,
                i32_at(b, 32)?,
                i32_at(b, 36)?,
            )
        })();
        let dev_px = (i32_at(b, 72).unwrap_or(0.0), i32_at(b, 76).unwrap_or(0.0));
        let dev_mm = (i32_at(b, 80).unwrap_or(0.0), i32_at(b, 84).unwrap_or(0.0));
        let px_per_mm = if dev_px.0 > 0.0 && dev_px.1 > 0.0 && dev_mm.0 > 0.0 && dev_mm.1 > 0.0 {
            (dev_px.0 / dev_mm.0, dev_px.1 / dev_mm.1)
        } else {
            (96.0 / 25.4, 96.0 / 25.4)
        };
        // The frame (0.01 mm) is what a document shows; device bounds are
        // the fallback.
        let frame = frame01
            .and_then(|f| {
                Rect::new(
                    f.l * px_per_mm.0 / 100.0,
                    f.t * px_per_mm.1 / 100.0,
                    f.r * px_per_mm.0 / 100.0,
                    f.b * px_per_mm.1 / 100.0,
                )
            })
            .or(bounds);
        let mut st = Emf {
            dc: Dc::default(),
            saved: Vec::new(),
            objects: std::collections::BTreeMap::new(),
            dev: EmfDevice { px_per_mm, frame },
            painted: false,
            plus_partial: None,
            plus_brushes: std::collections::BTreeMap::new(),
        };
        let mut p = hdr_size.max(88);
        if hdr_size < 88 || hdr_size > b.len() {
            self.problem("malformed EMF header".into());
            return Ok(());
        }
        while p.saturating_add(8) <= b.len() {
            if !self.tick()? {
                break;
            }
            let typ = le32(b, p).unwrap_or(0);
            let size = le32(b, p + 4).unwrap_or(0) as usize;
            if size < 8 || !size.is_multiple_of(4) || size > MAX_RECORD_BYTES || size > b.len() - p
            {
                self.problem("malformed EMF record; the rest was not read".into());
                break;
            }
            let rec = &b[p..p + size];
            if typ == 14 {
                break;
            }
            self.emf_record(&mut st, typ, rec, depth)?;
            p += size;
        }
        Ok(())
    }

    fn emf_record(
        &mut self,
        st: &mut Emf,
        typ: u32,
        rec: &[u8],
        depth: u32,
    ) -> Result<(), MediaError> {
        let pt =
            |at: usize| -> Option<(f64, f64)> { Some((i32_at(rec, at)?, i32_at(rec, at + 4)?)) };
        match typ {
            // Lines, curves, paths.
            2 | 4..=7 | 41 | 45 | 54..=56 | 59..=61 | 64 | 85 | 87..=90 | 92 => {
                self.out.drawing = true;
            }
            // Filled shapes and paths.
            3 | 8 | 42..=44 | 46 | 47 | 53 | 62 | 63 | 71 | 74 | 86 | 91 | 118 => {
                self.out.drawing = true;
                let dark = match st.dc.brush {
                    Brush::Solid(c) => !light(c, 0.85),
                    Brush::Null => false,
                    Brush::Other => true,
                };
                st.painted |= dark || typ == 118;
            }
            9 => {
                if let Some(e) = pt(8) {
                    st.dc.win_ext = e;
                }
            }
            10 => {
                if let Some(o) = pt(8) {
                    st.dc.win_org = o;
                }
            }
            11 => {
                if let Some(e) = pt(8) {
                    st.dc.vp_ext = e;
                }
            }
            12 => {
                if let Some(o) = pt(8) {
                    st.dc.vp_org = o;
                }
            }
            17 => st.dc.map_mode = le32(rec, 8).unwrap_or(1),
            18 => st.dc.bk_opaque = le32(rec, 8) == Some(2),
            24 => st.dc.text_color = le32(rec, 8).unwrap_or(0) & 0x00FF_FFFF,
            25 => st.dc.bk_color = le32(rec, 8).unwrap_or(0) & 0x00FF_FFFF,
            31 | 32 => {
                // EMR_SCALEVIEWPORTEXTEX / EMR_SCALEWINDOWEXTEX.
                if let (Some(xn), Some(xd), Some(yn), Some(yd)) = (
                    i32_at(rec, 8),
                    i32_at(rec, 12),
                    i32_at(rec, 16),
                    i32_at(rec, 20),
                ) {
                    if xd != 0.0 && yd != 0.0 {
                        let e = if typ == 31 {
                            &mut st.dc.vp_ext
                        } else {
                            &mut st.dc.win_ext
                        };
                        *e = (e.0 * xn / xd, e.1 * yn / yd);
                    }
                }
            }
            33 => {
                if st.saved.len() < 64 {
                    st.saved.push(st.dc.clone());
                }
            }
            34 => {
                // iRelative: -1 = the most recently saved state.
                let rel = i32_at(rec, 8).unwrap_or(-1.0);
                let n = if rel < 0.0 {
                    (-rel).min(64.0) as usize
                } else {
                    1
                };
                for _ in 0..n.min(st.saved.len()).max(1) {
                    if let Some(dc) = st.saved.pop() {
                        st.dc = dc;
                    }
                }
            }
            35 | 36 => {
                let mut x = [0.0f64; 6];
                for (k, v) in x.iter_mut().enumerate() {
                    *v = f32_at(rec, 8 + k * 4).unwrap_or(if k == 0 || k == 3 { 1.0 } else { 0.0 });
                }
                let mode = if typ == 35 {
                    4
                } else {
                    le32(rec, 32).unwrap_or(4)
                };
                let a = st.dc.xf;
                st.dc.xf = match mode {
                    1 => [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
                    // x * current (left multiply) / current * x.
                    2 => mul(x, a),
                    3 => mul(a, x),
                    _ => x,
                };
            }
            37 => {
                let ih = le32(rec, 8).unwrap_or(0);
                match stock(ih).or_else(|| st.objects.get(&ih).copied()) {
                    Some(Obj::Font { height, charset }) => {
                        st.dc.font_height = height;
                        st.dc.font_charset = charset;
                    }
                    Some(Obj::Brush(b)) => st.dc.brush = b,
                    _ => {}
                }
            }
            40 => {
                st.objects.remove(&le32(rec, 8).unwrap_or(u32::MAX));
            }
            39 => {
                let style = le32(rec, 12).unwrap_or(0);
                let color = le32(rec, 16).unwrap_or(0) & 0x00FF_FFFF;
                let brush = match style {
                    0 => Brush::Solid(color),
                    1 => Brush::Null,
                    _ => Brush::Other,
                };
                self.emf_object(st, le32(rec, 8), Obj::Brush(brush));
            }
            93 | 94 => self.emf_object(st, le32(rec, 8), Obj::Brush(Brush::Other)),
            38 | 49 | 95 | 99 | 122 => self.emf_object(st, le32(rec, 8), Obj::Other),
            82 => {
                let height = i32_at(rec, 12).unwrap_or(0.0);
                let charset = rec.get(35).copied().unwrap_or(1);
                self.emf_object(st, le32(rec, 8), Obj::Font { height, charset });
            }
            83 | 84 => {
                let look = self.emf_look(st, rec, 36);
                let wide = typ == 84;
                self.emr_text(st, rec, 36, wide, look);
            }
            96 | 97 => {
                // EMR_POLYTEXTOUTA / W: cStrings EMRTEXT structures.
                let n = le32(rec, 36).unwrap_or(0) as usize;
                for k in 0..n.min(4096) {
                    let at = 40 + k * 40;
                    // Every string may point at the same characters: each
                    // counts as a record (deadline, record limit).
                    if at + 40 > rec.len() || !self.tick()? {
                        break;
                    }
                    let look = self.emf_look(st, rec, at);
                    self.emr_text(st, rec, at, typ == 97, look);
                }
            }
            108 => {
                // EMR_SMALLTEXTOUT.
                let n = le32(rec, 16).unwrap_or(0) as usize;
                let opts = le32(rec, 20).unwrap_or(0);
                let at: usize = if opts & 0x100 != 0 { 36 } else { 52 };
                let small = opts & 0x200 != 0;
                let bytes = if small { n } else { n.saturating_mul(2) };
                if let Some(raw) = rec
                    .get(at..at.saturating_add(bytes))
                    .filter(|_| !self.text_full())
                {
                    let raw = self.decodable(raw);
                    let s = if small {
                        self.decode8(raw, st.dc.font_charset)
                    } else {
                        utf16(raw)
                    };
                    let mut look = self.emf_look_at(st, pt(8));
                    if opts & 0x2 == 0 {
                        look.opaque_bk = st.dc.bk_opaque.then_some(st.dc.bk_color);
                    }
                    if opts & 0x10 != 0 {
                        self.out.glyph_indices += n;
                    } else {
                        self.text(&s, look, st.dev.frame, st.painted);
                    }
                }
            }
            76..=78 | 114 | 116 => {
                // EMR_BITBLT, STRETCHBLT, MASKBLT, ALPHABLEND, TRANSPARENTBLT.
                self.emf_dib(st, rec, 84, le32(rec, 80));
            }
            80 | 81 => {
                // EMR_SETDIBITSTODEVICE, EMR_STRETCHDIBITS.
                self.emf_dib(st, rec, 48, le32(rec, 64));
            }
            70 => self.emf_comment(st, rec, depth)?,
            _ => {}
        }
        Ok(())
    }

    fn emf_object(&mut self, st: &mut Emf, ih: Option<u32>, o: Obj) {
        if let Some(ih) = ih {
            if st.objects.len() < 65_536 || st.objects.contains_key(&ih) {
                st.objects.insert(ih, o);
            }
        }
    }

    fn emf_look_at(&self, st: &Emf, reference: Option<(f64, f64)>) -> Look {
        Look {
            color: st.dc.text_color,
            opaque_bk: None,
            transparent: false,
            height: st.dc.font_device_height(&st.dev),
            pos: reference.and_then(|(x, y)| st.dc.to_device(&st.dev, x, y)),
        }
    }

    /// Look of an `EMRTEXT` at `at`.
    fn emf_look(&self, st: &Emf, rec: &[u8], at: usize) -> Look {
        let reference = (|| Some((i32_at(rec, at)?, i32_at(rec, at + 4)?)))();
        let mut look = self.emf_look_at(st, reference);
        // ETO_OPAQUE paints the background rectangle; otherwise the
        // background mode decides.
        let opts = le32(rec, at + 16).unwrap_or(0);
        if opts & 0x2 != 0 || st.dc.bk_opaque {
            look.opaque_bk = Some(st.dc.bk_color);
        }
        look
    }

    /// The string of an `EMRTEXT` at `at` (offsets from the record start).
    fn emr_text(&mut self, st: &Emf, rec: &[u8], at: usize, wide: bool, look: Look) {
        let n = le32(rec, at + 8).unwrap_or(0) as usize;
        let off = le32(rec, at + 12).unwrap_or(0) as usize;
        let opts = le32(rec, at + 16).unwrap_or(0);
        let bytes = if wide { n.saturating_mul(2) } else { n };
        let Some(raw) = rec.get(off..off.saturating_add(bytes)) else {
            self.problem("text record with its string outside the record".into());
            return;
        };
        if opts & 0x10 != 0 {
            // ETO_GLYPH_INDEX: glyph ids, no characters.
            self.out.glyph_indices += n;
            return;
        }
        if self.text_full() {
            return;
        }
        let raw = self.decodable(raw);
        let s = if wide {
            utf16(raw)
        } else {
            self.decode8(raw, st.dc.font_charset)
        };
        self.text(&s, look, st.dev.frame, st.painted);
    }

    /// A DIB of a bitmap record: `offBmi, cbBmi, offBits, cbBits` at `at`.
    fn emf_dib(&mut self, st: &mut Emf, rec: &[u8], at: usize, usage: Option<u32>) {
        let (Some(ob), Some(cb), Some(obits), Some(cbits)) = (
            le32(rec, at),
            le32(rec, at + 4),
            le32(rec, at + 8),
            le32(rec, at + 12),
        ) else {
            return;
        };
        if cb == 0 || cbits == 0 {
            // A pattern blit without a source bitmap: a fill.
            self.out.drawing = true;
            st.painted |= !matches!(st.dc.brush, Brush::Solid(c) if light(c, 0.85));
            return;
        }
        let get = |o: u32, c: u32| rec.get(o as usize..(o as usize).checked_add(c as usize)?);
        let (Some(info), Some(bits)) = (get(ob, cb), get(obits, cbits)) else {
            self.problem("bitmap record with data outside the record".into());
            return;
        };
        st.painted = true;
        self.bitmap(dib::split_to_bmp(info, bits, usage == Some(1)));
    }

    fn emf_comment(&mut self, st: &mut Emf, rec: &[u8], depth: u32) -> Result<(), MediaError> {
        let size = le32(rec, 8).unwrap_or(0) as usize;
        let Some(data) = rec.get(12..12usize.saturating_add(size)) else {
            return Ok(());
        };
        if le32(data, 0) != Some(0x2B46_4D45) {
            return Ok(());
        }
        // EMF+ records.
        let mut p = 4usize;
        while p.saturating_add(12) <= data.len() {
            if !self.tick()? {
                break;
            }
            let typ = le16(data, p).unwrap_or(0);
            let flags = le16(data, p + 2).unwrap_or(0);
            let size = le32(data, p + 4).unwrap_or(0) as usize;
            let dsize = le32(data, p + 8).unwrap_or(0) as usize;
            if size < 12 || size > data.len() - p || dsize > size - 12 {
                self.problem("malformed EMF+ record".into());
                break;
            }
            let d = &data[p + 12..p + 12 + dsize];
            self.emf_plus(st, typ, flags, d, depth)?;
            p += size;
        }
        Ok(())
    }

    fn emf_plus(
        &mut self,
        st: &mut Emf,
        typ: u16,
        flags: u16,
        d: &[u8],
        depth: u32,
    ) -> Result<(), MediaError> {
        match typ {
            // Fills and outlines.
            0x4009..=0x4019 | 0x4038 => {
                self.out.drawing = true;
                if matches!(
                    typ,
                    0x4009 | 0x400A | 0x400C | 0x400E | 0x4010 | 0x4013 | 0x4014 | 0x4016 | 0x4038
                ) {
                    st.painted = true;
                }
            }
            0x4008 => {
                let id = flags as u8;
                let kind = ((flags >> 8) & 0x7F) as u8;
                if flags & 0x8000 != 0 {
                    // Continued object: TotalObjectSize, then a chunk.
                    let total = le32(d, 0).unwrap_or(0) as usize;
                    let chunk = d.get(4..).unwrap_or(&[]);
                    let budget = self.cx.stream_budget().min(MAX_RECORD_BYTES as u64) as usize;
                    match &mut st.plus_partial {
                        Some((pid, pk, t, buf)) if *pid == id && *pk == kind && *t == total => {
                            if buf.len() + chunk.len() <= budget {
                                buf.extend_from_slice(chunk);
                            }
                        }
                        _ => {
                            st.plus_partial =
                                (total <= budget).then(|| (id, kind, total, chunk.to_vec()));
                        }
                    }
                    let done = st
                        .plus_partial
                        .as_ref()
                        .is_some_and(|(_, _, t, buf)| buf.len() >= *t);
                    if done {
                        if let Some((id, kind, _, buf)) = st.plus_partial.take() {
                            self.cx.charge(buf.len() as u64)?;
                            self.plus_object(st, id, kind, &buf, depth)?;
                        }
                    }
                } else {
                    st.plus_partial = None;
                    self.plus_object(st, id, kind, d, depth)?;
                }
            }
            0x401A | 0x401B => st.painted = true,
            0x401C => {
                // DrawString: brush / colour, format, length, layout rect, text.
                let brush = le32(d, 0).unwrap_or(0);
                let n = le32(d, 8).unwrap_or(0) as usize;
                let Some(raw) = d.get(28..28usize.saturating_add(n.saturating_mul(2))) else {
                    return Ok(());
                };
                if self.text_full() {
                    return Ok(());
                }
                let s = utf16(self.decodable(raw));
                let look = self.plus_look(st, flags, brush);
                self.text(&s, look, None, st.painted);
            }
            0x4036 => {
                // DrawDriverString: brush, options, matrix flag, count, glyphs.
                let brush = le32(d, 0).unwrap_or(0);
                let opts = le32(d, 4).unwrap_or(0);
                let n = le32(d, 12).unwrap_or(0) as usize;
                let Some(raw) = d.get(16..16usize.saturating_add(n.saturating_mul(2))) else {
                    return Ok(());
                };
                if opts & 1 == 0 {
                    self.out.glyph_indices += n;
                    return Ok(());
                }
                if self.text_full() {
                    return Ok(());
                }
                let s = utf16(self.decodable(raw));
                let look = self.plus_look(st, flags, brush);
                self.text(&s, look, None, st.painted);
            }
            _ => {}
        }
        Ok(())
    }

    /// Look of EMF+ text: the colour (S flag) or brush. EMF+ keeps its own
    /// page and world transforms (not followed here), so size and position
    /// are not judged.
    fn plus_look(&self, st: &Emf, flags: u16, brush: u32) -> Look {
        let argb = if flags & 0x8000 != 0 {
            Some(brush)
        } else {
            st.plus_brushes.get(&(brush as u8)).copied()
        };
        let (color, transparent) = match argb {
            // 0xAARRGGBB to COLORREF.
            Some(c) => (
                ((c & 0xFF) << 16) | (c & 0xFF00) | ((c >> 16) & 0xFF),
                c >> 24 == 0,
            ),
            None => (0, false),
        };
        Look {
            color,
            opaque_bk: None,
            transparent,
            height: None,
            pos: None,
        }
    }

    fn plus_object(
        &mut self,
        st: &mut Emf,
        id: u8,
        kind: u8,
        d: &[u8],
        depth: u32,
    ) -> Result<(), MediaError> {
        match kind {
            1 => {
                // Brush: version, type (0 = solid), ARGB.
                if le32(d, 4) == Some(0) {
                    if let Some(c) = le32(d, 8) {
                        st.plus_brushes.insert(id, c);
                    }
                }
            }
            5 => {
                // Image: version, type (1 bitmap, 2 metafile).
                match le32(d, 4) {
                    Some(1) => self.plus_bitmap(d.get(8..).unwrap_or(&[])),
                    Some(2) => {
                        let mtype = le32(d, 8).unwrap_or(0);
                        let size = le32(d, 12).unwrap_or(0) as usize;
                        let Some(m) = d.get(16..16usize.saturating_add(size)) else {
                            return Ok(());
                        };
                        self.nested(m, matches!(mtype, 1 | 2), depth)?;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// An EMF+ bitmap: compressed (an image file) or 24 / 32-bit pixels.
    fn plus_bitmap(&mut self, d: &[u8]) {
        let (Some(w), Some(h), Some(stride), Some(fmt), Some(t)) =
            (le32(d, 0), le32(d, 4), le32(d, 8), le32(d, 12), le32(d, 16))
        else {
            return;
        };
        let px = d.get(20..).unwrap_or(&[]);
        if t == 1 {
            if crate::sniff::image_type(px).is_some() {
                self.bitmap(Ok(std::borrow::Cow::Borrowed(px)));
            } else if dib::looks_like_dib(px) {
                self.bitmap(dib::to_bmp(px, false));
            } else {
                self.problem("EMF+ bitmap in an unsupported format".into());
            }
            return;
        }
        let bits = match fmt {
            0x0002_1808 => 24u16,
            0x0002_2009 | 0x0026_200A | 0x000E_200B => 32,
            _ => {
                self.problem(format!("EMF+ bitmap pixel format {fmt:#x} not decoded"));
                return;
            }
        };
        let row = (u64::from(w) * u64::from(bits) / 8).next_multiple_of(4);
        if w == 0
            || h == 0
            || u64::from(stride) != row
            || w > i32::MAX as u32
            || h > i32::MAX as u32
        {
            self.problem("EMF+ bitmap with an unexpected stride".into());
            return;
        }
        // A top-down BITMAPINFOHEADER for the pixel rows.
        let mut info = Vec::with_capacity(40);
        info.extend_from_slice(&40u32.to_le_bytes());
        info.extend_from_slice(&(w as i32).to_le_bytes());
        info.extend_from_slice(&(-(h as i32)).to_le_bytes());
        info.extend_from_slice(&1u16.to_le_bytes());
        info.extend_from_slice(&bits.to_le_bytes());
        info.extend_from_slice(&[0u8; 24]);
        self.bitmap(dib::split_to_bmp(&info, px, false));
    }

    /// A metafile inside a metafile.
    fn nested(&mut self, m: &[u8], wmf: bool, depth: u32) -> Result<(), MediaError> {
        if depth + 1 > MAX_NESTING {
            self.problem(format!(
                "metafile nested deeper than {MAX_NESTING} levels not read"
            ));
            return Ok(());
        }
        if wmf || is_wmf(m) {
            self.wmf(m, depth + 1)
        } else {
            self.emf(m, depth + 1)
        }
    }
}

/// 2x3 affine product `a` then `b` (row vectors: p * a * b).
fn mul(a: [f64; 6], b: [f64; 6]) -> [f64; 6] {
    [
        a[0] * b[0] + a[1] * b[2],
        a[0] * b[1] + a[1] * b[3],
        a[2] * b[0] + a[3] * b[2],
        a[2] * b[1] + a[3] * b[3],
        a[4] * b[0] + a[5] * b[2] + b[4],
        a[4] * b[1] + a[5] * b[3] + b[5],
    ]
}

// ---------------------------------------------------------------- WMF

/// State of a WMF walk. Geometry is kept in logical units: the frame is
/// the placeable header's bounding box, else the window.
struct Wmf {
    dc: Dc,
    saved: Vec<Dc>,
    objects: Vec<Option<Obj>>,
    /// Free slots of `objects` (a creation takes the lowest, as GDI does).
    free: std::collections::BTreeSet<usize>,
    bbox: Option<Rect>,
    painted: bool,
    /// EMF carried in `META_ESCAPE` comments (Office writes both).
    emf: Vec<u8>,
}

impl Wmf {
    fn frame(&self) -> Option<Rect> {
        self.bbox.or_else(|| {
            let (ox, oy) = self.dc.win_org;
            let (ex, ey) = self.dc.win_ext;
            (ex.abs() > 1.0 && ey.abs() > 1.0)
                .then(|| Rect::new(ox, oy, ox + ex, oy + ey))
                .flatten()
        })
    }

    fn create(&mut self, o: Obj) {
        if let Some(i) = self.free.pop_first() {
            if let Some(slot) = self.objects.get_mut(i) {
                *slot = Some(o);
            }
        } else if self.objects.len() < 65_535 {
            self.objects.push(Some(o));
        }
    }

    fn delete(&mut self, i: usize) {
        if let Some(s) = self.objects.get_mut(i) {
            if s.take().is_some() {
                self.free.insert(i);
            }
        }
    }
}

impl Reader<'_, '_> {
    fn wmf(&mut self, b: &[u8], depth: u32) -> Result<(), MediaError> {
        let (bbox, start) = if le32(b, 0) == Some(PLACEABLE_KEY) {
            let r = (|| Rect::new(i16_at(b, 6)?, i16_at(b, 8)?, i16_at(b, 10)?, i16_at(b, 12)?))();
            (r, 22usize)
        } else {
            (None, 0)
        };
        let h = b.get(start..).unwrap_or(&[]);
        if !(matches!(le16(h, 0), Some(1 | 2)) && le16(h, 2) == Some(9)) {
            self.problem("malformed WMF header".into());
            return Ok(());
        }
        let n_objects = usize::from(le16(h, 10).unwrap_or(0));
        let mut st = Wmf {
            dc: Dc::default(),
            saved: Vec::new(),
            objects: vec![None; n_objects],
            free: (0..n_objects).collect(),
            bbox,
            painted: false,
            emf: Vec::new(),
        };
        let mut p = start + 18;
        while p.saturating_add(6) <= b.len() {
            if !self.tick()? {
                break;
            }
            let words = le32(b, p).unwrap_or(0) as usize;
            let func = le16(b, p + 4).unwrap_or(0);
            let size = words.saturating_mul(2);
            if !(6..=MAX_RECORD_BYTES).contains(&size) || size > b.len() - p {
                self.problem("malformed WMF record; the rest was not read".into());
                break;
            }
            if func == 0 {
                break;
            }
            let rec = &b[p..p + size];
            self.wmf_record(&mut st, func, rec)?;
            p += size;
        }
        if !st.emf.is_empty() {
            let emf = std::mem::take(&mut st.emf);
            self.nested(&emf, false, depth)?;
        }
        Ok(())
    }

    fn wmf_record(&mut self, st: &mut Wmf, func: u16, rec: &[u8]) -> Result<(), MediaError> {
        let pt = |at: usize| -> Option<(f64, f64)> {
            // WMF stores y before x.
            Some((i16_at(rec, at + 2)?, i16_at(rec, at)?))
        };
        match func {
            // Lines, arcs, polylines.
            0x0213 | 0x0325 | 0x0817 | 0x0214 => self.out.drawing = true,
            // Filled shapes, region fills, pattern blits.
            0x041B | 0x0418 | 0x061C | 0x0324 | 0x0538 | 0x081A | 0x0830 | 0x0228 | 0x012B
            | 0x061D => {
                self.out.drawing = true;
                let dark = match st.dc.brush {
                    Brush::Solid(c) => !light(c, 0.85),
                    Brush::Null => false,
                    Brush::Other => true,
                };
                st.painted |= dark;
            }
            0x0103 => st.dc.map_mode = u32::from(le16(rec, 6).unwrap_or(1)),
            0x020B => {
                if let Some(o) = pt(6) {
                    st.dc.win_org = o;
                }
            }
            0x020C => {
                if let Some(e) = pt(6) {
                    st.dc.win_ext = e;
                }
            }
            0x020D => {
                if let Some(o) = pt(6) {
                    st.dc.vp_org = o;
                }
            }
            0x020E => {
                if let Some(e) = pt(6) {
                    st.dc.vp_ext = e;
                }
            }
            0x0209 => st.dc.text_color = le32(rec, 6).unwrap_or(0) & 0x00FF_FFFF,
            0x0201 => st.dc.bk_color = le32(rec, 6).unwrap_or(0) & 0x00FF_FFFF,
            0x0102 => st.dc.bk_opaque = le16(rec, 6) == Some(2),
            0x001E => {
                if st.saved.len() < 64 {
                    st.saved.push(st.dc.clone());
                }
            }
            0x0127 => {
                let rel = i16_at(rec, 6).unwrap_or(-1.0);
                let n = if rel < 0.0 { (-rel) as usize } else { 1 };
                for _ in 0..n.min(st.saved.len()).max(1) {
                    if let Some(dc) = st.saved.pop() {
                        st.dc = dc;
                    }
                }
            }
            0x02FB => {
                let height = i16_at(rec, 6).unwrap_or(0.0);
                let charset = rec.get(19).copied().unwrap_or(1);
                st.create(Obj::Font { height, charset });
            }
            0x02FC => {
                let style = le16(rec, 6).unwrap_or(0);
                let color = le32(rec, 8).unwrap_or(0) & 0x00FF_FFFF;
                st.create(Obj::Brush(match style {
                    0 => Brush::Solid(color),
                    1 => Brush::Null,
                    _ => Brush::Other,
                }));
            }
            0x01F9 | 0x0142 => st.create(Obj::Brush(Brush::Other)),
            0x02FA | 0x00F7 | 0x06FF => st.create(Obj::Other),
            0x012D => {
                let i = usize::from(le16(rec, 6).unwrap_or(u16::MAX));
                match st.objects.get(i).copied().flatten() {
                    Some(Obj::Font { height, charset }) => {
                        st.dc.font_height = height;
                        st.dc.font_charset = charset;
                    }
                    Some(Obj::Brush(b)) => st.dc.brush = b,
                    _ => {}
                }
            }
            0x01F0 => st.delete(usize::from(le16(rec, 6).unwrap_or(u16::MAX))),
            0x0521 => {
                // META_TEXTOUT: length, string (padded), y, x.
                let n = usize::from(le16(rec, 6).unwrap_or(0));
                let Some(raw) = rec.get(8..8 + n) else {
                    self.problem("text record with its string outside the record".into());
                    return Ok(());
                };
                let at = 8 + n.next_multiple_of(2);
                if self.text_full() {
                    return Ok(());
                }
                let s = self.decode8(self.decodable(raw), st.dc.font_charset);
                let look = self.wmf_look(st, pt(at), None);
                self.text(&s, look, st.frame(), st.painted);
            }
            0x0A32 => {
                // META_EXTTEXTOUT: y, x, length, options, [rect], string.
                let n = usize::from(le16(rec, 10).unwrap_or(0));
                let opts = le16(rec, 12).unwrap_or(0);
                let at = if opts & 0x0006 != 0 { 22 } else { 14 };
                let Some(raw) = rec.get(at..at + n) else {
                    self.problem("text record with its string outside the record".into());
                    return Ok(());
                };
                if opts & 0x0010 != 0 {
                    self.out.glyph_indices += n / 2;
                    return Ok(());
                }
                if self.text_full() {
                    return Ok(());
                }
                let s = self.decode8(self.decodable(raw), st.dc.font_charset);
                let opaque = (opts & 0x0002 != 0).then_some(st.dc.bk_color);
                let look = self.wmf_look(st, pt(6), opaque);
                self.text(&s, look, st.frame(), st.painted);
            }
            0x0940 => self.wmf_dib(st, rec, 22, 0x0940, None),
            0x0B41 => self.wmf_dib(st, rec, 26, 0x0B41, None),
            0x0F43 => {
                let usage = le16(rec, 10);
                self.wmf_dib(st, rec, 28, 0x0F43, usage);
            }
            0x0D33 => {
                let usage = le16(rec, 6);
                self.wmf_dib(st, rec, 24, 0x0D33, usage);
            }
            0x0922 | 0x0B23 => {
                st.painted = true;
                self.problem("device-dependent bitmap (Bitmap16) not decoded".into());
            }
            0x0626 => {
                // META_ESCAPE / MFCOMMENT carrying an EMF (WMFC chunks).
                let n = usize::from(le16(rec, 8).unwrap_or(0));
                let Some(d) = rec.get(10..10 + n) else {
                    return Ok(());
                };
                if le16(rec, 6) == Some(0x000F)
                    && le32(d, 0) == Some(0x4346_4D57)
                    && le32(d, 4) == Some(1)
                {
                    // CurrentRecordSize; the EMF bytes start at 34.
                    let chunk = le32(d, 22).unwrap_or(0) as usize;
                    if let Some(c) = d.get(34..34usize.saturating_add(chunk)) {
                        let budget = self.cx.stream_budget().min(MAX_RECORD_BYTES as u64) as usize;
                        if st.emf.len() + c.len() <= budget {
                            // A copy held until it is read: charged.
                            self.cx.charge(c.len() as u64)?;
                            st.emf.extend_from_slice(c);
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn wmf_look(&self, st: &Wmf, pos: Option<(f64, f64)>, opaque: Option<u32>) -> Look {
        Look {
            color: st.dc.text_color,
            opaque_bk: opaque.or(st.dc.bk_opaque.then_some(st.dc.bk_color)),
            transparent: false,
            height: (st.dc.font_height != 0.0).then_some(st.dc.font_height.abs()),
            pos,
        }
    }

    /// The DIB of a WMF bitmap record at `at` (only when the record carries
    /// one: the bitmap-less variants are `(func >> 8) + 3` words long).
    fn wmf_dib(&mut self, st: &mut Wmf, rec: &[u8], at: usize, func: u16, usage: Option<u16>) {
        let bare = (usize::from(func >> 8) + 3) * 2;
        if rec.len() <= bare && func != 0x0F43 && func != 0x0D33 {
            self.out.drawing = true;
            return;
        }
        let Some(d) = rec.get(at..) else { return };
        st.painted = true;
        self.bitmap(dib::to_bmp(d, usage == Some(1)));
    }
}

// ---------------------------------------------------------------- entry

/// Reads a metafile (`wmf`: a WMF, else an EMF). Text of all nesting
/// levels is de-duplicated line by line (Office writes the same text as
/// EMF+ and as EMF records, and an EMF copy inside WMF comments).
pub(crate) fn read(
    cx: &mut Ctx<'_>,
    b: &[u8],
    wmf: bool,
    location: &str,
) -> Result<Extract, MediaError> {
    cx.deadline.check("document:metafile")?;
    let default_enc = cx.codepage.unwrap_or(encoding_rs::WINDOWS_1252);
    let mut r = Reader {
        cx,
        loc: location.to_string(),
        out: Extract::default(),
        default_enc,
    };
    if wmf {
        r.wmf(b, 0)?;
    } else {
        r.emf(b, 0)?;
    }
    let mut out = r.out;
    let mut seen = std::collections::HashSet::new();
    let mut text = String::new();
    for line in out.text.lines() {
        let t = line.trim();
        if !t.is_empty() && seen.insert(t.to_string()) {
            text.push_str(line);
            text.push('\n');
        }
    }
    out.text = text;
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests;
