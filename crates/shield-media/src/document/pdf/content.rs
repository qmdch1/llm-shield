//! Content-stream interpreter: text extraction with the graphics state
//! needed to tell visible text from hidden text.
//!
//! Every text-showing operator (`Tj`, `TJ`, `'`, `"`) is extracted whatever
//! its render mode, colour, size or position. Per text run Shield tracks:
//! render mode (3 = invisible, 7 = clip only), fill / stroke alpha
//! (ExtGState `ca` / `CA`), optional-content visibility (`BDC /OC`, form
//! `/OC`), effective font size (`Tf` x text matrix x CTM), horizontal
//! scaling, position against the page box and the current clip, and the
//! fill colour against the topmost filled path / image painted under it.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::font::Font;
use super::lexer::{parse_obj, text_string, Dict, Lexer, Obj, Tok};
use super::store::{Content, Store};
use crate::document::Ctx;
use crate::MediaError;

/// Axis-aligned box: x0, y0, x1, y1.
pub(crate) type Rect = [f64; 4];

pub(crate) type Matrix = [f64; 6];

const IDENTITY: Matrix = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];

pub(crate) fn mul(m: Matrix, n: Matrix) -> Matrix {
    [
        m[0] * n[0] + m[1] * n[2],
        m[0] * n[1] + m[1] * n[3],
        m[2] * n[0] + m[3] * n[2],
        m[2] * n[1] + m[3] * n[3],
        m[4] * n[0] + m[5] * n[2] + n[4],
        m[4] * n[1] + m[5] * n[3] + n[5],
    ]
}

fn apply(m: Matrix, x: f64, y: f64) -> (f64, f64) {
    (x * m[0] + y * m[2] + m[4], x * m[1] + y * m[3] + m[5])
}

fn bbox_of(points: &[(f64, f64)]) -> Rect {
    let mut r = [f64::MAX, f64::MAX, f64::MIN, f64::MIN];
    for &(x, y) in points {
        r[0] = r[0].min(x);
        r[1] = r[1].min(y);
        r[2] = r[2].max(x);
        r[3] = r[3].max(y);
    }
    r
}

pub(crate) fn transform_rect(m: Matrix, r: Rect) -> Rect {
    bbox_of(&[
        apply(m, r[0], r[1]),
        apply(m, r[2], r[1]),
        apply(m, r[0], r[3]),
        apply(m, r[2], r[3]),
    ])
}

fn intersect(a: Rect, b: Rect) -> Rect {
    [
        a[0].max(b[0]),
        a[1].max(b[1]),
        a[2].min(b[2]),
        a[3].min(b[3]),
    ]
}

fn overlaps(a: Rect, b: Rect) -> bool {
    a[0] <= b[2] && b[0] <= a[2] && a[1] <= b[3] && b[1] <= a[3]
}

pub(crate) fn area(r: Rect) -> f64 {
    ((r[2] - r[0]).max(0.0)) * ((r[3] - r[1]).max(0.0))
}

fn contains(r: Rect, x: f64, y: f64) -> bool {
    x >= r[0] && x <= r[2] && y >= r[1] && y <= r[3]
}

/// A rectangle from a PDF array (`/MediaBox`, `/BBox`), normalised.
pub(crate) fn rect_of(store: &Store<'_>, o: &Obj) -> Option<Rect> {
    let a = store.deref(o).as_array()?;
    if a.len() < 4 {
        return None;
    }
    let v: Vec<f64> = a
        .iter()
        .take(4)
        .map(|o| store.deref(o).as_f64().unwrap_or(0.0))
        .collect();
    Some([
        v[0].min(v[2]),
        v[1].min(v[3]),
        v[0].max(v[2]),
        v[1].max(v[3]),
    ])
}

/// Where an image came from.
#[derive(Debug, Clone)]
pub(crate) enum ImgSrc {
    /// An image XObject (entry index).
    Obj(usize),
    /// An inline image (dictionary with abbreviations, raw data).
    Inline(Dict, Vec<u8>),
}

#[derive(Debug, Clone)]
pub(crate) struct ImageUse {
    pub src: ImgSrc,
    pub bbox: Rect,
}

/// Invisible (render mode 3 / 7) text run, classified per page later.
#[derive(Debug, Clone)]
pub(crate) struct InvisibleRun {
    pub bbox: Rect,
    pub chars: usize,
    pub text: String,
}

/// Interpreter environment shared across pages.
pub(crate) struct Env<'s, 'a> {
    pub store: &'s Store<'a>,
    /// Loaded fonts by (direct dictionary?, entry index or dictionary
    /// address); each is charged to the parsed-memory budget once.
    pub fonts: RefCell<HashMap<(bool, usize), Rc<Font>>>,
    pub ocg_off: HashSet<u32>,
    pub interpreted: RefCell<HashSet<usize>>,
    pub ops: Cell<u64>,
    /// Bytes of text still collectable (memory bound).
    pub text_left: Cell<usize>,
    pub max_depth: usize,
}

/// Image uses recorded per page (or annotation / orphan stream); the OCR
/// planning pairs them with invisible text runs, so both lists are
/// bounded. Later uses are not OCR'd (`doc.image_not_inspected`);
/// invisible text over them counts as not over an image (High).
pub(crate) const MAX_IMAGE_USES: usize = 1024;
/// Invisible text runs (render mode 3 / 7) recorded per page with their
/// position; the characters of later runs are counted as invisible text
/// that is not over an image (High).
pub(crate) const MAX_INVISIBLE_RUNS: usize = 16_384;
/// Bytes of inline image data copied per page (each `BI` copies its data).
const MAX_INLINE_IMAGE_BYTES: usize = 32 * 1024 * 1024;
/// Estimated bytes of the operands between two operators (arrays,
/// dictionaries and strings; a `TJ` array of a whole page is a few
/// kilobytes). More refuses the document (`parsed_bytes`): operands are
/// kept until their operator runs.
const MAX_OPERAND_BYTES: usize = 16 * 1024 * 1024;
/// Bytes of operand data (shown strings, form content, inline images)
/// processed between two deadline checks: one operator can carry megabytes,
/// so counting operators alone leaves seconds between checks.
const WORK_PER_CHECK: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Cs {
    Gray,
    Rgb,
    Cmyk,
    Other,
}

#[derive(Clone)]
struct GState {
    ctm: Matrix,
    clip: Rect,
    fill: Option<f32>,
    stroke: Option<f32>,
    fill_cs: Cs,
    stroke_cs: Cs,
    fill_alpha: f64,
    stroke_alpha: f64,
    font: Option<Rc<Font>>,
    size: f64,
    tc: f64,
    tw: f64,
    th: f64,
    tl: f64,
    tr: i64,
    rise: f64,
    oc_hidden: bool,
}

struct Marked {
    hidden: bool,
    actual: Option<String>,
    start: usize,
}

/// Lays text out from glyph positions: newlines when the baseline moves,
/// spaces for horizontal gaps.
#[derive(Default)]
struct TextBuilder {
    out: String,
    last_end: Option<(f64, f64)>,
    last_size: f64,
}

impl TextBuilder {
    fn glyph(
        &mut self,
        text: &str,
        start: (f64, f64),
        end: (f64, f64),
        dir: (f64, f64),
        size: f64,
    ) {
        if let Some((ex, ey)) = self.last_end {
            let dx = start.0 - ex;
            let dy = start.1 - ey;
            let along = dx * dir.0 + dy * dir.1;
            let perp = -dx * dir.1 + dy * dir.0;
            let s = size.max(self.last_size).max(0.5);
            let ends_ws = self.out.ends_with(char::is_whitespace);
            if perp.abs() > 0.5 * s {
                if !self.out.ends_with('\n') {
                    self.out.push('\n');
                }
            } else if (along > 0.22 * s || along < -1.5 * s)
                && !ends_ws
                && !text.starts_with(char::is_whitespace)
            {
                self.out.push(' ');
            }
        }
        self.out.push_str(text);
        self.last_end = Some(end);
        self.last_size = size;
    }

    fn line(&mut self, text: &str) {
        if !self.out.is_empty() && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
        self.out.push_str(text);
        self.out.push('\n');
        self.last_end = None;
    }
}

fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Interprets content streams of one page (or annotation / orphan).
pub(crate) struct Interp<'e, 's, 'a> {
    env: &'e Env<'s, 'a>,
    pub location: String,
    page_box: Rect,
    check_hidden: bool,
    out: TextBuilder,
    pub images: Vec<ImageUse>,
    painted: Vec<(Rect, Option<f32>)>,
    pub invisible: Vec<InvisibleRun>,
    /// Characters of invisible runs beyond [`MAX_INVISIBLE_RUNS`].
    pub invisible_extra: usize,
    /// Image uses beyond [`MAX_IMAGE_USES`] or the inline-image budget.
    pub images_dropped: usize,
    inline_bytes: usize,
    /// Operand bytes processed since the last deadline check.
    work: usize,
    /// Largest operand stack seen (tests).
    #[cfg(test)]
    peak_operands: usize,
    forms: Vec<usize>,
    marked: Vec<Marked>,
    pub unmapped: usize,
    max_ops: u64,
}

fn lum_rgb(r: f64, g: f64, b: f64) -> f32 {
    (0.2126 * r.clamp(0.0, 1.0) + 0.7152 * g.clamp(0.0, 1.0) + 0.0722 * b.clamp(0.0, 1.0)) as f32
}

fn lum_cmyk(c: f64, m: f64, y: f64, k: f64) -> f32 {
    let k = k.clamp(0.0, 1.0);
    lum_rgb(
        (1.0 - c) * (1.0 - k),
        (1.0 - m) * (1.0 - k),
        (1.0 - y) * (1.0 - k),
    )
}

fn nums(ops: &[Obj]) -> Vec<f64> {
    ops.iter().filter_map(Obj::as_f64).collect()
}

fn num(ops: &[Obj], i: usize) -> f64 {
    ops.get(i).and_then(Obj::as_f64).unwrap_or(0.0)
}

fn last_num(ops: &[Obj], from_end: usize) -> f64 {
    ops.len()
        .checked_sub(from_end + 1)
        .and_then(|i| ops.get(i))
        .and_then(Obj::as_f64)
        .unwrap_or(0.0)
}

impl<'e, 's, 'a> Interp<'e, 's, 'a> {
    pub(crate) fn new(
        env: &'e Env<'s, 'a>,
        location: String,
        page_box: Rect,
        check_hidden: bool,
        max_ops: u64,
    ) -> Self {
        Self {
            env,
            location,
            page_box,
            check_hidden,
            out: TextBuilder::default(),
            images: Vec::new(),
            painted: Vec::new(),
            invisible: Vec::new(),
            invisible_extra: 0,
            images_dropped: 0,
            inline_bytes: 0,
            work: 0,
            #[cfg(test)]
            peak_operands: 0,
            forms: Vec::new(),
            marked: Vec::new(),
            unmapped: 0,
            max_ops,
        }
    }

    /// The page text: trailing blanks of lines removed, runs of empty
    /// lines collapsed (generators often draw whole lines of spaces).
    pub(crate) fn into_text(self) -> String {
        let mut out = String::with_capacity(self.out.out.len());
        let mut empty = 0;
        for line in self.out.out.lines() {
            let l = line.trim_end();
            if l.is_empty() {
                empty += 1;
                if empty > 1 {
                    continue;
                }
            } else {
                empty = 0;
            }
            out.push_str(l);
            out.push('\n');
        }
        out
    }

    fn initial(&self, ctm: Matrix) -> GState {
        GState {
            ctm,
            clip: [f64::MIN, f64::MIN, f64::MAX, f64::MAX],
            fill: Some(0.0),
            stroke: Some(0.0),
            fill_cs: Cs::Gray,
            stroke_cs: Cs::Gray,
            fill_alpha: 1.0,
            stroke_alpha: 1.0,
            font: None,
            size: 0.0,
            tc: 0.0,
            tw: 0.0,
            th: 1.0,
            tl: 0.0,
            tr: 0,
            rise: 0.0,
            oc_hidden: false,
        }
    }

    /// Interprets a page / annotation content stream.
    pub(crate) fn run_top(
        &mut self,
        data: &[u8],
        resources: &Dict,
        ctm: Matrix,
        cx: &mut Ctx<'_>,
    ) -> Result<(), MediaError> {
        let mut gs = self.initial(ctm);
        if self.check_hidden {
            gs.clip = self.page_box;
        }
        self.run(data, resources, gs, cx)
    }

    /// Whether optional content `o` (OCG or OCMD) is hidden by default.
    pub(crate) fn oc_hidden(&self, o: &Obj) -> bool {
        oc_hidden(self.env, o)
    }

    fn mc_hidden(&self) -> bool {
        self.marked.iter().any(|m| m.hidden)
    }

    fn resource(&self, res: &Dict, cat: &[u8], name: &[u8]) -> Option<Obj> {
        let store = self.env.store;
        store.dict(res.get(cat)?)?.get(name).cloned()
    }

    fn font(&self, res: &Dict, name: &[u8], cx: &mut Ctx<'_>) -> Result<Rc<Font>, MediaError> {
        let store = self.env.store;
        let Some(fo) = store
            .dict(res.get(b"Font").unwrap_or(&Obj::Null))
            .and_then(|d| d.get(name))
        else {
            return Ok(Rc::new(Font::fallback()));
        };
        match store.dict(fo) {
            Some(fd) => self.load_font(fd, store.ref_index(fo), cx),
            None => Ok(Rc::new(Font::fallback())),
        }
    }

    /// The font of `fd` (entry `idx` when it is an indirect object), loaded
    /// once per document and charged to the parsed-memory budget.
    fn load_font(
        &self,
        fd: &Dict,
        idx: Option<usize>,
        cx: &mut Ctx<'_>,
    ) -> Result<Rc<Font>, MediaError> {
        let key = match idx {
            Some(i) => (false, i),
            None => (true, std::ptr::from_ref(fd) as usize),
        };
        if let Some(f) = self.env.fonts.borrow().get(&key) {
            return Ok(f.clone());
        }
        let f = Rc::new(Font::load(self.env.store, fd, cx));
        cx.hold(f.cost())?;
        self.env.fonts.borrow_mut().insert(key, f.clone());
        Ok(f)
    }

    fn colour_space(&self, res: &Dict, name: &[u8]) -> Cs {
        match name {
            b"DeviceGray" | b"G" | b"CalGray" => return Cs::Gray,
            b"DeviceRGB" | b"RGB" | b"CalRGB" => return Cs::Rgb,
            b"DeviceCMYK" | b"CMYK" => return Cs::Cmyk,
            b"Pattern" => return Cs::Other,
            _ => {}
        }
        let store = self.env.store;
        let Some(cs) = store
            .dict(res.get(b"ColorSpace").unwrap_or(&Obj::Null))
            .and_then(|d| d.get(name))
        else {
            return Cs::Other;
        };
        cs_of(store, store.deref(cs))
    }

    fn set_colour(&self, cs: Cs, ops: &[Obj]) -> Option<f32> {
        let v = nums(ops);
        match (cs, v.len()) {
            (Cs::Gray, 1) => Some(v[0].clamp(0.0, 1.0) as f32),
            (Cs::Rgb, 3) => Some(lum_rgb(v[0], v[1], v[2])),
            (Cs::Cmyk, 4) => Some(lum_cmyk(v[0], v[1], v[2], v[3])),
            _ => None,
        }
    }

    fn background(&self, x: f64, y: f64) -> Option<f32> {
        for (r, l) in self.painted.iter().rev() {
            if contains(*r, x, y) {
                return *l;
            }
        }
        Some(1.0)
    }

    fn paint(&mut self, r: Rect, l: Option<f32>) {
        if area(r) <= 1.0 || !r.iter().all(|v| v.is_finite()) {
            return;
        }
        if self.painted.len() >= 4096 {
            self.painted.drain(..1024);
        }
        self.painted.push((r, l));
    }

    /// Classifies one text run.
    #[allow(clippy::too_many_arguments)]
    fn classify(
        &mut self,
        gs: &GState,
        text: &str,
        n: usize,
        bbox: Rect,
        size: f64,
        squeezed: bool,
        keep_text: bool,
        cx: &mut Ctx<'_>,
    ) {
        if !self.check_hidden {
            return;
        }
        if n == 0 {
            return;
        }
        let loc = self.location.clone();
        let mode = gs.tr;
        let fill_mode = matches!(mode, 0 | 2 | 4 | 6);
        let stroke_mode = matches!(mode, 1 | 2 | 5 | 6);
        if mode == 3 || mode == 7 {
            if self.invisible.len() >= MAX_INVISIBLE_RUNS {
                self.invisible_extra = self.invisible_extra.saturating_add(n);
                return;
            }
            // The text (for OCR verification) only while the page-text
            // budget lasts; position and count always.
            self.invisible.push(InvisibleRun {
                bbox,
                chars: n,
                text: if keep_text {
                    text.to_string()
                } else {
                    String::new()
                },
            });
            return;
        }
        let fill_gone = !fill_mode || gs.fill_alpha <= 0.01;
        let stroke_gone = !stroke_mode || gs.stroke_alpha <= 0.01;
        let why: Option<&'static str> = if fill_gone && stroke_gone {
            Some("transparent text (alpha 0)")
        } else if gs.oc_hidden || self.mc_hidden() {
            Some("text in a hidden optional-content layer")
        } else if size < 1.0 {
            Some("tiny text (< 1 pt)")
        } else if squeezed {
            Some("horizontally squeezed text (< 5 %)")
        } else if !overlaps(
            bbox,
            [
                self.page_box[0] - 9.0,
                self.page_box[1] - 9.0,
                self.page_box[2] + 9.0,
                self.page_box[3] + 9.0,
            ],
        ) {
            Some("text outside the page")
        } else if !overlaps(bbox, gs.clip) {
            Some("text outside the clipping path")
        } else {
            let cxp = (bbox[0] + bbox[2]) / 2.0;
            let cyp = (bbox[1] + bbox[3]) / 2.0;
            let colour = if fill_mode { gs.fill } else { gs.stroke };
            let other_visible = mode == 2
                && gs
                    .stroke
                    .zip(self.background(cxp, cyp))
                    .is_some_and(|(s, b)| (s - b).abs() >= 0.1);
            match (colour, self.background(cxp, cyp)) {
                (Some(c), Some(b)) if (c - b).abs() < 0.1 && !other_visible => {
                    Some("text coloured like its background")
                }
                _ => None,
            }
        };
        if let Some(w) = why {
            cx.hidden.add(w, n, loc);
        }
    }

    /// Shows a string with the current text state; advances `tm`.
    #[allow(clippy::too_many_arguments)]
    fn show(&mut self, gs: &GState, tm: &mut Matrix, s: &[u8], cx: &mut Ctx<'_>) {
        let font = gs.font.clone().unwrap_or_else(|| Rc::new(Font::fallback()));
        let fs = gs.size;
        let th = gs.th;
        // Text is laid out and kept while the page-text budget lasts; past
        // it only positions and character counts are kept (what the
        // hidden-text checks need).
        let mut left = self.env.text_left.get();
        let keep_text = left > 0;
        let mut run = String::new();
        let mut chars = 0usize;
        let mut first: Option<(f64, f64)> = None;
        let mut last = (0.0, 0.0);
        let mut size_eff = 0.0;
        let mut squeezed = th.abs() < 0.05;
        let mut unmapped = 0usize;
        let vertical = font.vertical;
        font.decode_each(s, &mut |g| {
            let trm = mul([fs * th, 0.0, 0.0, fs, 0.0, gs.rise], mul(*tm, gs.ctm));
            let start = apply(trm, 0.0, 0.0);
            let hlen = (trm[0] * trm[0] + trm[1] * trm[1]).sqrt();
            let vlen = (trm[2] * trm[2] + trm[3] * trm[3]).sqrt();
            size_eff = vlen;
            if vlen > 0.0 && hlen / vlen < 0.05 {
                squeezed = true;
            }
            let dir = if hlen > 1e-9 {
                (trm[0] / hlen, trm[1] / hlen)
            } else {
                (1.0, 0.0)
            };
            let (tx, ty) = if vertical {
                (0.0, -(fs + gs.tc + if g.is_space { gs.tw } else { 0.0 }))
            } else {
                (
                    (g.width / 1000.0 * fs + gs.tc + if g.is_space { gs.tw } else { 0.0 }) * th,
                    0.0,
                )
            };
            *tm = mul([1.0, 0.0, 0.0, 1.0, tx, ty], *tm);
            let trm2 = mul([fs * th, 0.0, 0.0, fs, 0.0, gs.rise], mul(*tm, gs.ctm));
            let end = apply(trm2, 0.0, 0.0);
            if !g.mapped {
                unmapped += 1;
            }
            chars += g.text.chars().filter(|c| !c.is_whitespace()).count();
            if left > 0 {
                self.out.glyph(&g.text, start, end, dir, vlen);
                run.push_str(&g.text);
                left = left.saturating_sub(g.text.len());
            }
            if first.is_none() {
                first = Some(start);
            }
            last = end;
        });
        self.unmapped += unmapped;
        self.env.text_left.set(left);
        let Some(f) = first else { return };
        let trm = mul([fs * th, 0.0, 0.0, fs, 0.0, gs.rise], mul(*tm, gs.ctm));
        let up = apply([trm[0], trm[1], trm[2], trm[3], 0.0, 0.0], 0.0, 1.0);
        let pts = [
            f,
            last,
            (f.0 + up.0, f.1 + up.1),
            (last.0 + up.0, last.1 + up.1),
        ];
        let bbox = bbox_of(&pts);
        self.classify(gs, &run, chars, bbox, size_eff, squeezed, keep_text, cx);
    }

    /// Accounts `bytes` of operand data; checks the deadline every
    /// [`WORK_PER_CHECK`] bytes.
    fn spend(&mut self, bytes: usize, cx: &mut Ctx<'_>) -> Result<(), MediaError> {
        self.work = self.work.saturating_add(bytes);
        if self.work >= WORK_PER_CHECK {
            self.work = 0;
            cx.deadline.check("pdf:content")?;
        }
        Ok(())
    }

    fn tick(&self, cx: &mut Ctx<'_>) -> Result<(), MediaError> {
        let n = self.env.ops.get() + 1;
        self.env.ops.set(n);
        if n > self.max_ops {
            return Err(MediaError::too_large("content_operations", self.max_ops, n));
        }
        cx.tick("pdf:content")
    }

    fn run(
        &mut self,
        data: &[u8],
        res: &Dict,
        mut gs: GState,
        cx: &mut Ctx<'_>,
    ) -> Result<(), MediaError> {
        let store = self.env.store;
        let mut stack: Vec<GState> = Vec::new();
        let mut tm = IDENTITY;
        let mut tlm = IDENTITY;
        let mut ops: Vec<Obj> = Vec::new();
        let mut path: Vec<(f64, f64)> = Vec::new();
        let mut pending_clip = false;
        let mut lx = Lexer::new(data, 0);
        // Estimated bytes of the operands read since the last operator.
        let mut pending = 0usize;
        loop {
            // Operators read at most the last 64 operands: a run of operands
            // without an operator must not grow the stack with the stream.
            if ops.len() >= 128 {
                ops.drain(..ops.len() - 64);
            }
            if pending > MAX_OPERAND_BYTES {
                return Err(MediaError::too_large(
                    "parsed_bytes",
                    MAX_OPERAND_BYTES as u64,
                    pending as u64,
                ));
            }
            #[cfg(test)]
            {
                self.peak_operands = self.peak_operands.max(ops.len());
            }
            let save = lx.pos;
            let Some(tok) = lx.next() else { break };
            let op: &[u8] = match tok {
                Tok::Kw(b"true") => {
                    ops.push(Obj::Bool(true));
                    continue;
                }
                Tok::Kw(b"false") => {
                    ops.push(Obj::Bool(false));
                    continue;
                }
                Tok::Kw(b"null") => {
                    ops.push(Obj::Null);
                    continue;
                }
                Tok::Kw(k) => k,
                Tok::Int(i) => {
                    ops.push(Obj::Int(i));
                    continue;
                }
                Tok::Real(r) => {
                    ops.push(Obj::Real(r));
                    continue;
                }
                Tok::Str(s) => {
                    pending = pending.saturating_add(s.len());
                    ops.push(Obj::Str(s));
                    continue;
                }
                Tok::Name(n) => {
                    pending = pending.saturating_add(n.len());
                    ops.push(Obj::Name(n));
                    continue;
                }
                Tok::ArrOpen | Tok::DictOpen => {
                    lx.pos = save;
                    lx.cost = 0;
                    lx.max_cost = MAX_OPERAND_BYTES.saturating_sub(pending);
                    match parse_obj(&mut lx, 0, self.env.max_depth) {
                        Some(o) => ops.push(o),
                        None => lx.pos = save + 1,
                    }
                    pending = pending.saturating_add(lx.cost);
                    continue;
                }
                _ => continue,
            };
            if ops.len() > 64 {
                ops.drain(..ops.len() - 64);
            }
            self.tick(cx)?;
            match op {
                b"q" => {
                    if stack.len() < 256 {
                        stack.push(gs.clone());
                    }
                }
                b"Q" => {
                    if let Some(g) = stack.pop() {
                        gs = g;
                    }
                }
                b"cm" if ops.len() >= 6 => {
                    let m = [
                        num(&ops, 0),
                        num(&ops, 1),
                        num(&ops, 2),
                        num(&ops, 3),
                        num(&ops, 4),
                        num(&ops, 5),
                    ];
                    gs.ctm = mul(m, gs.ctm);
                }
                b"gs" => {
                    if let Some(Obj::Name(n)) = ops.last() {
                        let gso = self.resource(res, b"ExtGState", n).unwrap_or(Obj::Null);
                        if let Some(d) = store.dict(&gso) {
                            if let Some(a) = store.get_in(d, b"ca").as_f64() {
                                gs.fill_alpha = a;
                            }
                            if let Some(a) = store.get_in(d, b"CA").as_f64() {
                                gs.stroke_alpha = a;
                            }
                            if let Some(f) = store.get_in(d, b"Font").as_array() {
                                if let (Some(fr), Some(sz)) =
                                    (f.first(), f.get(1).and_then(Obj::as_f64))
                                {
                                    if let Some(fd) = store.dict(fr) {
                                        let font = self.load_font(fd, store.ref_index(fr), cx)?;
                                        gs.font = Some(font);
                                        gs.size = sz;
                                    }
                                }
                            }
                        }
                    }
                }
                // Colour.
                b"g" => {
                    gs.fill_cs = Cs::Gray;
                    gs.fill = self.set_colour(Cs::Gray, &ops[ops.len().saturating_sub(1)..]);
                }
                b"G" => {
                    gs.stroke_cs = Cs::Gray;
                    gs.stroke = self.set_colour(Cs::Gray, &ops[ops.len().saturating_sub(1)..]);
                }
                b"rg" => {
                    gs.fill_cs = Cs::Rgb;
                    gs.fill = self.set_colour(Cs::Rgb, &ops[ops.len().saturating_sub(3)..]);
                }
                b"RG" => {
                    gs.stroke_cs = Cs::Rgb;
                    gs.stroke = self.set_colour(Cs::Rgb, &ops[ops.len().saturating_sub(3)..]);
                }
                b"k" => {
                    gs.fill_cs = Cs::Cmyk;
                    gs.fill = self.set_colour(Cs::Cmyk, &ops[ops.len().saturating_sub(4)..]);
                }
                b"K" => {
                    gs.stroke_cs = Cs::Cmyk;
                    gs.stroke = self.set_colour(Cs::Cmyk, &ops[ops.len().saturating_sub(4)..]);
                }
                b"cs" | b"CS" => {
                    let cs = match ops.last() {
                        Some(Obj::Name(n)) => self.colour_space(res, n),
                        _ => Cs::Other,
                    };
                    let initial = match cs {
                        Cs::Cmyk => Some(0.0),
                        Cs::Other => None,
                        _ => Some(0.0),
                    };
                    if op == b"cs" {
                        gs.fill_cs = cs;
                        gs.fill = initial;
                    } else {
                        gs.stroke_cs = cs;
                        gs.stroke = initial;
                    }
                }
                b"sc" | b"scn" => gs.fill = self.set_colour(gs.fill_cs, &ops),
                b"SC" | b"SCN" => gs.stroke = self.set_colour(gs.stroke_cs, &ops),
                // Text state.
                b"BT" => {
                    tm = IDENTITY;
                    tlm = IDENTITY;
                }
                b"ET" => {}
                b"Tc" => gs.tc = last_num(&ops, 0),
                b"Tw" => gs.tw = last_num(&ops, 0),
                b"Tz" => gs.th = last_num(&ops, 0) / 100.0,
                b"TL" => gs.tl = last_num(&ops, 0),
                b"Tr" => gs.tr = ops.last().and_then(Obj::as_int).unwrap_or(0),
                b"Ts" => gs.rise = last_num(&ops, 0),
                b"Tf" => {
                    gs.size = last_num(&ops, 0);
                    if let Some(Obj::Name(n)) = ops.len().checked_sub(2).and_then(|i| ops.get(i)) {
                        gs.font = Some(self.font(res, n, cx)?);
                    }
                }
                b"Td" => {
                    tlm = mul(
                        [1.0, 0.0, 0.0, 1.0, last_num(&ops, 1), last_num(&ops, 0)],
                        tlm,
                    );
                    tm = tlm;
                }
                b"TD" => {
                    gs.tl = -last_num(&ops, 0);
                    tlm = mul(
                        [1.0, 0.0, 0.0, 1.0, last_num(&ops, 1), last_num(&ops, 0)],
                        tlm,
                    );
                    tm = tlm;
                }
                b"Tm" if ops.len() >= 6 => {
                    let n = ops.len();
                    tlm = [
                        num(&ops, n - 6),
                        num(&ops, n - 5),
                        num(&ops, n - 4),
                        num(&ops, n - 3),
                        num(&ops, n - 2),
                        num(&ops, n - 1),
                    ];
                    tm = tlm;
                }
                b"T*" => {
                    tlm = mul([1.0, 0.0, 0.0, 1.0, 0.0, -gs.tl], tlm);
                    tm = tlm;
                }
                b"Tj" => {
                    if let Some(Obj::Str(s)) = ops.last() {
                        self.show(&gs, &mut tm, s, cx);
                        self.spend(s.len(), cx)?;
                    }
                }
                b"'" | b"\"" => {
                    if op == b"\"" && ops.len() >= 3 {
                        gs.tw = last_num(&ops, 2);
                        gs.tc = last_num(&ops, 1);
                    }
                    tlm = mul([1.0, 0.0, 0.0, 1.0, 0.0, -gs.tl], tlm);
                    tm = tlm;
                    if let Some(Obj::Str(s)) = ops.last() {
                        self.show(&gs, &mut tm, s, cx);
                        self.spend(s.len(), cx)?;
                    }
                }
                b"TJ" => {
                    if let Some(Obj::Array(a)) = ops.last() {
                        for el in a {
                            match el {
                                Obj::Str(s) => {
                                    self.show(&gs, &mut tm, s, cx);
                                    self.spend(s.len(), cx)?;
                                }
                                o => {
                                    if let Some(v) = o.as_f64() {
                                        let shift = -v / 1000.0 * gs.size;
                                        tm = if gs.font.as_ref().is_some_and(|f| f.vertical) {
                                            mul([1.0, 0.0, 0.0, 1.0, 0.0, shift], tm)
                                        } else {
                                            mul([1.0, 0.0, 0.0, 1.0, shift * gs.th, 0.0], tm)
                                        };
                                    }
                                }
                            }
                        }
                    }
                }
                // Paths.
                b"m" | b"l" => {
                    path.push(apply(gs.ctm, last_num(&ops, 1), last_num(&ops, 0)));
                }
                b"c" | b"v" | b"y" => {
                    let v = nums(&ops);
                    for p in v.chunks(2) {
                        if p.len() == 2 {
                            path.push(apply(gs.ctm, p[0], p[1]));
                        }
                    }
                }
                b"re" if ops.len() >= 4 => {
                    let n = ops.len();
                    let (x, y, w, h) = (
                        num(&ops, n - 4),
                        num(&ops, n - 3),
                        num(&ops, n - 2),
                        num(&ops, n - 1),
                    );
                    let r = transform_rect(
                        gs.ctm,
                        [x.min(x + w), y.min(y + h), x.max(x + w), y.max(y + h)],
                    );
                    path.push((r[0], r[1]));
                    path.push((r[2], r[3]));
                }
                b"h" => {}
                b"W" | b"W*" => pending_clip = true,
                b"f" | b"F" | b"f*" | b"B" | b"B*" | b"b" | b"b*" | b"S" | b"s" | b"n" => {
                    if !path.is_empty() {
                        let bb = bbox_of(&path);
                        if !matches!(op, b"S" | b"s" | b"n") && gs.fill_alpha > 0.01 {
                            let r = intersect(bb, gs.clip);
                            self.paint(r, gs.fill);
                        }
                        if pending_clip {
                            gs.clip = intersect(gs.clip, bb);
                        }
                    }
                    pending_clip = false;
                    path.clear();
                }
                b"sh" => {
                    let c = gs.clip;
                    if c.iter().all(|v| v.is_finite() && v.abs() < 1e12) {
                        self.paint(c, None);
                    }
                }
                // XObjects.
                b"Do" => {
                    if let Some(Obj::Name(n)) = ops.last() {
                        let n = n.clone();
                        self.do_xobject(res, &n, &gs, cx)?;
                    }
                }
                b"BI" => {
                    let from = lx.pos;
                    lx.pos = self.inline_image(data, lx.pos, &gs);
                    self.spend(lx.pos.saturating_sub(from), cx)?;
                }
                // Marked content.
                b"BMC" => {
                    if self.marked.len() < 256 {
                        self.marked.push(Marked {
                            hidden: false,
                            actual: None,
                            start: self.out.out.len(),
                        });
                    }
                }
                b"BDC" => {
                    let tag = ops
                        .len()
                        .checked_sub(2)
                        .and_then(|i| ops.get(i))
                        .and_then(Obj::as_name)
                        .map(<[u8]>::to_vec);
                    let props: Option<Dict> = match ops.last() {
                        Some(Obj::Dict(d)) => Some(d.clone()),
                        Some(Obj::Name(n)) => self
                            .resource(res, b"Properties", n)
                            .and_then(|o| store.dict(&o).cloned()),
                        _ => None,
                    };
                    let mut hidden = false;
                    if tag.as_deref() == Some(b"OC") {
                        if let Some(Obj::Name(n)) = ops.last() {
                            if let Some(o) = self.resource(res, b"Properties", n) {
                                hidden = self.oc_hidden(&o);
                            }
                        }
                    }
                    let actual = props.as_ref().and_then(|p| {
                        ["ActualText", "Alt", "E"]
                            .iter()
                            .filter_map(|k| store.get_in(p, k.as_bytes()).as_str())
                            .map(text_string)
                            .find(|t| !t.trim().is_empty())
                    });
                    if self.marked.len() < 256 {
                        self.marked.push(Marked {
                            hidden,
                            actual,
                            start: self.out.out.len(),
                        });
                    }
                }
                b"EMC" => {
                    if let Some(m) = self.marked.pop() {
                        if let Some(a) = m.actual {
                            let inner = self
                                .out
                                .out
                                .get(m.start.min(self.out.out.len())..)
                                .unwrap_or("");
                            if norm(inner) != norm(&a) {
                                if self.check_hidden && (m.hidden || self.mc_hidden()) {
                                    let n = a.chars().filter(|c| !c.is_whitespace()).count();
                                    cx.hidden.add(
                                        "text in a hidden optional-content layer",
                                        n,
                                        self.location.clone(),
                                    );
                                }
                                // Replacement text is page text: same budget.
                                let left = self.env.text_left.get();
                                if left > 0 {
                                    self.out.line(&a);
                                    self.env.text_left.set(left.saturating_sub(a.len()));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            ops.clear();
            pending = 0;
        }
        Ok(())
    }

    fn do_xobject(
        &mut self,
        res: &Dict,
        name: &[u8],
        gs: &GState,
        cx: &mut Ctx<'_>,
    ) -> Result<(), MediaError> {
        let store = self.env.store;
        let Some(o) = self.resource(res, b"XObject", name) else {
            return Ok(());
        };
        let Some(idx) = store.ref_index(&o) else {
            return Ok(());
        };
        let e = &store.entries[idx];
        let Some(d) = e.dict() else { return Ok(()) };
        match store.get_in(d, b"Subtype").as_name() {
            Some(b"Image") => {
                let bbox = transform_rect(gs.ctm, [0.0, 0.0, 1.0, 1.0]);
                if self.images.len() < MAX_IMAGE_USES {
                    self.images.push(ImageUse {
                        src: ImgSrc::Obj(idx),
                        bbox,
                    });
                } else {
                    self.images_dropped += 1;
                }
                self.paint(intersect(bbox, gs.clip), None);
            }
            Some(b"Form") => {
                if self.forms.contains(&idx) {
                    return Ok(());
                }
                if self.forms.len() >= self.env.max_depth / 8 {
                    return Err(MediaError::too_large(
                        "nesting_depth",
                        (self.env.max_depth / 8) as u64,
                        self.forms.len() as u64 + 1,
                    ));
                }
                let data = match store.stream(idx, cx) {
                    Ok(Content::Data(d)) => d,
                    _ => return Ok(()),
                };
                self.env.interpreted.borrow_mut().insert(idx);
                let mut g = gs.clone();
                let m = store
                    .get_in(d, b"Matrix")
                    .as_array()
                    .filter(|a| a.len() >= 6)
                    .map(|a| {
                        let v: Vec<f64> = a
                            .iter()
                            .take(6)
                            .map(|o| store.deref(o).as_f64().unwrap_or(0.0))
                            .collect();
                        [v[0], v[1], v[2], v[3], v[4], v[5]]
                    })
                    .unwrap_or(IDENTITY);
                g.ctm = mul(m, gs.ctm);
                if let Some(b) = d.get(b"BBox").and_then(|o| rect_of(store, o)) {
                    g.clip = intersect(g.clip, transform_rect(g.ctm, b));
                }
                if let Some(oc) = d.get(b"OC") {
                    if self.oc_hidden(oc) {
                        g.oc_hidden = true;
                    }
                }
                let sub_res: &Dict = store
                    .dict(d.get(b"Resources").unwrap_or(&Obj::Null))
                    .unwrap_or(res);
                self.forms.push(idx);
                self.spend(data.len(), cx)?;
                let r = self.run(&data, sub_res, g, cx);
                self.forms.pop();
                r?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Parses `BI ... ID data EI` from `pos` (after `BI`); returns the
    /// position after `EI`.
    fn inline_image(&mut self, data: &[u8], pos: usize, gs: &GState) -> usize {
        let mut lx = Lexer::new(data, pos);
        let mut d = Dict::default();
        loop {
            let save = lx.pos;
            match lx.next() {
                Some(Tok::Name(k)) => {
                    let v = parse_obj(&mut lx, 0, self.env.max_depth).unwrap_or(Obj::Null);
                    d.0.push((k, v));
                }
                Some(Tok::Kw(b"ID")) => break,
                None => return data.len(),
                _ => {
                    if lx.pos == save {
                        return data.len();
                    }
                }
            }
        }
        let mut start = lx.pos;
        if data.get(start).is_some_and(|c| super::lexer::is_ws(*c)) {
            start += 1;
        }
        let g = |k1: &[u8], k2: &[u8]| d.get(k1).or_else(|| d.get(k2)).cloned();
        let has_filter = g(b"F", b"Filter")
            .is_some_and(|f| !matches!(f, Obj::Null) && f.as_array().is_none_or(|a| !a.is_empty()));
        let w = g(b"W", b"Width")
            .and_then(|o| o.as_int())
            .unwrap_or(0)
            .max(0) as usize;
        let h = g(b"H", b"Height")
            .and_then(|o| o.as_int())
            .unwrap_or(0)
            .max(0) as usize;
        let mask = matches!(g(b"IM", b"ImageMask"), Some(Obj::Bool(true)));
        let bpc = if mask {
            1
        } else {
            g(b"BPC", b"BitsPerComponent")
                .and_then(|o| o.as_int())
                .unwrap_or(8)
                .clamp(1, 16) as usize
        };
        let ncomp = if mask {
            1
        } else {
            match g(b"CS", b"ColorSpace") {
                Some(Obj::Name(n)) => match n.as_slice() {
                    b"G" | b"DeviceGray" | b"I" | b"Indexed" | b"CalGray" => 1,
                    b"CMYK" | b"DeviceCMYK" => 4,
                    _ => 3,
                },
                Some(Obj::Array(a))
                    if a.first().and_then(Obj::as_name) == Some(b"I")
                        || a.first().and_then(Obj::as_name) == Some(b"Indexed") =>
                {
                    1
                }
                _ => 1,
            }
        };
        let mut end = None;
        if !has_filter {
            let len = h.saturating_mul((w.saturating_mul(ncomp).saturating_mul(bpc)).div_ceil(8));
            if let Some(e) = start.checked_add(len).filter(|&e| e <= data.len()) {
                let rest = &data[e..];
                let k = rest
                    .iter()
                    .take(8)
                    .take_while(|c| super::lexer::is_ws(**c))
                    .count();
                if rest[k..].starts_with(b"EI") {
                    end = Some((e, e + k + 2));
                }
            }
        }
        let (data_end, after) = end.unwrap_or_else(|| {
            let mut p = start;
            loop {
                match memchr::memmem::find(&data[p..], b"EI") {
                    Some(off) => {
                        let at = p + off;
                        let before_ok = at == 0 || super::lexer::is_ws(data[at - 1]);
                        let after_ok = data
                            .get(at + 2)
                            .is_none_or(|c| super::lexer::is_ws(*c) || super::lexer::is_delim(*c));
                        if before_ok && after_ok {
                            break (at.saturating_sub(1).max(start), at + 2);
                        }
                        p = at + 2;
                    }
                    None => break (data.len(), data.len()),
                }
            }
        });
        let raw = &data[start..data_end.max(start)];
        if raw.len() <= 8 * 1024 * 1024 {
            let bbox = transform_rect(gs.ctm, [0.0, 0.0, 1.0, 1.0]);
            if self.images.len() < MAX_IMAGE_USES
                && self.inline_bytes.saturating_add(raw.len()) <= MAX_INLINE_IMAGE_BYTES
            {
                self.inline_bytes += raw.len();
                self.images.push(ImageUse {
                    src: ImgSrc::Inline(d, raw.to_vec()),
                    bbox,
                });
            } else {
                self.images_dropped += 1;
            }
            self.paint(intersect(bbox, gs.clip), None);
        }
        after
    }
}

fn cs_of(store: &Store<'_>, cs: &Obj) -> Cs {
    match cs {
        Obj::Name(n) => match n.as_slice() {
            b"DeviceGray" | b"CalGray" => Cs::Gray,
            b"DeviceRGB" | b"CalRGB" => Cs::Rgb,
            b"DeviceCMYK" => Cs::Cmyk,
            _ => Cs::Other,
        },
        Obj::Array(a) => match a.first().and_then(Obj::as_name) {
            Some(b"CalGray") => Cs::Gray,
            Some(b"CalRGB") => Cs::Rgb,
            Some(b"ICCBased") => {
                let n = a
                    .get(1)
                    .and_then(|o| store.ref_index(o))
                    .and_then(|i| store.entries[i].dict())
                    .and_then(|d| store.get_in(d, b"N").as_int());
                match n {
                    Some(1) => Cs::Gray,
                    Some(3) => Cs::Rgb,
                    Some(4) => Cs::Cmyk,
                    _ => Cs::Other,
                }
            }
            _ => Cs::Other,
        },
        _ => Cs::Other,
    }
}

/// Whether optional content `o` (an OCG or OCMD, possibly a reference) is
/// hidden in the default configuration.
pub(crate) fn oc_hidden(env: &Env<'_, '_>, o: &Obj) -> bool {
    let store = env.store;
    let num = match o {
        Obj::Ref(n, _) => Some(*n),
        _ => None,
    };
    let Some(d) = store.dict(o) else { return false };
    if d.is_type(b"OCMD") {
        let ocgs: Vec<u32> = match d.get(b"OCGs") {
            Some(Obj::Ref(n, _)) => vec![*n],
            Some(Obj::Array(a)) => a
                .iter()
                .filter_map(|x| match x {
                    Obj::Ref(n, _) => Some(*n),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        if ocgs.is_empty() {
            return false;
        }
        let off = ocgs.iter().filter(|n| env.ocg_off.contains(n)).count();
        return match store.get_in(d, b"P").as_name() {
            Some(b"AllOn") => off > 0,
            Some(b"AnyOff") => off == 0,
            Some(b"AllOff") => off < ocgs.len(),
            _ => off == ocgs.len(),
        };
    }
    num.is_some_and(|n| env.ocg_off.contains(&n))
}

/// Whether a decoded stream looks like page content with text.
pub(crate) fn looks_like_text_content(d: &[u8]) -> bool {
    let has = |k: &[u8]| memchr::memmem::find(d, k).is_some();
    has(b"BT") && (has(b"Tj") || has(b"TJ") || has(b"'") || has(b"\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::test_ctx;
    use crate::document::tests::docs::{self, Pdf};

    /// Interprets the first page of `pdf` and hands the interpreter to `f`.
    fn page<R>(pdf: &[u8], f: impl FnOnce(&Interp<'_, '_, '_>, &Env<'_, '_>) -> R) -> R {
        test_ctx(|cx| {
            run_page(pdf, cx, |r, it, env| {
                r.expect("run");
                f(it, env)
            })
        })
    }

    fn run_page<R>(
        pdf: &[u8],
        cx: &mut Ctx<'_>,
        f: impl FnOnce(Result<(), MediaError>, &Interp<'_, '_, '_>, &Env<'_, '_>) -> R,
    ) -> R {
        {
            let store = Store::open(pdf, 0, cx).expect("store");
            let env = Env {
                store: &store,
                fonts: RefCell::new(HashMap::new()),
                ocg_off: HashSet::new(),
                interpreted: RefCell::new(HashSet::new()),
                ops: Cell::new(0),
                text_left: Cell::new(cx.cfg.max_text_bytes * 2),
                max_depth: cx.cfg.max_nesting_depth as usize * 8,
            };
            let d = store
                .entries
                .iter()
                .filter_map(|e| e.dict())
                .find(|d| d.is_type(b"Page"))
                .expect("page")
                .clone();
            let res = store
                .dict(d.get(b"Resources").unwrap_or(&Obj::Null))
                .cloned()
                .unwrap_or_default();
            let ci = store
                .ref_index(d.get(b"Contents").unwrap_or(&Obj::Null))
                .expect("contents");
            let Ok(Content::Data(data)) = store.stream(ci, cx) else {
                panic!("content stream");
            };
            let mut it = Interp::new(
                &env,
                "page 1".into(),
                [0.0, 0.0, 612.0, 792.0],
                true,
                cx.cfg.max_content_ops,
            );
            let r = it.run_top(&data, &res, IDENTITY, cx);
            f(r, &it, &env)
        }
    }

    /// A page whose resources are `/I` (an image) and `/F` (a form with
    /// `form` as content), drawing `content`.
    fn pdf(content: &str, form: &str) -> Vec<u8> {
        let mut p = Pdf::new();
        let catalog = p.reserve();
        let pages = p.reserve();
        let img = p.stream(
            "/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceGray /BitsPerComponent 8",
            &[0u8; 4],
        );
        let fm = p.flate(
            "/Type /XObject /Subtype /Form /BBox [0 0 10 10]",
            form.as_bytes(),
        );
        let cs = p.flate("", content.as_bytes());
        let f1 = p.add(docs::HELVETICA);
        let page = p.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {f1} 0 R >> /XObject << /I {img} 0 R /F {fm} 0 R >> >> /Contents {cs} 0 R >>"
        ));
        p.set(
            pages,
            format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
        );
        p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        p.finish(catalog, None)
    }

    /// What one page records grows with its operators only up to fixed
    /// caps (image uses, invisible runs, marked-content levels, operand
    /// stack), and every invisible character is still counted.
    #[test]
    fn page_records_are_capped() {
        let mut c = String::from("BT /F1 12 Tf 12 0 0 12 300 300 Tm 3 Tr ");
        c.push_str(&"(a) Tj ".repeat(20_000));
        c.push_str("ET ");
        c.push_str(&"/I Do ".repeat(2_000));
        c.push_str(&"BI /W 1 /H 1 /CS /G /BPC 8 ID x EI ".repeat(2_000));
        c.push_str(&"/X BMC ".repeat(1_000));
        c.push_str(&"0 ".repeat(100_000));
        c.push('n');
        let pdf = pdf(&c, "");
        page(&pdf, |it, _| {
            assert!(it.images.len() <= MAX_IMAGE_USES, "{}", it.images.len());
            assert_eq!(it.images.len() + it.images_dropped, 4_000);
            assert!(
                it.invisible.len() <= MAX_INVISIBLE_RUNS,
                "{}",
                it.invisible.len()
            );
            let chars: usize = it.invisible.iter().map(|r| r.chars).sum();
            assert_eq!(chars + it.invisible_extra, 20_000);
            assert!(it.marked.len() <= 256, "{}", it.marked.len());
            assert!(it.peak_operands <= 128, "{}", it.peak_operands);
        });
    }

    /// Text that a form adds each time it is drawn (replacement text,
    /// invisible runs) is held only within the page-text budget, and every
    /// invisible character is still counted.
    #[test]
    fn repeated_form_text_stays_in_the_budget() {
        let big = "A".repeat(100 * 1024);
        let form = format!(
            "/P <</ActualText ({big})>> BDC EMC BT /F1 12 Tf 12 0 0 12 300 300 Tm 3 Tr ({big}) Tj ET"
        );
        let pdf = pdf(&"/F Do ".repeat(100), &form);
        page(&pdf, |it, env| {
            let budget = 2 * 1024 * 1024 + 2 * big.len();
            assert!(it.out.out.len() <= budget, "page text {}", it.out.out.len());
            let kept: usize = it.invisible.iter().map(|r| r.text.len()).sum();
            assert!(kept <= budget, "invisible text {kept}");
            let chars: usize = it.invisible.iter().map(|r| r.chars).sum();
            assert_eq!(chars + it.invisible_extra, 100 * big.len());
            assert_eq!(env.text_left.get(), 0);
        });
    }

    /// One shown string is laid out only while the page-text budget lasts
    /// (the rest is counted for the hidden-text checks, not built).
    #[test]
    fn shown_text_stops_at_the_page_text_budget() {
        let s = "A".repeat(3 * 1024 * 1024);
        let pdf = pdf(&format!("BT /F1 12 Tf 72 700 Td ({s}) Tj ET"), "");
        page(&pdf, |it, env| {
            assert!(
                it.out.out.len() <= 2 * 1024 * 1024 + 16,
                "{}",
                it.out.out.len()
            );
            assert_eq!(env.text_left.get(), 0);
        });
    }

    /// Operands waiting for their operator are bounded by their estimated
    /// memory (one `[()()...] TJ` array becomes a 32-byte object per two
    /// bytes); over it the document is refused.
    #[test]
    fn pending_operands_are_bounded() {
        let mut c = String::from("BT /F1 12 Tf 72 700 Td [");
        c.push_str(&"()".repeat(1024 * 1024));
        c.push_str("] TJ ET");
        let hostile = pdf(&c, "");
        let r = test_ctx(|cx| run_page(&hostile, cx, |r, _, _| r));
        assert!(
            matches!(
                r,
                Err(MediaError::TooLarge {
                    what: "parsed_bytes",
                    ..
                })
            ),
            "{r:?}"
        );
        // An ordinary TJ array is read.
        let ordinary = pdf("BT /F1 12 Tf 72 700 Td [(Hel) -20 (lo)] TJ ET", "");
        page(&ordinary, |it, _| {
            assert!(it.out.out.contains("Hel"), "{}", it.out.out)
        });
    }

    /// Fonts are charged to the parsed-memory budget when they are loaded:
    /// font objects that share one large ToUnicode map each hold their own
    /// copy of it.
    #[test]
    fn fonts_are_charged_to_the_parsed_budget() {
        let mut cmap = String::from("begincodespacerange <0000> <FFFF> endcodespacerange\n");
        for chunk in 0..200u32 {
            cmap.push_str("100 beginbfchar\n");
            for k in 0..100u32 {
                cmap.push_str(&format!("<{:04X}> <AC00>\n", chunk * 100 + k));
            }
            cmap.push_str("endbfchar\n");
        }
        let mut p = Pdf::new();
        let catalog = p.reserve();
        let pages = p.reserve();
        let tu = p.flate("", cmap.as_bytes());
        let mut fonts = String::new();
        let mut content = String::from("BT ");
        for k in 0..400 {
            let f = p.add(format!(
                "<< /Type /Font /Subtype /Type0 /BaseFont /F{k} /Encoding /Identity-H /ToUnicode {tu} 0 R >>"
            ));
            fonts.push_str(&format!("/F{k} {f} 0 R "));
            content.push_str(&format!("/F{k} 12 Tf <0001> Tj "));
        }
        content.push_str("ET");
        let cs = p.flate("", content.as_bytes());
        let page_obj = p.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << {fonts} >> >> /Contents {cs} 0 R >>"
        ));
        p.set(
            pages,
            format!("<< /Type /Pages /Kids [{page_obj} 0 R] /Count 1 >>"),
        );
        p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let pdf = p.finish(catalog, None);
        let r = test_ctx(|cx| run_page(&pdf, cx, |r, _, _| r));
        assert!(
            matches!(
                r,
                Err(MediaError::TooLarge {
                    what: "parsed_bytes",
                    ..
                })
            ),
            "{r:?}"
        );
    }

    /// The deadline is checked by the amount of operand data processed, not
    /// only every so many operators: interpretation stops soon after the
    /// deadline however large the operands are.
    #[test]
    fn deadline_is_checked_within_long_operands() {
        use std::time::{Duration, Instant};
        let s = "A".repeat(3_900_000);
        let pdf = pdf(&"/F Do ".repeat(3000), &format!("({s}) Tj"));
        let t = Instant::now();
        let deadline = crate::deadline::Deadline::after(Duration::from_secs(1));
        let r = crate::document::test_ctx_deadline(deadline, |cx| run_page(&pdf, cx, |r, _, _| r));
        assert!(
            matches!(r, Err(MediaError::DeadlineExceeded { .. })),
            "{r:?}"
        );
        assert!(t.elapsed() < Duration::from_secs(6), "{:?}", t.elapsed());
    }
}
