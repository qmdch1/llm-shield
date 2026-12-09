//! OCR with PaddleOCR PP-OCRv5 models (ONNX) on `tract` (pure Rust).
//!
//! * Detection: DBNet on the whole image (padded to a multiple of 32, no
//!   resampling), post-processed in [`det`].
//! * Recognition: SVTR-LCNet line recogniser, 48 px high crops, CTC greedy
//!   decoding ([`rec`]).
//!
//! The detector runs on tiles of at most `ocr.det_max_tile` pixels per
//! side (overlapping by 128 px, stitched at the middle of the overlaps):
//! its memory grows by ~180 bytes per input pixel (about 450 MB for a
//! 1568 x 1568 run, 780 MB for 2048 x 2048), so tiling bounds the memory
//! of one inspection whatever the image size.
//!
//! The ONNX graphs are parsed once into a typed model with symbolic input
//! sizes. Running a symbolic plan is about 2.5x slower than a plan
//! optimised for a concrete size, so concrete plans are compiled on demand
//! (det: per padded image size; rec: per width bucket) and kept in small
//! LRU caches. The engine is `Send + Sync`; plans run with `&self`, so the
//! detector tiles of all passes and the recogniser runs of a pass run in
//! parallel ([`pool`], `ocr.threads`).

pub(crate) mod bidi;
pub(crate) mod det;
pub(crate) mod passes;
pub(crate) mod pool;
pub(crate) mod rec;
pub(crate) mod select;

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tract_onnx::prelude::*;

use crate::config::{OcrConfig, OcrLanguage};
use crate::deadline::Deadline;
use crate::models::LoadedModels;
use crate::MediaError;
use det::{DetParams, TextBox};
use rec::{LineCrop, REC_H};

/// Width buckets of the recogniser (crops are right-padded to the next
/// bucket). The last one is the longest segment; longer lines are split.
const REC_BUCKETS: &[usize] = &[96, 160, 256, 320, 480, 640, 800, 960, 1280, 1600];
const REC_MAX_W: usize = 1600;
/// Longest rectified line before splitting (ratio ~ 200:1).
const REC_LINE_MAX: usize = 9600;
const DET_PLANS: usize = 4;
/// Overlap of detector tiles (pixels, multiple of 32): each kept pixel has
/// at least half of it as context on every side.
const DET_OVERLAP: usize = 128;

/// Tiles `(origin, size)` covering `len` (a multiple of 32) with sizes that
/// are multiples of 32, at most `max` (when `len > max`), overlapping by at
/// least [`DET_OVERLAP`].
fn tiles(len: usize, max: usize) -> Vec<(usize, usize)> {
    if len <= max {
        return vec![(0, len)];
    }
    let n = (len - DET_OVERLAP).div_ceil(max - DET_OVERLAP);
    let size = ((len + (n - 1) * DET_OVERLAP).div_ceil(n)).div_ceil(32) * 32;
    let size = size.min(len);
    (0..n).map(|i| (i * (len - size) / (n - 1), size)).collect()
}

/// Seam between two overlapping tiles: the middle of their overlap.
fn seam(a: (usize, usize), b: (usize, usize)) -> usize {
    (b.0 + a.0 + a.1) / 2
}
const REC_PLANS: usize = REC_BUCKETS.len();

/// Pixels the OCR runs on: RGB8 or 8-bit gray, row-major.
#[derive(Clone, Copy)]
pub(crate) struct OcrImage<'a> {
    data: &'a [u8],
    pub w: u32,
    pub h: u32,
    channels: usize,
}

impl<'a> OcrImage<'a> {
    pub fn rgb(data: &'a [u8], w: u32, h: u32) -> Self {
        debug_assert_eq!(data.len(), w as usize * h as usize * 3);
        Self {
            data,
            w,
            h,
            channels: 3,
        }
    }

    pub fn gray(data: &'a [u8], w: u32, h: u32) -> Self {
        debug_assert_eq!(data.len(), w as usize * h as usize);
        Self {
            data,
            w,
            h,
            channels: 1,
        }
    }

    #[inline]
    fn px(&self, x: usize, y: usize) -> [f32; 3] {
        let i = (y * self.w as usize + x) * self.channels;
        if self.channels == 1 {
            let v = f32::from(self.data[i]);
            [v, v, v]
        } else {
            [
                f32::from(self.data[i]),
                f32::from(self.data[i + 1]),
                f32::from(self.data[i + 2]),
            ]
        }
    }

    /// The colour of the `tw` x `th` tile at (`ox`, `oy`) of the
    /// edge-replicated image when every pixel of it has that colour.
    fn uniform(&self, ox: usize, oy: usize, tw: usize, th: usize) -> Option<[u8; 3]> {
        let (w, h) = (self.w as usize, self.h as usize);
        let (x0, x1) = (ox.min(w - 1), (ox + tw - 1).min(w - 1));
        let (y0, y1) = (oy.min(h - 1), (oy + th - 1).min(h - 1));
        let c = self.channels;
        let first = &self.data[(y0 * w + x0) * c..(y0 * w + x0 + 1) * c];
        for y in y0..=y1 {
            let row = &self.data[(y * w + x0) * c..(y * w + x1 + 1) * c];
            if !row.chunks_exact(c).all(|p| p == first) {
                return None;
            }
        }
        Some(if c == 1 {
            [first[0]; 3]
        } else {
            [first[0], first[1], first[2]]
        })
    }

    /// Bilinear sample at pixel-centre coordinates, edge-clamped.
    #[inline]
    pub fn bilinear(&self, x: f32, y: f32) -> [f32; 3] {
        let maxx = self.w as f32 - 1.0;
        let maxy = self.h as f32 - 1.0;
        let x = x.clamp(0.0, maxx);
        let y = y.clamp(0.0, maxy);
        let x0 = x.floor() as usize;
        let y0 = y.floor() as usize;
        let x1 = (x0 + 1).min(self.w as usize - 1);
        let y1 = (y0 + 1).min(self.h as usize - 1);
        let fx = x - x0 as f32;
        let fy = y - y0 as f32;
        let (a, b, c, d) = (
            self.px(x0, y0),
            self.px(x1, y0),
            self.px(x0, y1),
            self.px(x1, y1),
        );
        let mut o = [0f32; 3];
        for k in 0..3 {
            let top = a[k] + (b[k] - a[k]) * fx;
            let bot = c[k] + (d[k] - c[k]) * fx;
            o[k] = top + (bot - top) * fy;
        }
        o
    }
}

type Plan = Arc<TypedRunnableModel>;

fn tract_err(what: &str) -> impl Fn(TractError) -> MediaError + '_ {
    move |e| MediaError::Internal(format!("{what}: {e:#}"))
}

/// Concrete plans of one symbolic model, by input size.
struct PlanCache {
    what: &'static str,
    model: TypedModel,
    symbols: Vec<Symbol>,
    entries: Mutex<Vec<(Vec<i64>, Plan, u64)>>,
    capacity: usize,
    clock: AtomicU64,
}

impl PlanCache {
    fn get(&self, key: &[i64]) -> Result<Plan, MediaError> {
        let tick = self.clock.fetch_add(1, Ordering::Relaxed);
        {
            let mut e = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = e.iter_mut().find(|(k, _, _)| k == key) {
                entry.2 = tick;
                return Ok(entry.1.clone());
            }
        }
        // Compile outside the lock (tens of ms); a concurrent duplicate
        // compile is harmless.
        let subs: HashMap<Symbol, TDim> = self
            .symbols
            .iter()
            .cloned()
            .zip(key.iter().map(|&v| TDim::from(v)))
            .collect();
        let plan = self
            .model
            .set_symbols(&subs)
            .and_then(|m| m.into_optimized())
            .and_then(|m| m.into_runnable())
            .map_err(tract_err(self.what))?;
        let mut e = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if !e.iter().any(|(k, _, _)| k == key) {
            if e.len() >= self.capacity {
                if let Some(oldest) = e
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, x)| x.2)
                    .map(|(i, _)| i)
                {
                    e.swap_remove(oldest);
                }
            }
            e.push((key.to_vec(), plan.clone(), tick));
        }
        Ok(plan)
    }
}

/// Parses an ONNX model, drops the shape annotations of intermediate
/// values (their symbolic names conflict with ours) and fixes the input.
fn load_model(
    bytes: &[u8],
    what: &'static str,
    input: impl FnOnce(&SymbolScope) -> TractResult<(InferenceFact, Vec<Symbol>)>,
) -> Result<(TypedModel, Vec<Symbol>), MediaError> {
    let build = || -> TractResult<(TypedModel, Vec<Symbol>)> {
        let mut m = tract_onnx::onnx().model_for_read(&mut Cursor::new(bytes))?;
        for node in m.nodes_mut() {
            for o in node.outputs.iter_mut() {
                o.fact = InferenceFact::default();
            }
        }
        let (fact, syms) = input(&m.symbols)?;
        let m = m.with_input_fact(0, fact)?;
        let typed = m.into_typed()?.into_decluttered()?;
        Ok((typed, syms))
    };
    build().map_err(tract_err(what))
}

/// Detector coverage of one image ([`OcrEngine::det_layout`]).
#[derive(Debug, Clone)]
pub(crate) struct DetLayout {
    pub w: usize,
    pub h: usize,
    /// Padded size (multiples of 32); the probability map is `pw` x `ph`.
    pub pw: usize,
    pub ph: usize,
    pub tiles: Vec<DetTile>,
}

/// One detector tile: origin and size in the padded image, and the part
/// of it that is kept (`x0..x1`, `y0..y1`, between the seams).
#[derive(Debug, Clone, Copy)]
pub(crate) struct DetTile {
    pub ox: usize,
    pub oy: usize,
    pub tw: usize,
    pub th: usize,
    pub x0: usize,
    pub x1: usize,
    pub y0: usize,
    pub y1: usize,
}

/// Recognised line.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Recognized {
    pub text: String,
    pub confidence: f32,
}

/// One text-line recogniser (model plans and its dictionary).
struct Recognizer {
    plans: PlanCache,
    dict: Vec<String>,
    /// Output classes: blank + dictionary + space.
    classes: usize,
    /// Language of its registry role.
    language: OcrLanguage,
    /// Right-to-left script: its readings are in visual order and are
    /// reordered into logical order ([`bidi`]).
    rtl: bool,
}

pub(crate) struct OcrEngine {
    det: PlanCache,
    /// One per script group of `ocr.languages`
    /// ([`crate::models::recognizer_languages`]); every line is read by
    /// each (unless [`select::may_skip`]) and [`select::choose`] picks the
    /// reading.
    recs: Vec<Recognizer>,
    params: DetParams,
    min_confidence: f32,
    det_tile: usize,
    /// Uniform tiles already run through the detector, by (size, colour):
    /// whether every output probability stayed at or below the threshold.
    uniform: Mutex<Vec<(UniformKey, bool)>>,
}

/// Tile width, height and colour.
type UniformKey = (usize, usize, [u8; 3]);

/// Most uniform tile results remembered.
const UNIFORM_CACHE: usize = 64;

impl OcrEngine {
    pub fn new(models: &LoadedModels, cfg: &OcrConfig) -> Result<Self, MediaError> {
        let (det_model, det_syms) = load_model(&models.detector, "text detector", |s| {
            let h = s.sym("h");
            let w = s.sym("w");
            s.add_assertion("h>=1")?;
            s.add_assertion("w>=1")?;
            let shape = [1.to_dim(), 3.to_dim(), h.to_dim() * 32, w.to_dim() * 32];
            Ok((f32::fact(shape).into(), vec![h, w]))
        })?;
        let mut recs = Vec::with_capacity(models.recognizers.len());
        for r in &models.recognizers {
            let (rec_model, rec_syms) = load_model(&r.model, "text recognizer", |s| {
                let w = s.sym("w");
                s.add_assertion("w>=1")?;
                let shape = [1.to_dim(), 3.to_dim(), REC_H.to_dim(), w.to_dim()];
                Ok((f32::fact(shape).into(), vec![w]))
            })?;
            recs.push(Recognizer {
                plans: PlanCache {
                    what: "text recognizer",
                    model: rec_model,
                    symbols: rec_syms,
                    entries: Mutex::new(Vec::new()),
                    capacity: REC_PLANS,
                    clock: AtomicU64::new(0),
                },
                dict: r.dictionary.clone(),
                classes: r.dictionary.len() + 2,
                language: r.language,
                rtl: r.language.right_to_left(),
            });
        }
        let engine = Self {
            det: PlanCache {
                what: "text detector",
                model: det_model,
                symbols: det_syms,
                entries: Mutex::new(Vec::new()),
                capacity: DET_PLANS,
                clock: AtomicU64::new(0),
            },
            recs,
            params: DetParams {
                thresh: cfg.det_threshold,
                box_thresh: cfg.det_box_threshold,
                unclip_ratio: cfg.det_unclip_ratio,
                min_size: 3.0,
                max_candidates: 3000,
            },
            min_confidence: cfg.min_confidence,
            det_tile: (cfg.det_max_tile as usize / 32 * 32).max(256),
            uniform: Mutex::new(Vec::new()),
        };
        if engine.recs.is_empty() {
            return Err(MediaError::ModelsMissing {
                dir: Default::default(),
                problems: vec!["no text recognizer for the configured languages".into()],
            });
        }
        // Each dictionary must match its model's output classes (blank +
        // dictionary + space): a mismatch would decode garbage silently.
        for (ri, rec) in engine.recs.iter().enumerate() {
            let probe = engine.run_rec(
                ri,
                &LineCrop {
                    width: 96,
                    data: vec![0.0; 3 * REC_H * 96],
                },
            )?;
            if probe.1 != rec.classes {
                return Err(MediaError::ModelsMissing {
                    dir: Default::default(),
                    problems: vec![format!(
                        "recognizer {} has {} classes but its dictionary implies {}",
                        models.recognizers[ri].language.name(),
                        probe.1,
                        rec.classes
                    )],
                });
            }
        }
        Ok(engine)
    }

    /// Compiles the recogniser plans for every width bucket (otherwise
    /// compiled on first use, ~50 ms each).
    pub fn warm_up(&self) -> Result<(), MediaError> {
        for rec in &self.recs {
            for &b in REC_BUCKETS {
                rec.plans.get(&[b as i64])?;
            }
        }
        Ok(())
    }

    /// How the detector covers a `w` x `h` image: the image is padded
    /// (edge replicate) to a multiple of 32 (at least 64) and cut into
    /// overlapping tiles of at most `ocr.det_max_tile` pixels per side.
    pub fn det_layout(&self, w: u32, h: u32) -> DetLayout {
        let (w, h) = (w as usize, h as usize);
        let pw = w.div_ceil(32).max(2) * 32;
        let ph = h.div_ceil(32).max(2) * 32;
        let xs = tiles(pw, self.det_tile);
        let ys = tiles(ph, self.det_tile);
        let mut out = Vec::with_capacity(xs.len() * ys.len());
        for (yi, &(oy, th)) in ys.iter().enumerate() {
            for (xi, &(ox, tw)) in xs.iter().enumerate() {
                // Keep each tile's centre: seams fall in the middle of the
                // overlaps, where both tiles have context.
                let x0 = if xi == 0 {
                    0
                } else {
                    seam(xs[xi - 1], (ox, tw))
                };
                let x1 = if xi + 1 == xs.len() {
                    pw
                } else {
                    seam((ox, tw), xs[xi + 1])
                };
                let y0 = if yi == 0 {
                    0
                } else {
                    seam(ys[yi - 1], (oy, th))
                };
                let y1 = if yi + 1 == ys.len() {
                    ph
                } else {
                    seam((oy, th), ys[yi + 1])
                };
                out.push(DetTile {
                    ox,
                    oy,
                    tw,
                    th,
                    x0,
                    x1,
                    y0,
                    y1,
                });
            }
        }
        DetLayout {
            w,
            h,
            pw,
            tiles: out,
            ph,
        }
    }

    /// Text boxes from the stitched probability map of `layout`
    /// (coordinates of the image).
    pub fn boxes(&self, layout: &DetLayout, prob: &[f32]) -> Vec<TextBox> {
        det::boxes_from_prob(prob, layout.pw, layout.w, layout.h, &self.params)
    }

    /// Runs the detector on tile `t` of `img` and copies the kept part of
    /// the probabilities into `prob` (the stitched map, `layout.pw` wide).
    pub fn detect_tile_into(
        &self,
        img: &OcrImage<'_>,
        layout: &DetLayout,
        t: &DetTile,
        prob: &Mutex<Vec<f32>>,
    ) -> Result<(), MediaError> {
        // A tile of one colour gives the same output every time; once that
        // output is known to stay at or below the threshold (it carries no
        // text pixel, and pixels at or below the threshold are ignored by
        // the post-processing, like the zeros `prob` holds), the run is
        // skipped. Typical: flat backgrounds, and the local-contrast image
        // of textured photos (all white).
        let key = img.uniform(t.ox, t.oy, t.tw, t.th).map(|c| (t.tw, t.th, c));
        if let Some(k) = key {
            let known = self.uniform.lock().unwrap_or_else(|p| p.into_inner());
            if known.iter().any(|(kk, empty)| *kk == k && *empty) {
                return Ok(());
            }
        }
        let tile = self.detect_tile(img, t.ox, t.oy, t.tw, t.th)?;
        if let Some(k) = key {
            let empty = tile.iter().all(|&v| v <= self.params.thresh);
            let mut known = self.uniform.lock().unwrap_or_else(|p| p.into_inner());
            if !known.iter().any(|(kk, _)| *kk == k) {
                if known.len() >= UNIFORM_CACHE {
                    known.remove(0);
                }
                known.push((k, empty));
            }
        }
        let pw = layout.pw;
        let mut prob = prob.lock().unwrap_or_else(|p| p.into_inner());
        for y in t.y0..t.y1 {
            let src = (y - t.oy) * t.tw;
            prob[y * pw + t.x0..y * pw + t.x1]
                .copy_from_slice(&tile[src + t.x0 - t.ox..src + t.x1 - t.ox]);
        }
        Ok(())
    }

    /// Detector probabilities for the `tw` x `th` tile at (`ox`, `oy`) of
    /// the edge-replicated image.
    fn detect_tile(
        &self,
        img: &OcrImage<'_>,
        ox: usize,
        oy: usize,
        tw: usize,
        th: usize,
    ) -> Result<Vec<f32>, MediaError> {
        let (w, h) = (img.w as usize, img.h as usize);
        let plan = self.det.get(&[(th / 32) as i64, (tw / 32) as i64])?;
        // ImageNet mean/std, applied in BGR channel order as PaddleOCR does.
        const MEAN: [f32; 3] = [0.485, 0.456, 0.406];
        const STD: [f32; 3] = [0.229, 0.224, 0.225];
        let plane = th * tw;
        let mut input = vec![0f32; 3 * plane];
        for y in 0..th {
            let sy = (oy + y).min(h - 1);
            for x in 0..tw {
                let sx = (ox + x).min(w - 1);
                let [r, g, b] = img.px(sx, sy);
                let o = y * tw + x;
                input[o] = (b / 255.0 - MEAN[0]) / STD[0];
                input[plane + o] = (g / 255.0 - MEAN[1]) / STD[1];
                input[2 * plane + o] = (r / 255.0 - MEAN[2]) / STD[2];
            }
        }
        let t = tract_ndarray::Array4::from_shape_vec((1, 3, th, tw), input)
            .map_err(|e| MediaError::Internal(format!("det input: {e}")))?;
        let out = plan
            .run(tvec!(t.into_tensor().into()))
            .map_err(tract_err("text detector"))?;
        let view = out[0]
            .to_plain_array_view::<f32>()
            .map_err(tract_err("text detector output"))?;
        let prob = view
            .as_slice()
            .ok_or_else(|| MediaError::Internal("text detector output not contiguous".into()))?;
        if prob.len() != plane {
            return Err(MediaError::Internal(format!(
                "text detector output has {} values, expected {plane}",
                prob.len()
            )));
        }
        Ok(prob.to_vec())
    }

    /// Runs the recogniser on one crop (padded to its bucket). Returns the
    /// probabilities, class count and valid time steps.
    fn run_rec(&self, ri: usize, crop: &LineCrop) -> Result<(Vec<f32>, usize, usize), MediaError> {
        let bucket = REC_BUCKETS
            .iter()
            .copied()
            .find(|&b| b >= crop.width)
            .unwrap_or(REC_MAX_W);
        let plan = self.recs[ri].plans.get(&[bucket as i64])?;
        let mut input = vec![0f32; 3 * REC_H * bucket];
        for c in 0..3 {
            for y in 0..REC_H {
                let src = (c * REC_H + y) * crop.width;
                let dst = (c * REC_H + y) * bucket;
                input[dst..dst + crop.width].copy_from_slice(&crop.data[src..src + crop.width]);
            }
        }
        let t = tract_ndarray::Array4::from_shape_vec((1, 3, REC_H, bucket), input)
            .map_err(|e| MediaError::Internal(format!("rec input: {e}")))?;
        let out = plan
            .run(tvec!(t.into_tensor().into()))
            .map_err(tract_err("text recognizer"))?;
        let shape = out[0].shape().to_vec();
        if shape.len() != 3 || shape[0] != 1 {
            return Err(MediaError::Internal(format!(
                "text recognizer output shape {shape:?}"
            )));
        }
        let (steps, classes) = (shape[1], shape[2]);
        let probs: Vec<f32> = out[0]
            .to_plain_array_view::<f32>()
            .map_err(tract_err("text recognizer output"))?
            .iter()
            .copied()
            .collect();
        // Time steps covering the real (unpadded) width.
        let valid = (crop.width * steps).div_ceil(bucket).min(steps);
        Ok((probs, classes, valid))
    }

    /// Reads `crop` with the recognisers in order and chooses among their
    /// readings ([`select::choose`]); a recogniser that cannot change the
    /// outcome after a confident native reading is not run
    /// ([`select::may_skip`]).
    fn rec_crop(&self, crop: LineCrop, deadline: Deadline) -> Result<Recognized, MediaError> {
        let segs = rec::split_long(crop, REC_MAX_W);
        let mut readings: Vec<(OcrLanguage, Recognized)> = Vec::with_capacity(self.recs.len());
        // Index of the most confident native reading so far.
        let mut best: Option<usize> = None;
        for (ri, rec) in self.recs.iter().enumerate() {
            if let Some(b) = best {
                let (bl, br) = &readings[b];
                if select::may_skip(rec.language, *bl, br) {
                    continue;
                }
            }
            let r = self.rec_segments(ri, &segs, deadline)?;
            if select::is_native(rec.language, &r)
                && best.is_none_or(|b| r.confidence > readings[b].1.confidence)
            {
                best = Some(readings.len());
            }
            readings.push((rec.language, r));
        }
        Ok(select::choose(readings))
    }

    /// Reads the segments of one line with recogniser `ri` (in logical
    /// order: segments are left to right, so a right-to-left reading is
    /// reordered once the whole line is assembled).
    fn rec_segments(
        &self,
        ri: usize,
        segs: &[(LineCrop, bool)],
        deadline: Deadline,
    ) -> Result<Recognized, MediaError> {
        let rec = &self.recs[ri];
        let mut text = String::new();
        let mut conf_sum = 0f32;
        let mut chars = 0usize;
        for (seg, space) in segs {
            deadline.check("ocr:rec")?;
            let (probs, classes, valid) = self.run_rec(ri, seg)?;
            if classes != rec.classes {
                return Err(MediaError::Internal(
                    "recognizer class count changed".into(),
                ));
            }
            let (t, c) = rec::ctc_decode(&probs, valid, classes, &rec.dict);
            if t.is_empty() {
                continue;
            }
            if *space && !text.is_empty() {
                text.push(' ');
            }
            let n = t.chars().count();
            conf_sum += c * n as f32;
            chars += n;
            text.push_str(&t);
        }
        if rec.rtl {
            text = bidi::visual_to_logical(&text);
        }
        Ok(Recognized {
            confidence: if chars == 0 {
                0.0
            } else {
                conf_sum / chars as f32
            },
            text,
        })
    }

    /// Recognises the text in box `b` of `img`. Vertical boxes are read in
    /// both 90-degree rotations, and low-confidence lines also upside down;
    /// the best reading wins.
    pub fn recognize(
        &self,
        img: &OcrImage<'_>,
        b: &TextBox,
        deadline: Deadline,
    ) -> Result<Recognized, MediaError> {
        let [tl, tr, br, bl] = b.quad;
        let len = |p: [f32; 2], q: [f32; 2]| ((q[0] - p[0]).powi(2) + (q[1] - p[1]).powi(2)).sqrt();
        let bw = len(tl, tr).max(len(bl, br));
        let bh = len(tl, bl).max(len(tr, br));
        // (top-left, top-right, bottom-left) of the reading frame.
        let orientations: Vec<[[f32; 2]; 3]> = if bh >= 1.5 * bw {
            vec![[tr, br, tl], [bl, tl, br]]
        } else {
            vec![[tl, tr, bl]]
        };
        let mut best: Option<Recognized> = None;
        for [a, bb, d] in orientations {
            let crop = rec::rectify(img, a, bb, d, REC_LINE_MAX);
            let r = self.rec_crop(crop, deadline)?;
            if best.as_ref().is_none_or(|x| r.confidence > x.confidence) {
                best = Some(r);
            }
        }
        let mut best = best.unwrap_or(Recognized {
            text: String::new(),
            confidence: 0.0,
        });
        if bh < 1.5 * bw && best.confidence < self.min_confidence + 0.2 {
            // Upside down.
            let crop = rec::rectify(img, br, bl, tr, REC_LINE_MAX);
            let r = self.rec_crop(crop, deadline)?;
            if r.confidence > best.confidence + 0.05 {
                best = r;
            }
        }
        Ok(best)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_tiles() {
        let mut px = vec![200u8; 100 * 60];
        let img = OcrImage::gray(&px, 100, 60);
        // Tiles reaching past the image use the replicated edge.
        assert_eq!(img.uniform(0, 0, 128, 64), Some([200; 3]));
        assert_eq!(img.uniform(64, 32, 64, 64), Some([200; 3]));
        px[59 * 100 + 99] = 201;
        let img = OcrImage::gray(&px, 100, 60);
        assert_eq!(img.uniform(0, 0, 64, 32), Some([200; 3]));
        assert_eq!(img.uniform(64, 32, 64, 64), None);
        let rgb: Vec<u8> = (0..40 * 40).flat_map(|_| [1u8, 2, 3]).collect();
        assert_eq!(
            OcrImage::rgb(&rgb, 40, 40).uniform(0, 0, 64, 64),
            Some([1, 2, 3])
        );
    }

    #[test]
    fn tiles_cover_with_overlap() {
        assert_eq!(tiles(640, 1024), vec![(0, 640)]);
        for len in [1056usize, 1568, 2048, 3136, 4096] {
            for max in [512usize, 1024] {
                let t = tiles(len, max);
                assert_eq!(t[0].0, 0);
                let last = t[t.len() - 1];
                assert_eq!(last.0 + last.1, len, "{len} {max} {t:?}");
                for &(o, s) in &t {
                    assert!(s <= max && s % 32 == 0, "{len} {max} {t:?}");
                    assert!(o + s <= len);
                }
                for p in t.windows(2) {
                    assert!(p[0].0 + p[0].1 >= p[1].0 + DET_OVERLAP, "{len} {max} {t:?}");
                    let m = seam(p[0], p[1]);
                    assert!(
                        m >= p[1].0 + DET_OVERLAP / 2 && m + DET_OVERLAP / 2 <= p[0].0 + p[0].1
                    );
                }
            }
        }
    }
}
