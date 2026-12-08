//! OCR with PaddleOCR PP-OCRv5 models (ONNX) on `tract` (pure Rust).
//!
//! * Detection: DBNet on the whole image (padded to a multiple of 32, no
//!   resampling), post-processed in [`det`].
//! * Recognition: SVTR-LCNet line recogniser, 48 px high crops, CTC greedy
//!   decoding ([`rec`]).
//!
//! The ONNX graphs are parsed once into a typed model with symbolic input
//! sizes. Running a symbolic plan is about 2.5x slower than a plan
//! optimised for a concrete size, so concrete plans are compiled on demand
//! (det: per padded image size; rec: per width bucket) and kept in small
//! LRU caches. The engine is `Send + Sync`; plans run with `&self`.

pub(crate) mod det;
pub(crate) mod passes;
pub(crate) mod rec;

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tract_onnx::prelude::*;

use crate::config::OcrConfig;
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

/// Recognised line.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Recognized {
    pub text: String,
    pub confidence: f32,
}

pub(crate) struct OcrEngine {
    det: PlanCache,
    rec: PlanCache,
    dict: Vec<String>,
    classes: usize,
    params: DetParams,
    min_confidence: f32,
}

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
        let (rec_model, rec_syms) = load_model(&models.recognizer, "text recognizer", |s| {
            let w = s.sym("w");
            s.add_assertion("w>=1")?;
            let shape = [1.to_dim(), 3.to_dim(), REC_H.to_dim(), w.to_dim()];
            Ok((f32::fact(shape).into(), vec![w]))
        })?;
        let engine = Self {
            det: PlanCache {
                what: "text detector",
                model: det_model,
                symbols: det_syms,
                entries: Mutex::new(Vec::new()),
                capacity: DET_PLANS,
                clock: AtomicU64::new(0),
            },
            rec: PlanCache {
                what: "text recognizer",
                model: rec_model,
                symbols: rec_syms,
                entries: Mutex::new(Vec::new()),
                capacity: REC_PLANS,
                clock: AtomicU64::new(0),
            },
            dict: models.dictionary.clone(),
            classes: models.dictionary.len() + 2,
            params: DetParams {
                thresh: cfg.det_threshold,
                box_thresh: cfg.det_box_threshold,
                unclip_ratio: cfg.det_unclip_ratio,
                min_size: 3.0,
                max_candidates: 3000,
            },
            min_confidence: cfg.min_confidence,
        };
        // The dictionary must match the model's output classes (blank +
        // dictionary + space): a mismatch would decode garbage silently.
        let probe = engine.run_rec(&LineCrop {
            width: 96,
            data: vec![0.0; 3 * REC_H * 96],
        })?;
        if probe.1 != engine.classes {
            return Err(MediaError::ModelsMissing {
                dir: Default::default(),
                problems: vec![format!(
                    "recognizer has {} classes but the dictionary implies {}",
                    probe.1, engine.classes
                )],
            });
        }
        Ok(engine)
    }

    /// Compiles the recogniser plans for every width bucket (otherwise
    /// compiled on first use, ~50 ms each).
    pub fn warm_up(&self) -> Result<(), MediaError> {
        for &b in REC_BUCKETS {
            self.rec.get(&[b as i64])?;
        }
        Ok(())
    }

    /// Text boxes in `img` (coordinates of `img`).
    pub fn detect(
        &self,
        img: &OcrImage<'_>,
        deadline: Deadline,
    ) -> Result<Vec<TextBox>, MediaError> {
        deadline.check("ocr:det")?;
        let (w, h) = (img.w as usize, img.h as usize);
        // Pad (edge replicate) to a multiple of 32, at least 64.
        let pw = w.div_ceil(32).max(2) * 32;
        let ph = h.div_ceil(32).max(2) * 32;
        let plan = self.det.get(&[(ph / 32) as i64, (pw / 32) as i64])?;
        deadline.check("ocr:det")?;
        // ImageNet mean/std, applied in BGR channel order as PaddleOCR does.
        const MEAN: [f32; 3] = [0.485, 0.456, 0.406];
        const STD: [f32; 3] = [0.229, 0.224, 0.225];
        let mut input = vec![0f32; 3 * ph * pw];
        let plane = ph * pw;
        for y in 0..ph {
            let sy = y.min(h - 1);
            for x in 0..pw {
                let sx = x.min(w - 1);
                let [r, g, b] = img.px(sx, sy);
                let o = y * pw + x;
                input[o] = (b / 255.0 - MEAN[0]) / STD[0];
                input[plane + o] = (g / 255.0 - MEAN[1]) / STD[1];
                input[2 * plane + o] = (r / 255.0 - MEAN[2]) / STD[2];
            }
        }
        let t = tract_ndarray::Array4::from_shape_vec((1, 3, ph, pw), input)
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
        Ok(det::boxes_from_prob(prob, pw, w, h, &self.params))
    }

    /// Runs the recogniser on one crop (padded to its bucket). Returns the
    /// probabilities, class count and valid time steps.
    fn run_rec(&self, crop: &LineCrop) -> Result<(Vec<f32>, usize, usize), MediaError> {
        let bucket = REC_BUCKETS
            .iter()
            .copied()
            .find(|&b| b >= crop.width)
            .unwrap_or(REC_MAX_W);
        let plan = self.rec.get(&[bucket as i64])?;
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

    fn rec_crop(&self, crop: LineCrop, deadline: Deadline) -> Result<Recognized, MediaError> {
        let mut text = String::new();
        let mut conf_sum = 0f32;
        let mut chars = 0usize;
        for (seg, space) in rec::split_long(crop, REC_MAX_W) {
            deadline.check("ocr:rec")?;
            let (probs, classes, valid) = self.run_rec(&seg)?;
            if classes != self.classes {
                return Err(MediaError::Internal(
                    "recognizer class count changed".into(),
                ));
            }
            let (t, c) = rec::ctc_decode(&probs, valid, classes, &self.dict);
            if t.is_empty() {
                continue;
            }
            if space && !text.is_empty() {
                text.push(' ');
            }
            let n = t.chars().count();
            conf_sum += c * n as f32;
            chars += n;
            text.push_str(&t);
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
