//! Text-line recognition helpers: rectifying a (rotated) box into the
//! recogniser's 48-pixel-high input, splitting very long lines, and CTC
//! greedy decoding with the model's character dictionary.

use super::OcrImage;

/// Recogniser input height (PP-OCRv5).
pub(crate) const REC_H: usize = 48;

/// One rectified line crop, normalised to the recogniser's input range,
/// planar BGR (3 x 48 x width).
pub(crate) struct LineCrop {
    pub width: usize,
    pub data: Vec<f32>,
}

impl LineCrop {
    /// Columns `[a, b)` as a new crop.
    pub fn slice(&self, a: usize, b: usize) -> LineCrop {
        let nw = b - a;
        let mut data = vec![0f32; 3 * REC_H * nw];
        for c in 0..3 {
            for y in 0..REC_H {
                let src = (c * REC_H + y) * self.width;
                let dst = (c * REC_H + y) * nw;
                data[dst..dst + nw].copy_from_slice(&self.data[src + a..src + b]);
            }
        }
        LineCrop { width: nw, data }
    }

    /// Ink per column: luminance spread over the rows (text columns vary,
    /// gaps between words are flat).
    pub fn column_ink(&self) -> Vec<f32> {
        (0..self.width)
            .map(|x| {
                let (mut lo, mut hi) = (f32::MAX, f32::MIN);
                for y in 0..REC_H {
                    let v = self.data[y * self.width + x]
                        + self.data[(REC_H + y) * self.width + x]
                        + self.data[(2 * REC_H + y) * self.width + x];
                    lo = lo.min(v);
                    hi = hi.max(v);
                }
                hi - lo
            })
            .collect()
    }
}

/// Samples the parallelogram `a` (top-left), `b` (top-right), `d`
/// (bottom-left) of `img` into a crop of height [`REC_H`], keeping the
/// aspect ratio. Uses bilinear sampling with up to 4x4 supersampling when
/// shrinking.
pub(crate) fn rectify(
    img: &OcrImage<'_>,
    a: [f32; 2],
    b: [f32; 2],
    d: [f32; 2],
    max_w: usize,
) -> LineCrop {
    let len = |p: [f32; 2], q: [f32; 2]| ((q[0] - p[0]).powi(2) + (q[1] - p[1]).powi(2)).sqrt();
    let lw = len(a, b).max(1.0);
    let lh = len(a, d).max(1.0);
    let width = ((REC_H as f32 * lw / lh).round() as usize).clamp(8, max_w);
    let ss = ((lh / REC_H as f32).ceil() as usize).clamp(1, 4);
    let (ux, uy) = ((b[0] - a[0]) / width as f32, (b[1] - a[1]) / width as f32);
    let (vx, vy) = ((d[0] - a[0]) / REC_H as f32, (d[1] - a[1]) / REC_H as f32);
    let mut data = vec![0f32; 3 * REC_H * width];
    let inv = 1.0 / (ss * ss) as f32;
    for y in 0..REC_H {
        for x in 0..width {
            let mut acc = [0f32; 3];
            for sy in 0..ss {
                for sx in 0..ss {
                    let fu = x as f32 + (sx as f32 + 0.5) / ss as f32;
                    let fv = y as f32 + (sy as f32 + 0.5) / ss as f32;
                    let px = a[0] + ux * fu + vx * fv - 0.5;
                    let py = a[1] + uy * fu + vy * fv - 0.5;
                    let p = img.bilinear(px, py);
                    acc[0] += p[0];
                    acc[1] += p[1];
                    acc[2] += p[2];
                }
            }
            // Planar BGR, (v / 255 - 0.5) / 0.5.
            for (c, rgb_idx) in [(0usize, 2usize), (1, 1), (2, 0)] {
                data[(c * REC_H + y) * width + x] = acc[rgb_idx] * inv / 127.5 - 1.0;
            }
        }
    }
    LineCrop { width, data }
}

/// Whether the box shows ink in `enh` that `base` lacks: the box is
/// rectified in both images (at 24 px height), each crop is binarised by
/// its deviation from its own median luminance (polarity-free), and the
/// enhanced ink pixels without base ink within `tol` pixels are counted;
/// the box differs when they are at least `ratio` of the enhanced ink.
/// `base_box` and `enh_box` are the same box in each image's coordinates.
pub(crate) fn ink_differs(
    base: &OcrImage<'_>,
    enh: &OcrImage<'_>,
    base_box: &super::det::TextBox,
    enh_box: &super::det::TextBox,
    tol: usize,
    ratio: f32,
) -> bool {
    const H: usize = 24;
    let mask = |img: &OcrImage<'_>, q: &[[f32; 2]; 4]| -> (Vec<bool>, usize) {
        let [a, b, _, d] = *q;
        let len = |p: [f32; 2], r: [f32; 2]| ((r[0] - p[0]).powi(2) + (r[1] - p[1]).powi(2)).sqrt();
        let w = ((H as f32 * len(a, b) / len(a, d).max(1.0)).round() as usize).clamp(4, 2048);
        let mut lum = Vec::with_capacity(w * H);
        for y in 0..H {
            for x in 0..w {
                let fu = (x as f32 + 0.5) / w as f32;
                let fv = (y as f32 + 0.5) / H as f32;
                let px = a[0] + (b[0] - a[0]) * fu + (d[0] - a[0]) * fv - 0.5;
                let py = a[1] + (b[1] - a[1]) * fu + (d[1] - a[1]) * fv - 0.5;
                let p = img.bilinear(px, py);
                lum.push((p[0] + p[1] + p[2]) / 3.0);
            }
        }
        let mut sorted = lum.clone();
        sorted.sort_by(f32::total_cmp);
        let med = sorted[sorted.len() / 2];
        let mut dev: Vec<f32> = lum.iter().map(|v| (v - med).abs()).collect();
        let mut sd = dev.clone();
        sd.sort_by(f32::total_cmp);
        let mad = sd[sd.len() / 2];
        let t = (3.0 * mad).max(24.0);
        dev.iter_mut().for_each(|v| *v -= t);
        (dev.iter().map(|&v| v > 0.0).collect(), w)
    };
    let (mb, wb) = mask(base, &base_box.quad);
    let (me, we) = mask(enh, &enh_box.quad);
    if wb != we {
        return true;
    }
    let mut ink = 0usize;
    let mut extra = 0usize;
    for y in 0..H {
        for x in 0..we {
            if !me[y * we + x] {
                continue;
            }
            ink += 1;
            let near = (y.saturating_sub(tol)..(y + tol + 1).min(H)).any(|yy| {
                (x.saturating_sub(tol)..(x + tol + 1).min(wb)).any(|xx| mb[yy * wb + xx])
            });
            if !near {
                extra += 1;
            }
        }
    }
    extra >= 12 && extra as f32 >= ratio * ink as f32
}

/// Splits a crop wider than `max_w` at the flattest columns near evenly
/// spaced cut points. Returns `(segment, joined_with_space_before)` pairs.
pub(crate) fn split_long(crop: LineCrop, max_w: usize) -> Vec<(LineCrop, bool)> {
    if crop.width <= max_w {
        return vec![(crop, false)];
    }
    let ink = crop.column_ink();
    // Ink summed over a window of +-REC_H/6 columns: its minimum lies in the
    // middle of the widest gap rather than at a gap's first column.
    let k = REC_H / 6;
    let smooth: Vec<f32> = (0..crop.width)
        .map(|i| {
            ink[i.saturating_sub(k)..(i + k + 1).min(crop.width)]
                .iter()
                .sum()
        })
        .collect();
    let n = crop.width.div_ceil(max_w * 9 / 10);
    let mut cuts = vec![0usize];
    for k in 1..n {
        let target = k * crop.width / n;
        let lo = target
            .saturating_sub(REC_H * 2)
            .max(cuts[cuts.len() - 1] + REC_H);
        let hi = (target + REC_H * 2).min(crop.width - REC_H);
        if lo >= hi {
            cuts.push(target);
            continue;
        }
        let best = (lo..hi)
            .min_by(|&i, &j| smooth[i].total_cmp(&smooth[j]))
            .unwrap_or(target);
        cuts.push(best);
    }
    cuts.push(crop.width);
    // Every segment must fit; force extra cuts where the search could not.
    let mut fixed = vec![0usize];
    for &c in &cuts[1..] {
        while c - fixed[fixed.len() - 1] > max_w {
            let last = fixed[fixed.len() - 1];
            fixed.push(last + max_w);
        }
        fixed.push(c);
    }
    let flat = ink.iter().copied().fold(f32::MAX, f32::min) + 0.15;
    fixed
        .windows(2)
        .filter(|w| w[1] > w[0])
        .map(|w| {
            // A cut inside a run of flat columns is a word gap.
            let gap = w[0] > 0 && {
                let a = w[0].saturating_sub(k);
                let b = (w[0] + k + 1).min(crop.width);
                ink[a..b].iter().all(|&v| v <= flat)
            };
            (crop.slice(w[0], w[1]), gap)
        })
        .collect()
}

/// CTC greedy decoding over `t` time steps of `c` class probabilities.
/// Class 0 is the blank, `1..=dict.len()` the dictionary, `dict.len() + 1`
/// a space. Returns the text and the mean probability of its characters.
pub(crate) fn ctc_decode(probs: &[f32], t: usize, c: usize, dict: &[String]) -> (String, f32) {
    let mut text = String::new();
    let mut conf_sum = 0f32;
    let mut n = 0usize;
    let mut prev = 0usize;
    for step in 0..t {
        let row = &probs[step * c..(step + 1) * c];
        let (idx, p) = row
            .iter()
            .copied()
            .enumerate()
            .fold(
                (0usize, f32::MIN),
                |acc, (i, v)| if v > acc.1 { (i, v) } else { acc },
            );
        if idx != 0 && idx != prev {
            if idx <= dict.len() {
                text.push_str(&dict[idx - 1]);
            } else {
                text.push(' ');
            }
            conf_sum += p;
            n += 1;
        }
        prev = idx;
    }
    let conf = if n == 0 { 0.0 } else { conf_sum / n as f32 };
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    (text, conf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctc_collapses_and_skips_blank() {
        let dict: Vec<String> = ["a", "b"].iter().map(|s| s.to_string()).collect();
        // classes: blank, a, b, space
        let rows = [
            [0.1, 0.8, 0.05, 0.05],  // a
            [0.1, 0.8, 0.05, 0.05],  // a (repeat)
            [0.9, 0.05, 0.03, 0.02], // blank
            [0.1, 0.7, 0.1, 0.1],    // a
            [0.1, 0.1, 0.1, 0.7],    // space
            [0.1, 0.1, 0.6, 0.2],    // b
        ];
        let flat: Vec<f32> = rows.iter().flatten().copied().collect();
        let (t, conf) = ctc_decode(&flat, 6, 4, &dict);
        assert_eq!(t, "aa b");
        assert!((conf - (0.8 + 0.7 + 0.7 + 0.6) / 4.0).abs() < 1e-5);
    }

    #[test]
    fn rectify_axis_aligned_and_split() {
        let (w, h) = (400u32, 20u32);
        let mut px = vec![255u8; (w * h) as usize];
        // Two "words" separated by a gap.
        for y in 5..15 {
            for x in (20..180).chain(220..380) {
                if x % 6 < 3 {
                    px[(y * w + x) as usize] = 0;
                }
            }
        }
        let img = OcrImage::gray(&px, w, h);
        let crop = rectify(&img, [0.0, 0.0], [400.0, 0.0], [0.0, 20.0], 4000);
        assert_eq!(crop.width, 960);
        let parts = split_long(crop, 640);
        assert_eq!(parts.len(), 2);
        assert!(parts.iter().all(|(c, _)| c.width <= 640));
        assert!(parts[1].1, "cut should fall in the word gap");
    }
}
