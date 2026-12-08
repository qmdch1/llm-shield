//! Image variants for the hidden-text OCR passes. All take the forwarded
//! RGB8 pixels and return 8-bit grayscale (the OCR models read luminance
//! structure; colour adds nothing once the contrast is amplified).

use crate::deadline::Deadline;
use crate::MediaError;

/// Luminance with 8 fractional bits (Rec. 601 weights x 256), so that a
/// one-level difference in a single channel still yields distinct values.
fn luma16(rgb: &[u8]) -> Vec<u16> {
    rgb.as_chunks::<3>()
        .0
        .iter()
        .map(|p| {
            // 0.299, 0.587, 0.114 in 1/256 steps of a 0..=65280 range.
            let v = 299 * u32::from(p[0]) + 587 * u32::from(p[1]) + 114 * u32::from(p[2]);
            (v * 256 / 1000) as u16
        })
        .collect()
}

/// Global histogram equalisation of the luminance (65 536 bins), with the
/// polarity normalised to a light background (the detector reads dark text
/// on light best). In an image that is mostly one background level, text
/// one level away from it is mapped to the opposite end of the range.
pub(crate) fn equalize(rgb: &[u8]) -> Vec<u8> {
    let mut e = equalize_raw(rgb);
    let mut sorted_hist = [0u32; 256];
    for &v in &e {
        sorted_hist[usize::from(v)] += 1;
    }
    let half = e.len() as u32 / 2;
    let mut run = 0u32;
    let median = sorted_hist
        .iter()
        .position(|&c| {
            run += c;
            run > half
        })
        .unwrap_or(255);
    if median < 128 {
        for v in &mut e {
            *v = 255 - *v;
        }
    }
    e
}

fn equalize_raw(rgb: &[u8]) -> Vec<u8> {
    let y = luma16(rgb);
    let mut hist = vec![0u32; 65536];
    for &v in &y {
        hist[usize::from(v)] += 1;
    }
    let total = y.len() as u64;
    let mut cdf = vec![0u32; 65536];
    let mut run = 0u64;
    let mut cdf_min = None;
    for (i, &c) in hist.iter().enumerate() {
        run += u64::from(c);
        cdf[i] = run as u32;
        if c > 0 && cdf_min.is_none() {
            cdf_min = Some(run);
        }
    }
    let cdf_min = cdf_min.unwrap_or(0);
    let denom = total.saturating_sub(cdf_min).max(1) as f64;
    y.iter()
        .map(|&v| {
            let c = u64::from(cdf[usize::from(v)]).saturating_sub(cdf_min) as f64;
            (c / denom * 255.0).round().clamp(0.0, 255.0) as u8
        })
        .collect()
}

pub(crate) fn invert(gray: &[u8]) -> Vec<u8> {
    gray.iter().map(|&v| 255 - v).collect()
}

/// Per-channel local contrast normalisation: for every channel the
/// deviation from the local mean (box of `2r+1`) is divided by the local
/// standard deviation (and faded out where the neighbourhood is textured);
/// the largest deviation over the channels is drawn dark on white. Text whose colour differs from its surroundings by a
/// single level, or in a single channel, becomes black-on-white.
pub(crate) fn local_contrast(
    rgb: &[u8],
    w: u32,
    h: u32,
    r: u32,
    deadline: Deadline,
) -> Result<Vec<u8>, MediaError> {
    let (w, h) = (w as usize, h as usize);
    let r = r as usize;
    let mut score = vec![0f32; w * h];
    let iw = w + 1;
    let mut sum = vec![0u32; iw * (h + 1)];
    let mut sq = vec![0u64; iw * (h + 1)];
    for c in 0..3 {
        deadline.check("ocr:enhance")?;
        for y in 0..h {
            let mut rs = 0u32;
            let mut rq = 0u64;
            for x in 0..w {
                let v = u32::from(rgb[(y * w + x) * 3 + c]);
                rs += v;
                rq += u64::from(v * v);
                sum[(y + 1) * iw + x + 1] = sum[y * iw + x + 1] + rs;
                sq[(y + 1) * iw + x + 1] = sq[y * iw + x + 1] + rq;
            }
        }
        for y in 0..h {
            if y % 128 == 0 {
                deadline.check("ocr:enhance")?;
            }
            let y0 = y.saturating_sub(r);
            let y1 = (y + r + 1).min(h);
            for x in 0..w {
                let x0 = x.saturating_sub(r);
                let x1 = (x + r + 1).min(w);
                let n = ((y1 - y0) * (x1 - x0)) as f64;
                let s = f64::from(sum[y1 * iw + x1] + sum[y0 * iw + x0])
                    - f64::from(sum[y0 * iw + x1])
                    - f64::from(sum[y1 * iw + x0]);
                let q = (sq[y1 * iw + x1] + sq[y0 * iw + x0]) as f64
                    - sq[y0 * iw + x1] as f64
                    - sq[y1 * iw + x0] as f64;
                let mean = s / n;
                let var = (q / n - mean * mean).max(0.0);
                let v = f64::from(rgb[(y * w + x) * 3 + c]);
                let sd = var.sqrt();
                // Near-flat neighbourhoods only: hidden text sits one or
                // two levels off a flat background; in textured areas
                // (std >= 8 levels) everything visible is the base pass's
                // job and amplifying the texture only breeds false text.
                let flat = ((8.0 - sd) / 6.0).clamp(0.0, 1.0);
                let z = ((v - mean).abs() / (sd + 0.5) * flat) as f32;
                let o = &mut score[y * w + x];
                if z > *o {
                    *o = z;
                }
            }
        }
    }
    // Gain from the 99th percentile of the scores: where the strongest
    // structure is faint text one level off the background, it is drawn
    // black; where visible text or texture dominate, the gain stays
    // moderate so noise does not drown everything.
    let mut hist = [0u32; 512];
    for &z in &score {
        hist[((z * 32.0) as usize).min(511)] += 1;
    }
    let target = (score.len() as u64 * 99 / 100) as u32;
    let mut run = 0u32;
    let mut p99 = 0f32;
    for (i, &c) in hist.iter().enumerate() {
        run += c;
        if run >= target {
            p99 = i as f32 / 32.0;
            break;
        }
    }
    let gain = (220.0 / p99.max(0.75)).clamp(40.0, 300.0);
    Ok(score
        .iter()
        .map(|&z| (255.0 - z * gain).round().clamp(0.0, 255.0) as u8)
        .collect())
}

/// 2x bilinear upscale of RGB8 (for the small-text pass).
pub(crate) fn upscale2x(rgb: &[u8], w: u32, h: u32) -> Vec<u8> {
    let (w, h) = (w as usize, h as usize);
    let (ow, oh) = (w * 2, h * 2);
    let mut out = vec![0u8; ow * oh * 3];
    for oy in 0..oh {
        let sy = ((oy as f32 + 0.5) / 2.0 - 0.5).max(0.0);
        let y0 = (sy as usize).min(h - 1);
        let y1 = (y0 + 1).min(h - 1);
        let fy = sy - y0 as f32;
        for ox in 0..ow {
            let sx = ((ox as f32 + 0.5) / 2.0 - 0.5).max(0.0);
            let x0 = (sx as usize).min(w - 1);
            let x1 = (x0 + 1).min(w - 1);
            let fx = sx - x0 as f32;
            for c in 0..3 {
                let p = |x: usize, y: usize| f32::from(rgb[(y * w + x) * 3 + c]);
                let top = p(x0, y0) * (1.0 - fx) + p(x1, y0) * fx;
                let bot = p(x0, y1) * (1.0 - fx) + p(x1, y1) * fx;
                out[(oy * ow + ox) * 3 + c] = (top * (1.0 - fy) + bot * fy).round() as u8;
            }
        }
    }
    out
}

/// Spread (10th to 90th percentile) of the luminance inside a box of the
/// forwarded image: how visible content in that box is to a human.
pub(crate) fn box_contrast(rgb: &[u8], w: u32, bbox: [u32; 4]) -> u8 {
    let [x, y, bw, bh] = bbox;
    let mut hist = [0u32; 256];
    let mut n = 0u32;
    let h = (rgb.len() / 3) as u32 / w.max(1);
    for yy in y..(y + bh).min(h) {
        for xx in x..(x + bw).min(w) {
            let i = (yy * w + xx) as usize * 3;
            let l = (299 * u32::from(rgb[i])
                + 587 * u32::from(rgb[i + 1])
                + 114 * u32::from(rgb[i + 2]))
                / 1000;
            hist[l as usize] += 1;
            n += 1;
        }
    }
    if n == 0 {
        return 0;
    }
    let pct = |p: u32| -> u8 {
        let target = (n * p).div_ceil(100).max(1);
        let mut run = 0;
        for (i, &c) in hist.iter().enumerate() {
            run += c;
            if run >= target {
                return i as u8;
            }
        }
        255
    };
    pct(90).saturating_sub(pct(10))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn equalize_separates_one_level() {
        // 254 text on 255 background.
        let mut rgb = vec![255u8; 30 * 3];
        for p in rgb.as_chunks_mut::<3>().0.iter_mut().take(5) {
            p.copy_from_slice(&[254, 254, 254]);
        }
        let e = equalize(&rgb);
        assert_eq!(e[0], 0);
        assert_eq!(e[29], 255);
        // Light text on a dark background comes out dark on light.
        let mut rgb = vec![10u8; 30 * 3];
        rgb[..3].copy_from_slice(&[11, 11, 11]);
        let e = equalize(&rgb);
        assert_eq!(e[0], 0);
        assert_eq!(e[29], 255);
        // A blue-only difference is kept too.
        let mut rgb = vec![255u8; 30 * 3];
        rgb[2] = 254;
        let e = equalize(&rgb);
        assert_eq!(e[0], 0);
        assert_eq!(e[1], 255);
    }

    #[test]
    fn local_contrast_reveals_faint_mark() {
        let (w, h) = (40u32, 40u32);
        let mut rgb = vec![255u8; (w * h * 3) as usize];
        for y in 18..22 {
            for x in 10..30 {
                rgb[((y * w + x) * 3) as usize] = 254; // red channel only
            }
        }
        let g = local_contrast(&rgb, w, h, 8, Deadline::after(Duration::from_secs(5))).unwrap();
        let inside = g[(20 * w + 20) as usize];
        let outside = g[(5 * w + 5) as usize];
        assert_eq!(outside, 255);
        assert!(inside < 100, "{inside}");
    }

    #[test]
    fn contrast_of_box() {
        let w = 10u32;
        let mut rgb = vec![255u8; 100 * 3];
        assert_eq!(box_contrast(&rgb, w, [0, 0, 10, 10]), 0);
        for p in rgb.as_chunks_mut::<3>().0.iter_mut().take(50) {
            p.copy_from_slice(&[0, 0, 0]);
        }
        assert_eq!(box_contrast(&rgb, w, [0, 0, 10, 10]), 255);
    }
}
