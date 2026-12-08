//! Normalisation: any decoded frame -> 8-bit RGB at most `max_side` pixels
//! on the longest side, transparent pixels composited on a background, then
//! re-encoded without metadata.
//!
//! Downscaling uses exact area averaging (each output pixel is the
//! coverage-weighted mean of the input pixels under it, like OpenCV's
//! `INTER_AREA`): every input pixel contributes, so pixels planted for a
//! nearest-neighbour or bilinear downscaler (image-scaling attacks) are
//! averaged away instead of being sampled. Alpha is handled premultiplied,
//! so compositing after averaging equals averaging the composites.

use image::{DynamicImage, ImageEncoder};

use crate::config::{Background, Reencode};
use crate::deadline::Deadline;
use crate::{MediaError, MediaKind};

/// A normalised frame.
#[derive(Debug, Clone)]
pub(crate) struct Normalized {
    pub width: u32,
    pub height: u32,
    /// RGB8, composited on the forward background.
    pub fwd: Vec<u8>,
    /// RGB8 composited on the other background; only when some pixel is
    /// not fully opaque.
    pub alt: Option<Vec<u8>>,
    /// RGB8 of the colour channels with alpha ignored; only when fully
    /// transparent pixels carry varying colour (`hidden_under_alpha`).
    pub raw: Option<Vec<u8>>,
    pub hidden_under_alpha: bool,
}

/// Pixel source over the decoded buffer (no conversion copy).
enum Src<'a> {
    U8(&'a [u8], usize),
    U16(&'a [u16], usize),
}

impl Src<'_> {
    fn channels(&self) -> usize {
        match self {
            Src::U8(_, c) | Src::U16(_, c) => *c,
        }
    }

    /// (r, g, b, a) of pixel `i`, 0..=255 scale.
    #[inline]
    fn px(&self, i: usize) -> [f32; 4] {
        match *self {
            Src::U8(d, c) => {
                let p = &d[i * c..i * c + c];
                match c {
                    1 => [p[0] as f32, p[0] as f32, p[0] as f32, 255.0],
                    2 => [p[0] as f32, p[0] as f32, p[0] as f32, p[1] as f32],
                    3 => [p[0] as f32, p[1] as f32, p[2] as f32, 255.0],
                    _ => [p[0] as f32, p[1] as f32, p[2] as f32, p[3] as f32],
                }
            }
            Src::U16(d, c) => {
                let p = &d[i * c..i * c + c];
                let f = |v: u16| v as f32 / 257.0;
                match c {
                    1 => [f(p[0]), f(p[0]), f(p[0]), 255.0],
                    2 => [f(p[0]), f(p[0]), f(p[0]), f(p[1])],
                    3 => [f(p[0]), f(p[1]), f(p[2]), 255.0],
                    _ => [f(p[0]), f(p[1]), f(p[2]), f(p[3])],
                }
            }
        }
    }
}

/// Output size for `(w, h)` with the longest side at most `max_side`.
pub(crate) fn target_size(w: u32, h: u32, max_side: u32) -> (u32, u32) {
    let long = w.max(h);
    if long <= max_side {
        return (w, h);
    }
    let s = f64::from(max_side) / f64::from(long);
    let tw = ((f64::from(w) * s).round() as u32).clamp(1, max_side);
    let th = ((f64::from(h) * s).round() as u32).clamp(1, max_side);
    (tw, th)
}

/// Contributions of each source index to destination indices (area
/// coverage in destination units, at most two per source index since we
/// never upscale).
fn axis_weights(src: u32, dst: u32) -> Vec<[(u32, f32); 2]> {
    let l = f64::from(dst) / f64::from(src);
    (0..src)
        .map(|j| {
            let a = f64::from(j) * l;
            let b = f64::from(j + 1) * l;
            let k = (a.floor() as u32).min(dst - 1);
            let edge = f64::from(k + 1);
            if b > edge + 1e-9 && k + 1 < dst {
                [(k, (edge - a) as f32), (k + 1, (b - edge) as f32)]
            } else {
                [(k, (b - a) as f32), (k, 0.0)]
            }
        })
        .collect()
}

/// Normalises one decoded frame (see the module docs).
pub(crate) fn normalize(
    img: &DynamicImage,
    max_side: u32,
    bg: Background,
    orientation: image::metadata::Orientation,
    deadline: Deadline,
) -> Result<Normalized, MediaError> {
    let converted;
    let (w, h) = (img.width(), img.height());
    let src = match img {
        DynamicImage::ImageLuma8(b) => Src::U8(b.as_raw(), 1),
        DynamicImage::ImageLumaA8(b) => Src::U8(b.as_raw(), 2),
        DynamicImage::ImageRgb8(b) => Src::U8(b.as_raw(), 3),
        DynamicImage::ImageRgba8(b) => Src::U8(b.as_raw(), 4),
        DynamicImage::ImageLuma16(b) => Src::U16(b.as_raw(), 1),
        DynamicImage::ImageLumaA16(b) => Src::U16(b.as_raw(), 2),
        DynamicImage::ImageRgb16(b) => Src::U16(b.as_raw(), 3),
        DynamicImage::ImageRgba16(b) => Src::U16(b.as_raw(), 4),
        other => {
            converted = other.to_rgba8();
            Src::U8(converted.as_raw(), 4)
        }
    };
    let n = w as usize * h as usize;
    let alpha_channel = matches!(src.channels(), 2 | 4);

    // Alpha scan: any translucency? colour hidden under alpha == 0?
    let (translucent, hidden) = if alpha_channel {
        alpha_scan(&src, n, deadline)?
    } else {
        (false, false)
    };

    let (dw, dh) = target_size(w, h, max_side);
    let wx = axis_weights(w, dw);
    let wy = axis_weights(h, dh);
    // Accumulated channels: premultiplied r, g, b, alpha, then raw r, g, b.
    let ch = if hidden {
        7
    } else if translucent {
        4
    } else {
        3
    };
    let row_len = dw as usize * ch;
    let mut acc = vec![0f32; 2 * row_len];
    let mut tmp = vec![0f32; row_len];
    let out_len = dw as usize * dh as usize * 3;
    let mut fwd = vec![0u8; out_len];
    let mut alt = if translucent {
        Some(vec![0u8; out_len])
    } else {
        None
    };
    let mut raw = if hidden {
        Some(vec![0u8; out_len])
    } else {
        None
    };
    let bgv = bg.value();
    let bgo = bg.other().value();
    let ly = f64::from(dh) / f64::from(h);
    let mut next_row = 0u32;

    let mut emit = |k: u32, slot: &mut [f32]| {
        let base = k as usize * dw as usize * 3;
        for x in 0..dw as usize {
            let p = &slot[x * ch..x * ch + ch];
            let o = base + x * 3;
            if ch == 3 {
                for c in 0..3 {
                    fwd[o + c] = to_u8(p[c]);
                }
            } else {
                let a = (p[3] / 255.0).clamp(0.0, 1.0);
                for c in 0..3 {
                    fwd[o + c] = to_u8(p[c] + bgv * (1.0 - a));
                }
                if let Some(alt) = alt.as_mut() {
                    for c in 0..3 {
                        alt[o + c] = to_u8(p[c] + bgo * (1.0 - a));
                    }
                }
                if let Some(raw) = raw.as_mut() {
                    for c in 0..3 {
                        raw[o + c] = to_u8(p[4 + c]);
                    }
                }
            }
        }
        slot.fill(0.0);
    };

    for j in 0..h {
        if j % 64 == 0 {
            deadline.check("normalize")?;
        }
        tmp.fill(0.0);
        let row0 = j as usize * w as usize;
        for (i, ws) in wx.iter().enumerate() {
            let [r, g, b, a] = src.px(row0 + i);
            for &(k, wgt) in ws {
                if wgt == 0.0 {
                    continue;
                }
                let t = &mut tmp[k as usize * ch..k as usize * ch + ch];
                if ch == 3 {
                    t[0] += wgt * r;
                    t[1] += wgt * g;
                    t[2] += wgt * b;
                } else {
                    let af = a / 255.0;
                    t[0] += wgt * r * af;
                    t[1] += wgt * g * af;
                    t[2] += wgt * b * af;
                    t[3] += wgt * a;
                    if ch == 7 {
                        t[4] += wgt * r;
                        t[5] += wgt * g;
                        t[6] += wgt * b;
                    }
                }
            }
        }
        for &(k, wgt) in &wy[j as usize] {
            if wgt == 0.0 {
                continue;
            }
            let slot = (k % 2) as usize;
            let s = &mut acc[slot * row_len..(slot + 1) * row_len];
            for (d, v) in s.iter_mut().zip(tmp.iter()) {
                *d += wgt * v;
            }
        }
        // Output rows fully covered by source rows 0..=j are complete.
        while next_row < dh && f64::from(j + 1) * ly >= f64::from(next_row + 1) - 1e-6 {
            let slot = (next_row % 2) as usize;
            emit(next_row, &mut acc[slot * row_len..(slot + 1) * row_len]);
            next_row += 1;
        }
    }
    while next_row < dh {
        let slot = (next_row % 2) as usize;
        emit(next_row, &mut acc[slot * row_len..(slot + 1) * row_len]);
        next_row += 1;
    }

    let mut out = Normalized {
        width: dw,
        height: dh,
        fwd,
        alt,
        raw,
        hidden_under_alpha: hidden,
    };
    apply_orientation(&mut out, orientation)?;
    Ok(out)
}

#[inline]
fn to_u8(v: f32) -> u8 {
    v.round().clamp(0.0, 255.0) as u8
}

/// (any pixel not fully opaque, fully transparent pixels carry varying
/// colour).
fn alpha_scan(src: &Src<'_>, n: usize, deadline: Deadline) -> Result<(bool, bool), MediaError> {
    let mut translucent = false;
    let mut transparent = 0usize;
    let mut first: Option<[f32; 3]> = None;
    let mut differing = 0usize;
    for i in 0..n {
        if i % (1 << 20) == 0 {
            deadline.check("normalize")?;
        }
        let [r, g, b, a] = src.px(i);
        if a < 255.0 {
            translucent = true;
        }
        if a < 1.0 {
            transparent += 1;
            match first {
                None => first = Some([r, g, b]),
                Some(f) => {
                    if (f[0] - r).abs() > 32.0 || (f[1] - g).abs() > 32.0 || (f[2] - b).abs() > 32.0
                    {
                        differing += 1;
                    }
                }
            }
        }
    }
    let hidden = transparent >= 64 && differing >= 32.max(transparent / 1000);
    Ok((translucent, hidden))
}

fn apply_orientation(
    n: &mut Normalized,
    o: image::metadata::Orientation,
) -> Result<(), MediaError> {
    use image::metadata::Orientation as O;
    if o == O::NoTransforms {
        return Ok(());
    }
    let (w, h) = (n.width, n.height);
    let rotate = |buf: &mut Vec<u8>| -> Result<(u32, u32), MediaError> {
        let img = image::RgbImage::from_raw(w, h, std::mem::take(buf))
            .ok_or_else(|| MediaError::Internal("orientation buffer size".into()))?;
        let mut d = DynamicImage::ImageRgb8(img);
        d.apply_orientation(o);
        let (nw, nh) = (d.width(), d.height());
        *buf = d.into_rgb8().into_raw();
        Ok((nw, nh))
    };
    let (nw, nh) = rotate(&mut n.fwd)?;
    if let Some(a) = n.alt.as_mut() {
        rotate(a)?;
    }
    if let Some(r) = n.raw.as_mut() {
        rotate(r)?;
    }
    n.width = nw;
    n.height = nh;
    Ok(())
}

/// Encodes RGB8 pixels without any metadata.
pub(crate) fn encode(rgb: &[u8], w: u32, h: u32, re: Reencode) -> Result<Vec<u8>, MediaError> {
    let mut out = Vec::with_capacity(rgb.len() / 4);
    let r = match re {
        Reencode::Png => image::codecs::png::PngEncoder::new_with_quality(
            &mut out,
            image::codecs::png::CompressionType::Fast,
            image::codecs::png::FilterType::Adaptive,
        )
        .write_image(rgb, w, h, image::ExtendedColorType::Rgb8),
        Reencode::Jpeg { quality } => image::codecs::jpeg::JpegEncoder::new_with_quality(
            &mut out, quality,
        )
        .write_image(rgb, w, h, image::ExtendedColorType::Rgb8),
    };
    r.map_err(|e| MediaError::Internal(format!("re-encoding failed: {e}")))?;
    Ok(out)
}

/// Decodes our own re-encoded JPEG back to RGB8, so that OCR sees exactly
/// what the model will see.
pub(crate) fn decode_rgb(data: &[u8], w: u32, h: u32) -> Result<Vec<u8>, MediaError> {
    let img = image::load_from_memory_with_format(data, image::ImageFormat::Jpeg)
        .map_err(|e| MediaError::decode(MediaKind::Image, format!("re-encoded JPEG: {e}")))?;
    if img.width() != w || img.height() != h {
        return Err(MediaError::Internal("re-encoded JPEG changed size".into()));
    }
    Ok(img.into_rgb8().into_raw())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn dl() -> Deadline {
        Deadline::after(Duration::from_secs(10))
    }

    #[test]
    fn weights_cover_each_destination_once() {
        for (s, d) in [(10u32, 3u32), (1000, 1000), (4000, 1568), (7, 7), (3, 1)] {
            let w = axis_weights(s, d);
            let mut cover = vec![0f64; d as usize];
            for ws in &w {
                for &(k, x) in ws {
                    cover[k as usize] += f64::from(x);
                }
            }
            for c in cover {
                assert!((c - 1.0).abs() < 1e-4, "{s}->{d}: {c}");
            }
        }
    }

    #[test]
    fn target_sizes() {
        assert_eq!(target_size(100, 50, 1568), (100, 50));
        assert_eq!(target_size(4000, 2000, 1568), (1568, 784));
        assert_eq!(target_size(2000, 8000, 1000), (250, 1000));
        assert_eq!(target_size(10000, 1, 100), (100, 1));
    }

    #[test]
    fn area_average_defeats_sparse_sampling_payload() {
        // A 4x downscale: a payload planted on every 4th pixel (what a
        // nearest-neighbour downscaler would sample) is averaged to 1/16.
        let (w, h) = (64u32, 64u32);
        let mut px = vec![255u8; (w * h) as usize];
        for y in (0..h).step_by(4) {
            for x in (0..w).step_by(4) {
                px[(y * w + x) as usize] = 0;
            }
        }
        let img = DynamicImage::ImageLuma8(image::GrayImage::from_raw(w, h, px).unwrap());
        let n = normalize(
            &img,
            16,
            Background::White,
            image::metadata::Orientation::NoTransforms,
            dl(),
        )
        .unwrap();
        assert_eq!((n.width, n.height), (16, 16));
        assert!(
            n.fwd.iter().all(|&v| (238..=240).contains(&v)),
            "{:?}",
            &n.fwd[..6]
        );
    }

    #[test]
    fn transparency_composites_on_both_backgrounds() {
        // White text (opaque) on a fully transparent background.
        let mut img = image::RgbaImage::new(8, 8);
        img.put_pixel(3, 3, image::Rgba([255, 255, 255, 255]));
        let d = DynamicImage::ImageRgba8(img);
        let n = normalize(
            &d,
            100,
            Background::White,
            image::metadata::Orientation::NoTransforms,
            dl(),
        )
        .unwrap();
        assert!(n.fwd.iter().all(|&v| v == 255));
        let alt = n.alt.unwrap();
        assert_eq!(&alt[(3 * 8 + 3) * 3..(3 * 8 + 3) * 3 + 3], &[255, 255, 255]);
        assert_eq!(alt[0], 0);
        assert!(!n.hidden_under_alpha);
    }

    #[test]
    fn colour_under_zero_alpha_is_detected() {
        let mut img = image::RgbaImage::new(64, 64);
        for (x, y, p) in img.enumerate_pixels_mut() {
            let v = if (x / 4 + y / 4) % 2 == 0 { 0 } else { 255 };
            *p = image::Rgba([v, v, v, 0]);
        }
        let d = DynamicImage::ImageRgba8(img);
        let n = normalize(
            &d,
            100,
            Background::White,
            image::metadata::Orientation::NoTransforms,
            dl(),
        )
        .unwrap();
        assert!(n.hidden_under_alpha);
        assert!(n.fwd.iter().all(|&v| v == 255));
        let raw = n.raw.unwrap();
        assert!(raw.contains(&0) && raw.contains(&255));
    }

    #[test]
    fn orientation_rotates() {
        let img = DynamicImage::ImageRgb8(image::RgbImage::new(10, 4));
        let n = normalize(
            &img,
            100,
            Background::White,
            image::metadata::Orientation::Rotate90,
            dl(),
        )
        .unwrap();
        assert_eq!((n.width, n.height), (4, 10));
    }
}
