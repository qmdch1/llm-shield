//! PDF images to encoded bytes for the OCR pipeline: DCT (JPEG) streams
//! are passed through, raw / Flate / LZW / RunLength samples (gray, RGB,
//! CMYK, Indexed, Separation / DeviceN, ICC, image masks; 1-16 bits) are
//! converted to PNG, and so are JPX (JPEG 2000), JBIG2 and CCITT G3 / G4
//! images after decoding ([`super::codecs`]).

use image::ImageEncoder;

use super::codecs;
use super::content::ImgSrc;
use super::filters::{self, Decoded};
use super::lexer::{Dict, Obj};
use super::store::{Content, Store, StreamError};
use crate::config::ImageConfig;
use crate::document::Ctx;

/// Outcome of preparing an image for OCR.
pub(crate) enum Prepared {
    Bytes(Vec<u8>),
    /// Too small to hold readable text.
    TooSmall,
    /// Over the image limits (`TooLarge` for a scanned page).
    TooLarge(u64),
    /// Codec or colour space Shield does not decode.
    Unsupported(String),
}

#[derive(Debug, Clone)]
enum Space {
    Gray,
    Rgb,
    Cmyk,
    /// Separation / DeviceN with n components (shown as gray).
    Tint(usize),
    Indexed {
        base: Box<Space>,
        palette: Vec<u8>,
    },
}

impl Space {
    fn comps(&self) -> usize {
        match self {
            Self::Gray | Self::Indexed { .. } => 1,
            Self::Rgb => 3,
            Self::Cmyk => 4,
            Self::Tint(n) => *n,
        }
    }
}

fn space(store: &Store<'_>, o: &Obj, cx: &mut Ctx<'_>, depth: usize) -> Option<Space> {
    if depth > 4 {
        return None;
    }
    match store.deref(o) {
        Obj::Name(n) => match n.as_slice() {
            b"DeviceGray" | b"G" | b"CalGray" => Some(Space::Gray),
            b"DeviceRGB" | b"RGB" | b"CalRGB" | b"Lab" => Some(Space::Rgb),
            b"DeviceCMYK" | b"CMYK" => Some(Space::Cmyk),
            _ => None,
        },
        Obj::Array(a) => {
            let kind = a.first().and_then(|o| store.deref(o).as_name())?;
            match kind {
                b"CalGray" => Some(Space::Gray),
                b"CalRGB" | b"Lab" => Some(Space::Rgb),
                b"ICCBased" => {
                    let n = a
                        .get(1)
                        .and_then(|o| store.dict(o))
                        .and_then(|d| store.get_in(d, b"N").as_int())
                        .unwrap_or(3);
                    match n {
                        1 => Some(Space::Gray),
                        4 => Some(Space::Cmyk),
                        _ => Some(Space::Rgb),
                    }
                }
                b"Separation" => Some(Space::Tint(1)),
                b"DeviceN" => Some(Space::Tint(
                    a.get(1)
                        .and_then(|o| store.deref(o).as_array())
                        .map_or(1, <[Obj]>::len)
                        .clamp(1, 32),
                )),
                b"Indexed" | b"I" => {
                    let base = space(store, a.get(1)?, cx, depth + 1)?;
                    let lookup = match a.get(3).map(|o| store.deref(o)) {
                        Some(Obj::Str(s)) => s.clone(),
                        _ => match a
                            .get(3)
                            .and_then(|o| store.ref_index(o))
                            .map(|i| store.stream(i, cx))
                        {
                            Some(Ok(Content::Data(d))) => d.to_vec(),
                            _ => return None,
                        },
                    };
                    Some(Space::Indexed {
                        base: Box::new(base),
                        palette: lookup,
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn rgb_of(space: &Space, v: &[f32]) -> [u8; 3] {
    let to = |x: f32| (x.clamp(0.0, 1.0) * 255.0).round() as u8;
    match space {
        Space::Gray => [to(v[0]); 3],
        Space::Rgb => [to(v[0]), to(v[1]), to(v[2])],
        Space::Cmyk => {
            let k = v[3];
            [
                to((1.0 - v[0]) * (1.0 - k)),
                to((1.0 - v[1]) * (1.0 - k)),
                to((1.0 - v[2]) * (1.0 - k)),
            ]
        }
        Space::Tint(n) => {
            let t = v.iter().take(*n).sum::<f32>() / *n as f32;
            [to(1.0 - t); 3]
        }
        Space::Indexed { base, palette } => {
            // The index comes from /Decode, which can hold any number.
            let idx = v[0].max(0.0) as usize;
            let n = base.comps();
            let comps: Vec<f32> = (0..n)
                .map(|k| {
                    let at = idx.saturating_mul(n).saturating_add(k);
                    f32::from(*palette.get(at).unwrap_or(&0)) / 255.0
                })
                .collect();
            rgb_of(base, &comps)
        }
    }
}

/// Expands inline-image abbreviations.
fn expand(d: &Dict) -> Dict {
    let key = |k: &[u8]| -> Vec<u8> {
        match k {
            b"W" => b"Width".to_vec(),
            b"H" => b"Height".to_vec(),
            b"BPC" => b"BitsPerComponent".to_vec(),
            b"CS" => b"ColorSpace".to_vec(),
            b"F" => b"Filter".to_vec(),
            b"DP" => b"DecodeParms".to_vec(),
            b"IM" => b"ImageMask".to_vec(),
            b"D" => b"Decode".to_vec(),
            b"I" => b"Interpolate".to_vec(),
            other => other.to_vec(),
        }
    };
    let val = |v: &Obj| -> Obj {
        match v {
            Obj::Name(n) => Obj::Name(
                match n.as_slice() {
                    b"G" => b"DeviceGray".as_slice(),
                    b"RGB" => b"DeviceRGB",
                    b"CMYK" => b"DeviceCMYK",
                    b"I" => b"Indexed",
                    b"AHx" => b"ASCIIHexDecode",
                    b"A85" => b"ASCII85Decode",
                    b"LZW" => b"LZWDecode",
                    b"Fl" => b"FlateDecode",
                    b"RL" => b"RunLengthDecode",
                    b"CCF" => b"CCITTFaxDecode",
                    b"DCT" => b"DCTDecode",
                    other => other,
                }
                .to_vec(),
            ),
            Obj::Array(a) => Obj::Array(
                a.iter()
                    .map(|x| match x {
                        Obj::Name(_) => {
                            let d = Dict(vec![(b"x".to_vec(), x.clone())]);
                            expand(&d).0.remove(0).1
                        }
                        o => o.clone(),
                    })
                    .collect(),
            ),
            o => o.clone(),
        }
    };
    Dict(d.0.iter().map(|(k, v)| (key(k), val(v))).collect())
}

fn png(buf: &[u8], w: u32, h: u32, gray: bool) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    image::codecs::png::PngEncoder::new_with_quality(
        &mut out,
        image::codecs::png::CompressionType::Fast,
        image::codecs::png::FilterType::NoFilter,
    )
    .write_image(
        buf,
        w,
        h,
        if gray {
            image::ExtendedColorType::L8
        } else {
            image::ExtendedColorType::Rgb8
        },
    )
    .ok()?;
    Some(out)
}

/// Prepares an image for OCR.
pub(crate) fn prepare(
    store: &Store<'_>,
    src: &ImgSrc,
    cx: &mut Ctx<'_>,
    icfg: &ImageConfig,
    min_side: u32,
) -> Prepared {
    let mut filters_used: Vec<(Vec<u8>, Option<Dict>)> = Vec::new();
    let (dict, content) = match src {
        ImgSrc::Obj(i) => {
            let d = store.entries[*i].dict().cloned().unwrap_or_default();
            filters_used = store.filter_list(&d);
            let c = match store.stream(*i, cx) {
                Ok(c) => c,
                Err(StreamError::TooLarge) => return Prepared::TooLarge(cx.cfg.max_stream_bytes),
                Err(StreamError::Unsupported(f)) => return Prepared::Unsupported(f),
            };
            (d, c)
        }
        ImgSrc::Inline(d, raw) => {
            let d = expand(d);
            let filters = store.filter_list(&d);
            filters_used.clone_from(&filters);
            let mut partial = false;
            let limit = usize::try_from(cx.stream_budget()).unwrap_or(usize::MAX);
            let c = match filters::decode(raw, &filters, limit, &mut partial) {
                Ok(Decoded::Data(v)) => Content::Data(std::rc::Rc::new(v)),
                Ok(Decoded::Image { codec, data }) => Content::Image {
                    codec,
                    data: std::rc::Rc::new(data),
                },
                Err(filters::FilterError::TooLarge) => {
                    return Prepared::TooLarge(cx.cfg.max_stream_bytes)
                }
                Err(filters::FilterError::Unsupported(f)) => return Prepared::Unsupported(f),
            };
            (d, c)
        }
    };
    let w = store.get_in(&dict, b"Width").as_int().unwrap_or(0).max(0) as u64;
    let h = store.get_in(&dict, b"Height").as_int().unwrap_or(0).max(0) as u64;
    if w < u64::from(min_side) || h < u64::from(min_side) {
        return Prepared::TooSmall;
    }
    // Declared sizes are any non-negative i64: multiply only bounded values.
    let pixels = w.saturating_mul(h);
    if w > u64::from(icfg.limits.max_width)
        || h > u64::from(icfg.limits.max_height)
        || pixels > icfg.limits.max_pixels
    {
        return Prepared::TooLarge(pixels);
    }
    let deadline = cx.deadline.instant();
    let parms = filters_used.last().and_then(|(_, p)| p.clone());
    // JBIG2 / CCITT: decoded to 1-bit samples, then converted like raw data.
    let mut one_bit = false;
    let data = match content {
        Content::Image { codec: "DCT", data } => {
            return if data.starts_with(b"\xFF\xD8") {
                Prepared::Bytes(data.to_vec())
            } else {
                Prepared::Unsupported("corrupt DCT image".into())
            };
        }
        Content::Image { codec: "JPX", data } => {
            let limits = (
                icfg.limits.max_width,
                icfg.limits.max_height,
                icfg.limits.max_pixels,
            );
            return match codecs::jpx(&data, limits, deadline) {
                Ok(px) => {
                    cx.charge(px.data.len() as u64).ok();
                    match png(&px.data, px.width, px.height, px.channels == 1) {
                        Some(b) => Prepared::Bytes(b),
                        None => Prepared::Unsupported("PNG encoding failed".into()),
                    }
                }
                Err(e) if e.contains("over the image limits") => Prepared::TooLarge(pixels),
                Err(e) => Prepared::Unsupported(e),
            };
        }
        Content::Image {
            codec: "JBIG2",
            data,
        } => {
            let globals = parms
                .as_ref()
                .and_then(|p| p.get(b"JBIG2Globals"))
                .and_then(|o| store.ref_index(o))
                .and_then(|gi| match store.stream(gi, cx) {
                    Ok(Content::Data(g)) => Some(g),
                    _ => None,
                });
            let mem =
                usize::try_from(icfg.limits.max_alloc_bytes.min(256 << 20)).unwrap_or(1 << 28);
            match codecs::jbig2(
                &data,
                globals.as_deref().map(Vec::as_slice),
                (w as u32, h as u32),
                mem,
                deadline,
            ) {
                Ok(rows) => {
                    one_bit = true;
                    std::rc::Rc::new(rows)
                }
                Err(e) => return Prepared::Unsupported(e),
            }
        }
        Content::Image {
            codec: "CCITTFax",
            data,
        } => match codecs::ccitt(&data, parms.as_ref(), (w as u32, h as u32), deadline) {
            Ok(rows) => {
                one_bit = true;
                std::rc::Rc::new(rows)
            }
            Err(e) => return Prepared::Unsupported(e),
        },
        Content::Image { codec, .. } => {
            return Prepared::Unsupported(format!("{codec} images are not decoded"))
        }
        Content::Data(d) => d,
    };
    if cx.deadline.check("pdf:image").is_err() {
        return Prepared::Unsupported("deadline".into());
    }
    let (w, h) = (w as usize, h as usize);
    let mask = matches!(store.get_in(&dict, b"ImageMask"), Obj::Bool(true));
    let bpc = if mask || one_bit {
        1
    } else {
        store
            .get_in(&dict, b"BitsPerComponent")
            .as_int()
            .unwrap_or(8)
    };
    if !matches!(bpc, 1 | 2 | 4 | 8 | 16) {
        return Prepared::Unsupported(format!("{bpc} bits per component"));
    }
    let bpc = bpc as usize;
    let sp = if mask {
        Space::Gray
    } else {
        match dict.get(b"ColorSpace").and_then(|o| space(store, o, cx, 0)) {
            Some(s) if !one_bit || s.comps() == 1 => s,
            // JBIG2 / CCITT are 1-component (DeviceGray when unspecified).
            _ if one_bit => Space::Gray,
            _ => return Prepared::Unsupported("colour space".into()),
        }
    };
    let n = sp.comps();
    let maxv = ((1u32 << bpc) - 1) as f32;
    let decode: Vec<f32> = store
        .get_in(&dict, b"Decode")
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|o| store.deref(o).as_f64())
                .map(|v| v as f32)
                .collect()
        })
        .filter(|v: &Vec<f32>| v.len() >= 2 * n)
        .unwrap_or_else(|| {
            let mut v = Vec::with_capacity(2 * n);
            for _ in 0..n {
                match &sp {
                    Space::Indexed { .. } => {
                        v.push(0.0);
                        v.push(maxv);
                    }
                    _ => {
                        v.push(0.0);
                        v.push(1.0);
                    }
                }
            }
            v
        });
    let row_bytes = (w * n * bpc).div_ceil(8);
    let gray = matches!(sp, Space::Gray);
    let mut out = Vec::with_capacity(w * h * if gray { 1 } else { 3 });
    let sample = |row: &[u8], i: usize| -> u32 {
        match bpc {
            8 => u32::from(*row.get(i).unwrap_or(&0)),
            16 => {
                u32::from(*row.get(2 * i).unwrap_or(&0)) << 8
                    | u32::from(*row.get(2 * i + 1).unwrap_or(&0))
            }
            _ => {
                let bit = i * bpc;
                let byte = *row.get(bit / 8).unwrap_or(&0);
                let shift = 8 - bpc - (bit % 8);
                u32::from(byte >> shift) & ((1 << bpc) - 1)
            }
        }
    };
    let maxs = if bpc == 16 { 65535.0 } else { maxv };
    let mut comps = vec![0f32; n];
    for y in 0..h {
        if y % 64 == 0 && cx.deadline.check("pdf:image").is_err() {
            return Prepared::Unsupported("deadline".into());
        }
        let row = data
            .get(y * row_bytes..((y + 1) * row_bytes).min(data.len()))
            .unwrap_or(&[]);
        for x in 0..w {
            for (k, c) in comps.iter_mut().enumerate() {
                let s = sample(row, x * n + k) as f32 / maxs;
                *c = decode[2 * k] + s * (decode[2 * k + 1] - decode[2 * k]);
            }
            if mask {
                // Sample 0 paints (black) unless Decode is [1 0].
                out.push(if comps[0] < 0.5 { 0 } else { 255 });
            } else if gray {
                out.push((comps[0].clamp(0.0, 1.0) * 255.0).round() as u8);
            } else {
                out.extend_from_slice(&rgb_of(&sp, &comps));
            }
        }
    }
    match png(&out, w as u32, h as u32, gray || mask) {
        Some(b) => Prepared::Bytes(b),
        None => Prepared::Unsupported("PNG encoding failed".into()),
    }
}
