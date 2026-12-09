//! Bounded decoding of PNG / JPEG / GIF / WebP / BMP (incl. APNG and
//! animated GIF / WebP) with the pure-Rust decoders of the `image` crate,
//! and of single and multi-page TIFF with the `tiff` crate (the one the
//! `image` crate uses; it decodes only the first page itself).
//!
//! Order of checks: header dimensions against [`ImageLimits`] (no pixel
//! buffer exists yet), then the decoder's own limits (`max_alloc`), then
//! frame counts (declared count before decoding, actual count while
//! iterating). Frames are handed to a callback one at a time so that at
//! most one full-size frame is alive.

use std::io::Cursor;

use image::codecs::bmp::BmpDecoder;
use image::codecs::gif::GifDecoder;
use image::codecs::jpeg::JpegDecoder;
use image::codecs::png::PngDecoder;
use image::codecs::webp::WebPDecoder;
use image::{AnimationDecoder, DynamicImage, ImageBuffer, ImageDecoder, ImageError};

use crate::config::{ImageConfig, ImageLimits};
use crate::deadline::Deadline;
use crate::sniff::ImageType;
use crate::{MediaError, MediaKind};

/// A decoded frame. `index` 0 is the image that is forwarded (the default
/// image of a PNG/APNG, the first frame of a GIF/WebP animation).
pub(crate) struct DecodedFrame {
    pub index: u32,
    pub image: DynamicImage,
    /// EXIF orientation to apply (still images only).
    pub orientation: image::metadata::Orientation,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DecodeSummary {
    pub width: u32,
    pub height: u32,
    pub frames: u32,
}

/// Maps an `image` error to a [`MediaError`].
pub(crate) fn map_err(e: ImageError) -> MediaError {
    match e {
        ImageError::Limits(l) => MediaError::TooLarge {
            what: match l.kind() {
                image::error::LimitErrorKind::DimensionError => "pixels",
                _ => "allocation",
            },
            limit: 0,
            actual: None,
        },
        other => MediaError::decode(MediaKind::Image, other.to_string()),
    }
}

fn image_limits(l: &ImageLimits) -> image::Limits {
    let mut lim = image::Limits::default();
    lim.max_image_width = Some(l.max_width);
    lim.max_image_height = Some(l.max_height);
    lim.max_alloc = Some(l.max_alloc_bytes);
    lim
}

/// Header-level size checks, before any pixel buffer is allocated.
pub(crate) fn check_dimensions(
    w: u32,
    h: u32,
    bytes_per_pixel: u64,
    l: &ImageLimits,
) -> Result<(), MediaError> {
    if w == 0 || h == 0 {
        return Err(MediaError::decode(MediaKind::Image, "zero-sized image"));
    }
    if w > l.max_width {
        return Err(MediaError::too_large("width", l.max_width.into(), w.into()));
    }
    if h > l.max_height {
        return Err(MediaError::too_large(
            "height",
            l.max_height.into(),
            h.into(),
        ));
    }
    let px = u64::from(w) * u64::from(h);
    if px > l.max_pixels {
        return Err(MediaError::too_large("pixels", l.max_pixels, px));
    }
    let bytes = px.saturating_mul(bytes_per_pixel);
    if bytes > l.max_alloc_bytes {
        return Err(MediaError::too_large(
            "allocation",
            l.max_alloc_bytes,
            bytes,
        ));
    }
    Ok(())
}

fn check_frames(n: u64, max: u32) -> Result<(), MediaError> {
    if n > u64::from(max) {
        Err(MediaError::too_large("frames", max.into(), n))
    } else {
        Ok(())
    }
}

/// Decodes `b` and calls `on_frame` for every frame (frame 0 first).
pub(crate) fn decode(
    b: &[u8],
    t: ImageType,
    cfg: &ImageConfig,
    declared_frames: Option<u64>,
    deadline: Deadline,
    on_frame: &mut dyn FnMut(DecodedFrame) -> Result<(), MediaError>,
) -> Result<DecodeSummary, MediaError> {
    let limits = image_limits(&cfg.limits);
    if let Some(n) = declared_frames {
        check_frames(n, cfg.max_frames)?;
    }
    deadline.check("decode")?;
    match t {
        ImageType::Jpeg => {
            let mut d = JpegDecoder::new(Cursor::new(b)).map_err(map_err)?;
            still(&mut d, cfg, limits)?;
            let (w, h) = d.dimensions();
            let orientation = orientation(&mut d, cfg);
            let image = DynamicImage::from_decoder(d).map_err(map_err)?;
            on_frame(DecodedFrame {
                index: 0,
                image,
                orientation,
            })?;
            Ok(DecodeSummary {
                width: w,
                height: h,
                frames: 1,
            })
        }
        ImageType::Png => {
            let mut d = PngDecoder::new(Cursor::new(b)).map_err(map_err)?;
            still(&mut d, cfg, limits.clone())?;
            let (w, h) = d.dimensions();
            let apng = d.is_apng().map_err(map_err)?;
            let orientation = orientation(&mut d, cfg);
            let image = DynamicImage::from_decoder(d).map_err(map_err)?;
            on_frame(DecodedFrame {
                index: 0,
                image,
                orientation,
            })?;
            let mut frames = 1u32;
            if apng {
                // The default image (above) is what is forwarded; every
                // animation frame is inspected too.
                let mut d = PngDecoder::new(Cursor::new(b)).map_err(map_err)?;
                d.set_limits(limits).map_err(map_err)?;
                let anim = d.apng().map_err(map_err)?;
                frames = animation(anim.into_frames(), 1, cfg, deadline, on_frame)? + 1;
            }
            Ok(DecodeSummary {
                width: w,
                height: h,
                frames,
            })
        }
        ImageType::Gif => {
            let mut d = GifDecoder::new(Cursor::new(b)).map_err(map_err)?;
            let (w, h) = d.dimensions();
            check_dimensions(w, h, 4, &cfg.limits)?;
            d.set_limits(limits).map_err(map_err)?;
            let frames = animation(d.into_frames(), 0, cfg, deadline, on_frame)?;
            if frames == 0 {
                return Err(MediaError::decode(MediaKind::Image, "GIF without frames"));
            }
            Ok(DecodeSummary {
                width: w,
                height: h,
                frames,
            })
        }
        ImageType::Bmp => {
            let mut d = BmpDecoder::new(Cursor::new(b)).map_err(map_err)?;
            still(&mut d, cfg, limits)?;
            let (w, h) = d.dimensions();
            let image = DynamicImage::from_decoder(d).map_err(map_err)?;
            on_frame(DecodedFrame {
                index: 0,
                image,
                orientation: image::metadata::Orientation::NoTransforms,
            })?;
            Ok(DecodeSummary {
                width: w,
                height: h,
                frames: 1,
            })
        }
        ImageType::Tiff => tiff_pages(b, cfg, deadline, on_frame),
        ImageType::Webp => {
            let mut d = WebPDecoder::new(Cursor::new(b)).map_err(map_err)?;
            let (w, h) = d.dimensions();
            check_dimensions(w, h, 4, &cfg.limits)?;
            d.set_limits(limits).map_err(map_err)?;
            if d.has_animation() {
                let frames = animation(d.into_frames(), 0, cfg, deadline, on_frame)?;
                if frames == 0 {
                    return Err(MediaError::decode(MediaKind::Image, "WebP without frames"));
                }
                Ok(DecodeSummary {
                    width: w,
                    height: h,
                    frames,
                })
            } else {
                let orientation = orientation(&mut d, cfg);
                let image = DynamicImage::from_decoder(d).map_err(map_err)?;
                on_frame(DecodedFrame {
                    index: 0,
                    image,
                    orientation,
                })?;
                Ok(DecodeSummary {
                    width: w,
                    height: h,
                    frames: 1,
                })
            }
        }
    }
}

/// Limits for a still image decoder.
fn still(
    d: &mut impl ImageDecoder,
    cfg: &ImageConfig,
    limits: image::Limits,
) -> Result<(), MediaError> {
    let (w, h) = d.dimensions();
    let bpp = u64::from(d.color_type().bytes_per_pixel());
    check_dimensions(w, h, bpp, &cfg.limits)?;
    d.set_limits(limits).map_err(map_err)
}

fn orientation(d: &mut impl ImageDecoder, cfg: &ImageConfig) -> image::metadata::Orientation {
    if cfg.apply_orientation {
        // A broken EXIF block is not a reason to refuse the image; it is
        // stripped anyway.
        d.orientation()
            .unwrap_or(image::metadata::Orientation::NoTransforms)
    } else {
        image::metadata::Orientation::NoTransforms
    }
}

/// Iterates animation frames, numbering them from `first`. Returns the
/// number of frames.
fn animation(
    frames: image::Frames<'_>,
    first: u32,
    cfg: &ImageConfig,
    deadline: Deadline,
    on_frame: &mut dyn FnMut(DecodedFrame) -> Result<(), MediaError>,
) -> Result<u32, MediaError> {
    let mut n = 0u32;
    for f in frames {
        deadline.check("decode")?;
        let f = f.map_err(map_err)?;
        n += 1;
        // Animation frames only: an APNG default image that is also the
        // first animation frame must not push a 16-frame APNG over a cap of
        // 16.
        check_frames(u64::from(n), cfg.max_frames)?;
        on_frame(DecodedFrame {
            index: first + n - 1,
            image: DynamicImage::ImageRgba8(f.into_buffer()),
            orientation: image::metadata::Orientation::NoTransforms,
        })?;
    }
    Ok(n)
}

// ---------------------------------------------------------------- TIFF

fn tiff_err(e: tiff::TiffError) -> MediaError {
    match e {
        tiff::TiffError::LimitsExceeded => MediaError::TooLarge {
            what: "allocation",
            limit: 0,
            actual: None,
        },
        other => MediaError::decode(MediaKind::Image, format!("TIFF: {other}")),
    }
}

fn tiff_unsupported(what: impl Into<String>) -> MediaError {
    MediaError::decode(MediaKind::Image, format!("TIFF: {}", what.into()))
}

type TiffDec<'a> = tiff::decoder::Decoder<Cursor<&'a [u8]>>;

/// Decodes every page of a TIFF (page 0 is forwarded, the others are
/// inspected like animation frames: at most `max_frames` pages in total,
/// more is refused).
fn tiff_pages(
    b: &[u8],
    cfg: &ImageConfig,
    deadline: Deadline,
    on_frame: &mut dyn FnMut(DecodedFrame) -> Result<(), MediaError>,
) -> Result<DecodeSummary, MediaError> {
    let l = &cfg.limits;
    let alloc = usize::try_from(l.max_alloc_bytes).unwrap_or(usize::MAX);
    let mut limits = tiff::decoder::Limits::default();
    limits.decoding_buffer_size = limits.decoding_buffer_size.min(alloc);
    limits.intermediate_buffer_size = limits.intermediate_buffer_size.min(alloc);
    let mut dec = tiff::decoder::Decoder::new(Cursor::new(b))
        .map_err(tiff_err)?
        .with_limits(limits);
    let mut summary = DecodeSummary {
        width: 0,
        height: 0,
        frames: 0,
    };
    loop {
        deadline.check("decode")?;
        summary.frames += 1;
        check_frames(u64::from(summary.frames), cfg.max_frames)?;
        let (w, h) = dec.dimensions().map_err(tiff_err)?;
        if summary.frames == 1 {
            (summary.width, summary.height) = (w, h);
        }
        let image = tiff_page(&mut dec, cfg)?;
        let orientation = if cfg.apply_orientation {
            dec.find_tag(tiff::tags::Tag::Orientation)
                .ok()
                .flatten()
                .and_then(|v| v.into_u16().ok())
                .and_then(|v| image::metadata::Orientation::from_exif(v.min(255) as u8))
                .unwrap_or(image::metadata::Orientation::NoTransforms)
        } else {
            image::metadata::Orientation::NoTransforms
        };
        on_frame(DecodedFrame {
            index: summary.frames - 1,
            image,
            orientation,
        })?;
        if !dec.more_images() {
            break;
        }
        dec.next_image().map_err(tiff_err)?;
    }
    Ok(summary)
}

/// Bytes per pixel of the decoded buffer (sub-byte depths count as one).
fn tiff_bpp(ct: tiff::ColorType) -> Option<u64> {
    use tiff::ColorType as C;
    Some(match ct {
        C::Gray(1 | 2 | 4 | 8) | C::Palette(1 | 2 | 4 | 8) => 1,
        C::Gray(16) => 2,
        C::Multiband {
            bit_depth: 8,
            num_samples: 2,
        } => 2,
        C::Multiband {
            bit_depth: 16,
            num_samples: 2,
        } => 4,
        C::RGB(8) | C::YCbCr(8) => 3,
        C::RGB(16) => 6,
        C::RGBA(8) | C::CMYK(8) => 4,
        C::RGBA(16) | C::CMYK(16) => 8,
        _ => return None,
    })
}

/// Unpacks `bits`-bit samples (rows padded to whole bytes) to one byte
/// each.
fn unpack(data: &[u8], w: usize, h: usize, bits: u8) -> Option<Vec<u8>> {
    if bits == 8 {
        return (data.len() >= w.checked_mul(h)?).then(|| data[..w * h].to_vec());
    }
    let per_byte = 8 / usize::from(bits);
    let row = w.div_ceil(per_byte);
    if data.len() < row.checked_mul(h)? {
        return None;
    }
    let mask = (1u16 << bits) - 1;
    let mut out = Vec::with_capacity(w * h);
    for y in 0..h {
        let r = &data[y * row..(y + 1) * row];
        for x in 0..w {
            let byte = r[x / per_byte];
            let shift = 8 - usize::from(bits) * (x % per_byte + 1);
            out.push(((u16::from(byte) >> shift) & mask) as u8);
        }
    }
    Some(out)
}

fn short() -> MediaError {
    tiff_unsupported("pixel data shorter than the image")
}

/// Decodes the current page of `dec` into an image.
fn tiff_page(dec: &mut TiffDec<'_>, cfg: &ImageConfig) -> Result<DynamicImage, MediaError> {
    use tiff::decoder::DecodingResult as R;
    use tiff::tags::Tag;
    use tiff::ColorType as C;
    let (w, h) = dec.dimensions().map_err(tiff_err)?;
    let ct = dec.colortype().map_err(tiff_err)?;
    let Some(bpp) = tiff_bpp(ct) else {
        return Err(tiff_unsupported(format!("unsupported colour type {ct:?}")));
    };
    if let Some(formats) = dec
        .find_tag_unsigned_vec::<u16>(Tag::SampleFormat)
        .map_err(tiff_err)?
    {
        if formats.iter().any(|&f| f != 1) {
            return Err(tiff_unsupported(
                "only unsigned integer samples are supported",
            ));
        }
    }
    let planar = dec
        .find_tag_unsigned::<u16>(Tag::PlanarConfiguration)
        .map_err(tiff_err)?
        .unwrap_or(1);
    if planar == 2 && bpp > 2 {
        return Err(tiff_unsupported(
            "planar (separate) colour planes are not supported",
        ));
    }
    // The converted buffer is at most 8 bytes per pixel (RGBA16).
    check_dimensions(w, h, bpp.max(4), &cfg.limits)?;
    let palette = if matches!(ct, C::Palette(_)) {
        let map = dec
            .find_tag_unsigned_vec::<u16>(Tag::ColorMap)
            .map_err(tiff_err)?
            .ok_or_else(|| tiff_unsupported("palette image without a colour map"))?;
        Some(map)
    } else {
        None
    };
    let (wu, hu) = (w as usize, h as usize);
    let n = wu.checked_mul(hu).ok_or_else(short)?;
    let data = dec.read_image().map_err(tiff_err)?;
    let img = match (ct, data) {
        (C::Gray(bits @ (1 | 2 | 4 | 8)), R::U8(v)) => {
            let mut px = unpack(&v, wu, hu, bits).ok_or_else(short)?;
            if bits < 8 {
                let max = (1u16 << bits) - 1;
                for p in &mut px {
                    *p = (u16::from(*p) * 255 / max) as u8;
                }
            }
            DynamicImage::ImageLuma8(ImageBuffer::from_raw(w, h, px).ok_or_else(short)?)
        }
        (C::Palette(bits @ (1 | 2 | 4 | 8)), R::U8(v)) => {
            let idx = unpack(&v, wu, hu, bits).ok_or_else(short)?;
            let map = palette.unwrap_or_default();
            let colours = 1usize << bits;
            if map.len() < 3 * colours {
                return Err(tiff_unsupported("colour map too short"));
            }
            let mut px = Vec::with_capacity(n * 3);
            for i in idx {
                let i = usize::from(i);
                for c in 0..3 {
                    px.push((map[c * colours + i] >> 8) as u8);
                }
            }
            DynamicImage::ImageRgb8(ImageBuffer::from_raw(w, h, px).ok_or_else(short)?)
        }
        (C::Gray(16), R::U16(v)) => {
            DynamicImage::ImageLuma16(ImageBuffer::from_raw(w, h, v).ok_or_else(short)?)
        }
        (C::Multiband { bit_depth: 8, .. }, R::U8(v)) => {
            DynamicImage::ImageLumaA8(ImageBuffer::from_raw(w, h, v).ok_or_else(short)?)
        }
        (C::Multiband { bit_depth: 16, .. }, R::U16(v)) => {
            DynamicImage::ImageLumaA16(ImageBuffer::from_raw(w, h, v).ok_or_else(short)?)
        }
        (C::RGB(8), R::U8(v)) => {
            DynamicImage::ImageRgb8(ImageBuffer::from_raw(w, h, v).ok_or_else(short)?)
        }
        (C::RGB(16), R::U16(v)) => {
            DynamicImage::ImageRgb16(ImageBuffer::from_raw(w, h, v).ok_or_else(short)?)
        }
        (C::RGBA(8), R::U8(v)) => {
            DynamicImage::ImageRgba8(ImageBuffer::from_raw(w, h, v).ok_or_else(short)?)
        }
        (C::RGBA(16), R::U16(v)) => {
            DynamicImage::ImageRgba16(ImageBuffer::from_raw(w, h, v).ok_or_else(short)?)
        }
        (C::YCbCr(8), R::U8(v)) => {
            // JPEG-compressed pages come out as YCbCr (JFIF full range).
            let mut px = Vec::with_capacity(n * 3);
            for p in v.as_chunks::<3>().0.iter().take(n) {
                let y = f32::from(p[0]);
                let cb = f32::from(p[1]) - 128.0;
                let cr = f32::from(p[2]) - 128.0;
                let c = |v: f32| v.round().clamp(0.0, 255.0) as u8;
                px.push(c(y + 1.402 * cr));
                px.push(c(y - 0.344_136 * cb - 0.714_136 * cr));
                px.push(c(y + 1.772 * cb));
            }
            DynamicImage::ImageRgb8(ImageBuffer::from_raw(w, h, px).ok_or_else(short)?)
        }
        (C::CMYK(8), R::U8(v)) => {
            let mut px = Vec::with_capacity(n * 3);
            for p in v.as_chunks::<4>().0.iter().take(n) {
                let k = 255 - u16::from(p[3]);
                for &c in &p[..3] {
                    px.push(((255 - u16::from(c)) * k / 255) as u8);
                }
            }
            DynamicImage::ImageRgb8(ImageBuffer::from_raw(w, h, px).ok_or_else(short)?)
        }
        (C::CMYK(16), R::U16(v)) => {
            let mut px = Vec::with_capacity(n * 3);
            for p in v.as_chunks::<4>().0.iter().take(n) {
                let k = 65535 - u32::from(p[3]);
                for &c in &p[..3] {
                    px.push(((65535 - u32::from(c)) * k / 65535) as u16);
                }
            }
            DynamicImage::ImageRgb16(ImageBuffer::from_raw(w, h, px).ok_or_else(short)?)
        }
        (ct, _) => {
            return Err(tiff_unsupported(format!(
                "unexpected sample layout for {ct:?}"
            )))
        }
    };
    Ok(img)
}
