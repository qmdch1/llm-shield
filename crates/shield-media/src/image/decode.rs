//! Bounded decoding of PNG / JPEG / GIF / WebP (incl. APNG and animated
//! GIF / WebP) with the pure-Rust decoders of the `image` crate.
//!
//! Order of checks: header dimensions against [`ImageLimits`] (no pixel
//! buffer exists yet), then the decoder's own limits (`max_alloc`), then
//! frame counts (declared count before decoding, actual count while
//! iterating). Frames are handed to a callback one at a time so that at
//! most one full-size frame is alive.

use std::io::Cursor;

use image::codecs::gif::GifDecoder;
use image::codecs::jpeg::JpegDecoder;
use image::codecs::png::PngDecoder;
use image::codecs::webp::WebPDecoder;
use image::{AnimationDecoder, DynamicImage, ImageDecoder, ImageError};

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
