//! The image pipeline.
//!
//! 1. **Sniff** the magic bytes: PNG, JPEG, GIF, WebP, BMP (a consistent
//!    `BM` file header) and TIFF / BigTIFF only. SVG, EPS/PS, HEIC/AVIF,
//!    ICO, JPEG XL, ... are refused whatever MIME type was declared (HEIC,
//!    AVIF and JPEG XL have no acceptable pure-Rust decoder; ICO / CUR
//!    bundle several images and are not needed); a declared type that
//!    contradicts the content is refused (`strict_mime`).
//! 2. **Walk the container** (no pixel decoding): text-bearing metadata
//!    (EXIF ImageDescription/UserComment/XP*, PNG tEXt/zTXt/iTXt, XMP,
//!    IPTC, JPEG COM, GIF comments) is extracted for the text detectors —
//!    some model servers pass metadata on, and it shows intent — then
//!    dropped with everything else by re-encoding. Appended data, polyglot
//!    markers and unknown chunks become [`Signal`]s.
//! 3. **Decode** with limits checked on the header before any pixel buffer
//!    exists (width, height, pixels, allocation), then enforced again by
//!    the decoders. Animations (GIF, WebP, APNG) and multi-page TIFF:
//!    every frame / page up to `max_frames` is decoded and inspected, more
//!    frames are refused. Only frame 0 (the default image, the first TIFF
//!    page) is forwarded: that is what VLM servers read, and the forwarded
//!    image is a still image. TIFF pages are decoded with the `tiff`
//!    crate (uncompressed, LZW, Deflate, PackBits, JPEG, CCITT G3 / G4;
//!    gray, palette, RGB(A), CMYK, YCbCr; 1-16 bits); planar colour,
//!    float / signed samples and Lab are refused.
//! 4. **Normalise**: 8-bit RGB, longest side <= `max_side` by area
//!    averaging, EXIF orientation applied, transparency composited on the
//!    forward background (and kept on the other background for OCR).
//! 5. **Re-encode** (JPEG q90 by default, or PNG), no metadata. The
//!    forwarded MIME type is that of the re-encoded image (a BMP or TIFF
//!    upload is forwarded as `image/jpeg` / `image/png`). With JPEG
//!    the bytes are decoded again and *those* pixels are OCR'd: OCR sees
//!    exactly what the model will see.
//! 6. **OCR passes** on the forwarded pixels (see [`crate::OcrPass`]):
//!    base, local contrast, contrast (equalised), inverted, 2x upscale for
//!    small text, the other background, alpha ignored. Lines are merged
//!    and deduplicated; text that only appears in an enhancement pass in a
//!    region that is low-contrast in the forwarded image is flagged as
//!    hidden text.
//!
//! # Why this closes the bypasses
//!
//! * *Image-scaling attacks* hide a payload in the pixels a server's
//!   downscaler samples. Shield downscales by area averaging (every pixel
//!   counts) to at most `max_side`, so a server whose input size is at
//!   least `max_side` does not resample again. **Residual risk:** if the
//!   upstream still resizes (its input is smaller than `max_side`, e.g.
//!   LLaVA 336/672 px or Llama 3.2 Vision 1120 px tiles), an attacker who
//!   models both Shield's and the server's resampler could craft a
//!   two-stage payload. Set `max_side` to the upstream's native input
//!   size.
//! * *Steganography / metadata smuggling*: metadata never leaves Shield;
//!   JPEG re-encoding destroys least-significant-bit payloads (PNG
//!   re-encoding keeps them if the image was not downscaled).
//! * *Hidden text* (near-background colours, tiny text, transparency,
//!   other frames): the enhancement passes read it, the detectors see it.
//! * *Adversarial perturbations* (pixel noise that steers the model
//!   without readable text) are only weakened by resampling and JPEG
//!   quantisation, not removed: **residual risk**, documented.

pub(crate) mod container;
pub(crate) mod decode;
pub(crate) mod dib;
pub(crate) mod enhance;
pub(crate) mod meta;
pub(crate) mod normalize;

use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::time::{Duration, Instant};

use crate::config::{Background, ImageConfig, Reencode};
use crate::deadline::Deadline;
use crate::sniff::{self, ImageType};
use crate::{Forward, MediaError, Severity, Signal, TextChunk, TextSource};

/// A normalised frame handed to OCR.
#[derive(Debug, Clone, Copy)]
pub struct FrameView<'a> {
    /// 0 = the forwarded frame.
    pub index: u32,
    pub width: u32,
    pub height: u32,
    /// RGB8 composited on `background`. For frame 0 these are the pixels
    /// of the re-encoded image as decoded again (what the model sees).
    pub rgb: &'a [u8],
    pub background: Background,
    /// RGB8 composited on the other background (transparent images only).
    pub alt: Option<&'a [u8]>,
    /// RGB8 with alpha ignored (only when fully transparent pixels carry
    /// varying colour).
    pub raw: Option<&'a [u8]>,
}

/// Result of [`prepare`]: everything except OCR.
#[derive(Debug, Clone)]
pub struct PreparedImage {
    pub detected: ImageType,
    /// Canvas size of the input.
    pub source_size: (u32, u32),
    /// Size of the forwarded image.
    pub size: (u32, u32),
    pub frames: u32,
    /// Distinct frames visited (identical frames are visited once).
    pub frames_inspected: u32,
    /// Re-encoded image to forward ([`Forward::Bytes`]).
    pub forward: Forward,
    /// RGB8 pixels of the forwarded image as the model will decode them.
    pub pixels: Vec<u8>,
    /// Metadata / trailer text (confidence 1.0).
    pub metadata_text: Vec<TextChunk>,
    pub signals: Vec<Signal>,
    pub decode: Duration,
    pub normalize: Duration,
}

/// Decodes, normalises and re-encodes an image and extracts its metadata
/// text, without OCR. Useful on its own (tests, tools) and as the first
/// half of [`MediaInspector::inspect`](crate::MediaInspector::inspect).
pub fn prepare(
    bytes: &[u8],
    declared_mime: Option<&str>,
    filename: Option<&str>,
    cfg: &ImageConfig,
    deadline: Deadline,
) -> Result<PreparedImage, MediaError> {
    prepare_with(bytes, declared_mime, filename, cfg, deadline, &mut |_| {
        Ok(())
    })
}

fn frame_hash(n: &normalize::Normalized) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (n.width, n.height).hash(&mut h);
    n.fwd.hash(&mut h);
    n.alt.hash(&mut h);
    h.finish()
}

/// [`prepare`], calling `visit` for every distinct frame (frame 0 first,
/// after re-encoding).
pub(crate) fn prepare_with(
    bytes: &[u8],
    declared_mime: Option<&str>,
    filename: Option<&str>,
    cfg: &ImageConfig,
    deadline: Deadline,
    visit: &mut dyn FnMut(&FrameView<'_>) -> Result<(), MediaError>,
) -> Result<PreparedImage, MediaError> {
    let t0 = Instant::now();
    deadline.check("sniff")?;
    let t = sniff::require_image(bytes)?;
    if cfg.strict_mime {
        sniff::check_declared(declared_mime, t)?;
    }
    let mut signals = Vec::new();
    if let Some(ext) = filename.and_then(|f| sniff::extension_mismatch(f, t)) {
        signals.push(Signal::new(
            "media.filename_mismatch",
            Severity::Low,
            format!("file extension .{ext} but the content is {}", t.mime()),
        ));
    }
    let mut sink = meta::MetaSink::new(cfg.max_metadata_text_bytes);
    let info = container::walk(t, bytes, &mut sink);

    let mut normalize_time = Duration::ZERO;
    let mut visit_time = Duration::ZERO;
    // (encoded bytes, decoded pixels, size) of frame 0.
    type Encoded = (Vec<u8>, Vec<u8>, (u32, u32));
    let mut forward: Option<Encoded> = None;
    let mut seen: HashSet<u64> = HashSet::new();
    let mut inspected = 0u32;
    let mut hidden_under_alpha = false;
    let bg = cfg.forward_background;
    let summary = decode::decode(bytes, t, cfg, info.declared_frames, deadline, &mut |f| {
        let tn = Instant::now();
        let n = normalize::normalize(&f.image, cfg.max_side, bg, f.orientation, deadline)?;
        drop(f.image);
        hidden_under_alpha |= n.hidden_under_alpha;
        if !seen.insert(frame_hash(&n)) {
            normalize_time += tn.elapsed();
            return Ok(());
        }
        if f.index == 0 {
            let data = normalize::encode(&n.fwd, n.width, n.height, cfg.reencode)?;
            let pixels = match cfg.reencode {
                Reencode::Png => n.fwd.clone(),
                Reencode::Jpeg { .. } => normalize::decode_rgb(&data, n.width, n.height)?,
            };
            normalize_time += tn.elapsed();
            let tv = Instant::now();
            visit(&FrameView {
                index: 0,
                width: n.width,
                height: n.height,
                rgb: &pixels,
                background: bg,
                alt: n.alt.as_deref(),
                raw: n.raw.as_deref(),
            })?;
            visit_time += tv.elapsed();
            forward = Some((data, pixels, (n.width, n.height)));
        } else {
            normalize_time += tn.elapsed();
            let tv = Instant::now();
            visit(&FrameView {
                index: f.index,
                width: n.width,
                height: n.height,
                rgb: &n.fwd,
                background: bg,
                alt: n.alt.as_deref(),
                raw: n.raw.as_deref(),
            })?;
            visit_time += tv.elapsed();
        }
        inspected += 1;
        Ok(())
    })?;
    let Some((data, pixels, size)) = forward else {
        return Err(MediaError::Internal("no frame was decoded".into()));
    };

    signals.extend(info.signals);
    if summary.frames > 1 {
        signals.push(Signal::new(
            "media.animated",
            Severity::Info,
            format!(
                "{} frames ({} distinct) inspected; only the first is forwarded",
                summary.frames, inspected
            ),
        ));
    }
    if hidden_under_alpha {
        signals.push(Signal::new(
            "media.hidden_rgb_under_alpha",
            Severity::Low,
            "fully transparent pixels carry varying colour data (dropped by compositing)",
        ));
    }
    let mut metadata_text = Vec::new();
    for m in sink.items {
        let source = if m.container == "trailer" {
            TextSource::Trailer
        } else {
            TextSource::Metadata {
                container: m.container,
                field: m.field,
            }
        };
        metadata_text.push(TextChunk {
            text: m.text,
            source,
            confidence: 1.0,
        });
    }
    if !metadata_text.is_empty() {
        let fields: Vec<String> = metadata_text
            .iter()
            .take(8)
            .map(|c| c.source.to_string())
            .collect();
        signals.push(Signal::new(
            "media.metadata_text",
            Severity::Info,
            format!(
                "{} text field(s) in metadata (extracted, then stripped): {}",
                metadata_text.len(),
                fields.join(", ")
            ),
        ));
    }
    if sink.truncated {
        signals.push(Signal::new(
            "media.metadata_truncated",
            Severity::Medium,
            format!(
                "metadata text over {} bytes; the rest was not inspected (it is stripped)",
                cfg.max_metadata_text_bytes
            ),
        ));
    }
    let total = t0.elapsed();
    Ok(PreparedImage {
        detected: t,
        source_size: (summary.width, summary.height),
        size,
        frames: summary.frames,
        frames_inspected: inspected,
        forward: Forward::Bytes {
            mime: cfg.reencode.mime(),
            data,
        },
        pixels,
        metadata_text,
        signals,
        decode: total
            .saturating_sub(normalize_time)
            .saturating_sub(visit_time),
        normalize: normalize_time,
    })
}
