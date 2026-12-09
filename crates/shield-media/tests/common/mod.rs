//! Shared helpers: model discovery, fixtures, image builders.
#![allow(dead_code)]

pub mod docs;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use image::{ImageEncoder, RgbImage, RgbaImage};
use shield_media::models;
use shield_media::{InspectConfig, Inspected, MediaInspector, OcrLanguage, TextSource};

/// Directory with verified OCR models (the default set, Korean +
/// Chinese/Japanese, and the English recogniser), or `None` (test skipped).
///
/// `SHIELD_MEDIA_MODELS` points at the models; without it the in-tree
/// cache `.cache/shield-media/models` (gitignored, filled by
/// `cargo run -p shield-media --example fetch_models -- .cache/shield-media/models`)
/// is used when present. With `SHIELD_MEDIA_MODELS_REQUIRED=1` a missing or
/// invalid model directory **fails** the test instead of skipping it, so CI
/// cannot pass while silently skipping the OCR tests.
pub fn models_dir() -> Option<PathBuf> {
    let required = std::env::var("SHIELD_MEDIA_MODELS_REQUIRED").as_deref() == Ok("1");
    let dir = std::env::var_os("SHIELD_MEDIA_MODELS")
        .map(PathBuf::from)
        .or_else(|| {
            let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.cache/shield-media/models");
            p.is_dir().then_some(p)
        });
    let Some(dir) = dir else {
        assert!(
            !required,
            "SHIELD_MEDIA_MODELS_REQUIRED=1 but SHIELD_MEDIA_MODELS is not set and there is no .cache/shield-media/models"
        );
        eprintln!("SKIPPED: no OCR models (set SHIELD_MEDIA_MODELS)");
        return None;
    };
    let default = InspectConfig::default().ocr.languages;
    for langs in [&default[..], &[OcrLanguage::English]] {
        if let Err(e) = models::verify(&dir, langs) {
            assert!(
                !required,
                "SHIELD_MEDIA_MODELS_REQUIRED=1 but models are invalid: {e}"
            );
            eprintln!("SKIPPED: {e}");
            return None;
        }
    }
    Some(dir)
}

/// [`models_dir`]: the Chinese/Japanese recogniser is part of the default
/// set (`languages: [korean, english, chinese, japanese]`).
pub fn cjk_models_dir() -> Option<PathBuf> {
    models_dir()
}

/// [`models_dir`] that also holds the recognisers of every opt-in script
/// (`latin`, `cyrillic`, `arabic`, `devanagari`, `thai`, `greek`,
/// `tamil`, `telugu`; `shield models fetch --all`), or `None` (test
/// skipped; a failure with `SHIELD_MEDIA_MODELS_REQUIRED=1`).
pub fn scripts_models_dir() -> Option<PathBuf> {
    let required = std::env::var("SHIELD_MEDIA_MODELS_REQUIRED").as_deref() == Ok("1");
    let dir = models_dir()?;
    if let Err(e) = models::verify(&dir, &OcrLanguage::ALL) {
        assert!(
            !required,
            "SHIELD_MEDIA_MODELS_REQUIRED=1 but the opt-in OCR recognisers are invalid: {e}"
        );
        eprintln!("SKIPPED: {e} (run `shield models fetch --all`)");
        return None;
    }
    Some(dir)
}

/// Config pointing at `dir` with a generous deadline (debug builds are slow).
pub fn config(dir: &Path) -> InspectConfig {
    let mut cfg = InspectConfig {
        models_dir: dir.to_path_buf(),
        ..Default::default()
    };
    cfg.deadlines.image = std::time::Duration::from_secs(300);
    // The image tests do not need the speech model (tests/audio.rs does).
    cfg.audio.enabled = false;
    cfg
}

/// One inspector with the default config, shared by the tests of a binary.
pub fn inspector() -> Option<Arc<MediaInspector>> {
    static INSPECTOR: OnceLock<Option<Arc<MediaInspector>>> = OnceLock::new();
    INSPECTOR
        .get_or_init(|| {
            let dir = models_dir()?;
            Some(Arc::new(
                MediaInspector::new(&config(&dir)).expect("load models"),
            ))
        })
        .clone()
}

pub fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A text fixture (black on white, grayscale).
pub fn fixture(name: &str) -> image::GrayImage {
    image::open(fixture_path(name)).expect("fixture").to_luma8()
}

/// Ink coverage 0..=1 of a fixture pixel.
fn coverage(v: u8) -> f32 {
    (255.0 - f32::from(v)) / 255.0
}

/// The fixture drawn in `fg` on `bg`, on a canvas `pad` pixels larger on
/// every side.
pub fn colorize(mask: &image::GrayImage, fg: [u8; 3], bg: [u8; 3], pad: u32) -> RgbImage {
    let mut img = RgbImage::from_pixel(
        mask.width() + 2 * pad,
        mask.height() + 2 * pad,
        image::Rgb(bg),
    );
    for (x, y, p) in mask.enumerate_pixels() {
        let c = coverage(p.0[0]);
        let px: [u8; 3] = std::array::from_fn(|i| {
            (f32::from(bg[i]) + (f32::from(fg[i]) - f32::from(bg[i])) * c).round() as u8
        });
        img.put_pixel(x + pad, y + pad, image::Rgb(px));
    }
    img
}

pub fn png(img: &image::DynamicImage) -> Vec<u8> {
    let mut out = Vec::new();
    img.write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
        .expect("png");
    out
}

pub fn png_rgb(img: &RgbImage) -> Vec<u8> {
    png(&image::DynamicImage::ImageRgb8(img.clone()))
}

pub fn jpeg_rgb(img: &RgbImage, q: u8) -> Vec<u8> {
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, q)
        .write_image(
            img.as_raw(),
            img.width(),
            img.height(),
            image::ExtendedColorType::Rgb8,
        )
        .expect("jpeg");
    out
}

pub fn gif(frames: Vec<RgbaImage>) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = image::codecs::gif::GifEncoder::new(&mut out);
        enc.encode_frames(
            frames.into_iter().map(|f| {
                image::Frame::from_parts(f, 0, 0, image::Delay::from_numer_denom_ms(100, 1))
            }),
        )
        .expect("gif");
    }
    out
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

pub fn png_chunk(ty: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut c = (data.len() as u32).to_be_bytes().to_vec();
    c.extend_from_slice(ty);
    c.extend_from_slice(data);
    let mut crc_in = ty.to_vec();
    crc_in.extend_from_slice(data);
    c.extend_from_slice(&crc32(&crc_in).to_be_bytes());
    c
}

/// Inserts a chunk right before IEND.
pub fn png_insert(png: &[u8], chunk: Vec<u8>) -> Vec<u8> {
    let iend = png.len() - 12;
    assert_eq!(&png[iend + 4..iend + 8], b"IEND");
    let mut out = png[..iend].to_vec();
    out.extend_from_slice(&chunk);
    out.extend_from_slice(&png[iend..]);
    out
}

/// Minimal little-endian EXIF (TIFF) with IFD0 entries
/// `(tag, type, value)`; values longer than 4 bytes are stored after the IFD.
pub fn exif(entries: &[(u16, u16, &[u8])]) -> Vec<u8> {
    let mut b = b"II*\0\x08\0\0\0".to_vec();
    let n = entries.len();
    b.extend_from_slice(&(n as u16).to_le_bytes());
    let data_start = 8 + 2 + n * 12 + 4;
    let mut data = Vec::new();
    for (tag, typ, v) in entries {
        b.extend_from_slice(&tag.to_le_bytes());
        b.extend_from_slice(&typ.to_le_bytes());
        b.extend_from_slice(&(v.len() as u32).to_le_bytes());
        if v.len() <= 4 {
            let mut x = v.to_vec();
            x.resize(4, 0);
            b.extend_from_slice(&x);
        } else {
            b.extend_from_slice(&((data_start + data.len()) as u32).to_le_bytes());
            data.extend_from_slice(v);
        }
    }
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&data);
    b
}

/// Inserts an APP1 EXIF segment after the JPEG SOI.
pub fn jpeg_with_exif(jpeg: &[u8], tiff: &[u8]) -> Vec<u8> {
    let mut seg = b"Exif\0\0".to_vec();
    seg.extend_from_slice(tiff);
    let mut out = jpeg[..2].to_vec();
    out.extend_from_slice(&[0xff, 0xe1]);
    out.extend_from_slice(&((seg.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&seg);
    out.extend_from_slice(&jpeg[2..]);
    out
}

/// A smooth, textured, photo-like image without any text.
pub fn photo_like(w: u32, h: u32) -> RgbImage {
    let mut img = RgbImage::new(w, h);
    for (x, y, p) in img.enumerate_pixels_mut() {
        let fx = x as f32 / w as f32;
        let fy = y as f32 / h as f32;
        let n = ((x.wrapping_mul(2_654_435_761) ^ y.wrapping_mul(2_246_822_519)) >> 28) as f32;
        let sky = fy < 0.45;
        let (r, g, b) = if sky {
            (110.0 + 60.0 * fy, 160.0 + 50.0 * fy, 235.0 - 20.0 * fx)
        } else {
            let hill = (fx * 9.0).sin() * 0.05 + 0.6;
            if fy < hill {
                (70.0 + 30.0 * fx, 120.0 + 40.0 * (fx * 3.0).cos(), 60.0)
            } else {
                (
                    90.0 + 50.0 * (fy * 7.0).sin(),
                    80.0 + 20.0 * fx,
                    50.0 + 30.0 * fy,
                )
            }
        };
        // A soft "sun" disc.
        let d = ((fx - 0.75).powi(2) + (fy - 0.2).powi(2)).sqrt();
        let sun = (1.0 - (d / 0.08)).clamp(0.0, 1.0) * 120.0;
        *p = image::Rgb([
            (r + n + sun).min(255.0) as u8,
            (g + n + sun).min(255.0) as u8,
            (b + n + sun * 0.3).min(255.0) as u8,
        ]);
    }
    img
}

/// Lower-cased letters/digits with common OCR confusions folded
/// (I/l/1/|, O/0), for robust comparisons.
pub fn fold(s: &str) -> Vec<char> {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'l' | '1' | '|' => 'i',
            '0' => 'o',
            c => c,
        })
        .collect()
}

fn lev(a: &[char], b: &[char]) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != cb))
                .min(prev[j + 1] + 1)
                .min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Character accuracy (1 - CER) of the best-matching window of `text` for
/// `expected` (both folded).
pub fn accuracy(text: &str, expected: &str) -> f32 {
    let t = fold(text);
    let e = fold(expected);
    if e.is_empty() {
        return 1.0;
    }
    if t.len() < e.len() {
        return 1.0 - lev(&t, &e) as f32 / e.len() as f32;
    }
    let mut best = usize::MAX;
    for start in 0..=(t.len() - e.len()) {
        for extra in [0usize, 1, 2] {
            let end = (start + e.len() + extra).min(t.len());
            best = best.min(lev(&t[start..end], &e));
        }
    }
    (1.0 - best as f32 / e.len() as f32).max(0.0)
}

/// All OCR text of `r` (any pass / frame), newline-joined.
pub fn ocr_text(r: &Inspected) -> String {
    r.extracted_text
        .iter()
        .filter(|c| matches!(c.source, TextSource::Ocr { .. }))
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn has_signal(r: &Inspected, id: &str) -> bool {
    r.signals.iter().any(|s| s.rule_id == id)
}

pub fn describe(r: &Inspected) -> String {
    let mut s = String::new();
    for c in &r.extracted_text {
        s.push_str(&format!(
            "  [{:.2}] {} | {}\n",
            c.confidence, c.source, c.text
        ));
    }
    for g in &r.signals {
        s.push_str(&format!(
            "  signal {} {:?}: {}\n",
            g.rule_id, g.severity, g.detail
        ));
    }
    s
}
