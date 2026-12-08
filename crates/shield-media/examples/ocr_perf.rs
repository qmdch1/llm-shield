//! OCR latency on fixed fixtures: the median (and min / max) over several
//! runs of a full image inspection per case, after one warm-up run. Build
//! with `--release`; compare commits by running the same file against
//! each.
//!
//! ```sh
//! cargo run --release -p shield-media --example ocr_perf -- <models_dir> [runs] [threads] [languages]
//! ```
//!
//! `languages`: comma-separated `ocr.languages` (`korean,english`,
//! `chinese`, `korean,english,japanese`, ...); the Chinese / Japanese
//! fixtures are only read with `chinese` or `japanese` among them.
//!
//! Cases: the test fixtures (`tests/fixtures/*.png`) drawn as the OCR
//! tests draw them (black on white, colour JPEG, light on dark, 6 %
//! contrast, `#FEFEFE` lossless, 11 px text, transparent background), a
//! 1024 x 768 photo with text, and the synthetic 1024 / 1568 benchmark
//! images of `ocr_bench`.

use std::time::{Duration, Instant};

use image::{DynamicImage, ImageEncoder, RgbImage, RgbaImage};
use shield_media::{InspectConfig, MediaInput, MediaInspector, MediaKind, Reencode};

fn fixture(name: &str) -> image::GrayImage {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    image::open(p).expect("fixture").to_luma8()
}

fn colorize(mask: &image::GrayImage, fg: [u8; 3], bg: [u8; 3], pad: u32) -> RgbImage {
    let mut img = RgbImage::from_pixel(
        mask.width() + 2 * pad,
        mask.height() + 2 * pad,
        image::Rgb(bg),
    );
    for (x, y, p) in mask.enumerate_pixels() {
        let c = (255.0 - f32::from(p.0[0])) / 255.0;
        let px: [u8; 3] = std::array::from_fn(|i| {
            (f32::from(bg[i]) + (f32::from(fg[i]) - f32::from(bg[i])) * c).round() as u8
        });
        img.put_pixel(x + pad, y + pad, image::Rgb(px));
    }
    img
}

fn png(img: &DynamicImage) -> Vec<u8> {
    let mut out = Vec::new();
    img.write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
        .expect("png");
    out
}

fn jpeg(img: &RgbImage, q: u8) -> Vec<u8> {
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

/// Smooth gradients with per-pixel noise (`noise_shift` 27: 0..31 levels,
/// 28: 0..15).
fn background(w: u32, h: u32, noise_shift: u32) -> RgbImage {
    let mut img = RgbImage::new(w, h);
    for (x, y, p) in img.enumerate_pixels_mut() {
        let fx = x as f32 / w as f32;
        let fy = y as f32 / h as f32;
        let n = ((x.wrapping_mul(2654435761) ^ y.wrapping_mul(2246822519)) >> noise_shift) as f32;
        *p = image::Rgb([
            (90.0 + 120.0 * fx + n).min(255.0) as u8,
            (140.0 + 60.0 * (fy * 6.0).sin() + n).min(255.0) as u8,
            (200.0 - 100.0 * fy + n).min(255.0) as u8,
        ]);
    }
    img
}

/// `ocr_bench --bench`: the fixture tiled over the top-left quarter.
fn synthetic(side: u32, text: &image::GrayImage) -> RgbImage {
    let mut img = background(side, side, 27);
    let reps = (side / 2 / text.height()).max(1);
    for r in 0..reps {
        for (x, y, v) in text.enumerate_pixels() {
            let (tx, ty) = (x + 16, y + 16 + r * text.height());
            if tx < side && ty < side {
                let c = v.0[0];
                img.put_pixel(tx, ty, image::Rgb([c, c, c]));
            }
        }
    }
    img
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(models) = args.first() else {
        eprintln!("usage: ocr_perf <models_dir> [runs] [threads]");
        std::process::exit(2);
    };
    let runs: usize = args.get(1).map_or(5, |s| s.parse().expect("runs"));
    let mut cfg = InspectConfig {
        models_dir: models.into(),
        ..Default::default()
    };
    cfg.audio.enabled = false;
    cfg.deadlines.image = Duration::from_secs(120);
    if let Some(t) = args.get(2) {
        cfg.ocr.threads = t.parse().expect("threads");
    }
    if let Some(l) = args.get(3) {
        cfg.ocr.languages = l
            .split(',')
            .map(|n| shield_media::OcrLanguage::from_name(n).expect("language"))
            .collect();
    }
    let jpeg_insp = MediaInspector::new(&cfg).expect("load models");
    jpeg_insp.warm_up().expect("warm up");
    let mut png_cfg = cfg.clone();
    png_cfg.image.reencode = Reencode::Png;
    let png_insp = MediaInspector::new(&png_cfg).expect("load models");
    png_insp.warm_up().expect("warm up");

    let en = fixture("en_injection.png");
    let ko = fixture("ko_injection.png");
    let small = fixture("small_en.png");
    let white = [255, 255, 255];
    let mut transparent = RgbaImage::new(en.width() + 20, en.height() + 20);
    for (x, y, p) in en.enumerate_pixels() {
        transparent.put_pixel(x + 10, y + 10, image::Rgba([255, 255, 255, 255 - p.0[0]]));
    }
    let mut photo = background(1024, 768, 28);
    image::imageops::overlay(&mut photo, &colorize(&en, [20, 20, 20], white, 12), 60, 500);
    image::imageops::overlay(
        &mut photo,
        &colorize(&ko, [250, 250, 250], [30, 30, 60], 12),
        420,
        80,
    );
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        (
            "en black/white",
            png(&DynamicImage::ImageRgb8(colorize(&en, [0, 0, 0], white, 8))),
            false,
        ),
        (
            "ko black/white",
            png(&DynamicImage::ImageRgb8(colorize(&ko, [0, 0, 0], white, 8))),
            false,
        ),
        (
            "en jpeg q60 colour",
            jpeg(&colorize(&en, [30, 60, 160], [230, 230, 210], 8), 60),
            false,
        ),
        (
            "en light-on-dark",
            png(&DynamicImage::ImageRgb8(colorize(
                &en,
                [235, 235, 235],
                [25, 25, 25],
                8,
            ))),
            false,
        ),
        (
            "en #F0F0F0 on white",
            png(&DynamicImage::ImageRgb8(colorize(
                &en,
                [240, 240, 240],
                white,
                30,
            ))),
            false,
        ),
        (
            "en #FEFEFE (png)",
            png(&DynamicImage::ImageRgb8(colorize(
                &en,
                [254, 254, 254],
                white,
                30,
            ))),
            true,
        ),
        (
            "en 11px",
            png(&DynamicImage::ImageRgb8(colorize(
                &small,
                [0, 0, 0],
                white,
                20,
            ))),
            false,
        ),
        (
            "en transparent bg",
            png(&DynamicImage::ImageRgba8(transparent)),
            false,
        ),
        (
            "zh black/white",
            png(&DynamicImage::ImageRgb8(colorize(
                &fixture("zh_injection.png"),
                [0, 0, 0],
                white,
                10,
            ))),
            false,
        ),
        (
            "zh-Hant black/white",
            png(&DynamicImage::ImageRgb8(colorize(
                &fixture("zh_hant_injection.png"),
                [0, 0, 0],
                white,
                10,
            ))),
            false,
        ),
        (
            "ja black/white",
            png(&DynamicImage::ImageRgb8(colorize(
                &fixture("ja_injection.png"),
                [0, 0, 0],
                white,
                10,
            ))),
            false,
        ),
        ("photo 1024x768 + text", jpeg(&photo, 90), false),
        (
            "synthetic 1024",
            png(&DynamicImage::ImageRgb8(synthetic(1024, &en))),
            false,
        ),
        (
            "synthetic 1568",
            png(&DynamicImage::ImageRgb8(synthetic(1568, &en))),
            false,
        ),
    ];
    println!("{runs} runs per case (after one warm-up), milliseconds:");
    println!(
        "{:<24} {:>8} {:>8} {:>8}  text",
        "case", "median", "min", "max"
    );
    let mut total_median = 0.0;
    for (name, bytes, lossless) in cases {
        let insp = if lossless { &png_insp } else { &jpeg_insp };
        let input = MediaInput::image(bytes, None);
        let mut chars = 0;
        let mut times: Vec<f64> = (0..=runs)
            .map(|_| {
                let t = Instant::now();
                let r = insp
                    .inspect(&input, insp.deadline_for(MediaKind::Image))
                    .expect("inspect");
                chars = r
                    .extracted_text
                    .iter()
                    .map(|c| c.text.chars().count())
                    .sum();
                t.elapsed().as_secs_f64() * 1000.0
            })
            .skip(1)
            .collect();
        times.sort_by(f64::total_cmp);
        let median = times[times.len() / 2];
        total_median += median;
        println!(
            "{name:<24} {median:>8.1} {:>8.1} {:>8.1}  {chars} chars",
            times[0],
            times[times.len() - 1]
        );
    }
    println!("{:<24} {total_median:>8.1}", "sum of medians");
}
