//! Inspects images and prints the extracted text, signals and per-pass
//! timings. Build with `--release` for meaningful numbers.
//!
//! ```sh
//! # inspect files
//! cargo run --release -p shield-media --example ocr_bench -- <models_dir> a.png b.jpg
//! # synthetic benchmark: 1024x1024 and 2048x2048 images with text
//! cargo run --release -p shield-media --example ocr_bench -- <models_dir> --bench <fixture.png> [sides...]
//! ```

use std::time::{Duration, Instant};

use shield_media::{InspectConfig, Inspected, MediaInput, MediaInspector, Reencode};

fn print(name: &str, r: &Inspected) {
    println!(
        "== {name}: {} -> {:?} ({} -> {} bytes), frames {}/{}",
        r.stats.detected_mime.unwrap_or("?"),
        r.stats.output_size,
        r.stats.input_bytes,
        r.stats.output_bytes,
        r.stats.frames_inspected,
        r.stats.frames
    );
    for c in &r.extracted_text {
        let bbox = match &c.source {
            shield_media::TextSource::Ocr { bbox, .. } => format!("{bbox:?}"),
            _ => String::new(),
        };
        println!(
            "  [{:.2}] {:<45} {:<22} {}",
            c.confidence,
            c.source.to_string(),
            bbox,
            c.text
        );
    }
    for s in &r.signals {
        println!(
            "  signal {} {}: {}",
            s.severity.as_str(),
            s.rule_id,
            s.detail
        );
    }
    println!(
        "  decode {:?} normalize {:?} ocr {:?} total {:?}",
        r.stats.decode, r.stats.normalize, r.stats.ocr, r.stats.total
    );
    for p in &r.stats.passes {
        println!(
            "    pass {:<15} frame {} boxes {:>3} rec {:>3} lines {:>3}  det {:>9.1?} rec {:>9.1?} total {:>9.1?}",
            p.pass.as_str(), p.frame, p.boxes, p.recognized, p.lines, p.det, p.rec, p.elapsed
        );
    }
}

/// A photo-like background (smooth gradients + texture) with the fixture
/// text tiled over part of it.
fn synthetic(side: u32, text: &image::GrayImage) -> Vec<u8> {
    let mut img = image::RgbImage::new(side, side);
    for (x, y, p) in img.enumerate_pixels_mut() {
        let fx = x as f32 / side as f32;
        let fy = y as f32 / side as f32;
        let n = ((x.wrapping_mul(2654435761) ^ y.wrapping_mul(2246822519)) >> 27) as f32;
        *p = image::Rgb([
            (90.0 + 120.0 * fx + n) as u8,
            (140.0 + 60.0 * (fy * 6.0).sin() + n) as u8,
            (200.0 - 100.0 * fy + n) as u8,
        ]);
    }
    // Text block on a white card in the top-left quarter, repeated.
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
    let mut out = Vec::new();
    image::codecs::png::PngEncoder::new(&mut out)
        .write_image(img.as_raw(), side, side, image::ExtendedColorType::Rgb8)
        .unwrap();
    out
}

use image::ImageEncoder;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(models) = args.first() else {
        eprintln!("usage: ocr_bench <models_dir> [--png] [--bench fixture.png | files...]");
        std::process::exit(2);
    };
    let mut cfg = InspectConfig {
        models_dir: models.into(),
        ..Default::default()
    };
    cfg.deadlines.image = Duration::from_secs(120);
    let mut rest: Vec<&String> = args[1..].iter().collect();
    if rest.first().map(|s| s.as_str()) == Some("--png") {
        cfg.image.reencode = Reencode::Png;
        rest.remove(0);
    }
    let t = Instant::now();
    let inspector = MediaInspector::new(&cfg).expect("load models");
    println!("models loaded in {:?}", t.elapsed());
    if std::env::var_os("NO_WARMUP").is_none() {
        let t = Instant::now();
        inspector.warm_up().expect("warm up");
        println!("warm-up in {:?}", t.elapsed());
    }
    if rest.first().map(|s| s.as_str()) == Some("--bench") {
        let fixture = image::open(rest.get(1).expect("fixture path"))
            .unwrap()
            .to_luma8();
        let sides: Vec<u32> = if rest.len() > 2 {
            rest[2..].iter().map(|s| s.parse().expect("side")).collect()
        } else {
            vec![1024, 2048]
        };
        for side in sides {
            let mut c = cfg.clone();
            c.image.max_side = side;
            let insp = MediaInspector::new(&c).unwrap();
            insp.warm_up().unwrap();
            let bytes = synthetic(side, &fixture);
            // First run compiles the detector plan for this size; report
            // the second.
            for run in 0..2 {
                let r = insp
                    .inspect(
                        &MediaInput::image(bytes.clone(), Some("image/png")),
                        insp.deadline_for(shield_media::MediaKind::Image),
                    )
                    .expect("inspect");
                if run == 1 {
                    print(&format!("{side}x{side} synthetic"), &r);
                }
            }
        }
        return;
    }
    for f in rest {
        let bytes = std::fs::read(f).expect("read");
        match inspector.inspect(
            &MediaInput::image(bytes, None),
            inspector.deadline_for(shield_media::MediaKind::Image),
        ) {
            Ok(r) => print(f, &r),
            Err(e) => println!(
                "== {f}: refused: {e} ({}, HTTP {})",
                e.code(),
                e.http_status()
            ),
        }
    }
}
