//! Times audio inspection (decode, normalise, Whisper) on a file.
//!
//! ```sh
//! cargo run --release -p shield-media --example audio_bench -- <models_dir> <audio.wav|mp3> [whisper-small|whisper-base] [threads]
//! ```
//!
//! Prints the transcript, signals, stage timings and the process RSS
//! after loading and after inspecting.

use std::time::{Duration, Instant};

use shield_media::audio::SpeechModel;
use shield_media::{InspectConfig, MediaInput, MediaInspector, MediaKind};

fn rss_mb() -> String {
    let pid = std::process::id().to_string();
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map_or_else(|| "?".into(), |kb| format!("{} MB", kb / 1024))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: audio_bench <models_dir> <audio> [model] [threads]");
        std::process::exit(2);
    }
    let mut cfg = InspectConfig {
        models_dir: args[0].clone().into(),
        ..Default::default()
    };
    if let Some(m) = args.get(2) {
        cfg.audio.model = SpeechModel::from_name(m).expect("model name");
    }
    if let Some(t) = args.get(3) {
        cfg.audio.threads = t.parse().expect("threads");
    }
    cfg.audio.max_duration = Duration::from_secs(600);
    cfg.deadlines.audio = Duration::from_secs(600);
    println!("rss before load: {}", rss_mb());
    let t = Instant::now();
    let insp = MediaInspector::new(&cfg).expect("load models");
    println!(
        "load (OCR + {}): {:?}, rss {}",
        cfg.audio.model.name(),
        t.elapsed(),
        rss_mb()
    );
    let bytes = std::fs::read(&args[1]).expect("read audio");
    let input = MediaInput {
        kind: MediaKind::Audio,
        declared_mime: None,
        filename: Some(args[1].clone()),
        bytes,
    };
    for run in 0..2 {
        let r = insp
            .inspect(&input, insp.deadline_for(MediaKind::Audio))
            .expect("inspect");
        let s = &r.stats;
        println!(
            "run {run}: total {:?} (decode {:?}, normalise {:?}, speech {:?}), {} window(s), {} transcribed, rss {}",
            s.total, s.decode, s.normalize, s.ocr, s.frames, s.frames_inspected, rss_mb()
        );
        if run == 0 {
            for c in &r.extracted_text {
                println!("  [{:.2}] {} | {}", c.confidence, c.source, c.text);
            }
            for g in &r.signals {
                println!("  signal {} {:?}: {}", g.rule_id, g.severity, g.detail);
            }
        }
    }
}
