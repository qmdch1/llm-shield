//! Peak resident set size of one inspection, per kind and format, with
//! inputs built to maximise memory (not only size). Each input is
//! inspected in its own child process and the peak is read from the
//! operating system (`/usr/bin/time -l` on macOS, `VmHWM` on Linux), so
//! nothing else of the measuring program counts.
//!
//! ```sh
//! cargo build --release -p shield-media --example mem_peak
//! E=target/release/examples/mem_peak
//! $E list                       # the cases
//! $E gen DIR [CASE...]          # writes the inputs (one file per case)
//! $E all DIR [MODELS] [CASE...] # runs every input in a child, prints a table
//! $E run FILE [MODELS]          # one inspection (what `all` runs)
//! ```
//!
//! `MODELS` is the models directory: without it images and audio are
//! refused (no OCR / speech model) and scanned document pages are refused,
//! so only the parsers are measured. With it, the models are loaded before
//! the "before" sample, which is subtracted: the table shows the memory of
//! the inspection on top of the loaded models.
//!
//! The file name of an input is `<case>.<kind>` (`document`, `image`,
//! `audio`); the inspection uses the defaults of [`InspectConfig`] (20 MiB
//! inputs, per-kind deadlines 20 / 60 / 30 s).

#[path = "../tests/common/docs.rs"]
mod docs;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use docs::Pdf;
use shield_media::{InspectConfig, MediaInput, MediaInspector, MediaKind};

const MIB: usize = 1024 * 1024;

type Build = fn() -> Vec<u8>;

/// (name, kind, what the input maximises, builder).
fn cases() -> Vec<(&'static str, MediaKind, &'static str, Build)> {
    vec![
        (
            "pdf-objstm-names-8m",
            MediaKind::Document,
            "object stream (Flate) holding one array of 8 MiB of empty names",
            || pdf_objstm(&[array_of(b"/", 8 * MIB)]),
        ),
        (
            "pdf-objstm-names-64m",
            MediaKind::Document,
            "object stream (Flate) holding one array of 64 MiB of empty names",
            || pdf_objstm(&[array_of(b"/", 64 * MIB)]),
        ),
        (
            "pdf-objstm-ints-4x64m",
            MediaKind::Document,
            "four object streams of 64 MiB of integers (the 256 MiB budget)",
            || {
                let a = array_of(b"0 ", 64 * MIB - 64);
                pdf_objstm(&[a.clone(), a.clone(), a.clone(), a])
            },
        ),
        (
            "pdf-raw-ints-16m",
            MediaKind::Document,
            "uncompressed file: one array of 16 MiB of integers",
            || pdf_raw(&array_of(b"0 ", 16 * MIB)),
        ),
        (
            "pdf-shared-resources",
            MediaKind::Document,
            "500 pages sharing one resource dictionary with a 64 KiB array",
            || pdf_shared_resources(500, 64 * 1024),
        ),
        (
            "pdf-tj-string-8m",
            MediaKind::Document,
            "one Tj string of 8 MiB",
            || pdf_content(&tj_string(8 * MIB)),
        ),
        (
            "pdf-tj-string-60m",
            MediaKind::Document,
            "one Tj string of 60 MiB",
            || pdf_content(&tj_string(60 * MIB)),
        ),
        (
            "pdf-tj-array-8m",
            MediaKind::Document,
            "one TJ array of 8 MiB of empty strings",
            || pdf_content(&tj_array(8 * MIB)),
        ),
        (
            "pdf-tj-array-60m",
            MediaKind::Document,
            "one TJ array of 60 MiB of empty strings",
            || pdf_content(&tj_array(60 * MIB)),
        ),
        (
            "pdf-ordinary-500p",
            MediaKind::Document,
            "ordinary: 500 pages of text, 40 link annotations each",
            pdf_ordinary,
        ),
    ]
}

// ------------------------------------------------------------ PDF inputs

fn array_of(unit: &[u8], len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len + 2);
    v.push(b'[');
    while v.len() + unit.len() < len + 1 {
        v.extend_from_slice(unit);
    }
    v.push(b']');
    v
}

/// A one-page PDF whose objects 10.. are the members of object streams,
/// one stream per member.
fn pdf_objstm(members: &[Vec<u8>]) -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let content = p.flate("", b"BT /F1 12 Tf 72 720 Td (ordinary text) Tj ET");
    let font = p.add(docs::HELVETICA);
    let page = p.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> /Contents {content} 0 R >>"
    ));
    p.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    for (k, m) in members.iter().enumerate() {
        let head = format!("{} 0 ", 1000 + k);
        let mut data = head.clone().into_bytes();
        data.extend_from_slice(m);
        p.flate(&format!("/Type /ObjStm /N 1 /First {}", head.len()), &data);
    }
    p.finish(catalog, None)
}

/// A one-page PDF with an uncompressed object `body`.
fn pdf_raw(body: &[u8]) -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let page = p.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] >>"
    ));
    p.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    p.add(body);
    p.finish(catalog, None)
}

fn pdf_shared_resources(pages_n: usize, array: usize) -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let font = p.add(docs::HELVETICA);
    let mut res = format!("<< /Font << /F1 {font} 0 R >> /X ").into_bytes();
    res.extend(array_of(b"/", array));
    res.extend_from_slice(b" >>");
    let res = p.add(res);
    let content = p.flate("", b"BT /F1 12 Tf 72 720 Td (ordinary text) Tj ET");
    let kids: Vec<String> = (0..pages_n)
        .map(|_| {
            let k = p.add(format!(
                "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources {res} 0 R /Contents {content} 0 R >>"
            ));
            format!("{k} 0 R")
        })
        .collect();
    p.set(
        pages,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {pages_n} >>",
            kids.join(" ")
        ),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    p.finish(catalog, None)
}

fn tj_string(len: usize) -> Vec<u8> {
    let mut c = b"BT /F1 12 Tf 72 720 Td (".to_vec();
    c.resize(c.len() + len, b'A');
    c.extend_from_slice(b") Tj ET");
    c
}

fn tj_array(len: usize) -> Vec<u8> {
    let mut c = b"BT /F1 12 Tf 72 720 Td ".to_vec();
    c.extend(array_of(b"()", len));
    c.extend_from_slice(b" TJ ET");
    c
}

/// A one-page PDF with `content` (Flate) and Helvetica as `/F1`.
fn pdf_content(content: &[u8]) -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let font = p.add(docs::HELVETICA);
    let cs = p.flate("", content);
    let page = p.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cs} 0 R >>"
    ));
    p.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    p.finish(catalog, None)
}

/// 500 pages of text with link annotations: what a long report looks like.
fn pdf_ordinary() -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let font = p.add(docs::HELVETICA);
    let mut kids = Vec::new();
    for n in 0..500 {
        let mut c = String::from("BT /F1 10 Tf 12 TL 72 760 Td\n");
        for l in 0..55 {
            let _ = writeln!(
                c,
                "(Page {n} line {l}: quarterly figures, revenue and the notes to the accounts.) '"
            );
        }
        c.push_str("ET");
        let cs = p.flate("", c.as_bytes());
        let annots: Vec<String> = (0..40)
            .map(|a| {
                let o = p.add(format!(
                    "<< /Type /Annot /Subtype /Link /Rect [72 {} 300 {}] /Border [0 0 0] /A << /S /URI /URI (https://example.com/report/{n}/{a}) >> >>",
                    700 - a * 12,
                    710 - a * 12
                ));
                format!("{o} 0 R")
            })
            .collect();
        kids.push(p.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cs} 0 R /Annots [{}] >>",
            annots.join(" ")
        )));
    }
    let refs: Vec<String> = kids.iter().map(|k| format!("{k} 0 R")).collect();
    p.set(
        pages,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            refs.join(" "),
            kids.len()
        ),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    p.finish(catalog, None)
}

// ------------------------------------------------------------ driver

fn kind_name(k: MediaKind) -> &'static str {
    match k {
        MediaKind::Image => "image",
        MediaKind::Audio => "audio",
        MediaKind::Document => "document",
    }
}

/// Resident set size of this process in KiB (`ps`).
fn rss_kib() -> u64 {
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(0)
}

/// Peak resident set size of this process in KiB, where the system keeps
/// it (Linux).
fn hwm_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let l = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    l.split_whitespace().nth(1)?.parse().ok()
}

fn selected(names: &[String]) -> Vec<(&'static str, MediaKind, &'static str, Build)> {
    cases()
        .into_iter()
        .filter(|c| names.is_empty() || names.iter().any(|n| c.0.starts_with(n.as_str())))
        .collect()
}

fn gen(dir: &Path, names: &[String]) {
    std::fs::create_dir_all(dir).expect("dir");
    for (name, kind, _, build) in selected(names) {
        let path = dir.join(format!("{name}.{}", kind_name(kind)));
        if path.exists() {
            continue;
        }
        let b = build();
        std::fs::write(&path, &b).expect("write");
        eprintln!("{name}: {} bytes", b.len());
    }
}

fn run(file: &Path, models: Option<&Path>) {
    let kind = match file.extension().and_then(|e| e.to_str()) {
        Some("image") => MediaKind::Image,
        Some("audio") => MediaKind::Audio,
        _ => MediaKind::Document,
    };
    let mut cfg = InspectConfig {
        models_dir: models.map_or_else(|| PathBuf::from("/nonexistent"), Path::to_path_buf),
        ..InspectConfig::default()
    };
    cfg.audio.enabled = kind == MediaKind::Audio;
    let inspector = MediaInspector::new(&cfg).expect("inspector");
    let _ = inspector.warm_up();
    let bytes = std::fs::read(file).expect("read");
    let input = MediaInput {
        kind,
        declared_mime: None,
        filename: None,
        bytes,
    };
    let before = rss_kib();
    let t0 = Instant::now();
    let r = inspector.inspect(&input, inspector.deadline_for(kind));
    let ms = t0.elapsed().as_millis();
    let outcome = match &r {
        Ok(i) => format!("ok ({} bytes forwarded)", i.stats.output_bytes),
        Err(e) => format!("{}: {e}", e.code()),
    };
    drop(r);
    let hwm = hwm_kib()
        .map(|k| format!(" hwm_kib={k}"))
        .unwrap_or_default();
    println!("RESULT before_kib={before} ms={ms}{hwm} outcome={outcome}");
}

fn all(dir: &Path, models: Option<&Path>, names: &[String]) {
    gen(dir, names);
    let exe = std::env::current_exe().expect("exe");
    println!("| case | input | outcome | before (MiB) | peak (MiB) | inspection (MiB) | ms |");
    println!("|---|---|---|---|---|---|---|");
    for (name, kind, what, _) in selected(names) {
        let path = dir.join(format!("{name}.{}", kind_name(kind)));
        let mut cmd = if cfg!(target_os = "macos") {
            let mut c = std::process::Command::new("/usr/bin/time");
            c.arg("-l").arg(&exe);
            c
        } else {
            std::process::Command::new(&exe)
        };
        cmd.arg("run").arg(&path);
        if let Some(m) = models {
            cmd.arg(m);
        }
        let out = cmd.output().expect("child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let line = stdout
            .lines()
            .find(|l| l.starts_with("RESULT "))
            .unwrap_or("");
        let field = |k: &str| -> Option<u64> {
            line.split_whitespace()
                .find_map(|w| w.strip_prefix(k))
                .and_then(|v| v.parse().ok())
        };
        let before = field("before_kib=").unwrap_or(0);
        let peak = field("hwm_kib=").or_else(|| {
            stderr
                .lines()
                .find(|l| l.contains("maximum resident set size"))
                .and_then(|l| l.split_whitespace().next())
                .and_then(|v| v.parse::<u64>().ok())
                .map(|b| b / 1024)
        });
        let outcome = line.split_once("outcome=").map_or_else(
            || format!("child failed: {}", out.status),
            |(_, o)| o.to_string(),
        );
        let outcome: String = outcome.chars().take(90).collect();
        let ms = field("ms=").unwrap_or(0);
        let size = std::fs::metadata(&path).map_or(0, |m| m.len());
        match peak {
            Some(p) => println!(
                "| {name} | {what} ({:.1} MiB) | {outcome} | {} | {} | {} | {ms} |",
                size as f64 / MIB as f64,
                before / 1024,
                p / 1024,
                p.saturating_sub(before) / 1024
            ),
            None => println!(
                "| {name} | {what} | {outcome} | {} | ? | ? | {ms} |",
                before / 1024
            ),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("list") => {
            for (name, kind, what, _) in cases() {
                println!("{name} ({}): {what}", kind_name(kind));
            }
        }
        Some("gen") if args.len() >= 2 => gen(Path::new(&args[1]), &args[2..]),
        Some("run") if args.len() >= 2 => run(Path::new(&args[1]), args.get(2).map(Path::new)),
        Some("all") if args.len() >= 2 => {
            let (models, names) = match args.get(2) {
                Some(m) if Path::new(m).is_dir() => (Some(Path::new(m)), &args[3..]),
                _ => (None, &args[2..]),
            };
            all(Path::new(&args[1]), models, names);
        }
        _ => eprintln!("usage: mem_peak list | gen DIR [CASE..] | all DIR [MODELS] [CASE..] | run FILE [MODELS]"),
    }
}
