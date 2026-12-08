//! Fetches every model file of the registry (OCR and both Whisper sizes,
//! ~1.3 GB) into a directory and verifies them. `shield models fetch`
//! fetches only what a configuration needs.
//!
//! ```sh
//! cargo run -p shield-media --example fetch_models -- <models_dir>                 # pinned HTTPS URLs
//! cargo run -p shield-media --example fetch_models -- <models_dir> --from-dir DIR  # air-gapped copy
//! cargo run -p shield-media --example fetch_models -- <models_dir> --mirror URL    # HTTPS mirror
//! ```

use std::path::PathBuf;

use shield_media::models::{self, ModelSource};
use shield_media::OcrLanguage;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(dir) = args.first().map(PathBuf::from) else {
        eprintln!("usage: fetch_models <models_dir> [--from-dir DIR | --mirror URL]");
        std::process::exit(2);
    };
    let source = match (args.get(1).map(String::as_str), args.get(2)) {
        (Some("--from-dir"), Some(d)) => ModelSource::Dir(PathBuf::from(d)),
        (Some("--mirror"), Some(u)) => ModelSource::Mirror(u.clone()),
        (None, _) => ModelSource::Default,
        _ => {
            eprintln!("usage: fetch_models <models_dir> [--from-dir DIR | --mirror URL]");
            std::process::exit(2);
        }
    };
    match models::fetch(&dir, &source).await {
        Ok(r) => println!("fetched: {:?}\nalready present: {:?}", r.fetched, r.present),
        Err(e) => {
            eprintln!("fetch failed: {e}");
            std::process::exit(1);
        }
    }
    for langs in [
        &[OcrLanguage::Korean, OcrLanguage::English][..],
        &[OcrLanguage::English],
        &[OcrLanguage::Chinese, OcrLanguage::Japanese],
    ] {
        match models::verify(&dir, langs) {
            Ok(()) => println!("verified for {langs:?}"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }
}
