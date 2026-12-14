//! `shield models fetch | verify`: the media inspection models.
//!
//! Every image, audio clip and file is inspected inside Shield before it is
//! forwarded; the models (pinned PaddleOCR and Whisper files, see
//! `shield_media::models::REGISTRY`) are not part of the binary. `fetch`
//! downloads the files the configuration needs from their pinned HTTPS
//! URLs (or an HTTPS mirror, or copies them from a local directory for
//! air-gapped hosts), verifies the size and SHA-256 of every file and
//! installs them atomically; `verify` checks an installed directory and
//! reports per kind what can be inspected. `--all` takes every registry
//! file instead (both Whisper sizes, every OCR recogniser including the
//! opt-in scripts, ~1.4 GB). The output names the OCR languages each
//! recogniser file serves.
//!
//! The set the configuration needs (`shield_media::models::required_for`):
//! the OCR detector plus the recognisers of `inbound.media.inspect.languages`
//! (images, scanned document pages) and, unless
//! `inbound.media.inspect.audio.enabled` is false, the speech model of
//! `audio.model` with its config and the tokenizer. Default: 8 files,
//! about 1.0 GB (the Korean and the Chinese/Japanese recognisers,
//! whisper-small); each opt-in script (`latin`, `cyrillic`, `arabic`,
//! `devanagari`, `thai`, `greek`, `tamil`, `telugu`) adds its recogniser
//! and dictionary, about 8 MB. Without models Shield serves text and text-based
//! documents but refuses the kinds that need them (503
//! `media_inspection_unavailable`).
//!
//! The directory defaults to what the proxy will use:
//! `inbound.media.inspect.models_dir`, else `$SHIELD_MODELS_DIR`, else
//! `models/` next to a file-backed SQLite history database, else
//! `/var/lib/shield/models`. Without a configuration file:
//! `$SHIELD_MODELS_DIR`, else `<default data dir>/models`, and the
//! default settings decide the set.

use std::path::{Path, PathBuf};

use anyhow::Context;
use serde_json::json;
use shield_media::models::{self, ModelFile, ModelSource};
use shield_media::{Availability, EngineStatus, InspectConfig, OcrLanguage};

#[derive(Debug, clap::Args)]
pub struct ModelsArgs {
    #[command(subcommand)]
    pub command: ModelsCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum ModelsCommand {
    /// Download (or copy) the media inspection models the configuration needs and verify their
    /// SHA-256.
    Fetch(FetchArgs),
    /// Check that the models the configuration needs are installed and intact, per media kind
    /// (exit 1 if not).
    Verify(VerifyArgs),
}

#[derive(Debug, clap::Args)]
pub struct DirArgs {
    /// Models directory (default: the one the configuration uses).
    #[arg(long)]
    pub dir: Option<PathBuf>,
    /// Config file that decides the models directory and which models are needed (default:
    /// $SHIELD_CONFIG, /etc/shield/shield.yaml, ./shield.yaml; default settings without one).
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    /// Every model file of the registry (both Whisper sizes and every OCR recogniser, including
    /// the opt-in scripts, ~1.4 GB) instead of the ones the configuration needs.
    #[arg(long)]
    pub all: bool,
    /// Machine-readable output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct VerifyArgs {
    #[command(flatten)]
    pub target: DirArgs,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "By default only the files the configuration needs are fetched (OCR for \
                  Korean, English, Chinese and Japanese + whisper-small: 8 files, about 1.0 GB; \
                  each opt-in script of inbound.media.inspect.languages, such as cyrillic or \
                  arabic, adds about 8 MB); the size is printed before anything is downloaded. Files already present with \
                  the right checksum are kept. Each file is written under a temporary name, \
                  verified (size and SHA-256) and renamed into place. With --from DIR the directory holds the files under their \
                  registry names (`shield models verify --all` lists them with their URLs), or \
                  the Whisper files in the Hugging Face layout (DIR/whisper-small/model.safetensors, \
                  config.json, tokenizer.json). Restart Shield afterwards so it loads the models."
)]
pub struct FetchArgs {
    #[command(flatten)]
    pub target: DirArgs,
    /// Copy the files from this local directory instead of downloading
    /// (air-gapped hosts: download them elsewhere, carry them over).
    #[arg(long, conflicts_with = "mirror")]
    pub from: Option<PathBuf>,
    /// Download from this HTTPS mirror (`<URL>/<file name>`) instead of the
    /// pinned upstream URLs.
    #[arg(long)]
    pub mirror: Option<String>,
}

/// What a `models` command works on.
struct Target {
    dir: PathBuf,
    /// The inspection settings that decide the needed set (`models_dir` =
    /// `dir`).
    inspect: InspectConfig,
    /// `inbound.media.max_items > 0`.
    media_enabled: bool,
    /// Where the settings came from (for messages).
    origin: String,
    /// The files to fetch / verify.
    files: Vec<&'static ModelFile>,
}

/// Decimal size for messages (`988 MB`, `1.3 GB`, `47 KB`).
pub fn human_size(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e9 {
        format!("{:.1} GB", b / 1e9)
    } else if b >= 1e8 {
        format!("{:.0} MB", b / 1e6)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.0} KB", b / 1e3)
    } else {
        format!("{bytes} B")
    }
}

/// The models directory and settings for `args` (see the module docs).
fn target(args: &DirArgs, global_config: Option<&Path>) -> anyhow::Result<Target> {
    let path = crate::setup::resolve_config_path(args.config.as_deref().or(global_config));
    // `--dir --all` needs nothing from the configuration.
    let cfg = if path.exists() && !(args.all && args.dir.is_some()) {
        Some(crate::fsafe::load_config(&path).with_context(|| {
            format!(
                "loading {} to find the models directory and the models it needs (pass --dir \
                 and --all to skip it)",
                path.display()
            )
        })?)
    } else {
        None
    };
    let (dir, mut inspect, media_enabled, origin) = match &cfg {
        Some(c) => (
            c.media_models_dir(),
            shield_proxy::inspect_config(c),
            c.inbound.media.enabled(),
            format!("configuration {}", path.display()),
        ),
        None => {
            let dir = std::env::var_os(shield_config::MODELS_DIR_ENV)
                .filter(|d| !d.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    crate::init::default_data_dir(crate::init::is_root()).join("models")
                });
            (
                dir,
                InspectConfig::default(),
                true,
                "default settings".to_string(),
            )
        }
    };
    let dir = args.dir.clone().unwrap_or(dir);
    inspect.models_dir = dir.clone();
    let files = if args.all {
        models::REGISTRY.iter().collect()
    } else {
        models::required_for(&inspect)
    };
    Ok(Target {
        dir,
        inspect,
        media_enabled,
        origin,
        files,
    })
}

/// `shield models ...`. Returns the exit code.
pub fn run(args: ModelsArgs, global_config: Option<&Path>) -> anyhow::Result<i32> {
    match args.command {
        ModelsCommand::Fetch(a) => fetch(a, global_config),
        ModelsCommand::Verify(a) => verify(&a.target, global_config),
    }
}

/// What the files are for, e.g. `OCR korean+english+chinese+japanese,
/// speech whisper-small, needed by the default settings`: the configured
/// OCR languages, in their order (with `--all`: every OCR language and
/// speech model of the registry).
fn purpose(t: &Target, all: bool) -> String {
    if all {
        let langs: Vec<&str> = OcrLanguage::ALL.iter().map(|l| l.name()).collect();
        return format!(
            "every registry file: OCR {}, speech whisper-small and whisper-base",
            langs.join("+")
        );
    }
    let mut langs: Vec<&str> = Vec::new();
    for l in &t.inspect.ocr.languages {
        if !langs.contains(&l.name()) {
            langs.push(l.name());
        }
    }
    let lang = langs.join("+");
    let speech = if t.inspect.audio.enabled {
        format!("speech {}", t.inspect.audio.model.name())
    } else {
        "audio disabled".to_string()
    };
    format!("OCR {lang}, {speech}, needed by the {}", t.origin)
}

/// The OCR languages a file serves, for the per-file lines: `OCR
/// cyrillic (Russian, Ukrainian, ...)`, `OCR chinese+japanese`, `OCR all
/// languages` (the detector); empty for the speech files.
fn file_languages(m: &ModelFile) -> String {
    let langs = models::ocr_languages_of(m);
    match langs.as_slice() {
        [] => String::new(),
        l if l.len() == OcrLanguage::ALL.len() => "OCR all languages".into(),
        [one] if !matches!(one, OcrLanguage::Korean | OcrLanguage::English) => {
            format!("OCR {} ({})", one.name(), one.examples())
        }
        l => format!(
            "OCR {}",
            l.iter().map(|x| x.name()).collect::<Vec<_>>().join("+")
        ),
    }
}

/// Availability of `t`'s settings from per-file results (every needed file
/// is among `t.files`).
fn availability(t: &Target, results: &[(&'static ModelFile, Option<String>)]) -> Availability {
    let status = |set: Vec<&'static ModelFile>| {
        let problems: Vec<String> = set
            .iter()
            .filter_map(|m| {
                results.iter().find(|(f, _)| f.file == m.file).map_or_else(
                    || Some(format!("{}: not checked", m.file)),
                    |(_, p)| p.clone(),
                )
            })
            .collect();
        if problems.is_empty() {
            EngineStatus::Ready
        } else {
            EngineStatus::Missing(problems)
        }
    };
    let ic = &t.inspect;
    Availability {
        models_dir: t.dir.clone(),
        ocr: status(models::required(&ic.ocr.languages)),
        speech: if ic.audio.enabled {
            status(models::speech_required(ic.audio.model))
        } else {
            EngineStatus::Disabled
        },
        speech_model: ic.audio.model,
        document_ocr: ic.document.ocr_images,
    }
}

fn fetch(args: FetchArgs, global_config: Option<&Path>) -> anyhow::Result<i32> {
    let t = target(&args.target, global_config)?;
    let all = args.target.all;
    let source = match (&args.from, &args.mirror) {
        (Some(d), _) => ModelSource::Dir(d.clone()),
        (None, Some(m)) => ModelSource::Mirror(m.clone()),
        (None, None) => ModelSource::Default,
    };
    let total = models::total_size(&t.files);
    // Files already installed with the right size are probably kept (the
    // fetch verifies their SHA-256).
    let todo: u64 = t
        .files
        .iter()
        .filter(|m| {
            std::fs::metadata(t.dir.join(m.file))
                .map(|md| md.len())
                .ok()
                != Some(m.size)
        })
        .map(|m| m.size)
        .sum();
    if !args.target.json {
        let verb = match &source {
            ModelSource::Dir(d) => format!("Copying from {}", d.display()),
            ModelSource::Mirror(m) => format!("Downloading from {m}"),
            _ => "Downloading (pinned revisions)".to_string(),
        };
        println!(
            "{verb} into {}: {} files, {} ({}); about {} to {}.",
            t.dir.display(),
            t.files.len(),
            human_size(total),
            purpose(&t, all),
            human_size(todo),
            if matches!(source, ModelSource::Dir(_)) {
                "copy"
            } else {
                "download"
            }
        );
        if !t.media_enabled {
            println!(
                "note: inbound.media.max_items is 0 in this configuration: media are refused \
                 and no model is loaded until it is raised."
            );
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let report = match fetch_files(&rt, &t.dir, &source, &t.files) {
        Ok(r) => r,
        Err(e) => {
            if args.target.json {
                println!(
                    "{}",
                    json!({"ok": false, "dir": t.dir, "error": e.to_string()})
                );
            } else {
                eprintln!("error: fetching the models failed: {e}");
                eprintln!(
                    "No file was installed under a partial name. Retry, use --mirror URL, or \
                     copy the files listed by `shield models verify --all` with --from DIR."
                );
            }
            return Ok(1);
        }
    };
    // Every file was verified while it was written (or found intact).
    let results: Vec<_> = t.files.iter().map(|&m| (m, None)).collect();
    let avail = availability(&t, &results);
    if args.target.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "dir": t.dir,
                "all": all,
                "bytes": total,
                "availability": avail.summary(),
                "fetched": report.fetched,
                "present": report.present,
            }))?
        );
    } else {
        for m in &t.files {
            let state = if report.fetched.contains(&m.file) {
                "installed"
            } else {
                "already present"
            };
            let langs = file_languages(m);
            println!(
                "  {state:<15} {} ({}{}, {}, sha256 {}..., {})",
                m.file,
                m.name,
                if langs.is_empty() {
                    String::new()
                } else {
                    format!(", {langs}")
                },
                human_size(m.size),
                &m.sha256[..12],
                m.license
            );
        }
        println!(
            "Models ready in {} (SHA-256 verified): {}. Restart Shield to load them; make sure \
             the user Shield runs as can read this directory.",
            t.dir.display(),
            avail.summary()
        );
    }
    Ok(0)
}

/// The models directory, created when missing and opened, so the fetch
/// writes into exactly that directory: a symbolic link another account
/// planted in its place (or on the way to it) is refused, and on Linux the
/// files are written through `/proc/self/fd/N`, so the directory cannot be
/// swapped for a link while the fetch runs.
struct PinnedDir {
    #[cfg(unix)]
    _handle: crate::fsafe::DirHandle,
    path: PathBuf,
}

fn pin_dir(dir: &Path) -> Result<PinnedDir, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", dir.display());
    crate::fsafe::create_dir_all(dir).map_err(fail)?;
    #[cfg(unix)]
    {
        let handle = crate::fsafe::DirHandle::open_following(dir).map_err(fail)?;
        #[cfg(target_os = "linux")]
        let path = {
            use std::os::fd::AsRawFd as _;
            let p = PathBuf::from(format!("/proc/self/fd/{}", handle.fd().as_raw_fd()));
            if p.is_dir() {
                p
            } else {
                dir.to_path_buf()
            }
        };
        #[cfg(not(target_os = "linux"))]
        let path = dir.to_path_buf();
        Ok(PinnedDir {
            _handle: handle,
            path,
        })
    }
    #[cfg(not(unix))]
    Ok(PinnedDir {
        path: dir.to_path_buf(),
    })
}

/// Fetches `files` into `dir` (see [`PinnedDir`]); errors name `dir`.
pub fn fetch_files(
    rt: &tokio::runtime::Runtime,
    dir: &Path,
    source: &ModelSource,
    files: &[&'static ModelFile],
) -> Result<models::FetchReport, String> {
    let pinned = pin_dir(dir)?;
    rt.block_on(models::fetch_only(&pinned.path, source, files))
        .map_err(|e| {
            e.to_string().replace(
                &pinned.path.display().to_string(),
                &dir.display().to_string(),
            )
        })
}

fn verify(args: &DirArgs, global_config: Option<&Path>) -> anyhow::Result<i32> {
    let t = target(args, global_config)?;
    let results: Vec<(&'static ModelFile, Option<String>)> = t
        .files
        .iter()
        .map(|&m| {
            let p = models::verify_files(&t.dir, &[m])
                .err()
                .map(|p| p.join("; "));
            (m, p)
        })
        .collect();
    let avail = availability(&t, &results);
    let problems: Vec<&str> = results.iter().filter_map(|(_, p)| p.as_deref()).collect();
    let fix = format!(
        "{} --dir {}{}",
        shield_proxy::FETCH_COMMAND,
        t.dir.display(),
        if args.all { " --all" } else { "" }
    );
    if args.json {
        let files: Vec<_> = results
            .iter()
            .map(|(m, p)| {
                let langs: Vec<&str> = models::ocr_languages_of(m)
                    .iter()
                    .map(|l| l.name())
                    .collect();
                json!({"file": m.file, "name": m.name, "sha256": m.sha256, "size": m.size,
                       "url": m.url, "license": m.license, "ok": p.is_none(), "problem": p,
                       "ocr_languages": langs, "source_names": models::source_names(m)})
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": problems.is_empty(),
                "dir": t.dir,
                "all": args.all,
                "settings": t.origin,
                "media_enabled": t.media_enabled,
                "availability": {
                    "summary": avail.summary(),
                    "image": avail.can_inspect(shield_media::MediaKind::Image),
                    "document": true,
                    "document_scanned_pages": avail.scanned_pages(),
                    "audio": avail.can_inspect(shield_media::MediaKind::Audio),
                },
                "revision": models::REVISION,
                "purpose": purpose(&t, args.all),
                "ocr_languages": t.inspect.ocr.languages.iter().map(|l| l.name()).collect::<Vec<_>>(),
                "problems": problems,
                "files": files,
            }))?
        );
    } else if problems.is_empty() {
        println!(
            "Media inspection models OK in {} ({} files, {}, SHA-256 verified; {}): {}.",
            t.dir.display(),
            t.files.len(),
            human_size(models::total_size(&t.files)),
            purpose(&t, args.all),
            avail.summary()
        );
        if !t.media_enabled {
            println!("note: inbound.media.max_items is 0: media are refused, no model is loaded.");
        }
    } else {
        eprintln!(
            "Media inspection models in {} are not complete ({}):",
            t.dir.display(),
            t.origin
        );
        if avail.complete() {
            // Only files beyond what the settings need (--all) are missing.
            eprintln!("  {}", avail.summary());
        } else {
            eprintln!("  {} — run `{fix}`", avail.summary());
        }
        for p in &problems {
            eprintln!("  {p}");
        }
        eprintln!("Fix: {fix}");
        eprintln!(
            "Files (air-gapped hosts: download, then `--from DIR`; Whisper files may keep the \
             Hugging Face layout whisper-small/model.safetensors):"
        );
        for (m, _) in results.iter().filter(|(_, p)| p.is_some()) {
            eprintln!("  {}  {}  {}", m.file, m.sha256, m.url);
        }
    }
    Ok(i32::from(!problems.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(dir: Option<&str>, cfg: &Path, all: bool) -> DirArgs {
        DirArgs {
            dir: dir.map(PathBuf::from),
            config: Some(cfg.to_path_buf()),
            all,
            json: false,
        }
    }

    #[test]
    fn explicit_dir_wins_and_config_decides_otherwise() {
        let t = std::env::temp_dir().join(format!("shield-models-dir-{}", std::process::id()));
        std::fs::create_dir_all(&t).unwrap();
        let cfg = t.join("shield.yaml");
        std::fs::write(
            &cfg,
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: s } ] }\n\
             inbound: { media: { inspect: { models_dir: /opt/shield-models } } }\n",
        )
        .unwrap();
        assert_eq!(
            target(&args(Some("/x"), &cfg, false), None).unwrap().dir,
            PathBuf::from("/x")
        );
        let tg = target(&args(None, &cfg, false), None).unwrap();
        assert_eq!(tg.dir, PathBuf::from("/opt/shield-models"));
        assert_eq!(tg.inspect.models_dir, tg.dir);
        std::fs::write(&cfg, "not: [valid").unwrap();
        assert!(target(&args(None, &cfg, false), None).is_err());
        // --dir --all does not need the configuration.
        assert!(target(&args(Some("/x"), &cfg, true), None).is_ok());
        let _ = std::fs::remove_dir_all(t);
    }

    /// The default set is OCR (Korean + Chinese/Japanese recognisers) +
    /// whisper-small (~1 GB); the configuration narrows or changes it;
    /// --all is the registry.
    #[test]
    fn the_configuration_decides_the_set() {
        let t = std::env::temp_dir().join(format!("shield-models-set-{}", std::process::id()));
        std::fs::create_dir_all(&t).unwrap();
        let cfg = t.join("shield.yaml");
        let write = |inspect: &str| {
            std::fs::write(
                &cfg,
                format!(
                    "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: s }} ] }}\n\
                     inbound: {{ media: {{ inspect: {{ models_dir: /m{inspect} }} }} }}\n"
                ),
            )
            .unwrap();
        };
        let names = |tg: &Target| tg.files.iter().map(|m| m.file).collect::<Vec<_>>();
        write("");
        let tg = target(&args(None, &cfg, false), None).unwrap();
        assert_eq!(
            names(&tg),
            [
                "ch_PP-OCRv5_det_mobile.onnx",
                "korean_PP-OCRv5_rec_mobile.onnx",
                "ppocrv5_korean_dict.txt",
                "ch_PP-OCRv5_rec_mobile.onnx",
                "ppocrv5_dict.txt",
                "whisper-small.config.json",
                "whisper-tokenizer.json",
                "whisper-small.safetensors"
            ]
        );
        let total = models::total_size(&tg.files);
        assert!((1_000_000_000..1_010_000_000).contains(&total), "{total}");
        assert_eq!(human_size(total), "1.0 GB");
        assert_eq!(
            purpose(&tg, false),
            format!(
                "OCR korean+english+chinese+japanese, speech whisper-small, needed by the \
                 configuration {}",
                cfg.display()
            )
        );
        write(", audio: { model: whisper-base }");
        let tg = target(&args(None, &cfg, false), None).unwrap();
        assert!(names(&tg).contains(&"whisper-base.safetensors"));
        assert!(!names(&tg).contains(&"whisper-small.safetensors"));
        write(", languages: [english], audio: { enabled: false }");
        let tg = target(&args(None, &cfg, false), None).unwrap();
        assert_eq!(
            names(&tg),
            [
                "ch_PP-OCRv5_det_mobile.onnx",
                "en_PP-OCRv5_rec_mobile.onnx",
                "ppocrv5_en_dict.txt"
            ]
        );
        assert!(purpose(&tg, false).starts_with("OCR english, audio disabled"));
        write(", languages: [korean, english]");
        let tg = target(&args(None, &cfg, false), None).unwrap();
        assert!(!names(&tg).contains(&"ch_PP-OCRv5_rec_mobile.onnx"));
        assert!(purpose(&tg, false).starts_with("OCR korean+english, speech"));
        write(", languages: [japanese]");
        let tg = target(&args(None, &cfg, false), None).unwrap();
        assert!(names(&tg).contains(&"ch_PP-OCRv5_rec_mobile.onnx"));
        assert!(!names(&tg).contains(&"korean_PP-OCRv5_rec_mobile.onnx"));
        assert!(purpose(&tg, false).starts_with("OCR japanese, speech"));
        let tg = target(&args(None, &cfg, true), None).unwrap();
        assert_eq!(tg.files.len(), models::REGISTRY.len());
        assert_eq!(human_size(models::total_size(&tg.files)), "1.4 GB");
        assert_eq!(
            purpose(&tg, true),
            "every registry file: OCR korean+english+chinese+japanese+latin+cyrillic+arabic+\
             devanagari+thai+greek+tamil+telugu, speech whisper-small and whisper-base"
        );
        // Opt-in scripts add their recogniser and dictionary (~8 MB each).
        write(", languages: [korean, english, chinese, japanese, cyrillic, arabic]");
        let tg = target(&args(None, &cfg, false), None).unwrap();
        let n = names(&tg);
        assert_eq!(
            n[..9],
            [
                "ch_PP-OCRv5_det_mobile.onnx",
                "korean_PP-OCRv5_rec_mobile.onnx",
                "ppocrv5_korean_dict.txt",
                "ch_PP-OCRv5_rec_mobile.onnx",
                "ppocrv5_dict.txt",
                "cyrillic_PP-OCRv5_rec_mobile.onnx",
                "ppocrv5_cyrillic_dict.txt",
                "arabic_PP-OCRv5_rec_mobile.onnx",
                "ppocrv5_arabic_dict.txt",
            ]
        );
        assert!(purpose(&tg, false)
            .starts_with("OCR korean+english+chinese+japanese+cyrillic+arabic, speech"));
        let extra = models::total_size(&tg.files) - total;
        assert!((16_000_000..16_200_000).contains(&extra), "{extra}");
        write(", languages: [thai], audio: { enabled: false }");
        let tg = target(&args(None, &cfg, false), None).unwrap();
        assert_eq!(
            names(&tg),
            [
                "ch_PP-OCRv5_det_mobile.onnx",
                "th_PP-OCRv5_rec_mobile.onnx",
                "ppocrv5_th_dict.txt"
            ]
        );
        let _ = std::fs::remove_dir_all(t);
    }

    /// The per-file lines name the OCR languages a file serves.
    #[test]
    fn file_lines_name_the_languages() {
        let f =
            |name: &str| file_languages(models::REGISTRY.iter().find(|m| m.file == name).unwrap());
        assert_eq!(f("ch_PP-OCRv5_det_mobile.onnx"), "OCR all languages");
        assert_eq!(f("korean_PP-OCRv5_rec_mobile.onnx"), "OCR korean");
        assert_eq!(f("ppocrv5_dict.txt"), "OCR chinese+japanese");
        assert_eq!(f("en_PP-OCRv5_rec_mobile.onnx"), "OCR english");
        assert_eq!(
            f("arabic_PP-OCRv5_rec_mobile.onnx"),
            "OCR arabic (Arabic, Persian, Urdu, ...)"
        );
        assert!(
            f("cyrillic_PP-OCRv5_rec_mobile.onnx").starts_with("OCR cyrillic (Russian, Ukrainian")
        );
        assert!(f("ppocrv5_te_dict.txt").starts_with("OCR telugu"));
        assert_eq!(f("whisper-small.safetensors"), "");
    }

    /// Root fetching into the service account's models directory: a
    /// symbolic link planted in place of the directory is not written
    /// through (the files are written under temporary names in the
    /// directory first, so a link would place them elsewhere).
    #[cfg(unix)]
    #[test]
    fn fetch_does_not_write_through_a_planted_link() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, other, src) = (
            dir.path().join("svc"),
            dir.path().join("other"),
            dir.path().join("src"),
        );
        for d in [&svc, &other, &src] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::os::unix::fs::symlink(&other, svc.join("models")).unwrap();
        // Every file of the default set in the source (wrong content: the
        // copy is refused after it started).
        for m in models::required_for(&InspectConfig::default()) {
            std::fs::write(src.join(m.file), b"x").unwrap();
        }
        let before = std::fs::metadata(&other).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let args = FetchArgs {
            target: DirArgs {
                dir: Some(svc.join("models")),
                config: Some(dir.path().join("absent.yaml")),
                all: false,
                json: true,
            },
            from: Some(src.clone()),
            mirror: None,
        };
        let r = crate::fsafe::as_another_account(|| fetch(args, None));
        assert!(!matches!(r, Ok(0)));
        let after = std::fs::metadata(&other).unwrap().modified().unwrap();
        assert_eq!(before, after, "a file was created in the link's target");
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
    }

    #[test]
    fn verify_reports_every_missing_file_per_kind() {
        let t = std::env::temp_dir().join(format!("shield-models-empty-{}", std::process::id()));
        std::fs::create_dir_all(&t).unwrap();
        let cfg = t.join("absent.yaml");
        let tg = target(&args(Some(&t.to_string_lossy()), &cfg, false), None).unwrap();
        let results: Vec<_> = tg
            .files
            .iter()
            .map(|&m| {
                (
                    m,
                    models::verify_files(&t, &[m]).err().map(|p| p.join("; ")),
                )
            })
            .collect();
        assert!(results.iter().all(|(_, p)| p.is_some()));
        let a = availability(&tg, &results);
        assert_eq!(a.problems().len(), 8, "{:?}", a.problems());
        assert!(
            a.summary().contains("audio: missing whisper-small"),
            "{}",
            a.summary()
        );
        // Everything verified: complete.
        let ok: Vec<_> = tg.files.iter().map(|&m| (m, None)).collect();
        assert!(availability(&tg, &ok).complete());
        let _ = std::fs::remove_dir_all(t);
    }
}
