//! `shield models fetch | verify`: the media inspection models.
//!
//! Every image, audio clip and file is inspected inside Shield before it is
//! forwarded; the OCR models (pinned PaddleOCR files, see
//! `shield_media::models::REGISTRY`) are not part of the binary. `fetch`
//! downloads them from their pinned HTTPS URLs (or an HTTPS mirror, or
//! copies them from a local directory for air-gapped hosts), verifies the
//! size and SHA-256 of every file and installs them atomically; `verify`
//! checks an installed directory. Without valid models Shield serves text
//! but refuses every media item (503 `media_inspection_unavailable`).
//!
//! The directory defaults to what the proxy will use:
//! `inbound.media.inspect.models_dir`, else `$SHIELD_MODELS_DIR`, else
//! `models/` next to a file-backed SQLite history database, else
//! `/var/lib/shield/models`. Without a configuration file:
//! `$SHIELD_MODELS_DIR`, else `<default data dir>/models`.

use std::path::{Path, PathBuf};

use anyhow::Context;
use serde_json::json;
use shield_config::Config;
use shield_media::models::{self, ModelSource};

#[derive(Debug, clap::Args)]
pub struct ModelsArgs {
    #[command(subcommand)]
    pub command: ModelsCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum ModelsCommand {
    /// Download (or copy) the media inspection models and verify their SHA-256.
    Fetch(FetchArgs),
    /// Check that the media inspection models are installed and intact (exit 1 if not).
    Verify(DirArgs),
}

#[derive(Debug, clap::Args)]
pub struct DirArgs {
    /// Models directory (default: the one the configuration uses).
    #[arg(long)]
    pub dir: Option<PathBuf>,
    /// Config file used to find the models directory (default: $SHIELD_CONFIG,
    /// /etc/shield/shield.yaml, ./shield.yaml).
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    /// Machine-readable output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Files already present with the right checksum are kept. Each file is written \
                  under a temporary name, verified (size and SHA-256) and renamed into place. \
                  Restart Shield afterwards so it loads the models."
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

/// The models directory for `args` (see the module docs).
fn models_dir(args: &DirArgs, global_config: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(d) = &args.dir {
        return Ok(d.clone());
    }
    let path = crate::setup::resolve_config_path(args.config.as_deref().or(global_config));
    if path.exists() {
        let cfg = Config::load(&path).with_context(|| {
            format!(
                "loading {} to find the models directory (pass --dir to choose it)",
                path.display()
            )
        })?;
        return Ok(cfg.media_models_dir());
    }
    if let Some(d) = std::env::var_os(shield_config::MODELS_DIR_ENV).filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    Ok(crate::init::default_data_dir(crate::init::is_root()).join("models"))
}

/// `shield models ...`. Returns the exit code.
pub fn run(args: ModelsArgs, global_config: Option<&Path>) -> anyhow::Result<i32> {
    match args.command {
        ModelsCommand::Fetch(a) => fetch(a, global_config),
        ModelsCommand::Verify(a) => verify(&a, global_config),
    }
}

fn fetch(args: FetchArgs, global_config: Option<&Path>) -> anyhow::Result<i32> {
    let dir = models_dir(&args.target, global_config)?;
    let source = match (&args.from, &args.mirror) {
        (Some(d), _) => ModelSource::Dir(d.clone()),
        (None, Some(m)) => ModelSource::Mirror(m.clone()),
        (None, None) => ModelSource::Default,
    };
    if !args.target.json {
        match &source {
            ModelSource::Dir(d) => println!(
                "Copying the media inspection models from {} into {} ...",
                d.display(),
                dir.display()
            ),
            ModelSource::Mirror(m) => println!(
                "Downloading the media inspection models from {m} into {} ...",
                dir.display()
            ),
            _ => println!(
                "Downloading the media inspection models (pinned revision {}) into {} ...",
                models::REVISION,
                dir.display()
            ),
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let report = match rt.block_on(models::fetch(&dir, &source)) {
        Ok(r) => r,
        Err(e) => {
            if args.target.json {
                println!(
                    "{}",
                    json!({"ok": false, "dir": dir, "error": e.to_string()})
                );
            } else {
                eprintln!("error: fetching the models failed: {e}");
                eprintln!(
                    "No file was installed under a partial name. Retry, use --mirror URL, or \
                     copy the files listed by `shield models verify` with --from DIR."
                );
            }
            return Ok(1);
        }
    };
    // Load-time check of what the proxy will use (every registry file).
    let problems = verify_all(&dir);
    if args.target.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": problems.is_empty(),
                "dir": dir,
                "revision": models::REVISION,
                "fetched": report.fetched,
                "present": report.present,
                "problems": problems,
            }))?
        );
    } else {
        for m in models::REGISTRY {
            let state = if report.fetched.contains(&m.file) {
                "installed"
            } else {
                "already present"
            };
            println!(
                "  {state:<15} {} ({}, {} bytes, sha256 {}..., {})",
                m.file,
                m.name,
                m.size,
                &m.sha256[..12],
                m.license
            );
        }
        if problems.is_empty() {
            println!(
                "Models ready in {} (SHA-256 verified). Restart Shield to load them; make sure \
                 the user Shield runs as can read this directory.",
                dir.display()
            );
        } else {
            for p in &problems {
                eprintln!("error: {p}");
            }
        }
    }
    Ok(i32::from(!problems.is_empty()))
}

/// Problems with the installed files of every supported language.
fn verify_all(dir: &Path) -> Vec<String> {
    use shield_media::OcrLanguage;
    let mut problems = Vec::new();
    for langs in [&[OcrLanguage::Korean][..], &[OcrLanguage::English]] {
        if let Err(shield_media::MediaError::ModelsMissing { problems: p, .. }) =
            models::verify(dir, langs)
        {
            for x in p {
                if !problems.contains(&x) {
                    problems.push(x);
                }
            }
        }
    }
    problems
}

fn verify(args: &DirArgs, global_config: Option<&Path>) -> anyhow::Result<i32> {
    let dir = models_dir(args, global_config)?;
    let problems = verify_all(&dir);
    if args.json {
        let files: Vec<_> = models::REGISTRY
            .iter()
            .map(|m| json!({"file": m.file, "name": m.name, "sha256": m.sha256, "size": m.size, "url": m.url}))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": problems.is_empty(),
                "dir": dir,
                "revision": models::REVISION,
                "problems": problems,
                "files": files,
            }))?
        );
    } else if problems.is_empty() {
        println!(
            "Media inspection models OK in {} ({} files, SHA-256 verified).",
            dir.display(),
            models::REGISTRY.len()
        );
    } else {
        eprintln!(
            "Media inspection models in {} are not usable:",
            dir.display()
        );
        for p in &problems {
            eprintln!("  {p}");
        }
        eprintln!("Fix: shield models fetch --dir {}", dir.display());
        eprintln!("Files (air-gapped hosts: download, then `--from DIR`):");
        for m in models::REGISTRY {
            eprintln!("  {}  {}  {}", m.file, m.sha256, m.url);
        }
    }
    Ok(i32::from(!problems.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let args = |dir: Option<&str>| DirArgs {
            dir: dir.map(PathBuf::from),
            config: Some(cfg.clone()),
            json: false,
        };
        assert_eq!(
            models_dir(&args(Some("/x")), None).unwrap(),
            PathBuf::from("/x")
        );
        assert_eq!(
            models_dir(&args(None), None).unwrap(),
            PathBuf::from("/opt/shield-models")
        );
        std::fs::write(&cfg, "not: [valid").unwrap();
        assert!(models_dir(&args(None), None).is_err());
        let _ = std::fs::remove_dir_all(t);
    }

    #[test]
    fn verify_reports_every_missing_file() {
        let t = std::env::temp_dir().join(format!("shield-models-empty-{}", std::process::id()));
        std::fs::create_dir_all(&t).unwrap();
        let p = verify_all(&t);
        assert_eq!(p.len(), models::REGISTRY.len(), "{p:?}");
        let _ = std::fs::remove_dir_all(t);
    }
}
