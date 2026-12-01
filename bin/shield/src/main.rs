//! `shield` binary: loads config, assembles the registry, runs listeners.
#![forbid(unsafe_code)]

use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use shield_config::Config;
use shield_core::{Registry, ThresholdPolicy, TracingSink};
use tracing_subscriber::EnvFilter;
// Feature crates; their implementations are registered in `build_registry`.
use shield_detect as _;
use shield_history as _;
use shield_notify as _;
use shield_policy as _;

#[derive(Debug, Parser)]
#[command(name = "shield", version, about = "LLM Shield security reverse proxy")]
struct Cli {
    /// Path to the YAML configuration file.
    #[arg(short, long, default_value = "/etc/shield/shield.yaml")]
    config: PathBuf,
    /// Validate the configuration and exit.
    #[arg(long)]
    check: bool,
    /// Read an API key from stdin and print its SHA-256 (for `auth.keys[].sha256`).
    #[arg(long)]
    hash_key: bool,
    /// Log format.
    #[arg(long, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

/// Assembles all extension points. Feature crates register here:
///
/// ```text
/// registry
///     .with_normalizer(shield_detect::normalizer(&cfg))        // shield-detect
///     .with_detector(...)                                      // shield-detect
///     .with_policy(...) / .with_blocklist(...)                 // shield-policy
///     .with_response_inspector(...)                            // response DLP
///     .with_sink(history_sink)  // first: history (outbox)     // shield-history
///     .with_sink(...)                                          // shield-notify / metrics
/// ```
fn build_registry(cfg: &Config) -> Registry {
    Registry::new()
        .with_policy(Arc::new(ThresholdPolicy::new(cfg.inbound.thresholds)))
        .with_sink(Arc::new(TracingSink))
}

fn init_tracing(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match format {
        LogFormat::Text => builder.init(),
        LogFormat::Json => builder.json().init(),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    tracing::info!("shutdown signal received");
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    if cli.hash_key {
        let mut key = String::new();
        std::io::stdin().read_to_string(&mut key)?;
        println!(
            "{}",
            shield_proxy::hash_key(key.trim_end_matches(['\r', '\n']))
        );
        return Ok(());
    }

    init_tracing(cli.log_format);
    let config =
        Config::load(&cli.config).with_context(|| format!("loading {}", cli.config.display()))?;
    if cli.check {
        println!("configuration OK");
        return Ok(());
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(config))
}

async fn run(config: Config) -> anyhow::Result<()> {
    let config = Arc::new(config);
    let registry = build_registry(&config);
    let state = shield_proxy::AppState::new(config.clone(), registry)?;
    let tls = shield_proxy::tls::acceptor(config.tls.as_ref())?;
    if tls.is_none() {
        tracing::warn!("TLS is disabled; serving plain HTTP");
    }
    if config.mode == shield_config::Mode::Shadow {
        tracing::warn!("shadow mode: detections are recorded but not enforced");
    }

    let listener = tokio::net::TcpListener::bind(config.listen.api)
        .await
        .with_context(|| format!("binding {}", config.listen.api))?;
    tracing::info!(addr = %config.listen.api, upstream = %config.upstream.url, "LLM Shield listening");

    shield_proxy::serve(listener, state, tls, shutdown_signal()).await?;
    tracing::info!("stopped");
    Ok(())
}
