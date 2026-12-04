//! `shield` binary: loads config, assembles the registry, runs listeners.
#![forbid(unsafe_code)]

// mimalloc: +19% chat / +11% attack throughput in shield-bench e2e runs.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod doctor;
mod health;
mod init;
mod setup;

use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use shield_config::Config;
use shield_core::{Registry, TracingSink};
use tracing_subscriber::EnvFilter;
#[derive(Debug, Parser)]
#[command(
    name = "shield",
    version,
    about = "LLM Shield security reverse proxy",
    after_help = "Quick start:\n  shield start                      (finds the local LLM automatically; LAN clients only)\n  shield set allow 203.0.113.0/24   (allow another client network)\n  shield set alert https://hooks.example.com/shield\n  shield set input block|alert|off\n  shield set output block|mask|mask-full|alert|off\n  shield status"
)]
struct Cli {
    /// Path to the YAML configuration file (default: $SHIELD_CONFIG,
    /// /etc/shield/shield.yaml if it exists or as root, else ./shield.yaml).
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Validate the configuration and exit.
    #[arg(long)]
    check: bool,
    /// Read an API key from stdin and print its SHA-256 (for `auth.keys[].sha256`).
    #[arg(long)]
    hash_key: bool,
    /// Log format.
    #[arg(long, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Run Shield; on first run create a config for `--upstream` (or a detected local LLM).
    Start(setup::StartArgs),
    /// Change a setting: upstream, alert, input, output, mode, allow.
    Set(setup::SetArgs),
    /// Remove a setting: alert <URL>|all, allow <CIDR>|all.
    Unset(setup::UnsetArgs),
    /// One-screen summary of the configuration.
    Status(setup::ConfigArg),
    /// Send a test event to every alert target (`shield test alert`).
    Test(setup::TestArgs),
    /// Advanced: generate a config with API key, admin token and canary file.
    Init(init::InitArgs),
    /// Advanced: check configuration, upstream, permissions; optionally self-test a running Shield.
    Doctor(doctor::DoctorArgs),
    /// Liveness probe for container health checks: GET /healthz, exit 0/1.
    #[command(hide = true)]
    Health(health::HealthArgs),
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

/// Background services started alongside the proxy, shut down in reverse order.
struct Services {
    history: shield_history::HistoryHandle,
    notify: shield_notify::NotifyHandle,
    admin: Option<shield_admin::AdminState>,
}

/// Assembles all extension points. The history sink is registered first so
/// every event reaches the outbox before other sinks run.
async fn build_registry(cfg: &Config) -> anyhow::Result<(Registry, Services)> {
    let history_opts = shield_history::HistoryOptions {
        queue_capacity: cfg.history.queue_size,
        node: cfg.notify.node.clone().unwrap_or_else(|| "shield".into()),
        admin_base_url: cfg.notify.admin_base_url.clone(),
        trusted_proxies: cfg.auto_block.trusted_proxies.clone(),
        ..Default::default()
    };
    let (history_sink, history) = shield_history::start_with(&cfg.history, history_opts)
        .await
        .context("starting history store")?;

    let mut auto_block = shield_block::AutoBlock::with_options(
        &cfg.auto_block,
        Some(history_sink.clone()),
        shield_block::AutoBlockOptions {
            strike_threshold: cfg.auto_block.strike_threshold,
            ..Default::default()
        },
    );
    if let Some(kd) = kernel_drop(&cfg.auto_block.kernel_drop, &history_sink)? {
        auto_block = auto_block.with_kernel_drop(kd);
    }
    let auto_block = Arc::new(auto_block);
    let restored = auto_block.restore().await.context("restoring blocks")?;
    if restored > 0 {
        tracing::info!(restored, "restored active blocks");
    }
    // Flush the nft sets and re-add the restored blocks (kernel_drop).
    auto_block.kernel_drop_resync();

    let notify = shield_notify::spawn(&cfg.notify, history_sink.clone())
        .await
        .context("starting notifier")?;

    let registry = shield_detect::register(Registry::new(), cfg)?
        .with_policy(Arc::new(shield_policy::WeightedPolicy::new(cfg)?))
        .with_blocklist(auto_block.clone())
        .with_sink(history_sink.clone())
        .with_sink(Arc::new(TracingSink));
    let registry = register_dlp(registry, &cfg.response_dlp)?;
    let registry = shield_guard::register(registry, cfg).context("guard model")?;

    // Admin tokens come from `admin.tokens` (SHA-256 hashes); the
    // SHIELD_ADMIN_TOKEN environment variable is still accepted.
    let admin = match cfg.listen.admin {
        None => None,
        Some(_) => {
            let mut state = shield_admin::AdminState::new(history_sink)
                .with_blocks(auto_block)
                .with_notifier(notify.notifier().clone())
                .with_allowed_hosts(cfg.admin.allowed_hosts.iter().cloned())
                .with_hashed_tokens(
                    cfg.admin
                        .tokens
                        .iter()
                        .map(|t| (t.id.clone(), t.sha256.clone())),
                )
                .map_err(|e| anyhow::anyhow!("admin.tokens: {e}"))?;
            if let Ok(token) = std::env::var("SHIELD_ADMIN_TOKEN") {
                state = state.with_token("env", token);
            }
            if cfg.admin.tokens.is_empty() && std::env::var("SHIELD_ADMIN_TOKEN").is_err() {
                tracing::warn!("no admin tokens configured; admin API refuses all requests");
            }
            Some(state)
        }
    };

    Ok((
        registry,
        Services {
            history,
            notify,
            admin,
        },
    ))
}

/// Starts the nft worker for `auto_block.kernel_drop` (Linux nftables).
/// Invalid set/table names refuse startup; a missing `nft` binary only
/// warns (failures are logged and reported as `system.degraded`).
fn kernel_drop(
    cfg: &shield_config::KernelDropConfig,
    events: &Arc<shield_history::HistorySink>,
) -> anyhow::Result<Option<shield_block::kernel::KernelDrop>> {
    use shield_block::kernel::{find_nft, CommandRunner, KernelDrop, KernelDropOptions};
    if !cfg.enabled {
        return Ok(None);
    }
    if find_nft().is_none() {
        tracing::warn!("auto_block.kernel_drop is enabled but the nft binary was not found; blocked IPs will not be dropped in the kernel (install nftables, see deploy/kernel-drop/README.md)");
    }
    let events: Arc<dyn shield_core::EventSink> = events.clone();
    let kd = KernelDrop::spawn(
        cfg,
        Arc::new(CommandRunner::system()),
        KernelDropOptions {
            events: Some(events),
            ..Default::default()
        },
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let t = kd.target();
    tracing::info!(
        family = t.family.as_str(),
        table = %t.table,
        set_v4 = %t.set_v4,
        set_v6 = %t.set_v6,
        after_level = kd.after_level(),
        "kernel_drop enabled"
    );
    Ok(Some(kd))
}

/// Response DLP with the options the config exposes (`pii_mask`,
/// `terminal_control`).
fn register_dlp(
    registry: Registry,
    cfg: &shield_config::ResponseDlpConfig,
) -> anyhow::Result<Registry> {
    let opts = dlp_options(cfg);
    let f = shield_dlp::DlpFactory::with_options(cfg, &opts)?;
    if f.is_empty() {
        return Ok(registry);
    }
    Ok(registry.with_response_inspector(Arc::new(f)))
}

fn dlp_options(cfg: &shield_config::ResponseDlpConfig) -> shield_dlp::DlpOptions {
    shield_dlp::DlpOptions::from_config(cfg)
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

    let config_path = match cli.command {
        Some(Command::Init(args)) => return init::run(args),
        Some(Command::Health(args)) => std::process::exit(health::run(args, cli.config.as_deref())),
        Some(Command::Doctor(mut args)) => {
            args.config = Some(setup::resolve_config_path(
                args.config.as_deref().or(cli.config.as_deref()),
            ));
            std::process::exit(doctor::run(args)?)
        }
        Some(Command::Set(args)) => return setup::set(args),
        Some(Command::Unset(args)) => return setup::unset(args),
        Some(Command::Status(mut args)) => {
            args.config = args.config.or(cli.config);
            return setup::status(args);
        }
        Some(Command::Test(mut args)) => {
            args.cfg.config = args.cfg.config.or(cli.config);
            std::process::exit(setup::test(args)?)
        }
        Some(Command::Start(mut args)) => {
            args.config = args.config.or(cli.config);
            let Some((path, config)) = setup::start(args)? else {
                return Ok(());
            };
            init_tracing(cli.log_format);
            return serve(&path, config);
        }
        None => setup::resolve_config_path(cli.config.as_deref()),
    };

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
        Config::load(&config_path).with_context(|| format!("loading {}", config_path.display()))?;
    if cli.check {
        println!("configuration OK");
        return Ok(());
    }
    serve(&config_path, config)
}

/// Startup file-permission checks: warns when the config file or the
/// canary file is accessible to group/other; refuses to run with a
/// world-writable config file or one owned by another non-root user.
fn check_startup_files(path: &std::path::Path, config: &Config) -> anyhow::Result<()> {
    if let Some(problem) = doctor::config_file_violation(path) {
        anyhow::bail!("refusing to start: {problem}");
    }
    let canary = config.response_dlp.canary.as_ref().map(|c| &c.tokens_file);
    for f in std::iter::once(path).chain(canary.map(|p| p.as_path())) {
        if let Some(m) = doctor::loose_mode(f) {
            tracing::warn!(
                file = %f.display(),
                mode = format!("{m:04o}"),
                "file is accessible to group/other; run: chmod 600 {}",
                f.display()
            );
        }
    }
    Ok(())
}

fn serve(path: &std::path::Path, config: Config) -> anyhow::Result<()> {
    check_startup_files(path, &config)?;
    tracing::info!(config = %path.display(), "configuration loaded");
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(config))
}

async fn run(config: Config) -> anyhow::Result<()> {
    let config = Arc::new(config);
    let (registry, services) = build_registry(&config).await?;
    let state = shield_proxy::AppState::new(config.clone(), registry.clone())?;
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

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let admin_task = match (config.listen.admin, services.admin) {
        (Some(addr), Some(admin_state)) => {
            let admin_listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding admin {addr}"))?;
            tracing::info!(%addr, "admin API listening");
            let mut rx = stop_rx.clone();
            let admin_tls = config.admin.tls.as_ref().filter(|t| t.enabled);
            let acceptor = shield_proxy::tls::acceptor(admin_tls).context("admin.tls")?;
            let mtls_allow = admin_tls
                .filter(|t| t.client_ca.is_some())
                .map(|t| t.client_allowed_identities.clone());
            let timeout =
                std::time::Duration::from_secs(config.inbound.http.header_read_timeout_s.max(1));
            if acceptor.is_none() && !addr.ip().is_loopback() {
                tracing::warn!(%addr, "admin API on a non-loopback address without admin.tls: the admin token travels in clear text");
            }
            Some(tokio::spawn(async move {
                let app = shield_admin::router(admin_state);
                let stop = async move {
                    let _ = rx.wait_for(|v| *v).await;
                };
                match acceptor {
                    Some(acceptor) => {
                        shield_proxy::tls::serve_router_tls(
                            admin_listener,
                            app,
                            acceptor,
                            mtls_allow,
                            timeout,
                            stop,
                        )
                        .await
                    }
                    None => {
                        let _ = axum::serve(admin_listener, app)
                            .with_graceful_shutdown(stop)
                            .await;
                    }
                }
            }))
        }
        _ => None,
    };
    let egress_task = match config.listen.egress {
        Some(addr) => {
            let egress_listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding egress {addr}"))?;
            let mut rx = stop_rx.clone();
            let (cfg, reg) = (config.clone(), registry.clone());
            Some(tokio::spawn(async move {
                let stop = async move {
                    let _ = rx.wait_for(|v| *v).await;
                };
                if let Err(e) = shield_egress::serve(egress_listener, cfg, reg, stop).await {
                    tracing::error!(error = %e, "egress guard failed");
                }
            }))
        }
        None => None,
    };
    drop(stop_rx);

    let result = shield_proxy::serve(listener, state, tls, shutdown_signal()).await;
    let _ = stop_tx.send(true);
    if let Some(t) = admin_task {
        let _ = t.await;
    }
    if let Some(t) = egress_task {
        let _ = t.await;
    }
    // Pending deliveries stay in the outbox and resume on the next start.
    if tokio::time::timeout(
        std::time::Duration::from_secs(5),
        services.notify.shutdown(),
    )
    .await
    .is_err()
    {
        tracing::warn!("notifier did not stop within 5s; pending deliveries remain queued");
    }
    services.history.shutdown().await;
    result?;
    tracing::info!("stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pii_mask_reaches_dlp_options() {
        let base =
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n";
        let cfg = Config::from_yaml_str_with(base, |_| None).unwrap();
        assert_eq!(
            dlp_options(&cfg.response_dlp).pii_mask,
            shield_dlp::PiiMask::Partial
        );
        let full = format!("{base}response_dlp: {{ pii_mask: full }}\n");
        let cfg = Config::from_yaml_str_with(&full, |_| None).unwrap();
        assert_eq!(
            dlp_options(&cfg.response_dlp).pii_mask,
            shield_dlp::PiiMask::Full
        );
        let reg = register_dlp(Registry::new(), &cfg.response_dlp).unwrap();
        assert_eq!(reg.response_inspectors.len(), 1);
        let bad = format!("{base}response_dlp: {{ pii_mask: none }}\n");
        assert!(Config::from_yaml_str_with(&bad, |_| None).is_err());
    }
}
