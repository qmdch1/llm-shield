//! `shield` binary: loads config, assembles the registry, runs listeners.
#![forbid(unsafe_code)]

// mimalloc: +19% chat / +11% attack throughput in shield-bench e2e runs.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod admin_ops;
mod doctor;
mod fdlimit;
mod health;
mod init;
mod logging;
mod models;
mod preflight;
mod setup;

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Context;
use clap::Parser;
use shield_config::Config;
use shield_core::{Registry, TracingSink};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing_subscriber::EnvFilter;

use crate::preflight::{Preflight, ADMIN, EGRESS, KERNEL_DROP};
#[derive(Debug, Parser)]
#[command(
    name = "shield",
    version,
    about = "LLM Shield security reverse proxy",
    after_help = "Quick start:\n  shield start                      (finds the local LLM automatically; LAN clients only)\n  shield set allow 203.0.113.0/24   (allow another client network)\n  shield set alert https://hooks.example.com/shield\n  shield set input block|alert|off\n  shield set output block|mask|mask-full|alert|off\n  shield status\n\nBlocked clients (admin API):\n  shield blocks                     (active blocks)\n  shield why 203.0.113.7            (why: block state and recent events)\n  shield unblock 203.0.113.7 --note \"false positive\"\n  shield events --since 1h"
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
    /// Install or check the media inspection models: `shield models fetch`.
    Models(models::ModelsArgs),
    /// Active blocks: target, scope, level, until, strikes (admin API).
    Blocks(admin_ops::BlocksArgs),
    /// Why a client is blocked: block state, block history and recent events.
    Why(admin_ops::WhyArgs),
    /// Release a client's blocks and reset its strikes and risk score (`--note` required).
    Unblock(admin_ops::UnblockArgs),
    /// Block a client: `--for 24h` or `--until <RFC 3339>`, `--reason` required.
    Block(admin_ops::BlockArgs),
    /// Recent security events: `--since 1h`, `--ip`, `--rule`, `--limit`.
    Events(admin_ops::EventsArgs),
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
    /// The block list (also in the registry), for release hooks.
    auto_block: Arc<shield_block::AutoBlock>,
}

/// Optional components that are not running, `(component, reason)`;
/// each is logged as an error once and announced as `system.degraded`.
type Degraded = Vec<(&'static str, String)>;

fn disable(degraded: &mut Degraded, component: &'static str, reason: String) {
    tracing::error!(component, "{reason}");
    degraded.push((component, reason));
}

/// Assembles all extension points. The history sink is registered first so
/// every event reaches the outbox before other sinks run. Optional parts
/// that cannot start (kernel_drop, admin tokens) are added to `degraded`.
async fn build_registry(
    cfg: &Config,
    pf: &Preflight,
    degraded: &mut Degraded,
) -> anyhow::Result<(Registry, Services)> {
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
    if !pf.is_disabled(KERNEL_DROP) {
        match kernel_drop(&cfg.auto_block.kernel_drop, &history_sink) {
            Ok(Some(kd)) => auto_block = auto_block.with_kernel_drop(kd),
            Ok(None) => {}
            Err(e) => disable(
                degraded,
                KERNEL_DROP,
                format!(
                    "auto_block.kernel_drop: {e}; kernel_drop is disabled (Shield still refuses \
                     blocked clients itself, but their packets are not dropped in the kernel)"
                ),
            ),
        }
    }
    let auto_block = Arc::new(auto_block);
    // Unreadable block state must not keep the proxy down: start with no
    // blocks (strikes re-accumulate) and say so.
    match auto_block.restore().await {
        Ok(0) => {}
        Ok(restored) => tracing::info!(restored, "restored active blocks"),
        Err(e) => tracing::warn!(
            error = %e,
            "cannot restore active blocks from the history store; starting with no active \
             blocks (earlier blocks are not enforced until they are triggered again)"
        ),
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
    let registry = register_dlp(registry, &cfg.response_dlp, pf, degraded)?;
    let registry = shield_guard::register(registry, cfg).context("guard model")?;

    // Admin tokens come from `admin.tokens` (SHA-256 hashes); the
    // SHIELD_ADMIN_TOKEN environment variable is still accepted.
    let admin = match cfg.listen.admin {
        Some(_) if !pf.is_disabled(ADMIN) => {
            match shield_admin::AdminState::new(history_sink)
                .with_blocks(auto_block.clone())
                .with_notifier(notify.notifier().clone())
                .with_allowed_hosts(cfg.admin.allowed_hosts.iter().cloned())
                .with_hashed_tokens(
                    cfg.admin
                        .tokens
                        .iter()
                        .map(|t| (t.id.clone(), t.sha256.clone())),
                ) {
                Ok(mut state) => {
                    if let Ok(token) = std::env::var("SHIELD_ADMIN_TOKEN") {
                        state = state.with_token("env", token);
                    }
                    if cfg.admin.tokens.is_empty() && std::env::var("SHIELD_ADMIN_TOKEN").is_err() {
                        tracing::warn!(
                            "no admin tokens configured; admin API refuses all requests"
                        );
                    }
                    Some(state)
                }
                Err(e) => {
                    disable(
                        degraded,
                        ADMIN,
                        format!("admin.tokens: {e}; the admin API is NOT started"),
                    );
                    None
                }
            }
        }
        _ => None,
    };

    Ok((
        registry,
        Services {
            history,
            notify,
            admin,
            auto_block,
        },
    ))
}

/// Starts the nft worker for `auto_block.kernel_drop` (Linux nftables).
/// Invalid set/table names are caught by the configuration (kernel_drop
/// is then disabled before this runs); a missing `nft` binary only warns
/// (failures are logged and reported as `system.degraded`).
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
/// `terminal_control`). A canary tokens file that cannot be read or holds
/// no token only disables the canary check (ERROR log, `system.degraded`),
/// whatever `failure_policy` says: that policy is about inspection failures
/// at runtime, and with its default (`closed`) a missing file would
/// otherwise stop the whole proxy. Parts the pre-flight already reported
/// are not reported twice.
fn register_dlp(
    registry: Registry,
    cfg: &shield_config::ResponseDlpConfig,
    pf: &Preflight,
    degraded: &mut Degraded,
) -> anyhow::Result<Registry> {
    let opts = dlp_options(cfg);
    let b = shield_dlp::DlpFactory::build(cfg, &opts, false)?;
    for d in b.degraded {
        if !pf.is_disabled(d.part) && !degraded.iter().any(|(c, _)| *c == d.part) {
            disable(
                degraded,
                d.part,
                format!("{} (the proxy runs normally)", d.reason),
            );
        }
    }
    if b.factory.is_empty() {
        return Ok(registry);
    }
    Ok(registry.with_response_inspector(Arc::new(b.factory)))
}

fn dlp_options(cfg: &shield_config::ResponseDlpConfig) -> shield_dlp::DlpOptions {
    shield_dlp::DlpOptions::from_config(cfg)
}

/// Logs to stdout through the non-blocking writer (`logging`); the guard
/// flushes queued lines when dropped.
fn init_tracing(format: LogFormat) -> logging::LogGuard {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match (format, logging::stdout_writer()) {
        (LogFormat::Text, Some(w)) => builder.with_writer(w).init(),
        (LogFormat::Json, Some(w)) => builder.json().with_writer(w).init(),
        (LogFormat::Text, None) => builder.init(),
        (LogFormat::Json, None) => builder.json().init(),
    }
    logging::LogGuard
}

/// Shutdown signals. SIGTERM / SIGINT stop Shield (the first drains, a
/// second exits at once). SIGHUP is ignored with an INFO line: Shield does
/// not reload its configuration, and the default action (terminate
/// without draining or saving state) would cut every in-flight request on
/// a stray `kill -HUP` (log rotation scripts, a closed terminal), and a
/// clean exit is not restarted by `Restart=on-failure`.
struct Signals {
    #[cfg(unix)]
    term: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    int: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    hup: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    /// Installs the handlers (from here on SIGHUP no longer terminates).
    #[cfg(unix)]
    fn new() -> Self {
        use tokio::signal::unix::{signal, SignalKind};
        let reg = |kind: SignalKind, name: &'static str| {
            signal(kind)
                .inspect_err(|e| tracing::warn!(signal = name, error = %e, "cannot handle signal"))
                .ok()
        };
        Self {
            term: reg(SignalKind::terminate(), "SIGTERM"),
            int: reg(SignalKind::interrupt(), "SIGINT"),
            hup: reg(SignalKind::hangup(), "SIGHUP"),
        }
    }

    #[cfg(not(unix))]
    fn new() -> Self {
        Self {}
    }

    /// Waits for the next SIGTERM / SIGINT; returns its name.
    #[cfg(unix)]
    async fn next_shutdown(&mut self) -> &'static str {
        async fn recv(s: &mut Option<tokio::signal::unix::Signal>) {
            let delivered = match s {
                Some(s) => s.recv().await.is_some(),
                None => false,
            };
            if !delivered {
                std::future::pending::<()>().await;
            }
        }
        loop {
            tokio::select! {
                () = recv(&mut self.term) => return "SIGTERM",
                () = recv(&mut self.int) => return "SIGINT",
                () = recv(&mut self.hup) => tracing::info!(
                    "SIGHUP ignored: Shield does not reload its configuration; restart it to \
                     apply changes (SIGTERM drains in-flight requests and stops)"
                ),
            }
        }
    }

    #[cfg(not(unix))]
    async fn next_shutdown(&mut self) -> &'static str {
        let _ = tokio::signal::ctrl_c().await;
        "SIGINT"
    }
}

/// First signal: records the time and stops all listeners (they drain
/// concurrently). Second signal: saves risk/quota state (best effort,
/// 2 s), flushes the log and exits at once (128 + signal number).
async fn signal_loop(
    mut signals: Signals,
    stop: watch::Sender<bool>,
    state: shield_proxy::AppState,
    grace_s: u64,
    started: Arc<OnceLock<Instant>>,
) {
    let first = signals.next_shutdown().await;
    let _ = started.set(Instant::now());
    tracing::info!(
        signal = first,
        grace_s,
        "shutdown signal received: refusing new connections, draining in-flight requests \
         (listen.shutdown_grace_s); send it again to exit immediately"
    );
    let _ = stop.send(true);
    let second = signals.next_shutdown().await;
    tracing::warn!(
        signal = second,
        "second shutdown signal: exiting now without waiting for in-flight requests"
    );
    let st = state.clone();
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || st.flush_state()),
    )
    .await;
    logging::flush(Duration::from_millis(500));
    std::process::exit(if second == "SIGINT" { 130 } else { 143 });
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let config_path = match cli.command {
        Some(Command::Init(args)) => return init::run(args),
        Some(Command::Health(args)) => std::process::exit(health::run(args, cli.config.as_deref())),
        Some(Command::Models(args)) => {
            std::process::exit(models::run(args, cli.config.as_deref())?)
        }
        Some(Command::Blocks(args)) => {
            std::process::exit(admin_ops::blocks(args, cli.config.as_deref()))
        }
        Some(Command::Why(args)) => std::process::exit(admin_ops::why(args, cli.config.as_deref())),
        Some(Command::Unblock(args)) => {
            std::process::exit(admin_ops::unblock(args, cli.config.as_deref()))
        }
        Some(Command::Block(args)) => {
            std::process::exit(admin_ops::block(args, cli.config.as_deref()))
        }
        Some(Command::Events(args)) => {
            std::process::exit(admin_ops::events(args, cli.config.as_deref()))
        }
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
            let _log = init_tracing(cli.log_format);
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

    let _log = init_tracing(cli.log_format);
    let config =
        Config::load(&config_path).with_context(|| format!("loading {}", config_path.display()))?;
    if cli.check {
        return check(&config_path, &config);
    }
    serve(&config_path, config)
}

/// `--check`: the same pre-flight checks as startup. Exit code 0 means the
/// proxy starts; optional components that would not start are printed as
/// errors (with the configuration warnings) but do not fail the check, so
/// an `ExecStartPre=shield --check` never blocks a start that would work.
fn check(path: &Path, config: &Config) -> anyhow::Result<()> {
    let pf = Preflight::run(config, path);
    for w in config.warnings().iter().chain(&pf.warnings) {
        eprintln!("warning: {w}");
    }
    for (component, why) in &pf.disabled {
        eprintln!("error: {component} will not be started: {why}");
    }
    for (component, why) in &pf.degraded {
        eprintln!("error: {component} is degraded: {why}");
    }
    for f in &pf.fatal {
        eprintln!("error: {f}");
    }
    if !pf.fatal.is_empty() {
        anyhow::bail!(
            "Shield would refuse to start with this configuration ({} error(s) above)",
            pf.fatal.len()
        );
    }
    match (pf.disabled.len(), pf.degraded.len()) {
        (0, 0) => println!("configuration OK"),
        (0, d) => println!(
            "configuration OK: the proxy starts, but {d} component(s) run degraded (see the \
             errors above)"
        ),
        (n, d) => println!(
            "configuration OK: the proxy starts, but {n} optional component(s) will not{} (see \
             the errors above)",
            if d > 0 {
                format!(" and {d} run(s) degraded")
            } else {
                String::new()
            }
        ),
    }
    Ok(())
}

fn serve(path: &Path, mut config: Config) -> anyhow::Result<()> {
    // The media models are verified while they load (per kind, below).
    let pf = Preflight::run_with(&config, path, preflight::MediaCheck::Settings);
    for w in &pf.warnings {
        tracing::warn!("{w}");
    }
    if !pf.fatal.is_empty() {
        for f in &pf.fatal {
            tracing::error!("{f}");
        }
        anyhow::bail!("refusing to start: {}", pf.fatal.join("; "));
    }
    tracing::info!(config = %path.display(), "configuration loaded");
    fdlimit::apply(&mut config);
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(config, pf))
}

/// Notifier stop budget (pending deliveries stay in the outbox).
const NOTIFY_STOP: Duration = Duration::from_secs(2);
/// Minimum stop budget for the notifier and the history store, even when
/// the drain used the whole grace period.
const MIN_STOP: Duration = Duration::from_millis(500);

async fn run(config: Config, pf: Preflight) -> anyhow::Result<()> {
    // Handlers first: from here on SIGHUP no longer terminates the process
    // and an early SIGTERM is not lost.
    let signals = Signals::new();
    let config = Arc::new(config);
    let mut degraded: Degraded = Vec::new();
    for (component, why) in &pf.disabled {
        // The integrity probe is disabled and announced by `AppState`.
        if *component != shield_proxy::INTEGRITY_PROBE {
            disable(&mut degraded, component, why.clone());
        }
    }
    let (registry, services) = build_registry(&config, &pf, &mut degraded).await?;
    let Services {
        history,
        notify,
        admin,
        auto_block,
    } = services;
    let state = shield_proxy::AppState::new(config.clone(), registry.clone())?;
    // Media inspection: the models are loaded once (and checked) off the
    // runtime before serving, each engine independently. Kinds whose
    // models are missing are refused; text is always served. With
    // `max_items: 0` nothing is loaded.
    if config.inbound.media.enabled() {
        match pf
            .disabled
            .iter()
            .find(|(c, _)| *c == shield_proxy::MEDIA_INSPECTION)
        {
            // Already logged and announced (pre-flight).
            Some((_, why)) => state.set_media_unavailable(why.clone()),
            None => match state.start_media_inspection().await {
                Ok(r) => {
                    let ready = r.availability.summary();
                    tracing::info!(
                        models_dir = %r.models_dir.display(),
                        concurrency = r.concurrency,
                        audio_concurrency = r.audio_concurrency,
                        cache_mb = r.cache_mb,
                        load_ms = r.load_time.as_millis() as u64,
                        "media inspection ready ({ready}): every item is inspected before it is \
                         forwarded"
                    );
                    if let Some(why) = r.degraded() {
                        disable(&mut degraded, shield_proxy::MEDIA_INSPECTION, why);
                    }
                }
                Err(why) => disable(&mut degraded, shield_proxy::MEDIA_INSPECTION, why),
            },
        }
    } else {
        tracing::info!(
            "inbound.media.max_items is 0: images, audio and files are refused (no inspection \
             model is loaded)"
        );
    }
    // An admin release / forgive also clears the principal's cumulative
    // risk score and oracle fingerprints (otherwise a risk lockout would
    // outlive the release).
    auto_block.add_release_hook(state.risk_release_hook());
    drop(auto_block);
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

    // Optional listeners: a failure disables that listener, never the proxy.
    let (stop_tx, stop_rx) = watch::channel(false);
    let drain = config.listen.drain_timeout();
    let admin_task = match (config.listen.admin, admin) {
        (Some(addr), Some(admin_state)) => {
            match start_admin(&config, addr, admin_state, drain, stop_rx.clone()).await {
                Ok(t) => Some(t),
                Err(why) => {
                    disable(&mut degraded, ADMIN, why);
                    None
                }
            }
        }
        _ => None,
    };
    let egress_task = match config.listen.egress {
        Some(addr) => match start_egress(&config, &registry, addr, stop_rx.clone()).await {
            Ok(t) => Some(t),
            Err(why) => {
                disable(&mut degraded, EGRESS, why);
                None
            }
        },
        None => None,
    };
    for (component, why) in &degraded {
        shield_proxy::announce_degraded(&registry, component, why).await;
    }
    // Summaries of security-event log lines held back by the rate limit.
    let summaries = shield_proxy::supervise("event_log_summary", stop_rx.clone(), || {
        tokio::spawn(async {
            let mut tick = tokio::time::interval(TracingSink::WINDOW);
            loop {
                tick.tick().await;
                TracingSink::flush_suppressed();
            }
        })
    });

    let started = Arc::new(OnceLock::new());
    let signal_task = tokio::spawn(signal_loop(
        signals,
        stop_tx.clone(),
        state.clone(),
        config.listen.shutdown_grace_s,
        started.clone(),
    ));
    let api_stop = {
        let mut rx = stop_rx.clone();
        async move {
            let _ = rx.wait_for(|v| *v).await;
        }
    };
    drop(stop_rx);
    // Returns after the API drain (listen.drain_timeout()); the admin and
    // egress listeners got the same stop signal and drain meanwhile.
    let result = shield_proxy::serve(listener, state, tls, api_stop).await;
    let _ = stop_tx.send(true);
    let t0 = started.get().copied().unwrap_or_else(Instant::now);
    let deadline = t0 + config.listen.shutdown_grace();
    let listeners_done =
        tokio::time::Instant::from_std((t0 + drain).min(deadline)) + Duration::from_millis(500);
    for (name, task) in [("admin", admin_task), ("egress", egress_task)] {
        if let Some(mut task) = task {
            if tokio::time::timeout_at(listeners_done, &mut task)
                .await
                .is_err()
            {
                tracing::warn!("{name} listener did not stop in time; closing it");
                task.abort();
            }
        }
    }
    summaries.abort();
    TracingSink::flush_all_suppressed();
    let left = || deadline.saturating_duration_since(Instant::now());
    // Pending deliveries stay in the outbox and resume on the next start.
    let budget = left().min(NOTIFY_STOP).max(MIN_STOP);
    if tokio::time::timeout(budget, notify.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(
            "notifier did not stop within {}ms; pending deliveries remain queued",
            budget.as_millis()
        );
    }
    let budget = left().max(MIN_STOP);
    if tokio::time::timeout(budget, history.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(
            "history store did not stop within {}ms (listen.shutdown_grace_s); events still \
             queued were not written",
            budget.as_millis()
        );
    }
    signal_task.abort();
    result?;
    tracing::info!(shutdown_ms = t0.elapsed().as_millis() as u64, "stopped");
    Ok(())
}

/// Binds and starts the admin listener (supervised: re-bound and restarted
/// if it panics). `Err` explains why it is not running.
async fn start_admin(
    cfg: &Arc<Config>,
    addr: SocketAddr,
    admin_state: shield_admin::AdminState,
    drain: Duration,
    stop: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, String> {
    let not_started = "the admin API is NOT started (the proxy runs normally)";
    let acceptor =
        preflight::admin_acceptor(cfg).map_err(|e| format!("admin.tls: {e}; {not_started}"))?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("binding admin {addr}: {e}; {not_started}"))?;
    tracing::info!(%addr, "admin API listening");
    let mtls_allow = cfg
        .admin
        .tls
        .as_ref()
        .filter(|t| t.enabled && t.client_ca.is_some())
        .map(|t| t.client_allowed_identities.clone());
    let timeout = Duration::from_secs(cfg.inbound.http.header_read_timeout_s.max(1));
    let limits = shield_proxy::tls::AdminConnLimits::from_config(&cfg.admin);
    if acceptor.is_none() && !addr.ip().is_loopback() {
        tracing::warn!(%addr, "admin API on a non-loopback address without admin.tls: the admin token travels in clear text");
    }
    let tls = acceptor.map(|a| (a, mtls_allow));
    let app = shield_admin::router(admin_state);
    let mut first = Some(listener);
    Ok(shield_proxy::supervise("admin", stop.clone(), move || {
        let (app, tls, mut rx, listener) = (app.clone(), tls.clone(), stop.clone(), first.take());
        tokio::spawn(async move {
            let listener = match listener {
                Some(l) => l,
                None => match tokio::net::TcpListener::bind(addr).await {
                    Ok(l) => l,
                    Err(e) => {
                        tracing::error!(%addr, error = %e, "cannot re-bind the admin listener; the admin API is down");
                        return;
                    }
                },
            };
            let stop = async move {
                let _ = rx.wait_for(|v| *v).await;
            };
            // TLS or plaintext, with the admin connection caps (D83).
            shield_proxy::tls::serve_admin_with_drain(
                listener, app, tls, timeout, limits, drain, stop,
            )
            .await
        })
    }))
}

/// Binds and starts the egress guard (supervised like the admin API).
async fn start_egress(
    cfg: &Arc<Config>,
    registry: &Registry,
    addr: SocketAddr,
    stop: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, String> {
    let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
        format!(
            "binding egress {addr}: {e}; the egress guard is NOT running (the proxy runs normally)"
        )
    })?;
    let (cfg, reg) = (cfg.clone(), registry.clone());
    let mut first = Some(listener);
    Ok(shield_proxy::supervise("egress", stop.clone(), move || {
        let (cfg, reg, mut rx, listener) = (cfg.clone(), reg.clone(), stop.clone(), first.take());
        tokio::spawn(async move {
            let listener = match listener {
                Some(l) => l,
                None => match tokio::net::TcpListener::bind(addr).await {
                    Ok(l) => l,
                    Err(e) => {
                        tracing::error!(%addr, error = %e, "cannot re-bind the egress listener; the egress guard is down");
                        return;
                    }
                },
            };
            let stop = async move {
                let _ = rx.wait_for(|v| *v).await;
            };
            if let Err(e) = shield_egress::serve(listener, cfg, reg.clone(), stop).await {
                let why = format!("egress guard failed: {e}");
                tracing::error!("{why}");
                shield_proxy::announce_degraded(&reg, EGRESS, &why).await;
            }
        })
    }))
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
        let reg = register_dlp(
            Registry::new(),
            &cfg.response_dlp,
            &Preflight::default(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(reg.response_inspectors.len(), 1);
        let bad = format!("{base}response_dlp: {{ pii_mask: none }}\n");
        assert!(Config::from_yaml_str_with(&bad, |_| None).is_err());
    }

    /// An unreadable canary file disables the canary check (degraded, once)
    /// and keeps the rest of the DLP, with the default `failure_policy`.
    #[test]
    fn unreadable_canary_file_degrades_dlp_keeps_running() {
        let base =
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n";
        let missing = std::env::temp_dir().join(format!(
            "shield-no-canary-{}/canary.txt",
            std::process::id()
        ));
        let yaml = format!("{base}response_dlp: {{ canary: {{ tokens_file: {missing:?} }} }}\n");
        let cfg = Config::from_yaml_str_with(&yaml, |_| None).unwrap();
        assert_eq!(cfg.failure_policy, shield_config::FailurePolicy::Closed);
        let mut degraded = Vec::new();
        let reg = register_dlp(
            Registry::new(),
            &cfg.response_dlp,
            &Preflight::default(),
            &mut degraded,
        )
        .unwrap();
        assert_eq!(reg.response_inspectors.len(), 1, "the rest of the DLP runs");
        assert_eq!(degraded.len(), 1, "{degraded:?}");
        assert_eq!(degraded[0].0, preflight::tests::CANARY);
        assert!(
            degraded[0].1.contains("canary check is off"),
            "{degraded:?}"
        );
        // Already reported by the pre-flight (startup): not added again.
        let pf = Preflight::run(&cfg, Path::new("/nonexistent/shield.yaml"));
        assert!(
            pf.is_disabled(preflight::tests::CANARY),
            "{:?}",
            pf.disabled
        );
        let mut degraded = Vec::new();
        register_dlp(Registry::new(), &cfg.response_dlp, &pf, &mut degraded).unwrap();
        assert!(degraded.is_empty(), "{degraded:?}");
    }
}
