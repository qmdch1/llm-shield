//! `shield` binary: loads config, assembles the registry, runs listeners.
#![forbid(unsafe_code)]

// mimalloc: +19% chat / +11% attack throughput in shield-bench e2e runs.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod admin_config;
mod admin_ops;
mod admin_sso;
mod cluster_share;
mod compliance;
mod doctor;
mod fdlimit;
mod fsafe;
mod halt;
mod hardening;
mod health;
mod init;
mod logging;
mod models;
mod preflight;
mod provision;
mod reload;
mod service;
mod setup;
mod svccheck;
mod totp_cmd;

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

use crate::preflight::{Preflight, ADMIN, CLUSTER, EGRESS, KERNEL_DROP, SIEM};
#[derive(Debug, Parser)]
#[command(
    name = "shield",
    version,
    about = "LLM Shield security reverse proxy",
    after_help = "Quick start:\n  shield setup --upstream URL       (Linux, as root: configure, start and verify the service)\n  shield start                      (finds the local LLM automatically; LAN clients only)\n  shield set allow 203.0.113.0/24   (allow another client network)\n  shield set alert https://hooks.example.com/shield\n  shield set input block|alert|off\n  shield set output block|mask|mask-full|alert|off\n  shield status\n\nBlocked clients (admin API):\n  shield blocks                     (active blocks)\n  shield why 203.0.113.7            (why: block state and recent events)\n  shield unblock 203.0.113.7 --note \"false positive\"\n  shield events --since 1h\n  shield requests --since 1h        (access records: who, when, from where, result)\n\nConfiguration changes (no restart):\n  shield reload                     (or: systemctl reload shield / kill -HUP <pid>)"
)]
struct Cli {
    /// Path to the YAML configuration file (default: $SHIELD_CONFIG,
    /// /etc/shield/shield.yaml if it exists or as root, else ./shield.yaml).
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Validate the configuration and exit.
    #[arg(long)]
    check: bool,
    /// With --check (Linux, as root): check the way the installed systemd
    /// service would start, with this binary: as the unit's User=, with
    /// the environment the unit gives the service (Environment=,
    /// EnvironmentFile=, drop-ins included) and the configuration it names
    /// (--config overrides it). Exit status 0: the service would start; 1:
    /// it would refuse (the error: lines say why); 2: the check could not
    /// be made that way.
    #[arg(long, requires = "check")]
    service: bool,
    /// With --check --service: read this unit file instead of the
    /// installed one (installers pass the unit they are about to install);
    /// the installed drop-ins still apply.
    #[arg(long, value_name = "FILE", requires = "service", hide = true)]
    unit: Option<PathBuf>,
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
    /// Linux, as root: configure, start and verify the Shield service (systemd).
    #[command(
        long_about = provision::LONG_ABOUT,
        after_help = provision::AFTER_HELP,
        override_usage = provision::USAGE
    )]
    Setup(provision::SetupArgs),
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
    /// Kill switch: halt `global` or a client (`--scope all|agents`, `--note` required); no target: what is halted.
    Halt(admin_ops::halt::HaltArgs),
    /// Release a halt: `shield resume global --note <why>`.
    Resume(admin_ops::halt::ResumeArgs),
    /// Recent security events: `--since 1h`, `--ip`, `--rule`, `--limit`.
    Events(admin_ops::EventsArgs),
    /// Access records, one per finished API request: `--since 1h`, `--user`, `--verdict block`.
    Requests(admin_ops::RequestsArgs),
    /// Reload the configuration of the running Shield without a restart (admin API).
    Reload(admin_ops::ReloadArgs),
    /// End this admin token's second-factor session: the next command needs a new one-time code.
    Signout(admin_ops::SignoutArgs),
    /// One-time-code (second factor) secrets of admin tokens: `shield totp new --id <ID> --out <FILE>`.
    Totp(totp_cmd::TotpArgs),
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
    /// The history sink (outbox), for reloads (webhook targets).
    sink: Arc<shield_history::HistorySink>,
    notify: shield_notify::NotifyHandle,
    admin: Option<shield_admin::AdminState>,
    /// Single sign-on of the admin API (`admin.jwt`), when it runs: reloads
    /// replace its revocation list and token age limit.
    admin_sso: Option<Arc<admin_sso::JwtAdminSso>>,
    /// The block list (also in the registry), for release hooks.
    auto_block: Arc<shield_block::AutoBlock>,
    /// The circuit breaker (also a sink of the registry), for reloads.
    breaker: Arc<shield_block::breaker::Breaker>,
    /// The guard model's registry parts (kept by reloads).
    guard: reload::GuardParts,
    /// Syslog forwarding (`siem`), when a target is configured.
    siem: Option<shield_siem::Siem>,
    /// Block-state replication between instances (`cluster`), when peers
    /// are configured.
    cluster: Option<shield_cluster::Cluster>,
    /// The live proxy state once it exists, for the usage counters in the
    /// `cluster` status (`cluster.share`).
    share_live: Arc<std::sync::OnceLock<shield_proxy::LiveState>>,
    /// Writes the copy of the latest halt record at shutdown.
    halt_flush: halt::HaltFlush,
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
    // Before the history database is opened: whether this start creates
    // it although its directory shows an earlier one (kill switch).
    let history_before = halt::history_before_start(cfg);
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

    // Block-state replication between instances. Optional: a secret or
    // certificate that cannot be used leaves it off and this instance
    // keeps its own block list. An unreachable peer is not an error. After
    // the restore, so the first comparison offers the restored blocks.
    let share_live: Arc<std::sync::OnceLock<shield_proxy::LiveState>> = Arc::default();
    let cluster = if pf.is_disabled(CLUSTER) {
        None
    } else {
        let opts = shield_cluster::ClusterOptions {
            node: cfg.notify.node.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            ..Default::default()
        };
        match shield_cluster::start(&cfg.cluster, opts, auto_block.clone()).await {
            Ok(cluster) => {
                if let Some(c) = &cluster {
                    let s = c.stats();
                    tracing::info!(
                        node = %s.node,
                        listen = ?s.listen,
                        tls = s.tls,
                        peers = s.peers.len(),
                        "block-state replication started"
                    );
                }
                cluster
            }
            Err(e) => {
                disable(
                    degraded,
                    CLUSTER,
                    format!(
                        "{e}; block-state replication is NOT started: this instance keeps its \
                         own block list (the proxy runs normally)"
                    ),
                );
                None
            }
        }
    };

    // Kill switch (`shield halt`): restored before anything is served, so a
    // halt survives a restart (a damaged record halts everything; one that
    // is missing or older than its copy in the history database is
    // replaced by the copy).
    let node = cluster
        .as_ref()
        .map(|c| c.stats().node)
        .or_else(|| cfg.notify.node.clone());
    let halts = halt::board(cfg, node.clone());
    let halt_ledger = halt::ledger(&halts, &history_sink, history_before).await;
    let halt_startup = halt::restore(&halts, &halt_ledger);
    let halt_record_status = halt_ledger.status_source(&halts);
    auto_block.add_apply_hook(halt::wake_on_block(&halts));
    if let Some(c) = &cluster {
        c.share_halts(halts.clone()).await;
    }

    let notify = shield_notify::spawn(&cfg.notify, history_sink.clone())
        .await
        .context("starting notifier")?;

    // Syslog forwarding (SIEM). Optional: a target that cannot be set up
    // (unreadable TLS files) leaves forwarding off, never the proxy. An
    // unreachable collector is not an error: its sender keeps retrying.
    let siem = if pf.is_disabled(SIEM) {
        None
    } else {
        let opts = shield_siem::SiemOptions {
            node: cfg.notify.node.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        };
        match shield_siem::start(&cfg.siem, opts) {
            Ok(siem) => {
                if let Some(s) = &siem {
                    tracing::info!(
                        targets = s.stats().len(),
                        admin_audit = cfg.siem.admin_audit,
                        access_log = cfg.siem.access_log,
                        "syslog forwarding started"
                    );
                }
                siem
            }
            Err(e) => {
                disable(
                    degraded,
                    SIEM,
                    format!("{e}; syslog forwarding is NOT started (the proxy runs normally)"),
                );
                None
            }
        }
    };

    // Sinks: history first (the outbox), then syslog, then the log. Access
    // records: the history store (`request_log`), and syslog when
    // `siem.access_log` is on.
    // Invalid detector, policy, DLP or guard settings refuse the start
    // (`shield --check` reports them the same way): exit status 78.
    let mut registry = shield_detect::register(Registry::new(), cfg)
        .map_err(service::refused)?
        .with_policy(Arc::new(
            shield_policy::WeightedPolicy::new(cfg).map_err(service::refused)?,
        ))
        .with_blocklist(auto_block.clone())
        .with_sink(history_sink.clone())
        .with_recorder(history_sink.clone());
    if let Some(s) = &siem {
        registry = registry.with_sink(s.event_sink());
        if let Some(r) = s.recorder() {
            registry = registry.with_recorder(r);
        }
    }
    // The circuit breaker (`halt.auto`) judges the events as recorded.
    let breaker = halt::breaker(cfg, &halts, &auto_block);
    let registry = registry
        .with_sink(Arc::new(TracingSink))
        .with_sink(breaker.clone())
        .with_halts(halts.clone());
    let halt_flush = halt::start(
        &halts,
        registry.sinks.clone(),
        node,
        halt_startup,
        halt_ledger,
    );
    let registry =
        register_dlp(registry, &cfg.response_dlp, pf, degraded).map_err(service::refused)?;
    // Request-side DLP (`inbound.dlp`): personal data, credentials and
    // keywords in prompts. Nothing is registered while it is off.
    let registry = shield_dlp::register_prompt(registry, &cfg.inbound.dlp)
        .context("inbound.dlp")
        .map_err(service::refused)?;
    let (nd, nm) = (registry.detectors.len(), registry.response_moderators.len());
    let registry = shield_guard::register(registry, cfg)
        .context("guard model")
        .map_err(service::refused)?;
    let mut guard = reload::GuardParts {
        detectors: registry.detectors.get(nd..).unwrap_or_default().to_vec(),
        moderators: registry
            .response_moderators
            .get(nm..)
            .unwrap_or_default()
            .to_vec(),
        classifier: None,
    };
    // The in-process classifier (`inbound.detectors.classifier`): its model
    // is read, verified and compiled now (about a second of CPU, off the
    // async workers). While the classifier is enabled, a model that is
    // missing, does not verify or does not load refuses the start.
    let (registry, classifier) =
        tokio::task::block_in_place(|| shield_guard::classifier::register(registry, cfg, None))
            .context("inbound.detectors.classifier")
            .map_err(service::refused)?;
    guard.classifier = classifier;

    // Admin tokens come from `admin.tokens` (SHA-256 hashes, with role,
    // expiry and source networks); the SHIELD_ADMIN_TOKEN environment
    // variable is still accepted (id `env`, role admin). A bad token entry
    // (duplicate id, the reserved id `env`, bad hash) disables the admin
    // API, never the proxy.
    let mut admin_sso = None;
    let admin = match cfg.listen.admin {
        Some(_) if !pf.is_disabled(ADMIN) => {
            match shield_admin::AdminState::new(history_sink.clone())
                .with_blocks(auto_block.clone())
                .with_halts(halts.clone())
                .with_status_source("halt_record", halt_record_status)
                .with_notifier(notify.notifier().clone())
                .with_access_config_report(&cfg.admin)
            {
                Ok((mut state, mfa_problems)) => {
                    // A token whose one-time-code secret cannot be used is
                    // refused (never accepted with one factor); the other
                    // tokens work.
                    for problem in mfa_problems {
                        disable(
                            degraded,
                            preflight::ADMIN_MFA,
                            format!(
                                "{problem}; that admin token is refused until the file is fixed \
                                 (then `shield reload`)"
                            ),
                        );
                    }
                    // Single sign-on: tokens of the identity provider. If
                    // its keys cannot be loaded the admin API runs with
                    // admin.tokens only.
                    if let Some(jwt) = &cfg.admin.jwt {
                        match admin_sso::build_with_proxy(jwt, cfg.auth.key_fetch_proxy.as_deref())
                        {
                            Ok(sso) => {
                                state = state.with_sso(sso.clone());
                                admin_sso = Some(sso);
                            }
                            Err(e) => disable(
                                degraded,
                                preflight::ADMIN_SSO,
                                format!("{e}; single sign-on is off, admin.tokens keep working"),
                            ),
                        }
                    }
                    // A too short token is refused (the pre-flight warned).
                    let env_token = preflight::env_admin_token().ok().flatten();
                    if let Some(token) = &env_token {
                        state = state.with_token(shield_admin::ENV_TOKEN_ID, token.as_str());
                    }
                    let now = history_sink.store().now();
                    for t in cfg
                        .admin
                        .tokens
                        .iter()
                        .filter(|t| t.expires_at.is_some_and(|e| e <= now))
                    {
                        tracing::warn!(
                            admin_id = %t.id,
                            "admin token has already expired; it is not accepted"
                        );
                    }
                    if cfg.admin.tokens.is_empty() && env_token.is_none() {
                        tracing::warn!(
                            "no admin tokens configured; admin API refuses all requests"
                        );
                    }
                    // The admin audit trail also leaves the machine, and
                    // the forwarder's state shows in status and metrics.
                    if let Some(s) = &siem {
                        if let Some(sink) = s.audit_sink() {
                            state = state.with_audit_sink(sink);
                        }
                        let s = s.clone();
                        state = state
                            .with_status_source("siem", Arc::new(move || siem_status(&s.stats())));
                    }
                    if let Some(c) = &cluster {
                        let c = c.clone();
                        let live = share_live.clone();
                        state = state.with_status_source(
                            "cluster",
                            Arc::new(move || {
                                let share = live.get().map(|l| l.state().share_stats());
                                cluster_status(&c.stats(), share.as_ref())
                            }),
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
            sink: history_sink,
            notify,
            admin,
            admin_sso,
            auto_block,
            breaker,
            guard,
            siem,
            cluster,
            share_live,
            halt_flush,
        },
    ))
}

/// `cluster` of `/admin/status` and `/admin/metrics`: this node, its
/// listener, the usage sharing (`cluster.share`) and one object per peer.
fn cluster_status(
    s: &shield_cluster::ClusterStats,
    share: Option<&shield_proxy::share::ShareStats>,
) -> serde_json::Value {
    let share = share.cloned().unwrap_or_default();
    serde_json::json!({
        "share": {
            "running": s.sharing,
            "rate_limits": share.rate_limits,
            "quotas": share.quotas,
            "risk": share.risk,
            "pending": share.pending,
            "dropped": share.dropped,
            "applied": share.applied,
            "refused": share.refused,
        },
        "node": s.node,
        "listen": s.listen.map(|a| a.to_string()),
        "tls": s.tls,
        "rejected": s.rejected,
        "last_rejection": s.last_rejection,
        "listener_restarts": s.listener_restarts,
        "listener_error": s.listener_error,
        "peers": s.peers.iter().map(|p| serde_json::json!({
            "name": p.name,
            "url": p.url,
            "connected": p.connected,
            "queued": p.queued,
            "sent": p.sent,
            "dropped": p.dropped,
            "failed": p.failed,
            "last_error": p.last_error,
            "last_sync": p.last_sync.map(shield_core::datetime::format_rfc3339),
            "received": p.received,
            "stale": p.stale,
            "restarts": p.restarts,
            "adopted": p.adopted,
            "released": p.released,
            "usage_backlog": p.usage_backlog,
            "usage_sent": p.usage_sent,
            "usage_dropped": p.usage_dropped,
            "usage_failed": p.usage_failed,
            "usage_last_error": p.usage_last_error,
            "usage_received": p.usage_received,
            "usage_refused": p.usage_refused,
            "halts_received": p.halts_received,
            "halt_failed": p.halt_failed,
            "halt_last_error": p.halt_last_error,
        })).collect::<Vec<_>>(),
    })
}

/// `inspect_cache` of `/admin/status` and `/admin/metrics`: the counters of
/// the running snapshot's inspection result cache (`capacity_bytes: 0`
/// while `inbound.inspect_cache_mb` is 0).
fn inspect_cache_status(state: &shield_proxy::AppState) -> serde_json::Value {
    let s = state
        .registry()
        .inspect_cache
        .as_ref()
        .map(|c| c.stats())
        .unwrap_or_default();
    serde_json::json!({
        "hits": s.hits,
        "misses": s.misses,
        "inserts": s.inserts,
        "evictions": s.evictions,
        "bytes": s.bytes,
        "entries": s.entries,
        "capacity_bytes": s.capacity_bytes,
    })
}

/// A gate's counters as the JSON object of `inspect_slots` and
/// `classifier_slots`.
fn slot_stats_json(s: shield_proxy::InspectSlotStats) -> serde_json::Value {
    serde_json::json!({
        "slots": s.slots,
        "in_use": s.in_use,
        "waiting": s.waiting,
        "busy": s.busy,
        "waits": s.waits,
        "wait_seconds": s.wait.as_secs_f64(),
    })
}

/// `inspect_slots` of `/admin/status` and `/admin/metrics`
/// (`inbound.inspect_concurrency`).
fn inspect_slots_status(state: &shield_proxy::AppState) -> serde_json::Value {
    slot_stats_json(state.inspect_slots())
}

/// `classifier_slots` of `/admin/status` and `/admin/metrics`: the slots
/// of the in-process classifier's work
/// (`inbound.detectors.classifier.concurrency`), with the counters of
/// [`inspect_slots_status`]; `null` while the classifier is off. `busy`
/// counts the classifier passes that got no slot before their deadline
/// (they fail like any classifier failure).
fn classifier_slots_status(state: &shield_proxy::AppState) -> serde_json::Value {
    match state.classifier_timeout() {
        Some(_) => slot_stats_json(state.classifier_slots()),
        None => serde_json::Value::Null,
    }
}

/// `siem` of `/admin/status` and `/admin/metrics`: one object per target.
fn siem_status(stats: &[shield_siem::SiemTargetStats]) -> serde_json::Value {
    serde_json::Value::Array(
        stats
            .iter()
            .map(|t| {
                serde_json::json!({
                    "name": t.name,
                    "transport": t.transport,
                    "connected": t.connected,
                    "queued": t.queued,
                    "sent": t.sent,
                    "dropped": t.dropped,
                    "failed": t.failed,
                    "restarts": t.restarts,
                    "last_error": t.last_error,
                })
            })
            .collect(),
    )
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
    // The worker is supervised in the history's task registry, so a
    // restart shows in `/admin/status` with the other background tasks.
    let health = events.health().clone();
    let events: Arc<dyn shield_core::EventSink> = events.clone();
    let kd = KernelDrop::spawn(
        cfg,
        Arc::new(CommandRunner::system()),
        KernelDropOptions {
            events: Some(events),
            health: Some(health),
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

/// Process signals. SIGTERM / SIGINT stop Shield (the first drains, a
/// second exits at once). SIGHUP reloads the configuration without a
/// restart (`reload.rs`; the same as `shield reload` / `POST
/// /admin/reload`, and `ExecReload=` of the systemd unit): the reloadable
/// settings apply to new requests, in-flight requests finish with the old
/// ones, and an invalid file is rejected while the running configuration
/// keeps serving. During shutdown SIGHUP is ignored. The default action
/// (terminate without draining or saving state) is never taken, so a stray
/// `kill -HUP` (log rotation scripts, a closed terminal) cannot cut
/// in-flight requests.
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

    /// Waits for the next signal.
    #[cfg(unix)]
    async fn next(&mut self) -> Sig {
        async fn recv(s: &mut Option<tokio::signal::unix::Signal>) {
            let delivered = match s {
                Some(s) => s.recv().await.is_some(),
                None => false,
            };
            if !delivered {
                std::future::pending::<()>().await;
            }
        }
        tokio::select! {
            () = recv(&mut self.term) => Sig::Shutdown("SIGTERM"),
            () = recv(&mut self.int) => Sig::Shutdown("SIGINT"),
            () = recv(&mut self.hup) => Sig::Reload,
        }
    }

    #[cfg(not(unix))]
    async fn next(&mut self) -> Sig {
        let _ = tokio::signal::ctrl_c().await;
        Sig::Shutdown("SIGINT")
    }

    /// Waits for the next SIGTERM / SIGINT (SIGHUP is ignored: shutting
    /// down); returns its name.
    async fn next_shutdown(&mut self) -> &'static str {
        loop {
            match self.next().await {
                Sig::Shutdown(name) => return name,
                Sig::Reload => {
                    tracing::info!("SIGHUP ignored: Shield is shutting down (no reload)")
                }
            }
        }
    }
}

/// A received signal.
enum Sig {
    /// SIGTERM / SIGINT.
    Shutdown(&'static str),
    /// SIGHUP.
    Reload,
}

/// SIGHUP reloads the configuration (`reload.rs`). First SIGTERM / SIGINT:
/// records the time and stops all listeners (they drain concurrently).
/// Second signal: saves risk/quota state (best effort, 2 s), flushes the
/// log and exits at once (128 + signal number).
async fn signal_loop(
    mut signals: Signals,
    stop: watch::Sender<bool>,
    state: shield_proxy::AppState,
    reloads: Arc<reload::Controller>,
    grace_s: u64,
    started: Arc<OnceLock<Instant>>,
) {
    let first = loop {
        match signals.next().await {
            Sig::Shutdown(name) => break name,
            Sig::Reload => {
                tracing::info!("SIGHUP received: reloading the configuration");
                reloads.sighup();
            }
        }
    };
    let _ = started.set(Instant::now());
    service::stopping(&format!(
        "stopping ({first}): draining in-flight requests for up to {grace_s} s"
    ));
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
    let result = cli_main();
    if let Err(e) = &result {
        if service::is_refused(e) {
            exit_refused(e);
        }
    }
    result
}

/// A start refused because of the configuration: the reason on stderr
/// (the journal) and in systemd's status line, exit status 78
/// ([`service::EX_CONFIG`]; the shipped unit does not restart on it).
fn exit_refused(e: &anyhow::Error) -> ! {
    eprintln!("Error: {e:?}");
    service::status(&format!(
        "refusing to start (exit status {}, no automatic restart): {e:#}; fix it, then \
         systemctl restart shield",
        service::EX_CONFIG
    ));
    logging::flush(Duration::from_millis(500));
    std::process::exit(service::EX_CONFIG)
}

fn cli_main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if cli.service && cli.command.is_none() {
        std::process::exit(svccheck::run(cli.config.as_deref(), cli.unit.as_deref()));
    }

    let config_path = match cli.command {
        Some(Command::Init(args)) => return init::run(args),
        Some(Command::Setup(args)) => std::process::exit(provision::run(args)),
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
        Some(Command::Halt(args)) => {
            std::process::exit(admin_ops::halt::halt(args, cli.config.as_deref()))
        }
        Some(Command::Resume(args)) => {
            std::process::exit(admin_ops::halt::resume(args, cli.config.as_deref()))
        }
        Some(Command::Events(args)) => {
            std::process::exit(admin_ops::events(args, cli.config.as_deref()))
        }
        Some(Command::Requests(args)) => {
            std::process::exit(admin_ops::requests(args, cli.config.as_deref()))
        }
        Some(Command::Doctor(mut args)) => {
            let flag = args.config.as_deref().or(cli.config.as_deref());
            let path = setup::resolve_config_path(flag);
            args.implicit_config = admin_ops::implicit_cwd_config(flag, &path);
            args.config = Some(path);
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
        Some(Command::Totp(args)) => return totp_cmd::run(&args),
        Some(Command::Reload(args)) => {
            std::process::exit(admin_ops::reload(args, cli.config.as_deref()))
        }
        Some(Command::Signout(args)) => {
            std::process::exit(admin_ops::signout(args, cli.config.as_deref()))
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
    let config = match fsafe::load_config(&config_path) {
        Ok(c) => c,
        // `--check` keeps its exit status (1); a start does not restart
        // on a configuration that does not load.
        Err(e) if cli.check => {
            return Err(e).with_context(|| format!("loading {}", config_path.display()))
        }
        Err(e) => {
            return Err(service::refused(e))
                .with_context(|| format!("loading {}", config_path.display()))
        }
    };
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
    let mut pf = Preflight::run(config, path);
    postgres_history_check(path, config, &mut pf);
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

/// `--check` with a PostgreSQL history: the database is probed the way a
/// start opens it, reading only (`doctor::check_history_postgres`). What
/// would leave history degraded is an error line, a missing TLS a warning.
/// Not for a configuration another account can change (the probe sends
/// this account's database credentials to the server it names).
fn postgres_history_check(path: &Path, config: &Config, pf: &mut Preflight) {
    if !shield_config::PostgresUrl::is_postgres(&config.history.url) {
        return;
    }
    if let Some(uid) = fsafe::foreign_owner(path) {
        pf.warnings.push(format!(
            "the PostgreSQL history database was not probed: {} belongs to uid {uid}, another \
             account; run the check as that account (shield --check --service)",
            path.display()
        ));
        return;
    }
    let checks = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(doctor::check_history_postgres(config)),
        Err(e) => {
            pf.warnings.push(format!(
                "the PostgreSQL history database was not probed: {e}"
            ));
            return;
        }
    };
    for c in checks {
        match c.status {
            doctor::Status::Fail => pf.degraded.push(("history", c.message)),
            // A server on another machine reached without TLS is already
            // a configuration warning (`history_url_warnings`).
            doctor::Status::Warn if c.message.contains("WITHOUT TLS") => {}
            doctor::Status::Warn => pf.warnings.push(c.message),
            doctor::Status::Ok | doctor::Status::Info => {}
        }
    }
}

fn serve(path: &Path, mut config: Config) -> anyhow::Result<()> {
    // Before anything else handles a key or a request: no core dumps.
    hardening::apply();
    // The media models are verified while they load (per kind, below).
    let pf = Preflight::run_with(&config, path, preflight::MediaCheck::Settings);
    for w in &pf.warnings {
        tracing::warn!("{w}");
    }
    if !pf.fatal.is_empty() {
        for f in &pf.fatal {
            tracing::error!("{f}");
        }
        return Err(service::refused(anyhow::anyhow!(
            "refusing to start: {}",
            pf.fatal.join("; ")
        )));
    }
    tracing::info!(config = %path.display(), "configuration loaded");
    fdlimit::apply(&mut config);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    block_on_bounded(rt, run(path, config, pf), RUNTIME_STOP)
}

/// Longest wait, after the shutdown sequence, for blocking work still
/// running (a media inspection, a DNS lookup of a stalled upstream).
const RUNTIME_STOP: Duration = Duration::from_secs(1);

/// Runs `fut` to completion on `rt`, then shuts the runtime down waiting
/// at most `stop` for blocking tasks. Dropping a runtime waits for every
/// blocking task without limit, which would keep a stopping Shield alive
/// past `listen.shutdown_grace_s` (until systemd's SIGKILL) whenever such
/// work is still running.
fn block_on_bounded<F: std::future::Future>(
    rt: tokio::runtime::Runtime,
    fut: F,
    stop: Duration,
) -> F::Output {
    let out = rt.block_on(fut);
    rt.shutdown_timeout(stop);
    out
}

/// Notifier stop budget (pending deliveries stay in the outbox).
const NOTIFY_STOP: Duration = Duration::from_secs(2);
/// Budget for sending the syslog messages still queued at shutdown.
const SIEM_STOP: Duration = Duration::from_secs(2);
/// Longest wait for the peers to take the queued block changes.
const CLUSTER_STOP: Duration = Duration::from_secs(2);
/// Budget for writing the copy of the latest halt record at shutdown.
const HALT_STOP: Duration = Duration::from_secs(2);
/// Minimum stop budget for the notifier and the history store, even when
/// the drain used the whole grace period.
const MIN_STOP: Duration = Duration::from_millis(500);

async fn run(path: &Path, config: Config, pf: Preflight) -> anyhow::Result<()> {
    // Handlers first: from here on SIGHUP no longer terminates the process
    // and an early SIGTERM is not lost.
    let signals = Signals::new();
    // systemd's watchdog (`WatchdogSec=` in the unit): fed from a thread
    // while this runtime runs its tasks.
    let _watchdog = service::Watchdog::start();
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
        sink,
        notify,
        admin,
        admin_sso,
        auto_block,
        breaker,
        guard,
        siem,
        cluster,
        share_live,
        halt_flush,
    } = services;
    // Optional components that are not running or run degraded, for
    // `/admin/status` (`components`, and `ok: false`) and the
    // `shield_degraded` metric. Filled once the startup is through.
    let components: Arc<std::sync::Mutex<Vec<(String, String)>>> = Arc::default();
    let admin = admin.map(|a| {
        let list = components.clone();
        a.with_status_source(
            shield_admin::COMPONENTS_KEY,
            Arc::new(move || {
                let list = list.lock().unwrap_or_else(|e| e.into_inner());
                serde_json::Value::Array(
                    list.iter()
                        .map(|(component, reason)| {
                            serde_json::json!({ "component": component, "reason": reason })
                        })
                        .collect(),
                )
            }),
        )
    });
    // Response DLP parts already off (reported above): a reload may keep
    // them off, but must not switch off one that works.
    let dlp_degraded: Vec<&'static str> = degraded
        .iter()
        .chain(&pf.disabled)
        .map(|(c, _)| *c)
        .filter(|c| c.starts_with("response_dlp"))
        .collect();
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
    // The certificate is served through a swappable resolver (rotation on
    // reload).
    let (tls, api_certs) = match shield_proxy::tls::reloadable_acceptor(config.tls.as_ref())? {
        Some((acceptor, swap)) => (Some(acceptor), Some(swap)),
        None => {
            tracing::warn!("TLS is disabled; serving plain HTTP");
            (None, None)
        }
    };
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
    // The admin listener's TLS (also swappable). Unusable files disable
    // the admin API, never the proxy.
    let admin = match (config.listen.admin, admin) {
        (Some(addr), Some(admin_state)) => match admin_tls(&config) {
            Ok(tls) => Some((addr, admin_state, tls)),
            Err(why) => {
                disable(&mut degraded, ADMIN, why);
                None
            }
        },
        _ => None,
    };
    let live = shield_proxy::LiveState::new(state.clone());
    // Usage sharing with the cluster's peers (`cluster.share`): rate
    // limits, quotas and risk scores count what every instance served.
    // Never waits for a peer; local limits apply whatever the peers do.
    let _ = share_live.set(live.clone());
    if let Some(c) = &cluster {
        cluster_share::start(c, &live).await;
    }
    let reloads = Arc::new(reload::Controller::new(reload::Parts {
        path: path.to_path_buf(),
        config: config.clone(),
        live: live.clone(),
        guard,
        dlp_degraded,
        api_tls: api_certs,
        history: sink,
        notifier: Some(notify.notifier().clone()),
        blocks: Some(auto_block),
        breaker: Some(breaker.clone()),
    }));
    let admin_task = match admin {
        Some((addr, admin_state, tls)) => {
            // The inspection result cache belongs to a snapshot (a reload
            // starts a new one): read the current one.
            let cache_of = live.clone();
            let admin_state = admin_state
                .with_reloader(Arc::new(reload::AdminReloader(reloads.clone())))
                // Token management and configuration editing read the
                // file the reloads read; changes only with
                // `admin.manage.enabled` (and a second factor).
                .with_config_file(Arc::new(admin_config::AdminConfigFile {
                    path: path.to_path_buf(),
                }))
                .with_manage(config.admin.manage.enabled)
                .with_status_source(
                    "inspect_cache",
                    Arc::new(move || inspect_cache_status(&cache_of.state())),
                )
                .with_status_source("inspect_slots", {
                    let live = live.clone();
                    Arc::new(move || inspect_slots_status(&live.state()))
                })
                .with_status_source("classifier_slots", {
                    let live = live.clone();
                    Arc::new(move || classifier_slots_status(&live.state()))
                })
                .with_status_source("autonomy", halt::status_source(&breaker, &live))
                .with_status_source("access_records", {
                    let live = live.clone();
                    Arc::new(move || {
                        serde_json::json!({
                            "suppressed_refused_total":
                                live.state().access_records_suppressed(),
                        })
                    })
                });
            let access = admin_state.access();
            let (acceptor, swap) = tls.unzip();
            // The web console (`admin.console`): a static page served by
            // this listener. Off unless configured; never in clear text
            // beyond loopback (the pre-flight reported that, and the API
            // runs without the page).
            let admin_state = if config.admin.console.enabled
                && shield_admin::console::serve_check(addr, acceptor.is_some()).is_ok()
            {
                tracing::info!("admin web console enabled at /console/ on the admin listener");
                admin_state.with_console(
                    shield_admin::console::ConsoleSettings::from_config(
                        &config.admin.console,
                        config.messages.language,
                        config
                            .cluster
                            .node
                            .clone()
                            .or_else(|| config.notify.node.clone()),
                    )
                    .with_version(env!("CARGO_PKG_VERSION")),
                )
            } else {
                admin_state
            };
            match start_admin(&config, addr, admin_state, acceptor, drain, stop_rx.clone()).await {
                Ok(t) => {
                    if let Some(swap) = swap {
                        reloads.set_admin_tls(swap);
                    }
                    // Token rotation without a restart (`admin.tokens`).
                    reloads.set_admin_access(access);
                    if let Some(sso) = admin_sso {
                        reloads.set_admin_sso(sso);
                    }
                    Some(t)
                }
                Err(why) => {
                    disable(&mut degraded, ADMIN, why);
                    None
                }
            }
        }
        None => None,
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
    components
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .extend(degraded.iter().map(|(c, why)| (c.to_string(), why.clone())));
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

    // Every listener is bound and the configuration is active: systemd
    // (`Type=notify`) lets `systemctl start` return now.
    service::ready(&ready_status(
        &config,
        tls.is_some(),
        admin_task.is_some(),
        egress_task.is_some(),
        &degraded,
    ));
    let started = Arc::new(OnceLock::new());
    let signal_task = tokio::spawn(signal_loop(
        signals,
        stop_tx.clone(),
        state.clone(),
        reloads,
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
    drop(state);
    let result = shield_proxy::serve_live(listener, live, tls, api_stop).await;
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
    // Kill switch: the copy of the latest halt record (automatic halts and
    // expiries do not wait for it) before the history store stops.
    halt_flush.flush(left().min(HALT_STOP).max(MIN_STOP)).await;
    // Peers: send the block changes still queued; what cannot be sent in
    // time is repaired by the peers' next comparison (blocks, releases).
    if let Some(cluster) = cluster {
        cluster
            .shutdown(left().min(CLUSTER_STOP).max(MIN_STOP))
            .await;
    }
    // Syslog: send what is queued (events of the drained requests); what
    // cannot be sent in time is lost (the history store keeps the events).
    if let Some(siem) = siem {
        siem.shutdown(left().min(SIEM_STOP).max(MIN_STOP)).await;
    }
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

/// The status line of the running service (`systemctl status shield`):
/// listening addresses, mode, degraded components.
fn ready_status(cfg: &Config, tls: bool, admin: bool, egress: bool, degraded: &Degraded) -> String {
    let mut s = format!(
        "listening on {} ({})",
        cfg.listen.api,
        if tls { "TLS" } else { "plain HTTP" }
    );
    if let Some(a) = cfg.listen.admin.filter(|_| admin) {
        s.push_str(&format!(", admin {a}"));
    }
    if let Some(e) = cfg.listen.egress.filter(|_| egress) {
        s.push_str(&format!(", egress {e}"));
    }
    s.push_str(match cfg.mode {
        shield_config::Mode::Enforce => "; mode enforce",
        shield_config::Mode::Shadow => "; mode shadow (record only)",
    });
    if degraded.is_empty() {
        s.push_str("; all components running");
    } else {
        let mut names: Vec<&str> = degraded.iter().map(|(c, _)| *c).collect();
        names.dedup();
        s.push_str(&format!(
            "; degraded: {} (see the log or /admin/status)",
            names.join(", ")
        ));
    }
    s
}

/// What the admin listener shows when it is not running.
const ADMIN_NOT_STARTED: &str = "the admin API is NOT started (the proxy runs normally)";

/// The admin listener's TLS acceptor and its certificate handle (`None`:
/// plaintext). `Err` explains why the admin API is not started.
#[allow(clippy::type_complexity)]
fn admin_tls(
    cfg: &Config,
) -> Result<Option<(tokio_rustls::TlsAcceptor, shield_proxy::tls::CertSwap)>, String> {
    shield_proxy::tls::reloadable_acceptor(cfg.admin.tls.as_ref().filter(|t| t.enabled))
        .map_err(|e| format!("admin.tls: {e}; {ADMIN_NOT_STARTED}"))
}

/// Binds and starts the admin listener (supervised: re-bound and restarted
/// if it panics). `Err` explains why it is not running.
async fn start_admin(
    cfg: &Arc<Config>,
    addr: SocketAddr,
    admin_state: shield_admin::AdminState,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
    drain: Duration,
    stop: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, String> {
    let not_started = ADMIN_NOT_STARTED;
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

    /// `classifier_slots` of the status: the classifier's own gate with the
    /// counters of `inspect_slots`; `null` while the classifier is off.
    #[test]
    fn classifier_slots_are_in_the_status() {
        let base =
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n";
        let state = |extra: &str| {
            let cfg = Config::from_yaml_str_with(&format!("{base}{extra}"), |_| None).unwrap();
            shield_proxy::AppState::new(Arc::new(cfg), Registry::new()).unwrap()
        };
        let off = state("");
        assert!(classifier_slots_status(&off).is_null());
        assert!(inspect_slots_status(&off)["slots"].as_u64().unwrap() >= 1);

        let on = state(
            "inbound:\n  inspect_concurrency: 4\n  detectors:\n    classifier: { enabled: true, concurrency: 2 }\n",
        );
        let s = classifier_slots_status(&on);
        assert_eq!(s["slots"], 2);
        for key in ["in_use", "waiting", "busy", "waits"] {
            assert_eq!(s[key], 0, "{key}: {s}");
        }
        assert_eq!(s["wait_seconds"], 0.0);
        // Not the inspection slots.
        assert_eq!(inspect_slots_status(&on)["slots"], 4);
    }

    /// Blocking work still running when the shutdown sequence is done
    /// does not hold the process beyond the bound.
    #[test]
    fn runtime_shutdown_does_not_wait_for_blocking_work() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let t = Instant::now();
        let out = block_on_bounded(
            rt,
            async {
                tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_secs(5)));
                7
            },
            Duration::from_millis(200),
        );
        assert_eq!(out, 7);
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }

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
