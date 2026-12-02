//! One-command setup: `shield start`, `shield set`, `shield unset`,
//! `shield status`, `shield test alert`.
//!
//! Shield only relays host -> Shield -> LLM; networking, port forwarding
//! and client authentication are left to the infrastructure. These
//! commands edit the YAML config in place (validated before the file is
//! replaced) so the common settings never require opening the file.

use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use serde_yaml::{Mapping, Value};
use shield_config::{Config, DlpAction, InboundAction, Mode, NotifyFormat};
use shield_core::Severity;
use shield_dlp::pii::Kind;

use crate::init::{self, ConfigSpec};

/// Env var naming the config file.
pub const CONFIG_ENV: &str = "SHIELD_CONFIG";
const SYSTEM_CONFIG: &str = "/etc/shield/shield.yaml";

const RESTART_HINT: &str =
    "Restart a running shield to apply: `systemctl restart shield` (or re-run `shield start`).";

/// Config path: `--config` > $SHIELD_CONFIG > /etc/shield/shield.yaml if it
/// exists or running as root > ./shield.yaml.
pub fn resolve_config_path(flag: Option<&Path>) -> PathBuf {
    if let Some(p) = flag {
        return p.to_path_buf();
    }
    if let Some(p) = std::env::var_os(CONFIG_ENV).filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    if Path::new(SYSTEM_CONFIG).exists() || init::is_root() {
        return PathBuf::from(SYSTEM_CONFIG);
    }
    PathBuf::from("shield.yaml")
}

// ------------------------------------------------------------------ CLI types

#[derive(Debug, clap::Args)]
pub struct StartArgs {
    /// Upstream LLM server base URL (required on first run unless one is
    /// detected on localhost; updates the config when given later).
    #[arg(long)]
    pub upstream: Option<String>,
    /// Config file (default: $SHIELD_CONFIG, /etc/shield/shield.yaml, ./shield.yaml).
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    /// Create/update the config and exit without serving (tests, provisioning).
    #[arg(long, hide = true)]
    pub no_run: bool,
    /// Override the probed endpoints as `kind:port,...` (for tests).
    #[arg(long, hide = true, value_delimiter = ',')]
    pub detect_ports: Vec<String>,
}

/// Common `--config` for set/unset/status/test.
#[derive(Debug, clap::Args)]
pub struct ConfigArg {
    /// Config file (default: $SHIELD_CONFIG, /etc/shield/shield.yaml, ./shield.yaml).
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Edits the config file in place (validated first; comments other than the \
                  leading header are not preserved). Restart a running shield to apply."
)]
pub struct SetArgs {
    #[command(subcommand)]
    pub what: SetCmd,
    #[command(flatten)]
    pub cfg: ConfigArg,
}

#[derive(Debug, clap::Subcommand)]
pub enum SetCmd {
    /// Upstream LLM server base URL.
    Upstream { url: String },
    /// Add (or update) a webhook alert target.
    Alert {
        url: String,
        /// HMAC-SHA256 secret (adds the X-Shield-Signature header).
        #[arg(long)]
        secret: Option<String>,
        /// Only send events at or above this severity (info|low|medium|high|critical).
        #[arg(long)]
        min_severity: Option<Severity>,
    },
    /// Inbound attack detection: block (default) | alert (detect + notify only) | off.
    Input { value: InputSetting },
    /// Response DLP: block | mask (redact PII/secrets) | alert (notify only) | off.
    Output { value: OutputSetting },
    /// enforce | shadow (record only, never block anything).
    Mode { value: ModeSetting },
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Edits the config file in place (validated first; comments other than the \
                  leading header are not preserved). Restart a running shield to apply."
)]
pub struct UnsetArgs {
    #[command(subcommand)]
    pub what: UnsetCmd,
    #[command(flatten)]
    pub cfg: ConfigArg,
}

#[derive(Debug, clap::Subcommand)]
pub enum UnsetCmd {
    /// Remove a webhook alert target (`all` removes every target).
    Alert { url: String },
}

#[derive(Debug, clap::Args)]
pub struct TestArgs {
    #[command(subcommand)]
    pub what: TestCmd,
    #[command(flatten)]
    pub cfg: ConfigArg,
}

#[derive(Debug, clap::Subcommand)]
pub enum TestCmd {
    /// Send a test event to every alert target and report each result.
    Alert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum InputSetting {
    Block,
    Alert,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputSetting {
    Block,
    Mask,
    Alert,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ModeSetting {
    Enforce,
    Shadow,
}

// ------------------------------------------------------------- YAML editing

/// A config file loaded as a YAML tree for editing.
pub struct ConfigDoc {
    path: PathBuf,
    /// Leading comment block, kept on rewrite.
    header: String,
    root: Mapping,
}

/// Escapes `$` so a literal value survives `${VAR}` interpolation.
fn lit(s: &str) -> Value {
    Value::String(s.replace('$', "$$"))
}

fn key(k: &str) -> Value {
    Value::String(k.into())
}

impl ConfigDoc {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let text = fs::read_to_string(path).with_context(|| {
            format!(
                "cannot read {} (create one with `shield start`)",
                path.display()
            )
        })?;
        let header: String = text
            .lines()
            .take_while(|l| l.trim_start().starts_with('#'))
            .map(|l| format!("{l}\n"))
            .collect();
        let root = match serde_yaml::from_str::<Value>(&text)
            .with_context(|| format!("{}: invalid YAML", path.display()))?
        {
            Value::Mapping(m) => m,
            Value::Null => Mapping::new(),
            _ => bail!("{}: top level must be a mapping", path.display()),
        };
        Ok(Self {
            path: path.to_path_buf(),
            header,
            root,
        })
    }

    /// Mapping at `path`, created (or replaced if not a mapping) as needed.
    fn map_mut(&mut self, path: &[&str]) -> &mut Mapping {
        let mut cur = &mut self.root;
        for k in path {
            let entry = cur
                .entry(key(k))
                .or_insert_with(|| Value::Mapping(Mapping::new()));
            if !entry.is_mapping() {
                *entry = Value::Mapping(Mapping::new());
            }
            cur = entry.as_mapping_mut().expect("mapping");
        }
        cur
    }

    fn set(&mut self, path: &[&str], field: &str, v: Value) {
        self.map_mut(path).insert(key(field), v);
    }

    fn targets_mut(&mut self) -> &mut Vec<Value> {
        let notify = self.map_mut(&["notify"]);
        let t = notify
            .entry(key("targets"))
            .or_insert_with(|| Value::Sequence(Vec::new()));
        if !t.is_sequence() {
            *t = Value::Sequence(Vec::new());
        }
        t.as_sequence_mut().expect("sequence")
    }

    pub fn render(&self) -> anyhow::Result<String> {
        let body = serde_yaml::to_string(&Value::Mapping(self.root.clone()))?;
        Ok(format!("{}{body}", self.header))
    }

    /// Validates the edited config (same rules as `Config::load`), then
    /// atomically replaces the file (temp + rename, mode 0600, owner kept).
    pub fn save(&self) -> anyhow::Result<Config> {
        let text = self.render()?;
        let cfg = Config::from_yaml_str(&text).map_err(|e| {
            anyhow::anyhow!(
                "the change would make {} invalid; file left unchanged:\n{e}",
                self.path.display()
            )
        })?;
        write_atomic(&self.path, &text)?;
        Ok(cfg)
    }
}

fn write_atomic(path: &Path, text: &str) -> anyhow::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "shield.yaml".into());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    init::write_private(&tmp, text)?;
    #[cfg(unix)]
    if let Ok(meta) = fs::metadata(path) {
        // Keep the owner (e.g. shield:shield when edited as root).
        use std::os::unix::fs::MetadataExt;
        let _ = std::os::unix::fs::chown(&tmp, Some(meta.uid()), Some(meta.gid()));
    }
    fs::rename(&tmp, path).with_context(|| {
        let _ = fs::remove_file(&tmp);
        format!("replacing {}", path.display())
    })
}

// ------------------------------------------------------------ value mapping

fn dlp_action_name(a: DlpAction) -> &'static str {
    match a {
        DlpAction::Redact => "redact",
        DlpAction::Block => "block",
        DlpAction::Alert => "alert",
    }
}

/// Output setting shown by `status`, derived from `response_dlp`.
pub fn output_setting(cfg: &Config) -> &'static str {
    let dlp = &cfg.response_dlp;
    if !dlp.enabled {
        return "off";
    }
    let mut actions = Kind::ALL.iter().map(|k| {
        dlp.pii
            .iter()
            .find(|(name, _)| Kind::from_key(name) == Some(*k))
            .map(|(_, a)| *a)
    });
    let Some(Some(first)) = actions.next() else {
        return "custom";
    };
    if !actions.all(|a| a == Some(first)) || dlp.secrets != Some(first) {
        return "custom";
    }
    match first {
        DlpAction::Block => "block",
        DlpAction::Redact => "mask",
        DlpAction::Alert => "alert",
    }
}

pub fn input_setting(cfg: &Config) -> &'static str {
    match cfg.inbound.action {
        InboundAction::Block => "block",
        InboundAction::Alert => "alert",
        InboundAction::Off => "off",
    }
}

fn apply_output(doc: &mut ConfigDoc, v: OutputSetting) {
    let action = match v {
        OutputSetting::Off => {
            doc.set(&["response_dlp"], "enabled", Value::Bool(false));
            return;
        }
        OutputSetting::Block => DlpAction::Block,
        OutputSetting::Mask => DlpAction::Redact,
        OutputSetting::Alert => DlpAction::Alert,
    };
    let name = dlp_action_name(action);
    doc.set(&["response_dlp"], "enabled", Value::Bool(true));
    let mut pii = Mapping::new();
    for k in Kind::ALL {
        pii.insert(key(k.key()), key(name));
    }
    doc.set(&["response_dlp"], "pii", Value::Mapping(pii));
    doc.set(&["response_dlp"], "secrets", key(name));
}

/// Static webhook URL check with the notifier's own policy (from the
/// environment, as at startup), plus the hint to fix it.
fn vet_alert_url(url: &str) -> anyhow::Result<()> {
    let policy = shield_notify::UrlPolicy::from_env().map_err(anyhow::Error::msg)?;
    let lookup = shield_notify::SystemLookup;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let res = rt.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(3),
            shield_notify::vet_target_url(url, &policy, &lookup),
        )
        .await
        .unwrap_or(Ok(()))
    });
    match res {
        Ok(()) => Ok(()),
        Err(shield_notify::VetError::Unresolved(e)) => {
            eprintln!("warning: {e} (saved anyway; checked again at send time)");
            Ok(())
        }
        Err(shield_notify::VetError::Rejected(e)) => {
            let hint = if e.contains("https required") {
                "Use an https:// URL. For an internal plain-http receiver, run shield (and this \
                 command) with SHIELD_NOTIFY_ALLOW_HTTP=1, plus SHIELD_NOTIFY_ALLOWED_NETS=<cidr> \
                 if it has a private address, e.g.\n  SHIELD_NOTIFY_ALLOW_HTTP=1 \
                 SHIELD_NOTIFY_ALLOWED_NETS=10.0.0.0/8 shield set alert URL"
            } else if e.contains("not allowed") && !e.contains("credentials") {
                "Internal/loopback receivers must be allow-listed: run shield (and this command) \
                 with SHIELD_NOTIFY_ALLOWED_NETS=<cidr>, e.g. SHIELD_NOTIFY_ALLOWED_NETS=10.0.0.0/8"
            } else {
                "Fix the URL and try again."
            };
            bail!("notify target {url:?}: {e}\nShield would refuse to start with this target; nothing was changed.\n{hint}")
        }
    }
}

// --------------------------------------------------------------- commands

pub fn set(args: SetArgs) -> anyhow::Result<()> {
    let path = resolve_config_path(args.cfg.config.as_deref());
    if !path.exists() {
        // First command on a fresh machine: create the config the same way
        // `shield start` would (auto-detecting the LLM unless this sets it).
        let upstream = match &args.what {
            SetCmd::Upstream { url } => Some(url.trim_end_matches('/').to_string()),
            _ => None,
        };
        create_config(&path, upstream, &[])?;
    }
    let mut doc = ConfigDoc::open(&path)?;
    let msg = match args.what {
        SetCmd::Upstream { url } => {
            let url = url.trim_end_matches('/').to_string();
            doc.set(&["upstream"], "url", lit(&url));
            format!("upstream set to {url}")
        }
        SetCmd::Input { value } => {
            let (v, what) = match value {
                InputSetting::Block => ("block", "attacks are blocked"),
                InputSetting::Alert => ("alert", "attacks are detected and alerted, not blocked"),
                InputSetting::Off => ("off", "inbound attack detection disabled"),
            };
            doc.set(&["inbound"], "action", key(v));
            format!("input set to {v} ({what})")
        }
        SetCmd::Output { value } => {
            apply_output(&mut doc, value);
            let what = match value {
                OutputSetting::Block => "responses leaking PII/secrets are blocked",
                OutputSetting::Mask => "PII/secrets in responses are masked",
                OutputSetting::Alert => "PII/secrets in responses are alerted only",
                OutputSetting::Off => "response DLP disabled",
            };
            format!(
                "output set to {} ({what})",
                format!("{value:?}").to_lowercase()
            )
        }
        SetCmd::Mode { value } => {
            let v = match value {
                ModeSetting::Enforce => "enforce",
                ModeSetting::Shadow => "shadow",
            };
            doc.set(&[], "mode", key(v));
            format!("mode set to {v}")
        }
        SetCmd::Alert {
            url,
            secret,
            min_severity,
        } => {
            vet_alert_url(&url)?;
            let mut entry = Mapping::new();
            entry.insert(key("url"), lit(&url));
            if let Some(s) = &secret {
                entry.insert(key("secret"), lit(s));
            }
            if let Some(m) = min_severity {
                entry.insert(key("min_severity"), key(m.as_str()));
            }
            if NotifyFormat::for_url(&url) == NotifyFormat::Slack {
                entry.insert(key("format"), key("slack"));
            }
            let targets = doc.targets_mut();
            let same =
                |t: &Value| t.get("url").and_then(Value::as_str) == Some(&url.replace('$', "$$"));
            let verb = match targets.iter_mut().find(|t| same(t)) {
                Some(existing) => {
                    if let Some(m) = existing.as_mapping_mut() {
                        for (k, v) in entry {
                            m.insert(k, v);
                        }
                    }
                    "updated"
                }
                None => {
                    targets.push(Value::Mapping(entry));
                    "added"
                }
            };
            let fmt = if NotifyFormat::for_url(&url) == NotifyFormat::Slack {
                " (Slack format)"
            } else {
                ""
            };
            format!("alert target {verb}: {url}{fmt}")
        }
    };
    doc.save()?;
    println!("{msg} in {}. {RESTART_HINT}", path.display());
    Ok(())
}

pub fn unset(args: UnsetArgs) -> anyhow::Result<()> {
    let path = resolve_config_path(args.cfg.config.as_deref());
    let mut doc = ConfigDoc::open(&path)?;
    let msg = match args.what {
        UnsetCmd::Alert { url } => {
            let targets = doc.targets_mut();
            let before = targets.len();
            if url == "all" {
                targets.clear();
            } else {
                let want = url.replace('$', "$$");
                targets.retain(|t| t.get("url").and_then(Value::as_str) != Some(&want));
            }
            let removed = before - targets.len();
            if removed == 0 {
                bail!(
                    "no alert target {url:?} in {}; nothing changed",
                    path.display()
                );
            }
            format!("removed {removed} alert target(s)")
        }
    };
    doc.save()?;
    println!("{msg} in {}. {RESTART_HINT}", path.display());
    Ok(())
}

fn load(path: &Path) -> anyhow::Result<Config> {
    if !path.exists() {
        bail!(
            "no config at {} (create one with `shield start`, or pass --config / set {CONFIG_ENV})",
            path.display()
        );
    }
    Config::load(path).with_context(|| format!("loading {}", path.display()))
}

fn connect_addr(a: SocketAddr) -> SocketAddr {
    let mut a = a;
    if a.ip().is_unspecified() {
        a.set_ip(if a.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    a
}

fn upstream_reachable(url: &str) -> String {
    let probe = async {
        let client = init::http_client(Duration::from_secs(2), true)?;
        let r = client.get(url).send().await?;
        anyhow::Ok(r.status().as_u16())
    };
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|rt| rt.block_on(probe))
    {
        Ok(code) => format!("reachable (HTTP {code})"),
        Err(e) => format!("NOT reachable ({})", root_cause(&e)),
    }
}

fn root_cause(e: &anyhow::Error) -> String {
    let mut msg = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        msg = s.to_string();
        src = s.source();
    }
    msg
}

pub fn status(args: ConfigArg) -> anyhow::Result<()> {
    let path = resolve_config_path(args.config.as_deref());
    let cfg = load(&path)?;
    let running =
        TcpStream::connect_timeout(&connect_addr(cfg.listen.api), Duration::from_millis(300))
            .is_ok();
    let scheme = if cfg.tls.as_ref().is_some_and(|t| t.enabled) {
        "https"
    } else {
        "http"
    };
    let row = |k: &str, v: String| println!("{k:<9} {v}");
    row(
        "config",
        std::path::absolute(&path)
            .unwrap_or(path.clone())
            .display()
            .to_string(),
    );
    row(
        "listen",
        format!(
            "{scheme}://{} ({}){}",
            cfg.listen.api,
            if running { "running" } else { "not running" },
            cfg.listen
                .admin
                .map(|a| format!(", admin {a}"))
                .unwrap_or_default()
        ),
    );
    row(
        "upstream",
        format!(
            "{} - {}",
            cfg.upstream.url,
            upstream_reachable(&cfg.upstream.url)
        ),
    );
    row("input", input_setting(&cfg).to_string());
    row("output", output_setting(&cfg).to_string());
    if cfg.notify.targets.is_empty() {
        row("alerts", "none (add: shield set alert <URL>)".into());
    } else {
        for (i, t) in cfg.notify.targets.iter().enumerate() {
            let mut extra = Vec::new();
            if let Some(m) = t.min_severity {
                extra.push(format!(">= {}", m.as_str()));
            }
            if t.effective_format() == NotifyFormat::Slack {
                extra.push("slack".into());
            }
            if t.secret.is_some() {
                extra.push("signed".into());
            }
            let extra = if extra.is_empty() {
                String::new()
            } else {
                format!(" ({})", extra.join(", "))
            };
            row(
                if i == 0 { "alerts" } else { "" },
                format!("{}{extra}", t.url),
            );
        }
    }
    row(
        "mode",
        match cfg.mode {
            Mode::Enforce => "enforce".into(),
            Mode::Shadow => "shadow (record only, nothing is blocked)".into(),
        },
    );
    row(
        "auth",
        if cfg.auth.required {
            format!("API key required ({} key(s))", cfg.auth.keys.len())
        } else {
            "off (left to the network)".into()
        },
    );
    Ok(())
}

pub fn test(args: TestArgs) -> anyhow::Result<i32> {
    let TestCmd::Alert = args.what;
    let path = resolve_config_path(args.cfg.config.as_deref());
    let cfg = load(&path)?;
    if cfg.notify.targets.is_empty() {
        eprintln!(
            "no alert targets in {}; add one with `shield set alert <URL>`",
            path.display()
        );
        return Ok(1);
    }
    let opts = shield_notify::NotifyOptions {
        url_policy: shield_notify::UrlPolicy::from_env().map_err(anyhow::Error::msg)?,
        ..Default::default()
    };
    let node = cfg.notify.node.clone().unwrap_or_else(|| "shield".into());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut failed = 0;
    for t in &cfg.notify.targets {
        let r = rt.block_on(shield_notify::send_test_event(t, &node, &opts));
        if r.ok {
            println!(
                "OK    {} (HTTP {})",
                t.url,
                r.http_status.unwrap_or_default()
            );
        } else {
            failed += 1;
            let why = r
                .error
                .unwrap_or_else(|| format!("HTTP {}", r.http_status.unwrap_or_default()));
            println!("FAIL  {}: {why}", t.url);
        }
    }
    Ok(i32::from(failed > 0))
}

/// `shield start`: creates the config on first run, applies `--upstream`,
/// and returns the config to serve (None with `--no-run`).
pub fn start(args: StartArgs) -> anyhow::Result<Option<(PathBuf, Config)>> {
    let path = resolve_config_path(args.config.as_deref());
    let upstream = args
        .upstream
        .as_deref()
        .map(|u| u.trim_end_matches('/').to_string());
    if path.exists() {
        if let Some(u) = &upstream {
            let mut doc = ConfigDoc::open(&path)?;
            let current = Config::load(&path).ok().map(|c| c.upstream.url);
            if current.as_deref() != Some(u.as_str()) {
                doc.set(&["upstream"], "url", lit(u));
                doc.save()?;
                println!("upstream set to {u} in {}", path.display());
            }
        }
    } else {
        create_config(&path, upstream, &args.detect_ports)?;
    }
    let cfg = load(&path)?;
    if args.no_run {
        return Ok(None);
    }
    Ok(Some((path, cfg)))
}

fn create_config(
    path: &Path,
    upstream: Option<String>,
    detect_ports: &[String],
) -> anyhow::Result<()> {
    let root = init::is_root();
    let upstream = match upstream {
        Some(u) => u,
        None => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            match rt.block_on(init::detect(detect_ports))? {
                Some(d) => {
                    println!("Detected {} at {}", d.kind, d.url);
                    d.url
                }
                None => bail!(
                    "no config at {} and no LLM server found on this machine (checked the default \
                     ports of Ollama, vLLM, llama.cpp, TGI, LM Studio, SGLang and every local \
                     listening port for an OpenAI-compatible /v1/models).\n\
                     Is the LLM server running? If it runs on another host, give its address: \
                     shield start --upstream http://<host>:<port>",
                    path.display()
                ),
            }
        }
    };
    let config_path = std::path::absolute(path)?;
    let data_dir = std::path::absolute(init::default_data_dir(root))?;
    let canary_path = data_dir.join("canary.txt");
    let listen: SocketAddr = "0.0.0.0:8443".parse()?;
    let admin: SocketAddr = "127.0.0.1:9000".parse()?;
    let admin_token = init::random_token("shield-admin-");
    let admin_hash = shield_proxy::hash_key(&admin_token);
    let yaml = init::render_config(&ConfigSpec {
        generator: "shield start",
        listen,
        admin,
        tls: None,
        upstream: &upstream,
        shadow: false,
        client_key_hash: None,
        admin_hash: &admin_hash,
        canary_path: &canary_path,
        data_dir: &data_dir,
        webhook: None,
    });
    Config::from_yaml_str(&yaml).map_err(|e| {
        anyhow::anyhow!("generated configuration is invalid (check --upstream): {e}")
    })?;
    init::ensure_dir(&data_dir, 0o700)?;
    init::write_private(&canary_path, &init::new_canary_file())?;
    init::write_private(&config_path, &yaml)?;
    Config::load(&config_path).context("written configuration failed to load")?;

    let host = init::primary_ip().map_or_else(|| "<this-host>".to_string(), |ip| ip.to_string());
    println!(
        "Created {} (data: {})",
        config_path.display(),
        data_dir.display()
    );
    println!(
        "Clients: set base_url to http://{host}:{}/v1 (upstream: {upstream})",
        listen.port()
    );
    println!("Admin token for http://{admin} (shown once; only its hash is stored): {admin_token}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> ConfigDoc {
        let header: String = text
            .lines()
            .take_while(|l| l.starts_with('#'))
            .map(|l| format!("{l}\n"))
            .collect();
        ConfigDoc {
            path: PathBuf::from("x.yaml"),
            header,
            root: serde_yaml::from_str::<Value>(text)
                .unwrap()
                .as_mapping()
                .unwrap()
                .clone(),
        }
    }

    const BASE: &str = "# head\nupstream: { url: \"http://127.0.0.1:1\" }\nauth: { required: false }\nresponse_dlp:\n  holdback_chars: 32\n";

    #[test]
    fn output_mapping_round_trips() {
        for (v, want) in [
            (OutputSetting::Block, "block"),
            (OutputSetting::Mask, "mask"),
            (OutputSetting::Alert, "alert"),
            (OutputSetting::Off, "off"),
        ] {
            let mut d = doc(BASE);
            apply_output(&mut d, v);
            let text = d.render().unwrap();
            assert!(text.starts_with("# head\n"));
            let cfg = Config::from_yaml_str_with(&text, |_| None).unwrap();
            assert_eq!(output_setting(&cfg), want, "{text}");
            assert_eq!(cfg.response_dlp.holdback_chars, 32, "other keys kept");
        }
        // defaults (rrn redact, card block) are mixed
        let cfg = Config::from_yaml_str_with(BASE, |_| None).unwrap();
        assert_eq!(output_setting(&cfg), "custom");
    }

    #[test]
    fn dollar_is_escaped() {
        let mut d = doc(BASE);
        d.set(&["upstream"], "url", lit("http://h/$x"));
        let cfg = Config::from_yaml_str_with(&d.render().unwrap(), |_| None).unwrap();
        assert_eq!(cfg.upstream.url, "http://h/$x");
    }
}
