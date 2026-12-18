//! One-command setup: `shield start`, `shield set`, `shield unset`,
//! `shield status`, `shield test alert`.
//!
//! Shield only relays host -> Shield -> LLM; networking, port forwarding
//! and client authentication are left to the infrastructure. These
//! commands edit the YAML config in place (validated before the file is
//! replaced) so the common settings never require opening the file.

use std::io::IsTerminal as _;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use ipnet::IpNet;
use serde_yaml::{Mapping, Value};
use shield_config::{Config, DlpAction, InboundAction, Mode, NotifyFormat, PiiMaskMode};
use shield_core::Severity;
use shield_dlp::pii::Kind;

use crate::init::{self, ConfigSpec};

/// Env var naming the config file.
pub const CONFIG_ENV: &str = "SHIELD_CONFIG";
const SYSTEM_CONFIG: &str = "/etc/shield/shield.yaml";

const RESTART_HINT: &str = "Apply to a running shield with `shield reload` (or \
     `systemctl reload shield`); it lists any changed key that still needs a restart.";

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
    /// Client-facing address (default 0.0.0.0:8443, LAN clients only;
    /// 127.0.0.1:8443 = this machine only). Updates the config when given later.
    #[arg(long)]
    pub listen: Option<SocketAddr>,
    /// Require a client API key: one is generated and saved to
    /// secrets/client-api-key (mode 0600) next to the config; only its hash
    /// is stored in the config.
    #[arg(long)]
    pub require_key: bool,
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
                  leading header are not preserved). Apply with `shield reload`."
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
        /// HMAC-SHA256 secret (adds the X-Shield-Signature header). A
        /// secret on the command line ends up in shell history and process
        /// lists: prefer `secret: ${ENV_VAR}` in the config.
        #[arg(long)]
        secret: Option<String>,
        /// Only send events at or above this severity (info|low|medium|high|critical).
        #[arg(long)]
        min_severity: Option<Severity>,
    },
    /// Inbound attack detection: block (default) | alert (detect + notify only) | off.
    Input { value: InputSetting },
    /// Response DLP: block | mask (redact PII/secrets) | mask-full (redact all
    /// digits) | alert (notify only) | off.
    Output { value: OutputSetting },
    /// enforce | shadow (record only, never block anything).
    Mode { value: ModeSetting },
    /// Allow clients from a network (CIDR or IP) in addition to the listed ones.
    Allow { cidr: String },
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Edits the config file in place (validated first; comments other than the \
                  leading header are not preserved). Apply with `shield reload`."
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
    /// Remove an allowed client network (`all` removes the list: every address may connect).
    Allow { cidr: String },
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
    /// Mask, keeping no part of PII values (`response_dlp.pii_mask: full`).
    MaskFull,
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

/// Parses `10.0.0.0/8` or a bare IP (`203.0.113.7` -> `/32`).
fn parse_net(s: &str) -> anyhow::Result<IpNet> {
    s.parse::<IpNet>()
        .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
        .map(|n| n.trunc())
        .map_err(|_| {
            anyhow::anyhow!("{s:?} is not an IP address or CIDR (e.g. 10.0.0.0/8, 203.0.113.7)")
        })
}

impl ConfigDoc {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let text = crate::fsafe::read_to_string_limited(path, crate::fsafe::MAX_CONFIG_BYTES)
            .with_context(|| {
                format!(
                    "cannot read {} (create one with `shield start`)",
                    path.display()
                )
            })?;
        Self::from_text(path, &text)
    }

    /// The file `path` from its text `text` (already read), as [`Self::open`].
    pub(crate) fn from_text(path: &Path, text: &str) -> anyhow::Result<Self> {
        // A leading byte-order mark is not part of the document (the
        // configuration loader skips it too) and is not written back.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let header: String = text
            .lines()
            .take_while(|l| l.trim_start().starts_with('#'))
            .map(|l| format!("{l}\n"))
            .collect();
        let root = match serde_yaml::from_str::<Value>(text)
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

    /// Number of entries of `auth.keys` (0 when there is no such list).
    fn configured_keys(&self) -> usize {
        self.root
            .get(key("auth"))
            .and_then(|a| a.get("keys"))
            .and_then(Value::as_sequence)
            .map_or(0, Vec::len)
    }

    /// `inbound.ip_allow`, created as an empty list if missing.
    fn ip_allow_mut(&mut self) -> &mut Vec<Value> {
        let inbound = self.map_mut(&["inbound"]);
        let v = inbound
            .entry(key("ip_allow"))
            .or_insert_with(|| Value::Sequence(Vec::new()));
        if !v.is_sequence() {
            *v = Value::Sequence(Vec::new());
        }
        v.as_sequence_mut().expect("sequence")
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

    /// The top-level mapping, for edits made elsewhere (the admin API's
    /// token management, `crate::admin_config`).
    pub(crate) fn root_mut(&mut self) -> &mut Mapping {
        &mut self.root
    }

    pub fn render(&self) -> anyhow::Result<String> {
        let body = serde_yaml::to_string(&Value::Mapping(self.root.clone()))?;
        Ok(format!("{}{body}", self.header))
    }

    /// Validates the edited config (same rules as `Config::load`), then
    /// atomically replaces the file (temp + rename, mode 0600, owner kept).
    pub fn save(&self) -> anyhow::Result<Config> {
        let (cfg, staged) = self.stage()?;
        staged.commit()?;
        Ok(cfg)
    }

    /// [`Self::save`] up to the rename: validated and written under a
    /// temporary name, for changes that write more than this file.
    fn stage(&self) -> anyhow::Result<(Config, crate::fsafe::Staged)> {
        let text = self.render()?;
        let cfg = crate::fsafe::parse_config(&text).map_err(|e| {
            anyhow::anyhow!(
                "the change would make {} invalid; file left unchanged:\n{e}",
                self.path.display()
            )
        })?;
        Ok((
            cfg,
            crate::fsafe::stage_private(&self.path, text.as_bytes())?,
        ))
    }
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
    let mut actions = Kind::FIXED_FORMAT.iter().map(|k| {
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
        DlpAction::Redact if dlp.pii_mask == PiiMaskMode::Full => "mask-full",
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
        OutputSetting::Mask | OutputSetting::MaskFull => DlpAction::Redact,
        OutputSetting::Alert => DlpAction::Alert,
    };
    match v {
        OutputSetting::MaskFull => doc.set(&["response_dlp"], "pii_mask", key("full")),
        OutputSetting::Mask => doc.set(&["response_dlp"], "pii_mask", key("partial")),
        _ => {}
    }
    let name = dlp_action_name(action);
    doc.set(&["response_dlp"], "enabled", Value::Bool(true));
    let mut pii = Mapping::new();
    // The fixed-format kinds. `address` and `name` are less precise and
    // stay a deliberate choice in the configuration file.
    for k in Kind::FIXED_FORMAT {
        pii.insert(key(k.key()), key(name));
    }
    doc.set(&["response_dlp"], "pii", Value::Mapping(pii));
    doc.set(&["response_dlp"], "secrets", key(name));
}

/// Printed (stderr) when `shield set alert` gets `--secret`.
const SECRET_ON_COMMAND_LINE: &str = "warning: a secret given on the command line ends up in \
     your shell history and is visible in process lists (ps, /proc) while the command runs; \
     prefer setting it in the config as an environment reference, e.g. \
     `secret: ${SHIELD_ALERT_SECRET}` under notify.targets, with SHIELD_ALERT_SECRET set in \
     Shield's environment";

/// The notifier's URL policy as at startup: the environment plus
/// `notify.allowed_nets` of `notify` (refused entries are printed as
/// warnings, as the proxy logs them).
fn notify_url_policy(
    notify: &shield_config::NotifyConfig,
) -> anyhow::Result<shield_notify::UrlPolicy> {
    notify_url_policy_with(notify, &mut |w| eprintln!("{w}"))
}

/// [`notify_url_policy`], with the warnings given to `warn`.
fn notify_url_policy_with(
    notify: &shield_config::NotifyConfig,
    warn: &mut dyn FnMut(String),
) -> anyhow::Result<shield_notify::UrlPolicy> {
    let (policy, refused) =
        shield_notify::UrlPolicy::from_env_and_config(notify).map_err(anyhow::Error::msg)?;
    for r in refused {
        warn(format!("warning: {r}"));
    }
    Ok(policy)
}

/// Static webhook URL check with the notifier's own policy (environment
/// and the config's `notify.allowed_nets`, as at startup), plus the hint to
/// fix it.
fn vet_alert_url(
    url: &str,
    notify: &shield_config::NotifyConfig,
    warn: &mut dyn FnMut(String),
) -> anyhow::Result<()> {
    let policy = notify_url_policy_with(notify, warn)?;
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
            warn(format!(
                "warning: {e} (saved anyway; checked again at send time)"
            ));
            Ok(())
        }
        Err(shield_notify::VetError::Rejected(e)) => {
            let hint = if e.contains("https required") {
                "Use an https:// URL. For an internal plain-http receiver, run shield (and this \
                 command) with SHIELD_NOTIFY_ALLOW_HTTP=1, plus SHIELD_NOTIFY_ALLOWED_NETS=<cidr> \
                 if it has a private address, e.g.\n  SHIELD_NOTIFY_ALLOW_HTTP=1 \
                 SHIELD_NOTIFY_ALLOWED_NETS=10.0.0.0/8 shield set alert URL"
            } else if e.contains("not allowed") && !e.contains("credentials") {
                "Internal/loopback receivers must be allow-listed: add the receiver's network to \
                 notify.allowed_nets in the config (e.g. allowed_nets: [10.0.0.0/8]), or run \
                 shield (and this command) with SHIELD_NOTIFY_ALLOWED_NETS=<cidr>"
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
            SetCmd::Upstream { url } => Some(init::normalize_upstream(url)?),
            _ => None,
        };
        create_config(
            &path,
            &NewConfig {
                upstream,
                ..NewConfig::default()
            },
        )?;
    }
    let mut doc = ConfigDoc::open(&path)?;
    if matches!(
        &args.what,
        SetCmd::Alert {
            secret: Some(_),
            ..
        }
    ) {
        eprintln!("{SECRET_ON_COMMAND_LINE}");
    }
    let msg = apply_set(&mut doc, &path, args.what, &mut |w| eprintln!("{w}"))?;
    doc.save()?;
    println!("{msg} in {}. {RESTART_HINT}", path.display());
    Ok(())
}

/// The edit `shield set` makes to `doc` (the file at `path`, not saved):
/// the message to show, or why it is refused. Warnings go to `warn`. Also
/// the edit of the admin API's configuration editing
/// (`crate::admin_config`).
pub(crate) fn apply_set(
    doc: &mut ConfigDoc,
    path: &Path,
    what: SetCmd,
    warn: &mut dyn FnMut(String),
) -> anyhow::Result<String> {
    let msg = match what {
        SetCmd::Allow { cidr } => {
            let net = parse_net(&cidr)?;
            let list = doc.ip_allow_mut();
            let was_open = list.is_empty();
            let present = list
                .iter()
                .any(|v| v.as_str().and_then(|s| parse_net(s).ok()) == Some(net));
            if !present {
                list.push(key(&net.to_string()));
            }
            let mut msg = format!(
                "clients from {net} {}",
                if present {
                    "were already allowed"
                } else {
                    "are now allowed"
                }
            );
            if was_open {
                msg.push_str(
                    " (the allow list was empty, i.e. every address could connect; now only \
                     listed networks can)",
                );
            }
            if !init::is_lan_net(&net) {
                msg.push_str(&format!(
                    ".\nwarning: {net} includes public addresses; without client auth anyone \
                     there can use your LLM. Prefer a firewall/VPN, or `shield start --require-key`"
                ));
            }
            msg
        }
        SetCmd::Upstream { url } => {
            let url = init::normalize_upstream(&url)?;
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
            apply_output(doc, value);
            let (name, what) = match value {
                OutputSetting::Block => ("block", "responses leaking PII/secrets are blocked"),
                OutputSetting::Mask => ("mask", "PII/secrets in responses are masked"),
                OutputSetting::MaskFull => (
                    "mask-full",
                    "PII/secrets in responses are masked, PII values entirely",
                ),
                OutputSetting::Alert => ("alert", "PII/secrets in responses are alerted only"),
                OutputSetting::Off => ("off", "response DLP disabled"),
            };
            format!("output set to {name} ({what})")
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
            init::check_url("alert", &url, false)?;
            // The config's notify.allowed_nets applies like at startup (a
            // config that does not load yet: the environment only).
            let notify = crate::fsafe::load_config(path)
                .map(|c| c.notify)
                .unwrap_or_default();
            vet_alert_url(&url, &notify, warn)?;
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
    Ok(msg)
}

pub fn unset(args: UnsetArgs) -> anyhow::Result<()> {
    let path = resolve_config_path(args.cfg.config.as_deref());
    let mut doc = ConfigDoc::open(&path)?;
    let msg = apply_unset(&mut doc, &path, args.what, &mut |w| eprintln!("{w}"))?;
    doc.save()?;
    println!("{msg} in {}. {RESTART_HINT}", path.display());
    Ok(())
}

/// The edit `shield unset` makes to `doc` (see [`apply_set`]).
pub(crate) fn apply_unset(
    doc: &mut ConfigDoc,
    path: &Path,
    what: UnsetCmd,
    warn: &mut dyn FnMut(String),
) -> anyhow::Result<String> {
    let msg = match what {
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
        UnsetCmd::Allow { cidr } => {
            if cidr == "all" {
                doc.map_mut(&["inbound"]).remove("ip_allow");
                warn(
                    "warning: every client address may now connect. Unless a firewall or client \
                     API keys (`shield start --require-key`) protect Shield, this is an open relay \
                     to your LLM."
                        .into(),
                );
                "removed the client allow list".to_string()
            } else {
                let net = parse_net(&cidr)?;
                let list = doc.ip_allow_mut();
                let before = list.len();
                list.retain(|v| v.as_str().and_then(|s| parse_net(s).ok()) != Some(net));
                if list.len() == before {
                    bail!(
                        "{net} is not in the allow list of {}; nothing changed",
                        path.display()
                    );
                }
                if list.is_empty() {
                    bail!(
                        "removing {net} would empty the allow list, which lets EVERY address \
                         connect; nothing changed. If that is intended: shield unset allow all"
                    );
                }
                format!("clients from {net} are no longer allowed")
            }
        }
    };
    Ok(msg)
}

fn load(path: &Path) -> anyhow::Result<Config> {
    if !path.exists() {
        bail!(
            "no config at {} (create one with `shield start`, or pass --config / set {CONFIG_ENV})",
            path.display()
        );
    }
    crate::fsafe::load_config(path).with_context(|| format!("loading {}", path.display()))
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
                format!("{}{extra}", init::redact_url(&t.url)),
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
        url_policy: notify_url_policy(&cfg.notify)?,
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
                init::redact_url(&t.url),
                r.http_status.unwrap_or_default()
            );
        } else {
            failed += 1;
            let why = r
                .error
                .unwrap_or_else(|| format!("HTTP {}", r.http_status.unwrap_or_default()));
            println!("FAIL  {}: {why}", init::redact_url(&t.url));
        }
    }
    Ok(i32::from(failed > 0))
}

/// `shield start`: creates the config on first run, applies `--upstream`,
/// `--listen` and `--require-key`, and returns the config to serve (None
/// with `--no-run`).
pub fn start(args: StartArgs) -> anyhow::Result<Option<(PathBuf, Config)>> {
    let path = resolve_config_path(args.config.as_deref());
    let upstream = args
        .upstream
        .as_deref()
        .map(init::normalize_upstream)
        .transpose()?;
    if path.exists() {
        let current = crate::fsafe::load_config(&path).ok();
        let mut doc = ConfigDoc::open(&path)?;
        let mut changes = Vec::new();
        if let Some(u) = &upstream {
            if current.as_ref().map(|c| c.upstream.url.as_str()) != Some(u.as_str()) {
                doc.set(&["upstream"], "url", lit(u));
                changes.push(format!("upstream set to {u}"));
            }
        }
        if let Some(l) = args.listen {
            if current.as_ref().map(|c| c.listen.api) != Some(l) {
                doc.set(&["listen"], "api", key(&l.to_string()));
                changes.push(format!("listen set to {l}"));
            }
        }
        let mut new_key = None;
        if args.require_key && !current.as_ref().is_some_and(|c| c.auth.required) {
            doc.set(&["auth"], "required", Value::Bool(true));
            // Keys that are already configured (with their models, limits
            // and networks) are kept: only a configuration without any
            // gets a new one.
            match doc.configured_keys() {
                0 => {
                    let (k, file) = new_client_key(&path)?;
                    let mut entry = Mapping::new();
                    entry.insert(key("id"), key("default"));
                    entry.insert(key("sha256"), key(&shield_proxy::hash_key(&k)));
                    doc.set(
                        &["auth"],
                        "keys",
                        Value::Sequence(vec![Value::Mapping(entry)]),
                    );
                    changes.push("client API key required".into());
                    new_key = Some((k, file));
                }
                n => changes.push(format!(
                    "client API key required (the {n} configured key(s) are kept)"
                )),
            }
        }
        if !changes.is_empty() {
            // Both files are written before either is replaced; the key
            // file goes first: the config never requires a key nobody has.
            let key_file = new_key
                .as_ref()
                .map(|(k, file)| crate::fsafe::stage_private(file, format!("{k}\n").as_bytes()))
                .transpose()?;
            let (_, config_file) = doc.stage()?;
            if let Some(k) = key_file {
                k.commit()?;
            }
            config_file.commit()?;
            println!("{} in {}", changes.join(", "), path.display());
        }
        if let Some((_, file)) = new_key {
            println!("Client API key saved to {} (mode 0600).", file.display());
        }
    } else {
        create_config(
            &path,
            &NewConfig {
                upstream,
                detect_ports: args.detect_ports.clone(),
                listen: args.listen,
                require_key: args.require_key,
            },
        )?;
    }
    let cfg = load(&path)?;
    let exposure = crate::doctor::check_exposure(&cfg);
    if exposure.status == crate::doctor::Status::Fail {
        eprintln!("warning: {}", exposure.message);
    }
    if init::is_root() && !args.no_run {
        eprintln!(
            "warning: running as root. For a long-running service use the systemd unit, which runs \
             Shield as the unprivileged user `shield` (see deploy/systemd/shield.service)."
        );
    }
    if args.no_run {
        return Ok(None);
    }
    Ok(Some((path, cfg)))
}

/// Options for a config created by `start` (or the first `set`).
#[derive(Default)]
struct NewConfig {
    upstream: Option<String>,
    detect_ports: Vec<String>,
    listen: Option<SocketAddr>,
    require_key: bool,
}

/// Default client-facing address of `shield start`.
pub const DEFAULT_LISTEN: &str = "0.0.0.0:8443";

/// `secrets/` next to the config (created, mode 0700).
fn secrets_dir(config_path: &Path) -> anyhow::Result<PathBuf> {
    let base = std::path::absolute(config_path)?
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let secrets = base.join("secrets");
    init::ensure_dir(&secrets, 0o700)?;
    Ok(secrets)
}

/// A fresh client API key and the file it belongs in.
fn new_client_key(config_path: &Path) -> anyhow::Result<(String, PathBuf)> {
    Ok((
        init::random_token("sk-shield-"),
        secrets_dir(config_path)?.join("client-api-key"),
    ))
}

fn create_config(path: &Path, opts: &NewConfig) -> anyhow::Result<()> {
    let root = init::is_root();
    let (upstream, kind) = match &opts.upstream {
        Some(u) => (u.clone(), None),
        None => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            match rt.block_on(init::detect(&opts.detect_ports))? {
                Some(d) => {
                    println!("Detected {} at {}", d.kind, d.url);
                    (d.url, Some(d.kind))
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
    let listen: SocketAddr = match opts.listen {
        Some(l) => l,
        None => DEFAULT_LISTEN.parse()?,
    };
    let admin: SocketAddr = "127.0.0.1:9000".parse()?;
    let admin_token = init::random_token("shield-admin-");
    let admin_hash = shield_proxy::hash_key(&admin_token);
    let admin_file = secrets_dir(&config_path)?.join("admin-token");
    let client_key = if opts.require_key {
        Some(new_client_key(&config_path)?)
    } else {
        None
    };
    let key_hash = client_key.as_ref().map(|(k, _)| shield_proxy::hash_key(k));
    let ip_allow = init::default_ip_allow(listen);
    let yaml = init::render_config(&ConfigSpec {
        generator: "shield start",
        listen,
        admin,
        tls: None,
        upstream: &upstream,
        flavor: kind.as_deref().and_then(init::upstream_flavor),
        shadow: false,
        client_key_hash: key_hash.as_deref(),
        admin_hash: &admin_hash,
        canary_path: &canary_path,
        data_dir: &data_dir,
        webhook: None,
        ip_allow: &ip_allow,
    });
    Config::from_yaml_str(&yaml).map_err(|e| {
        anyhow::anyhow!("generated configuration is invalid (check --upstream): {e}")
    })?;
    init::ensure_dir(&data_dir, 0o700)?;
    // All or nothing (see `init::write`): every file is written before
    // the first is renamed into place, the configuration last.
    let mut files: Vec<(&Path, String)> = vec![(&canary_path, init::new_canary_file())];
    if let Some((k, file)) = &client_key {
        files.push((file, format!("{k}\n")));
    }
    files.push((&admin_file, format!("{admin_token}\n")));
    files.push((&config_path, yaml.clone()));
    let staged = files
        .iter()
        .map(|(p, text)| crate::fsafe::stage_private(p, text.as_bytes()))
        .collect::<anyhow::Result<Vec<_>>>()?;
    for f in staged {
        f.commit()?;
    }
    crate::fsafe::load_config(&config_path).context("written configuration failed to load")?;

    let host = if listen.ip().is_unspecified() {
        init::primary_ip().map_or_else(|| "<this-host>".to_string(), |ip| ip.to_string())
    } else {
        listen.ip().to_string()
    };
    println!(
        "Created {} (data: {})",
        config_path.display(),
        data_dir.display()
    );
    println!(
        "Clients: set base_url to http://{host}:{}/v1 (upstream: {upstream})",
        listen.port()
    );
    if listen.ip().is_loopback() {
        println!("Access: this machine only (listening on {listen}).");
    } else {
        println!(
            "Access: LAN only (loopback and private networks 10/8, 172.16/12, 192.168/16, \
             100.64/10, fc00::/7, fe80::/10). Allow another network: shield set allow <cidr>"
        );
    }
    match &client_key {
        Some((_, file)) => println!(
            "Client API key required: saved to {} (mode 0600); clients send it as \
             `Authorization: Bearer <key>`.",
            file.display()
        ),
        None => println!(
            "No client API key (client auth left to the network; add one: shield start --require-key)."
        ),
    }
    println!(
        "Admin token for http://{admin}: saved to {} (mode 0600; only its hash is in the config).",
        admin_file.display()
    );
    // The value is shown on an interactive terminal only (never in service
    // logs or redirected output).
    if std::io::stdout().is_terminal() {
        println!("  {admin_token}");
    }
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
            (OutputSetting::MaskFull, "mask-full"),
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
        // mask-full sets pii_mask; mask goes back to partial.
        let mut d = doc(BASE);
        apply_output(&mut d, OutputSetting::MaskFull);
        let cfg = Config::from_yaml_str_with(&d.render().unwrap(), |_| None).unwrap();
        assert_eq!(cfg.response_dlp.pii_mask, PiiMaskMode::Full);
        apply_output(&mut d, OutputSetting::Mask);
        let cfg = Config::from_yaml_str_with(&d.render().unwrap(), |_| None).unwrap();
        assert_eq!(cfg.response_dlp.pii_mask, PiiMaskMode::Partial);
        assert_eq!(output_setting(&cfg), "mask");
        // defaults (rrn redact, card block) are mixed
        let cfg = Config::from_yaml_str_with(BASE, |_| None).unwrap();
        assert_eq!(output_setting(&cfg), "custom");
    }

    /// A file that starts with a UTF-8 byte-order mark (saved by an editor
    /// on Windows) is read like the configuration loader reads it: the
    /// header comment is kept, the mark is not written back.
    #[test]
    fn a_byte_order_mark_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shield.yaml");
        std::fs::write(
            &path,
            "\u{feff}# head\nupstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\n",
        )
        .unwrap();
        let mut d = ConfigDoc::open(&path).unwrap();
        d.set(&["upstream"], "url", lit("http://127.0.0.1:2"));
        let text = d.render().unwrap();
        assert!(text.starts_with("# head\n"), "{text:?}");
        assert!(!text.contains('\u{feff}'));
        let cfg = Config::from_yaml_str_with(&text, |_| None).unwrap();
        assert_eq!(cfg.upstream.url, "http://127.0.0.1:2");
    }

    #[test]
    fn dollar_is_escaped() {
        let mut d = doc(BASE);
        d.set(&["upstream"], "url", lit("http://h/$x"));
        let cfg = Config::from_yaml_str_with(&d.render().unwrap(), |_| None).unwrap();
        assert_eq!(cfg.upstream.url, "http://h/$x");
    }
}
