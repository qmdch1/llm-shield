//! `shield init`: generates a minimal, validated configuration, secrets and
//! (optionally) a systemd unit, non-interactively.

use std::fs;
use std::io::IsTerminal as _;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context};
use rand::Rng;
use serde_json::json;
use shield_config::Config;
use shield_core::datetime::{self, SignedDuration, UtcDateTime};

const UNIT_TEMPLATE: &str = include_str!("../../../deploy/systemd/shield.service");
pub const SYSTEMD_PATH: &str = "/etc/systemd/system/shield.service";

/// Lifetime of the admin tokens of `--profile enterprise`.
const ADMIN_TOKEN_DAYS: i64 = 365;

/// `shield init --profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Profile {
    /// A minimal configuration.
    Default,
    /// Hardened for a security review: TLS required, an admin and an auditor
    /// token with an expiry, request and response DLP, two years of records.
    Enterprise,
}

#[derive(Debug, clap::Args)]
pub struct InitArgs {
    /// Upstream LLM server base URL, e.g. http://127.0.0.1:11434.
    #[arg(long, conflicts_with = "detect")]
    pub upstream: Option<String>,
    /// Probe localhost for a known LLM server (Ollama, vLLM, llama.cpp, TGI, LM Studio, SGLang).
    #[arg(long)]
    pub detect: bool,
    /// Override the probed endpoints as `kind:port,...` (for tests).
    #[arg(long, hide = true, value_delimiter = ',')]
    pub detect_ports: Vec<String>,
    /// Address Shield listens on for clients.
    #[arg(long, default_value = "0.0.0.0:8443")]
    pub listen: SocketAddr,
    /// Admin API address (keep it on loopback).
    #[arg(long, default_value = "127.0.0.1:9000")]
    pub admin: SocketAddr,
    /// Config output path (default: /etc/shield/shield.yaml as root, else ./shield.yaml).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Data directory (default: /var/lib/shield as root, else ./shield-data).
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
    /// Shadow mode: detect and record, never block.
    #[arg(long)]
    pub shadow: bool,
    /// Webhook URL that receives block notifications.
    #[arg(long)]
    pub webhook: Option<String>,
    /// HMAC secret for the webhook.
    #[arg(long, requires = "webhook")]
    pub webhook_secret: Option<String>,
    /// TLS certificate (PEM). Requires --tls-key.
    #[arg(long, requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,
    /// TLS private key (PEM). Requires --tls-cert.
    #[arg(long, requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    /// Overwrite existing files.
    #[arg(long)]
    pub force: bool,
    /// Install the systemd unit (root) or print it.
    #[arg(long)]
    pub systemd: bool,
    /// Machine-readable summary on stdout.
    #[arg(long)]
    pub json: bool,
    /// Print the config to stdout and write nothing (dry run).
    #[arg(long)]
    pub print: bool,
    /// Which configuration to generate.
    #[arg(long, value_enum, default_value_t = Profile::Default)]
    pub profile: Profile,
}

// ---------------------------------------------------------------- detection

/// Checks a probe's JSON response body.
type Marker = fn(&serde_json::Value) -> bool;

struct Probe {
    kind: &'static str,
    port: u16,
    path: &'static str,
    /// The JSON body must pass this check (a bare 2xx is not enough: any
    /// web server answers that).
    valid: Marker,
}

/// Ollama `/api/version`: `{"version": "0.5.1"}`.
fn is_ollama_version(v: &serde_json::Value) -> bool {
    v.get("version")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

/// OpenAI `/v1/models`: `{"object": "list", "data": [{"id": ...}, ...]}`.
fn is_openai_model_list(v: &serde_json::Value) -> bool {
    v.get("object").and_then(serde_json::Value::as_str) == Some("list")
        && v.get("data")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|d| {
                d.iter().all(|m| {
                    m.get("id")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|id| !id.is_empty())
                })
            })
}

/// llama.cpp `/props`: `{"default_generation_settings": {...}, "total_slots": N, ...}`.
fn is_llamacpp_props(v: &serde_json::Value) -> bool {
    v.get("default_generation_settings")
        .is_some_and(serde_json::Value::is_object)
        && (v.get("total_slots").is_some() || v.get("model_path").is_some())
}

/// TGI `/info`: `{"model_id": "...", "version": "...", ...}`.
fn is_tgi_info(v: &serde_json::Value) -> bool {
    v.get("model_id")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.is_empty())
        && v.get("version").is_some()
}

const PROBES: &[Probe] = &[
    Probe {
        kind: "ollama",
        port: 11434,
        path: "/api/version",
        valid: is_ollama_version,
    },
    Probe {
        kind: "vllm",
        port: 8000,
        path: "/v1/models",
        valid: is_openai_model_list,
    },
    Probe {
        kind: "llama.cpp",
        port: 8080,
        path: "/props",
        valid: is_llamacpp_props,
    },
    Probe {
        kind: "tgi",
        port: 8080,
        path: "/info",
        valid: is_tgi_info,
    },
    Probe {
        kind: "tgi",
        port: 3000,
        path: "/info",
        valid: is_tgi_info,
    },
    Probe {
        kind: "lmstudio",
        port: 1234,
        path: "/v1/models",
        valid: is_openai_model_list,
    },
    Probe {
        kind: "sglang",
        port: 30000,
        path: "/v1/models",
        valid: is_openai_model_list,
    },
];

#[derive(Debug, Clone)]
pub struct Detected {
    pub kind: String,
    pub url: String,
}

/// `upstream.flavor` for a detected server kind: a detected Ollama also
/// gets its native `/api/*` routes served (inspected like `/v1`); every
/// other kind keeps the default (`openai`).
pub fn upstream_flavor(kind: &str) -> Option<&'static str> {
    (kind == "ollama").then_some("ollama")
}

fn normalize_kind(k: &str) -> String {
    match k.to_ascii_lowercase().as_str() {
        "llamacpp" | "llama.cpp" | "llama-cpp" => "llama.cpp".into(),
        "lm-studio" | "lmstudio" => "lmstudio".into(),
        other => other.into(),
    }
}

pub fn http_client(timeout: Duration, insecure: bool) -> anyhow::Result<reqwest::Client> {
    Ok(shield_proxy::tls::http_client_builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .danger_accept_invalid_certs(insecure)
        .no_proxy()
        .build()?)
}

/// JSON body of `GET http://127.0.0.1:{port}{path}` if it answers 2xx.
async fn get_json(client: &reqwest::Client, port: u16, path: &str) -> Option<serde_json::Value> {
    let resp = client
        .get(format!("http://127.0.0.1:{port}{path}"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<serde_json::Value>().await.ok()
}

/// Probes localhost for LLM servers. Exactly one candidate is returned;
/// several are an error that lists them (another local user's process could
/// otherwise be picked silently and receive every prompt).
pub async fn detect(overrides: &[String]) -> anyhow::Result<Option<Detected>> {
    let mut probes: Vec<(String, u16, &str, Marker)> = Vec::new();
    if overrides.is_empty() {
        for p in PROBES {
            probes.push((p.kind.into(), p.port, p.path, p.valid));
        }
    } else {
        for o in overrides {
            let (kind, port) = o
                .split_once(':')
                .with_context(|| format!("--detect-ports entry {o:?} must be kind:port"))?;
            let kind = normalize_kind(kind);
            let port: u16 = port.parse().with_context(|| format!("bad port in {o:?}"))?;
            let before = probes.len();
            for p in PROBES.iter().filter(|p| p.kind == kind) {
                probes.push((kind.clone(), port, p.path, p.valid));
            }
            if probes.len() == before {
                bail!("unknown kind {kind:?} in --detect-ports");
            }
        }
    }
    let client = http_client(Duration::from_millis(800), false)?;
    let probed: Vec<u16> = probes.iter().map(|p| p.1).collect();
    let mut found: Vec<(u16, String)> = Vec::new();
    for (kind, port, path, valid) in probes {
        if found.iter().any(|(p, _)| *p == port) {
            continue;
        }
        if get_json(&client, port, path)
            .await
            .is_some_and(|v| valid(&v))
        {
            found.push((port, kind));
        }
    }
    if overrides.is_empty() {
        // Not on a well-known port: try every local listening TCP port for an
        // OpenAI-compatible `/v1/models` endpoint.
        let mut ports: Vec<u16> = listening_ports()
            .into_iter()
            .filter(|p| !probed.contains(p) && !SHIELD_PORTS.contains(p))
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports.truncate(MAX_SCAN_PORTS);
        let client = http_client(Duration::from_millis(500), false)?;
        let mut set = tokio::task::JoinSet::new();
        for port in ports {
            let client = client.clone();
            set.spawn(async move {
                get_json(&client, port, "/v1/models")
                    .await
                    .is_some_and(|v| is_openai_model_list(&v))
                    .then_some(port)
            });
        }
        let mut scanned = Vec::new();
        while let Some(r) = set.join_next().await {
            if let Ok(Some(p)) = r {
                scanned.push(p);
            }
        }
        scanned.sort_unstable();
        found.extend(scanned.into_iter().map(|p| (p, "openai-compatible".into())));
    }
    match found.as_slice() {
        [] => Ok(None),
        [(port, kind)] => Ok(Some(Detected {
            kind: kind.clone(),
            url: format!("http://127.0.0.1:{port}"),
        })),
        many => {
            let list: Vec<String> = many
                .iter()
                .map(|(p, k)| format!("  {k:<18} http://127.0.0.1:{p}"))
                .collect();
            bail!(
                "several LLM servers answer on this machine; not choosing one automatically:\n{}\n\
                 Pick the right one: shield start --upstream http://127.0.0.1:<port>",
                list.join("\n")
            )
        }
    }
}

/// Shield's own default listen/admin ports, never taken as the upstream.
const SHIELD_PORTS: [u16; 2] = [8443, 9000];
/// Upper bound on ports probed by the listening-port scan.
const MAX_SCAN_PORTS: usize = 256;

/// TCP ports with a listening socket on this machine (best effort):
/// `/proc/net/tcp{,6}` on Linux, `lsof` elsewhere.
pub fn listening_ports() -> Vec<u16> {
    let mut ports = Vec::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = fs::read_to_string(f) {
            ports.extend(parse_proc_net_tcp(&text));
        }
    }
    if ports.is_empty() {
        if let Ok(out) = Command::new("lsof")
            .args(["-nP", "-iTCP", "-sTCP:LISTEN", "-Fn"])
            .output()
        {
            ports.extend(parse_lsof(&String::from_utf8_lossy(&out.stdout)));
        }
    }
    ports
}

/// Listening ports from `/proc/net/tcp` text (state `0A` = LISTEN).
fn parse_proc_net_tcp(text: &str) -> Vec<u16> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let mut cols = l.split_whitespace();
            let local = cols.nth(1)?;
            let state = cols.nth(1)?;
            if state != "0A" {
                return None;
            }
            u16::from_str_radix(local.rsplit_once(':')?.1, 16).ok()
        })
        .collect()
}

/// Listening ports from `lsof -Fn` output (`n*:8000`, `n[::1]:8080`).
fn parse_lsof(text: &str) -> Vec<u16> {
    text.lines()
        .filter_map(|l| l.strip_prefix('n')?.rsplit_once(':')?.1.parse().ok())
        .collect()
}

// ------------------------------------------------------------------ helpers

pub fn b64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

pub fn random_token(prefix: &str) -> String {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    format!("{prefix}{}", b64url(&b))
}

pub fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

/// Primary outbound IPv4 address (no packet is sent).
pub fn primary_ip() -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// `(host, port)` of an http(s) URL; IPv6 brackets removed.
pub fn split_host_port(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let default = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .map_or(Some(default), |p| p.parse().ok())?;
        return Some((h.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => Some((h.to_ascii_lowercase(), p.parse().ok()?)),
        None => Some((authority.to_ascii_lowercase(), default)),
    }
}

/// Checks a user-supplied http(s) URL: no control characters or whitespace
/// (a newline could smuggle extra YAML/log lines), no `user:pass@`
/// credentials, a host. `base` URLs (upstream) also take no query/fragment.
pub fn check_url(what: &str, raw: &str, base: bool) -> anyhow::Result<()> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("{what} URL {raw:?} contains whitespace or control characters");
    }
    let u =
        url::Url::parse(raw).with_context(|| format!("{what} URL {raw:?} is not a valid URL"))?;
    if !matches!(u.scheme(), "http" | "https") {
        bail!("{what} URL {raw:?} must start with http:// or https://");
    }
    if u.host_str().is_none_or(str::is_empty) {
        bail!("{what} URL {raw:?} has no host");
    }
    if !u.username().is_empty() || u.password().is_some() {
        bail!(
            "{what} URL must not contain credentials (user:password@); {}",
            if base {
                "put an upstream key in upstream.api_key instead"
            } else {
                "use --secret for signing, or a token the receiver expects in the path"
            }
        );
    }
    if base && (u.query().is_some() || u.fragment().is_some()) {
        bail!("{what} URL {raw:?} must be a base URL without ?query or #fragment");
    }
    Ok(())
}

/// Validated upstream base URL without trailing slashes.
pub fn normalize_upstream(raw: &str) -> anyhow::Result<String> {
    check_url("upstream", raw, true)?;
    Ok(raw.trim_end_matches('/').to_string())
}

/// URL for display: credentials, query and every path segment after the
/// first are masked (webhook URLs such as Slack's carry their secret in the
/// path).
pub fn redact_url(raw: &str) -> String {
    let Ok(u) = url::Url::parse(raw) else {
        return "<invalid URL>".into();
    };
    let creds = if !u.username().is_empty() || u.password().is_some() {
        "***@"
    } else {
        ""
    };
    let host = u.host_str().unwrap_or_default();
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    let segs: Vec<&str> = u
        .path_segments()
        .map(|s| s.filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let path = match segs.as_slice() {
        [] => String::new(),
        [one] => format!("/{one}"),
        [first, ..] => format!("/{first}/***"),
    };
    let query = if u.query().is_some() { "?***" } else { "" };
    format!("{}://{creds}{host}{port}{path}{query}", u.scheme())
}

pub fn host_is_loopback(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Quotes a value as a YAML double-quoted scalar with `$` escaped for `${VAR}` interpolation.
pub fn q(s: &str) -> String {
    serde_json::to_string(s)
        .unwrap_or_else(|_| "\"\"".into())
        .replace('$', "$$")
}

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}
#[cfg(not(unix))]
pub fn set_mode(_: &Path, _: u32) -> std::io::Result<()> {
    Ok(())
}

/// Creates a private directory (mode `mode`) and missing parents; refuses
/// symlinks and world-writable parents. Paths are opened component by
/// component: a symbolic link in a directory another account controls is
/// not followed (see [`crate::fsafe`]).
pub fn ensure_dir(path: &Path, mode: u32) -> anyhow::Result<()> {
    crate::fsafe::ensure_dir(path, mode)
}

/// Writes a file readable only by its owner, atomically: the content goes to
/// a fresh randomly named temp file (`O_CREAT|O_EXCL`, mode 0600) in the same
/// directory, which then replaces `path` by rename. Never follows a symlink
/// at `path` (refused) or in a directory another account controls, and
/// refuses a world-writable directory. The owner of an existing file is
/// kept when possible (e.g. shield:shield edited as root). See
/// [`crate::fsafe`].
pub fn write_private(path: &Path, contents: &str) -> anyhow::Result<()> {
    crate::fsafe::write_private(path, contents.as_bytes())
}

fn run_ok(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}

pub fn kind_hint(kind: &str) -> &'static str {
    match kind {
        "ollama" => "Ollama: set OLLAMA_HOST=127.0.0.1:11434 and restart it",
        "vllm" => "vLLM: start it with --host 127.0.0.1",
        "llama.cpp" => "llama.cpp: start llama-server with --host 127.0.0.1",
        "tgi" => "TGI: start it with --hostname 127.0.0.1 (or publish the Docker port as 127.0.0.1:PORT:PORT)",
        "lmstudio" => "LM Studio: disable \"Serve on local network\"",
        "sglang" => "SGLang: start it with --host 127.0.0.1",
        _ => "bind your LLM server to 127.0.0.1 (or a private interface) and firewall its port",
    }
}

// ---------------------------------------------------------------- generation

/// Where `shield init` writes.
pub struct Plan {
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub secrets_dir: PathBuf,
    pub canary_path: PathBuf,
    pub key_file: PathBuf,
    pub admin_file: PathBuf,
    pub auditor_file: PathBuf,
}

/// Inputs of a generated configuration (shared by `init` and `start`).
pub struct ConfigSpec<'a> {
    /// Command named in the header comment.
    pub generator: &'a str,
    pub listen: SocketAddr,
    pub admin: SocketAddr,
    pub tls: Option<(&'a Path, &'a Path)>,
    pub upstream: &'a str,
    /// `upstream.flavor` to write (see [`upstream_flavor`]); `None` keeps
    /// the default.
    pub flavor: Option<&'a str>,
    pub shadow: bool,
    /// Client API key hash; `None` writes `auth.required: false` (client
    /// authentication left to the infrastructure).
    pub client_key_hash: Option<&'a str>,
    pub admin_hash: &'a str,
    pub canary_path: &'a Path,
    pub data_dir: &'a Path,
    /// Webhook URL and optional HMAC secret.
    pub webhook: Option<(&'a str, Option<&'a str>)>,
    /// `inbound.ip_allow` entries (empty = every address allowed).
    pub ip_allow: &'a [String],
}

/// Client networks allowed by default by `shield start` (LAN only):
/// loopback, RFC 1918, CGNAT/Tailscale, IPv6 ULA and link-local.
pub const LAN_NETS: [&str; 8] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// `LAN_NETS` as IPv4-mapped IPv6 (clients seen by a dual-stack `[::]` listener).
pub const LAN_NETS_V4_MAPPED: [&str; 5] = [
    "::ffff:127.0.0.0/104",
    "::ffff:10.0.0.0/104",
    "::ffff:172.16.0.0/108",
    "::ffff:192.168.0.0/112",
    "::ffff:100.64.0.0/106",
];

/// Default `inbound.ip_allow` for a listen address: none on loopback (only
/// local clients can connect anyway), else the LAN ranges.
pub fn default_ip_allow(listen: SocketAddr) -> Vec<String> {
    if listen.ip().is_loopback() {
        return Vec::new();
    }
    let mut v: Vec<String> = LAN_NETS.iter().map(|s| (*s).to_string()).collect();
    if listen.is_ipv6() {
        v.extend(LAN_NETS_V4_MAPPED.iter().map(|s| (*s).to_string()));
    }
    v
}

/// True if `net` lies entirely inside the default LAN ranges.
pub fn is_lan_net(net: &ipnet::IpNet) -> bool {
    LAN_NETS
        .iter()
        .chain(LAN_NETS_V4_MAPPED.iter())
        .filter_map(|s| s.parse::<ipnet::IpNet>().ok())
        .any(|lan| lan.contains(net))
}

/// Default config path when none is given: /etc/shield/shield.yaml as root,
/// else ./shield.yaml.
pub fn default_new_config_path(root: bool) -> PathBuf {
    PathBuf::from(if root {
        "/etc/shield/shield.yaml"
    } else {
        "./shield.yaml"
    })
}

/// Default data directory: /var/lib/shield as root, else ./shield-data.
pub fn default_data_dir(root: bool) -> PathBuf {
    PathBuf::from(if root {
        "/var/lib/shield"
    } else {
        "./shield-data"
    })
}

/// Contents of a fresh canary tokens file.
pub fn new_canary_file() -> String {
    let mut canary =
        String::from("# Canary tokens: planted strings that must never appear in model output.\n");
    for _ in 0..3 {
        let mut b = [0u8; 12];
        rand::rng().fill_bytes(&mut b);
        canary.push_str(&format!("CANARY-{}\n", b64url(&b)));
    }
    canary
}

/// What `--profile enterprise` adds to the generated configuration.
struct Enterprise<'a> {
    auditor_hash: &'a str,
    /// `expires_at` of both admin tokens (RFC 3339).
    expires_at: &'a str,
}

/// Renders a minimal configuration. Only secret hashes are written.
pub fn render_config(spec: &ConfigSpec<'_>) -> String {
    render(spec, None)
}

/// The shared renderer: `enterprise` adds the hardened settings and leaves
/// everything else as it is in the minimal configuration.
fn render(spec: &ConfigSpec<'_>, enterprise: Option<&Enterprise<'_>>) -> String {
    let mut y = String::new();
    y.push_str(&format!(
        "# Generated by `{}`. Only secret hashes are stored here. Settings not\n",
        spec.generator
    ));
    y.push_str("# listed use their defaults (all options: config/shield.example.yaml). Note:\n");
    y.push_str("# client system prompts are passed through (inbound.client_system_role: allow)\n");
    y.push_str("# because most apps send one; set it to reject or replace if yours do not.\n");
    if enterprise.is_some() {
        y.push_str(
            "#\n# Profile: enterprise. Check this file against the compliance checklist with:\n",
        );
        y.push_str("#   shield doctor --compliance --config <this file>\n");
    }
    y.push_str("listen:\n");
    y.push_str(&format!("  api: {}\n", q(&spec.listen.to_string())));
    y.push_str(&format!(
        "  admin: {}   # keep on loopback\n",
        q(&spec.admin.to_string())
    ));
    match spec.tls {
        Some((c, k)) => {
            y.push_str("tls:\n  enabled: true\n");
            y.push_str(&format!("  cert: {}\n  key: {}\n", q(&c.to_string_lossy()), q(&k.to_string_lossy())));
        }
        None => y.push_str(
            "# TLS is off. Terminate TLS in front of Shield, or add:\n# tls: { enabled: true, cert: /etc/shield/tls/cert.pem, key: /etc/shield/tls/key.pem }\n",
        ),
    }
    y.push_str("upstream:\n");
    y.push_str(&format!("  url: {}\n", q(spec.upstream)));
    if let Some(f) = spec.flavor {
        y.push_str(&format!(
            "  flavor: {}   # also serve the native /api/* routes (inspected like /v1)\n",
            q(f)
        ));
    }
    y.push_str(&format!(
        "mode: {}   # enforce | shadow (record only)\n",
        if spec.shadow { "shadow" } else { "enforce" }
    ));
    if !spec.ip_allow.is_empty() || enterprise.is_some() {
        y.push_str("inbound:\n");
    }
    if !spec.ip_allow.is_empty() {
        y.push_str(
            "  # Only clients from these networks may connect (default: LAN only).\n  # Widen: `shield set allow <cidr>`; remove: `shield unset allow <cidr>`.\n",
        );
        let nets: Vec<String> = spec.ip_allow.iter().map(|n| q(n)).collect();
        y.push_str(&format!("  ip_allow: [{}]\n", nets.join(", ")));
    }
    if enterprise.is_some() {
        y.push_str(
            "  # Personal data and credentials in requests, checked before they reach the model.\n  dlp:\n    enabled: true\n    pii: { rrn: block, card: block, passport: alert, driver_license: alert, account: alert, phone: alert, email: alert }\n    secrets: alert\n",
        );
    }
    match spec.client_key_hash {
        Some(key_hash) => {
            y.push_str("auth:\n  required: true\n  keys:\n    - id: default\n");
            y.push_str(&format!(
                "      sha256: {}   # client API key hash (key is not stored)\n",
                q(key_hash)
            ));
        }
        None => y.push_str(
            "auth:\n  required: false   # client auth is left to the network; add keys to require API keys\n",
        ),
    }
    y.push_str("admin:\n");
    if !spec.admin.ip().to_canonical().is_loopback() {
        // `--admin` with a non-loopback address is the operator's explicit
        // opt-in (D83); `shield doctor` keeps warning until admin.tls is set.
        y.push_str("  allow_non_loopback: true   # set by --admin; add admin.tls or move it back to 127.0.0.1\n");
    }
    match enterprise {
        None => {
            y.push_str("  tokens:\n    - id: default\n");
            y.push_str(&format!("      sha256: {}\n", q(spec.admin_hash)));
        }
        Some(e) => {
            y.push_str(
                "  # One token per person: add an entry for each administrator and reviewer.\n  # Tokens stop working at expires_at: rotate them before that date.\n  tokens:\n",
            );
            for (id, hash, role) in [
                ("admin", spec.admin_hash, "admin"),
                ("auditor", e.auditor_hash, "auditor"),
            ] {
                y.push_str(&format!(
                    "    - id: {id}\n      sha256: {}\n      role: {role}\n      expires_at: {}\n",
                    q(hash),
                    q(e.expires_at)
                ));
            }
        }
    }
    y.push_str("response_dlp:\n  canary:\n");
    y.push_str(&format!(
        "    tokens_file: {}\n",
        q(&spec.canary_path.to_string_lossy())
    ));
    if enterprise.is_some() {
        y.push_str(
            "  pii: { rrn: redact, card: block, passport: redact, driver_license: redact, account: redact, phone: redact, email: redact }\n",
        );
    }
    y.push_str("history:\n");
    y.push_str(&format!(
        "  url: {}\n",
        q(&format!(
            "sqlite://{}",
            spec.data_dir.join("history.db").to_string_lossy()
        ))
    ));
    if enterprise.is_some() {
        y.push_str(
            "  # Two years: required for unique identifiers, sensitive data or 50,000+ data subjects.\n  retention: { events_days: 730, request_log_days: 730 }\n",
        );
    }
    if let Some((w, secret)) = spec.webhook {
        y.push_str("notify:\n  targets:\n");
        y.push_str(&format!("    - url: {}\n", q(w)));
        if let Some(s) = secret {
            y.push_str(&format!("      secret: {}\n", q(s)));
        }
    }
    if enterprise.is_some() {
        y.push_str(
            "# Block notices in Korean; a streamed answer that is blocked ends with the notice\n# text. Add `contact:` (e.g. the help desk) so users know where to ask.\nmessages: { language: ko, stream_notice: true }\n",
        );
        y.push_str(
            "# Send security events, the administrator audit trail and the access records to\n# your SIEM (checks LOG-04 / LOG-05 / LOG-07 of `shield doctor --compliance`):\n# siem:\n#   targets:\n#     - address: \"siem.corp.local:6514\"\n#       transport: tls          # udp | tcp | tls\n#       format: cef             # cef | json\n#       tls: { ca: /etc/shield/tls/siem-ca.pem }\n#   admin_audit: true\n#   access_log: true          # one message per API request (never the prompt)\n",
        );
    }
    y
}

/// Refuses flags the enterprise profile cannot turn into a compliant file.
fn check_enterprise_flags(args: &InitArgs) -> anyhow::Result<()> {
    let listen = args.listen;
    if args.tls_cert.is_none() && !listen.ip().to_canonical().is_loopback() {
        bail!(
            "--profile enterprise requires TLS on the non-loopback address --listen {listen}: pass \
             --tls-cert FILE and --tls-key FILE, or use --listen 127.0.0.1:8443 and terminate TLS \
             in front of Shield"
        );
    }
    let admin = args.admin;
    if !admin.ip().to_canonical().is_loopback() {
        bail!(
            "--profile enterprise keeps the admin API on loopback: --admin {admin} would send the \
             admin token unencrypted (init writes no admin.tls). Use a loopback address and reach \
             it over SSH, or add admin.tls and change listen.admin in the generated file"
        );
    }
    Ok(())
}

/// Directories the shipped unit hides from the service: `ProtectHome=yes`
/// (/home, /root, /run/user) and `PrivateTmp=yes` (/tmp, /var/tmp, each
/// replaced by an empty private directory).
pub const UNIT_HIDDEN_DIRS: &[&str] = &["/home", "/root", "/run/user", "/tmp", "/var/tmp"];

/// The hidden directory `p` is in, if any.
fn hidden_from_unit(p: &Path) -> Option<&'static str> {
    UNIT_HIDDEN_DIRS.iter().copied().find(|d| p.starts_with(d))
}

/// The running binary for `ExecStart` (symlinks resolved, so a link in
/// /usr/local/bin to a binary in a home directory is caught too).
fn unit_exe() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok().or(Some(p)))
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin/shield"))
}

/// The systemd unit for `exe`, `config` and `data_dir`. Refuses paths the
/// unit's sandbox hides: the service would fail with 203/EXEC (binary),
/// or could not read its config / write its data directory. Copying the
/// binary somewhere else silently is not done (it could replace another
/// installed version); the error says how to install it.
fn render_unit(exe: &Path, config: &Path, data_dir: &Path) -> anyhow::Result<String> {
    if let Some(dir) = hidden_from_unit(exe) {
        bail!(
            "--systemd: the shield binary is {} (under {dir}), which the unit's \
             ProtectHome=yes / PrivateTmp=yes hide from the service (it would fail with \
             203/EXEC). Install it first, as root: install -m 0755 {} /usr/local/bin/shield \
             (or use install.sh), then run /usr/local/bin/shield init --systemd",
            exe.display(),
            exe.display()
        );
    }
    for (what, p, fix) in [
        ("config file", config, "--out /etc/shield/shield.yaml"),
        ("data directory", data_dir, "--data-dir /var/lib/shield"),
    ] {
        if let Some(dir) = hidden_from_unit(p) {
            bail!(
                "--systemd: the {what} {} is under {dir}, which the unit's ProtectHome=yes / \
                 PrivateTmp=yes hide from the service; run as root with {fix} (the defaults \
                 as root)",
                p.display()
            );
        }
    }
    unit_text(exe, config, data_dir)
}

/// The shipped unit with `exe`, `config` and `data_dir` written into
/// `ExecStart=` and `ReadWritePaths=` (no check of hidden directories:
/// that is the caller's, see [`render_unit`]).
pub fn unit_text(exe: &Path, config: &Path, data_dir: &Path) -> anyhow::Result<String> {
    // The paths go into `ExecStart=` and `ReadWritePaths=` verbatim: a
    // newline would add a directive (`ExecStartPre=+...` runs as root),
    // whitespace splits the command line or the path list, and systemd
    // expands `%` specifiers, `$VAR` and quotes there. Only plain path
    // characters are written.
    for (what, p) in [
        ("shield binary", exe),
        ("config file", config),
        ("data directory", data_dir),
    ] {
        let s = p.to_string_lossy();
        let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+@:,=~".contains(c);
        if !s.starts_with('/') || !s.chars().all(plain) {
            bail!(
                "--systemd: the {what} path {s:?} cannot be written into the unit safely (only \
                 letters, digits and / . _ - + @ : , = ~ are allowed: whitespace, quotes, %, $, \
                 ; and control characters change the meaning of a unit line); use a plain \
                 absolute path"
            );
        }
    }
    Ok(UNIT_TEMPLATE
        .replace("/usr/local/bin/shield", &exe.to_string_lossy())
        .replace("/etc/shield/shield.yaml", &config.to_string_lossy())
        .replace("/var/lib/shield", &data_dir.to_string_lossy()))
}

// ----------------------------------------------------------------------- run

/// A configuration `shield init` (and `shield setup`) is about to write:
/// decided and validated, nothing written yet. It holds the new secret
/// values, which only `run` shows (on a terminal, never for the
/// enterprise profile).
pub struct Prepared {
    pub plan: Plan,
    pub upstream: String,
    pub kind: String,
    pub detected: bool,
    pub enterprise: bool,
    pub cfg: Config,
    pub yaml: String,
    pub warnings: Vec<String>,
    pub expires_at: String,
    api_key: String,
    admin_token: String,
    auditor_token: Option<String>,
}

/// Steps 1-3 of `shield init`: the upstream (`--detect` probes
/// localhost), the paths, the refusal to overwrite existing files (unless
/// `--force` or `--print`), the secrets and the validated configuration.
/// Writes nothing.
pub fn prepare(args: &InitArgs) -> anyhow::Result<Prepared> {
    let root = is_root();
    let enterprise = args.profile == Profile::Enterprise;
    if enterprise {
        check_enterprise_flags(args)?;
    }

    // 1. upstream
    let (upstream, kind, detected) = match (&args.upstream, args.detect) {
        (Some(u), _) => (normalize_upstream(u)?, "unspecified".into(), false),
        (None, true) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            match rt.block_on(detect(&args.detect_ports))? {
                Some(d) => (d.url, d.kind, true),
                None => bail!(
                    "no LLM server detected on localhost (probed Ollama 11434, vLLM 8000, llama.cpp 8080, \
                     TGI 8080/3000, LM Studio 1234, SGLang 30000). Start it, or pass --upstream URL"
                ),
            }
        }
        (None, false) => bail!("specify --upstream URL or --detect"),
    };

    if let Some(w) = &args.webhook {
        check_url("webhook", w, false)?;
    }

    // 2. paths
    let config_path = std::path::absolute(
        args.out
            .clone()
            .unwrap_or_else(|| default_new_config_path(root)),
    )?;
    let data_dir = std::path::absolute(
        args.data_dir
            .clone()
            .unwrap_or_else(|| default_data_dir(root)),
    )?;
    let base = config_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let secrets_dir = base.join("secrets");
    let plan = Plan {
        canary_path: base.join("canary.txt"),
        key_file: secrets_dir.join("client-api-key"),
        admin_file: secrets_dir.join("admin-token"),
        auditor_file: secrets_dir.join("auditor-token"),
        config_path,
        data_dir,
        secrets_dir,
    };

    if !args.force && !args.print {
        let existing: Vec<_> = [
            &plan.config_path,
            &plan.canary_path,
            &plan.key_file,
            &plan.admin_file,
        ]
        .into_iter()
        .chain(enterprise.then_some(&plan.auditor_file))
        .filter(|p| p.exists())
        .map(|p| p.display().to_string())
        .collect();
        if !existing.is_empty() {
            bail!(
                "refusing to overwrite existing file(s): {}. Re-run with --force to replace them \
                 (this rotates the API key and admin token)",
                existing.join(", ")
            );
        }
    }

    // 3. secrets + config, validated before anything is written
    let api_key = random_token("sk-shield-");
    let admin_token = random_token("shield-admin-");
    let key_hash = shield_proxy::hash_key(&api_key);
    let admin_hash = shield_proxy::hash_key(&admin_token);
    let auditor_token = enterprise.then(|| random_token("shield-auditor-"));
    let auditor_hash = auditor_token.as_deref().map(shield_proxy::hash_key);
    let expires_at = datetime::format_rfc3339(admin_token_expiry(UtcDateTime::now()));
    let spec = ConfigSpec {
        generator: "shield init",
        listen: args.listen,
        admin: args.admin,
        tls: args.tls_cert.as_deref().zip(args.tls_key.as_deref()),
        upstream: &upstream,
        flavor: upstream_flavor(&kind),
        shadow: args.shadow,
        client_key_hash: Some(&key_hash),
        admin_hash: &admin_hash,
        canary_path: &plan.canary_path,
        data_dir: &plan.data_dir,
        webhook: args
            .webhook
            .as_deref()
            .map(|w| (w, args.webhook_secret.as_deref())),
        ip_allow: &[],
    };
    let yaml = render(
        &spec,
        auditor_hash
            .as_deref()
            .map(|auditor_hash| Enterprise {
                auditor_hash,
                expires_at: &expires_at,
            })
            .as_ref(),
    );
    let cfg = Config::from_yaml_str(&yaml).map_err(|e| {
        anyhow::anyhow!("generated configuration is invalid (bug or bad flag): {e}")
    })?;
    let mut warnings = cfg.warnings();
    warnings.retain(|w| !w.contains("TLS is disabled") || args.tls_cert.is_none());
    if enterprise && args.tls_cert.is_none() {
        warnings.push(
            "TLS must be terminated in front of Shield (a TLS proxy on this host): \
             --profile enterprise wrote no tls section"
                .into(),
        );
    }

    Ok(Prepared {
        plan,
        upstream,
        kind,
        detected,
        enterprise,
        cfg,
        yaml,
        warnings,
        expires_at,
        api_key,
        admin_token,
        auditor_token,
    })
}

/// Writes a prepared configuration, all or nothing: the data and
/// `secrets/` directories are created, then every file (canary, client
/// key, admin and auditor tokens, the configuration) is written and synced
/// under a temporary name in its directory before the first one is
/// renamed into place, the configuration last. A failure while writing
/// (a full disk, a directory or a link in the way) therefore replaces
/// nothing: an existing installation keeps secrets that match its
/// configuration, and a first installation can simply be run again.
pub fn write(p: &Prepared) -> anyhow::Result<()> {
    let plan = &p.plan;
    ensure_dir(&plan.data_dir, 0o700)?;
    ensure_dir(&plan.secrets_dir, 0o700)?;
    let mut files: Vec<(&Path, String)> = vec![
        (&plan.canary_path, new_canary_file()),
        (&plan.key_file, format!("{}\n", p.api_key)),
        (&plan.admin_file, format!("{}\n", p.admin_token)),
    ];
    if let Some(t) = &p.auditor_token {
        files.push((&plan.auditor_file, format!("{t}\n")));
    }
    files.push((&plan.config_path, p.yaml.clone()));
    let staged = files
        .iter()
        .map(|(path, text)| crate::fsafe::stage_private(path, text.as_bytes()))
        .collect::<anyhow::Result<Vec<_>>>()?;
    for s in staged {
        s.commit()?;
    }
    // Re-load from disk: this is what the service will do.
    crate::fsafe::load_config(&plan.config_path).context("written configuration failed to load")?;
    Ok(())
}

pub fn run(args: InitArgs) -> anyhow::Result<()> {
    let root = is_root();
    let prepared = prepare(&args)?;
    let Prepared {
        plan,
        upstream,
        kind,
        detected,
        enterprise,
        cfg,
        yaml,
        warnings,
        expires_at,
        api_key,
        admin_token,
        ..
    } = &prepared;
    let (detected, enterprise) = (*detected, *enterprise);

    // 4. systemd unit text
    let unit = args
        .systemd
        .then(|| render_unit(&unit_exe(), &plan.config_path, &plan.data_dir))
        .transpose()?;

    // 5. client-facing endpoints
    let scheme = if args.tls_cert.is_some() {
        "https"
    } else {
        "http"
    };
    let port = args.listen.port();
    let local_url = format!("{scheme}://127.0.0.1:{port}");
    let net_ip = if args.listen.ip().is_unspecified() {
        primary_ip()
    } else if args.listen.ip().is_loopback() {
        None
    } else {
        Some(args.listen.ip())
    };
    let net_url = net_ip.map(|ip| format!("{scheme}://{ip}:{port}"));
    let client_base = format!("{}/v1", net_url.as_deref().unwrap_or(&local_url));

    if args.print {
        print!("{yaml}");
        if enterprise {
            for w in warnings {
                eprintln!("warning: {w}");
            }
            eprintln!(
                "# dry run: nothing written. Secret values are never shown for the enterprise \
                 profile; run without --print to write them to 0600 files."
            );
            return Ok(());
        }
        // Secret values go to a terminal only, never to logs or pipes
        // (stderr of a CI job or a script is usually captured).
        if std::io::stderr().is_terminal() {
            eprintln!(
                "# dry run: nothing written. Client API key for this config (shown once): {api_key}\n\
                 # admin token: {admin_token}"
            );
        } else {
            eprintln!(
                "# dry run: nothing written. The client API key and admin token are shown only \
                 on a terminal; run without --print to write them to 0600 files."
            );
        }
        return Ok(());
    }

    // 6. write
    write(&prepared)?;

    let mut unit_path: Option<String> = None;
    let mut notes: Vec<String> = Vec::new();
    if let Some(unit) = &unit {
        if root {
            if !run_ok("id", &["-u", "shield"]) {
                if run_ok(
                    "useradd",
                    &[
                        "--system",
                        "--no-create-home",
                        "--shell",
                        "/usr/sbin/nologin",
                        "shield",
                    ],
                ) {
                    notes.push("created system user 'shield'".into());
                } else {
                    notes.push("could not create user 'shield'; run: useradd --system --no-create-home --shell /usr/sbin/nologin shield".into());
                }
            }
            for p in [&plan.config_path, &plan.canary_path] {
                run_ok("chown", &["shield:shield", &p.to_string_lossy()]);
            }
            run_ok(
                "chown",
                &["-R", "shield:shield", &plan.data_dir.to_string_lossy()],
            );
            write_private(Path::new(SYSTEMD_PATH), unit)?;
            set_mode(Path::new(SYSTEMD_PATH), 0o644)?;
            unit_path = Some(SYSTEMD_PATH.into());
        } else {
            notes.push(format!(
                "not root: systemd unit not installed; save the unit below as {SYSTEMD_PATH}"
            ));
        }
    }

    // 7. next commands
    let cfg_s = plan.config_path.to_string_lossy().into_owned();
    let mut next = Vec::new();
    // Media inspection models are not downloaded unless asked: say how.
    if crate::preflight::media_problem(cfg, crate::preflight::MediaCheck::Files).is_some() {
        let dir = cfg.media_models_dir();
        let files = shield_media::models::required_for(&shield_proxy::inspect_config(cfg));
        next.push(format!("shield models fetch --dir {}", dir.display()));
        notes.push(format!(
            "media inspection needs its models (OCR and the speech model, {} in {} files, \
             SHA-256 verified): run `shield models fetch --dir {}` before starting Shield \
             (air-gapped: --from DIR); until then images, audio and scanned documents are \
             refused (text and text-based documents work)",
            crate::models::human_size(shield_media::models::total_size(&files)),
            files.len(),
            dir.display()
        ));
    }
    // The compliance check needs no running Shield: it comes before the start.
    let compliance = format!("shield doctor --compliance --config {cfg_s}");
    if enterprise {
        next.push(compliance.clone());
        notes.push(format!(
            "the admin and auditor tokens expire at {expires_at}: replace them before that date"
        ));
    }
    if unit_path.is_some() {
        next.push("systemctl daemon-reload && systemctl enable --now shield".to_string());
    } else {
        next.push(format!("shield --config {cfg_s}"));
    }
    next.push(format!(
        "SHIELD_API_KEY=$(cat {}) shield doctor --config {cfg_s} --self-test",
        plan.key_file.display()
    ));
    let mut advice = vec![format!(
        "Make Shield the only way in: {}. Firewall the LLM server port so only Shield can reach it.",
        kind_hint(kind)
    )];
    if args.tls_cert.is_none() && !args.listen.ip().is_loopback() {
        advice.push(
            "TLS is off: put Shield behind a TLS terminator or pass --tls-cert/--tls-key.".into(),
        );
    }

    if args.json {
        let mut summary = json!({
            "config_path": cfg_s,
            "data_dir": plan.data_dir,
            "canary_file": plan.canary_path,
            "mode": if args.shadow { "shadow" } else { "enforce" },
            "listen": {
                "address": args.listen.to_string(),
                "tls": args.tls_cert.is_some(),
                "local_url": local_url,
                "network_url": net_url,
                "openai_base_url": client_base,
            },
            "admin": { "address": args.admin.to_string(), "token_file": plan.admin_file },
            "upstream": { "url": upstream, "kind": kind, "detected": detected, "flavor": cfg.upstream.flavor },
            "client_api_key_file": plan.key_file,
            "systemd": { "requested": args.systemd, "unit_path": unit_path, "unit": if unit_path.is_none() { unit.clone() } else { None } },
            "warnings": warnings,
            "notes": notes,
            "advice": advice,
            "next_commands": next,
        });
        if enterprise {
            summary["profile"] = json!("enterprise");
            summary["auditor_token_file"] = json!(plan.auditor_file);
            summary["admin_tokens_expire_at"] = json!(expires_at);
            summary["next_step"] = json!(compliance);
        }
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }

    println!("LLM Shield initialized.");
    if enterprise {
        println!("  profile:   enterprise");
    }
    println!("  config:    {cfg_s} (0600)");
    println!("  data dir:  {} (0700)", plan.data_dir.display());
    println!(
        "  upstream:  {upstream} ({})",
        if detected {
            format!("detected {kind}")
        } else {
            kind.clone()
        }
    );
    println!(
        "  mode:      {}",
        if args.shadow {
            "shadow (record only)"
        } else {
            "enforce"
        }
    );
    println!("  listen:    {} -> {client_base}", args.listen);
    println!("  admin:     {} (token hash stored)", args.admin);
    println!();
    // Secret values go to the terminal only, never to logs or pipes.
    let tty = std::io::stdout().is_terminal();
    println!("Client API key: {} (mode 0600)", plan.key_file.display());
    println!("Admin token:    {} (mode 0600)", plan.admin_file.display());
    if enterprise {
        println!(
            "Auditor token:  {} (mode 0600)",
            plan.auditor_file.display()
        );
    }
    // The enterprise profile shows no secret value, not even on a terminal.
    if tty && !enterprise {
        println!("  client API key: {api_key}");
        println!("  admin token:    {admin_token}");
    }
    println!();
    println!("Point clients at Shield instead of the LLM server:");
    println!(
        "  OpenAI SDK: base_url=\"{client_base}\", api_key=<contents of {}>",
        plan.key_file.display()
    );
    println!(
        "  curl {client_base}/chat/completions -H \"Authorization: Bearer $(cat {})\" -H 'Content-Type: application/json' -d '{{\"model\":\"MODEL\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}]}}'",
        plan.key_file.display()
    );
    println!();
    for a in &advice {
        println!("! {a}");
    }
    for n in &notes {
        println!("note: {n}");
    }
    for w in warnings {
        eprintln!("warning: {w}");
    }
    println!();
    if enterprise {
        println!("Next step: {compliance}");
        println!();
    }
    println!("Next:");
    for n in &next {
        println!("  {n}");
    }
    if let (Some(unit), None) = (&unit, &unit_path) {
        println!("\n--- {SYSTEMD_PATH} ---\n{unit}");
    }
    Ok(())
}

/// `expires_at` of a new enterprise admin token: whole seconds, a year on.
fn admin_token_expiry(now: UtcDateTime) -> UtcDateTime {
    let ms = datetime::unix_millis(now);
    let now = datetime::from_unix_millis(ms - ms.rem_euclid(1000)).unwrap_or(now);
    datetime::saturating_add(now, SignedDuration::days(ADMIN_TOKEN_DAYS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_unit_refuses_paths_the_sandbox_hides() {
        let ok = |exe: &str| {
            render_unit(
                Path::new(exe),
                Path::new("/etc/shield/shield.yaml"),
                Path::new("/var/lib/shield"),
            )
        };
        let unit = ok("/usr/local/bin/shield").unwrap();
        assert!(unit.contains("ExecStart=/usr/local/bin/shield --config /etc/shield/shield.yaml"));
        let unit = ok("/opt/shield/bin/shield").unwrap();
        assert!(unit.contains("ExecStart=/opt/shield/bin/shield "), "{unit}");
        for hidden in [
            "/home/alice/.local/bin/shield",
            "/root/.cargo/bin/shield",
            "/tmp/shield",
            "/var/tmp/x/shield",
            "/run/user/1000/shield",
        ] {
            let err = ok(hidden).unwrap_err().to_string();
            assert!(
                err.contains("203/EXEC") && err.contains("/usr/local/bin/shield"),
                "{err}"
            );
        }
        // "/homeland" is not "/home".
        assert!(ok("/homeland/shield").is_ok());
        let err = render_unit(
            Path::new("/usr/local/bin/shield"),
            Path::new("/home/alice/shield.yaml"),
            Path::new("/var/lib/shield"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("--out /etc/shield/shield.yaml"), "{err}");
        let err = render_unit(
            Path::new("/usr/local/bin/shield"),
            Path::new("/etc/shield/shield.yaml"),
            Path::new("/tmp/data"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("--data-dir"), "{err}");
    }

    /// The paths are pasted into `ExecStart=` and `ReadWritePaths=`: a
    /// newline would add a directive (`ExecStartPre=+...` runs as root),
    /// whitespace splits the command line or the path list, and systemd
    /// expands `%` specifiers and `$VAR` there. Such paths are refused.
    #[test]
    fn systemd_unit_refuses_paths_it_cannot_quote() {
        let unit = |exe: &str, config: &str, data: &str| {
            render_unit(Path::new(exe), Path::new(config), Path::new(data))
        };
        let ok = (
            "/usr/local/bin/shield",
            "/etc/shield/shield.yaml",
            "/var/lib/shield",
        );
        for (exe, config, data) in [
            (ok.0, ok.1, "/var/lib/shield\nExecStartPre=+/bin/sh -c id"),
            (ok.0, "/etc/shield/a b.yaml", ok.2),
            ("/opt/my tools/shield", ok.1, ok.2),
            (ok.0, "/etc/shield/%h.yaml", ok.2),
            (ok.0, "/etc/shield/${HOME}.yaml", ok.2),
            (ok.0, ok.1, "/var/lib/shield;x"),
            (ok.0, "/etc/shield/a\"b.yaml", ok.2),
            (ok.0, ok.1, "/var/lib/sh\\ield"),
            (ok.0, ok.1, "/var/lib/shield\t"),
        ] {
            let err = match unit(exe, config, data) {
                Ok(u) => panic!("accepted {exe:?} {config:?} {data:?}:\n{u}"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains("--systemd"), "{err}");
        }
        let u = unit(
            "/opt/shield-1.2_x/bin/shield",
            "/etc/shield/prod.v2.yaml",
            "/srv/shield@a+b",
        )
        .unwrap();
        assert!(
            u.contains("ExecStart=/opt/shield-1.2_x/bin/shield --config /etc/shield/prod.v2.yaml ")
        );
        assert!(u.contains("ReadWritePaths=/srv/shield@a+b\n"), "{u}");
    }

    fn args(dir: &Path, force: bool) -> InitArgs {
        InitArgs {
            upstream: Some("http://127.0.0.1:1".into()),
            detect: false,
            detect_ports: Vec::new(),
            listen: "127.0.0.1:8443".parse().unwrap(),
            admin: "127.0.0.1:9000".parse().unwrap(),
            out: Some(dir.join("shield.yaml")),
            data_dir: Some(dir.join("data")),
            shadow: false,
            webhook: None,
            webhook_secret: None,
            tls_cert: None,
            tls_key: None,
            force,
            systemd: false,
            json: true,
            print: false,
            profile: Profile::Default,
        }
    }

    /// `shield init --force` that cannot write the configuration replaces
    /// nothing: the secrets keep matching the configuration that runs.
    /// (Before, the client key and admin token were rotated first and the
    /// configuration with their new hashes was then not written.)
    #[test]
    fn init_writes_all_files_or_none() {
        let dir = tempfile::tempdir().unwrap();
        run(args(dir.path(), false)).unwrap();
        let secrets = [
            "secrets/admin-token",
            "secrets/client-api-key",
            "canary.txt",
        ];
        let read = |f: &str| std::fs::read_to_string(dir.path().join(f)).unwrap();
        let before: Vec<String> = secrets.iter().map(|f| read(f)).collect();
        let config = read("shield.yaml");
        // The configuration cannot be replaced (a directory took its place).
        let yaml = dir.path().join("shield.yaml");
        std::fs::remove_file(&yaml).unwrap();
        std::fs::create_dir(&yaml).unwrap();
        assert!(run(args(dir.path(), true)).is_err());
        let after: Vec<String> = secrets.iter().map(|f| read(f)).collect();
        assert_eq!(
            before, after,
            "secrets were replaced without the configuration"
        );
        std::fs::remove_dir(&yaml).unwrap();
        std::fs::write(&yaml, &config).unwrap();
        // No temporary file is left behind.
        for d in [dir.path().to_path_buf(), dir.path().join("secrets")] {
            for e in std::fs::read_dir(d).unwrap() {
                let n = e.unwrap().file_name().into_string().unwrap();
                assert!(!n.ends_with(".tmp"), "{n}");
            }
        }
        // A forced re-run that can write rotates everything together.
        run(args(dir.path(), true)).unwrap();
        let cfg = Config::load(&yaml).unwrap();
        let admin = read("secrets/admin-token");
        assert_ne!(admin, before[0]);
        assert_eq!(
            cfg.admin.tokens[0].sha256,
            shield_proxy::hash_key(admin.trim())
        );
    }

    #[test]
    fn base64url_matches_known_vectors() {
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
        assert_eq!(random_token("x-").len(), 2 + 43);
    }

    #[test]
    fn host_port_parsing() {
        assert_eq!(
            split_host_port("http://127.0.0.1:8000/v1"),
            Some(("127.0.0.1".into(), 8000))
        );
        assert_eq!(
            split_host_port("https://Model.corp"),
            Some(("model.corp".into(), 443))
        );
        assert_eq!(
            split_host_port("http://[::1]:11434"),
            Some(("::1".into(), 11434))
        );
        assert!(host_is_loopback("localhost") && host_is_loopback("::1"));
        assert!(!host_is_loopback("10.0.0.2"));
    }

    #[test]
    fn probe_markers_are_strict() {
        use serde_json::json;
        assert!(is_ollama_version(&json!({"version": "0.5.1"})));
        assert!(!is_ollama_version(&json!({"versions": []})));
        assert!(!is_ollama_version(&json!("version")));
        assert!(is_openai_model_list(
            &json!({"object": "list", "data": [{"id": "m", "object": "model"}]})
        ));
        assert!(is_openai_model_list(&json!({"object": "list", "data": []})));
        assert!(!is_openai_model_list(&json!({"data": [{"id": "m"}]})));
        assert!(!is_openai_model_list(
            &json!({"object": "list", "data": "x"})
        ));
        assert!(!is_openai_model_list(
            &json!({"object": "list", "data": [{"name": "m"}]})
        ));
        assert!(is_llamacpp_props(
            &json!({"default_generation_settings": {}, "total_slots": 1})
        ));
        assert!(!is_llamacpp_props(&json!({"status": "ok"})));
        assert!(is_tgi_info(&json!({"model_id": "m", "version": "2.0"})));
        assert!(!is_tgi_info(&json!({"model_id": "m"})));
    }

    #[test]
    fn url_checks_and_redaction() {
        assert!(check_url("u", "http://127.0.0.1:8000", true).is_ok());
        assert!(check_url("u", "https://h.example/v1/", true).is_ok());
        for bad in [
            "http://127.0.0.1:8000\nx: y",
            "http://h/a b",
            "http://user:pw@h",
            "http://user@h",
            "ftp://h",
            "http://",
            "not a url",
            "http://h/?q=1",
        ] {
            assert!(check_url("u", bad, true).is_err(), "{bad:?}");
        }
        assert!(check_url("a", "https://h/x?token=1", false).is_ok());
        assert_eq!(
            redact_url("https://hooks.slack.com/services/T0/B0/xyz"),
            "https://hooks.slack.com/services/***"
        );
        assert_eq!(
            redact_url("http://u:p@10.0.0.1:8000/v1?key=s"),
            "http://***@10.0.0.1:8000/v1?***"
        );
        assert_eq!(
            redact_url("https://h.example/hook"),
            "https://h.example/hook"
        );
    }

    #[test]
    fn quoting_escapes_interpolation() {
        assert_eq!(q("a$b\"c"), "\"a$$b\\\"c\"");
    }

    #[test]
    fn detected_ollama_writes_the_ollama_flavor() {
        let render = |kind: &str| {
            let yaml = render_config(&ConfigSpec {
                generator: "test",
                listen: "127.0.0.1:8443".parse().unwrap(),
                admin: "127.0.0.1:9000".parse().unwrap(),
                tls: None,
                upstream: "http://127.0.0.1:11434",
                flavor: upstream_flavor(kind),
                shadow: false,
                client_key_hash: None,
                admin_hash: &"0".repeat(64),
                canary_path: Path::new("/tmp/canary.txt"),
                data_dir: Path::new("/tmp/data"),
                webhook: None,
                ip_allow: &[],
            });
            let cfg = Config::from_yaml_str(&yaml).unwrap();
            (yaml, cfg.upstream.flavor)
        };
        let (yaml, flavor) = render("ollama");
        assert_eq!(flavor, shield_config::UpstreamFlavor::Ollama);
        assert!(
            yaml.contains("upstream:\n  url: \"http://127.0.0.1:11434\"\n  flavor: \"ollama\""),
            "{yaml}"
        );
        for other in [
            "vllm",
            "llama.cpp",
            "tgi",
            "lmstudio",
            "sglang",
            "unspecified",
        ] {
            let (yaml, flavor) = render(other);
            assert_eq!(flavor, shield_config::UpstreamFlavor::Openai, "{other}");
            assert!(!yaml.contains("flavor"), "{other}: {yaml}");
        }
    }
}

#[cfg(test)]
mod port_scan_tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue\n   0: 0100007F:1F40 00000000:0000 0A 00000000:00000000\n   1: 0100007F:D431 0100007F:1F40 01 00000000:00000000\n";
        assert_eq!(parse_proc_net_tcp(text), vec![8000]);
    }

    #[test]
    fn parses_lsof() {
        let text = "p123\nf5\nn*:8000\np456\nf7\nn[::1]:8080\nn127.0.0.1:11434\n";
        assert_eq!(parse_lsof(text), vec![8000, 8080, 11434]);
    }
}
