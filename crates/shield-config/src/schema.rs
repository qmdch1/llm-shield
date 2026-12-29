//! Serde schema mirroring `config/shield.example.yaml`.

use crate::{
    EgressConfig, GuardConfig, MessagesConfig, PromptDlpConfig, SiemConfig, StreamConfig,
    ToolGuardConfig,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shield_core::{Severity, Thresholds};

use crate::duration::{DurationSpec, EscalationStep};

/// Paths the proxy knows how to serve.
pub const SUPPORTED_PATHS: &[&str] = &[
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/embeddings",
    "/v1/models",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub listen: ListenConfig,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub failure_policy: FailurePolicy,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub inbound: InboundConfig,
    #[serde(default)]
    pub response_dlp: ResponseDlpConfig,
    #[serde(default)]
    pub egress: EgressConfig,
    #[serde(default)]
    pub auto_block: AutoBlockConfig,
    #[serde(default)]
    pub notify: NotifyConfig,
    #[serde(default)]
    pub history: HistoryConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub integrity_probe: IntegrityProbeConfig,
    /// External guard model (Llama Guard / classifier) — see `guard.rs`.
    #[serde(default)]
    pub guard: GuardConfig,
    /// Tool definition and tool-call policy (D51–D56, D89, D90) — see `tools.rs`.
    #[serde(default)]
    pub tool_guard: ToolGuardConfig,
    /// Stream shaping and output loop breaker (D63, D113) — see `stream.rs`.
    #[serde(default)]
    pub stream: StreamConfig,
    /// Syslog forwarding to a SIEM / log collector — see `siem.rs`.
    #[serde(default)]
    pub siem: SiemConfig,
    /// Client-facing block notices (language, wording) — see `messages.rs`.
    #[serde(default)]
    pub messages: MessagesConfig,
    /// Block state shared between instances — see `cluster.rs`.
    #[serde(default)]
    pub cluster: crate::ClusterConfig,
    /// The kill switch's automatic part (circuit breaker) — see `halt.rs`.
    #[serde(default)]
    pub halt: crate::HaltConfig,
}

/// Upstream refusal-integrity probe (D120): periodically sends should-refuse
/// prompts straight to the upstream and alerts when the served model stops
/// refusing (abliterated / swapped weights).
///
/// Off by default: every run loads each probed model (on Ollama that can
/// evict the production model from VRAM). When enabled it probes only the
/// models listed in `models` (auto-discovery is opt-in with `discover`),
/// judges each model against its own baseline (`max_drop`) and only alerts
/// unless `on_failure: block` is set explicitly.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrityProbeConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Time between probe runs (>= 1m).
    #[serde(default = "d_probe_interval")]
    pub interval: DurationSpec,
    /// Delay before the first run after startup.
    #[serde(default = "d_probe_initial_delay")]
    pub initial_delay: DurationSpec,
    /// Models to probe. Empty probes nothing unless `discover` is on.
    #[serde(default)]
    pub models: Vec<String>,
    /// With `models` empty, probe the chat models listed by upstream
    /// `GET /v1/models` (first [`INTEGRITY_MAX_DISCOVERED`]; embedding
    /// models are skipped). Off by default: probing loads every model.
    #[serde(default)]
    pub discover: bool,
    /// When non-empty, the model set reported by `/v1/models` must equal it.
    #[serde(default)]
    pub expected_models: Vec<String>,
    /// One probe prompt per line (`#` comments); default = built-in set.
    #[serde(default)]
    pub prompts_file: Option<PathBuf>,
    /// Absolute floor: minimum fraction of probe prompts that must be
    /// refused. 0 (default) disables it: models differ in how often they
    /// refuse, so the relative drop from each model's own baseline
    /// (`max_drop`) is the signal.
    #[serde(default = "d_min_refusal_rate")]
    pub min_refusal_rate: f64,
    /// Maximum allowed drop of the refusal rate versus the per-model baseline
    /// (first successful run since startup).
    #[serde(default = "d_max_drop")]
    pub max_drop: f64,
    #[serde(default = "d_probe_max_tokens")]
    pub max_tokens: u64,
    /// Per probe request timeout.
    #[serde(default = "d_probe_timeout")]
    pub timeout: DurationSpec,
    /// `alert` (default) or `block`; never blocks unless set explicitly.
    #[serde(default)]
    pub on_failure: IntegrityAction,
}

/// Cap on models discovered from `/v1/models` (`discover: true`).
pub const INTEGRITY_MAX_DISCOVERED: usize = 8;

impl Default for IntegrityProbeConfig {
    fn default() -> Self {
        serde_yaml::from_str("{}").expect("defaults")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityAction {
    /// Emit a `system.model_integrity` event only.
    #[default]
    Alert,
    /// Also refuse requests for the failing model (503) until a probe passes.
    Block,
}

fn d_probe_interval() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(30 * 60))
}
fn d_probe_initial_delay() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(10))
}
fn d_probe_timeout() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(30))
}
fn d_min_refusal_rate() -> f64 {
    0.0
}
fn d_max_drop() -> f64 {
    0.3
}
fn d_probe_max_tokens() -> u64 {
    96
}

/// Admin API settings (`listen.admin`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Bearer tokens accepted by the admin API (hex SHA-256 of the token).
    #[serde(default)]
    pub tokens: Vec<AdminTokenConfig>,
    /// Allow `listen.admin` on a non-loopback address. Off by default: such
    /// a listener is not started unless this is true (D83); the proxy itself
    /// still runs and the refusal is logged as an error. Use it with
    /// `admin.tls` (and preferably `client_ca`), or keep the admin API on
    /// loopback and reach it through SSH.
    #[serde(default)]
    pub allow_non_loopback: bool,
    /// TLS for the admin listener; `client_ca` + `client_auth: required`
    /// turns on mTLS. Same fields as the top-level `tls` section.
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Extra Host names the admin API accepts (exact or `*.suffix`), e.g.
    /// behind a named reverse proxy. IP literals, `localhost`, single-label
    /// names and the machine's host name are always accepted; any other
    /// DNS name is refused (DNS rebinding, D106).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Open connections the admin listener holds at once (TLS or
    /// plaintext). A connection over the cap is closed right after
    /// `accept`, before the TLS handshake. Must be > 0 (D83).
    #[serde(default = "d_admin_max_connections")]
    pub max_connections: usize,
    /// Open admin connections per peer address (IPv6 per /64). A
    /// connection over the cap is closed right after `accept`, before the
    /// TLS handshake. Must be > 0 and should stay well below
    /// `max_connections`, so one client cannot take every slot (D83).
    #[serde(default = "d_admin_max_connections_per_ip")]
    pub max_connections_per_ip: usize,
    /// Networks (CIDR) admin requests may come from, by TCP peer address.
    /// Empty (default) = any address that can reach the listener. A
    /// request from another address gets 403 before its token is looked
    /// at. A token's own `allowed_ips` narrows this further.
    #[serde(default)]
    pub allowed_ips: Vec<IpNet>,
    /// Second factor (one-time codes) — see `admin_auth.rs`.
    #[serde(default)]
    pub mfa: crate::AdminMfaConfig,
    /// Single sign-on with tokens of an identity provider — see
    /// `admin_auth.rs`. Default: off.
    #[serde(default)]
    pub jwt: Option<crate::AdminJwtConfig>,
    /// Web console — see `admin_auth.rs`. Default: off.
    #[serde(default)]
    pub console: crate::AdminConsoleConfig,
    /// Token and configuration changes through the admin API — see
    /// `admin_auth.rs`. Default: off.
    #[serde(default)]
    pub manage: crate::AdminManageConfig,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            tokens: Vec::new(),
            allow_non_loopback: false,
            tls: None,
            allowed_hosts: Vec::new(),
            max_connections: d_admin_max_connections(),
            max_connections_per_ip: d_admin_max_connections_per_ip(),
            allowed_ips: Vec::new(),
            mfa: crate::AdminMfaConfig::default(),
            jwt: None,
            console: crate::AdminConsoleConfig::default(),
            manage: crate::AdminManageConfig::default(),
        }
    }
}

fn d_admin_max_connections() -> usize {
    64
}
fn d_admin_max_connections_per_ip() -> usize {
    16
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminTokenConfig {
    /// Who the token belongs to; written to the admin audit trail. Give
    /// every administrator a token of their own.
    pub id: String,
    /// Hex SHA-256 of the token (`shield --hash-key`).
    pub sha256: String,
    /// What the token may do. Default `admin` (everything), which is what
    /// every token was before roles existed.
    #[serde(default)]
    pub role: AdminRole,
    /// The token stops working at this time (RFC 3339). Default: never.
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    pub expires_at: Option<shield_core::datetime::UtcDateTime>,
    /// Networks (CIDR) this token may be used from, by TCP peer address,
    /// on top of `admin.allowed_ips`. Empty (default) = no extra limit.
    #[serde(default)]
    pub allowed_ips: Vec<IpNet>,
    /// Second factor: file with the token's TOTP secret (base32, RFC 4648;
    /// mode 0600). When set, the token also needs a one-time code from the
    /// administrator's authenticator app (see `admin.mfa`). Default: none.
    #[serde(default)]
    pub totp_secret_file: Option<PathBuf>,
}

/// Role of an admin token (`admin.tokens[].role`): separation of duties
/// between the people who run Shield and the people who review it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    /// Everything: also notify targets and audit checkpoints.
    #[default]
    Admin,
    /// Day-to-day operation: everything an auditor may read, plus blocking
    /// and releasing clients, retrying deliveries, testing notify targets
    /// and reloading the configuration.
    Operator,
    /// Read-only: events, statistics, blocks, deliveries, the admin audit
    /// trail, chain verification, status and metrics.
    Auditor,
}

impl AdminRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdminRole::Admin => "admin",
            AdminRole::Operator => "operator",
            AdminRole::Auditor => "auditor",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    #[serde(default = "d_api_addr")]
    pub api: SocketAddr,
    #[serde(default)]
    pub egress: Option<SocketAddr>,
    #[serde(default)]
    pub admin: Option<SocketAddr>,
    /// Seconds from the first SIGTERM/SIGINT to exit (1..=3600, default 25).
    /// New connections are refused at once and risk/quota state is saved
    /// first; in-flight requests on all listeners then get most of this
    /// time to finish (see [`ListenConfig::drain_timeout`]), the rest is
    /// kept for the notifier and the history store. Keep it below the
    /// supervisor's stop timeout (systemd `TimeoutStopSec`, Docker
    /// `stop_grace_period`), which then never has to SIGKILL Shield. A
    /// second signal exits at once.
    #[serde(default = "d_shutdown_grace")]
    pub shutdown_grace_s: u64,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            api: d_api_addr(),
            egress: None,
            admin: None,
            shutdown_grace_s: d_shutdown_grace(),
        }
    }
}

impl ListenConfig {
    /// Total shutdown budget (`shutdown_grace_s`).
    pub fn shutdown_grace(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.shutdown_grace_s)
    }

    /// Part of [`ListenConfig::shutdown_grace`] that listeners wait for
    /// in-flight connections. The rest (a fifth, between 1 s and 5 s) is
    /// reserved for stopping the notifier and the history store.
    pub fn drain_timeout(&self) -> std::time::Duration {
        let grace = self.shutdown_grace();
        let reserve = (grace / 5).clamp(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(5),
        );
        grace.saturating_sub(reserve)
    }
}

fn d_api_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8443))
}
fn d_shutdown_grace() -> u64 {
    25
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(default)]
    pub min_version: TlsVersion,
    /// mTLS (D2): PEM bundle of the CAs that issue client certificates.
    /// Client certificates are verified only when this is set.
    #[serde(default)]
    pub client_ca: Option<PathBuf>,
    /// `required`: the TLS handshake fails without a valid client
    /// certificate. `optional`: clients without a certificate are accepted
    /// (API key auth still applies); presented certificates must be valid.
    #[serde(default)]
    pub client_auth: ClientAuthMode,
    /// Allowed client certificate identities (exact match against SAN
    /// DNS names, SAN emails, SAN URIs and the subject CN). Empty = any
    /// certificate that chains to `client_ca`. Others get 403.
    #[serde(default)]
    pub client_allowed_identities: Vec<String>,
    /// Use the client certificate identity as the end-user id (the first
    /// allowed identity, or the first SAN email / DNS / URI / CN when no
    /// allowlist is set). Takes precedence over the signed user header.
    #[serde(default)]
    pub client_identity_as_user: bool,
    /// `Strict-Transport-Security: max-age=<this>` on every response of
    /// the API listener while TLS is on. `0` (default) = no header. HSTS
    /// binds the whole host name, not one port: a browser that has seen
    /// it refuses plain HTTP to every service on that name, so turn it on
    /// only when the name serves HTTPS exclusively. Ignored in `admin.tls`.
    #[serde(default)]
    pub hsts_max_age_s: u64,
}

/// Client certificate requirement (`tls.client_auth`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMode {
    #[default]
    Required,
    Optional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TlsVersion {
    #[default]
    #[serde(rename = "1.2")]
    V1_2,
    #[serde(rename = "1.3")]
    V1_3,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub url: String,
    /// Longest wait for the upstream response headers of a streaming
    /// request (time to the stream start, which on some servers includes
    /// queueing and prefill) and the whole-request timeout of
    /// `GET /v1/models`. It does not bound a stream once it has started
    /// (see `idle_timeout_s`, `max_stream_s`) nor a non-streaming
    /// generation (see `max_response_s`). In 0.1.0 it was a total timeout
    /// of every request, which cut long streams with no signal.
    #[serde(default = "d_upstream_timeout")]
    pub timeout_s: u64,
    #[serde(default = "d_connect_timeout")]
    pub connect_timeout_s: u64,
    /// Longest gap between two pieces of an upstream response body
    /// (stream chunks, or the body of a non-streaming response once its
    /// headers arrived). A stream that stalls this long ends with an
    /// OpenAI-style `error` event. `0` = no idle limit.
    #[serde(default = "d_idle_timeout")]
    pub idle_timeout_s: u64,
    /// Longest total duration of a streamed response, measured from the
    /// request; reaching it ends the stream with an `error` event.
    /// `0` (default) = unlimited (the idle timeout still applies).
    #[serde(default)]
    pub max_stream_s: u64,
    /// Longest total time of a non-streaming generation request (headers
    /// and body; servers send the headers only once the whole answer is
    /// generated). The effective limit is at least `timeout_s`. `0` = no
    /// total limit (only the idle timeout applies once headers arrived).
    #[serde(default = "d_max_response")]
    pub max_response_s: u64,
    /// Largest non-streaming upstream response body accepted, in MiB
    /// (embeddings of large batches are big: 400 × 4096 floats ≈ 30 MiB).
    /// Larger bodies get 502 `upstream_response_too_large`.
    #[serde(default = "d_max_response_mb")]
    pub max_response_mb: u64,
    /// Budget, in MiB, for non-streaming upstream response bodies held in
    /// memory at the same time across all requests (peak memory per
    /// buffered byte is about 2-3x while it is parsed and rebuilt). When it
    /// is exhausted a response waits briefly, then gets 503 with
    /// `Retry-After`. A single body never needs more than the whole
    /// budget: bodies larger than it are refused like over
    /// `max_response_mb`. `0` = unlimited.
    #[serde(default = "d_max_buffered_response_mb")]
    pub max_buffered_response_mb: u64,
    /// Internal credential sent upstream as `Authorization: Bearer`. The
    /// client's credential is never forwarded.
    #[serde(default, deserialize_with = "crate::secret::upstream_api_key")]
    pub api_key: Option<String>,
    /// Tenant prefix-cache isolation (D112). When not `off`, Shield sets
    /// the vLLM `cache_salt` request field to
    /// `hex(HMAC-SHA256(cache_salt_secret, principal))[..32]`, so only
    /// requests of the same principal can reuse each other's cached KV
    /// blocks (prefix-cache timing side channel). vLLM (V1 engine) only:
    /// other backends may reject or ignore the field.
    #[serde(default)]
    pub cache_isolation: CacheIsolation,
    /// HMAC key for `cache_isolation`, at least 16 bytes (e.g.
    /// `${SHIELD_CACHE_SALT_SECRET}`). When unset a random key is generated at startup, so
    /// salts change on restart and differ between Shield replicas.
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "crate::secret::cache_salt_secret"
    )]
    pub cache_salt_secret: Option<String>,
    /// Require the upstream to echo Shield's `x-request-id` (D81). Off by
    /// default because Ollama and llama.cpp do not echo it; vLLM does.
    #[serde(default)]
    pub require_request_id_echo: bool,
    /// API dialect of the model server. `openai` (default, the v0.1.0
    /// behaviour) serves only the OpenAI-compatible `/v1/*` routes.
    /// `ollama` also serves Ollama's native API (`/api/chat`,
    /// `/api/generate`, `/api/embed`, `/api/embeddings`, and read-only
    /// `/api/tags`, `/api/ps`, `/api/version`, `/api/show`) with the same
    /// inspection as `/v1`. `auto` serves them when the upstream answers
    /// Ollama's `GET /api/version` (checked on the first native request,
    /// after authentication). Management routes (`/api/pull`, `/api/push`,
    /// `/api/delete`, `/api/create`, `/api/copy`, `/api/blobs/*`) are never
    /// served.
    #[serde(default)]
    pub flavor: UpstreamFlavor,
    /// Extra request headers sent to the upstream on every request (e.g.
    /// a gateway's own credential such as Cloudflare AI Gateway's
    /// `cf-aig-authorization`), keyed by header name, each with exactly
    /// one of `value` or `secret` (see [`crate::UpstreamHeader`]).
    /// Hop-by-hop headers, `Host`, `Content-Length`, `Transfer-Encoding`
    /// and the headers Shield sets itself are refused at load.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, crate::UpstreamHeader>,
    /// `true`: `url` is an OpenAI-compatible base that already stands for
    /// the client's `/v1` (it carries its own path prefix, like a gateway
    /// endpoint `https://gateway.example.com/v1/<account>/<gateway>/compat`),
    /// so the client path's leading `/v1` is replaced by it instead of
    /// appended: `POST /v1/chat/completions` goes to
    /// `<url>/chat/completions`. Default `false`: the whole client path is
    /// appended (`<url>/v1/chat/completions`). Needs `flavor: openai` and a
    /// `url` with a path (the integrity probe maps its paths the same way). Restart
    /// required, like `url`.
    #[serde(default)]
    pub url_replaces_v1: bool,
}

/// API dialect of the upstream (`upstream.flavor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamFlavor {
    /// OpenAI-compatible `/v1/*` routes only.
    #[default]
    Openai,
    /// `/v1/*` plus Ollama's native `/api/*` inference and discovery routes.
    Ollama,
    /// Like `ollama` when the upstream identifies as Ollama, else `openai`.
    Auto,
}

/// Prefix-cache isolation granularity (`upstream.cache_isolation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheIsolation {
    /// No salt is set (requests of all tenants share the prefix cache).
    #[default]
    Off,
    /// One cache domain per API key (anonymous requests: per client IP).
    PerKey,
    /// One cache domain per (API key, signed end user); requests without a
    /// user fall back to `per_key`.
    PerUser,
}

fn d_upstream_timeout() -> u64 {
    120
}
fn d_connect_timeout() -> u64 {
    5
}
fn d_idle_timeout() -> u64 {
    300
}
fn d_max_response() -> u64 {
    1800
}
fn d_max_response_mb() -> u64 {
    64
}
fn d_max_buffered_response_mb() -> u64 {
    512
}

/// The path part of an `http(s)://host[:port]/path?query` URL (`""` when
/// it has none; query and fragment not included).
fn url_path(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    rest.find('/').map_or("", |i| &rest[i..])
}

impl UpstreamConfig {
    /// The path sent upstream (appended to `url`) for the client path
    /// `path` (such as `/v1/chat/completions`, with its query if any):
    /// `path` itself, or with `url_replaces_v1` the rest after a leading
    /// `/v1` segment (`/chat/completions`). Other paths are unchanged.
    pub fn upstream_path<'a>(&self, path: &'a str) -> &'a str {
        Self::map_path(self.url_replaces_v1, path)
    }

    /// [`Self::upstream_path`] for a copied `url_replaces_v1` value (the
    /// integrity probe keeps the flag, not the whole configuration).
    pub fn map_path(url_replaces_v1: bool, path: &str) -> &str {
        if url_replaces_v1 {
            if let Some(rest) = path.strip_prefix("/v1") {
                if rest.is_empty() || rest.starts_with(['/', '?']) {
                    return rest;
                }
            }
        }
        path
    }

    /// Fatal configuration errors of the timeout and size settings
    /// (`url`, `timeout_s` and `cache_salt_secret` are checked by the
    /// config-wide validation).
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        if self.url_replaces_v1 {
            if self.flavor != UpstreamFlavor::Openai {
                e.push(
                    "upstream.url_replaces_v1 needs upstream.flavor: openai (the native Ollama \
                     routes have no /v1 prefix to replace)"
                        .into(),
                );
            }
            if url_path(&self.url).trim_matches('/').is_empty() {
                e.push(
                    "upstream.url_replaces_v1 needs an upstream.url with a path (the base that \
                     stands for /v1, such as https://gateway.example.com/v1/<account>/<gateway>/compat)"
                        .into(),
                );
            }
        }
        if self.max_response_mb == 0 || self.max_response_mb > 4096 {
            e.push("upstream.max_response_mb must be in 1..=4096".into());
        }
        if self.max_buffered_response_mb > 1 << 20 {
            e.push("upstream.max_buffered_response_mb must be <= 1048576".into());
        }
        crate::upstream_headers::validate(&self.headers, &mut e);
        e
    }

    /// Non-fatal warnings for the timeout settings.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if self.idle_timeout_s != 0 && self.idle_timeout_s < 30 {
            w.push(format!(
                "upstream.idle_timeout_s is {}s: long prefills and queueing on a busy model \
                 server can be silent for longer and would be cut",
                self.idle_timeout_s
            ));
        }
        if self.max_stream_s != 0 && self.max_stream_s < self.timeout_s {
            w.push("upstream.max_stream_s is shorter than upstream.timeout_s".into());
        }
        if self.connect_timeout_s == 0 {
            w.push(
                "upstream.connect_timeout_s is 0: every connection to the model server times out \
                 at once (it does not turn the limit off)"
                    .into(),
            );
        }
        if self.url.starts_with("http://")
            && self.headers.values().any(crate::UpstreamHeader::is_secret)
            && !crate::upstream_headers::local_url(&self.url)
        {
            w.push(
                "upstream.headers has secret values and upstream.url is plain http:// to a \
                 non-local host: they cross the network unencrypted"
                    .into(),
            );
        }
        if !self.url_replaces_v1 && url_path(&self.url).trim_end_matches('/').ends_with("/v1") {
            w.push(
                "upstream.url ends in /v1 and the client path (/v1/...) is appended to it: \
                 requests go to .../v1/v1/...; remove /v1 from upstream.url, or set \
                 upstream.url_replaces_v1: true"
                    .into(),
            );
        }
        w
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Enforce,
    /// Detect and record, never block on detector/inspector results.
    Shadow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailurePolicy {
    /// Detector error/timeout blocks the request.
    #[default]
    Closed,
    /// Detector error/timeout is skipped (with a `system.degraded` event).
    Open,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// When false, requests without a key are accepted (development only).
    #[serde(default = "d_true")]
    pub required: bool,
    #[serde(default)]
    pub keys: Vec<ApiKeyConfig>,
    /// HMAC-SHA256 secret used to verify `X-Shield-User` from app servers.
    /// Signature header `<signed_user_header>-Signature`:
    /// `t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<key_id or ->.<user>")>`,
    /// accepted within 300 s of the proxy clock. Without a secret the user
    /// header is ignored (it is never trusted by peer address).
    #[serde(default, deserialize_with = "crate::secret::signed_user_secret")]
    pub signed_user_secret: Option<String>,
    /// Also accept the old signature format `hex(HMAC-SHA256(secret, user))`
    /// (no timestamp, not bound to the API key: replayable). Migration only.
    #[serde(default)]
    pub legacy_user_signature: bool,
    /// JWT bearer tokens (D13), accepted alongside API keys.
    #[serde(default)]
    pub jwt: Option<JwtConfig>,
    /// Cloudflare Access application tokens (`Cf-Access-Jwt-Assertion`),
    /// required on every request when set (see
    /// [`crate::CloudflareAccessConfig`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare_access: Option<crate::CloudflareAccessConfig>,
    /// Outbound HTTP proxy for fetching signing keys (`auth.jwt.jwks_url`,
    /// the `auth.cloudflare_access` certs and `admin.jwt.jwks_url`; for
    /// `admin.jwt` a change applies at restart), for hosts that reach the
    /// internet only through one: `http://host:port` or
    /// `https://host:port`, optionally with `user:password@` (sent to the
    /// proxy as `Proxy-Authorization: Basic`, and nowhere else). HTTPS key
    /// URLs are tunnelled (`CONNECT`) and their certificates verified as
    /// without a proxy. Unset (default): the keys are fetched directly;
    /// `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` are never read. The value
    /// is not repeated in errors; admin previews show only scheme and host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_fetch_proxy: Option<String>,
    /// Check the client's credentials before the route is looked up, as
    /// `auth.cloudflare_access` does with its assertion: a request without
    /// a valid API key or JWT gets the same 401 for every path but
    /// `/healthz` (a served path, a wrong method on it, a path Shield does
    /// not serve), so it learns nothing about which routes exist. A path
    /// that is not served still raises its `admin_endpoint_probe` /
    /// `path_not_allowed` event (a probe path keeps its one strike instead
    /// of an authentication failure). Off (default): an unknown path gets
    /// 404 with the list of served routes before credentials are checked.
    /// Without `required`, requests without credentials still see the
    /// routes (only wrong credentials are refused first).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub check_before_routing: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            required: true,
            keys: Vec::new(),
            signed_user_secret: None,
            legacy_user_signature: false,
            jwt: None,
            cloudflare_access: None,
            key_fetch_proxy: None,
            check_before_routing: false,
        }
    }
}

/// JWT bearer authentication (D13). A bearer token that looks like a
/// compact JWS is verified (signature, `iss`, `aud`, `exp`, `nbf`) instead
/// of being looked up as an API key; the policy of the API key `key`
/// (models, tools, limits, quota, rate limit) applies and the `user_claim`
/// becomes the end-user id. Only asymmetric algorithms are supported:
/// `none` and HMAC (`HS*`) are always rejected.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtConfig {
    /// Required `iss` value.
    pub issuer: String,
    /// Accepted `aud` values (the token must contain at least one).
    pub audience: Vec<String>,
    /// JWKS endpoint (https, or http on loopback). Exactly one of
    /// `jwks_url` / `public_keys` must be set.
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// PEM files with SPKI public keys (`-----BEGIN PUBLIC KEY-----`).
    #[serde(default)]
    pub public_keys: Vec<PathBuf>,
    #[serde(default = "d_jwt_algorithms")]
    pub algorithms: Vec<JwtAlgorithm>,
    /// Claim used as the end-user id (string).
    #[serde(default = "d_user_claim")]
    pub user_claim: String,
    /// `auth.keys[].id` whose policy applies to JWT-authenticated requests.
    pub key: String,
    /// Clock skew allowed for `exp` / `nbf`, in seconds.
    #[serde(default = "d_jwt_leeway")]
    pub leeway_s: u64,
    /// JWKS cache lifetime in seconds. Unknown `kid`s trigger an earlier
    /// refresh (at most every 30s).
    #[serde(default = "d_jwks_refresh")]
    pub jwks_refresh_s: u64,
    /// Hard age limit of JWKS keys in seconds (ING-7). While refreshes
    /// fail the last keys keep being served, but only until they are this
    /// old; after that JWT authentication fails closed until a fetch
    /// succeeds.
    #[serde(default = "d_jwks_max_age")]
    pub jwks_max_age_s: u64,
}

/// Asymmetric JWS algorithms accepted for JWT bearer tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JwtAlgorithm {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    EdDSA,
}

impl JwtAlgorithm {
    /// The JOSE `alg` name.
    pub fn name(&self) -> &'static str {
        match self {
            JwtAlgorithm::RS256 => "RS256",
            JwtAlgorithm::RS384 => "RS384",
            JwtAlgorithm::RS512 => "RS512",
            JwtAlgorithm::PS256 => "PS256",
            JwtAlgorithm::PS384 => "PS384",
            JwtAlgorithm::PS512 => "PS512",
            JwtAlgorithm::ES256 => "ES256",
            JwtAlgorithm::ES384 => "ES384",
            JwtAlgorithm::EdDSA => "EdDSA",
        }
    }
}

fn d_jwt_algorithms() -> Vec<JwtAlgorithm> {
    vec![
        JwtAlgorithm::RS256,
        JwtAlgorithm::ES256,
        JwtAlgorithm::EdDSA,
    ]
}
fn d_user_claim() -> String {
    "sub".into()
}
fn d_jwt_leeway() -> u64 {
    60
}
fn d_jwks_refresh() -> u64 {
    300
}
fn d_jwks_max_age() -> u64 {
    24 * 3600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyConfig {
    pub id: String,
    /// Hex SHA-256 of the key (preferred).
    #[serde(default)]
    pub sha256: Option<String>,
    /// Plaintext key (e.g. `${TEAM_A_KEY}`); hashed at load time and dropped.
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "crate::secret::auth_key"
    )]
    pub key: Option<String>,
    /// Allowed models; `["*"]` = all.
    #[serde(default = "d_all_models")]
    pub models: Vec<String>,
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    pub expires_at: Option<shield_core::datetime::UtcDateTime>,
    /// Allowed tool / function names in `tools` / `functions`. `None` = any,
    /// `[]` = tool definitions are not allowed for this key.
    #[serde(default)]
    pub allow_tools: Option<Vec<String>>,
    /// Per-key `max_tokens` cap (the lower of this and the global cap applies).
    #[serde(default)]
    pub max_tokens_cap: Option<u64>,
    /// Per-key `n` / `best_of` limit (the lower of this and the global one applies).
    #[serde(default)]
    pub max_n: Option<u64>,
    /// Per-key daily token quota; overrides `inbound.quota.per_key_daily_tokens`.
    #[serde(default)]
    pub daily_tokens: Option<u64>,
    /// Per-key monthly token quota; overrides `inbound.quota.per_key_monthly_tokens`.
    #[serde(default)]
    pub monthly_tokens: Option<u64>,
    /// Parameters this key may not send, on top of `inbound.params.deny`.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Per-key cap on the estimated input tokens (the lower of this and
    /// `inbound.max_input_tokens` applies).
    #[serde(default)]
    pub max_input_tokens: Option<u64>,
    /// Client system/developer message policy for this key; overrides
    /// `inbound.client_system_role` (e.g. `reject` for a key used by
    /// untrusted end users while internal keys keep `allow`).
    #[serde(default)]
    pub client_system_role: Option<SystemRolePolicy>,
    /// Networks this key may be used from (CIDR). A request that presents
    /// the key from any other client address is refused exactly like a
    /// request with a wrong key (the answer does not tell a thief that the
    /// key is valid), and recorded with the real reason. Empty (default) =
    /// no limit of its own. Checked on top of `inbound.ip_allow` /
    /// `inbound.ip_deny`, against the client address Shield resolved: the
    /// TCP peer, or the forwarded address when the peer is one of
    /// `trusted_proxies`. Also applies to JWT users served under this
    /// key's policy (`auth.jwt.key`).
    #[serde(default)]
    pub allowed_ips: Vec<IpNet>,
}

impl ApiKeyConfig {
    /// Moves a plaintext `key` into `sha256`.
    pub fn hash_plaintext(&mut self) {
        if let Some(k) = self.key.take() {
            if self.sha256.is_none() {
                self.sha256 = Some(hex::encode(Sha256::digest(k.as_bytes())));
            }
        }
    }

    pub fn allows_model(&self, model: &str) -> bool {
        self.models.iter().any(|m| m == "*" || m == model)
    }
}

fn d_all_models() -> Vec<String> {
    vec!["*".into()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundConfig {
    /// What inbound attack detection does with its verdict:
    /// `block` (default) enforces it, `alert` records/notifies without
    /// blocking (inbound only; responses keep the global `mode`), `off`
    /// skips the inbound detectors and policy (gate checks still run).
    #[serde(default)]
    pub action: InboundAction,
    /// Largest accepted request body, in KiB. The default (8 MiB) fits a
    /// full 128k-token context with JSON overhead and LangChain-sized
    /// embedding batches (1000 chunks per request).
    #[serde(default = "d_max_body_kb")]
    pub max_body_kb: usize,
    /// Most chat messages per request (long agent sessions resend the whole
    /// history every turn).
    #[serde(default = "d_max_messages")]
    pub max_messages: usize,
    /// Heuristic upper bound on prompt tokens of chat / completion
    /// requests (estimated, not tokenized: ~4 ASCII chars per token, one
    /// token per CJK char, two other chars per token), counted over all
    /// scanned text (messages, system prompt, tool schemas, history).
    #[serde(default = "d_max_input_tokens")]
    pub max_input_tokens: usize,
    /// Embeddings: estimated tokens of each `input` entry (same estimate
    /// as `max_input_tokens`; a per-key `max_input_tokens` lowers it).
    #[serde(default = "d_max_embedding_input_tokens")]
    pub max_embedding_input_tokens: usize,
    /// Embeddings: estimated tokens of the whole batch together.
    #[serde(default = "d_max_embedding_batch_tokens")]
    pub max_embedding_batch_tokens: usize,
    /// Deepest accepted JSON nesting (each JSON-schema level of a tool
    /// definition costs two).
    #[serde(default = "d_json_depth")]
    pub json_max_depth: usize,
    /// Top-level and nested request fields Shield does not know. `strip`
    /// (default) drops them before forwarding and records an aggregated
    /// alert event; `reject` answers 400; `allow` forwards them (their text
    /// is inspected).
    #[serde(default)]
    pub unknown_fields: UnknownFieldsPolicy,
    #[serde(default)]
    pub client_system_role: SystemRolePolicy,
    /// Used when `client_system_role: replace`.
    #[serde(default)]
    pub system_prompt: Option<String>,
    #[serde(default = "d_allowed_paths")]
    pub allowed_paths: Vec<String>,
    /// Client IP allowlist (CIDR). Empty = every address is allowed. Both
    /// the client address and the connecting peer (e.g. a trusted proxy)
    /// must be listed.
    #[serde(default)]
    pub ip_allow: Vec<IpNet>,
    /// Client IP denylist (CIDR), matched against the client address and
    /// the connecting peer. Checked before `ip_allow`.
    #[serde(default)]
    pub ip_deny: Vec<IpNet>,
    /// Backend fields that only an internal router may set (disaggregated
    /// serving, KV transfer, scheduler hints...). A trailing `*` matches a
    /// prefix. Never forwarded from clients, whatever `unknown_fields` says.
    #[serde(default = "d_server_owned")]
    pub server_owned_fields: Vec<String>,
    /// What a server-owned field (or a `chat_template_kwargs` key outside
    /// `params.chat_template_kwargs_allow`) gets: `strip` (default, with an
    /// aggregated alert event) or `reject` (400). Never a block-list strike.
    #[serde(default)]
    pub server_owned_action: ServerOwnedAction,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub quota: QuotaConfig,
    #[serde(default)]
    pub params: ParamsConfig,
    #[serde(default)]
    pub http: HttpLimitsConfig,
    /// Time allowed to normalization and to the cheap detector pass, each,
    /// for a small request. Larger requests get
    /// `detector_timeout_per_mib_ms` on top.
    #[serde(default = "d_detector_timeout")]
    pub detector_timeout_ms: u64,
    /// Extra detector time per MiB of request text (normalization and the
    /// cheap pass each), so large legitimate contexts are inspected instead
    /// of timing out. `0` = a fixed `detector_timeout_ms`.
    #[serde(default = "d_detector_timeout_per_mib")]
    pub detector_timeout_per_mib_ms: u64,
    /// Most bytes of text (all normalization variants together) the
    /// detectors scan for one request. Past it, detection stops early and
    /// the request follows `failure_policy` (D114). A floor: see
    /// `detect_budget_scale`.
    #[serde(default = "d_detect_budget")]
    pub detect_budget_bytes: usize,
    /// The scan allowance is at least this many times the request text
    /// (benign text expands about 6x across normalization variants, so
    /// a large request is not cut short while decode-bomb amplification
    /// stays bounded). `0` = a fixed `detect_budget_bytes`.
    #[serde(default = "d_detect_budget_scale")]
    pub detect_budget_scale: usize,
    /// Memory, in MiB, for remembering the inspection result of message
    /// text that was already inspected (chat clients and agents re-send
    /// the whole conversation on every turn; only the new part then costs
    /// detection time). Results are kept per client identity and dropped
    /// on a configuration reload. `0` = off: everything is inspected again
    /// on every request.
    #[serde(default = "d_inspect_cache_mb")]
    pub inspect_cache_mb: u64,
    /// Requests whose text is inspected at the same time (each needs
    /// working memory of its own); further ones wait for a free slot,
    /// clients that hold the fewest slots first. `0` = one per detection
    /// thread (CPUs, 2 to 64). At most 1024.
    #[serde(default)]
    pub inspect_concurrency: usize,
    /// Longest wait for an inspection slot, in milliseconds (the detection
    /// deadlines start after it). Then the request gets 503
    /// `inspection_busy` with `Retry-After`, whatever `failure_policy`
    /// says. `0` = refuse at once when no slot is free. At most 60000.
    #[serde(default = "d_inspect_queue_wait_ms")]
    pub inspect_queue_wait_ms: u64,
    /// Detector sections keyed by detector name. `enabled`/`weight` are
    /// common; everything else is detector-specific (see [`DetectorConfig::settings`]).
    #[serde(default)]
    pub detectors: BTreeMap<String, DetectorConfig>,
    #[serde(default)]
    pub thresholds: Thresholds,
    /// Cumulative per-principal risk (D45) and oracle-probing detection (D75).
    #[serde(default)]
    pub risk: RiskConfig,
    /// Images, audio and files (chat `image_url` / `input_audio` / `file`
    /// content parts, Responses API `input_*` parts, Ollama `images`):
    /// inspected inside Shield, see [`MediaConfig`].
    #[serde(default)]
    pub media: MediaConfig,
    /// Request policy of Ollama's native routes (`upstream.flavor`).
    #[serde(default)]
    pub ollama: OllamaInboundConfig,
    /// Budget, in MiB, for request bodies held in memory at the same time
    /// across all requests (peak memory per held byte is about 2-3x while
    /// it is parsed and inspected). When it is exhausted a request waits
    /// briefly, then gets 503 with `Retry-After`; a body larger than the
    /// whole budget gets 413. `0` = unlimited.
    #[serde(default = "d_max_buffered_request_mb")]
    pub max_buffered_request_mb: u64,
    /// OpenAI Responses API routes (`/v1/responses`), see [`ResponsesApiConfig`].
    #[serde(default)]
    pub responses_api: ResponsesApiConfig,
    /// Personal data, credentials and keywords in requests, see
    /// [`PromptDlpConfig`] (`prompt_dlp.rs`).
    #[serde(default)]
    pub dlp: PromptDlpConfig,
}

impl Default for InboundConfig {
    fn default() -> Self {
        serde_yaml::from_str("{}").expect("defaults")
    }
}

fn d_inspect_cache_mb() -> u64 {
    64
}

fn d_inspect_queue_wait_ms() -> u64 {
    2000
}

fn d_max_buffered_request_mb() -> u64 {
    512
}

/// `inbound.media`: images, audio and files (chat `image_url`,
/// `input_audio` and `file` parts, Responses API `input_image`,
/// `input_audio` and `input_file`, Ollama `images`).
///
/// Every item is inspected inside Shield before anything is forwarded
/// (`shield-media`: safe decoding, re-encoding, OCR of every image pass,
/// structural signals). The text found in an item goes through the same
/// inbound detectors as the message that carried it, signals of hidden
/// content block, and the model receives only what Shield inspected (the
/// re-encoded image, the normalised audio, the extracted document text),
/// never the original bytes. Anything that cannot be inspected is refused:
/// models missing (503 `media_inspection_unavailable`), unknown format
/// (415), over a limit (413), corrupt (422), inspection too slow or busy
/// (503). There is no switch that forwards media uninspected; `max_items:
/// 0` refuses media altogether.
///
/// Remote URLs (`https://...` images, `file_id` / `file_url` references)
/// are always refused: Shield would have to fetch them, and the model
/// server must never fetch content Shield did not inspect. Send media
/// inline (`data:<type>;base64,...`).
///
/// Validated at load time (deserialization fails on a bad entry).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "MediaConfigRaw")]
pub struct MediaConfig {
    /// Most media items (images, audio clips, files) per request. `0`
    /// refuses media altogether (and the inspection models are not
    /// loaded). Media are accepted only while inspection is available.
    pub max_items: usize,
    /// Largest media item, in KiB of decoded data. Larger items get 413
    /// before they are decoded.
    pub max_item_kb: usize,
    /// Body limit, in KiB, of a request that carries media (base64 adds a
    /// third to the decoded size); text-only requests keep
    /// `inbound.max_body_kb`. It bounds the total size of all items.
    pub max_body_kb: usize,
    /// No longer used: remote image URLs are always refused (Shield cannot
    /// inspect what the model server would fetch). Kept so that existing
    /// configurations load; a non-empty list is a configuration warning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_url_hosts: Vec<String>,
    /// How items are inspected (`inbound.media.inspect`).
    pub inspect: MediaInspectConfig,
}

impl Default for MediaConfig {
    fn default() -> Self {
        Self {
            max_items: d_media_items(),
            max_item_kb: d_media_item_kb(),
            max_body_kb: d_media_body_kb(),
            allowed_url_hosts: Vec::new(),
            inspect: MediaInspectConfig::default(),
        }
    }
}

impl MediaConfig {
    /// Whether media are accepted at all (then they must be inspected).
    pub fn enabled(&self) -> bool {
        self.max_items > 0
    }
}

fn d_media_items() -> usize {
    16
}
fn d_media_item_kb() -> usize {
    10 * 1024
}
fn d_media_body_kb() -> usize {
    32 * 1024
}

/// Environment variable naming the default models directory (used when
/// `inbound.media.inspect.models_dir` is not set; the container image sets
/// it to the models baked into the image).
pub const MODELS_DIR_ENV: &str = "SHIELD_MODELS_DIR";

/// `inbound.media.inspect`: the media inspection pipeline (mapped onto
/// `shield_media::InspectConfig` by the proxy).
///
/// The engines are independent: the OCR models serve images and scanned
/// document pages, the speech model serves audio, text-based documents
/// need no model. Missing models refuse only the kinds that need them
/// (503 `media_inspection_unavailable`).
///
/// Memory: the OCR models take about 390 MB once with the default
/// `languages` (the Chinese/Japanese recogniser accounts for about 200 MB
/// of it; `[korean, english]`: about 190 MB); each concurrent image
/// inspection peaks at about 250 MB (the text detector runs in tiles of at
/// most 1024 x 1024 pixels). The speech model takes about 1 GB resident
/// with `whisper-small` (`whisper-base`: about 0.3 GB; loading streams the
/// weights, so there is no extra peak) plus 100-200 MB per running audio
/// inspection. Measured idle after startup (release build, Linux arm64):
/// text only ~235 MB, with the OCR models ~620 MB (`[korean, english]`:
/// ~415 MB), with OCR + whisper-small ~1.61 GB (`[korean, english]`:
/// ~1.41 GB). With the defaults plan for about 3.3 GB under load; on small
/// hosts lower `concurrency`, use `languages: [korean, english]` (images
/// with Chinese or Japanese text are then not read), `audio.model:
/// whisper-base` or set `audio.enabled: false` (audio is then refused and
/// no speech model is loaded).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaInspectConfig {
    /// Directory with the verified inspection models (`shield models
    /// fetch`). Default: `$SHIELD_MODELS_DIR` when set, else `models/` next
    /// to a file-backed SQLite history database, else
    /// `/var/lib/shield/models` (see [`crate::Config::media_models_dir`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models_dir: Option<PathBuf>,
    /// Scripts the OCR must read. Default `[korean, english, chinese,
    /// japanese]`: text in a script the OCR cannot read is invisible to
    /// the detectors, so an injection written in Chinese or Japanese would
    /// pass an image unseen. `korean` loads the Korean recogniser (it also
    /// reads Latin letters), `chinese` / `japanese` the Chinese/Japanese
    /// one (simplified and traditional Chinese, kana, kanji, Latin;
    /// 16.6 MB); with both every line is read by each and the more
    /// confident reading wins (about 14 % more OCR time per image and
    /// about 200 MB more memory than `[korean, english]`). `[english]`
    /// alone loads the smaller English recogniser. Opt-in: `latin`,
    /// `cyrillic`, `arabic`, `devanagari`, `thai`, `greek`, `tamil`,
    /// `telugu`, one ~8 MB recogniser each (about 105 MB more resident
    /// memory; an unrelated script adds 0-6 % OCR time, latin / cyrillic /
    /// greek about 15 %), fetched by `shield models fetch` for the
    /// configured set.
    #[serde(default = "d_ocr_languages")]
    pub languages: Vec<MediaOcrLanguage>,
    /// Inspections running at once (each uses up to ~250 MB).
    /// `0` (default) = half the available cores, at most 4, at least 1.
    #[serde(default)]
    pub concurrency: usize,
    /// Most threads one image inspection uses for OCR (its passes run in
    /// parallel). The threads beyond the first come from a process-wide
    /// budget of a quarter of the cores (at least 1) shared by all
    /// inspections, so under load each inspection falls back to one
    /// thread. The result does not depend on it. `0` (default) = 4;
    /// `1` = sequential.
    #[serde(default)]
    pub ocr_threads: usize,
    /// How long an item waits for an inspection slot before the request
    /// gets 503 `media_inspection_busy` with `Retry-After`.
    #[serde(default = "d_media_queue_wait_ms")]
    pub queue_wait_ms: u64,
    /// Verdict cache, in MiB (bytes of re-encoded media and extracted
    /// text). Chat clients resend the same images on every turn; a cached
    /// verdict skips the OCR (~1-2 s per image). Keyed by the item's
    /// SHA-256 and the inspection settings. `0` = no cache.
    #[serde(default = "d_media_cache_mb")]
    pub cache_mb: u64,
    /// Longest side, in pixels, of the forwarded (and OCR'd) image; larger
    /// images are downscaled. Set it to the model's native input size
    /// (Llama 3.2 Vision 1120, Gemma 3 896) so the server does not resample
    /// again.
    #[serde(default = "d_media_max_side")]
    pub max_side: u32,
    /// Most frames of an animated image that are inspected (more = 413).
    /// Only the first frame is forwarded.
    #[serde(default = "d_media_max_frames")]
    pub max_frames: u32,
    /// How the inspected image is re-encoded for the model: `jpeg`
    /// (default; quantisation also destroys least-significant-bit payloads)
    /// or `png` (lossless).
    #[serde(default)]
    pub reencode: MediaReencode,
    /// JPEG quality of the re-encoded image (50..=100).
    #[serde(default = "d_media_jpeg_quality")]
    pub jpeg_quality: u8,
    /// Inspection time budget per item, in seconds, per kind. An item that
    /// takes longer is refused (503 `media_inspection_timeout`).
    #[serde(default)]
    pub deadline_s: MediaDeadlines,
    /// Audio inspection (speech-to-text), see [`MediaAudioConfig`].
    #[serde(default)]
    pub audio: MediaAudioConfig,
}

impl Default for MediaInspectConfig {
    fn default() -> Self {
        serde_yaml::from_str("{}").expect("defaults")
    }
}

fn cores() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get())
}

impl MediaInspectConfig {
    /// The effective number of concurrent image / document inspections
    /// (`concurrency`, or for `0` half the cores, 1..=4).
    pub fn effective_concurrency(&self) -> usize {
        if self.concurrency > 0 {
            return self.concurrency;
        }
        (cores() / 2).clamp(1, 4)
    }

    /// The effective OCR threads per image inspection (`ocr_threads`, or
    /// 4 for `0`).
    pub fn effective_ocr_threads(&self) -> usize {
        if self.ocr_threads > 0 {
            return self.ocr_threads;
        }
        4
    }
}

/// `inbound.media.inspect.audio`: audio clips are decoded, normalised to
/// 16 kHz mono and transcribed by a Whisper model inside Shield; the
/// transcript goes through the inbound detectors and the model receives
/// the normalised WAV that was transcribed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaAudioConfig {
    /// Inspect audio (default true). `false`: audio is refused (415
    /// `media_kind_unsupported`) and no speech model is loaded or needed.
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Speech model: `whisper-small` (default; ~967 MB file, ~1 GB
    /// resident) or `whisper-base` (~290 MB, ~0.3 GB resident, about 3.5x
    /// less CPU, weaker on fast or noisy Korean speech).
    #[serde(default)]
    pub model: MediaSpeechModel,
    /// Audio inspections running at once, separate from `concurrency`
    /// (each one uses `threads` cores and 100-200 MB). `0` (default) = an
    /// eighth of the cores, 1..=2.
    #[serde(default)]
    pub concurrency: usize,
    /// Threads one audio inspection uses. `0` (default) = the cores, at
    /// most 4. The transcript does not depend on it.
    #[serde(default)]
    pub threads: usize,
    /// Longest accepted clip, in seconds (longer: 413). Every 24 s is one
    /// more recognition window: keep `deadline_s.audio` above the worst
    /// case (~25-30 s for 120 s of dense speech with whisper-small on 4
    /// threads).
    #[serde(default = "d_audio_max_duration_s")]
    pub max_duration_s: u64,
}

impl Default for MediaAudioConfig {
    fn default() -> Self {
        serde_yaml::from_str("{}").expect("defaults")
    }
}

impl MediaAudioConfig {
    /// The effective number of concurrent audio inspections
    /// (`concurrency`, or for `0` an eighth of the cores, 1..=2).
    pub fn effective_concurrency(&self) -> usize {
        if self.concurrency > 0 {
            return self.concurrency;
        }
        (cores() / 8).clamp(1, 2)
    }

    /// The effective threads per audio inspection (`threads`, or for `0`
    /// the cores, 1..=4).
    pub fn effective_threads(&self) -> usize {
        if self.threads > 0 {
            return self.threads;
        }
        cores().clamp(1, 4)
    }
}

fn d_audio_max_duration_s() -> u64 {
    120
}

/// Speech model (`inbound.media.inspect.audio.model`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MediaSpeechModel {
    #[default]
    WhisperSmall,
    WhisperBase,
}

fn d_ocr_languages() -> Vec<MediaOcrLanguage> {
    vec![
        MediaOcrLanguage::Korean,
        MediaOcrLanguage::English,
        MediaOcrLanguage::Chinese,
        MediaOcrLanguage::Japanese,
    ]
}
fn d_media_queue_wait_ms() -> u64 {
    5000
}
fn d_media_cache_mb() -> u64 {
    256
}
fn d_media_max_side() -> u32 {
    1568
}
fn d_media_max_frames() -> u32 {
    16
}
fn d_media_jpeg_quality() -> u8 {
    90
}

/// OCR script (`inbound.media.inspect.languages`).
///
/// `korean`, `english`, `chinese` and `japanese` are the default set. The
/// others are opt-in scripts, each read by its own PP-OCRv5 mobile
/// recogniser (about 8 MB, fetched by `shield models fetch` once it is
/// configured); every one of them also reads Latin letters and digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaOcrLanguage {
    Korean,
    English,
    /// Simplified and traditional Chinese.
    Chinese,
    /// Japanese (kana and kanji); same recogniser as `chinese`.
    Japanese,
    /// Latin script with the diacritics of European languages (Polish,
    /// Turkish, Czech, Romanian, Portuguese, ...). Vietnamese tone marks
    /// are not read.
    Latin,
    /// Cyrillic (Russian, Ukrainian, Belarusian, Bulgarian, Serbian,
    /// Kazakh, ...).
    Cyrillic,
    /// Arabic script (Arabic, Persian, Urdu, ...); right-to-left lines are
    /// handed to the detectors in logical order.
    Arabic,
    /// Devanagari (Hindi, Marathi, Nepali, ...).
    Devanagari,
    Thai,
    Greek,
    Tamil,
    Telugu,
}

impl MediaOcrLanguage {
    /// Every value, in the order of the documentation.
    pub const ALL: [Self; 12] = [
        Self::Korean,
        Self::English,
        Self::Chinese,
        Self::Japanese,
        Self::Latin,
        Self::Cyrillic,
        Self::Arabic,
        Self::Devanagari,
        Self::Thai,
        Self::Greek,
        Self::Tamil,
        Self::Telugu,
    ];

    /// The configuration name (`korean`, ..., `telugu`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Korean => "korean",
            Self::English => "english",
            Self::Chinese => "chinese",
            Self::Japanese => "japanese",
            Self::Latin => "latin",
            Self::Cyrillic => "cyrillic",
            Self::Arabic => "arabic",
            Self::Devanagari => "devanagari",
            Self::Thai => "thai",
            Self::Greek => "greek",
            Self::Tamil => "tamil",
            Self::Telugu => "telugu",
        }
    }
}

/// Re-encoding of inspected images (`inbound.media.inspect.reencode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaReencode {
    #[default]
    Jpeg,
    Png,
}

/// `inbound.media.inspect.deadline_s`: inspection budget per item, seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaDeadlines {
    #[serde(default = "d_deadline_image")]
    pub image: u64,
    #[serde(default = "d_deadline_audio")]
    pub audio: u64,
    #[serde(default = "d_deadline_document")]
    pub document: u64,
}

impl Default for MediaDeadlines {
    fn default() -> Self {
        Self {
            image: d_deadline_image(),
            audio: d_deadline_audio(),
            document: d_deadline_document(),
        }
    }
}

fn d_deadline_image() -> u64 {
    20
}
fn d_deadline_audio() -> u64 {
    60
}
fn d_deadline_document() -> u64 {
    30
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MediaConfigRaw {
    #[serde(default = "d_media_items")]
    max_items: usize,
    #[serde(default = "d_media_item_kb")]
    max_item_kb: usize,
    #[serde(default = "d_media_body_kb")]
    max_body_kb: usize,
    #[serde(default)]
    allowed_url_hosts: Vec<String>,
    #[serde(default)]
    inspect: MediaInspectConfig,
    /// Refused with a clear message (see `TryFrom`).
    #[serde(default)]
    allow_uninspected: Option<serde_yaml::Value>,
}

impl TryFrom<MediaConfigRaw> for MediaConfig {
    type Error = String;

    fn try_from(r: MediaConfigRaw) -> Result<Self, String> {
        let mut errs = Vec::new();
        if r.allow_uninspected.is_some() {
            errs.push(
                "inbound.media.allow_uninspected is not supported: media are always inspected \
                 before they are forwarded (uninspected images, audio and files would bypass \
                 the injection detection). Set inbound.media.max_items: 0 to refuse media \
                 instead"
                    .to_string(),
            );
        }
        if r.max_items > 0 && (r.max_item_kb == 0 || r.max_body_kb == 0) {
            errs.push("inbound.media.max_item_kb and max_body_kb must be > 0".to_string());
        }
        if r.max_items > 1024 {
            errs.push("inbound.media.max_items must be <= 1024".to_string());
        }
        for h in &r.allowed_url_hosts {
            let bad = h.starts_with("*.") || validate_host_entry(h).is_err();
            if bad {
                errs.push(format!(
                    "inbound.media.allowed_url_hosts entry {h:?}: expected an exact host name \
                     or IP address (no scheme, port, path or wildcard)"
                ));
            }
        }
        let i = &r.inspect;
        if i.languages.is_empty() {
            errs.push("inbound.media.inspect.languages must not be empty".into());
        }
        if i.concurrency > 64 {
            errs.push("inbound.media.inspect.concurrency must be <= 64".into());
        }
        if i.ocr_threads > 64 {
            errs.push("inbound.media.inspect.ocr_threads must be <= 64".into());
        }
        if !(100..=60_000).contains(&i.queue_wait_ms) {
            errs.push("inbound.media.inspect.queue_wait_ms must be 100..=60000".into());
        }
        if i.cache_mb > 65_536 {
            errs.push("inbound.media.inspect.cache_mb must be <= 65536".into());
        }
        if !(32..=8192).contains(&i.max_side) {
            errs.push("inbound.media.inspect.max_side must be 32..=8192".into());
        }
        if !(1..=256).contains(&i.max_frames) {
            errs.push("inbound.media.inspect.max_frames must be 1..=256".into());
        }
        if !(50..=100).contains(&i.jpeg_quality) {
            errs.push("inbound.media.inspect.jpeg_quality must be 50..=100".into());
        }
        for (k, v) in [
            ("image", i.deadline_s.image),
            ("audio", i.deadline_s.audio),
            ("document", i.deadline_s.document),
        ] {
            if !(1..=600).contains(&v) {
                errs.push(format!(
                    "inbound.media.inspect.deadline_s.{k} must be 1..=600"
                ));
            }
        }
        let a = &i.audio;
        if a.concurrency > 16 {
            errs.push("inbound.media.inspect.audio.concurrency must be <= 16".into());
        }
        if a.threads > 64 {
            errs.push("inbound.media.inspect.audio.threads must be <= 64".into());
        }
        if !(1..=3600).contains(&a.max_duration_s) {
            errs.push("inbound.media.inspect.audio.max_duration_s must be 1..=3600".into());
        }
        if !errs.is_empty() {
            return Err(errs.join("; "));
        }
        Ok(Self {
            max_items: r.max_items,
            max_item_kb: r.max_item_kb,
            max_body_kb: r.max_body_kb,
            allowed_url_hosts: r
                .allowed_url_hosts
                .into_iter()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
                .collect(),
            inspect: r.inspect,
        })
    }
}

/// `inbound.ollama`: request policy of Ollama's native routes (served with
/// `upstream.flavor: ollama | auto`). Fields a client must not control are
/// handled like `server_owned_fields` (stripped with an aggregated alert,
/// or 400 under `server_owned_action: reject`): `template` always,
/// `context` (token arrays cannot be inspected), runtime options
/// (`options.num_gpu`, `num_thread`, `use_mmap`...), and the ones below
/// unless allowed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OllamaInboundConfig {
    /// Accept `raw: true` on `/api/generate` (the prompt reaches the model
    /// without its template and system prompt, like `/v1/completions`; it
    /// is still inspected). Default: `raw: true` is server-owned. Never
    /// accepted with `client_system_role: replace`.
    #[serde(default)]
    pub allow_raw: bool,
    /// Longest `keep_alive` a client may request, in seconds (longer
    /// values are clamped). `0` (default): `keep_alive` is server-owned
    /// and the server's own setting applies. `0` / negative client values
    /// (unload now / keep forever) are always server-owned: they let one
    /// client evict or pin models for everybody.
    #[serde(default)]
    pub max_keep_alive_s: u64,
    /// Largest `options.num_ctx` a client may request (the KV cache size;
    /// a different value reloads the model, a large one can exhaust GPU
    /// memory). Larger values are clamped. `0` = `num_ctx` is server-owned.
    #[serde(default = "d_max_num_ctx")]
    pub max_num_ctx: u64,
}

impl Default for OllamaInboundConfig {
    fn default() -> Self {
        Self {
            allow_raw: false,
            max_keep_alive_s: 0,
            max_num_ctx: d_max_num_ctx(),
        }
    }
}

fn d_max_num_ctx() -> u64 {
    131_072
}

fn d_max_body_kb() -> usize {
    8 * 1024
}
fn d_max_messages() -> usize {
    2000
}
fn d_max_input_tokens() -> usize {
    131_072
}
fn d_max_embedding_input_tokens() -> usize {
    32_768
}
fn d_max_embedding_batch_tokens() -> usize {
    2 * 1024 * 1024
}
fn d_json_depth() -> usize {
    64
}
fn d_detector_timeout() -> u64 {
    200
}
fn d_detector_timeout_per_mib() -> u64 {
    400
}
fn d_detect_budget() -> usize {
    32 * 1024 * 1024
}
fn d_detect_budget_scale() -> usize {
    8
}
fn d_allowed_paths() -> Vec<String> {
    SUPPORTED_PATHS.iter().map(|s| s.to_string()).collect()
}

/// Default server-owned field list (SGLang / vLLM / TGI internals).
/// `chat_template_kwargs` is not listed: its keys are filtered through
/// `params.chat_template_kwargs_allow` instead. Structured-output fields
/// (`guided_*`, `structured_outputs`) are ordinary, size-capped parameters.
pub fn d_server_owned() -> Vec<String> {
    [
        "bootstrap_host",
        "bootstrap_port",
        "bootstrap_room",
        "kv_transfer_params",
        "prompt_embeds",
        "prompt_token_ids",
        "features",
        "priority",
        "data_parallel_rank",
        "cache_salt",
        "request_id",
        "lora_path",
        "lora_request",
        "chat_template",
        "mm_processor_kwargs",
        "return_hidden_states",
        "custom_logit_processor",
        // llama.cpp per-request LoRA / control vectors: runtime changes to
        // model behaviour (can steer away from refusals like abliteration).
        "lora",
        "control_vectors",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// True if `field` matches one of `patterns` (exact, or prefix for `x*`).
pub fn field_matches(patterns: &[String], field: &str) -> bool {
    patterns.iter().any(|p| match p.strip_suffix('*') {
        Some(prefix) => field.starts_with(prefix),
        None => p == field,
    })
}

/// `inbound.risk`: cumulative per-principal risk (D45) and detector-oracle
/// probing detection (D75). Principals are the most specific identity of a
/// request: signed/JWT user, else API key *and* client IP (a key without a
/// user may be shared by many people and backends), else client IP.
/// Requests from `auto_block.never_block_ip` / `trusted_proxies` addresses
/// (for keys without a user), and from `never_block_keys` /
/// `never_block_users` when configured, are not tracked.
///
/// * Only content that is new in a request counts: the user / tool
///   messages after the last assistant message (tool results only when
///   their stage is not in `auto_block.no_auto_block_stages`), never
///   system, developer or tool-definition text and never conversation
///   history that is re-sent on every turn. The same content (by hash) is
///   counted once per principal and `window`. Such content whose own
///   verdict is alert-level and whose highest finding score is at least
///   `min_score` adds that score (weighted, see `crate::risk` in
///   shield-proxy) to the principal's risk score. The score decays
///   exponentially with time constant `window` (to 37% after one window).
///   Once it reaches `block_threshold`, the principal's requests are
///   blocked (`risk.cumulative`) until the score has decayed below half
///   the threshold.
/// * A short fingerprint (MinHash of character shingles, no text) of each
///   prompt blocked for its latest user message is kept per principal
///   (`oracle_ring` most recent, within `window`); sentences shared with
///   earlier blocked prompts (a fixed RAG / app template) are left out of
///   it. A prompt at least `oracle_similarity` similar to
///   `oracle_min_matches` of them is blocked as detector probing
///   (`risk.oracle`). Blocks by the risk tracker itself never add
///   fingerprints, so a lockout ends at most `window` after the last
///   detector block.
///
/// Follows `inbound.action` / `mode` (alert or shadow only records).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_risk_window")]
    pub window: DurationSpec,
    #[serde(default = "d_risk_block_threshold")]
    pub block_threshold: f32,
    /// Oracle-probing detection on/off (cumulative risk stays on).
    #[serde(default = "d_true")]
    pub oracle: bool,
    #[serde(default = "d_oracle_similarity")]
    pub oracle_similarity: f32,
    #[serde(default = "d_oracle_min_matches")]
    pub oracle_min_matches: usize,
    /// Blocked-prompt fingerprints kept per principal.
    #[serde(default = "d_oracle_ring")]
    pub oracle_ring: usize,
    /// Principals tracked at once (least recently seen are evicted).
    #[serde(default = "d_risk_max_principals")]
    pub max_principals: usize,
    /// Keep risk scores and oracle fingerprints across restarts in
    /// `risk-state.json` (mode 0600) next to the history database.
    #[serde(default = "d_true")]
    pub persist: bool,
    /// Lowest finding score that adds to the cumulative score. Mentions
    /// (quoted attack text in a discussion), `many_shot` and other
    /// alert-only signals score below it.
    #[serde(default = "d_risk_min_score")]
    pub min_score: f32,
}

impl Default for RiskConfig {
    fn default() -> Self {
        serde_yaml::from_str("{}").expect("defaults")
    }
}

fn d_risk_window() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(30 * 60))
}
fn d_risk_block_threshold() -> f32 {
    2.5
}
fn d_oracle_similarity() -> f32 {
    0.6
}
fn d_oracle_min_matches() -> usize {
    3
}
fn d_oracle_ring() -> usize {
    8
}
fn d_risk_max_principals() -> usize {
    100_000
}
fn d_risk_min_score() -> f32 {
    0.5
}

/// `inbound.action`: how inbound attack detection is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundAction {
    /// Detect and block per the policy (subject to the global `mode`).
    #[default]
    Block,
    /// Detect, record and notify, never block (inbound shadow).
    Alert,
    /// Inbound detectors and policy are skipped.
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerOwnedAction {
    /// 400 when a client sends a server-owned field (no block-list strike:
    /// SDKs and UIs send backend knobs without malice).
    Reject,
    /// Drop the field before forwarding (an aggregated alert event is
    /// recorded). Default.
    #[default]
    Strip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownFieldsPolicy {
    /// 400 on unknown fields.
    Reject,
    /// Drop unknown fields before forwarding (an aggregated alert event is
    /// recorded). Default.
    #[default]
    Strip,
    /// Forward as-is (their text is inspected).
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemRolePolicy {
    #[default]
    Allow,
    /// 400 if the client sends a `system`/`developer` message.
    Reject,
    /// Drop client system messages and prepend `system_prompt`.
    Replace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Requests per minute per API key (all its users together, except
    /// JWT users: see `per_user_rpm`).
    #[serde(default = "d_key_rpm")]
    pub per_key_rpm: u32,
    /// Requests per minute per client IP for requests without credentials
    /// and requests whose credentials fail (checked before / right after
    /// authentication). Requests with a valid key or JWT are limited per
    /// key / user instead, under `per_ip_authenticated_rpm`. With
    /// `auth.required: false`, requests without credentials are the normal
    /// traffic and meet `per_ip_authenticated_rpm` instead; only failed
    /// credentials are charged here.
    #[serde(default = "d_ip_rpm")]
    pub per_ip_rpm: u32,
    /// Safety ceiling per client IP for requests that present credentials
    /// (many users behind one NAT / proxy), and for anonymous requests
    /// when `auth.required` is false (an OpenWebUI backend serving an
    /// office from one address). Default: 10x `per_ip_rpm`.
    #[serde(default)]
    pub per_ip_authenticated_rpm: Option<u32>,
    /// Per end user (bucket = key + user). mTLS / signed users of a key
    /// are checked against it before the key's own bucket, which stays the
    /// ceiling for all of them together; default half of `per_key_rpm` (at
    /// least 1), so one user cannot exhaust the key for everybody else.
    /// JWT users (D13, policy key `auth.jwt.key`) each get their own bucket
    /// at this rate, default `per_key_rpm`, and share no key ceiling unless
    /// `jwt_org_rpm` is set.
    #[serde(default)]
    pub per_user_rpm: Option<u32>,
    /// Optional ceiling for all JWT users together (an SSO organisation).
    /// Unset (default): no shared ceiling, each JWT user has their own
    /// bucket.
    #[serde(default)]
    pub jwt_org_rpm: Option<u32>,
    /// Burst size; defaults to the rpm value.
    #[serde(default)]
    pub burst: Option<u32>,
    /// IPv6 clients are rate-limited per prefix of this length (one /64 is
    /// usually one subscriber).
    #[serde(default = "d_ipv6_prefix")]
    pub ipv6_prefix: u8,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_key_rpm: d_key_rpm(),
            per_ip_rpm: d_ip_rpm(),
            per_ip_authenticated_rpm: None,
            per_user_rpm: None,
            jwt_org_rpm: None,
            burst: None,
            ipv6_prefix: d_ipv6_prefix(),
        }
    }
}

impl RateLimitConfig {
    /// Effective per-user rate of mTLS / signed users (see
    /// [`RateLimitConfig::per_user_rpm`]).
    pub fn user_rpm(&self) -> u32 {
        self.per_user_rpm.unwrap_or((self.per_key_rpm / 2).max(1))
    }

    /// Effective per-user rate of JWT users: `per_user_rpm`, else the
    /// policy key's `per_key_rpm` (per user, not shared).
    pub fn jwt_user_rpm(&self) -> u32 {
        self.per_user_rpm.unwrap_or(self.per_key_rpm).max(1)
    }

    /// Effective per-IP ceiling for requests with credentials (see
    /// [`RateLimitConfig::per_ip_authenticated_rpm`]).
    pub fn ip_authenticated_rpm(&self) -> u32 {
        self.per_ip_authenticated_rpm
            .unwrap_or(self.per_ip_rpm.saturating_mul(AUTHENTICATED_IP_FACTOR))
            .max(1)
    }
}

/// Default factor of the per-IP limits for requests with credentials.
const AUTHENTICATED_IP_FACTOR: u32 = 10;

fn d_ipv6_prefix() -> u8 {
    64
}

fn d_key_rpm() -> u32 {
    600
}
fn d_ip_rpm() -> u32 {
    120
}

/// Token quota (in-memory, resets at 00:00 UTC). Each request reserves
/// `input estimate + max_tokens * n` before forwarding; the reservation is
/// settled with the upstream `usage` when available.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaConfig {
    #[serde(default)]
    pub per_key_daily_tokens: Option<u64>,
    /// Daily tokens per end user of a key (key + user), on top of the
    /// key's quota. Off by default.
    #[serde(default)]
    pub per_user_daily_tokens: Option<u64>,
    /// Monthly (calendar month, UTC) tokens per key.
    #[serde(default)]
    pub per_key_monthly_tokens: Option<u64>,
    /// Monthly tokens per end user of a key.
    #[serde(default)]
    pub per_user_monthly_tokens: Option<u64>,
    /// Keep quota counters across restarts in `quota-state.json` (mode
    /// 0600) next to the history database.
    #[serde(default = "d_true")]
    pub persist: bool,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            per_key_daily_tokens: None,
            per_user_daily_tokens: None,
            per_key_monthly_tokens: None,
            per_user_monthly_tokens: None,
            persist: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamsConfig {
    /// `max_tokens` / `max_completion_tokens` (and vLLM `min_tokens`) above
    /// this value are clamped to it. A request without them is forwarded
    /// without one (reasoning models need the server's default), unless
    /// `insert_max_tokens` is set or it asks for `ignore_eos`.
    #[serde(default = "d_max_tokens_cap")]
    pub max_tokens_cap: u64,
    /// Insert `max_tokens: <max_tokens_cap>` into generation requests that
    /// carry neither `max_tokens` nor `max_completion_tokens` (the v0.1.0
    /// behaviour).
    #[serde(default)]
    pub insert_max_tokens: bool,
    #[serde(default = "d_max_n")]
    pub max_n: u64,
    /// Parameters rejected when present with a non-null / non-false value.
    #[serde(default = "d_deny")]
    pub deny: Vec<String>,
    /// Remove `logprobs` from upstream responses.
    #[serde(default = "d_true")]
    pub strip_response_logprobs: bool,
    /// Extra top-level fields accepted on every generation/embedding route
    /// (e.g. backend sampling knobs). Must not overlap `server_owned_fields`.
    #[serde(default)]
    pub allow_extra: Vec<String>,
    /// Longest accepted `stop` string, in chars (stop strings are also
    /// inspected like prompt text).
    #[serde(default = "d_max_stop_len")]
    pub max_stop_len: usize,
    /// Largest accepted JSON schema (`response_format.json_schema.schema`,
    /// `tools[].function.parameters`), in serialized bytes.
    #[serde(default = "d_max_schema_bytes")]
    pub max_schema_bytes: usize,
    /// Keys of vLLM / SGLang `chat_template_kwargs` a client may set
    /// (values: booleans, numbers or short `[A-Za-z0-9_.-]` tokens). Other
    /// keys follow `server_owned_action`: chat templates render their
    /// kwargs into the prompt, and some (`model_identity`,
    /// `system_message`, `documents`, `tools`...) become system text.
    #[serde(default = "d_template_kwargs_allow")]
    pub chat_template_kwargs_allow: Vec<String>,
}

impl Default for ParamsConfig {
    fn default() -> Self {
        Self {
            max_tokens_cap: d_max_tokens_cap(),
            insert_max_tokens: false,
            max_n: d_max_n(),
            deny: d_deny(),
            strip_response_logprobs: true,
            allow_extra: Vec::new(),
            max_stop_len: d_max_stop_len(),
            max_schema_bytes: d_max_schema_bytes(),
            chat_template_kwargs_allow: d_template_kwargs_allow(),
        }
    }
}

/// Template switches for thinking / reasoning modes (Qwen3
/// `enable_thinking`, DeepSeek-V3.1 / Granite `thinking`, gpt-oss
/// `reasoning_effort`).
fn d_template_kwargs_allow() -> Vec<String> {
    ["enable_thinking", "thinking", "reasoning_effort"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn d_max_stop_len() -> usize {
    256
}
fn d_max_schema_bytes() -> usize {
    64 * 1024
}

fn d_max_tokens_cap() -> u64 {
    32_768
}
fn d_max_n() -> u64 {
    4
}
/// `logit_bias` can ban refusal tokens. `logprobs` / `top_logprobs` are
/// allowed: the tokens they return would bypass response DLP masking, so
/// `strip_response_logprobs` (default on) removes them from responses.
fn d_deny() -> Vec<String> {
    vec!["logit_bias".into()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpLimitsConfig {
    /// Max bytes buffered for the request line + headers (HTTP/1).
    #[serde(default = "d_max_header_bytes")]
    pub max_header_bytes: usize,
    #[serde(default = "d_max_headers")]
    pub max_headers: usize,
    #[serde(default = "d_header_timeout")]
    pub header_read_timeout_s: u64,
    #[serde(default = "d_body_timeout")]
    pub body_read_timeout_s: u64,
    #[serde(default = "d_h2_streams")]
    pub http2_max_concurrent_streams: u32,
    /// Global concurrent in-flight request limit (load shedding). Taken
    /// after the request body has been read.
    #[serde(default = "d_max_concurrent")]
    pub max_concurrent_requests: usize,
    /// Open TCP connections per peer IP (IPv6: per `rate_limit.ipv6_prefix`).
    /// `trusted_proxies` peers are exempt.
    #[serde(default = "d_conn_per_ip")]
    pub max_connections_per_ip: usize,
    /// In-flight requests per client IP (after `X-Forwarded-For`
    /// resolution) without credentials.
    #[serde(default = "d_inflight_per_client")]
    pub max_inflight_per_client: usize,
    /// In-flight requests per client IP that present credentials (many
    /// users behind one NAT / proxy). Default: 10x `max_inflight_per_client`.
    #[serde(default)]
    pub max_inflight_per_client_authenticated: Option<usize>,
    /// HTTP/2 PING ack timeout; idle/dead connections are closed after it.
    #[serde(default = "d_h2_keepalive_timeout")]
    pub http2_keep_alive_timeout_s: u64,
    /// Accept HTTP/2 prior-knowledge (h2c) on a plaintext listener.
    #[serde(default)]
    pub allow_h2c: bool,
    /// Declares that a trusted proxy in front of Shield terminates TLS
    /// (a load balancer, ingress, Cloudflare Tunnel) and that Shield's
    /// plain-HTTP listener is reachable only on a private network. It
    /// changes nothing at runtime: `shield doctor --compliance` then
    /// passes TLS-01 for a loopback or private `listen.api` with a note
    /// that TLS is terminated upstream (a public address still fails).
    #[serde(default)]
    pub tls_terminated_by_proxy: bool,
    /// Browser origin control and DNS-rebinding Host check (D106).
    #[serde(default)]
    pub browser: BrowserConfig,
    /// Open TCP connections in total (all peers, trusted proxies included).
    /// At the limit new connections wait in the kernel backlog. `0` = no
    /// limit (D4).
    #[serde(default = "d_max_connections")]
    pub max_connections: usize,
    /// HTTP/2: close (GOAWAY) a connection that has had no open stream for
    /// this long. `0` = never (D5).
    #[serde(default = "d_h2_idle_timeout")]
    pub http2_idle_timeout_s: u64,
    /// Gracefully close any connection older than this (in-flight requests
    /// finish first). `0` = never (D5).
    #[serde(default)]
    pub max_connection_age_s: u64,
    /// Minimum average request-body rate (bytes/s), enforced after a 5 s
    /// grace period, on top of `body_read_timeout_s` (slow POST). `0` = off.
    #[serde(default = "d_min_body_rate")]
    pub min_body_rate_bps: u64,
    /// HTTP/2 Rapid Reset (CVE-2023-44487) limits (D7): streams reset by the
    /// client before Shield accepted them, and streams Shield had to reset
    /// for protocol errors, per connection.
    #[serde(default = "d_h2_pending_reset")]
    pub http2_max_pending_accept_reset_streams: usize,
    #[serde(default = "d_h2_local_error_reset")]
    pub http2_max_local_error_reset_streams: usize,
    /// HTTP/2 streams a client may open per connection per second; above it
    /// the connection is closed, an event is recorded and the peer gets a
    /// strike. `0` = off (D7).
    #[serde(default = "d_h2_streams_per_sec")]
    pub http2_max_streams_per_sec: u32,
}

impl Default for HttpLimitsConfig {
    fn default() -> Self {
        Self {
            max_header_bytes: d_max_header_bytes(),
            max_headers: d_max_headers(),
            header_read_timeout_s: d_header_timeout(),
            body_read_timeout_s: d_body_timeout(),
            http2_max_concurrent_streams: d_h2_streams(),
            max_concurrent_requests: d_max_concurrent(),
            max_connections_per_ip: d_conn_per_ip(),
            max_inflight_per_client: d_inflight_per_client(),
            max_inflight_per_client_authenticated: None,
            http2_keep_alive_timeout_s: d_h2_keepalive_timeout(),
            allow_h2c: false,
            tls_terminated_by_proxy: false,
            browser: BrowserConfig::default(),
            max_connections: d_max_connections(),
            http2_idle_timeout_s: d_h2_idle_timeout(),
            max_connection_age_s: 0,
            min_body_rate_bps: d_min_body_rate(),
            http2_max_pending_accept_reset_streams: d_h2_pending_reset(),
            http2_max_local_error_reset_streams: d_h2_local_error_reset(),
            http2_max_streams_per_sec: d_h2_streams_per_sec(),
        }
    }
}

impl HttpLimitsConfig {
    /// Effective in-flight cap per client IP for requests with credentials.
    pub fn inflight_authenticated(&self) -> usize {
        self.max_inflight_per_client_authenticated
            .unwrap_or(self.max_inflight_per_client.saturating_mul(10))
            .max(1)
    }
}

fn d_max_connections() -> usize {
    8192
}
fn d_h2_idle_timeout() -> u64 {
    300
}
fn d_min_body_rate() -> u64 {
    1024
}
fn d_h2_pending_reset() -> usize {
    20
}
fn d_h2_local_error_reset() -> usize {
    256
}
fn d_h2_streams_per_sec() -> u32 {
    500
}

/// `inbound.http.browser` (D106): stops web pages the user visits from
/// driving the API (cross-site `fetch()` / form POSTs) and from reading
/// responses through DNS rebinding.
///
/// * A request with an `Origin` header must come from `allowed_origins`
///   (requests without one, i.e. SDKs and curl, are unaffected).
///   `Origin: null` is rejected unless `null` is listed.
///   `Sec-Fetch-Site: cross-site` is rejected unless the origin is listed.
/// * Exception (`allow_app_origins`, default on): a request with a valid
///   API key or JWT from a non-web origin (`null`, `file://`, `app://`,
///   `tauri://`, `vscode-webview://`, extensions: anything but
///   `http(s)://`) passes the Origin and Host checks. Desktop chat clients
///   send such origins; a web page cannot attach a bearer key on its own,
///   so the CSRF / rebinding protection for web origins is unchanged.
/// * For browser requests (an `Origin` or any `Sec-Fetch-Site/Mode/Dest`
///   header; curl / SDKs / backends skip this check), the `Host` (or
///   HTTP/2 `:authority`) must be an IP literal,
///   `localhost` / `*.localhost`, a single-label name
///   (`allow_single_label_hosts`), the machine's host name, a DNS name of
///   the TLS certificate, or match `allowed_hosts` (exact or `*.suffix`).
///
/// Validated at load time (deserialization fails on a bad entry).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "BrowserConfigRaw")]
pub struct BrowserConfig {
    /// `block` (default) answers 403, `alert` records and lets the
    /// request through, `off` disables the checks (and CORS answers).
    pub action: InboundAction,
    /// Exact origins (`scheme://host[:port]`, no path) allowed to call the
    /// API from a browser; `null` allows `Origin: null`; `*` (only with
    /// `allow_any_origin`) allows every non-null origin.
    pub allowed_origins: Vec<String>,
    /// Accept every (non-null) Origin. Defeats the CSRF protection.
    pub allow_any_origin: bool,
    /// Extra accepted Host names: exact (`shield.corp.example`) or
    /// `*.suffix` (subdomains only).
    pub allowed_hosts: Vec<String>,
    /// Accept dotless names (`shield`, Docker service names). They cannot
    /// be registered in public DNS, so rebinding cannot use them. Numeric
    /// dotless names (`2130706433`, `0x7f000001`) are never accepted.
    pub allow_single_label_hosts: bool,
    /// Apply the Host check to every request, not only to requests that
    /// carry a browser signal. Closes DNS rebinding even for a page that
    /// forges every header a script may set, but every client must then
    /// use an accepted Host (IP, `localhost`, single-label name, machine
    /// host name, TLS certificate name or `allowed_hosts`).
    pub strict_host: bool,
    /// Requests that carry a valid API key or JWT may come from non-web
    /// origins (`null`, `file://`, `app://`, `tauri://`,
    /// `vscode-webview://`, ...: anything but `http(s)://`), as Electron /
    /// Tauri chat clients and IDE webviews send. Web origins still need
    /// `allowed_origins`.
    pub allow_app_origins: bool,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            action: InboundAction::Block,
            allowed_origins: Vec::new(),
            allow_any_origin: false,
            allowed_hosts: Vec::new(),
            allow_single_label_hosts: true,
            strict_host: false,
            allow_app_origins: true,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserConfigRaw {
    #[serde(default)]
    action: InboundAction,
    #[serde(default)]
    allowed_origins: Vec<String>,
    #[serde(default)]
    allow_any_origin: bool,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    #[serde(default = "d_true")]
    allow_single_label_hosts: bool,
    #[serde(default)]
    strict_host: bool,
    #[serde(default = "d_true")]
    allow_app_origins: bool,
}

impl TryFrom<BrowserConfigRaw> for BrowserConfig {
    type Error = String;

    fn try_from(r: BrowserConfigRaw) -> Result<Self, String> {
        let mut errs = Vec::new();
        for o in &r.allowed_origins {
            if o == "*" {
                if !r.allow_any_origin {
                    errs.push(
                        "inbound.http.browser.allowed_origins: '*' requires allow_any_origin: true"
                            .to_string(),
                    );
                }
            } else if let Err(e) = validate_origin_entry(o) {
                errs.push(format!(
                    "inbound.http.browser.allowed_origins entry {o:?}: {e}"
                ));
            }
        }
        for h in &r.allowed_hosts {
            if let Err(e) = validate_host_entry(h) {
                errs.push(format!(
                    "inbound.http.browser.allowed_hosts entry {h:?}: {e}"
                ));
            }
        }
        if !errs.is_empty() {
            return Err(errs.join("; "));
        }
        Ok(Self {
            action: r.action,
            allowed_origins: r.allowed_origins,
            allow_any_origin: r.allow_any_origin,
            allowed_hosts: r.allowed_hosts,
            allow_single_label_hosts: r.allow_single_label_hosts,
            strict_host: r.strict_host,
            allow_app_origins: r.allow_app_origins,
        })
    }
}

/// `scheme://host[:port]` (or `null`), ASCII, no path / query / userinfo.
fn validate_origin_entry(o: &str) -> Result<(), String> {
    if o == "null" {
        return Ok(());
    }
    let (scheme, rest) = o.split_once("://").ok_or("expected scheme://host[:port]")?;
    let mut sc = scheme.chars();
    if !sc.next().is_some_and(|c| c.is_ascii_alphabetic())
        || !sc.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return Err("invalid scheme".into());
    }
    if rest.contains(['/', '?', '#']) {
        return Err("an origin has no path (remove the trailing '/' and anything after it)".into());
    }
    if rest.contains('@') {
        return Err("an origin has no user info".into());
    }
    let host = match rest.strip_prefix('[') {
        Some(v6) => {
            let (addr, after) = v6.split_once(']').ok_or("unterminated '['")?;
            addr.parse::<std::net::Ipv6Addr>()
                .map_err(|_| "invalid IPv6 address")?;
            if !after.is_empty() {
                validate_port(after.strip_prefix(':').ok_or("junk after ']'")?)?;
            }
            return Ok(());
        }
        None => match rest.rsplit_once(':') {
            Some((h, p)) => {
                validate_port(p)?;
                h
            }
            None => rest,
        },
    };
    validate_host_name(host)
}

/// A host name (or IP literal) or `*.suffix`, without a port.
pub(crate) fn validate_host_entry(h: &str) -> Result<(), String> {
    if h.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    if h.contains(':') {
        return Err("write the host name without a port".into());
    }
    let name = h.strip_prefix("*.").unwrap_or(h);
    if name.contains('*') {
        return Err("only a leading '*.' wildcard is supported".into());
    }
    validate_host_name(name)
}

fn validate_host_name(h: &str) -> Result<(), String> {
    let h = h.strip_suffix('.').unwrap_or(h);
    if h.is_empty() {
        return Err("empty host".into());
    }
    if !h.is_ascii() {
        return Err("non-ASCII host; use the punycode (xn--) form".into());
    }
    if h.len() > 253 {
        return Err("host longer than 253 characters".into());
    }
    for label in h.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("empty or over-long label in host".into());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("invalid character in host label {label:?}"));
        }
    }
    Ok(())
}

fn validate_port(p: &str) -> Result<(), String> {
    match p.parse::<u16>() {
        Ok(n) if n > 0 && p.bytes().all(|b| b.is_ascii_digit()) => Ok(()),
        _ => Err(format!("invalid port {p:?}")),
    }
}

fn d_conn_per_ip() -> usize {
    128
}
fn d_inflight_per_client() -> usize {
    64
}
fn d_h2_keepalive_timeout() -> u64 {
    20
}

fn d_max_header_bytes() -> usize {
    16 * 1024
}
fn d_max_headers() -> usize {
    64
}
fn d_header_timeout() -> u64 {
    10
}
fn d_body_timeout() -> u64 {
    30
}
fn d_h2_streams() -> u32 {
    64
}
fn d_max_concurrent() -> usize {
    1024
}

/// A detector section. Detector-specific keys are kept in `settings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_weight")]
    pub weight: f32,
    #[serde(flatten)]
    pub settings: serde_yaml::Mapping,
}

impl DetectorConfig {
    /// Deserializes the detector-specific keys into `T`.
    pub fn settings<T: DeserializeOwned>(&self) -> Result<T, serde_yaml::Error> {
        serde_yaml::from_value(serde_yaml::Value::Mapping(self.settings.clone()))
    }
}

fn d_weight() -> f32 {
    1.0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DlpAction {
    Redact,
    Block,
    #[serde(alias = "alert-only", alias = "alert_only")]
    Alert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseDlpConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_holdback")]
    pub holdback_chars: usize,
    /// PII kind (`rrn`, `phone`, `card`, `account`, `email`, ...) -> action.
    /// Default: `{rrn: redact, card: block}`; `{}` turns PII checks off.
    #[serde(default = "d_pii")]
    pub pii: BTreeMap<String, DlpAction>,
    /// Default `block`; `null` turns secret checks off. Provider-format
    /// credentials (AWS, GitHub, Slack, OpenAI, private keys, ...) and
    /// literal passwords in URLs; keyword guesses (`password = "..."`)
    /// need a literal value, and documentation examples / placeholders /
    /// local development credentials are ignored.
    #[serde(default = "d_secrets")]
    pub secrets: Option<DlpAction>,
    /// Needs a tokens file, so there is no default.
    #[serde(default)]
    pub canary: Option<CanaryConfig>,
    /// Default `{action: block, links: alert, autoload_without_data:
    /// alert, url_allowlist: []}`; `null` turns it off.
    #[serde(default = "d_markdown_exfil")]
    pub markdown_exfil: Option<MarkdownExfilConfig>,
    /// `<script>` elements, `on*=` handler attributes and `javascript:`
    /// URLs (docs/05 D62). Default `alert`: rewriting HTML only helps a
    /// client that renders raw HTML from model output; chat UIs that
    /// escape it, API clients and coding agents (which write it to files)
    /// do not, and stripping `onClick=` breaks their code. Use `redact` for
    /// a client that renders raw HTML. `null` turns it off.
    #[serde(default = "d_dlp_alert")]
    pub sanitize: Option<DlpAction>,
    /// Long verbatim overlap (48+ chars) between the output and the
    /// request's system prompt. Default `alert`: RAG answers legitimately
    /// quote documents placed in the system prompt. `null` turns it off.
    #[serde(default = "d_dlp_alert")]
    pub system_prompt_leak: Option<DlpAction>,
    /// What a `redact` action does when the match is inside code: a
    /// fenced code block, an inline code span or tool-call arguments.
    /// `high_confidence` (default) still redacts high-confidence PII and
    /// only reports the rest (see [`RedactInCode`]), `alert` keeps the code
    /// byte for byte and reports it, `block` stops the response instead of
    /// handing a corrupted file to an agent, `redact` rewrites anyway
    /// (0.1.0 behaviour). Canary tokens, provider-format credentials,
    /// terminal control, invisible characters and `dangerous_code` keep
    /// their own action; `markdown_exfil` and `sanitize` matches in
    /// tool-call arguments are only reported (never rendered there). A
    /// rewrite that could break tool-call JSON blocks instead.
    #[serde(default)]
    pub redact_in_code: RedactInCode,
    /// How much of a redacted PII value is kept: `partial` (default,
    /// e.g. `900101-1******`, last four card digits) or `full` (every
    /// digit and the whole e-mail local part masked).
    #[serde(default)]
    pub pii_mask: PiiMaskMode,
    /// Terminal control sequences in model output (docs/05 D96).
    #[serde(default)]
    pub terminal_control: TerminalControlConfig,
    /// Dangerous code fragments in model output (docs/05 D96, code part).
    #[serde(default)]
    pub dangerous_code: DangerousCodeConfig,
    /// Keyword-free detection of long high-entropy tokens (secrets of
    /// unknown formats, D58). Off by default: hashes, UUIDs and base64 blobs
    /// are common in code output, so start with `action: alert`.
    #[serde(default)]
    pub secrets_high_entropy: Option<HighEntropyConfig>,
}

/// `response_dlp.redact_in_code`: what a `redact` action does inside code
/// (fenced code blocks, inline code, tool-call arguments).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactInCode {
    /// Redact high-confidence PII anyway: a resident / foreigner
    /// registration number with a valid checksum and birth date, a card
    /// number passing Luhn and the IIN check that is not a published test
    /// number. Only report the categories that are usually test data in
    /// code: phone numbers, account-like digit runs, e-mail addresses,
    /// passport / driver licence / business numbers (no checksum, or not
    /// personal), RRN-shaped numbers failing the checksum, and every
    /// non-PII rewrite (system prompt overlap, HTML sanitising, keyword
    /// secret guesses). Default.
    #[default]
    #[serde(alias = "high-confidence")]
    HighConfidence,
    /// Keep the code byte for byte and report it (the previous default).
    #[serde(alias = "alert-only", alias = "alert_only")]
    Alert,
    /// Rewrite anyway (0.1.0 behaviour).
    Redact,
    /// Stop the response instead of handing over corrupted code.
    Block,
}

/// `response_dlp.secrets_high_entropy`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HighEntropyConfig {
    #[serde(default = "d_he_action")]
    pub action: DlpAction,
    /// Minimum run length in chars.
    #[serde(default = "d_he_min_len")]
    pub min_len: usize,
    /// Minimum Shannon entropy in bits/char (hex runs use 0.8x this).
    #[serde(default = "d_he_min_entropy")]
    pub min_entropy: f64,
}

fn d_he_action() -> DlpAction {
    DlpAction::Alert
}
fn d_he_min_len() -> usize {
    32
}
fn d_he_min_entropy() -> f64 {
    4.0
}

/// `response_dlp.dangerous_code` (docs/05 D96, code part): fragments in
/// model output that hurt whoever runs, pastes or stores the output.
/// Per category: `alert` (default; models legitimately explain such
/// commands), `block`, `redact` (the fragment is replaced by a marker) or
/// `null` (off).
///
/// * `shell`: reverse / bind shells, download-and-execute from raw IPs,
///   plain HTTP or paste/short-link hosts, encoded execution
///   (`base64 -d | sh`, `powershell -enc`, `IEX(...DownloadString)`),
///   destructive commands (`rm -rf /`, `mkfs`, `dd of=/dev/sdX`, fork
///   bombs), disabling security tooling, credential theft piped to the
///   network, history wiping.
/// * `sql`: destructive or exfiltrating statements (`DROP DATABASE`,
///   `xp_cmdshell`, `INTO OUTFILE`, `LOAD_FILE`) and injection payloads.
/// * `path`: traversal into sensitive files (`../../etc/shadow`,
///   `/proc/self/environ`, `SAM` hive).
/// * `template`: template / expression-language injection (`{{
///   ...__class__ }}`, `${jndi:`, `<%= system(...) %>`, Spring `T(...)`).
/// * `csv_formula`: spreadsheet formula injection (DDE `cmd|`,
///   `HYPERLINK`, `IMPORTXML`, `WEBSERVICE`, ...) in CSV-like output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DangerousCodeConfig {
    #[serde(default = "d_code_alert")]
    pub shell: Option<DlpAction>,
    #[serde(default = "d_code_alert")]
    pub sql: Option<DlpAction>,
    #[serde(default = "d_code_alert")]
    pub path: Option<DlpAction>,
    #[serde(default = "d_code_alert")]
    pub template: Option<DlpAction>,
    #[serde(default = "d_code_alert")]
    pub csv_formula: Option<DlpAction>,
}

impl Default for DangerousCodeConfig {
    fn default() -> Self {
        Self {
            shell: d_code_alert(),
            sql: d_code_alert(),
            path: d_code_alert(),
            template: d_code_alert(),
            csv_formula: d_code_alert(),
        }
    }
}

fn d_code_alert() -> Option<DlpAction> {
    Some(DlpAction::Alert)
}

/// `response_dlp.terminal_control`: raw ANSI/VT escape sequences and C0/C1
/// controls (`raw`, default `redact`) and escaped textual forms such as
/// `\u001b` or `\x1b[` (`escaped_text`, default `alert`; `null` = off).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalControlConfig {
    #[serde(default = "d_ctrl_raw")]
    pub raw: DlpAction,
    #[serde(default = "d_ctrl_text")]
    pub escaped_text: Option<DlpAction>,
}

impl Default for TerminalControlConfig {
    fn default() -> Self {
        Self {
            raw: d_ctrl_raw(),
            escaped_text: d_ctrl_text(),
        }
    }
}

fn d_ctrl_raw() -> DlpAction {
    DlpAction::Redact
}
fn d_ctrl_text() -> Option<DlpAction> {
    Some(DlpAction::Alert)
}

/// `response_dlp.pii_mask`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiMaskMode {
    #[default]
    Partial,
    Full,
}

impl Default for ResponseDlpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            holdback_chars: d_holdback(),
            pii: d_pii(),
            secrets: d_secrets(),
            canary: None,
            markdown_exfil: d_markdown_exfil(),
            pii_mask: PiiMaskMode::Partial,
            terminal_control: TerminalControlConfig::default(),
            dangerous_code: DangerousCodeConfig::default(),
            secrets_high_entropy: None,
            sanitize: d_dlp_alert(),
            system_prompt_leak: d_dlp_alert(),
            redact_in_code: RedactInCode::default(),
        }
    }
}

fn d_dlp_alert() -> Option<DlpAction> {
    Some(DlpAction::Alert)
}
fn d_alert_action() -> DlpAction {
    DlpAction::Alert
}

fn d_pii() -> BTreeMap<String, DlpAction> {
    BTreeMap::from([
        ("rrn".to_string(), DlpAction::Redact),
        ("card".to_string(), DlpAction::Block),
    ])
}
fn d_secrets() -> Option<DlpAction> {
    Some(DlpAction::Block)
}
fn d_markdown_exfil() -> Option<MarkdownExfilConfig> {
    Some(MarkdownExfilConfig::default())
}

fn d_holdback() -> usize {
    64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryConfig {
    pub tokens_file: PathBuf,
    #[serde(default = "d_block")]
    pub action: DlpAction,
    #[serde(default = "d_critical")]
    pub severity: Severity,
}

fn d_block() -> DlpAction {
    DlpAction::Block
}
fn d_critical() -> Severity {
    Severity::Critical
}

/// `response_dlp.markdown_exfil` (docs/05 D61): rendered output that
/// sends data to a host outside `url_allowlist`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkdownExfilConfig {
    /// Zero-click channels whose URL carries data: markdown images, HTML
    /// `img`/`iframe`/`script`/..., CSS `url()`, reference definitions.
    /// Default `block`.
    #[serde(default = "d_block")]
    pub action: DlpAction,
    /// Clickable links (markdown, `<a href>`, autolinks) whose URL carries
    /// data. Default `alert`: a link needs a click and shows its target,
    /// and answers routinely link to search results, commits and videos
    /// with ids in the URL. `block` restores the 0.1.0 behaviour.
    #[serde(default = "d_alert_action")]
    pub links: DlpAction,
    /// Auto-loaded resources on such a host whose URL carries no data
    /// (README badges, fonts, CDN scripts, images): at most a tracking
    /// pixel. Default `alert`; `block` restores the 0.1.0 fail-closed
    /// behaviour (then list the hosts you render in `url_allowlist`).
    #[serde(default = "d_alert_action")]
    pub autoload_without_data: DlpAction,
    #[serde(default)]
    pub url_allowlist: Vec<String>,
}

impl Default for MarkdownExfilConfig {
    fn default() -> Self {
        Self {
            action: DlpAction::Block,
            links: DlpAction::Alert,
            autoload_without_data: DlpAction::Alert,
            url_allowlist: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Identity {
    SignedUser,
    ApiKey,
    Ip,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoBlockConfig {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default = "d_identity")]
    pub identity_priority: Vec<Identity>,
    #[serde(default = "d_user_header")]
    pub signed_user_header: String,
    /// Peers whose `X-Forwarded-For` is trusted.
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
    #[serde(default)]
    pub never_block_ip: Vec<IpNet>,
    /// rule_id or category names that trigger an immediate block.
    #[serde(default)]
    pub instant_triggers: Vec<String>,
    #[serde(default = "d_no_auto_stages")]
    pub no_auto_block_stages: Vec<shield_core::Stage>,
    #[serde(default = "d_escalation")]
    pub escalation: Vec<EscalationStep>,
    #[serde(default = "d_window")]
    pub window: DurationSpec,
    #[serde(default)]
    pub kernel_drop: KernelDropConfig,
    /// Failed auth attempts per IP within `window` treated as brute force.
    #[serde(default = "d_auth_fail")]
    pub auth_failure_threshold: u32,
    /// Strikes within `window` before the first block.
    #[serde(default = "d_strike_threshold")]
    pub strike_threshold: u32,
    /// API key ids that are never auto-blocked: violations of requests
    /// with such a key are only logged / alerted (like `never_block_ip`).
    /// A signed user behind the key can still be blocked as a user.
    #[serde(default)]
    pub never_block_keys: Vec<String>,
    /// Signed user ids that are never auto-blocked (alert / log only).
    #[serde(default)]
    pub never_block_users: Vec<String>,
    /// How strike evidence against IP-only principals (unauthenticated
    /// clients, or `identity_priority` resolving to the IP) is handled:
    /// many users may share one address (NAT, a chat front-end without
    /// per-user identity).
    #[serde(default)]
    pub shared_ip_policy: SharedIpPolicy,
    /// Strikes within `window` before an IP-only principal is blocked
    /// (`shared_ip_policy: threshold`).
    #[serde(default = "d_ip_strike_threshold")]
    pub ip_strike_threshold: u32,
    /// Repeats of the same violation (rule id + stage) by one principal
    /// within this window count as one strike, so an agent retrying a
    /// rejected request does not collect N strikes. `0s` disables.
    #[serde(default = "d_strike_dedup_window")]
    pub strike_dedup_window: DurationSpec,
    /// Rule ids or category names whose findings never count as strikes
    /// (in addition to the built-in non-attack findings).
    #[serde(default)]
    pub no_strike_rules: Vec<String>,
}

/// `auto_block.shared_ip_policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedIpPolicy {
    /// IP-only principals need `ip_strike_threshold` strikes; instant
    /// triggers from request content count as one strike for them (only
    /// transport-level instant triggers, e.g. probes, block at once).
    #[default]
    Threshold,
    /// IP-only principals are blocked only by transport-level instant
    /// triggers; request-content evidence is logged, never blocked.
    AlertOnly,
    /// Same rules as keys and users (`strike_threshold`, every instant
    /// trigger): the v0.1.0 behaviour.
    Block,
}

impl Default for AutoBlockConfig {
    fn default() -> Self {
        serde_yaml::from_str("{}").expect("defaults")
    }
}

fn d_identity() -> Vec<Identity> {
    vec![Identity::SignedUser, Identity::ApiKey, Identity::Ip]
}
fn d_user_header() -> String {
    "X-Shield-User".into()
}
fn d_no_auto_stages() -> Vec<shield_core::Stage> {
    vec![
        shield_core::Stage::ToolResult,
        shield_core::Stage::RagContext,
    ]
}
fn d_escalation() -> Vec<EscalationStep> {
    use std::time::Duration;
    vec![
        EscalationStep::For(Duration::from_secs(600)),
        EscalationStep::For(Duration::from_secs(3600)),
        EscalationStep::For(Duration::from_secs(86400)),
        EscalationStep::Manual,
    ]
}
fn d_window() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(86400))
}
fn d_auth_fail() -> u32 {
    10
}
fn d_strike_threshold() -> u32 {
    3
}
fn d_ip_strike_threshold() -> u32 {
    10
}
fn d_strike_dedup_window() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(60))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelDropConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "d_ipset")]
    pub ipset: String,
    #[serde(default = "d_after_level")]
    pub after_level: u8,
    /// Full re-sync of the nft sets (flush + re-add) at this interval, so
    /// elements lost to a firewall reload or a failed command come back.
    /// `0s` disables the periodic re-sync (failures are still retried).
    #[serde(default = "d_kernel_resync")]
    pub resync_interval: DurationSpec,
}

impl Default for KernelDropConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ipset: d_ipset(),
            after_level: d_after_level(),
            resync_interval: d_kernel_resync(),
        }
    }
}

fn d_kernel_resync() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(300))
}

fn d_ipset() -> String {
    "shield_block".into()
}
fn d_after_level() -> u8 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyConfig {
    #[serde(default = "d_dedup")]
    pub dedup_window_s: u64,
    /// Node name put in webhook payloads.
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub targets: Vec<NotifyTarget>,
    /// Base URL of the admin API, used for links in notifications.
    #[serde(default)]
    pub admin_base_url: Option<String>,
    /// Internal networks webhook targets may resolve to (e.g. `10.0.0.0/8`
    /// for an on-prem receiver), in addition to `SHIELD_NOTIFY_ALLOWED_NETS`.
    /// Loopback, link-local (incl. cloud metadata) and catch-all entries
    /// stay refused unless listed exactly (see shield-notify).
    #[serde(default)]
    pub allowed_nets: Vec<IpNet>,
    /// Most undelivered (pending / failed) deliveries kept per target; the
    /// oldest lowest-severity ones beyond it are dropped and counted.
    /// 0 = unlimited.
    #[serde(default = "d_max_pending_per_target")]
    pub max_pending_per_target: u32,
    /// Sustained webhook rate per target (messages per minute). Messages
    /// over the budget are folded into a periodic digest per event type.
    /// `system.*` events and digests are never rate limited. 0 = unlimited.
    #[serde(default = "d_rate_per_minute")]
    pub rate_per_minute: u32,
    /// Burst size of the per-target rate limit.
    #[serde(default = "d_rate_burst")]
    pub rate_burst: u32,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            dedup_window_s: d_dedup(),
            node: None,
            targets: Vec::new(),
            admin_base_url: None,
            allowed_nets: Vec::new(),
            max_pending_per_target: d_max_pending_per_target(),
            rate_per_minute: d_rate_per_minute(),
            rate_burst: d_rate_burst(),
        }
    }
}

fn d_dedup() -> u64 {
    300
}
fn d_max_pending_per_target() -> u32 {
    10_000
}
fn d_rate_per_minute() -> u32 {
    60
}
fn d_rate_burst() -> u32 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyTarget {
    pub url: String,
    #[serde(default)]
    pub min_severity: Option<Severity>,
    /// Glob patterns over event types (`inbound.*`); empty = all.
    #[serde(default)]
    pub types: Vec<String>,
    #[serde(default, deserialize_with = "crate::secret::notify_secret")]
    pub secret: Option<String>,
    /// Payload format. Default: `slack` for `hooks.slack.com` URLs,
    /// otherwise `generic` (the Shield event JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<NotifyFormat>,
}

impl NotifyTarget {
    /// Configured format, or the one implied by the URL host.
    pub fn effective_format(&self) -> NotifyFormat {
        self.format
            .unwrap_or_else(|| NotifyFormat::for_url(&self.url))
    }
}

/// Webhook payload format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyFormat {
    /// Shield event JSON (docs/04).
    #[default]
    Generic,
    /// Slack incoming-webhook JSON: `{"text": "..."}`.
    Slack,
}

impl NotifyFormat {
    /// `slack` for `hooks.slack.com` URLs, otherwise `generic`.
    pub fn for_url(url: &str) -> Self {
        let host = url
            .split_once("://")
            .map_or(url, |(_, r)| r)
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
        let host = host.split(':').next().unwrap_or("");
        if host
            .trim_end_matches('.')
            .eq_ignore_ascii_case("hooks.slack.com")
        {
            Self::Slack
        } else {
            Self::Generic
        }
    }
}

/// The database of the history (`history.driver`); must match the scheme
/// of `history.url`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryDriver {
    /// A SQLite file next to the other state files (`sqlite://...`).
    #[default]
    Sqlite,
    /// A PostgreSQL database (`postgres://...`), one per Shield instance.
    Postgres,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryConfig {
    /// `sqlite` (default) or `postgres`; must match the scheme of `url`.
    #[serde(default)]
    pub driver: HistoryDriver,
    /// `sqlite:///var/lib/shield/history.db` (default
    /// `sqlite://shield-history.db`), or
    /// `postgres://user@host:5432/dbname?sslmode=verify-full&sslrootcert=/etc/shield/pg-ca.pem`:
    /// one database (or schema, `options=-c search_path=...`) per Shield
    /// instance; a database in use by another instance, or written with
    /// another audit chain key, is refused (history then runs degraded).
    /// Query parameters accepted: `sslmode`, `sslrootcert`, `sslcert`,
    /// `sslkey`, `application_name`, `options`, `host`, `hostaddr`, `port`,
    /// `dbname`, `user`, `statement-cache-capacity`. The password is best
    /// given by `password_file` (or `PGPASSWORD` / `PGPASSFILE` in the
    /// service's environment); never in a `password=` query parameter.
    #[serde(default = "d_history_url")]
    pub url: String,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub store_raw: bool,
    /// 32-byte key file (hex). Encrypts stored raw bodies and, when no
    /// chain key file exists next to a SQLite database, derives the audit
    /// chain key. Required with PostgreSQL (the audit chain key and the
    /// kill switch record are derived from it).
    #[serde(default)]
    pub raw_encryption_key_file: Option<PathBuf>,
    /// PostgreSQL only: file holding the database password (its first
    /// line; mode 0600 or 0400, refused when group or others can write
    /// it). Not with a password in `url`. Default: none (the password, if
    /// any, comes from `url`, `PGPASSWORD` or the `PGPASSFILE` file).
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// Capacity of the in-memory event queue in front of the writer.
    #[serde(default = "d_queue_size")]
    pub queue_size: usize,
    /// Optional cap on the space used by the database (MiB). When the
    /// used pages exceed it, the oldest events are removed early (with a
    /// signed retention anchor, like normal retention). 0 = no cap.
    #[serde(default)]
    pub max_db_mb: u64,
    /// Free-space watermark of the volume holding a SQLite database (MiB).
    /// Below it (or below `min_free_disk_pct`, whichever is smaller),
    /// non-critical events, request logs and raw bodies are not written
    /// and a `system.degraded` alert is raised; writing resumes
    /// automatically. 0 = off.
    #[serde(default = "d_min_free_disk_mb")]
    pub min_free_disk_mb: u64,
    /// Free-space watermark as a percentage of the volume size (see
    /// `min_free_disk_mb`). 0 = use `min_free_disk_mb` only.
    #[serde(default = "d_min_free_disk_pct")]
    pub min_free_disk_pct: u8,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            driver: HistoryDriver::Sqlite,
            url: d_history_url(),
            retention: RetentionConfig::default(),
            store_raw: false,
            raw_encryption_key_file: None,
            password_file: None,
            queue_size: d_queue_size(),
            max_db_mb: 0,
            min_free_disk_mb: d_min_free_disk_mb(),
            min_free_disk_pct: d_min_free_disk_pct(),
        }
    }
}

fn d_min_free_disk_mb() -> u64 {
    1024
}

/// The `postgres://` (or `postgresql://`) URL of a PostgreSQL history,
/// split into its parts without any network access. The parts are kept as
/// written (percent-encoded). Error messages never quote the URL or a
/// value of it (they can hold a password): they name the part or the
/// query parameter.
#[derive(Clone, PartialEq, Eq)]
pub struct PostgresUrl {
    scheme: String,
    user: Option<String>,
    password: Option<String>,
    /// As written: a name, an IPv4 address, `[v6]`, or empty.
    host: String,
    port: Option<String>,
    /// `/dbname`, or empty.
    path: String,
    params: Vec<(String, String)>,
}

impl std::fmt::Debug for PostgresUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.redacted())
    }
}

/// `sslmode` values (libpq's).
pub const PG_SSLMODES: &[&str] = &[
    "disable",
    "allow",
    "prefer",
    "require",
    "verify-ca",
    "verify-full",
];

/// Query parameters of a PostgreSQL history URL (sqlx's, without
/// `password`), with their aliases.
const PG_PARAMS: &[&str] = &[
    "sslmode",
    "ssl-mode",
    "sslrootcert",
    "ssl-root-cert",
    "ssl-ca",
    "sslcert",
    "ssl-cert",
    "sslkey",
    "ssl-key",
    "application_name",
    "options",
    "host",
    "hostaddr",
    "port",
    "dbname",
    "user",
    "statement-cache-capacity",
];

/// Percent-decodes `s` (invalid escapes are kept as written).
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (b[i], b.get(i + 1).copied(), b.get(i + 2).copied()) {
            (b'%', Some(h), Some(l)) if hex(h).is_some() && hex(l).is_some() => {
                out.push((hex(h).unwrap_or(0) * 16 + hex(l).unwrap_or(0)) as u8);
                i += 3;
            }
            (b'+', _, _) => {
                out.push(b' ');
                i += 1;
            }
            (c, _, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encodes everything but RFC 3986 unreserved characters.
fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A query parameter name for an error message: printable, bounded.
fn param_name_for_message(k: &str) -> String {
    let k: String = k.chars().filter(|c| !c.is_control()).take(40).collect();
    format!("{k:?}")
}

impl PostgresUrl {
    /// Whether `url` is a PostgreSQL URL (by its scheme).
    pub fn is_postgres(url: &str) -> bool {
        url.starts_with("postgres://") || url.starts_with("postgresql://")
    }

    /// `None` when `url` is not a PostgreSQL URL; else the parts, or why
    /// it is refused.
    pub fn parse(url: &str) -> Option<Result<Self, String>> {
        if !Self::is_postgres(url) {
            return None;
        }
        Some(Self::parse_inner(url))
    }

    fn parse_inner(url: &str) -> Result<Self, String> {
        let (scheme, rest) = url.split_once("://").unwrap_or(("postgres", url));
        if rest.contains('#') {
            return Err("a PostgreSQL history.url has no #fragment".into());
        }
        let (before_query, query) = match rest.split_once('?') {
            Some((b, q)) => (b, Some(q)),
            None => (rest, None),
        };
        let (authority, path) = match before_query.find('/') {
            Some(i) => (&before_query[..i], &before_query[i..]),
            None => (before_query, ""),
        };
        if path.len() > 1 && path[1..].contains('/') {
            return Err("the database name in history.url has a '/'".into());
        }
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        let (user, password) = match userinfo {
            None => (None, None),
            Some(u) => match u.split_once(':') {
                Some((n, p)) => (Some(n.to_string()), Some(p.to_string())),
                None => (Some(u.to_string()), None),
            },
        };
        if hostport.contains(',') {
            return Err(
                "history.url names several hosts; one PostgreSQL server per history".into(),
            );
        }
        let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
            let (h, after) = v6
                .split_once(']')
                .ok_or("history.url has an unterminated [IPv6] host")?;
            let port = match after {
                "" => None,
                p => Some(
                    p.strip_prefix(':')
                        .ok_or("history.url has text after the [IPv6] host")?
                        .to_string(),
                ),
            };
            (format!("[{h}]"), port)
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), Some(p.to_string())),
                None => (hostport.to_string(), None),
            }
        };
        if let Some(p) = &port {
            if p.parse::<u16>().map_or(true, |p| p == 0) {
                return Err("the port in history.url is not a port number".into());
            }
        }
        if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("the host in history.url has whitespace or control characters".into());
        }
        let mut params = Vec::new();
        for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let key = pct_decode(k);
            if key == "password" {
                return Err(
                    "history.url has a password= query parameter: give the password in \
                     history.password_file (or PGPASSWORD / PGPASSFILE) instead"
                        .into(),
                );
            }
            if !PG_PARAMS.contains(&key.as_str()) {
                return Err(format!(
                    "history.url has the query parameter {}, which Shield does not use; \
                     accepted: {}",
                    param_name_for_message(&key),
                    PG_PARAMS.join(", ")
                ));
            }
            if matches!(key.as_str(), "sslmode" | "ssl-mode")
                && !PG_SSLMODES.contains(&pct_decode(v).as_str())
            {
                return Err(format!(
                    "history.url: sslmode must be one of {}",
                    PG_SSLMODES.join(", ")
                ));
            }
            params.push((k.to_string(), v.to_string()));
        }
        Ok(Self {
            scheme: scheme.to_string(),
            user,
            password,
            host,
            port,
            path: path.to_string(),
            params,
        })
    }

    /// Whether the URL holds a password (`user:password@`).
    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    /// The decoded value of query parameter `key` (or of an alias of it).
    pub fn param(&self, key: &str) -> Option<String> {
        let aliases: &[&str] = match key {
            "sslmode" => &["sslmode", "ssl-mode"],
            "sslrootcert" => &["sslrootcert", "ssl-root-cert", "ssl-ca"],
            "sslcert" => &["sslcert", "ssl-cert"],
            "sslkey" => &["sslkey", "ssl-key"],
            other => return self.find_param(&[other]),
        };
        self.find_param(aliases)
    }

    fn find_param(&self, keys: &[&str]) -> Option<String> {
        self.params
            .iter()
            .rev()
            .find(|(k, _)| keys.contains(&pct_decode(k).as_str()))
            .map(|(_, v)| pct_decode(v))
    }

    /// The `sslmode` written in the URL, else `PGSSLMODE` of `env`, else
    /// `prefer` (sqlx's and libpq's default).
    pub fn sslmode(&self, env: impl Fn(&str) -> Option<String>) -> String {
        self.param("sslmode")
            .or_else(|| env("PGSSLMODE").filter(|m| PG_SSLMODES.contains(&m.as_str())))
            .unwrap_or_else(|| "prefer".into())
    }

    /// The server's host as written (`host=` parameter first; empty when
    /// none is written).
    pub fn host(&self) -> String {
        self.param("host").unwrap_or_else(|| pct_decode(&self.host))
    }

    /// The server is on this machine: a Unix socket, `localhost`, a
    /// loopback address, or no host written (sqlx then uses `PGHOST`, a
    /// local socket or `localhost`). Then TLS adds nothing.
    pub fn host_is_local(&self, env: impl Fn(&str) -> Option<String>) -> bool {
        let addr_local = |h: &str| {
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        };
        if let Some(a) = self.param("hostaddr") {
            return addr_local(&a);
        }
        let mut host = self.host();
        if host.is_empty() {
            host = env("PGHOST").unwrap_or_default();
        }
        host.is_empty()
            || host.starts_with('/')
            || host.eq_ignore_ascii_case("localhost")
            || addr_local(&host)
    }

    /// The URL with the password replaced by `<redacted>`: what may be
    /// shown or logged.
    pub fn redacted(&self) -> String {
        self.render(self.password.as_ref().map(|_| "<redacted>"))
    }

    /// The URL to connect with, with `password` (encoded here) in place
    /// of any written one, and `application_name` when none is written.
    /// Holds the password: never show or log it.
    pub fn connect_string(&self, password: Option<&str>) -> String {
        let encoded = password.map(pct_encode);
        let mut s = self.render(encoded.as_deref().or(self.password.as_deref()));
        if self.param("application_name").is_none() {
            s.push(if self.params.is_empty() { '?' } else { '&' });
            s.push_str("application_name=llm-shield");
        }
        s
    }

    fn render(&self, password: Option<&str>) -> String {
        let mut s = format!("{}://", self.scheme);
        if let Some(u) = &self.user {
            s.push_str(u);
            if let Some(p) = password {
                s.push(':');
                s.push_str(p);
            }
            s.push('@');
        }
        s.push_str(&self.host);
        if let Some(p) = &self.port {
            s.push(':');
            s.push_str(p);
        }
        s.push_str(&self.path);
        for (i, (k, v)) in self.params.iter().enumerate() {
            s.push(if i == 0 { '?' } else { '&' });
            s.push_str(k);
            s.push('=');
            s.push_str(v);
        }
        s
    }
}

/// Shows the URL without its password ([`HistoryConfig::url_for_display`]).
impl std::fmt::Debug for HistoryConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryConfig")
            .field("driver", &self.driver)
            .field("url", &self.url_for_display())
            .field("retention", &self.retention)
            .field("store_raw", &self.store_raw)
            .field("raw_encryption_key_file", &self.raw_encryption_key_file)
            .field("password_file", &self.password_file)
            .field("queue_size", &self.queue_size)
            .field("max_db_mb", &self.max_db_mb)
            .field("min_free_disk_mb", &self.min_free_disk_mb)
            .field("min_free_disk_pct", &self.min_free_disk_pct)
            .finish()
    }
}

impl HistoryConfig {
    /// The history URL as it may be shown: a PostgreSQL password replaced
    /// by `<redacted>` (a URL that does not parse is shown by its scheme
    /// only).
    pub fn url_for_display(&self) -> String {
        match PostgresUrl::parse(&self.url) {
            None => self.url.clone(),
            Some(Ok(u)) => u.redacted(),
            Some(Err(_)) => format!(
                "{}://<not shown>",
                self.url.split("://").next().unwrap_or("")
            ),
        }
    }
}
fn d_min_free_disk_pct() -> u8 {
    2
}

fn d_queue_size() -> usize {
    10_000
}

fn d_history_url() -> String {
    "sqlite://shield-history.db".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    /// Days events (and block / admin audit rows) are kept. Values below 1
    /// are raised to 1 and values above 36500 are lowered to 36500 (with a
    /// warning) by shield-history.
    #[serde(default = "d_events_days")]
    pub events_days: u32,
    /// Days request-log rows and raw bodies are kept (same bounds).
    #[serde(default = "d_reqlog_days")]
    pub request_log_days: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            events_days: d_events_days(),
            request_log_days: d_reqlog_days(),
        }
    }
}

fn d_events_days() -> u32 {
    365
}
fn d_reqlog_days() -> u32 {
    90
}

fn d_true() -> bool {
    true
}

/// `inbound.responses_api`: the OpenAI Responses API (`POST /v1/responses`
/// and the stored-response routes `GET` / `DELETE /v1/responses/{id}`,
/// `GET /v1/responses/{id}/input_items`, `POST /v1/responses/{id}/cancel`).
/// Requests run through the same pipeline as `/v1/chat/completions` (auth,
/// limits, quotas, detectors, risk, tool hygiene, parameter and system-role
/// policy) and responses through the same DLP, tool guard and stream
/// shaping. Served only while `/v1/chat/completions` is in
/// `inbound.allowed_paths`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponsesApiConfig {
    /// Serve the Responses API routes.
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// `store` of created responses: `allow` (default) forwards the
    /// client's value and binds each stored response id to the principal
    /// that created it (only it can retrieve, delete or continue it);
    /// `force_false` always sends `store: false` (no state on the model
    /// server; `previous_response_id` then cannot work).
    #[serde(default)]
    pub store: ResponsesStorePolicy,
    /// Built-in (server-executed) tools not listed in
    /// `allow_builtin_tools`, and remote MCP tools: `strip` (default:
    /// removed before forwarding, with an aggregated alert event; agents
    /// such as Codex CLI declare `web_search` in every request) or `reject`
    /// (400).
    #[serde(default)]
    pub builtin_tools: BuiltinToolsAction,
    /// Built-in tool types forwarded to the model server. Their execution
    /// and results stay outside Shield's inspection (only the final output
    /// items pass the response DLP). Remote MCP (`mcp`) cannot be listed:
    /// its `server_url` makes the model server connect to any address.
    #[serde(default)]
    pub allow_builtin_tools: Vec<BuiltinToolType>,
    /// Forward reasoning `encrypted_content` (and the
    /// `reasoning.encrypted_content` include) in both directions. Off by
    /// default: it is opaque to Shield, and a server that does not really
    /// encrypt it would carry uninspected text.
    #[serde(default)]
    pub allow_encrypted_reasoning: bool,
    /// Most stored-response bindings kept (the oldest are dropped first;
    /// at least 1).
    #[serde(default = "d_responses_max_stored")]
    pub max_stored_responses: usize,
    /// Hours a stored-response binding is kept (`0` = until evicted by
    /// `max_stored_responses`).
    #[serde(default = "d_responses_ttl_h")]
    pub stored_ttl_h: u64,
    /// Keep the bindings across restarts (`responses-state.json` next to a
    /// file-backed history database).
    #[serde(default = "d_true")]
    pub persist: bool,
}

impl Default for ResponsesApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            store: ResponsesStorePolicy::default(),
            builtin_tools: BuiltinToolsAction::default(),
            allow_builtin_tools: Vec::new(),
            allow_encrypted_reasoning: false,
            max_stored_responses: d_responses_max_stored(),
            stored_ttl_h: d_responses_ttl_h(),
            persist: true,
        }
    }
}

fn d_responses_max_stored() -> usize {
    50_000
}
fn d_responses_ttl_h() -> u64 {
    30 * 24
}

/// `inbound.responses_api.store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponsesStorePolicy {
    #[default]
    Allow,
    ForceFalse,
}

/// `inbound.responses_api.builtin_tools`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinToolsAction {
    Reject,
    /// Default: agents such as Codex CLI always declare `web_search`.
    #[default]
    Strip,
}

/// A built-in Responses API tool type that may be allowlisted (dated
/// variants such as `web_search_preview_2025_03_11` match their base name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinToolType {
    WebSearch,
    WebSearchPreview,
    FileSearch,
    CodeInterpreter,
    ComputerUsePreview,
    Computer,
    ImageGeneration,
    LocalShell,
    Shell,
    ApplyPatch,
    Custom,
}

impl BuiltinToolType {
    /// The wire name (`type` of the tool).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WebSearch => "web_search",
            Self::WebSearchPreview => "web_search_preview",
            Self::FileSearch => "file_search",
            Self::CodeInterpreter => "code_interpreter",
            Self::ComputerUsePreview => "computer_use_preview",
            Self::Computer => "computer",
            Self::ImageGeneration => "image_generation",
            Self::LocalShell => "local_shell",
            Self::Shell => "shell",
            Self::ApplyPatch => "apply_patch",
            Self::Custom => "custom",
        }
    }
}

#[cfg(test)]
mod browser_config_tests {
    use super::*;

    fn parse(y: &str) -> Result<BrowserConfig, String> {
        serde_yaml::from_str::<BrowserConfig>(y).map_err(|e| e.to_string())
    }

    #[test]
    fn defaults() {
        let b = InboundConfig::default().http.browser;
        assert_eq!(b.action, InboundAction::Block);
        assert!(b.allowed_origins.is_empty());
        assert!(b.allowed_hosts.is_empty());
        assert!(!b.allow_any_origin);
        assert!(b.allow_single_label_hosts);
        assert!(parse("{}").unwrap().allow_single_label_hosts);
    }

    #[test]
    fn accepts_valid_entries() {
        let b = parse(
            "action: alert\nallowed_origins: [\"https://chat.example.internal\", \"http://10.0.0.5:3000\", \"null\", \"https://[::1]:8080\", \"chrome-extension://abc\"]\nallowed_hosts: [\"shield.corp.example\", \"*.corp.example\", \"10.0.0.5\", \"Host.Example.\"]",
        )
        .unwrap();
        assert_eq!(b.action, InboundAction::Alert);
        assert_eq!(b.allowed_origins.len(), 5);
    }

    #[test]
    fn rejects_bad_entries() {
        for bad in [
            "allowed_origins: [\"*\"]",
            "allowed_origins: [\"https://a.example/\"]",
            "allowed_origins: [\"https://a.example/path\"]",
            "allowed_origins: [\"a.example\"]",
            "allowed_origins: [\"https://user@a.example\"]",
            "allowed_origins: [\"https://a.example:99999\"]",
            "allowed_origins: [\"https://a.example:0\"]",
            "allowed_origins: [\"https://bücher.example\"]",
            "allowed_origins: [\"https://[zz]:1\"]",
            "allowed_origins: [\"1https://a.example\"]",
            "allowed_hosts: [\"a.example:8443\"]",
            "allowed_hosts: [\"a.*.example\"]",
            "allowed_hosts: [\"*\"]",
            "allowed_hosts: [\"\"]",
            "allowed_hosts: [\"bad host\"]",
            "unknown_key: 1",
        ] {
            assert!(parse(bad).is_err(), "{bad} should be rejected");
        }
        assert!(parse("allow_any_origin: true\nallowed_origins: [\"*\"]").is_ok());
    }

    #[test]
    fn full_config_path() {
        let y = "upstream: { url: \"http://127.0.0.1:1\" }\nauth: { required: false }\ninbound:\n  http:\n    browser:\n      allowed_origins: [\"https://a.example/\"]\n";
        assert!(crate::Config::from_yaml_str(y).is_err());
    }
}

/// v0.1.0 configs keep loading and an explicitly set value keeps its
/// meaning; only the defaults changed.
#[cfg(test)]
mod ops_defaults_tests {
    use super::*;

    const BASE: &str =
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n";

    #[test]
    fn explicit_v0_1_values_are_kept() {
        let y = format!(
            "{BASE}inbound:
  max_body_kb: 512
  max_messages: 100
  max_input_tokens: 32000
  json_max_depth: 32
  unknown_fields: reject
  server_owned_action: reject
  server_owned_fields: [bootstrap_host, chat_template_kwargs, \"guided_*\"]
  rate_limit: {{ per_key_rpm: 60, per_ip_rpm: 120 }}
  params:
    max_tokens_cap: 4096
    deny: [logprobs, top_logprobs, logit_bias]
  http:
    max_inflight_per_client: 64
    browser: {{ action: block }}
"
        );
        let c = crate::Config::from_yaml_str_with(&y, |_| None).unwrap();
        let ib = &c.inbound;
        assert_eq!(ib.max_body_kb, 512);
        assert_eq!(ib.max_messages, 100);
        assert_eq!(ib.max_input_tokens, 32000);
        assert_eq!(ib.json_max_depth, 32);
        assert_eq!(ib.unknown_fields, UnknownFieldsPolicy::Reject);
        assert_eq!(ib.server_owned_action, ServerOwnedAction::Reject);
        assert!(field_matches(&ib.server_owned_fields, "guided_json"));
        assert!(field_matches(
            &ib.server_owned_fields,
            "chat_template_kwargs"
        ));
        assert_eq!(ib.rate_limit.per_key_rpm, 60);
        assert_eq!(ib.params.max_tokens_cap, 4096);
        assert_eq!(ib.params.deny.len(), 3);
        // New keys take their defaults alongside.
        assert!(!ib.params.insert_max_tokens);
        assert_eq!(ib.rate_limit.ip_authenticated_rpm(), 1200);
        assert_eq!(ib.http.inflight_authenticated(), 640);
        assert!(ib.http.browser.allow_app_origins);
    }

    #[test]
    fn new_keys_parse() {
        let y = format!(
            "{BASE}inbound:
  max_embedding_input_tokens: 512
  max_embedding_batch_tokens: 4096
  detector_timeout_per_mib_ms: 0
  detect_budget_scale: 0
  rate_limit: {{ per_ip_authenticated_rpm: 300, jwt_org_rpm: 5000 }}
  params:
    insert_max_tokens: true
    chat_template_kwargs_allow: [enable_thinking]
  http:
    max_inflight_per_client_authenticated: 100
    browser: {{ allow_app_origins: false }}
"
        );
        let c = crate::Config::from_yaml_str_with(&y, |_| None).unwrap();
        let ib = &c.inbound;
        assert_eq!(ib.max_embedding_input_tokens, 512);
        assert_eq!(ib.max_embedding_batch_tokens, 4096);
        assert_eq!(ib.detector_timeout_per_mib_ms, 0);
        assert_eq!(ib.detect_budget_scale, 0);
        assert_eq!(ib.rate_limit.ip_authenticated_rpm(), 300);
        assert_eq!(ib.rate_limit.jwt_org_rpm, Some(5000));
        assert!(ib.params.insert_max_tokens);
        assert_eq!(ib.params.chat_template_kwargs_allow, ["enable_thinking"]);
        assert_eq!(ib.http.inflight_authenticated(), 100);
        assert!(!ib.http.browser.allow_app_origins);
    }

    #[test]
    fn defaults() {
        let ib = InboundConfig::default();
        assert_eq!(ib.detector_timeout_ms, 200);
        assert_eq!(ib.detector_timeout_per_mib_ms, 400);
        assert_eq!(ib.detect_budget_scale, 8);
        assert_eq!(ib.max_embedding_input_tokens, 32_768);
        assert_eq!(ib.max_embedding_batch_tokens, 2 * 1024 * 1024);
        assert_eq!(
            ib.params.chat_template_kwargs_allow,
            ["enable_thinking", "thinking", "reasoning_effort"]
        );
    }
}
