//! Serde schema mirroring `config/shield.example.yaml`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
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
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            api: d_api_addr(),
            egress: None,
            admin: None,
        }
    }
}

fn d_api_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8443))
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
    /// mTLS client CA bundle (v1).
    #[serde(default)]
    pub client_ca: Option<PathBuf>,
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
    #[serde(default = "d_upstream_timeout")]
    pub timeout_s: u64,
    #[serde(default = "d_connect_timeout")]
    pub connect_timeout_s: u64,
    /// Internal credential sent upstream as `Authorization: Bearer`. The
    /// client's credential is never forwarded.
    #[serde(default)]
    pub api_key: Option<String>,
}

fn d_upstream_timeout() -> u64 {
    120
}
fn d_connect_timeout() -> u64 {
    5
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
    /// HMAC-SHA256 secret used to verify `X-Shield-User` from app servers
    /// (signature header: `<signed_user_header>-Signature`, hex).
    #[serde(default)]
    pub signed_user_secret: Option<String>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            required: true,
            keys: Vec::new(),
            signed_user_secret: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyConfig {
    pub id: String,
    /// Hex SHA-256 of the key (preferred).
    #[serde(default)]
    pub sha256: Option<String>,
    /// Plaintext key (e.g. `${TEAM_A_KEY}`); hashed at load time and dropped.
    #[serde(default, skip_serializing)]
    pub key: Option<String>,
    /// Allowed models; `["*"]` = all.
    #[serde(default = "d_all_models")]
    pub models: Vec<String>,
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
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
    #[serde(default = "d_max_body_kb")]
    pub max_body_kb: usize,
    #[serde(default = "d_max_messages")]
    pub max_messages: usize,
    /// Heuristic upper bound on prompt tokens (estimated, not tokenized).
    #[serde(default = "d_max_input_tokens")]
    pub max_input_tokens: usize,
    #[serde(default = "d_json_depth")]
    pub json_max_depth: usize,
    #[serde(default)]
    pub unknown_fields: UnknownFieldsPolicy,
    #[serde(default)]
    pub client_system_role: SystemRolePolicy,
    /// Used when `client_system_role: replace`.
    #[serde(default)]
    pub system_prompt: Option<String>,
    #[serde(default = "d_allowed_paths")]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub quota: QuotaConfig,
    #[serde(default)]
    pub params: ParamsConfig,
    #[serde(default)]
    pub http: HttpLimitsConfig,
    #[serde(default = "d_detector_timeout")]
    pub detector_timeout_ms: u64,
    /// Detector sections keyed by detector name. `enabled`/`weight` are
    /// common; everything else is detector-specific (see [`DetectorConfig::settings`]).
    #[serde(default)]
    pub detectors: BTreeMap<String, DetectorConfig>,
    #[serde(default)]
    pub thresholds: Thresholds,
}

impl Default for InboundConfig {
    fn default() -> Self {
        serde_yaml::from_str("{}").expect("defaults")
    }
}

fn d_max_body_kb() -> usize {
    512
}
fn d_max_messages() -> usize {
    100
}
fn d_max_input_tokens() -> usize {
    32000
}
fn d_json_depth() -> usize {
    32
}
fn d_detector_timeout() -> u64 {
    200
}
fn d_allowed_paths() -> Vec<String> {
    SUPPORTED_PATHS.iter().map(|s| s.to_string()).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownFieldsPolicy {
    /// 400 on unknown top-level fields.
    #[default]
    Reject,
    /// Drop unknown top-level fields before forwarding.
    Strip,
    /// Forward as-is.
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
    #[serde(default = "d_key_rpm")]
    pub per_key_rpm: u32,
    #[serde(default = "d_ip_rpm")]
    pub per_ip_rpm: u32,
    /// Burst size; defaults to the rpm value.
    #[serde(default)]
    pub burst: Option<u32>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_key_rpm: d_key_rpm(),
            per_ip_rpm: d_ip_rpm(),
            burst: None,
        }
    }
}

fn d_key_rpm() -> u32 {
    60
}
fn d_ip_rpm() -> u32 {
    120
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaConfig {
    #[serde(default)]
    pub per_key_daily_tokens: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamsConfig {
    /// `max_tokens` / `max_completion_tokens` are clamped to this value and
    /// inserted when missing.
    #[serde(default = "d_max_tokens_cap")]
    pub max_tokens_cap: u64,
    #[serde(default = "d_max_n")]
    pub max_n: u64,
    /// Parameters rejected when present with a non-null / non-false value.
    #[serde(default = "d_deny")]
    pub deny: Vec<String>,
    /// Remove `logprobs` from upstream responses.
    #[serde(default = "d_true")]
    pub strip_response_logprobs: bool,
}

impl Default for ParamsConfig {
    fn default() -> Self {
        Self {
            max_tokens_cap: d_max_tokens_cap(),
            max_n: d_max_n(),
            deny: d_deny(),
            strip_response_logprobs: true,
        }
    }
}

fn d_max_tokens_cap() -> u64 {
    4096
}
fn d_max_n() -> u64 {
    4
}
fn d_deny() -> Vec<String> {
    vec![
        "logprobs".into(),
        "top_logprobs".into(),
        "logit_bias".into(),
    ]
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
    /// Global concurrent in-flight request limit (load shedding).
    #[serde(default = "d_max_concurrent")]
    pub max_concurrent_requests: usize,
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
        }
    }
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
    #[serde(default)]
    pub pii: BTreeMap<String, DlpAction>,
    #[serde(default)]
    pub secrets: Option<DlpAction>,
    #[serde(default)]
    pub canary: Option<CanaryConfig>,
    #[serde(default)]
    pub markdown_exfil: Option<MarkdownExfilConfig>,
}

impl Default for ResponseDlpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            holdback_chars: d_holdback(),
            pii: BTreeMap::new(),
            secrets: None,
            canary: None,
            markdown_exfil: None,
        }
    }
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkdownExfilConfig {
    #[serde(default = "d_block")]
    pub action: DlpAction,
    #[serde(default)]
    pub url_allowlist: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressDefault {
    #[default]
    Deny,
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressConfig {
    #[serde(default)]
    pub default: EgressDefault,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default = "d_true")]
    pub require_request_context: bool,
    #[serde(default)]
    pub dns_guard: DnsGuardConfig,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            default: EgressDefault::Deny,
            allow: Vec::new(),
            require_request_context: true,
            dns_guard: DnsGuardConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsGuardConfig {
    #[serde(default = "d_label_len")]
    pub max_label_len: usize,
}

impl Default for DnsGuardConfig {
    fn default() -> Self {
        Self {
            max_label_len: d_label_len(),
        }
    }
}

fn d_label_len() -> usize {
    50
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelDropConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "d_ipset")]
    pub ipset: String,
    #[serde(default = "d_after_level")]
    pub after_level: u8,
}

impl Default for KernelDropConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ipset: d_ipset(),
            after_level: d_after_level(),
        }
    }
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
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            dedup_window_s: d_dedup(),
            node: None,
            targets: Vec::new(),
        }
    }
}

fn d_dedup() -> u64 {
    300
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
    #[serde(default)]
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryDriver {
    #[default]
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryConfig {
    #[serde(default)]
    pub driver: HistoryDriver,
    #[serde(default = "d_history_url")]
    pub url: String,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub store_raw: bool,
    #[serde(default)]
    pub raw_encryption_key_file: Option<PathBuf>,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            driver: HistoryDriver::Sqlite,
            url: d_history_url(),
            retention: RetentionConfig::default(),
            store_raw: false,
            raw_encryption_key_file: None,
        }
    }
}

fn d_history_url() -> String {
    "sqlite://shield-history.db".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    #[serde(default = "d_events_days")]
    pub events_days: u32,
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
