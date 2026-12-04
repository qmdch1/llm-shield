//! Shared application state.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use shield_config::{Config, FailurePolicy, Mode};
use shield_core::{ActiveRequestTable, Registry};
use tokio::sync::Semaphore;

use crate::auth::Authenticator;
use crate::event_gate::EventGate;
use crate::integrity::{parse_prompts, IntegrityShared, ProbeDeps, DEFAULT_PROMPTS};
use crate::jwt::JwtVerifier;
use crate::quota::QuotaTracker;
use crate::ratelimit::{Counter, RateLimits};
use crate::request::Endpoint;
use crate::risk::RiskTracker;
use crate::tenant::CacheSalter;
use crate::tool_hygiene::DefinitionPins;

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("failed to build upstream HTTP client: {0}")]
    Client(#[from] reqwest::Error),
    /// Deny-by-default: every allowed route needs its own request schema,
    /// parameter policy and text extractor.
    #[error("inbound.allowed_paths: {0:?} has no request schema in this build")]
    UnschemedRoute(String),
    #[error("integrity_probe.prompts_file: {0}")]
    ProbePrompts(String),
    #[error("auth.jwt: {0}")]
    Jwt(String),
}

/// Cheap to clone; all state is behind an `Arc`.
#[derive(Clone)]
pub struct AppState {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub config: Arc<Config>,
    pub registry: Registry,
    pub auth: Authenticator,
    pub limits: RateLimits,
    pub client: reqwest::Client,
    pub upstream_base: String,
    pub concurrency: Arc<Semaphore>,
    /// Open connections per peer address.
    pub connections: Arc<Counter>,
    /// In-flight requests per client address.
    pub inflight: Arc<Counter>,
    pub quota: Arc<QuotaTracker>,
    /// Refusal-integrity probe state (D120).
    pub integrity: Arc<IntegrityShared>,
    /// Prefix-cache salt derivation (D112).
    pub cache_salt: CacheSalter,
    /// First-seen tool definition hashes per principal (D89).
    pub tool_pins: DefinitionPins,
    /// JWT bearer verification (D13).
    pub jwt: Option<JwtVerifier>,
    /// Per-address aggregation of low-value transport events (OPS-1).
    pub event_gate: EventGate,
    /// Cumulative principal risk and oracle detection (D45, D75).
    pub risk: RiskTracker,
}

impl AppState {
    pub fn new(config: Arc<Config>, registry: Registry) -> Result<Self, BuildError> {
        for path in &config.inbound.allowed_paths {
            if Endpoint::from_path(path).is_none() {
                return Err(BuildError::UnschemedRoute(path.clone()));
            }
        }
        for w in config.warnings() {
            tracing::warn!(target: "shield::config", "{w}");
        }
        let http = &config.inbound.http;
        let v6 = config.inbound.rate_limit.ipv6_prefix;
        let connections = Counter::new(http.max_connections_per_ip, v6);
        let inflight = Counter::new(http.max_inflight_per_client, v6);
        // Upstream connections are pooled and kept alive (reqwest keeps
        // idle connections per host, unbounded count); small request
        // writes and SSE reads must not wait for Nagle; TCP keepalive
        // detects dead model servers on idle pooled connections.
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(config.upstream.connect_timeout_s))
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_nodelay(true)
            .tcp_keepalive(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        let probe = &config.integrity_probe;
        let prompts = match &probe.prompts_file {
            Some(path) if probe.enabled => {
                let text = std::fs::read_to_string(path)
                    .map_err(|e| BuildError::ProbePrompts(format!("{}: {e}", path.display())))?;
                let p = parse_prompts(&text);
                if p.is_empty() {
                    return Err(BuildError::ProbePrompts(format!(
                        "{}: no prompts",
                        path.display()
                    )));
                }
                p
            }
            _ => parse_prompts(DEFAULT_PROMPTS),
        };
        let integrity = Arc::new(IntegrityShared::new(probe, prompts));
        // Persist the integrity baseline next to the history database so a
        // restart onto an already-modified model is still compared against
        // the original baseline.
        if let Some(dir) = sqlite_dir(&config.history.url) {
            integrity.set_state_path(dir.join("integrity-baseline.json"));
        }
        let jwt = config
            .auth
            .jwt
            .as_ref()
            .map(JwtVerifier::new)
            .transpose()
            .map_err(BuildError::Jwt)?;
        Ok(Self {
            inner: Arc::new(Inner {
                auth: Authenticator::from_config(&config.auth),
                limits: RateLimits::new(&config.inbound.rate_limit),
                upstream_base: config.upstream.url.trim_end_matches('/').to_string(),
                concurrency: Arc::new(Semaphore::new(config.inbound.http.max_concurrent_requests)),
                connections,
                inflight,
                quota: QuotaTracker::with_state_path(
                    sqlite_dir(&config.history.url)
                        .filter(|_| config.inbound.quota.persist)
                        .map(|d| d.join(crate::quota::STATE_FILE)),
                ),
                integrity,
                cache_salt: CacheSalter::new(
                    config.upstream.cache_isolation,
                    config.upstream.cache_salt_secret.as_deref(),
                ),
                tool_pins: DefinitionPins::default(),
                jwt,
                event_gate: EventGate::new(),
                risk: RiskTracker::new(
                    &config.inbound.risk,
                    config.inbound.thresholds,
                    sqlite_dir(&config.history.url).map(|d| d.join(crate::risk::STATE_FILE)),
                ),
                client,
                registry,
                config,
            }),
        })
    }

    /// The API router (all requests go through one entry handler so the
    /// check order is explicit; see `handler.rs`).
    pub fn router(&self) -> Router {
        Router::new()
            .fallback(crate::handler::handle)
            .with_state(self.clone())
    }

    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    pub fn registry(&self) -> &Registry {
        &self.inner.registry
    }

    /// Active request table (shared with the egress guard).
    pub fn active_requests(&self) -> &ActiveRequestTable {
        &self.inner.registry.active_requests
    }

    pub fn shadow(&self) -> bool {
        self.inner.config.mode == Mode::Shadow
    }

    pub fn fail_closed(&self) -> bool {
        self.inner.config.failure_policy == FailurePolicy::Closed
    }

    /// Overrides the integrity probe schedule. Configuration enforces
    /// `interval >= 1m`; this exists so tests can run sub-minute probes.
    #[doc(hidden)]
    pub fn with_integrity_schedule(self, interval: Duration, initial_delay: Duration) -> Self {
        self.inner.integrity.set_schedule(interval, initial_delay);
        self
    }

    /// Starts the refusal-integrity probe task (None when disabled).
    pub(crate) fn spawn_integrity_probe(&self) -> Option<tokio::task::JoinHandle<()>> {
        let cfg = &self.inner.config;
        if !cfg.integrity_probe.enabled {
            return None;
        }
        Some(crate::integrity::spawn(ProbeDeps {
            cfg: cfg.integrity_probe.clone(),
            shadow: self.shadow(),
            client: self.inner.client.clone(),
            upstream_base: self.inner.upstream_base.clone(),
            api_key: cfg.upstream.api_key.clone(),
            registry: self.inner.registry.clone(),
            shared: self.inner.integrity.clone(),
            require_request_id_echo: cfg.upstream.require_request_id_echo,
        }))
    }

    /// Periodic maintenance (rate limiter / quota state cleanup).
    pub fn housekeeping(&self) {
        self.inner.limits.housekeeping();
        self.inner.quota.housekeeping();
        self.inner.event_gate.housekeeping();
        self.inner.risk.housekeeping();
        // Persist risk state (D45/D75) when it changed; the write happens
        // off the async worker threads.
        if self.inner.risk.needs_save() {
            let inner = self.inner.clone();
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => {
                    rt.spawn_blocking(move || inner.risk.persist(false));
                }
                Err(_) => inner.risk.persist(false),
            }
        }
        // Same for the quota counters.
        if self.inner.quota.needs_save() {
            let inner = self.inner.clone();
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => {
                    rt.spawn_blocking(move || inner.quota.persist(false));
                }
                Err(_) => inner.quota.persist(false),
            }
        }
    }

    /// Writes risk scores and oracle fingerprints to `risk-state.json` if
    /// they changed (no-op unless `inbound.risk.persist` and the history
    /// database is file-backed). Call on clean shutdown.
    pub fn flush_risk_state(&self) {
        self.inner.risk.persist(true);
    }

    /// Flushes all persisted state (risk scores and quota counters). Call
    /// on clean shutdown.
    pub fn flush_state(&self) {
        self.inner.risk.persist(true);
        self.inner.quota.persist(true);
    }
}

/// Directory of a file-backed SQLite history URL (`sqlite:///abs/h.db`,
/// `sqlite://rel/h.db`, `sqlite:h.db`); `None` for in-memory or other drivers.
fn sqlite_dir(url: &str) -> Option<std::path::PathBuf> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))?;
    let path = rest.split('?').next()?;
    if path.is_empty() || path.contains(":memory:") || path.starts_with("file::memory") {
        return None;
    }
    let p = std::path::Path::new(path);
    Some(match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    })
}

#[cfg(test)]
mod sqlite_dir_tests {
    use super::sqlite_dir;
    use std::path::PathBuf;

    #[test]
    fn derives_directory() {
        assert_eq!(
            sqlite_dir("sqlite:///var/lib/shield/history.db"),
            Some(PathBuf::from("/var/lib/shield"))
        );
        assert_eq!(sqlite_dir("sqlite:history.db"), Some(PathBuf::from(".")));
        assert_eq!(sqlite_dir("sqlite::memory:"), None);
        assert_eq!(sqlite_dir("postgres://x/y"), None);
    }
}
