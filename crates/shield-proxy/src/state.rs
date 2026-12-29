//! Shared application state.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use shield_config::{ClassifierConfig, Config, FailurePolicy, IntegrityProbeConfig, Mode};
use shield_core::{ActiveRequestTable, Registry};
use tokio::sync::Semaphore;

use crate::auth::Authenticator;
use crate::event_gate::EventGate;
use crate::inspect_gate::{InspectGate, InspectSlotStats};
use crate::integrity::{parse_prompts, IntegrityShared, ProbeDeps, DEFAULT_PROMPTS};
use crate::jwt::JwtVerifier;
use crate::quota::QuotaTracker;
use crate::ratelimit::Counter;
use crate::reload::Limits;
use crate::request::Endpoint;
use crate::risk::{RiskCore, RiskTracker};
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
    /// No longer returned by [`AppState::new`]: an unusable prompts file
    /// disables the probe instead (see [`AppState::disabled_components`]).
    #[error("integrity_probe.prompts_file: {0}")]
    ProbePrompts(String),
    #[error("auth.jwt: {0}")]
    Jwt(String),
    #[error("auth.cloudflare_access: {0}")]
    CloudflareAccess(String),
}

/// Cheap to clone; all state is behind an `Arc`.
///
/// One immutable configuration snapshot. A reload builds a new one with
/// [`AppState::reconfigured`]: the fields derived from the configuration
/// are rebuilt, the security state (block list, risk, rate-limit buckets,
/// quotas, counters, pins, stores) is shared. See [`crate::reload`].
#[derive(Clone)]
pub struct AppState {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub config: Arc<Config>,
    pub registry: Registry,
    pub auth: Authenticator,
    /// Shared with the next snapshot while `inbound.rate_limit` is
    /// unchanged (see [`Limits`]).
    pub limits: Limits,
    pub client: reqwest::Client,
    pub upstream_base: String,
    /// `upstream.headers`, parsed once per snapshot (secret values marked
    /// sensitive, so `Debug` never shows them).
    pub upstream_headers: Arc<[(reqwest::header::HeaderName, reqwest::header::HeaderValue)]>,
    pub concurrency: Arc<Semaphore>,
    /// Open connections per peer address.
    pub connections: Arc<Counter>,
    /// In-flight requests per client address.
    pub inflight: Arc<Counter>,
    pub quota: Arc<QuotaTracker>,
    /// Refusal-integrity probe state (D120).
    pub integrity: Arc<IntegrityShared>,
    /// Prefix-cache salt derivation (D112). Shared while the isolation
    /// settings are unchanged (without a secret the key is random).
    pub cache_salt: Arc<CacheSalter>,
    /// First-seen tool definition hashes per principal (D89).
    pub tool_pins: Arc<DefinitionPins>,
    /// JWT bearer verification (D13). A JWKS verifier (and its key cache)
    /// is shared while `auth.jwt` is unchanged.
    pub jwt: Option<Arc<JwtVerifier>>,
    /// Cloudflare Access assertion verification
    /// (`auth.cloudflare_access`). Its key cache is shared while the
    /// section is unchanged.
    pub cf_access: Option<Arc<JwtVerifier>>,
    /// Per-address aggregation of low-value transport events (OPS-1).
    pub event_gate: Arc<EventGate>,
    /// Cumulative principal risk and oracle detection (D45, D75): this
    /// snapshot's settings over the scores and fingerprints every snapshot
    /// shares (see [`RiskTracker::reconfigured`]).
    pub risk: Arc<RiskTracker>,
    /// Budget for non-streaming upstream response bodies held in memory at
    /// once, in KiB permits (`upstream.max_buffered_response_mb`; `None`:
    /// unlimited). Per state, not per process: tests run many states in
    /// one process.
    pub response_budget: Option<Arc<Semaphore>>,
    /// Optional components disabled at startup: `(component, reason)`.
    pub disabled: Vec<(&'static str, String)>,
    /// Responses API stored-response bindings (cross-tenant isolation).
    pub responses: crate::responses_store::Store,
    /// Per-configuration parts of the response tool-call policy.
    pub tool_policy: crate::toolguard::ToolPolicyCache,
    /// Media inspection (`inbound.media`): inspector, slots, verdict cache.
    pub media: Arc<crate::media_inspect::MediaService>,
    /// Settings of the in-process classifier
    /// (`inbound.detectors.classifier`; `None`: disabled), read once per
    /// snapshot instead of per request.
    pub classifier: Option<ClassifierConfig>,
    /// Slots of the requests inspected at the same time
    /// (`inbound.inspect_concurrency`), shared by every snapshot; see
    /// [`AppState::apply_inspect_concurrency`].
    pub inspect_gate: Arc<InspectGate>,
    /// Slots of the requests whose classifier work runs at the same time
    /// (`inbound.detectors.classifier.concurrency`, fewer than the
    /// inspection slots), shared by every snapshot like `inspect_gate`.
    pub classifier_gate: Arc<InspectGate>,
    /// Requests being handled, for their access records (shared by every
    /// snapshot: a request that started before a reload finishes after it).
    pub access: Arc<crate::access::AccessTable>,
    /// Usage shared with the other instances of a cluster
    /// (`cluster.share`; off until [`AppState::share_enable`]). Shared by
    /// every snapshot.
    pub share: Arc<crate::share::Share>,
    /// Requests in flight, ended when a halt or a block covers them (the
    /// kill switch, see `crate::halt`). Shared by every snapshot.
    pub halt: Arc<crate::halt::HaltTable>,
    /// The autonomy budget (`halt.budget`): this snapshot's caps over
    /// buckets kept while a cap does not change.
    pub budget: crate::autonomy::ToolBudget,
}

/// `upstream.headers` as request headers. Validated at load, so an entry
/// that does not convert cannot occur; it would be skipped (never sent
/// half-formed). Secret values are marked sensitive. `shield doctor`
/// probes the upstream with the same headers.
pub fn upstream_headers(
    config: &Config,
) -> Arc<[(reqwest::header::HeaderName, reqwest::header::HeaderValue)]> {
    config
        .upstream
        .headers
        .iter()
        .filter_map(|(name, h)| {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes()).ok()?;
            let mut value = reqwest::header::HeaderValue::from_str(h.sent_value()?).ok()?;
            value.set_sensitive(h.is_secret());
            Some((name, value))
        })
        .collect()
}

/// Component name of the refusal-integrity probe in
/// [`AppState::disabled_components`].
pub const INTEGRITY_PROBE: &str = "integrity_probe";

/// The probe prompts: `integrity_probe.prompts_file` when the probe is
/// enabled and a file is set, else the built-in set. Errors name the file
/// (unreadable, or no prompts in it).
pub fn integrity_prompts(probe: &IntegrityProbeConfig) -> Result<Vec<String>, String> {
    match &probe.prompts_file {
        Some(path) if probe.enabled => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("integrity_probe.prompts_file {}: {e}", path.display()))?;
            let p = parse_prompts(&text);
            if p.is_empty() {
                return Err(format!(
                    "integrity_probe.prompts_file {}: no prompts",
                    path.display()
                ));
            }
            Ok(p)
        }
        _ => Ok(parse_prompts(DEFAULT_PROMPTS)),
    }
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
        let client = upstream_client(&config)?;
        if let Some(w) = crate::auth::outbound::guard_env_proxy_note(
            &config,
            crate::auth::outbound::env_proxy_for,
        ) {
            tracing::warn!(target: "shield::config", "{w}");
        }
        let probe = &config.integrity_probe;
        let mut disabled = Vec::new();
        // An unusable prompts file disables the probe, not the proxy (the
        // built-in prompts are not substituted: operator prompts tune the
        // baseline, and a different pool could raise false integrity alarms
        // or, with `on_failure: block`, hold every model).
        let prompts = integrity_prompts(probe).unwrap_or_else(|e| {
            let reason = format!(
                "{e}; the refusal-integrity probe is disabled (the proxy runs normally; fix \
                 the file and restart to re-enable it)"
            );
            tracing::error!(target: "shield::integrity", "{reason}");
            disabled.push((INTEGRITY_PROBE, reason));
            parse_prompts(DEFAULT_PROMPTS)
        });
        let integrity = Arc::new(IntegrityShared::new(probe, prompts));
        // Persist the integrity baseline next to the history database so a
        // restart onto an already-modified model is still compared against
        // the original baseline.
        if let Some(dir) = sqlite_dir(&config.history.url) {
            integrity.set_state_path(dir.join("integrity-baseline.json"));
            // The baseline file is authenticated with the base key of the
            // responses state file: `history.raw_encryption_key_file` when
            // it is configured, else `responses-state.key` next to it.
            if let Some(raw) = &config.history.raw_encryption_key_file {
                integrity.set_state_key_file(raw.clone());
            }
        }
        let jwt = config
            .auth
            .jwt
            .as_ref()
            .map(|j| {
                JwtVerifier::with_proxy(j, config.auth.key_fetch_proxy.as_deref()).map(Arc::new)
            })
            .transpose()
            .map_err(key_client_error(BuildError::Jwt))?;
        let cf_access = config
            .auth
            .cloudflare_access
            .as_ref()
            .map(|c| {
                JwtVerifier::cloudflare_access(c, config.auth.key_fetch_proxy.as_deref())
                    .map(Arc::new)
            })
            .transpose()
            .map_err(key_client_error(BuildError::CloudflareAccess))?;
        let response_budget = response_budget(&config);
        // Access records: the verdict of a request comes from its events,
        // so the table listens to them. Only when someone records (a
        // reload carries this sink over with the others).
        let access = Arc::new(crate::access::AccessTable::default());
        let share = Arc::new(crate::share::Share::default());
        let registry = if registry.recorders.is_empty() {
            registry
        } else {
            registry.with_sink(Arc::new(crate::access::VerdictSink(access.clone())))
        };
        Ok(Self {
            inner: Arc::new(Inner {
                access,
                auth: Authenticator::from_config(&config.auth),
                limits: Limits::with_share(&config.inbound.rate_limit, Some(share.clone())),
                upstream_base: config.upstream.url.trim_end_matches('/').to_string(),
                upstream_headers: upstream_headers(&config),
                concurrency: Arc::new(Semaphore::new(crate::clock::permits(
                    config.inbound.http.max_concurrent_requests,
                ))),
                connections,
                inflight,
                quota: {
                    let q = QuotaTracker::with_state_path(
                        sqlite_dir(&config.history.url)
                            .filter(|_| config.inbound.quota.persist)
                            .map(|d| d.join(crate::quota::STATE_FILE)),
                    );
                    q.set_share(share.clone());
                    q
                },
                integrity,
                cache_salt: Arc::new(CacheSalter::new(
                    config.upstream.cache_isolation,
                    config.upstream.cache_salt_secret.as_deref(),
                )),
                tool_pins: Arc::new(DefinitionPins::default()),
                jwt,
                cf_access,
                event_gate: Arc::new(EventGate::new()),
                risk: {
                    let r = RiskTracker::new(
                        &config.inbound.risk,
                        config.inbound.thresholds,
                        sqlite_dir(&config.history.url).map(|d| d.join(crate::risk::STATE_FILE)),
                    );
                    r.core().set_share(share.clone());
                    Arc::new(r)
                },
                budget: crate::autonomy::ToolBudget::new(&config, share.clone()),
                share,
                halt: crate::halt::HaltTable::watching(&registry.halts, &registry.blocklist),
                response_budget,
                responses: crate::responses_store::Store::new(
                    &config.inbound.responses_api,
                    sqlite_dir(&config.history.url)
                        .map(|d| d.join(crate::responses_store::STATE_FILE)),
                    config.history.raw_encryption_key_file.as_deref(),
                ),
                tool_policy: crate::toolguard::ToolPolicyCache::new(&config.tool_guard),
                media: Arc::new(crate::media_inspect::MediaService::new(&config)),
                classifier: classifier_settings(&config),
                inspect_gate: Arc::new(InspectGate::new(inspect_slots(&config))),
                classifier_gate: Arc::new(InspectGate::new(classifier_slots(&config))),
                client,
                registry,
                config,
                disabled,
            }),
        })
    }

    /// The snapshot for a reloaded configuration (see [`crate::reload`]):
    /// `config` is the planned configuration (its restart-required keys
    /// still hold this state's values, see `shield_config::reload::plan`)
    /// and `registry` the rebuilt one (built with
    /// [`crate::reload::carry_registry`] from this state's registry).
    ///
    /// Rebuilt from `config`: the authenticator (API keys, signed users),
    /// the tool policy cache, JWT verification with static keys (the key
    /// files are re-read), and the upstream client, the cache salter, a
    /// JWKS verifier, the response budget and the risk tracker's settings
    /// (`inbound.risk`, `inbound.thresholds`) when their settings changed.
    /// The risk settings are part of the snapshot, so they switch together
    /// with the policy built from the same `inbound.thresholds` (in the
    /// registry): a request never sees one without the other.
    /// Shared with this state: the rate-limit buckets (with a transition
    /// when the rates changed, see [`Limits`]), quotas, cumulative risk
    /// scores, trips and oracle fingerprints, connection / in-flight
    /// counters, the concurrency semaphore, tool definition pins, the
    /// Responses API store, the integrity probe state, media inspection, the
    /// event gate and the inspection slots (their number changes when the
    /// snapshot is installed, see [`crate::LiveState`]). Fails, leaving this state untouched, when the new
    /// configuration cannot be served.
    pub fn reconfigured(
        &self,
        config: Arc<Config>,
        registry: Registry,
    ) -> Result<AppState, BuildError> {
        for path in &config.inbound.allowed_paths {
            if Endpoint::from_path(path).is_none() {
                return Err(BuildError::UnschemedRoute(path.clone()));
            }
        }
        let old = &self.inner;
        let was = &old.config;
        let up = (&was.upstream, &config.upstream);
        let client = if up.0.connect_timeout_s == up.1.connect_timeout_s {
            old.client.clone()
        } else {
            upstream_client(&config)?
        };
        let cache_salt = if up.0.cache_isolation == up.1.cache_isolation
            && up.0.cache_salt_secret == up.1.cache_salt_secret
        {
            old.cache_salt.clone()
        } else {
            Arc::new(CacheSalter::new(
                config.upstream.cache_isolation,
                config.upstream.cache_salt_secret.as_deref(),
            ))
        };
        let response_budget = if up.0.max_buffered_response_mb == up.1.max_buffered_response_mb {
            old.response_budget.clone()
        } else {
            // Responses buffered under the old budget finish with it; the
            // two budgets overlap only until those requests end.
            response_budget(&config)
        };
        // The key caches are rebuilt when `auth.key_fetch_proxy` changes.
        let proxy = config.auth.key_fetch_proxy.as_deref();
        let same_proxy = was.auth.key_fetch_proxy == config.auth.key_fetch_proxy;
        let jwt = match (&was.auth.jwt, &config.auth.jwt, &old.jwt) {
            // A JWKS cache is kept (re-fetching on reload would fail JWT
            // logins closed while the issuer is unreachable).
            (Some(a), Some(b), Some(v))
                if b.jwks_url.is_some() && same_value(a, b) && same_proxy =>
            {
                Some(v.clone())
            }
            (_, Some(b), _) => Some(Arc::new(
                JwtVerifier::with_proxy(b, proxy).map_err(key_client_error(BuildError::Jwt))?,
            )),
            (_, None, _) => None,
        };
        // The key cache is kept while the section is unchanged, like the
        // JWKS cache above.
        let cf_access = match (
            &was.auth.cloudflare_access,
            &config.auth.cloudflare_access,
            &old.cf_access,
        ) {
            (Some(a), Some(b), Some(v)) if a == b && same_proxy => Some(v.clone()),
            (_, Some(b), _) => Some(Arc::new(
                JwtVerifier::cloudflare_access(b, proxy)
                    .map_err(key_client_error(BuildError::CloudflareAccess))?,
            )),
            (_, None, _) => None,
        };
        let risk = if same_value(&was.inbound.risk, &config.inbound.risk)
            && was.inbound.thresholds == config.inbound.thresholds
        {
            old.risk.clone()
        } else {
            Arc::new(
                old.risk
                    .reconfigured(&config.inbound.risk, config.inbound.thresholds),
            )
        };
        Ok(Self {
            inner: Arc::new(Inner {
                auth: Authenticator::from_config(&config.auth),
                limits: old
                    .limits
                    .reconfigured(&was.inbound.rate_limit, &config.inbound.rate_limit),
                client,
                upstream_base: config.upstream.url.trim_end_matches('/').to_string(),
                upstream_headers: upstream_headers(&config),
                concurrency: old.concurrency.clone(),
                connections: old.connections.clone(),
                inflight: old.inflight.clone(),
                quota: old.quota.clone(),
                integrity: old.integrity.clone(),
                cache_salt,
                tool_pins: old.tool_pins.clone(),
                jwt,
                cf_access,
                event_gate: old.event_gate.clone(),
                risk,
                response_budget,
                disabled: old.disabled.clone(),
                responses: old.responses.clone(),
                tool_policy: crate::toolguard::ToolPolicyCache::new(&config.tool_guard),
                media: old.media.clone(),
                classifier: classifier_settings(&config),
                inspect_gate: old.inspect_gate.clone(),
                classifier_gate: old.classifier_gate.clone(),
                access: old.access.clone(),
                share: old.share.clone(),
                halt: old.halt.clone(),
                budget: old.budget.reconfigured(&config),
                registry,
                config,
            }),
        })
    }

    /// True when `other` shares this state's security state (tests).
    #[doc(hidden)]
    pub fn shares_security_state_with(&self, other: &AppState) -> bool {
        let (a, b) = (&self.inner, &other.inner);
        Arc::ptr_eq(a.risk.core(), b.risk.core())
            && Arc::ptr_eq(&a.quota, &b.quota)
            && Arc::ptr_eq(&a.connections, &b.connections)
            && Arc::ptr_eq(&a.inflight, &b.inflight)
            && Arc::ptr_eq(&a.concurrency, &b.concurrency)
            && Arc::ptr_eq(&a.tool_pins, &b.tool_pins)
            && Arc::ptr_eq(&a.event_gate, &b.event_gate)
            && Arc::ptr_eq(&a.integrity, &b.integrity)
            && Arc::ptr_eq(&a.media, &b.media)
            && Arc::ptr_eq(&a.inspect_gate, &b.inspect_gate)
            && Arc::ptr_eq(&a.classifier_gate, &b.classifier_gate)
            && Arc::ptr_eq(&a.registry.blocklist, &b.registry.blocklist)
            && a.registry.sinks.len() == b.registry.sinks.len()
            && a.registry
                .sinks
                .iter()
                .zip(&b.registry.sinks)
                .all(|(x, y)| Arc::ptr_eq(x, y))
    }

    /// Optional components this state runs without, as `(component,
    /// reason)` (e.g. [`INTEGRITY_PROBE`] when its prompts file cannot be
    /// read). [`crate::serve`] announces each as a `system.degraded` event.
    pub fn disabled_components(&self) -> &[(&'static str, String)] {
        &self.inner.disabled
    }

    /// Loads the media inspection models off the async runtime (verified
    /// by SHA-256), warms up the OCR and makes media inspection available.
    /// Call once before serving when `inbound.media.max_items > 0`
    /// (otherwise every media item is refused with 503
    /// `media_inspection_unavailable`; with `max_items: 0` nothing is
    /// loaded). Engines load independently: `Ok` with
    /// [`crate::MediaReady::degraded`] set means some kinds are refused
    /// until their models are installed (`shield models fetch`). `Err`
    /// explains why all media will be refused. Text is served normally
    /// either way; the caller logs the reason and announces the
    /// [`crate::MEDIA_INSPECTION`] component as degraded.
    pub async fn start_media_inspection(&self) -> Result<crate::MediaReady, String> {
        if !self.inner.media.enabled() {
            return Err("inbound.media.max_items is 0: media are refused".into());
        }
        self.inner.media.load().await
    }

    /// Uses an inspector that is already loaded (shared between states, as
    /// in tests). Its own configuration decides deadlines and limits.
    pub fn with_media_inspector(self, inspector: Arc<shield_media::MediaInspector>) -> Self {
        self.inner.media.install(inspector);
        self
    }

    /// Marks media inspection unavailable (e.g. the pre-flight found the
    /// models missing): media items are refused with 503
    /// `media_inspection_unavailable`.
    pub fn set_media_unavailable(&self, reason: String) {
        self.inner.media.set_unavailable(reason);
    }

    /// Whether media items can be inspected now (some kinds may still be
    /// refused, see [`Self::media_availability`]).
    pub fn media_inspection_available(&self) -> bool {
        self.inner.media.available()
    }

    /// Which media kinds can be inspected (`None`: media inspection is not
    /// started or unavailable).
    pub fn media_availability(&self) -> Option<shield_media::Availability> {
        self.inner.media.availability()
    }

    /// The media inspection settings of this state's configuration (models
    /// directory, limits, deadlines).
    pub fn media_inspect_config(&self) -> &shield_media::InspectConfig {
        self.inner.media.config()
    }

    /// Inspections actually run (verdict-cache misses), for tests and
    /// diagnostics.
    #[doc(hidden)]
    pub fn media_inspections(&self) -> u64 {
        self.inner.media.inspections()
    }

    /// Verdict-cache hits, for tests and diagnostics.
    #[doc(hidden)]
    pub fn media_cache_hits(&self) -> u64 {
        self.inner.media.cache_hits()
    }

    /// Takes every image / document inspection slot until the permit is
    /// dropped (tests: a saturated inspection queue).
    #[doc(hidden)]
    pub fn hold_media_slots(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.inner
            .media
            .hold_all_slots(shield_media::MediaKind::Image)
    }

    /// Takes every audio inspection slot until the permit is dropped
    /// (tests: audio has its own pool).
    #[doc(hidden)]
    pub fn hold_audio_slots(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.inner
            .media
            .hold_all_slots(shield_media::MediaKind::Audio)
    }

    /// The inspection slots now: how many, in use, waiting requests, and
    /// the counters since start (`inbound.inspect_concurrency`).
    pub fn inspect_slots(&self) -> InspectSlotStats {
        self.inner.inspect_gate.stats()
    }

    /// The classifier slots now (`inbound.detectors.classifier.concurrency`),
    /// with the same counters as [`AppState::inspect_slots`].
    pub fn classifier_slots(&self) -> InspectSlotStats {
        self.inner.classifier_gate.stats()
    }

    /// Sets the running gates to this snapshot's
    /// `inbound.inspect_concurrency` and classifier concurrency (when a
    /// reload commits).
    pub(crate) fn apply_inspect_concurrency(&self) {
        let config = &self.inner.config;
        self.inner.inspect_gate.set_limit(inspect_slots(config));
        self.inner
            .classifier_gate
            .set_limit(classifier_slots(config));
    }

    pub(crate) fn integrity_probe_runs(&self) -> bool {
        self.inner.config.integrity_probe.enabled
            && !self
                .inner
                .disabled
                .iter()
                .any(|(c, _)| *c == INTEGRITY_PROBE)
    }

    /// The API router (all requests go through one entry handler so the
    /// check order is explicit; see `handler.rs`).
    pub fn router(&self) -> Router {
        Router::new()
            .fallback(crate::handler::handle)
            .with_state(self.clone())
    }

    /// Access records of cheaply refused requests (wrong key, rate limit,
    /// unknown path, blocked client) that were not written because their
    /// client address had used up its allowance, since start.
    pub fn access_records_suppressed(&self) -> u64 {
        self.inner.access.suppressed()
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

    /// Base deadline of the in-process classifier pass (`None`: the
    /// classifier is disabled).
    pub fn classifier_timeout(&self) -> Option<Duration> {
        self.inner.classifier.as_ref().map(|c| c.timeout.0)
    }

    /// Settings of the in-process classifier (`None`: disabled).
    pub(crate) fn classifier(&self) -> Option<&ClassifierConfig> {
        self.inner.classifier.as_ref()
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
        if !self.integrity_probe_runs() {
            return None;
        }
        Some(crate::integrity::spawn(ProbeDeps {
            cfg: cfg.integrity_probe.clone(),
            shadow: self.shadow(),
            client: self.inner.client.clone(),
            upstream_base: self.inner.upstream_base.clone(),
            url_replaces_v1: cfg.upstream.url_replaces_v1,
            api_key: cfg.upstream.api_key.clone(),
            headers: self.inner.upstream_headers.clone(),
            registry: self.inner.registry.clone(),
            shared: self.inner.integrity.clone(),
            require_request_id_echo: cfg.upstream.require_request_id_echo,
        }))
    }

    /// Periodic maintenance (rate limiter / quota state cleanup).
    pub fn housekeeping(&self) {
        self.inner.limits.housekeeping();
        self.inner.budget.housekeeping();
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
        self.inner.responses.housekeeping();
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

    /// Starts sharing usage with the other instances of a cluster: the
    /// kinds `cfg` turns on are recorded for [`share_drain`](Self::share_drain)
    /// and taken from [`share_apply`](Self::share_apply), in a cluster of
    /// `peers` other instances. Holds for every later snapshot.
    pub fn share_enable(&self, cfg: &shield_config::ClusterShareConfig, peers: usize) {
        self.inner.share.enable(cfg, peers);
    }

    /// The usage this instance recorded since the last call (for the
    /// cluster's peers).
    pub fn share_drain(&self) -> crate::share::SharedUsage {
        self.inner.share.drain()
    }

    /// Applies usage a cluster peer reported: rate-limit usage to the
    /// current limiters, tokens to the quota counters, contributions to the
    /// risk scores. Kinds this instance does not share are not taken.
    pub fn share_apply(&self, usage: &crate::share::SharedUsage) -> crate::share::SharedApplied {
        use crate::ratelimit::Charged;
        let share = &self.inner.share;
        let max_keys = share.max_keys();
        let mut out = crate::share::SharedApplied::default();
        if share.rates_on() {
            let now = std::time::Instant::now();
            let instances = share.instances();
            for r in &usage.rates {
                let charged = match r.limiter {
                    crate::share::Limiter::ToolCallsMinute
                    | crate::share::Limiter::ToolCallsDay => {
                        self.inner.budget.charge_shared(r, now, instances, max_keys)
                    }
                    _ => self.inner.limits.charge(r, now, instances, max_keys),
                };
                match charged {
                    Some(Charged::Applied) => out.applied += 1,
                    Some(Charged::Full) | None => out.dropped += 1,
                }
            }
        } else {
            out.dropped += usage.rates.len() as u32;
        }
        if share.quotas_on() {
            let cap = crate::quota::peer_cap(&self.inner.config, share.instances());
            let (a, d) = self.inner.quota.apply_shared(&usage.tokens, max_keys, cap);
            out.applied += a;
            out.dropped += d;
        } else {
            out.dropped += usage.tokens.len() as u32;
        }
        if share.risk_on() {
            let (a, d) = self.inner.risk.apply_shared(&usage.risk);
            out.applied += a;
            out.dropped += d;
        } else {
            out.dropped += usage.risk.len() as u32;
        }
        share
            .applied
            .fetch_add(u64::from(out.applied), std::sync::atomic::Ordering::Relaxed);
        share
            .refused
            .fetch_add(u64::from(out.dropped), std::sync::atomic::Ordering::Relaxed);
        out
    }

    /// Counters of the usage sharing (`/admin/status`).
    pub fn share_stats(&self) -> crate::share::ShareStats {
        self.inner.share.stats()
    }

    /// The autonomy budget's caps and counters (`/admin/status`).
    pub fn tool_budget_stats(&self) -> crate::autonomy::ToolBudgetStats {
        self.inner.budget.stats()
    }

    /// Forgets the cumulative risk state (scores, trips, oracle
    /// fingerprints) a block-list principal covers: a user every
    /// `user:<key>:<user>` entry, a key its `key:<key>@<ip>` and
    /// `user:<key>:*` entries, an IP its anonymous entry and every key
    /// tracked from it. Returns how many risk principals were cleared.
    pub fn forget_risk(&self, p: &shield_core::Principal) -> usize {
        forget_risk(
            self.inner.risk.core(),
            self.inner.config.inbound.rate_limit.ipv6_prefix,
            p,
        )
    }

    /// The risk tracker is on but keeps its state in memory only until a
    /// restart (it was off when Shield started, so its state file was not
    /// taken over).
    pub fn risk_state_in_memory_only(&self) -> bool {
        self.inner.risk.memory_only_until_restart()
    }

    /// A block-list release hook (`shield_block::AutoBlock::add_release_hook`)
    /// running [`forget_risk`](Self::forget_risk), so an admin release or
    /// forgive also ends a cumulative-risk lockout. Holds the state weakly
    /// (the block list is part of this state's registry).
    pub fn risk_release_hook(&self) -> Arc<dyn Fn(&shield_core::Principal) + Send + Sync> {
        // The risk state is shared by every snapshot (reloads), so the hook
        // outlives the state it was taken from. Only the restart-required
        // `rate_limit.ipv6_prefix` is read from the configuration.
        let weak = Arc::downgrade(self.inner.risk.core());
        let v6 = self.inner.config.inbound.rate_limit.ipv6_prefix;
        Arc::new(move |p| {
            if let Some(risk) = weak.upgrade() {
                let n = forget_risk(&risk, v6, p);
                if n > 0 {
                    tracing::info!(target: "shield::risk", principal = %p, cleared = n, "risk state forgotten on release");
                }
            }
        })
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
        self.inner.responses.persist(true);
    }
}

fn forget_risk(risk: &RiskCore, v6_prefix: u8, p: &shield_core::Principal) -> usize {
    match p {
        shield_core::Principal::User(u) => risk.forgive_user(u),
        shield_core::Principal::Key(k) => risk.forgive_key(k),
        shield_core::Principal::Ip(ip) => risk.forgive_ip(v6_prefix, *ip),
    }
}

/// The upstream HTTP client. Upstream connections are pooled and kept
/// alive (reqwest keeps idle connections per host, unbounded count); small
/// request writes and SSE reads must not wait for Nagle; TCP keepalive
/// detects dead model servers on idle pooled connections.
fn upstream_client(config: &Config) -> Result<reqwest::Client, reqwest::Error> {
    crate::tls::http_client_builder()
        .connect_timeout(Duration::from_secs(config.upstream.connect_timeout_s))
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_nodelay(true)
        .tcp_keepalive(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
}

/// A key client's build error without the user info of any URL in it
/// (`auth.key_fetch_proxy` may carry `user:password@`).
fn key_client_error(wrap: fn(String) -> BuildError) -> impl Fn(String) -> BuildError {
    move |e| wrap(crate::auth::outbound::redact_url_userinfo(&e))
}

/// `inbound.inspect_concurrency` (`0`: one slot per detection thread).
fn inspect_slots(config: &Config) -> usize {
    match config.inbound.inspect_concurrency {
        0 => crate::pipeline::offload::threads(),
        n => n,
    }
}

/// The enabled classifier's settings (a loaded configuration parses).
fn classifier_settings(config: &Config) -> Option<ClassifierConfig> {
    ClassifierConfig::from_detectors(&config.inbound.detectors)
        .ok()
        .flatten()
}

/// `inbound.detectors.classifier.concurrency` (`0`: half the inspection
/// slots), always fewer than the inspection slots when there are two or
/// more: classifier work never holds every slot.
fn classifier_slots(config: &Config) -> usize {
    let slots = inspect_slots(config);
    let most = slots.saturating_sub(1).max(1);
    match classifier_settings(config).map_or(0, |c| c.concurrency) {
        0 => (slots / 2).clamp(1, most),
        n => n.min(most),
    }
}

/// `upstream.max_buffered_response_mb` in KiB permits (`None`: unlimited).
fn response_budget(config: &Config) -> Option<Arc<Semaphore>> {
    match config.upstream.max_buffered_response_mb {
        0 => None,
        mb => Some(Arc::new(Semaphore::new(
            usize::try_from(mb.saturating_mul(1024))
                .unwrap_or(usize::MAX)
                .min(Semaphore::MAX_PERMITS),
        ))),
    }
}

fn same_value<T: serde::Serialize>(a: &T, b: &T) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Directory of a file-backed SQLite history URL (`sqlite:///abs/h.db`,
/// `sqlite://rel/h.db`, `sqlite:h.db`); `None` for in-memory or other drivers.
pub(crate) fn sqlite_dir(url: &str) -> Option<std::path::PathBuf> {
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

#[cfg(test)]
mod degraded_tests {
    use super::*;

    /// An unreadable integrity prompts file disables the probe, not the
    /// proxy (it used to fail `AppState::new`, i.e. the whole startup).
    #[tokio::test]
    async fn unreadable_prompts_file_disables_only_the_probe() {
        let cfg = Config::from_yaml_str_with(
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n\
             history: { url: 'sqlite::memory:' }\n\
             integrity_probe: { enabled: true, prompts_file: /nonexistent/prompts.txt }\n",
            |_| None,
        )
        .unwrap();
        let state = AppState::new(Arc::new(cfg), Registry::new()).unwrap();
        let d = state.disabled_components();
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].0, INTEGRITY_PROBE);
        assert!(d[0].1.contains("/nonexistent/prompts.txt"), "{}", d[0].1);
        assert!(!state.integrity_probe_runs());
        assert!(state.spawn_integrity_probe().is_none());
    }
}
