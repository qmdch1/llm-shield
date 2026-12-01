//! Shared application state.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use shield_config::{Config, FailurePolicy, Mode};
use shield_core::{ActiveRequestTable, Registry};
use tokio::sync::Semaphore;

use crate::auth::Authenticator;
use crate::ratelimit::RateLimits;

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("failed to build upstream HTTP client: {0}")]
    Client(#[from] reqwest::Error),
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
}

impl AppState {
    pub fn new(config: Arc<Config>, registry: Registry) -> Result<Self, BuildError> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(config.upstream.connect_timeout_s))
            .pool_idle_timeout(Duration::from_secs(90))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        Ok(Self {
            inner: Arc::new(Inner {
                auth: Authenticator::from_config(&config.auth),
                limits: RateLimits::new(&config.inbound.rate_limit),
                upstream_base: config.upstream.url.trim_end_matches('/').to_string(),
                concurrency: Arc::new(Semaphore::new(config.inbound.http.max_concurrent_requests)),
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

    /// Periodic maintenance (rate limiter state cleanup).
    pub fn housekeeping(&self) {
        self.inner.limits.housekeeping();
    }
}
