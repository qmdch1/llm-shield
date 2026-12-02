//! Egress Guard: forward proxy (HTTP + CONNECT) for all outbound traffic of
//! the LLM host, default-deny with allowlist and request-context binding
//! (docs/02 section 3, D76-D80, D119; docs/09-egress-guard.md).
//!
//! Per connection: read a bounded request head; bind it to an in-flight
//! request ([`shield_core::ActiveRequestTable`]); normalize the host and
//! apply the label guard and the allowlist; resolve once and vet every
//! address; for CONNECT, check the ClientHello SNI before dialing; connect to
//! a vetted address only and relay with upload/total caps. Denials become
//! `egress.blocked` events (aggregated per destination and reason).
#![forbid(unsafe_code)]

mod events;
mod http;
mod ipcheck;
mod proxy;
pub mod resolver;
mod sni;
mod splice;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use shield_config::{AllowEntry, EgressConfig};
use shield_core::Registry;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub use ipcheck::is_internal_ip;
pub use resolver::{ResolveFuture, Resolver, StaticResolver, SystemResolver};
pub use sni::{inspect_client_hello, ClientHello};

use crate::events::Aggregator;
use crate::proxy::Inner;

#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    #[error("invalid egress configuration:\n  - {}", .0.join("\n  - "))]
    Config(Vec<String>),
}

/// Configures an [`EgressProxy`].
pub struct Builder {
    cfg: EgressConfig,
    registry: Registry,
    resolver: Arc<dyn Resolver>,
    event_window: Option<Duration>,
}

impl Builder {
    /// Replaces the system resolver (tests, custom DNS).
    pub fn resolver(mut self, r: Arc<dyn Resolver>) -> Self {
        self.resolver = r;
        self
    }

    /// Overrides `egress.event_window` (tests need sub-second windows).
    pub fn event_window(mut self, d: Duration) -> Self {
        self.event_window = Some(d);
        self
    }

    pub fn build(self) -> Result<EgressProxy, EgressError> {
        let errors = self.cfg.validate();
        if !errors.is_empty() {
            return Err(EgressError::Config(errors));
        }
        let allow = self
            .cfg
            .allow
            .iter()
            .map(|e| AllowEntry::parse(e))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| EgressError::Config(vec![e]))?;
        let window = self.event_window.unwrap_or(self.cfg.event_window.0);
        Ok(EgressProxy {
            inner: Arc::new(Inner {
                cfg: self.cfg,
                allow,
                registry: self.registry,
                resolver: self.resolver,
                events: Aggregator::new(window),
            }),
        })
    }
}

/// The forward proxy. Build with [`EgressProxy::builder`], run with
/// [`EgressProxy::serve`].
pub struct EgressProxy {
    inner: Arc<Inner>,
}

impl EgressProxy {
    /// `registry` must share its `active_requests` table with the API proxy
    /// (clone the same `Registry`).
    pub fn builder(cfg: &EgressConfig, registry: Registry) -> Builder {
        Builder {
            cfg: cfg.clone(),
            registry,
            resolver: Arc::new(SystemResolver),
            event_window: None,
        }
    }

    /// Accepts connections until `shutdown` resolves, then aborts open
    /// connections and flushes pending aggregated events.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), EgressError> {
        let inner = self.inner;
        let permits = Arc::new(Semaphore::new(inner.cfg.max_tunnels));
        let mut tasks = JoinSet::new();
        let mut flush = tokio::time::interval(inner.events.window().max(Duration::from_millis(10)));
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tokio::pin!(shutdown);
        if let Ok(addr) = listener.local_addr() {
            tracing::info!(target: "shield::egress", %addr, "egress guard listening");
        }
        loop {
            while tasks.try_join_next().is_some() {}
            tokio::select! {
                _ = &mut shutdown => break,
                _ = flush.tick() => inner.flush_events().await,
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        let inner = inner.clone();
                        match permits.clone().try_acquire_owned() {
                            Ok(permit) => {
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    inner.handle(stream, peer).await;
                                });
                            }
                            Err(_) => {
                                tasks.spawn(async move { inner.reject_busy(stream, peer).await });
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(target: "shield::egress", error = %e, "egress accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        inner.flush_events().await;
        tracing::info!(target: "shield::egress", "egress guard stopped");
        Ok(())
    }
}

/// Runs the egress guard with `cfg.egress` and the system resolver.
pub async fn serve(
    listener: TcpListener,
    cfg: Arc<shield_config::Config>,
    registry: Registry,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), EgressError> {
    EgressProxy::builder(&cfg.egress, registry)
        .build()?
        .serve(listener, shutdown)
        .await
}
