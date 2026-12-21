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

mod budget;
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
use shield_core::{ActiveRequestTable, Registry};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub use ipcheck::is_internal_ip;
pub use resolver::{ResolveFuture, Resolver, StaticResolver, SystemResolver};
pub use sni::{inspect_client_hello, ClientHello};

use crate::budget::Budgets;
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
        let budgets = Budgets::new(
            self.cfg.max_tunnels_per_request,
            self.cfg.max_upload_bytes_per_request,
        );
        // Open connections wait on this; the kill switch bumps it after
        // every change (a weak reference: the switch outlives the proxy).
        let halt_wake = Arc::new(tokio::sync::watch::channel(0u64).0);
        let wake = Arc::downgrade(&halt_wake);
        self.registry
            .halts
            .observe(Arc::new(move || match wake.upgrade() {
                Some(w) => {
                    w.send_modify(|g| *g = g.wrapping_add(1));
                    true
                }
                None => false,
            }));
        Ok(EgressProxy {
            inner: Arc::new(Inner {
                cfg: self.cfg,
                allow,
                registry: self.registry,
                resolver: self.resolver,
                events: Aggregator::new(window),
                budgets,
                halt_wake,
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

/// Header carrying the per-request egress token.
pub const EGRESS_TOKEN_HEADER: &str = shield_core::active::EGRESS_TOKEN_HEADER;

/// Header to add to the upstream request for request `id` when
/// `egress.token_delivery: upstream_header` is set; `None` otherwise (the
/// default) or once the request has ended. Delivering the token upstream
/// hands it to the LLM host, so only use it when the egress caller is a
/// trusted tool runner in front of the model (docs/09-egress-guard.md).
pub fn upstream_token_header(
    cfg: &EgressConfig,
    table: &ActiveRequestTable,
    id: &uuid::Uuid,
) -> Option<(::http::HeaderName, ::http::HeaderValue)> {
    let (_, token) = table.upstream_egress_header(id, cfg.deliver_token_upstream())?;
    let mut value = ::http::HeaderValue::from_str(&token).ok()?;
    value.set_sensitive(true);
    Some((::http::HeaderName::from_static(EGRESS_TOKEN_HEADER), value))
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
