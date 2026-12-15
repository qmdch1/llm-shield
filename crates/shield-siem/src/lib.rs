//! Syslog forwarding of security events and the admin audit trail to a SIEM
//! or log collector (`siem` section of the configuration).
//!
//! Entry point: [`start`]. It starts one background sender per target and
//! returns a [`Siem`] handle whose [`Siem::event_sink`] is registered with
//! `Registry::with_sink`, whose [`Siem::audit_sink`] is given to the admin
//! API and whose [`Siem::recorder`] (`siem.access_log`) is registered with
//! `Registry::with_recorder`.
//!
//! # The request path never waits
//!
//! Publishing an event only formats one message per interested target and
//! pushes it into that target's bounded queue (`siem.queue_size`). A full
//! queue drops its oldest message and counts it. All I/O happens in the
//! sender tasks.
//!
//! # Delivery
//!
//! - `udp`: one datagram per message, no delivery guarantee.
//! - `tcp` / `tls`: a message stays queued until it has been written; after
//!   an error the connection is closed, the sender reconnects (exponential
//!   backoff, 1 s to 60 s) and writes it again. Syslog has no application
//!   acknowledgement: messages the kernel had accepted but not delivered when
//!   a connection broke are lost.
//!
//! TLS verifies the collector's certificate; there is no switch to turn that
//! off.
//!
//! Each sender runs supervised: one that panics is started again after a
//! back-off (1 s to 60 s) and the status says so (`connected` false,
//! `restarts`, `last_error`); its messages stay queued.
//!
//! This crate never publishes security events itself (no feedback loop) and
//! never logs message contents.
#![forbid(unsafe_code)]

mod cef;
mod filter;
mod json;
mod message;
mod queue;
mod sender;
mod tls;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use shield_config::{SiemConfig, SiemTransport, SIEM_ACCESS_LOG_TYPE, SIEM_ADMIN_AUDIT_TYPE};
use shield_core::{
    AccessRecord, AdminAuditRecord, AdminAuditSink, EventSink, RequestRecorder, SecurityEvent,
    Severity,
};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::filter::Filter;
use crate::message::Formatter;
use crate::sender::{Connector, Target};

/// What the binary knows and the `siem` section does not.
#[derive(Debug, Clone)]
pub struct SiemOptions {
    /// `notify.node` (used as the syslog HOSTNAME when `siem.hostname` is unset).
    pub node: Option<String>,
    /// Product version for CEF headers (`env!("CARGO_PKG_VERSION")` of the binary).
    pub version: String,
}

/// Why forwarding could not be started. Every case is one that no retry can
/// fix; an unreachable collector is not among them.
#[derive(Debug, thiserror::Error)]
pub enum SiemError {
    /// `address` is not `host:port`.
    #[error("siem target {target}: address must be host:port")]
    Address { target: String },
    /// The name to verify the collector's certificate against is not a DNS
    /// name or IP address.
    #[error("siem target {target}: {name:?} is not a valid TLS server name")]
    ServerName { target: String, name: String },
    /// CA bundle, client certificate or key cannot be used.
    #[error("siem target {target}: {message}")]
    Tls { target: String, message: String },
    /// [`start`] was called outside a tokio runtime.
    #[error("siem forwarding must be started inside a tokio runtime")]
    NoRuntime,
}

/// Counters and state of one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiemTargetStats {
    /// `SiemTarget::label()`.
    pub name: String,
    /// `udp`, `tcp` or `tls`.
    pub transport: &'static str,
    /// udp: true once the socket exists.
    pub connected: bool,
    /// Messages waiting to be sent.
    pub queued: usize,
    pub sent: u64,
    /// Messages discarded without being sent: the oldest message of a full
    /// queue, or a udp datagram given up after repeated send errors.
    /// Non-zero means loss.
    pub dropped: u64,
    /// Send / connect errors (one per failed attempt, not per message).
    pub failed: u64,
    /// Restarts of the target's sender task after it ended unexpectedly (a
    /// panic); `last_error` names the latest one.
    pub restarts: u64,
    /// The latest send / connect error (short, no secrets).
    pub last_error: Option<String>,
}

/// Handle of the running forwarder.
#[derive(Clone)]
pub struct Siem {
    inner: Arc<Inner>,
}

struct Inner {
    targets: Vec<Arc<Target>>,
    admin_audit: bool,
    access_log: bool,
    /// `Some(deadline)` once shutdown was asked for. Dropping the last
    /// handle (and sink) stops the senders too.
    stop: watch::Sender<Option<Instant>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

/// Checks everything [`start`] can fail on (addresses, TLS server names,
/// CA bundles, client certificates and keys) without starting anything, so
/// `shield --check` reports what a start would do. Needs no runtime.
pub fn check(cfg: &SiemConfig) -> Result<(), SiemError> {
    let mut roots = tls::SystemRoots::default();
    for t in &cfg.targets {
        let label = t.label().to_string();
        let (host, _) =
            shield_config::split_host_port(&t.address).ok_or_else(|| SiemError::Address {
                target: label.clone(),
            })?;
        if t.transport == SiemTransport::Tls {
            tls::client(t, &label, host, &mut roots)?;
        }
    }
    Ok(())
}

/// Starts one background sender per target. `Ok(None)` when no target is
/// configured. Must be called inside a tokio runtime. Fails only for problems
/// that no retry can fix (unreadable TLS files, an invalid server name); an
/// unreachable collector is not an error.
pub fn start(cfg: &SiemConfig, opts: SiemOptions) -> Result<Option<Siem>, SiemError> {
    if cfg.targets.is_empty() {
        return Ok(None);
    }
    let runtime = tokio::runtime::Handle::try_current().map_err(|_| SiemError::NoRuntime)?;
    let hostname = message::hostname(cfg.hostname.as_deref(), opts.node.as_deref());
    let node = opts
        .node
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| hostname.clone());

    // Everything that can fail is built before the first task starts.
    let mut roots = tls::SystemRoots::default();
    let mut planned = Vec::with_capacity(cfg.targets.len());
    for t in &cfg.targets {
        let label = t.label().to_string();
        let (host, port) =
            shield_config::split_host_port(&t.address).ok_or_else(|| SiemError::Address {
                target: label.clone(),
            })?;
        let connector = match t.transport {
            SiemTransport::Udp => Connector::Udp,
            SiemTransport::Tcp => Connector::Tcp,
            SiemTransport::Tls => Connector::Tls(tls::client(t, &label, host, &mut roots)?),
        };
        let formatter = Formatter::new(t, &hostname, &cfg.app_name, &node, &opts.version);
        let target = Target::new(
            label,
            connector.transport(),
            Filter::new(t.min_severity, &t.types),
            formatter,
            cfg.queue_size,
        );
        planned.push((
            Arc::new(target),
            connector,
            host.to_string(),
            port,
            t.effective_framing(),
        ));
    }

    let (stop, stop_rx) = watch::channel(None);
    let mut targets = Vec::with_capacity(planned.len());
    let mut tasks = Vec::with_capacity(planned.len());
    for (target, connector, host, port, framing) in planned {
        targets.push(target.clone());
        tasks.push(runtime.spawn(sender::supervise(
            target,
            connector,
            host,
            port,
            framing,
            stop_rx.clone(),
        )));
    }
    Ok(Some(Siem {
        inner: Arc::new(Inner {
            targets,
            admin_audit: cfg.admin_audit,
            access_log: cfg.access_log,
            stop,
            tasks: Mutex::new(tasks),
        }),
    }))
}

impl Siem {
    /// Every security event (register it with `Registry::with_sink`).
    pub fn event_sink(&self) -> Arc<dyn EventSink> {
        Arc::new(Sink(self.inner.clone()))
    }

    /// The admin audit trail; `None` when `siem.admin_audit` is false.
    pub fn audit_sink(&self) -> Option<Arc<dyn AdminAuditSink>> {
        self.inner
            .admin_audit
            .then(|| Arc::new(Sink(self.inner.clone())) as Arc<dyn AdminAuditSink>)
    }

    /// One message per finished request (the access record); `None` when
    /// `siem.access_log` is false. Raw request bodies are never sent.
    pub fn recorder(&self) -> Option<Arc<dyn RequestRecorder>> {
        self.inner
            .access_log
            .then(|| Arc::new(Sink(self.inner.clone())) as Arc<dyn RequestRecorder>)
    }

    /// Per-target counters and state, for status / metrics.
    pub fn stats(&self) -> Vec<SiemTargetStats> {
        self.inner.targets.iter().map(|t| t.stats()).collect()
    }

    /// Sends what is still queued, for at most `budget`, then stops the
    /// senders. Messages that could not be sent stay counted in
    /// [`SiemTargetStats::queued`] and are logged.
    pub async fn shutdown(&self, budget: Duration) {
        // A budget too large for the clock means "an hour".
        let now = Instant::now();
        let deadline = now
            .checked_add(budget)
            .unwrap_or_else(|| now + Duration::from_secs(3600));
        // An earlier (shorter) deadline stays.
        self.inner.stop.send_if_modified(|stop| {
            let sooner = stop.is_none_or(|current| deadline < current);
            if sooner {
                *stop = Some(deadline);
            }
            sooner
        });
        let mut tasks = self.inner.tasks.lock().await;
        for mut task in tasks.drain(..) {
            // The senders stop at the deadline by themselves; the margin is
            // only for a sender the runtime did not get to in time.
            let grace = deadline + Duration::from_millis(250);
            if tokio::time::timeout_at(grace, &mut task).await.is_err() {
                task.abort();
            }
        }
    }
}

impl std::fmt::Debug for Siem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Siem")
            .field("targets", &self.stats())
            .finish()
    }
}

/// Both sinks: formats and enqueues.
struct Sink(Arc<Inner>);

#[async_trait]
impl EventSink for Sink {
    fn name(&self) -> &'static str {
        "siem"
    }

    async fn publish(&self, event: &SecurityEvent) {
        for target in &self.0.targets {
            if target.filter.accepts(event.kind.as_str(), event.severity) {
                target.queue.push(target.formatter.event(event));
            }
        }
    }
}

impl AdminAuditSink for Sink {
    fn record(&self, record: &AdminAuditRecord) {
        let severity: Severity = message::audit_severity(record.outcome);
        for target in &self.0.targets {
            if target.filter.accepts(SIEM_ADMIN_AUDIT_TYPE, severity) {
                target.queue.push(target.formatter.audit(record));
            }
        }
    }
}

/// Access records only: `stores_raw` stays false, request bodies never
/// leave through syslog.
impl RequestRecorder for Sink {
    fn record(&self, record: &AccessRecord) {
        let severity: Severity = message::access_severity(record.verdict);
        for target in &self.0.targets {
            if target.filter.accepts(SIEM_ACCESS_LOG_TYPE, severity) {
                target.queue.push(target.formatter.access(record));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// The sender of a target started by [`start`] is supervised: after it
    /// panics it is started again and the queued message is sent.
    #[tokio::test]
    async fn a_started_sender_that_panics_is_restarted() {
        let collector = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = collector.local_addr().unwrap().to_string();
        let cfg: SiemConfig = serde_json::from_value(serde_json::json!({
            "hostname": "gw01",
            "targets": [{ "name": "soc", "address": address, "transport": "udp" }],
        }))
        .unwrap();
        let siem = start(
            &cfg,
            SiemOptions {
                node: None,
                version: "9.9.9".into(),
            },
        )
        .unwrap()
        .unwrap();
        siem.inner.targets[0]
            .panic_next
            .store(true, Ordering::Relaxed);
        let record = AdminAuditRecord {
            ts: shield_core::datetime::UtcDateTime::now(),
            admin_id: Some("ops".into()),
            role: Some("admin"),
            peer: "192.0.2.10".parse().unwrap(),
            method: "GET".into(),
            endpoint: "/admin/status".into(),
            query: String::new(),
            status: 200,
            outcome: shield_core::AdminAuditOutcome::Allowed,
        };
        siem.audit_sink().unwrap().record(&record);
        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(10), collector.recv(&mut buf))
            .await
            .expect("nothing sent after the panic")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).contains("/admin/status"),
            "{:?}",
            String::from_utf8_lossy(&buf[..n])
        );
        let s = &siem.stats()[0];
        assert_eq!((s.sent, s.restarts, s.dropped), (1, 1, 0), "{s:?}");
        assert!(s.connected, "{s:?}");
        siem.shutdown(Duration::from_secs(2)).await;
    }
}
