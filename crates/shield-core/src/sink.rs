//! Event sink extension point.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::event::SecurityEvent;

/// Receives every [`SecurityEvent`].
///
/// Sinks are awaited inline (in registration order) before the client gets a
/// response, so implementations must be fast: enqueue (e.g. write an outbox
/// row or push to a channel) rather than doing network I/O.
#[async_trait]
pub trait EventSink: Send + Sync {
    fn name(&self) -> &'static str;
    async fn publish(&self, event: &SecurityEvent);
}

/// Logs events through `tracing` (default sink).
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingSink;

#[async_trait]
impl EventSink for TracingSink {
    fn name(&self) -> &'static str {
        "tracing"
    }

    async fn publish(&self, event: &SecurityEvent) {
        let rules: Vec<&str> = event.findings.iter().map(|f| f.rule_id.as_str()).collect();
        tracing::warn!(
            target: "shield::event",
            event_id = %event.id,
            kind = event.kind.as_str(),
            severity = event.severity.as_str(),
            action = event.action.as_str(),
            stage = event.stage.as_str(),
            request_id = ?event.request_id,
            client_ip = %event.source.client_ip,
            key_id = ?event.source.key_id,
            shadow = event.shadow,
            rules = ?rules,
            "security event"
        );
    }
}

/// Collects events in memory. Useful for tests and the admin "recent" view.
#[derive(Debug, Default, Clone)]
pub struct MemorySink {
    events: Arc<Mutex<Vec<SecurityEvent>>>,
}

impl MemorySink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<SecurityEvent> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.events.lock() {
            g.clear();
        }
    }
}

#[async_trait]
impl EventSink for MemorySink {
    fn name(&self) -> &'static str {
        "memory"
    }

    async fn publish(&self, event: &SecurityEvent) {
        if let Ok(mut g) = self.events.lock() {
            g.push(event.clone());
        }
    }
}
