//! The set of pluggable components used by the proxy.

use std::sync::Arc;

use crate::access::RequestRecorder;
use crate::active::ActiveRequestTable;
use crate::blocklist::{BlockList, NoopBlockList};
use crate::detector::Detector;
use crate::event::SecurityEvent;
use crate::halt::{HaltSwitch, NoHalt};
use crate::inspect::ResponseInspectorFactory;
use crate::inspect_cache::InspectCache;
use crate::moderate::ResponseModerator;
use crate::normalize::{IdentityNormalizer, Normalizer};
use crate::policy::{PolicyEngine, ThresholdPolicy};
use crate::prompt::PromptInspector;
use crate::sink::EventSink;

/// All extension points in one place. Built in `bin/shield` (or tests) and
/// passed to `shield_proxy::AppState::new`.
///
/// ```
/// use std::sync::Arc;
/// use shield_core::{MemorySink, Registry};
/// let sink = MemorySink::new();
/// let registry = Registry::new().with_sink(Arc::new(sink.clone()));
/// assert_eq!(registry.sinks.len(), 1);
/// ```
#[derive(Clone)]
pub struct Registry {
    pub normalizer: Arc<dyn Normalizer>,
    pub detectors: Vec<Arc<dyn Detector>>,
    pub policy: Arc<dyn PolicyEngine>,
    pub response_inspectors: Vec<Arc<dyn ResponseInspectorFactory>>,
    /// Asynchronous response moderators (guard models), run after the
    /// inspector chain.
    pub response_moderators: Vec<Arc<dyn ResponseModerator>>,
    pub sinks: Vec<Arc<dyn EventSink>>,
    pub blocklist: Arc<dyn BlockList>,
    /// Shared with the egress guard.
    pub active_requests: ActiveRequestTable,
    /// Request-side data inspectors (`inbound.dlp`): personal data,
    /// credentials and keywords in prompts. Empty = no request-side DLP.
    pub prompt_inspectors: Vec<Arc<dyn PromptInspector>>,
    /// Access record receivers (history store, SIEM): one record per
    /// finished request. Empty = no access records.
    pub recorders: Vec<Arc<dyn RequestRecorder>>,
    /// Inbound inspection result cache (`inbound.inspect_cache_mb`), built
    /// with the normalizer and detectors it covers. `None` = no cache.
    pub inspect_cache: Option<Arc<InspectCache>>,
    /// Kill switch (shared with the egress guard). [`NoHalt`] = never
    /// halted.
    pub halts: Arc<dyn HaltSwitch>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            normalizer: Arc::new(IdentityNormalizer),
            detectors: Vec::new(),
            policy: Arc::new(ThresholdPolicy::default()),
            response_inspectors: Vec::new(),
            response_moderators: Vec::new(),
            sinks: Vec::new(),
            blocklist: Arc::new(NoopBlockList),
            active_requests: ActiveRequestTable::new(),
            prompt_inspectors: Vec::new(),
            recorders: Vec::new(),
            inspect_cache: None,
            halts: Arc::new(NoHalt),
        }
    }
}

impl Registry {
    /// No detectors, no inspectors, no sinks, threshold policy, no-op block list.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_normalizer(mut self, n: Arc<dyn Normalizer>) -> Self {
        self.normalizer = n;
        self
    }

    pub fn with_detector(mut self, d: Arc<dyn Detector>) -> Self {
        self.detectors.push(d);
        self
    }

    pub fn with_policy(mut self, p: Arc<dyn PolicyEngine>) -> Self {
        self.policy = p;
        self
    }

    /// Inspectors run in registration order (output of one feeds the next).
    pub fn with_response_inspector(mut self, f: Arc<dyn ResponseInspectorFactory>) -> Self {
        self.response_inspectors.push(f);
        self
    }

    /// Moderators run in registration order after the inspector chain.
    pub fn with_response_moderator(mut self, m: Arc<dyn ResponseModerator>) -> Self {
        self.response_moderators.push(m);
        self
    }

    /// Sinks are called in registration order (register history first).
    pub fn with_sink(mut self, s: Arc<dyn EventSink>) -> Self {
        self.sinks.push(s);
        self
    }

    pub fn with_blocklist(mut self, b: Arc<dyn BlockList>) -> Self {
        self.blocklist = b;
        self
    }

    pub fn with_halts(mut self, h: Arc<dyn HaltSwitch>) -> Self {
        self.halts = h;
        self
    }

    pub fn with_active_requests(mut self, t: ActiveRequestTable) -> Self {
        self.active_requests = t;
        self
    }

    /// Request-side data inspectors run in registration order.
    pub fn with_prompt_inspector(mut self, p: Arc<dyn PromptInspector>) -> Self {
        self.prompt_inspectors.push(p);
        self
    }

    /// Access record receivers are called in registration order.
    pub fn with_recorder(mut self, r: Arc<dyn RequestRecorder>) -> Self {
        self.recorders.push(r);
        self
    }

    /// Inbound inspection result cache (see [`InspectCache`]).
    pub fn with_inspect_cache(mut self, c: Arc<InspectCache>) -> Self {
        self.inspect_cache = Some(c);
        self
    }

    /// Publishes an event to every sink, in order.
    pub async fn publish(&self, event: &SecurityEvent) {
        for sink in &self.sinks {
            sink.publish(event).await;
        }
    }
}
