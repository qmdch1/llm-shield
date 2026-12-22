//! Security events published to [`crate::EventSink`]s.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::blocklist::BlockInfo;
use crate::datetime::UtcDateTime;
use crate::types::{Action, Finding, Severity, Source, Stage};

/// Event type, serialized as the webhook `type` string (docs/04).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventKind {
    #[serde(rename = "inbound.alert")]
    InboundAlert,
    #[serde(rename = "inbound.blocked")]
    InboundBlocked,
    #[serde(rename = "response.alert")]
    ResponseAlert,
    #[serde(rename = "response.redacted")]
    ResponseRedacted,
    #[serde(rename = "response.blocked")]
    ResponseBlocked,
    #[serde(rename = "egress.blocked")]
    EgressBlocked,
    #[serde(rename = "principal.quarantined")]
    PrincipalQuarantined,
    #[serde(rename = "principal.released")]
    PrincipalReleased,
    #[serde(rename = "system.degraded")]
    SystemDegraded,
    /// The upstream model failed (or recovered on) the refusal-integrity
    /// probe, or its model set changed (D120).
    #[serde(rename = "system.model_integrity")]
    ModelIntegrity,
    /// A configuration reload was applied or rejected (SIGHUP,
    /// `POST /admin/reload`, `shield reload`).
    #[serde(rename = "system.config_reload")]
    ConfigReload,
    /// The service or a principal was halted (kill switch), by an operator,
    /// the circuit breaker or the fail-safe after an unreadable halt
    /// record.
    #[serde(rename = "system.halted")]
    Halted,
    /// A halt was released or expired.
    #[serde(rename = "system.resumed")]
    Resumed,
}

impl EventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventKind::InboundAlert => "inbound.alert",
            EventKind::InboundBlocked => "inbound.blocked",
            EventKind::ResponseAlert => "response.alert",
            EventKind::ResponseRedacted => "response.redacted",
            EventKind::ResponseBlocked => "response.blocked",
            EventKind::EgressBlocked => "egress.blocked",
            EventKind::PrincipalQuarantined => "principal.quarantined",
            EventKind::PrincipalReleased => "principal.released",
            EventKind::SystemDegraded => "system.degraded",
            EventKind::ModelIntegrity => "system.model_integrity",
            EventKind::ConfigReload => "system.config_reload",
            EventKind::Halted => "system.halted",
            EventKind::Resumed => "system.resumed",
        }
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A security-relevant occurrence. Goes to History DB (outbox) -> Notifier / Metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: Uuid,
    #[serde(with = "crate::datetime::serde_rfc3339")]
    pub ts: UtcDateTime,
    pub kind: EventKind,
    pub severity: Severity,
    pub request_id: Option<Uuid>,
    pub source: Source,
    pub stage: Stage,
    pub action: Action,
    pub findings: Vec<Finding>,
    /// Highest finding score, if any.
    pub score: Option<f32>,
    pub path: Option<String>,
    pub model: Option<String>,
    /// True when the action was only recorded (shadow mode), not enforced.
    pub shadow: bool,
    /// Block applied as a consequence of this event (auto-block).
    pub block: Option<BlockInfo>,
    /// Human-readable explanation (internal; never sent to the client).
    pub reason_text: Option<String>,
}

impl SecurityEvent {
    pub fn new(kind: EventKind, source: Source, stage: Stage, action: Action) -> Self {
        Self {
            id: Uuid::now_v7(),
            ts: UtcDateTime::now(),
            kind,
            severity: Severity::Info,
            request_id: None,
            source,
            stage,
            action,
            findings: Vec::new(),
            score: None,
            path: None,
            model: None,
            shadow: false,
            block: None,
            reason_text: None,
        }
    }

    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    pub fn with_request(mut self, request_id: Uuid, path: impl Into<String>) -> Self {
        self.request_id = Some(request_id);
        self.path = Some(path.into());
        self
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn with_model(mut self, model: Option<String>) -> Self {
        self.model = model;
        self
    }

    pub fn with_findings(mut self, findings: Vec<Finding>) -> Self {
        self.score = findings.iter().map(|f| f.score).reduce(f32::max);
        self.findings = findings;
        self
    }

    pub fn with_shadow(mut self, shadow: bool) -> Self {
        self.shadow = shadow;
        self
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason_text = Some(reason.into());
        self
    }

    pub fn with_block(mut self, block: Option<BlockInfo>) -> Self {
        self.block = block;
        self
    }
}

/// Default severity heuristic for an event with the given findings/action.
///
/// Canary leaks are critical; enforced blocks with deterministic findings
/// or secrets are high; other blocks medium; alerts/redactions low.
pub fn severity_for(findings: &[Finding], action: &Action) -> Severity {
    use crate::types::{Category, Method};
    if findings.iter().any(|f| f.category == Category::Canary) {
        return Severity::Critical;
    }
    match action {
        Action::Block { .. } | Action::Quarantine { .. } => {
            if findings.iter().any(|f| {
                f.method == Method::Deterministic
                    || matches!(f.category, Category::Secret | Category::AdminEndpointProbe)
            }) || findings.iter().any(|f| f.score >= 0.9)
            {
                Severity::High
            } else {
                Severity::Medium
            }
        }
        Action::Redact(_) => Severity::Medium,
        Action::AllowWithAlert => Severity::Low,
        Action::Allow => Severity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_integrity_kind_strings() {
        let k = EventKind::ModelIntegrity;
        assert_eq!(k.as_str(), "system.model_integrity");
        assert_eq!(
            serde_json::to_string(&k).unwrap(),
            "\"system.model_integrity\""
        );
        let back: EventKind = serde_json::from_str("\"system.model_integrity\"").unwrap();
        assert_eq!(back, k);
    }
}
