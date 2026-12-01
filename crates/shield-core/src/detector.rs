//! Inbound detector extension point.

use async_trait::async_trait;

use crate::types::{Finding, InspectCtx, Stage};

/// Relative cost of a detector. Cheap detectors run first (in parallel);
/// expensive ones only run if the cheap pass did not already decide a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cost {
    /// Rule / regex based, microseconds.
    Cheap,
    /// ML / remote, milliseconds.
    Expensive,
}

#[derive(Debug, thiserror::Error)]
pub enum DetectorError {
    #[error("detector failed: {0}")]
    Failed(String),
    #[error("detector timed out")]
    Timeout,
}

/// Inspects (normalized) text and returns findings.
///
/// Errors and timeouts are handled by the pipeline according to
/// `failure_policy` (fail-closed blocks, fail-open skips; both emit
/// `system.degraded`).
#[async_trait]
pub trait Detector: Send + Sync {
    /// Stable id, e.g. `"rules.injection"`.
    fn id(&self) -> &'static str;
    /// Stages this detector applies to.
    fn stages(&self) -> &[Stage];
    fn cost(&self) -> Cost {
        Cost::Cheap
    }
    async fn inspect(&self, ctx: &InspectCtx, text: &str) -> Result<Vec<Finding>, DetectorError>;
}
