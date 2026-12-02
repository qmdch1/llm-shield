//! `stream` section: response stream shaping against token-length / timing
//! side channels (D113) and the output repetition loop breaker (D63).
//!
//! Field names below are a contract: add fields freely, do not rename or
//! remove them.

use serde::{Deserialize, Serialize};

use crate::tools::GuardAction;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamConfig {
    /// Add a random-length padding field to every SSE chunk so chunk sizes
    /// no longer reveal token lengths (D113).
    #[serde(default = "d_true")]
    pub padding: bool,
    /// Coalesce upstream deltas for up to this many milliseconds before
    /// inspecting and emitting them (0 = off). Hides per-token timing and
    /// cuts per-chunk inspection cost (D113).
    #[serde(default)]
    pub coalesce_ms: u64,
    /// Emit early once this many characters are pending (with coalescing).
    #[serde(default = "d_coalesce_chars")]
    pub coalesce_max_chars: usize,
    #[serde(default)]
    pub loop_breaker: LoopBreakerConfig,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            padding: true,
            coalesce_ms: 0,
            coalesce_max_chars: d_coalesce_chars(),
            loop_breaker: LoopBreakerConfig::default(),
        }
    }
}

/// Stops degenerate repetition in model output (divergence / training-data
/// extraction, runaway generation) (D63).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopBreakerConfig {
    #[serde(default = "d_alert")]
    pub action: GuardAction,
    /// Size of the trailing output window that is examined.
    #[serde(default = "d_window")]
    pub window_chars: usize,
    /// A unit repeated at least this many times back to back fires.
    #[serde(default = "d_repeats")]
    pub min_repeats: usize,
}

impl Default for LoopBreakerConfig {
    fn default() -> Self {
        Self {
            action: GuardAction::Alert,
            window_chars: d_window(),
            min_repeats: d_repeats(),
        }
    }
}

fn d_true() -> bool {
    true
}
fn d_alert() -> GuardAction {
    GuardAction::Alert
}
fn d_coalesce_chars() -> usize {
    64
}
fn d_window() -> usize {
    4096
}
fn d_repeats() -> usize {
    32
}

impl StreamConfig {
    /// Fatal configuration errors for this section.
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        if self.coalesce_ms > 1000 {
            e.push("stream.coalesce_ms must be <= 1000".into());
        }
        if self.loop_breaker.min_repeats < 2 {
            e.push("stream.loop_breaker.min_repeats must be >= 2".into());
        }
        e
    }

    /// Non-fatal warnings for this section.
    pub fn warnings(&self) -> Vec<String> {
        Vec::new()
    }
}
