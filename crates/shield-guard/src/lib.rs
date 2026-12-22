//! Guard model integration: Llama Guard (OpenAI-compatible chat) and
//! classifier (TEI `/predict`) backends as an expensive inbound detector and
//! as a response moderator (D40, D45), and the in-process prompt-injection
//! classifier ([`classifier`], `inbound.detectors.classifier`).
//!
//! Wiring in `bin/shield`:
//!
//! ```ignore
//! let registry = shield_guard::register(registry, &cfg)?;
//! let (registry, engine) = shield_guard::classifier::register(registry, &cfg, None)?;
//! ```
#![forbid(unsafe_code)]

mod backend;
mod breaker;
mod cache;
pub mod classifier;
mod detector;
mod error;
mod frame;
mod moderator;
pub mod taxonomy;

use std::sync::Arc;

use shield_config::{Config, GuardKind};
use shield_core::Registry;

pub use backend::{
    parse_llama, parse_tei, parse_tei_batch, windows, Backend, BREAKER_OPEN, BREAKER_OPENED,
    HARD_MAX_WINDOWS,
};
pub use detector::GuardDetector;
pub use error::GuardError;
pub use moderator::GuardModerator;

/// Outcome of one guard judgement (cached).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Verdict {
    pub unsafe_: bool,
    /// Llama Guard hazard codes (after `guard.categories` filtering).
    pub codes: Vec<String>,
    /// Classifier score (1.0 for Llama Guard verdicts).
    pub score: f32,
    /// Classifier label that fired.
    pub label: Option<String>,
}

/// Adds the guard detector (and, for `llama_guard` with `guard.output.enabled`,
/// the response moderator) when `guard.enabled`; otherwise returns the
/// registry unchanged.
pub fn register(registry: Registry, cfg: &Config) -> Result<Registry, GuardError> {
    let g = &cfg.guard;
    if !g.enabled {
        return Ok(registry);
    }
    let backend = Arc::new(Backend::new(g)?);
    let mut registry = registry.with_detector(Arc::new(GuardDetector::new(backend.clone())));
    if g.kind == GuardKind::LlamaGuard && g.output.enabled {
        registry = registry.with_response_moderator(Arc::new(GuardModerator::new(backend)));
    }
    Ok(registry)
}
