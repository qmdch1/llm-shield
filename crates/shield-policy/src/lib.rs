//! Score aggregation and policy evaluation (docs/02 §1 "점수 합산").
//!
//! [`WeightedPolicy`] implements `shield_core::PolicyEngine`:
//!
//! ```no_run
//! # fn f(cfg: &shield_config::Config) -> Result<(), shield_policy::PolicyError> {
//! use std::sync::Arc;
//! let registry = shield_core::Registry::new()
//!     .with_policy(Arc::new(shield_policy::WeightedPolicy::new(cfg)?));
//! # Ok(()) }
//! ```
#![forbid(unsafe_code)]

mod weighted;

pub use weighted::{
    Assessment, MaxAction, PolicyError, PolicyOptions, StagePolicy, WeightedPolicy,
};
