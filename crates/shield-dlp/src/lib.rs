//! Response-side DLP for llm-shield.
//!
//! Entry points: [`DlpFactory::new`] and [`register`].

#![forbid(unsafe_code)]

pub mod canary;
pub mod code;
pub mod ctrl;
pub mod engine;
pub mod exfil;
pub mod leak;
pub mod pii;
pub mod sanitize;
pub mod secrets;
pub mod smuggle;
pub mod util;
pub mod validators;

mod factory;

pub use factory::{register, DlpFactory, DlpOptions};
pub use pii::PiiMask;
pub use secrets::HighEntropy;
