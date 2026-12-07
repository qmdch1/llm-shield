//! Response-side DLP for llm-shield.
//!
//! Entry points: [`DlpFactory::new`] and [`register`].

#![forbid(unsafe_code)]

pub mod badges;
pub mod canary;
pub mod code;
pub mod codectx;
pub mod ctrl;
pub mod engine;
pub mod examples;
pub mod exfil;
pub mod leak;
pub mod pii;
pub mod sanitize;
pub mod secrets;
pub mod smuggle;
pub mod util;
pub mod validators;

mod factory;

pub use codectx::{ROLE_COMBINED, ROLE_TOOL_ARGUMENTS};
pub use factory::{register, DlpBuild, DlpDegraded, DlpFactory, DlpOptions};
pub use pii::PiiMask;
pub use secrets::HighEntropy;
