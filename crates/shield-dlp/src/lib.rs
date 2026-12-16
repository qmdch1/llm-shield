//! Data loss prevention for llm-shield (responses and requests).
//!
//! Response-side entry points: [`DlpFactory::new`] and [`register`].
//! Request-side DLP (`inbound.dlp`): [`PromptDlp`] and [`register_prompt`].

#![forbid(unsafe_code)]

mod address;
pub mod badges;
pub mod canary;
pub mod code;
pub mod codectx;
pub mod ctrl;
pub(crate) mod decoded;
pub mod engine;
pub mod examples;
pub mod exfil;
pub mod leak;
mod names;
mod numerals;
pub mod pii;
pub mod prompt;
pub mod sanitize;
pub mod secrets;
pub mod smuggle;
mod tables;
pub mod util;
pub mod validators;

mod factory;

pub use codectx::{ROLE_COMBINED, ROLE_TOOL_ARGUMENTS};
pub use factory::{register, DlpBuild, DlpDegraded, DlpFactory, DlpOptions};
pub use pii::PiiMask;
pub use prompt::{register_prompt, PromptDlp};
pub use secrets::HighEntropy;
