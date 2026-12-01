//! Construction errors (bad settings, rule files, regexes).

/// Error building normalizer / detectors from configuration.
#[derive(Debug, thiserror::Error)]
pub enum DetectError {
    #[error("inbound.detectors.{detector}: invalid settings: {msg}")]
    Settings { detector: String, msg: String },
    #[error("rule file {file}: {msg}")]
    RuleFile { file: String, msg: String },
    #[error("rule {rule}: {msg}")]
    Regex { rule: String, msg: String },
}
