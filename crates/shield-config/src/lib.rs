//! Configuration schema (serde), `${VAR}` interpolation, validation.
//!
//! See `config/shield.example.yaml` for a complete example.
#![forbid(unsafe_code)]

mod duration;
mod egress;
mod guard;
mod interpolate;
mod schema;
mod stream;
mod tools;
mod validate;

use std::path::Path;

pub use duration::{parse_duration, DurationSpec, EscalationStep};
pub use egress::*;
pub use guard::*;
pub use interpolate::interpolate_env;
pub use schema::*;
pub use stream::*;
pub use tools::*;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("environment interpolation failed: {0}")]
    Env(String),
    #[error("invalid configuration:\n  - {}", .0.join("\n  - "))]
    Invalid(Vec<String>),
}

impl Config {
    /// Reads, interpolates, parses and validates a config file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_yaml_str(&text)
    }

    /// Parses YAML text, interpolating `${VAR}` from the process environment.
    pub fn from_yaml_str(text: &str) -> Result<Self, ConfigError> {
        Self::from_yaml_str_with(text, |k| std::env::var(k).ok())
    }

    /// Like [`Config::from_yaml_str`] with a custom variable lookup.
    pub fn from_yaml_str_with(
        text: &str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let mut value: serde_yaml::Value = serde_yaml::from_str(text)?;
        interpolate::interpolate_value(&mut value, &lookup).map_err(ConfigError::Env)?;
        let mut cfg: Config = serde_yaml::from_value(value)?;
        cfg.finalize()?;
        Ok(cfg)
    }

    /// Non-fatal configuration warnings (insecure settings, keys that are
    /// parsed but not implemented). Callers should log these at startup.
    pub fn warnings(&self) -> Vec<String> {
        validate::warnings(self)
    }

    /// Optional components this configuration disables, as
    /// `(component, reason)`: e.g. `("admin", ..)` for a non-loopback
    /// `listen.admin` without `admin.allow_non_loopback`, `("kernel_drop",
    /// ..)` for an invalid `auto_block.kernel_drop.ipset`. The proxy starts
    /// without them; callers must log each reason as an error.
    pub fn disabled_components(&self) -> Vec<(&'static str, String)> {
        validate::disabled_components(self)
    }

    /// Hashes plaintext keys and validates. Called by the loaders.
    pub fn finalize(&mut self) -> Result<(), ConfigError> {
        for key in &mut self.auth.keys {
            key.hash_plaintext();
        }
        let errors = validate::validate(self);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(errors))
        }
    }
}

#[cfg(test)]
mod tests;
