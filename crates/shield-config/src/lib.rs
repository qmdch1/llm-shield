//! Configuration schema (serde), `${VAR}` interpolation, validation.
//!
//! See `config/shield.example.yaml` for a complete example.
#![forbid(unsafe_code)]

mod admin_auth;
mod cloudflare_access;
mod cluster;
mod duration;
mod egress;
mod guard;
mod halt;
mod interpolate;
mod messages;
mod nesting;
mod prompt_dlp;
pub mod reload;
mod schema;
mod secret;
mod siem;
mod stream;
mod tools;
mod upstream_headers;
mod validate;

use std::path::{Path, PathBuf};

pub use admin_auth::*;
pub use cloudflare_access::{CloudflareAccessConfig, CF_ACCESS_ASSERTION_HEADER};
pub use cluster::*;
pub use duration::{parse_duration, DurationSpec, EscalationStep};
pub use egress::*;
pub use guard::*;
pub use halt::*;
pub use interpolate::interpolate_env;
pub use messages::*;
pub use prompt_dlp::*;
pub use schema::*;
pub use siem::*;
pub use stream::*;
pub use tools::*;
pub use upstream_headers::{UpstreamHeader, RESERVED as UPSTREAM_HEADERS_RESERVED};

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
        // A UTF-8 byte-order mark (Windows editors save one) starts the
        // stream; the parser would take it for a second document.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        nesting::check_flow_depth(text)
            .map_err(|e| ConfigError::Yaml(<serde_yaml::Error as serde::de::Error>::custom(e)))?;
        let mut value: serde_yaml::Value = serde_yaml::from_str(text)?;
        if let Some(at) = nesting::merge_key_path(&value) {
            let at = if at.is_empty() {
                "the top level".to_string()
            } else {
                at
            };
            return Err(ConfigError::Yaml(
                <serde_yaml::Error as serde::de::Error>::custom(format!(
                    "{at}: YAML merge keys (<<) are not supported; write the keys out"
                )),
            ));
        }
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

    /// Directory of the media inspection models:
    /// `inbound.media.inspect.models_dir`, else `$SHIELD_MODELS_DIR`
    /// ([`MODELS_DIR_ENV`]), else `models/` next to a file-backed SQLite
    /// history database, else `/var/lib/shield/models`.
    pub fn media_models_dir(&self) -> PathBuf {
        self.media_models_dir_with(std::env::var_os(MODELS_DIR_ENV).map(PathBuf::from))
    }

    /// [`Config::media_models_dir`] with the environment value given.
    pub fn media_models_dir_with(&self, env: Option<PathBuf>) -> PathBuf {
        if let Some(d) = &self.inbound.media.inspect.models_dir {
            return d.clone();
        }
        if let Some(d) = env.filter(|d| !d.as_os_str().is_empty()) {
            return d;
        }
        match history_data_dir(&self.history) {
            Some(d) => d.join("models"),
            None => PathBuf::from("/var/lib/shield/models"),
        }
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

/// Directory of a file-backed SQLite history database (`sqlite:///abs/h.db`,
/// `sqlite://rel/h.db`, `sqlite:h.db`); `None` for in-memory databases and
/// other drivers.
fn history_data_dir(h: &HistoryConfig) -> Option<PathBuf> {
    if h.driver != HistoryDriver::Sqlite {
        return None;
    }
    let rest = h
        .url
        .strip_prefix("sqlite://")
        .or_else(|| h.url.strip_prefix("sqlite:"))?;
    let path = rest.split('?').next()?;
    if path.is_empty() || path.contains(":memory:") || path.starts_with("file::memory") {
        return None;
    }
    Some(match Path::new(path).parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    })
}

#[cfg(test)]
mod tests;
