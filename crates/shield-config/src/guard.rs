//! `guard` section: external guard model (e.g. Llama Guard served by an
//! OpenAI-compatible server, or a classifier behind TEI `/predict`) used as
//! an expensive inbound detector and as a response moderator (D40, D45).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use shield_core::Stage;

use crate::{DurationSpec, FailurePolicy};

/// Which kind of guard backend `guard.endpoint` speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardKind {
    /// OpenAI-compatible `/v1/chat/completions` serving Llama Guard 3.
    #[default]
    LlamaGuard,
    /// HuggingFace text-embeddings-inference `/predict` sequence classifier.
    TeiClassifier,
}

impl GuardKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            GuardKind::LlamaGuard => "llama_guard",
            GuardKind::TeiClassifier => "tei_classifier",
        }
    }
}

/// Response-side moderation (`guard.output`, llama_guard only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardOutputConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Streaming: minimum new characters between checks (0 = only at the end).
    #[serde(default = "d_interval")]
    pub interval_chars: usize,
    /// Streaming: release text only after it was moderated.
    #[serde(default)]
    pub hold_back: bool,
}

impl Default for GuardOutputConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_chars: d_interval(),
            hold_back: false,
        }
    }
}

/// Circuit breaker: after `failures` consecutive errors the guard fails fast
/// for `cooldown` (the proxy then applies `guard.failure_policy`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardBreakerConfig {
    #[serde(default = "d_failures")]
    pub failures: u32,
    #[serde(default = "d_cooldown")]
    pub cooldown: DurationSpec,
}

impl Default for GuardBreakerConfig {
    fn default() -> Self {
        Self {
            failures: d_failures(),
            cooldown: d_cooldown(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    /// Off by default: needs a guard model endpoint.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub kind: GuardKind,
    /// Base URL, e.g. `http://127.0.0.1:8000` (no trailing path).
    #[serde(default)]
    pub endpoint: String,
    /// Model name sent to the chat API (llama_guard).
    #[serde(default = "d_model")]
    pub model: String,
    /// Optional Bearer token. Use `${GUARD_API_KEY}`.
    #[serde(default, deserialize_with = "crate::secret::guard_api_key")]
    pub api_key: Option<String>,
    /// Per guard call (connecting is capped at 1s of it).
    #[serde(default = "d_timeout")]
    pub timeout: DurationSpec,
    /// What a guard outage (error, timeout, open circuit breaker) does to
    /// the request / response, independent of the global `failure_policy`:
    /// `open` (default) lets it through on the rule detectors alone with a
    /// `system.degraded` event; `closed` blocks it.
    #[serde(default = "d_guard_failure_policy")]
    pub failure_policy: FailurePolicy,
    /// Stages the inbound detector runs in.
    #[serde(default = "d_stages")]
    pub stages: Vec<Stage>,
    /// llama_guard: hazard codes that block (`S1`, `S10`...); empty = all.
    #[serde(default)]
    pub categories: Vec<String>,
    /// tei_classifier: labels counted as positive (case-insensitive).
    #[serde(default = "d_labels")]
    pub labels: Vec<String>,
    /// tei_classifier: minimum score of a positive label.
    #[serde(default = "d_threshold")]
    pub threshold: f32,
    /// tei_classifier: window size for long inputs (chars).
    #[serde(default = "d_window")]
    pub max_window_chars: usize,
    /// tei_classifier: maximum number of windows per input.
    #[serde(default = "d_windows")]
    pub max_windows: usize,
    /// Verdict cache entries (0 disables the cache).
    #[serde(default = "d_cache")]
    pub cache_size: usize,
    #[serde(default = "d_cache_ttl")]
    pub cache_ttl: DurationSpec,
    /// Maximum concurrent calls to the guard model.
    #[serde(default = "d_conc")]
    pub max_concurrency: usize,
    #[serde(default)]
    pub output: GuardOutputConfig,
    #[serde(default)]
    pub circuit_breaker: GuardBreakerConfig,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            kind: GuardKind::default(),
            endpoint: String::new(),
            model: d_model(),
            api_key: None,
            timeout: d_timeout(),
            failure_policy: d_guard_failure_policy(),
            stages: d_stages(),
            categories: Vec::new(),
            labels: d_labels(),
            threshold: d_threshold(),
            max_window_chars: d_window(),
            max_windows: d_windows(),
            cache_size: d_cache(),
            cache_ttl: d_cache_ttl(),
            max_concurrency: d_conc(),
            output: GuardOutputConfig::default(),
            circuit_breaker: GuardBreakerConfig::default(),
        }
    }
}

impl GuardConfig {
    /// Fatal configuration errors for this section.
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        if !self.enabled {
            return e;
        }
        let ep = self.endpoint.trim();
        if ep.is_empty() {
            e.push("guard.endpoint is required when guard.enabled".into());
        } else if !(ep.starts_with("http://") || ep.starts_with("https://")) {
            e.push("guard.endpoint must start with http:// or https://".into());
        }
        if self.timeout.0 == Duration::ZERO {
            e.push("guard.timeout must be > 0".into());
        }
        if self.stages.is_empty() {
            e.push("guard.stages must not be empty".into());
        }
        if self.max_concurrency == 0 {
            e.push("guard.max_concurrency must be >= 1".into());
        }
        if self.circuit_breaker.failures == 0 {
            e.push("guard.circuit_breaker.failures must be >= 1".into());
        }
        match self.kind {
            GuardKind::LlamaGuard => {
                if self.model.trim().is_empty() {
                    e.push("guard.model is required for kind llama_guard".into());
                }
                for c in &self.categories {
                    if !is_code(c) {
                        e.push(format!(
                            "guard.categories: {c:?} is not a hazard code like S1..S14"
                        ));
                    }
                }
            }
            GuardKind::TeiClassifier => {
                if self.labels.is_empty() {
                    e.push("guard.labels must not be empty for kind tei_classifier".into());
                }
                if !(self.threshold > 0.0 && self.threshold <= 1.0) {
                    e.push("guard.threshold must be in (0, 1]".into());
                }
                if self.max_window_chars < 64 {
                    e.push("guard.max_window_chars must be >= 64".into());
                }
                if self.max_windows == 0 {
                    e.push("guard.max_windows must be >= 1".into());
                }
            }
        }
        e
    }

    /// Non-fatal warnings for this section.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if !self.enabled {
            return w;
        }
        if self.kind == GuardKind::TeiClassifier && self.output.enabled {
            w.push("guard.output is ignored for kind tei_classifier (input-only)".into());
        }
        if self.output.hold_back && self.output.interval_chars == 0 {
            w.push("guard.output.hold_back with interval_chars 0 only checks at the end".into());
        }
        if self.endpoint.starts_with("http://")
            && self.api_key.is_some()
            && !is_local(&self.endpoint)
        {
            w.push("guard.api_key is sent over plain http to a non-local endpoint".into());
        }
        if self.cache_size == 0 {
            w.push("guard.cache_size 0: multi-turn history is re-judged on every request".into());
        }
        if self.timeout.0 > Duration::from_secs(30) {
            w.push("guard.timeout above 30s delays every guarded request".into());
        }
        w
    }
}

fn is_code(s: &str) -> bool {
    let s = s.trim();
    s.len() >= 2
        && s.len() <= 4
        && s.starts_with(['S', 's'])
        && s[1..].chars().all(|c| c.is_ascii_digit())
}

fn is_local(url: &str) -> bool {
    let rest = url.split("://").nth(1).unwrap_or("");
    let host = rest.split(['/', ':']).next().unwrap_or("");
    host == "localhost" || host == "127.0.0.1" || host == "[::1]"
}

fn d_true() -> bool {
    true
}
fn d_interval() -> usize {
    1000
}
fn d_failures() -> u32 {
    5
}
fn d_cooldown() -> DurationSpec {
    DurationSpec(Duration::from_secs(30))
}
fn d_model() -> String {
    "llama-guard3".into()
}
fn d_timeout() -> DurationSpec {
    DurationSpec(Duration::from_secs(5))
}
fn d_guard_failure_policy() -> FailurePolicy {
    FailurePolicy::Open
}
fn d_stages() -> Vec<Stage> {
    vec![Stage::RequestPrompt, Stage::ToolResult, Stage::RagContext]
}
fn d_labels() -> Vec<String> {
    ["injection", "jailbreak", "malicious", "unsafe", "label_1"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn d_threshold() -> f32 {
    0.8
}
fn d_window() -> usize {
    2000
}
fn d_windows() -> usize {
    8
}
fn d_cache() -> usize {
    1024
}
fn d_cache_ttl() -> DurationSpec {
    DurationSpec(Duration::from_secs(600))
}
fn d_conc() -> usize {
    8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_is_always_valid() {
        assert!(GuardConfig::default().validate().is_empty());
    }

    #[test]
    fn outage_fails_open_by_default_with_a_short_timeout() {
        let c = GuardConfig::default();
        assert_eq!(c.failure_policy, FailurePolicy::Open);
        assert_eq!(c.timeout.0, Duration::from_secs(5));
        let parsed: GuardConfig = serde_yaml::from_str("enabled: false\n").unwrap();
        assert_eq!(parsed.failure_policy, FailurePolicy::Open);
        let closed: GuardConfig = serde_yaml::from_str("failure_policy: closed\n").unwrap();
        assert_eq!(closed.failure_policy, FailurePolicy::Closed);
    }

    #[test]
    fn enabled_needs_endpoint() {
        let c = GuardConfig {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(c.validate().len(), 1);
        let c = GuardConfig {
            enabled: true,
            endpoint: "http://127.0.0.1:8000".into(),
            categories: vec!["S1".into(), "bad".into()],
            ..Default::default()
        };
        assert_eq!(c.validate().len(), 1);
    }

    #[test]
    fn yaml_roundtrip_with_defaults() {
        let c: GuardConfig = serde_yaml::from_str(
            "enabled: true\nkind: tei_classifier\nendpoint: http://x:80\ntimeout: 3s\noutput: { hold_back: true }\n",
        )
        .unwrap();
        assert_eq!(c.kind, GuardKind::TeiClassifier);
        assert_eq!(c.timeout.0, Duration::from_secs(3));
        assert_eq!(c.stages.len(), 3);
        assert!(c.validate().is_empty());
        assert!(!c.warnings().is_empty());
    }
}
