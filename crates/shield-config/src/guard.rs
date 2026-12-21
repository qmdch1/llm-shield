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

/// Key of the in-process classifier under `inbound.detectors`.
pub const CLASSIFIER_KEY: &str = "classifier";

/// Models the in-process classifier can load (`inbound.detectors.classifier.model`).
/// Each one is pinned (files, sizes, SHA-256) in `shield_guard::classifier`.
pub const CLASSIFIER_MODELS: &[&str] = &["prompt-injection-guard-small"];

/// Most 512-token windows one text may take (`max_windows` above it is an
/// error, and its default): about 58,800 tokens, 200 KB or more of English
/// text. At about 0.1 to 0.3 s of CPU per window, more would hold a core
/// for minutes. The guard's TEI classifier path has the same cap
/// (`shield_guard::HARD_MAX_WINDOWS`).
pub const CLASSIFIER_MAX_WINDOWS: usize = 128;

/// Tokens of text in one classifier window (512 less the two special
/// tokens) and the step between windows (a tenth overlap), for messages.
const CLASSIFIER_WINDOW_BODY: usize = 510;
const CLASSIFIER_WINDOW_STEP: usize = 459;

/// What a positive verdict of the in-process classifier does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassifierAction {
    /// A block-level finding (the model's probability, at least 0.7): it
    /// blocks on its own under the default thresholds.
    #[default]
    Block,
    /// An alert-level finding (0.45): recorded, and counted with the other
    /// findings of the request; it blocks only together with them.
    Alert,
}

impl ClassifierAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClassifierAction::Block => "block",
            ClassifierAction::Alert => "alert",
        }
    }
}

/// `inbound.detectors.classifier`: the prompt-injection classifier that runs
/// inside Shield on the CPU (D40), next to `enabled` and `weight`. Off by
/// default. The model files come from the models directory
/// ([`crate::Config::media_models_dir`], filled by `shield models fetch`); a
/// file that is missing or fails its SHA-256 check stops Shield from
/// starting while the classifier is enabled.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifierConfig {
    /// One of [`CLASSIFIER_MODELS`].
    #[serde(default = "d_classifier_model")]
    pub model: String,
    /// Minimum probability of the injection label for a finding.
    #[serde(default = "d_threshold")]
    pub threshold: f32,
    /// Most 512-token windows one text may take, 1 to
    /// [`CLASSIFIER_MAX_WINDOWS`]. Every window of a text is judged; a
    /// longer text is not judged at all and fails the classifier (the
    /// global `failure_policy` applies to the request). Earlier 0.2.0
    /// builds judged at most this many windows of a longer text (the first
    /// ones and the last) and defaulted to 16; a configuration that still
    /// sets 16 loads, with a warning, and refuses texts of more than about
    /// 7,400 tokens.
    #[serde(default = "d_classifier_windows")]
    pub max_windows: usize,
    #[serde(default)]
    pub action: ClassifierAction,
    /// Deadline of the classifier for one request (all its texts). Past
    /// it the request fails like a timed-out detector (`failure_policy`).
    #[serde(default = "d_classifier_timeout")]
    pub timeout: DurationSpec,
    /// Stages judged: user prompts (`request_prompt`), tool results and
    /// retrieved documents.
    #[serde(default = "d_stages")]
    pub stages: Vec<Stage>,
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            model: d_classifier_model(),
            threshold: d_threshold(),
            max_windows: d_classifier_windows(),
            action: ClassifierAction::default(),
            timeout: d_classifier_timeout(),
            stages: d_stages(),
        }
    }
}

impl ClassifierConfig {
    /// The settings of `inbound.detectors.classifier` when it is enabled
    /// (`Ok(None)`: absent or disabled). `Err`: keys that do not parse.
    pub fn from_detectors(
        detectors: &std::collections::BTreeMap<String, crate::DetectorConfig>,
    ) -> Result<Option<Self>, String> {
        match detectors.get(CLASSIFIER_KEY) {
            Some(d) if d.enabled => d
                .settings::<Self>()
                .map(Some)
                .map_err(|e| format!("inbound.detectors.{CLASSIFIER_KEY}: {e}")),
            _ => Ok(None),
        }
    }

    /// Deadline of the classifier pass (`None`: the classifier is off or
    /// its settings do not parse, which a loaded configuration excludes).
    pub fn pass_timeout(cfg: &crate::Config) -> Option<Duration> {
        Self::from_detectors(&cfg.inbound.detectors)
            .ok()
            .flatten()
            .map(|c| c.timeout.0)
    }

    /// Non-fatal warnings of enabled settings.
    pub fn warnings(&self) -> Vec<String> {
        let p = format!("inbound.detectors.{CLASSIFIER_KEY}");
        let mut w = Vec::new();
        if (1..CLASSIFIER_MAX_WINDOWS).contains(&self.max_windows) {
            w.push(format!(
                "{p}.max_windows {}: a text that takes more windows (about {} tokens) is not \
                 judged and fails the classifier, so failure_policy applies to its request \
                 (closed: 503 inspection_unavailable); the default is {CLASSIFIER_MAX_WINDOWS} \
                 (every window of a text is judged, none is skipped)",
                self.max_windows,
                CLASSIFIER_WINDOW_BODY + (self.max_windows - 1) * CLASSIFIER_WINDOW_STEP
            ));
        }
        w
    }

    /// Fatal errors of enabled settings.
    pub fn validate(&self) -> Vec<String> {
        let p = format!("inbound.detectors.{CLASSIFIER_KEY}");
        let mut e = Vec::new();
        if !CLASSIFIER_MODELS.contains(&self.model.as_str()) {
            e.push(format!(
                "{p}.model {:?} is not a known model (known: {})",
                self.model,
                CLASSIFIER_MODELS.join(", ")
            ));
        }
        if !(self.threshold > 0.0 && self.threshold <= 1.0) {
            e.push(format!("{p}.threshold must be in (0, 1]"));
        }
        if self.max_windows == 0 || self.max_windows > CLASSIFIER_MAX_WINDOWS {
            e.push(format!(
                "{p}.max_windows must be between 1 and {CLASSIFIER_MAX_WINDOWS}"
            ));
        }
        if self.timeout.0 == Duration::ZERO {
            e.push(format!("{p}.timeout must be > 0"));
        }
        if self.stages.is_empty() {
            e.push(format!("{p}.stages must not be empty"));
        }
        for s in &self.stages {
            if !matches!(
                s,
                Stage::RequestPrompt | Stage::ToolResult | Stage::RagContext
            ) {
                e.push(format!(
                    "{p}.stages: {} is not an inbound text stage (request_prompt, tool_result, \
                     rag_context)",
                    s.as_str()
                ));
            }
        }
        e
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
fn d_classifier_model() -> String {
    CLASSIFIER_MODELS[0].into()
}
fn d_classifier_windows() -> usize {
    CLASSIFIER_MAX_WINDOWS
}
fn d_classifier_timeout() -> DurationSpec {
    DurationSpec(Duration::from_secs(10))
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

    fn detectors(yaml: &str) -> std::collections::BTreeMap<String, crate::DetectorConfig> {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn classifier_is_read_only_when_enabled() {
        assert_eq!(
            ClassifierConfig::from_detectors(&detectors("{}")).unwrap(),
            None
        );
        // The settings of a disabled classifier are not read at all.
        let off = detectors("classifier: { enabled: false, model: models/x.onnx, bogus: 1 }");
        assert_eq!(ClassifierConfig::from_detectors(&off).unwrap(), None);
        let on = detectors("classifier: { weight: 1.2 }");
        let c = ClassifierConfig::from_detectors(&on).unwrap().unwrap();
        assert_eq!(c, ClassifierConfig::default());
        assert_eq!(c.model, "prompt-injection-guard-small");
        assert_eq!(c.action, ClassifierAction::Block);
        assert_eq!(c.timeout.0, Duration::from_secs(10));
        assert!(c.validate().is_empty());
    }

    #[test]
    fn classifier_settings_parse_and_validate() {
        let c = ClassifierConfig::from_detectors(&detectors(
            "classifier: { enabled: true, threshold: 0.9, max_windows: 4, action: alert, \
             timeout: 3s, stages: [tool_result] }",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(c.threshold, 0.9);
        assert_eq!(c.max_windows, 4);
        assert_eq!(c.action, ClassifierAction::Alert);
        assert_eq!(c.timeout.0, Duration::from_secs(3));
        assert_eq!(c.stages, vec![Stage::ToolResult]);
        assert!(c.validate().is_empty());
        // A misspelt key is an error, not a silently ignored setting.
        let e = ClassifierConfig::from_detectors(&detectors("classifier: { treshold: 0.9 }"))
            .unwrap_err();
        assert!(
            e.contains("inbound.detectors.classifier") && e.contains("treshold"),
            "{e}"
        );
        let bad = ClassifierConfig {
            model: "models/prompt_guard.onnx".into(),
            threshold: 0.0,
            max_windows: CLASSIFIER_MAX_WINDOWS + 1,
            timeout: DurationSpec(Duration::ZERO),
            stages: vec![Stage::ResponseFinal],
            ..Default::default()
        };
        let e = bad.validate();
        assert_eq!(e.len(), 5, "{e:?}");
        assert!(e[0].contains("prompt-injection-guard-small"), "{e:?}");
        let none = ClassifierConfig {
            stages: Vec::new(),
            ..Default::default()
        };
        assert_eq!(none.validate().len(), 1);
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
