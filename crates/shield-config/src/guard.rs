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
    /// Outbound HTTP proxy for guard calls, for a guard host Shield
    /// reaches only through one: `http://host:port` or `https://host:port`,
    /// optionally with `user:password@` (sent to the proxy as
    /// `Proxy-Authorization: Basic`, and nowhere else). Unset (default):
    /// guard calls go directly; `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`
    /// are never read. The proxy sees the host of every guard call, and
    /// with an `http://` endpoint every prompt: prefer an `https://`
    /// endpoint. The value is not repeated in errors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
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
            proxy: None,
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
        if let Some(p) = &self.proxy {
            if let Err(why) = crate::validate::check_proxy_url(p) {
                e.push(format!(
                    "guard.proxy {why}; write it as http://host:port or https://host:port \
                     (optionally user:password@host), the value is not repeated here"
                ));
            }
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

/// Most windows `max_request_windows` may allow: about 15 minutes of one
/// core at 0.4 s a window.
pub const CLASSIFIER_MAX_REQUEST_WINDOWS: usize = 2048;

/// Most `timeout` may be: the base deadline of the classifier for one
/// request, before the part that grows with its windows.
pub const CLASSIFIER_MAX_TIMEOUT: Duration = Duration::from_secs(60);

/// Most `timeout_per_window_ms` may be.
pub const CLASSIFIER_MAX_PER_WINDOW_MS: u64 = 10_000;

/// The deadline of the classifier for one request never exceeds this,
/// however many windows the request needs (unless `timeout` alone is
/// longer).
pub const CLASSIFIER_MAX_DEADLINE: Duration = Duration::from_secs(300);

/// Start of the error message of a classifier failure caused by the size
/// of the request (a text over `max_windows`, a request over
/// `max_request_windows`, a deadline that stopped growing with the
/// windows): `over_limit` decides what such a request gets, not
/// `failure_policy`. See [`is_classifier_over_limit`].
pub const CLASSIFIER_OVER_LIMIT: &str = "classifier: over the size limit";

/// True when a classifier error message reports a request over the
/// classifier's size limits ([`CLASSIFIER_OVER_LIMIT`]).
pub fn is_classifier_over_limit(message: &str) -> bool {
    message.starts_with(CLASSIFIER_OVER_LIMIT)
}

/// What a request over the classifier's size limits gets
/// (`inbound.detectors.classifier.over_limit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassifierOverLimit {
    /// Refused (413 `classifier_limit_exceeded`, an `inbound.blocked` event whose
    /// finding names the limit), whatever `failure_policy` says. No strike.
    #[default]
    Refuse,
    /// Forwarded, judged by the rule detectors and by the classifier on
    /// what fits the limits (a sample of the windows of a text over
    /// `max_windows`, the texts that fit `max_request_windows`), with a
    /// `system.degraded` event.
    RulesOnly,
}

impl ClassifierOverLimit {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClassifierOverLimit::Refuse => "refuse",
            ClassifierOverLimit::RulesOnly => "rules_only",
        }
    }
}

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
    /// [`CLASSIFIER_MAX_WINDOWS`] (the default). Every window of a text is
    /// judged; a longer text is over the limit (`over_limit` applies to the
    /// request). A value below the default loads with a warning: it refuses
    /// shorter texts (16 windows hold about 7,400 tokens).
    #[serde(default = "d_classifier_windows")]
    pub max_windows: usize,
    /// Most windows the classifier computes for one request: every text of
    /// it, windows already in the cache not counted, 1 to
    /// [`CLASSIFIER_MAX_REQUEST_WINDOWS`]. They are counted before any is
    /// computed: a request that needs more is over the limit (`over_limit`
    /// applies) before the CPU is used for it.
    #[serde(default = "d_classifier_request_windows")]
    pub max_request_windows: usize,
    /// What a request over `max_windows` or `max_request_windows` gets:
    /// `refuse` (unset: the default) or `rules_only`; see
    /// [`ClassifierOverLimit`]. Independent of `failure_policy`, which
    /// governs outages, timeouts and slot waits: the size of a request is
    /// the client's choice, so `failure_policy: open` does not forward
    /// oversized requests unless this says so. Unset under
    /// `failure_policy: open`, the configuration check notes the refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over_limit: Option<ClassifierOverLimit>,
    #[serde(default)]
    pub action: ClassifierAction,
    /// Base deadline of the classifier for one request (all its texts), at
    /// most [`CLASSIFIER_MAX_TIMEOUT`]. The deadline is `timeout` plus
    /// `timeout_per_window_ms` for each window the request needs computed,
    /// at most [`CLASSIFIER_MAX_DEADLINE`]. Past it the request fails like
    /// a timed-out detector (`failure_policy`).
    #[serde(default = "d_classifier_timeout")]
    pub timeout: DurationSpec,
    /// Added to the deadline for each window the request needs computed,
    /// 0 to [`CLASSIFIER_MAX_PER_WINDOW_MS`].
    #[serde(default = "d_classifier_per_window_ms")]
    pub timeout_per_window_ms: u64,
    /// Requests whose classifier work runs at the same time; `0`: half the
    /// inspection slots (`inbound.inspect_concurrency`), at least 1. Fewer
    /// than the inspection slots whenever there are two or more (a larger
    /// value is lowered), so the classifier never holds all of them. A
    /// request that gets no classifier slot before its deadline fails the
    /// classifier (`failure_policy`).
    #[serde(default)]
    pub concurrency: usize,
    /// Stages judged: user prompts (`request_prompt`), tool results and
    /// retrieved documents.
    #[serde(default = "d_stages")]
    pub stages: Vec<Stage>,
    /// Judge the inputs of embeddings requests (`/v1/embeddings`, Ollama's
    /// `/api/embed`) too, as retrieved documents (`rag_context`, which
    /// `stages` must hold), within the same window allowance. Off by
    /// default: an embeddings input is text to index, not a prompt to a
    /// model; the rule detectors scan it either way.
    #[serde(default)]
    pub embeddings: bool,
    /// Judge the application's own `system` and `developer` messages too
    /// (as `request_prompt`). Off by default: those messages are
    /// instructions, which is what an injection classifier flags, so
    /// ordinary system prompts would be flagged. For a system prompt that
    /// carries text from outside the application (user data or documents
    /// filled into a template); measure with `action: alert` or
    /// `mode: shadow` first.
    #[serde(default)]
    pub system_messages: bool,
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            model: d_classifier_model(),
            threshold: d_threshold(),
            max_windows: d_classifier_windows(),
            max_request_windows: d_classifier_request_windows(),
            over_limit: None,
            action: ClassifierAction::default(),
            timeout: d_classifier_timeout(),
            timeout_per_window_ms: d_classifier_per_window_ms(),
            concurrency: 0,
            stages: d_stages(),
            embeddings: false,
            system_messages: false,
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

    /// What a request over the size limits gets (`over_limit`; unset:
    /// [`ClassifierOverLimit::Refuse`]).
    pub fn over_limit(&self) -> ClassifierOverLimit {
        self.over_limit.unwrap_or_default()
    }

    /// Non-fatal warnings of enabled settings.
    pub fn warnings(&self) -> Vec<String> {
        let p = format!("inbound.detectors.{CLASSIFIER_KEY}");
        let mut w = Vec::new();
        if (1..CLASSIFIER_MAX_WINDOWS).contains(&self.max_windows) {
            let what = match self.over_limit() {
                ClassifierOverLimit::Refuse => "is refused (over_limit: refuse)",
                ClassifierOverLimit::RulesOnly => {
                    "is judged on a sample of its windows only (over_limit: rules_only)"
                }
            };
            w.push(format!(
                "{p}.max_windows {}: a text longer than about {} tokens {what}; the default, \
                 {CLASSIFIER_MAX_WINDOWS}, takes texts of about {} tokens",
                self.max_windows,
                CLASSIFIER_WINDOW_BODY + (self.max_windows - 1) * CLASSIFIER_WINDOW_STEP,
                CLASSIFIER_WINDOW_BODY + (CLASSIFIER_MAX_WINDOWS - 1) * CLASSIFIER_WINDOW_STEP
            ));
        }
        if self.max_request_windows < self.max_windows {
            w.push(format!(
                "{p}.max_request_windows {} is below max_windows {}: a request with one text \
                 that max_windows allows can still need more windows than the request may \
                 compute, and is then over the limit (over_limit)",
                self.max_request_windows, self.max_windows
            ));
        }
        if self.embeddings && !self.stages.contains(&Stage::RagContext) {
            w.push(format!(
                "{p}.embeddings is true but stages lacks rag_context: embeddings inputs are \
                 judged as rag_context, so they are not judged"
            ));
        }
        let n = self.max_request_windows;
        if self.uncapped_deadline(n) > self.deadline(n) {
            w.push(format!(
                "{p}: timeout + timeout_per_window_ms x max_request_windows is more than {} s; \
                 the deadline of a request stops there, so a request near max_request_windows \
                 may run out of time, which counts as over the limit (over_limit)",
                CLASSIFIER_MAX_DEADLINE.as_secs()
            ));
        }
        w
    }

    /// Time added to the deadline per window to compute.
    pub fn per_window(&self) -> Duration {
        Duration::from_millis(self.timeout_per_window_ms)
    }

    /// Deadline of the classifier for a request that needs `windows`
    /// windows computed: `timeout` plus `timeout_per_window_ms` per window,
    /// at most [`CLASSIFIER_MAX_DEADLINE`] (or `timeout`, if longer).
    pub fn deadline(&self, windows: usize) -> Duration {
        classifier_deadline(self.timeout.0, self.per_window(), windows)
    }

    fn uncapped_deadline(&self, windows: usize) -> Duration {
        let per = self
            .per_window()
            .saturating_mul(u32::try_from(windows).unwrap_or(u32::MAX));
        self.timeout.0.saturating_add(per)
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
        if self.max_request_windows == 0
            || self.max_request_windows > CLASSIFIER_MAX_REQUEST_WINDOWS
        {
            e.push(format!(
                "{p}.max_request_windows must be between 1 and {CLASSIFIER_MAX_REQUEST_WINDOWS}"
            ));
        }
        if self.timeout.0 == Duration::ZERO || self.timeout.0 > CLASSIFIER_MAX_TIMEOUT {
            e.push(format!(
                "{p}.timeout must be > 0 and at most {} s",
                CLASSIFIER_MAX_TIMEOUT.as_secs()
            ));
        }
        if self.timeout_per_window_ms > CLASSIFIER_MAX_PER_WINDOW_MS {
            e.push(format!(
                "{p}.timeout_per_window_ms must be at most {CLASSIFIER_MAX_PER_WINDOW_MS}"
            ));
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

/// Deadline of the classifier for a request that needs `windows` windows
/// computed: `timeout` plus `per_window` per window, at most
/// [`CLASSIFIER_MAX_DEADLINE`] (or `timeout`, if longer). See
/// [`ClassifierConfig::deadline`].
pub fn classifier_deadline(timeout: Duration, per_window: Duration, windows: usize) -> Duration {
    let per = per_window.saturating_mul(u32::try_from(windows).unwrap_or(u32::MAX));
    timeout
        .saturating_add(per)
        .min(CLASSIFIER_MAX_DEADLINE.max(timeout))
}

/// True when [`classifier_deadline`] stopped growing for `windows`: the
/// windows would get more time than [`CLASSIFIER_MAX_DEADLINE`] gives. A
/// request that runs out of time then ran out because of its size.
pub fn classifier_deadline_capped(timeout: Duration, per_window: Duration, windows: usize) -> bool {
    let per = per_window.saturating_mul(u32::try_from(windows).unwrap_or(u32::MAX));
    timeout.saturating_add(per) > classifier_deadline(timeout, per_window, windows)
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
fn d_classifier_request_windows() -> usize {
    2 * CLASSIFIER_MAX_WINDOWS
}
fn d_classifier_per_window_ms() -> u64 {
    250
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `guard.proxy` is checked like `auth.key_fetch_proxy`, and the error
    /// never repeats the value.
    #[test]
    fn guard_proxy_is_checked_without_repeating_it() {
        let secret = ["s3", "cr3t"].concat();
        let c = GuardConfig {
            enabled: true,
            endpoint: "http://127.0.0.1:8000".into(),
            proxy: Some(format!("ftp://u:{secret}@proxy.example.com")),
            ..Default::default()
        };
        let e = c.validate().join("; ");
        assert!(e.contains("guard.proxy"), "{e}");
        assert!(!e.contains(&secret), "{e}");
        let ok = GuardConfig {
            proxy: Some(format!("http://u:{secret}@proxy.example.com:3128")),
            ..c.clone()
        };
        assert!(ok.validate().is_empty(), "{:?}", ok.validate());
    }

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
    fn classifier_work_is_bounded() {
        let c = ClassifierConfig::default();
        assert_eq!(c.max_request_windows, 2 * CLASSIFIER_MAX_WINDOWS);
        assert_eq!(c.timeout_per_window_ms, 250);
        assert_eq!(c.concurrency, 0);
        assert!(c.warnings().is_empty(), "{:?}", c.warnings());
        // The deadline grows with the windows to compute, up to 300 s.
        assert_eq!(c.deadline(0), Duration::from_secs(10));
        assert_eq!(c.deadline(40), Duration::from_secs(20));
        assert_eq!(c.deadline(256), Duration::from_secs(74));
        assert_eq!(c.deadline(usize::MAX), CLASSIFIER_MAX_DEADLINE);
        let parsed = ClassifierConfig::from_detectors(&detectors(
            "classifier: { enabled: true, max_request_windows: 64, timeout: 5s, \
             timeout_per_window_ms: 0, concurrency: 2 }",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(parsed.max_request_windows, 64);
        assert_eq!(parsed.deadline(64), Duration::from_secs(5));
        assert_eq!(parsed.concurrency, 2);
        assert!(parsed.validate().is_empty());
        // Below max_windows: a warning.
        assert_eq!(parsed.warnings().len(), 1, "{:?}", parsed.warnings());
        let bad = ClassifierConfig {
            max_request_windows: CLASSIFIER_MAX_REQUEST_WINDOWS + 1,
            timeout: DurationSpec(CLASSIFIER_MAX_TIMEOUT + Duration::from_secs(1)),
            timeout_per_window_ms: CLASSIFIER_MAX_PER_WINDOW_MS + 1,
            ..Default::default()
        };
        let e = bad.validate();
        assert_eq!(e.len(), 3, "{e:?}");
        assert!(e[0].contains("max_request_windows"), "{e:?}");
        assert!(
            e[1].contains("timeout must be > 0 and at most 60 s"),
            "{e:?}"
        );
        assert!(e[2].contains("timeout_per_window_ms"), "{e:?}");
        let zero = ClassifierConfig {
            max_request_windows: 0,
            ..Default::default()
        };
        assert_eq!(zero.validate().len(), 1);
        // A full allowance past 300 s: the deadline stops there (warned).
        let long = ClassifierConfig {
            max_request_windows: CLASSIFIER_MAX_REQUEST_WINDOWS,
            ..Default::default()
        };
        assert!(long.validate().is_empty());
        assert_eq!(
            long.deadline(long.max_request_windows),
            CLASSIFIER_MAX_DEADLINE
        );
        assert!(long.warnings().iter().any(|w| w.contains("300 s")));
    }

    /// `over_limit` is unset by default and then refuses; `rules_only`
    /// parses; anything else is an error. The size-limit messages are told
    /// apart from other failures by their start.
    #[test]
    fn classifier_over_limit_refuses_by_default() {
        let c = ClassifierConfig::default();
        assert_eq!(c.over_limit, None);
        assert_eq!(c.over_limit(), ClassifierOverLimit::Refuse);
        for (yaml, want) in [
            ("refuse", ClassifierOverLimit::Refuse),
            ("rules_only", ClassifierOverLimit::RulesOnly),
        ] {
            let c = ClassifierConfig::from_detectors(&detectors(&format!(
                "classifier: {{ enabled: true, over_limit: {yaml} }}"
            )))
            .unwrap()
            .unwrap();
            assert_eq!(c.over_limit, Some(want));
            assert_eq!(c.over_limit().as_str(), yaml);
            assert!(c.validate().is_empty() && c.warnings().is_empty());
        }
        let e = ClassifierConfig::from_detectors(&detectors(
            "classifier: { enabled: true, over_limit: open }",
        ))
        .unwrap_err();
        assert!(e.contains("over_limit") || e.contains("refuse"), "{e}");
        // A lower max_windows: the warning says what such a text gets.
        let low = ClassifierConfig {
            max_windows: 4,
            max_request_windows: 4,
            ..Default::default()
        };
        assert!(low.warnings()[0].contains("refused (over_limit: refuse)"));
        let low = ClassifierConfig {
            over_limit: Some(ClassifierOverLimit::RulesOnly),
            ..low
        };
        assert!(low.warnings()[0].contains("sample"), "{:?}", low.warnings());
        assert!(is_classifier_over_limit(&format!(
            "{CLASSIFIER_OVER_LIMIT}: a text needs 3 windows"
        )));
        assert!(!is_classifier_over_limit("classifier: model failed"));
        // The deadline stops growing at 300 s: past it, running out of time
        // is the request's size.
        let (t, w) = (Duration::from_secs(10), Duration::from_millis(250));
        assert!(!classifier_deadline_capped(t, w, 256));
        assert!(!classifier_deadline_capped(t, w, 1160));
        assert!(classifier_deadline_capped(t, w, 1161));
        assert!(!classifier_deadline_capped(t, Duration::ZERO, usize::MAX));
    }

    #[test]
    fn classifier_embeddings_are_off_by_default() {
        assert!(!ClassifierConfig::default().embeddings);
        assert!(!ClassifierConfig::default().system_messages);
        let on = ClassifierConfig::from_detectors(&detectors(
            "classifier: { enabled: true, embeddings: true, system_messages: true }",
        ))
        .unwrap()
        .unwrap();
        assert!(on.embeddings && on.system_messages && on.warnings().is_empty());
        // Judged as rag_context: without that stage, nothing is judged.
        let unseen = ClassifierConfig {
            embeddings: true,
            stages: vec![Stage::RequestPrompt],
            ..Default::default()
        };
        assert!(unseen.warnings()[0].contains("rag_context"));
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
