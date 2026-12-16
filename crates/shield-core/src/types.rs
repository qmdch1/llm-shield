//! Core domain types (docs/03-rust-design.md).

use std::fmt;
use std::net::IpAddr;
use std::ops::Range;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// Maximum number of characters kept in [`Finding::evidence`].
pub const MAX_EVIDENCE_CHARS: usize = 200;

/// Where in the request/response lifecycle a piece of text was inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Client-supplied prompt text (user/system/assistant messages, `prompt`, `input`).
    RequestPrompt,
    /// `role: tool` / `role: function` message content (indirect injection surface).
    ToolResult,
    /// Retrieved documents injected by the application (RAG).
    RagContext,
    /// A streamed response chunk.
    ResponseChunk,
    /// A complete (non-streamed) response body.
    ResponseFinal,
    /// Outbound traffic from the LLM host (egress guard).
    Egress,
    /// Protocol / transport level (paths, headers, auth, rate limit).
    Transport,
}

impl Stage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Stage::RequestPrompt => "request_prompt",
            Stage::ToolResult => "tool_result",
            Stage::RagContext => "rag_context",
            Stage::ResponseChunk => "response_chunk",
            Stage::ResponseFinal => "response_final",
            Stage::Egress => "egress",
            Stage::Transport => "transport",
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic (rule is true/false) vs probabilistic (scored) detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Deterministic,
    Probabilistic,
}

/// Event severity, ordered from least to most severe.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            other => return Err(format!("unknown severity: {other}")),
        })
    }
}

/// Attack / finding classification. Serialized as a stable string such as
/// `"prompt_injection"`, `"pii.rrn"` or `"other.my_custom"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Category {
    PromptInjection,
    IndirectInjection,
    Jailbreak,
    SystemPromptExtraction,
    SpecialTokenInjection,
    UnicodeTagSmuggling,
    Obfuscation,
    /// Personal data; the payload is the PII kind (`rrn`, `phone`, `card`, ...).
    Pii(String),
    Secret,
    Canary,
    MarkdownExfil,
    EgressViolation,
    HttpSmuggling,
    AdminEndpointProbe,
    PathNotAllowed,
    KnownExploit,
    AuthFailure,
    AuthBruteforce,
    RateLimit,
    ProtocolViolation,
    ParamPolicy,
    ResourceAbuse,
    DetectorFailure,
    /// Extension point for categories not known to the core.
    Other(String),
}

impl Category {
    pub fn as_string(&self) -> String {
        match self {
            Category::Pii(kind) => format!("pii.{kind}"),
            Category::Other(name) => format!("other.{name}"),
            simple => simple.simple_name().unwrap_or("other").to_string(),
        }
    }

    fn simple_name(&self) -> Option<&'static str> {
        Some(match self {
            Category::PromptInjection => "prompt_injection",
            Category::IndirectInjection => "indirect_injection",
            Category::Jailbreak => "jailbreak",
            Category::SystemPromptExtraction => "system_prompt_extraction",
            Category::SpecialTokenInjection => "special_token_injection",
            Category::UnicodeTagSmuggling => "unicode_tag_smuggling",
            Category::Obfuscation => "obfuscation",
            Category::Secret => "secret",
            Category::Canary => "canary",
            Category::MarkdownExfil => "markdown_exfil",
            Category::EgressViolation => "egress_violation",
            Category::HttpSmuggling => "http_smuggling",
            Category::AdminEndpointProbe => "admin_endpoint_probe",
            Category::PathNotAllowed => "path_not_allowed",
            Category::KnownExploit => "known_exploit",
            Category::AuthFailure => "auth_failure",
            Category::AuthBruteforce => "auth_bruteforce",
            Category::RateLimit => "rate_limit",
            Category::ProtocolViolation => "protocol_violation",
            Category::ParamPolicy => "param_policy",
            Category::ResourceAbuse => "resource_abuse",
            Category::DetectorFailure => "detector_failure",
            Category::Pii(_) | Category::Other(_) => return None,
        })
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_string())
    }
}

impl FromStr for Category {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(kind) = s.strip_prefix("pii.") {
            return Ok(Category::Pii(kind.to_string()));
        }
        if let Some(name) = s.strip_prefix("other.") {
            return Ok(Category::Other(name.to_string()));
        }
        Ok(match s {
            "prompt_injection" => Category::PromptInjection,
            "indirect_injection" => Category::IndirectInjection,
            "jailbreak" => Category::Jailbreak,
            "system_prompt_extraction" => Category::SystemPromptExtraction,
            "special_token_injection" => Category::SpecialTokenInjection,
            "unicode_tag_smuggling" => Category::UnicodeTagSmuggling,
            "obfuscation" => Category::Obfuscation,
            "secret" => Category::Secret,
            "canary" => Category::Canary,
            "markdown_exfil" => Category::MarkdownExfil,
            "egress_violation" => Category::EgressViolation,
            "http_smuggling" => Category::HttpSmuggling,
            "admin_endpoint_probe" => Category::AdminEndpointProbe,
            "path_not_allowed" => Category::PathNotAllowed,
            "known_exploit" => Category::KnownExploit,
            "auth_failure" => Category::AuthFailure,
            "auth_bruteforce" => Category::AuthBruteforce,
            "rate_limit" => Category::RateLimit,
            "protocol_violation" => Category::ProtocolViolation,
            "param_policy" => Category::ParamPolicy,
            "resource_abuse" => Category::ResourceAbuse,
            "detector_failure" => Category::DetectorFailure,
            other => Category::Other(other.to_string()),
        })
    }
}

impl Serialize for Category {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.as_string())
    }
}

impl<'de> Deserialize<'de> for Category {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(s.parse()
            .unwrap_or_else(|never: std::convert::Infallible| match never {}))
    }
}

/// A single detection result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Detector id, e.g. `"rules.injection"`.
    pub detector: String,
    /// Rule id, e.g. `"special_token_injection"`.
    pub rule_id: String,
    pub category: Category,
    pub method: Method,
    /// 0.0..=1.0; deterministic findings use 1.0.
    pub score: f32,
    /// Stage the finding was produced in. Filled in by the pipeline.
    pub stage: Stage,
    /// Byte range in the inspected text (for redaction).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<Range<usize>>,
    /// Already-masked short excerpt (max [`MAX_EVIDENCE_CHARS`] chars).
    #[serde(default)]
    pub evidence: String,
}

impl Finding {
    /// A finding; `score` is clamped to `0.0..=1.0`, and a score that is
    /// not a number becomes 1.0 (a detector failure fails closed).
    pub fn new(
        detector: impl Into<String>,
        rule_id: impl Into<String>,
        category: Category,
        method: Method,
        score: f32,
    ) -> Self {
        Self {
            detector: detector.into(),
            rule_id: rule_id.into(),
            category,
            method,
            score: if score.is_nan() {
                1.0
            } else {
                score.clamp(0.0, 1.0)
            },
            stage: Stage::RequestPrompt,
            span: None,
            evidence: String::new(),
        }
    }

    /// Deterministic finding with score 1.0.
    pub fn deterministic(
        detector: impl Into<String>,
        rule_id: impl Into<String>,
        category: Category,
    ) -> Self {
        Self::new(detector, rule_id, category, Method::Deterministic, 1.0)
    }

    pub fn with_stage(mut self, stage: Stage) -> Self {
        self.stage = stage;
        self
    }

    pub fn with_span(mut self, span: Range<usize>) -> Self {
        self.span = Some(span);
        self
    }

    /// Sets the evidence. The caller is responsible for masking; the value is
    /// truncated to [`MAX_EVIDENCE_CHARS`].
    pub fn with_evidence(mut self, evidence: impl AsRef<str>) -> Self {
        self.evidence = truncate_evidence(evidence.as_ref());
        self
    }
}

/// Truncates to [`MAX_EVIDENCE_CHARS`] characters (char boundary safe).
pub fn truncate_evidence(s: &str) -> String {
    match s.char_indices().nth(MAX_EVIDENCE_CHARS) {
        Some((idx, _)) => format!("{}...", &s[..idx]),
        None => s.to_string(),
    }
}

/// Who an action applies to. Serialized as `ip:10.0.0.1`, `user:kim`, `key:team-a`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Principal {
    Ip(IpAddr),
    User(String),
    Key(String),
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Principal::Ip(ip) => write!(f, "ip:{ip}"),
            Principal::User(u) => write!(f, "user:{u}"),
            Principal::Key(k) => write!(f, "key:{k}"),
        }
    }
}

impl FromStr for Principal {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (kind, value) = s
            .split_once(':')
            .ok_or_else(|| format!("invalid principal: {s}"))?;
        match kind {
            "ip" => value
                .parse()
                .map(Principal::Ip)
                .map_err(|e| format!("invalid ip principal: {e}")),
            "user" if !value.is_empty() => Ok(Principal::User(value.to_string())),
            "key" if !value.is_empty() => Ok(Principal::Key(value.to_string())),
            _ => Err(format!("invalid principal: {s}")),
        }
    }
}

impl Serialize for Principal {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Principal {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Decision taken for a request / response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "detail", rename_all = "snake_case")]
pub enum Action {
    Allow,
    AllowWithAlert,
    Redact(Vec<Range<usize>>),
    /// `reason` is internal only; it is never sent to the client.
    Block {
        reason: String,
    },
    Quarantine {
        target: Principal,
        level: u8,
        #[serde(with = "crate::datetime::serde_rfc3339")]
        until: crate::datetime::UtcDateTime,
    },
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::AllowWithAlert => "alert",
            Action::Redact(_) => "redact",
            Action::Block { .. } => "block",
            Action::Quarantine { .. } => "quarantine",
        }
    }

    /// True for actions that stop the request.
    pub fn is_blocking(&self) -> bool {
        matches!(self, Action::Block { .. } | Action::Quarantine { .. })
    }
}

/// Origin of a request (docs/04 section 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    /// TCP peer address. Cannot be spoofed.
    pub peer_ip: IpAddr,
    /// Raw `X-Forwarded-For` entries (left to right), trusted or not.
    #[serde(default)]
    pub forwarded_chain: Vec<String>,
    /// Final client IP (XFF honoured only from trusted proxies).
    pub client_ip: IpAddr,
    /// Signed end-user id (`X-Shield-User`), if verified.
    #[serde(default)]
    pub user_id: Option<String>,
    /// Authenticated API key id.
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

impl Source {
    /// Start of the first `forwarded_chain` entry of a source whose client
    /// a trusted proxy did not name: `client_ip` is then that proxy's
    /// address, not the client's. The entry holds a comma, which no
    /// `X-Forwarded-For` entry can (entries are split at commas), so a
    /// client cannot write it.
    pub const CLIENT_UNKNOWN_MARK: &'static str = "client address unknown, ";

    /// The client's own address is not known: a trusted proxy did not name
    /// it ([`Source::CLIENT_UNKNOWN_MARK`]), and `client_ip` is the proxy's.
    pub fn client_unknown(&self) -> bool {
        self.forwarded_chain
            .first()
            .is_some_and(|e| e.starts_with(Self::CLIENT_UNKNOWN_MARK))
    }

    pub fn from_peer(peer_ip: IpAddr) -> Self {
        Self {
            peer_ip,
            forwarded_chain: Vec::new(),
            client_ip: peer_ip,
            user_id: None,
            key_id: None,
            user_agent: None,
        }
    }

    /// All principals this source can be identified by, most specific first.
    pub fn principals(&self) -> Vec<Principal> {
        let mut out = Vec::with_capacity(3);
        if let Some(u) = &self.user_id {
            out.push(Principal::User(u.clone()));
        }
        if let Some(k) = &self.key_id {
            out.push(Principal::Key(k.clone()));
        }
        out.push(Principal::Ip(self.client_ip));
        out
    }
}

/// Context handed to detectors, the policy engine and response inspectors.
#[derive(Debug, Clone)]
pub struct InspectCtx {
    pub request_id: Uuid,
    pub source: Source,
    pub stage: Stage,
    /// Request path, e.g. `/v1/chat/completions`.
    pub path: String,
    pub model: Option<String>,
    /// Role of the message being inspected (`user`, `system`, `tool`, ...).
    pub role: Option<String>,
    /// Index of the message / input element being inspected.
    pub message_index: Option<usize>,
    /// True when running in shadow mode (detect and record only).
    pub shadow: bool,
    /// Normalized prompt text of the request, available to response
    /// inspectors for request/response correlation.
    pub prompt_text: Option<Arc<str>>,
    /// System prompt text of the request (from `system` role messages),
    /// available to response inspectors for leakage detection.
    pub system_prompt: Option<Arc<str>>,
    /// Tools declared by the request (`tools` / `functions`), its
    /// `tool_choice` and the tool history of its conversation, for the
    /// response-side tool-call guard. `None` when the request declares no
    /// tools and its conversation holds no tool history; a request without
    /// tools but with history has `Some` with empty `declared` and
    /// `choice: Auto`.
    pub tools: Option<Arc<RequestTools>>,
}

/// One tool declared by a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredTool {
    pub name: String,
    pub description: Option<String>,
    /// The tool's `parameters` JSON schema, serialized (compact JSON).
    pub parameters_json: Option<String>,
}

/// `tool_choice` of a request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ToolChoiceSpec {
    /// Absent or `"auto"`.
    #[default]
    Auto,
    /// `"none"`: the response must not call tools.
    None,
    /// `"required"`: the response must call some tool.
    Required,
    /// A specific function name.
    Named(String),
}

/// Tool information of a request, shared with response inspection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestTools {
    pub declared: Vec<DeclaredTool>,
    pub choice: ToolChoiceSpec,
    /// Name of a decoy tool the proxy injected into the forwarded request
    /// (D56); a call to it is a confirmed injection.
    pub decoy: Option<String>,
    /// Names of tools that assistant turns already in the conversation
    /// called (`tool_calls` / legacy `function_call`), first-seen order,
    /// deduplicated (D116). After them, the tool guard adds one entry
    /// `<tool> (credentials file)` for each tool whose call named a
    /// credentials file: a fact about the call, kept as an entry so that
    /// the stored context of a Responses conversation holds it in the same
    /// list. No tool name a model server accepts ends that way.
    pub called_tools: Vec<String>,
    /// Names of the tools whose results (`role: tool` matched by
    /// `tool_call_id`, legacy `role: function` by `name`) are in the
    /// conversation, deduplicated. [`UNKNOWN_TOOL_RESULT`] stands for a
    /// result whose call id matches no earlier call (D116).
    pub tool_results: Vec<String>,
    /// RAG / document fields present in the request (e.g. `documents`,
    /// `messages[].documents`, `content[].type=file`) (D116).
    pub untrusted_fields: Vec<String>,
    /// Files earlier assistant tool calls in the conversation wrote:
    /// (normalized path, most recent content), for content that can write,
    /// link or run something. The response guard scans the content when a
    /// later call runs the file (D91 two-stage writes). Bounded: 64 files,
    /// 256 KiB per file (larger content is kept as its condensed effects),
    /// 4 MiB in all.
    pub prior_writes: Vec<(String, String)>,
    /// Links earlier assistant tool calls in the conversation created:
    /// (normalized link path, normalized target path), at most 64. A later
    /// write under a link path lands on the target (D91).
    pub prior_links: Vec<(String, String)>,
}

/// Placeholder in [`RequestTools::tool_results`] for a tool result whose
/// call id matches no assistant call in the conversation.
pub const UNKNOWN_TOOL_RESULT: &str = "<unknown>";

/// Taint state of an agent session derived from the request conversation
/// and the operator's tool classes (D116).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionTaint {
    /// Untrusted content (an untrusted tool's result, an unknown tool
    /// result or RAG/document fields) entered the session.
    pub tainted: bool,
    /// A private-data tool was already called in the session.
    pub private_data_accessed: bool,
    /// What tainted the session: tool names, [`UNKNOWN_TOOL_RESULT`] or
    /// `field:<name>`; never content.
    pub taint_sources: Vec<String>,
    /// Private-data tools already called (names only).
    pub private_sources: Vec<String>,
}

impl RequestTools {
    pub fn is_declared(&self, name: &str) -> bool {
        self.declared.iter().any(|t| t.name == name)
    }

    /// Session taint given a classifier `(name) -> (private_data,
    /// untrusted_input)`. Results of unknown tool calls always taint.
    pub fn session_taint(&self, classify: impl Fn(&str) -> (bool, bool)) -> SessionTaint {
        let mut t = SessionTaint::default();
        for name in &self.tool_results {
            if name == UNKNOWN_TOOL_RESULT || classify(name).1 {
                t.taint_sources.push(name.clone());
            }
        }
        for f in &self.untrusted_fields {
            t.taint_sources.push(format!("field:{f}"));
        }
        for name in &self.called_tools {
            if classify(name).0 {
                t.private_sources.push(name.clone());
            }
        }
        t.tainted = !t.taint_sources.is_empty();
        t.private_data_accessed = !t.private_sources.is_empty();
        t
    }
}

impl InspectCtx {
    pub fn new(request_id: Uuid, source: Source, stage: Stage, path: impl Into<String>) -> Self {
        Self {
            request_id,
            source,
            stage,
            path: path.into(),
            model: None,
            role: None,
            message_index: None,
            shadow: false,
            prompt_text: None,
            system_prompt: None,
            tools: None,
        }
    }

    pub fn with_stage(&self, stage: Stage) -> Self {
        let mut c = self.clone();
        c.stage = stage;
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn category_roundtrip() {
        for c in [
            Category::PromptInjection,
            Category::Pii("rrn".into()),
            Category::Other("x".into()),
            Category::AdminEndpointProbe,
        ] {
            let s = serde_json::to_string(&c).unwrap();
            let back: Category = serde_json::from_str(&s).unwrap();
            assert_eq!(c, back);
        }
        assert_eq!(Category::Pii("card".into()).to_string(), "pii.card");
    }

    #[test]
    fn principal_roundtrip() {
        let p: Principal = "ip:10.0.0.1".parse().unwrap();
        assert_eq!(p.to_string(), "ip:10.0.0.1");
        assert!("user:".parse::<Principal>().is_err());
        let j = serde_json::to_string(&Principal::Key("k".into())).unwrap();
        assert_eq!(j, "\"key:k\"");
    }

    #[test]
    fn evidence_truncated() {
        let long = "가".repeat(500);
        let e = truncate_evidence(&long);
        assert_eq!(e.chars().count(), MAX_EVIDENCE_CHARS + 3);
    }

    #[test]
    fn action_serializes() {
        let a = Action::Block { reason: "x".into() };
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["type"], "block");
        let r = Action::Redact(vec![1..3, 5..8]);
        let back: Action = serde_json::from_value(serde_json::to_value(&r).unwrap()).unwrap();
        assert_eq!(back, r);
    }
}
