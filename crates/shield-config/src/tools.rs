//! `tool_guard` section: policy for tool definitions in requests and tool
//! calls in responses (D51 allowlist/argument validation, D52 argument SSRF,
//! D53 argument injection patterns, D55 call limits, D56 decoy tools,
//! D89 definition pinning, D90 name hygiene).
//!
//! Field names below are a contract shared by the request path and the
//! response path: add fields freely, do not rename or remove them.

use serde::{Deserialize, Serialize};

/// What to do when a check fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardAction {
    Off,
    Alert,
    #[default]
    Block,
}

/// A tool whose definition is pinned by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedTool {
    pub name: String,
    /// Hex SHA-256 of the canonical definition (see the request path docs).
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolGuardConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Response calls a tool that the request did not declare (D51).
    #[serde(default = "d_block")]
    pub undeclared_tool_calls: GuardAction,
    /// Response tool-call arguments must be a JSON object that satisfies the
    /// declared parameter schema's `required` keys and basic types (D51).
    #[serde(default = "d_block")]
    pub invalid_arguments: GuardAction,
    /// URLs in tool-call arguments that point to loopback, private,
    /// link-local or metadata addresses (literal IPs and well-known names) (D52).
    #[serde(default = "d_block")]
    pub private_url_arguments: GuardAction,
    /// Command / SQL / path traversal patterns in tool-call arguments (D53).
    #[serde(default = "d_alert")]
    pub injection_arguments: GuardAction,
    /// Max tool calls in one response (D55).
    #[serde(default = "d_max_calls")]
    pub max_tool_calls_per_response: u32,
    /// What to do when a response exceeds `max_tool_calls_per_response` (D55).
    #[serde(default = "d_block")]
    pub max_tool_calls_action: GuardAction,
    /// Treat any response tool call as undeclared when the request declared
    /// no tools at all (and no `tool_choice`). Off by default because some
    /// model servers inject server-side tools; requests that declare tools
    /// are always checked against their declaration (D51).
    #[serde(default)]
    pub require_declared_tools: bool,
    /// Max assistant tool-call rounds already present in the request
    /// conversation (agent loop depth) (D55).
    #[serde(default = "d_max_rounds")]
    pub max_tool_rounds: u32,
    /// Max tools declared in one request.
    #[serde(default = "d_max_tools")]
    pub max_tools_declared: u32,
    /// Duplicate tool names in one request (D90).
    #[serde(default = "d_block")]
    pub duplicate_tool_names: GuardAction,
    /// Tool names outside `[A-Za-z0-9_.-]` / mixed scripts / confusables (D90).
    #[serde(default = "d_block")]
    pub confusable_tool_names: GuardAction,
    /// First-seen pinning of tool definitions per principal: a later change
    /// of description/parameters for the same name fires (D89).
    #[serde(default = "d_alert")]
    pub definition_change: GuardAction,
    /// Operator-pinned definitions; a mismatch is always blocked (D89).
    #[serde(default)]
    pub pinned: Vec<PinnedTool>,
    /// Inject a decoy tool into requests that declare tools; a call to it
    /// is a confirmed injection (D56). Off by default (changes requests).
    #[serde(default)]
    pub decoy_tool: bool,
}

impl Default for ToolGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            undeclared_tool_calls: GuardAction::Block,
            invalid_arguments: GuardAction::Block,
            private_url_arguments: GuardAction::Block,
            injection_arguments: GuardAction::Alert,
            max_tool_calls_per_response: d_max_calls(),
            max_tool_calls_action: GuardAction::Block,
            require_declared_tools: false,
            max_tool_rounds: d_max_rounds(),
            max_tools_declared: d_max_tools(),
            duplicate_tool_names: GuardAction::Block,
            confusable_tool_names: GuardAction::Block,
            definition_change: GuardAction::Alert,
            pinned: Vec::new(),
            decoy_tool: false,
        }
    }
}

fn d_true() -> bool {
    true
}
fn d_block() -> GuardAction {
    GuardAction::Block
}
fn d_alert() -> GuardAction {
    GuardAction::Alert
}
fn d_max_calls() -> u32 {
    16
}
fn d_max_rounds() -> u32 {
    32
}
fn d_max_tools() -> u32 {
    128
}

impl ToolGuardConfig {
    /// Fatal configuration errors for this section.
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        for p in &self.pinned {
            if p.sha256.len() != 64 || !p.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                e.push(format!(
                    "tool_guard.pinned[{}].sha256 must be 64 hex chars",
                    p.name
                ));
            }
        }
        e
    }

    /// Non-fatal warnings for this section.
    pub fn warnings(&self) -> Vec<String> {
        Vec::new()
    }
}
