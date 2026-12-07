//! `tool_guard` section: policy for tool definitions in requests and tool
//! calls in responses (D51 allowlist/argument validation, D52 argument SSRF,
//! D53 argument injection patterns, D55 call limits, D56 decoy tools,
//! D89 definition pinning, D90 name hygiene, D116 session taint, D117
//! lethal trifecta).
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

/// `tool_guard.config_write_guard` (D91): tool calls that write to agent
/// configuration, instruction or auto-executed hook files (`AGENTS.md`,
/// `.vscode/settings.json`, `.cursor/mcp.json`, `.git/hooks/*`, CI
/// workflows, shell rc files, ...). Reads are never blocked.
///
/// Patterns are path globs matched case-insensitively against the
/// normalized path, on whole `/`-separated segments at the END of the
/// path: `*`/`?` inside a segment, `**` any number of segments, a trailing
/// `/` means everything under that directory. `AGENTS.md` matches
/// `AGENTS.md` and `a/b/agents.md` but not `docs/agents.md.bak`;
/// `.github/workflows/` matches every file under any `.github/workflows`.
///
/// Also flagged: glob, variable-built and 8.3 short-name targets that could
/// name a protected path, links to protected paths, writes under links
/// created earlier in the conversation, and protected writes inside
/// scripts written for later execution or run from an earlier write
/// (`toolguard.config_write.staged`). `allow_patterns` apply to all of
/// them (for a glob target: when an allow pattern covers its text).
///
/// Two tiers: files that grant an agent permissions, start programs on
/// their own or persist outside the repository (`.vscode/settings.json`,
/// `.vscode/tasks.json`, `.cursor/mcp.json`, `.claude/**`, `.mcp.json`,
/// `.git/hooks/*`, `.git/config`, shell rc files, cron, `authorized_keys`,
/// launch agents, operator `extra_patterns`) follow `action`; project
/// files coding agents routinely write and that reach a reviewed diff
/// before they run (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*`, CI
/// workflows, `.husky/*`, `.pre-commit-config.yaml`, `.npmrc`,
/// `.vscode/launch.json`, `package.json` install scripts) follow
/// `routine_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigWriteGuardConfig {
    /// High-risk targets: `block` (default), `alert` or `off` (`off`
    /// turns the whole guard off).
    #[serde(default = "d_block")]
    pub action: GuardAction,
    /// Routine targets: `alert` (default), `block` (the 0.1.0
    /// behaviour) or `off`.
    #[serde(default = "d_alert")]
    pub routine_action: GuardAction,
    /// Extra protected paths on top of the built-in list.
    #[serde(default)]
    pub extra_patterns: Vec<String>,
    /// Paths the agent may write although a built-in or extra pattern
    /// matches (e.g. `AGENTS.md` in a repo that lets the agent edit it).
    #[serde(default)]
    pub allow_patterns: Vec<String>,
}

impl Default for ConfigWriteGuardConfig {
    fn default() -> Self {
        Self {
            action: GuardAction::Block,
            routine_action: GuardAction::Alert,
            extra_patterns: Vec::new(),
            allow_patterns: Vec::new(),
        }
    }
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
    /// declared parameter schema's `required` keys and basic types (D51);
    /// numeric / boolean strings (`"10"`, `"true"`) pass for numeric /
    /// boolean parameters. Default `alert`: the tool runtime rejects bad
    /// arguments itself, and blocking only aborts the agent's turn.
    #[serde(default = "d_alert")]
    pub invalid_arguments: GuardAction,
    /// URLs in tool-call arguments that point to loopback, private,
    /// link-local or metadata addresses (literal IPs and well-known names) (D52).
    /// File content written by the call (`content`, `new_str`, `patch`,
    /// ...) is not scanned. Default `alert`: agents routinely `curl
    /// localhost` their own dev server.
    #[serde(default = "d_alert")]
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
    /// What to do when a request exceeds `max_tool_rounds`. Default
    /// `alert`: long agent sessions are normal work, and the conversation
    /// cannot get shorter, so a block would end the session for good.
    #[serde(default = "d_alert")]
    pub max_tool_rounds_action: GuardAction,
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
    /// Tools that read internal/confidential data (database queries, file
    /// or mailbox reads, CRM lookups): names or globs (`*`, `?`), matched
    /// ASCII-case-insensitively (D117).
    #[serde(default)]
    pub private_data_tools: Vec<String>,
    /// Tools that can send data out of the organization (HTTP fetch, email
    /// send, webhooks, browser navigation, uploads): names or globs (D117).
    #[serde(default)]
    pub external_comm_tools: Vec<String>,
    /// Tools whose results carry content from outside (web fetch/search,
    /// inbound email, RAG retrieval): names or globs. Their results taint
    /// the session (D116).
    #[serde(default)]
    pub untrusted_input_tools: Vec<String>,
    /// Classify tools that no operator list names by a small built-in list
    /// of common names (`web_search`, `fetch`, `send_email`, `db_query`,
    /// ...). A tool named in any operator list gets exactly the classes of
    /// the lists naming it (D116/D117).
    #[serde(default = "d_true")]
    pub capability_heuristics: bool,
    /// A response calls an external-communication tool in a session that
    /// both holds untrusted content and accessed private data (D117).
    /// Applies when the call's arguments can carry data out (free text,
    /// bodies, headers, URLs with data in query / path / subdomain); a
    /// call whose arguments are only URLs without data and short options
    /// (reading docs with `fetch`) is reported as an alert.
    #[serde(default = "d_block")]
    pub lethal_trifecta: GuardAction,
    /// A response calls an external-communication tool in a session that
    /// holds untrusted content but has not accessed private data (D116).
    #[serde(default = "d_alert")]
    pub tainted_external_calls: GuardAction,
    /// Writes to agent config / instruction / hook files (D91).
    #[serde(default)]
    pub config_write_guard: ConfigWriteGuardConfig,
}

/// Capability classes of one tool (D116/D117).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ToolCapabilities {
    pub private_data: bool,
    pub external_comm: bool,
    pub untrusted_input: bool,
}

impl ToolCapabilities {
    pub fn any(&self) -> bool {
        self.private_data || self.external_comm || self.untrusted_input
    }
}

/// Built-in name patterns for `capability_heuristics`.
pub const HEURISTIC_PRIVATE_DATA_TOOLS: &[&str] = &[
    "db_*",
    "*_db",
    "query_*",
    "*_query",
    "sql*",
    "*_sql",
    "read_file*",
    "file_read*",
    "get_file*",
    "list_files",
    "read_document*",
    "read_email*",
    "read_mail*",
    "get_email*",
    "search_email*",
    "list_emails",
    "*_inbox",
    "get_customer*",
    "lookup_customer*",
    "crm_*",
];
pub const HEURISTIC_EXTERNAL_COMM_TOOLS: &[&str] = &[
    "send_*",
    "*_send",
    "post_*",
    "upload*",
    "http_*",
    "fetch",
    "fetch_*",
    "web_fetch",
    "fetch_url",
    "open_url",
    "browse*",
    "browser_*",
    "navigate*",
    "*webhook*",
    "curl",
    "wget",
];
pub const HEURISTIC_UNTRUSTED_INPUT_TOOLS: &[&str] = &[
    "web_search",
    "search_web",
    "internet_search",
    "google_search",
    "bing_search",
    "fetch",
    "fetch_*",
    "web_fetch",
    "http_get",
    "browse*",
    "browser_*",
    "scrape*",
    "crawl*",
    "read_email*",
    "read_mail*",
    "get_email*",
    "search_email*",
    "list_emails",
    "*_inbox",
    "retrieve*",
    "rag_*",
];

/// ASCII-case-insensitive glob match: `*` any run, `?` one character.
pub fn tool_glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let n: Vec<char> = name.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut pi, mut ni) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

fn any_match<S: AsRef<str>>(patterns: &[S], name: &str) -> bool {
    patterns.iter().any(|p| tool_glob_match(p.as_ref(), name))
}

impl Default for ToolGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            undeclared_tool_calls: GuardAction::Block,
            invalid_arguments: GuardAction::Alert,
            private_url_arguments: GuardAction::Alert,
            injection_arguments: GuardAction::Alert,
            max_tool_calls_per_response: d_max_calls(),
            max_tool_calls_action: GuardAction::Block,
            require_declared_tools: false,
            max_tool_rounds: d_max_rounds(),
            max_tool_rounds_action: GuardAction::Alert,
            max_tools_declared: d_max_tools(),
            duplicate_tool_names: GuardAction::Block,
            confusable_tool_names: GuardAction::Block,
            definition_change: GuardAction::Alert,
            pinned: Vec::new(),
            decoy_tool: false,
            private_data_tools: Vec::new(),
            external_comm_tools: Vec::new(),
            untrusted_input_tools: Vec::new(),
            capability_heuristics: true,
            lethal_trifecta: GuardAction::Block,
            tainted_external_calls: GuardAction::Alert,
            config_write_guard: ConfigWriteGuardConfig::default(),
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
/// Agents read many files in parallel; a runaway loop emits far more.
fn d_max_calls() -> u32 {
    64
}
fn d_max_rounds() -> u32 {
    500
}
fn d_max_tools() -> u32 {
    128
}

impl ToolGuardConfig {
    /// Capability classes of `name`: from the operator lists when any of
    /// them names the tool, else from the built-in heuristics (if on).
    pub fn tool_capabilities(&self, name: &str) -> ToolCapabilities {
        let op = ToolCapabilities {
            private_data: any_match(&self.private_data_tools, name),
            external_comm: any_match(&self.external_comm_tools, name),
            untrusted_input: any_match(&self.untrusted_input_tools, name),
        };
        if op.any() || !self.capability_heuristics {
            return op;
        }
        ToolCapabilities {
            private_data: any_match(HEURISTIC_PRIVATE_DATA_TOOLS, name),
            external_comm: any_match(HEURISTIC_EXTERNAL_COMM_TOOLS, name),
            untrusted_input: any_match(HEURISTIC_UNTRUSTED_INPUT_TOOLS, name),
        }
    }

    /// Fatal configuration errors for this section.
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        for (key, list) in [
            ("private_data_tools", &self.private_data_tools),
            ("external_comm_tools", &self.external_comm_tools),
            ("untrusted_input_tools", &self.untrusted_input_tools),
        ] {
            for p in list {
                let ok = !p.is_empty()
                    && p.chars().any(|c| c != '*')
                    && p.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_-.:*?".contains(c));
                if !ok {
                    e.push(format!(
                        "tool_guard.{key}: {p:?} must be a non-empty tool name or glob \
                         ([A-Za-z0-9_.:-] plus * and ?, not only *)"
                    ));
                }
            }
        }
        for (key, list) in [
            ("extra_patterns", &self.config_write_guard.extra_patterns),
            ("allow_patterns", &self.config_write_guard.allow_patterns),
        ] {
            for p in list {
                if let Some(why) = bad_path_pattern(p) {
                    e.push(format!("tool_guard.config_write_guard.{key}: {p:?} {why}"));
                }
            }
        }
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
        let mut w = Vec::new();
        let flow_on = self.lethal_trifecta != GuardAction::Off
            || self.tainted_external_calls != GuardAction::Off;
        if self.enabled
            && flow_on
            && !self.capability_heuristics
            && self.external_comm_tools.is_empty()
        {
            w.push(
                "tool_guard: lethal_trifecta/tainted_external_calls are on but no tool is \
                 classed external (external_comm_tools is empty and capability_heuristics \
                 is off); they never fire"
                    .to_string(),
            );
        }
        let c = &self.config_write_guard;
        if self.enabled
            && c.action == GuardAction::Off
            && (!c.extra_patterns.is_empty()
                || !c.allow_patterns.is_empty()
                || c.routine_action != GuardAction::Alert)
        {
            w.push(
                "tool_guard.config_write_guard: action is off, its patterns are unused".to_string(),
            );
        }
        w
    }
}

/// Why `p` is not a usable path pattern (`None` = fine). Wildcard-only
/// patterns are rejected: as `allow_patterns` they would disable the guard,
/// as `extra_patterns` they would block every write.
fn bad_path_pattern(p: &str) -> Option<&'static str> {
    if p.trim().is_empty() {
        return Some("must not be empty");
    }
    if p.len() > 256 {
        return Some("is longer than 256 bytes");
    }
    if p.chars().any(char::is_control) {
        return Some("must not contain control characters");
    }
    if !p
        .chars()
        .any(|c| !matches!(c, '*' | '?' | '/' | '\\' | '.'))
    {
        return Some("must contain a literal name, not only wildcards");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob() {
        assert!(tool_glob_match("send_*", "send_email"));
        assert!(tool_glob_match("SEND_*", "Send_Email"));
        assert!(tool_glob_match("*webhook*", "post_webhook_v2"));
        assert!(tool_glob_match("db_?uery", "db_query"));
        assert!(tool_glob_match("fetch", "fetch"));
        assert!(!tool_glob_match("fetch", "fetcher"));
        assert!(!tool_glob_match("send_*", "resend_email"));
        assert!(tool_glob_match("a*b*c", "axxbyyc"));
        assert!(!tool_glob_match("a*b*c", "axxbyy"));
    }

    #[test]
    fn heuristics_and_operator_precedence() {
        let mut c = ToolGuardConfig::default();
        let caps = c.tool_capabilities("send_email");
        assert!(caps.external_comm && !caps.private_data && !caps.untrusted_input);
        assert!(c.tool_capabilities("web_fetch").untrusted_input);
        assert!(c.tool_capabilities("web_fetch").external_comm);
        assert!(c.tool_capabilities("db_query").private_data);
        assert!(!c.tool_capabilities("get_weather").any());
        // An operator list naming the tool replaces the heuristics for it.
        c.private_data_tools = vec!["send_email".into()];
        let caps = c.tool_capabilities("send_email");
        assert!(caps.private_data && !caps.external_comm);
        // Heuristics off: only operator lists.
        c.capability_heuristics = false;
        assert!(!c.tool_capabilities("web_fetch").any());
    }

    #[test]
    fn validation_and_warnings() {
        let mut c = ToolGuardConfig {
            external_comm_tools: vec!["ok_*".into(), "".into(), "*".into(), "bad name".into()],
            ..Default::default()
        };
        assert_eq!(c.validate().len(), 3);
        c.external_comm_tools.clear();
        assert!(c.warnings().is_empty());
        c.capability_heuristics = false;
        assert_eq!(c.warnings().len(), 1);
    }

    #[test]
    fn config_write_guard_config() {
        let c: ToolGuardConfig = serde_yaml::from_str(
            "config_write_guard:\n  action: alert\n  extra_patterns: ['deploy/', '*.secrets.yml']\n  allow_patterns: ['AGENTS.md']\n",
        )
        .unwrap();
        assert_eq!(c.config_write_guard.action, GuardAction::Alert);
        assert!(c.validate().is_empty());
        assert_eq!(
            ToolGuardConfig::default().config_write_guard.action,
            GuardAction::Block
        );
        assert_eq!(
            ToolGuardConfig::default().config_write_guard.routine_action,
            GuardAction::Alert
        );
        for bad in ["", "  ", "**", "*", "**/*", "/", "a\nb"] {
            let c = ToolGuardConfig {
                config_write_guard: ConfigWriteGuardConfig {
                    allow_patterns: vec![bad.into()],
                    ..Default::default()
                },
                ..Default::default()
            };
            assert_eq!(c.validate().len(), 1, "{bad:?}");
        }
        assert!(
            serde_yaml::from_str::<ToolGuardConfig>("config_write_guard:\n  bogus: 1\n").is_err()
        );
    }

    #[test]
    fn defaults_from_yaml() {
        let c: ToolGuardConfig = serde_yaml::from_str("enabled: true").unwrap();
        assert_eq!(c.lethal_trifecta, GuardAction::Block);
        assert_eq!(c.tainted_external_calls, GuardAction::Alert);
        assert!(c.capability_heuristics);
        assert_eq!(c, ToolGuardConfig::default());
        // defaults that do not block normal agent work
        assert_eq!(c.invalid_arguments, GuardAction::Alert);
        assert_eq!(c.private_url_arguments, GuardAction::Alert);
        assert_eq!(c.max_tool_calls_per_response, 64);
        assert_eq!(c.max_tool_calls_action, GuardAction::Block);
        assert_eq!(
            (c.max_tool_rounds, c.max_tool_rounds_action),
            (500, GuardAction::Alert)
        );
        // explicit 0.1.0 values keep their meaning
        let old: ToolGuardConfig = serde_yaml::from_str(
            "invalid_arguments: block
private_url_arguments: block
max_tool_calls_per_response: 16
max_tool_rounds: 32
config_write_guard: { action: block }
",
        )
        .unwrap();
        assert_eq!(old.invalid_arguments, GuardAction::Block);
        assert_eq!(old.private_url_arguments, GuardAction::Block);
        assert_eq!(old.max_tool_calls_per_response, 16);
        assert_eq!(old.max_tool_rounds, 32);
    }
}
