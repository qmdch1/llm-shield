//! `halt`: the automatic part of the kill switch. Operators halt and
//! resume by hand at run time (`shield halt`, the admin API, the console);
//! nothing here is needed for that.
//!
//! `halt.auto` is the circuit breaker: once one client's requests or
//! responses raised `threshold` critical agent findings within `window`,
//! its agent traffic is halted (scope `agents`: requests that declare
//! tools or carry tool calls or results, and its egress connections),
//! until an operator releases it or for `duration`. Off by default.
//! Every key is reloadable: counting goes on across a reload, and a new
//! threshold applies from the next finding.
//!
//! `halt.budget` is the autonomy budget: a cap on the tool calls the
//! model's responses to one client carry per minute and per day, with an
//! alert, a refusal or a halt when it is used up. Off by default (both
//! caps 0). Reloadable: a cap that changes starts counting afresh.

use serde::{Deserialize, Serialize};

use crate::DurationSpec;

/// Rules whose findings count by default: data leaving through a tool
/// after untrusted input and private data met (`lethal_trifecta`), a
/// call to the decoy tool Shield plants (`decoy_tool_called`), writes to
/// agent configuration, hooks or startup files
/// (`toolguard.config_write.*`), and exfiltration links in responses
/// (`dlp.exfil.*`).
pub const DEFAULT_AUTO_HALT_RULES: &[&str] = &[
    "lethal_trifecta",
    "decoy_tool_called",
    "toolguard.config_write.*",
    "dlp.exfil.*",
];

/// Most rule patterns in `halt.auto.rules`.
pub const MAX_AUTO_HALT_RULES: usize = 64;
/// Longest rule pattern, in characters.
const MAX_RULE_CHARS: usize = 128;
/// Largest `halt.auto.threshold`.
pub const MAX_AUTO_HALT_THRESHOLD: u32 = 1000;
/// Longest `halt.auto.window`.
const MAX_WINDOW_S: u64 = 7 * 86_400;
/// Longest `halt.auto.duration` and `halt.budget.duration`.
const MAX_DURATION_S: u64 = 30 * 86_400;
/// Largest `halt.budget.tool_calls_per_minute`.
pub const MAX_TOOL_CALLS_PER_MINUTE: u32 = 1_000_000;
/// Largest `halt.budget.tool_calls_per_day`.
pub const MAX_TOOL_CALLS_PER_DAY: u32 = 100_000_000;

/// `halt`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaltConfig {
    /// The circuit breaker.
    #[serde(default)]
    pub auto: AutoHaltConfig,
    /// The autonomy budget.
    #[serde(default)]
    pub budget: ToolBudgetConfig,
    /// Egress connections (`listen.egress`) that present no egress token:
    /// a principal halt (`key:`, `user:`, `ip:`, by hand, by the circuit
    /// breaker or by the autonomy budget) reaches the egress connections of
    /// its principal only through their token (`egress.binding: token`).
    /// `allow` (default): such a connection is checked against the halt of
    /// the request it is attributed to (`binding: any_active`, which cannot
    /// say whose connection it is) and global halts; `refuse`: while any
    /// principal halt is in effect, every such connection is refused and
    /// open ones are closed. Takes effect at a restart.
    #[serde(default)]
    pub egress_without_token: EgressWithoutToken,
}

/// `halt.egress_without_token`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressWithoutToken {
    #[default]
    Allow,
    Refuse,
}

impl EgressWithoutToken {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Refuse => "refuse",
        }
    }
}

/// What happens once a client's tool calls used up `halt.budget`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetAction {
    /// An event (at most one per client and minute); nothing is refused.
    Alert,
    /// The response whose tool calls do not fit is refused (a stream ends
    /// with an error event), and so are the client's agent requests until
    /// the budget has room again: 429 `tool_call_budget_exceeded` with
    /// `Retry-After`, which agent frameworks honour by waiting.
    #[default]
    Block,
    /// As `block`, and the client's agent traffic is halted (scope
    /// `agents`, like the circuit breaker does) until an operator releases
    /// it or for `duration`.
    Halt,
}

impl BudgetAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Block => "block",
            Self::Halt => "halt",
        }
    }
}

/// `halt.budget`: the autonomy budget (see the module docs).
///
/// The tool calls of the model's responses are counted per client, named
/// like an automatic block (`auto_block.identity_priority`: the verified
/// user, the API key or the client address), as they arrive: a streamed
/// call when it starts, the calls of a buffered response when it is
/// complete. Function calls count, and the built-in tool calls of the
/// Responses API (`*_call` output items). Each cap works like a rate
/// limit (token bucket): up to the cap at once, refilling at the cap per
/// minute or per day (any 24 hours). With `cluster.share.rate_limits` the
/// instances add up each other's counts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolBudgetConfig {
    /// Tool calls per minute and client; `0` (default): no cap.
    #[serde(default)]
    pub tool_calls_per_minute: u32,
    /// Tool calls per day and client; `0` (default): no cap.
    #[serde(default)]
    pub tool_calls_per_day: u32,
    #[serde(default)]
    pub action: BudgetAction,
    /// `action: halt`: how long the halt lasts; `0s` (default): until an
    /// operator releases it.
    #[serde(default = "d_duration")]
    pub duration: DurationSpec,
}

impl Default for ToolBudgetConfig {
    fn default() -> Self {
        Self {
            tool_calls_per_minute: 0,
            tool_calls_per_day: 0,
            action: BudgetAction::default(),
            duration: d_duration(),
        }
    }
}

impl ToolBudgetConfig {
    /// Whether a cap is set.
    pub fn enabled(&self) -> bool {
        self.tool_calls_per_minute > 0 || self.tool_calls_per_day > 0
    }
}

/// `halt.auto`: the circuit breaker (see the module docs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoHaltConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Requests or responses of one client, each with at least one
    /// critical agent finding, that halt it when they fall within
    /// `window`. A request or response counts once, however many of its
    /// findings match.
    #[serde(default = "d_threshold")]
    pub threshold: u32,
    #[serde(default = "d_window")]
    pub window: DurationSpec,
    /// How long an automatic halt lasts; `0s` (default): until an
    /// operator releases it, so that a person looks at what happened
    /// before agents run again.
    #[serde(default = "d_duration")]
    pub duration: DurationSpec,
    /// Rule ids whose findings count: an exact id, or a prefix ending in
    /// `*`. A finding counts when Shield stopped it (blocked the request
    /// or response, or removed the offending part) or rated it critical;
    /// findings recorded in shadow mode never count.
    #[serde(default = "d_rules")]
    pub rules: Vec<String>,
}

impl Default for AutoHaltConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: d_threshold(),
            window: d_window(),
            duration: d_duration(),
            rules: d_rules(),
        }
    }
}

impl AutoHaltConfig {
    /// Whether a finding of `rule_id` counts (see [`Self::rules`]).
    pub fn counts(&self, rule_id: &str) -> bool {
        self.rules.iter().any(|r| rule_matches(r, rule_id))
    }
}

/// `pattern` is an exact rule id, or a prefix ending in `*`.
pub fn rule_matches(pattern: &str, rule_id: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => rule_id.starts_with(prefix),
        None => pattern == rule_id,
    }
}

fn d_threshold() -> u32 {
    3
}

fn d_window() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(600))
}

fn d_duration() -> DurationSpec {
    DurationSpec(std::time::Duration::ZERO)
}

fn d_rules() -> Vec<String> {
    DEFAULT_AUTO_HALT_RULES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Configuration errors of the `halt` section.
pub(crate) fn validate(cfg: &HaltConfig, errors: &mut Vec<String>) {
    let a = &cfg.auto;
    if !(1..=MAX_AUTO_HALT_THRESHOLD).contains(&a.threshold) {
        errors.push(format!(
            "halt.auto.threshold must be in 1..={MAX_AUTO_HALT_THRESHOLD}"
        ));
    }
    let window = a.window.0.as_secs();
    if a.window.0.is_zero() || window > MAX_WINDOW_S {
        errors.push("halt.auto.window must be between 1s and 7d".into());
    }
    let duration = a.duration.0.as_secs();
    if duration > MAX_DURATION_S || (!a.duration.0.is_zero() && duration < 60) {
        errors.push("halt.auto.duration must be 0s (until released) or between 1m and 30d".into());
    }
    if a.enabled && a.rules.is_empty() {
        errors.push("halt.auto.rules must not be empty when halt.auto.enabled is true".into());
    }
    if a.rules.len() > MAX_AUTO_HALT_RULES {
        errors.push(format!(
            "halt.auto.rules must have at most {MAX_AUTO_HALT_RULES} entries"
        ));
    }
    let b = &cfg.budget;
    if b.tool_calls_per_minute > MAX_TOOL_CALLS_PER_MINUTE {
        errors.push(format!(
            "halt.budget.tool_calls_per_minute must be at most {MAX_TOOL_CALLS_PER_MINUTE}"
        ));
    }
    if b.tool_calls_per_day > MAX_TOOL_CALLS_PER_DAY {
        errors.push(format!(
            "halt.budget.tool_calls_per_day must be at most {MAX_TOOL_CALLS_PER_DAY}"
        ));
    }
    let duration = b.duration.0.as_secs();
    if duration > MAX_DURATION_S || (!b.duration.0.is_zero() && duration < 60) {
        errors
            .push("halt.budget.duration must be 0s (until released) or between 1m and 30d".into());
    }
    for r in &a.rules {
        let body = r.strip_suffix('*').unwrap_or(r);
        if body.is_empty()
            || r.chars().count() > MAX_RULE_CHARS
            || body.contains('*')
            || !r
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '*'))
        {
            errors.push(format!(
                "halt.auto.rules: {:?} must be a rule id or a prefix ending in * \
                 (letters, digits, . _ - :, at most {MAX_RULE_CHARS} characters; a lone * is \
                 not allowed)",
                r.chars().take(40).collect::<String>()
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> HaltConfig {
        serde_yaml::from_str(yaml).unwrap()
    }

    fn errors(cfg: &HaltConfig) -> Vec<String> {
        let mut e = Vec::new();
        validate(cfg, &mut e);
        e
    }

    #[test]
    fn defaults_are_off_and_valid() {
        let c = HaltConfig::default();
        assert!(!c.auto.enabled);
        assert_eq!(c.auto.threshold, 3);
        assert_eq!(c.auto.window.0.as_secs(), 600);
        assert!(c.auto.duration.0.is_zero(), "until released");
        assert!(errors(&c).is_empty());
        assert_eq!(parse("{}"), c);
        assert_eq!(parse("auto: { enabled: false }"), c);
    }

    #[test]
    fn rules_match_exactly_or_by_prefix() {
        let c = AutoHaltConfig::default();
        assert!(c.counts("lethal_trifecta"));
        assert!(c.counts("toolguard.config_write.agent_settings"));
        assert!(c.counts("dlp.exfil.md_image"));
        assert!(!c.counts("lethal_trifecta_x"));
        assert!(!c.counts("toolguard.tool_injection"));
        assert!(!c.counts("dlp.secret"));
        assert!(rule_matches("a.*", "a.b") && !rule_matches("a.*", "a"));
    }

    #[test]
    fn invalid_settings_are_refused() {
        let c = parse(
            "auto:\n  enabled: true\n  threshold: 0\n  window: 0s\n  duration: 30s\n  rules: \
             ['*', 'a*b', 'ok.rule', 'bad rule']",
        );
        let e = errors(&c).join("\n");
        assert!(e.contains("halt.auto.threshold"), "{e}");
        assert!(e.contains("halt.auto.window"), "{e}");
        assert!(e.contains("halt.auto.duration"), "{e}");
        assert!(e.contains("\"*\""), "{e}");
        assert!(e.contains("\"a*b\""), "{e}");
        assert!(e.contains("\"bad rule\""), "{e}");
        assert!(!e.contains("ok.rule"), "{e}");
        let c = parse("auto: { enabled: true, rules: [] }");
        assert!(errors(&c).join("\n").contains("must not be empty"));
        let c = parse("auto: { threshold: 1001, window: 8d, duration: 31d }");
        assert_eq!(errors(&c).len(), 3, "{:?}", errors(&c));
        let ok = parse("auto: { enabled: true, threshold: 1, window: 1s, duration: 1m }");
        assert!(errors(&ok).is_empty());
        assert!(serde_yaml::from_str::<HaltConfig>("auto: { unknown: 1 }").is_err());
    }

    #[test]
    fn egress_without_token_is_allowed_by_default() {
        let c = HaltConfig::default();
        assert_eq!(c.egress_without_token, EgressWithoutToken::Allow);
        let c = parse("egress_without_token: refuse");
        assert_eq!(c.egress_without_token, EgressWithoutToken::Refuse);
        assert_eq!(c.egress_without_token.as_str(), "refuse");
        assert!(serde_yaml::from_str::<HaltConfig>("egress_without_token: maybe").is_err());
    }

    #[test]
    fn the_budget_is_off_by_default_and_checked() {
        let c = HaltConfig::default();
        assert!(!c.budget.enabled());
        assert_eq!(c.budget.action, BudgetAction::Block);
        assert!(c.budget.duration.0.is_zero());
        let on = parse("budget: { tool_calls_per_minute: 60, action: halt, duration: 1h }");
        assert!(on.budget.enabled());
        assert_eq!(on.budget.action, BudgetAction::Halt);
        assert!(errors(&on).is_empty(), "{:?}", errors(&on));
        assert!(parse("budget: { tool_calls_per_day: 5000 }")
            .budget
            .enabled());
        let bad = parse(
            "budget: { tool_calls_per_minute: 1000001, tool_calls_per_day: 100000001, \
             duration: 10s }",
        );
        let e = errors(&bad).join("\n");
        assert!(e.contains("halt.budget.tool_calls_per_minute"), "{e}");
        assert!(e.contains("halt.budget.tool_calls_per_day"), "{e}");
        assert!(e.contains("halt.budget.duration"), "{e}");
        assert!(serde_yaml::from_str::<HaltConfig>("budget: { action: stop }").is_err());
        assert!(serde_yaml::from_str::<HaltConfig>("budget: { per_minute: 1 }").is_err());
    }
}
