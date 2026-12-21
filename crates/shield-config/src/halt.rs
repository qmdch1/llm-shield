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
/// Longest `halt.auto.duration`.
const MAX_DURATION_S: u64 = 30 * 86_400;

/// `halt`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaltConfig {
    /// The circuit breaker.
    #[serde(default)]
    pub auto: AutoHaltConfig,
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
}
