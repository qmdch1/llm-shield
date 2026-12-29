//! `halt`: the automatic part of the kill switch. Operators halt and
//! resume by hand at run time (`shield halt`, the admin API, the console);
//! nothing here is needed for that.
//!
//! `halt.auto` is the circuit breaker: once one client's requests or
//! responses raised `threshold` critical agent findings within `window`,
//! its agent traffic is halted (scope `agents` by default: requests that
//! declare tools, carry tool calls or results or use a text tool-call
//! format, and its egress connections; `scope: all` halts all its
//! traffic), for `duration` (a day by default) or, with `0s`, until an
//! operator releases it. Off by default. Every key is reloadable: counting goes on across a reload,
//! and a new threshold applies from the next finding.
//!
//! `halt.budget` is the autonomy budget: a cap on the tool calls the
//! model's responses to one client carry per minute and per day, with an
//! alert, a refusal or a halt when it is used up. Off by default (both
//! caps 0). Reloadable: a cap that changes starts counting afresh.
//!
//! `halt.agent_principals` names clients whose every request is agent
//! traffic for `agents`-scope halts, whatever its body looks like.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use shield_core::HaltScope;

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
/// Most entries in `halt.agent_principals`.
pub const MAX_AGENT_PRINCIPALS: usize = 1000;
/// Longest key id or user id in `halt.agent_principals`, in bytes.
const MAX_AGENT_PRINCIPAL_BYTES: usize = 256;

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
    /// With `egress_without_token: refuse`, which principal halts refuse
    /// egress connections without a token: `any` (default: every principal
    /// halt in effect, also the circuit breaker's and the autonomy
    /// budget's) or `operator` (only halts an operator engaged, here or on
    /// a peer: an automatic halt of one client then leaves the tokenless
    /// egress of the others alone). Takes effect at a restart.
    #[serde(default)]
    pub egress_without_token_halts: EgressWithoutTokenHalts,
    /// Clients whose every request counts as agent traffic for halts of
    /// scope `agents` (`key:<id>`, `user:<id>`, `ip:<address or CIDR>`),
    /// for agents whose requests do not show it: an `agents` halt that
    /// covers such a client (global, or of the client itself) stops all
    /// its requests. Matched against the client like halts are (the API
    /// key, the verified user, the client address). Takes effect at a
    /// restart.
    #[serde(default)]
    pub agent_principals: Vec<AgentPrincipal>,
}

/// An entry of `halt.agent_principals`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AgentPrincipal {
    Key(String),
    User(String),
    /// An address (a single host) or a network.
    Ip(IpNet),
}

impl AgentPrincipal {
    /// Whether the client (`ip`, API key, verified user) is this entry.
    pub fn matches(&self, ip: Option<IpAddr>, key_id: Option<&str>, user_id: Option<&str>) -> bool {
        match self {
            Self::Key(k) => key_id == Some(k.as_str()),
            Self::User(u) => user_id == Some(u.as_str()),
            Self::Ip(net) => ip.is_some_and(|ip| net.contains(&canonical(ip))),
        }
    }
}

/// An IPv4-mapped IPv6 address as the IPv4 address it carries.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

impl fmt::Display for AgentPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(k) => write!(f, "key:{k}"),
            Self::User(u) => write!(f, "user:{u}"),
            Self::Ip(net) if net.prefix_len() == net.max_prefix_len() => {
                write!(f, "ip:{}", net.addr())
            }
            Self::Ip(net) => write!(f, "ip:{net}"),
        }
    }
}

impl FromStr for AgentPrincipal {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || {
            format!(
                "invalid agent principal {:?} (expected key:<id>, user:<id> or ip:<address or \
                 CIDR>)",
                s.chars().take(64).collect::<String>()
            )
        };
        let (kind, value) = s.split_once(':').ok_or_else(bad)?;
        match kind {
            "key" | "user" => {
                if value.is_empty()
                    || value.len() > MAX_AGENT_PRINCIPAL_BYTES
                    || value.chars().any(char::is_control)
                {
                    return Err(bad());
                }
                Ok(if kind == "key" {
                    Self::Key(value.to_string())
                } else {
                    Self::User(value.to_string())
                })
            }
            "ip" => {
                let net = match value.parse::<IpNet>() {
                    Ok(net) => net.trunc(),
                    Err(_) => IpNet::from(value.parse::<IpAddr>().map_err(|_| bad())?),
                };
                Ok(Self::Ip(match net {
                    IpNet::V6(v6) => match v6.addr().to_ipv4_mapped() {
                        Some(v4) if v6.prefix_len() >= 96 => {
                            IpNet::new(IpAddr::V4(v4), v6.prefix_len() - 96).map_err(|_| bad())?
                        }
                        _ => net,
                    },
                    v4 => v4,
                }))
            }
            _ => Err(bad()),
        }
    }
}

impl Serialize for AgentPrincipal {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AgentPrincipal {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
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

/// `halt.egress_without_token_halts`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressWithoutTokenHalts {
    #[default]
    Any,
    Operator,
}

impl EgressWithoutTokenHalts {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Operator => "operator",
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
    /// As `block`, and the client is halted (scope `halt.budget.scope`,
    /// `agents` by default, like the circuit breaker) until an operator
    /// releases it or for `duration`.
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
    /// `action: halt`: how long the halt lasts, a day (`24h`) by default;
    /// `0s`: until an operator releases it.
    #[serde(default = "d_duration")]
    pub duration: DurationSpec,
    /// `action: halt`: the halt's scope. `agents` (default): the client's
    /// agent traffic; `all`: all its requests.
    #[serde(default = "d_scope")]
    pub scope: HaltScope,
}

impl Default for ToolBudgetConfig {
    fn default() -> Self {
        Self {
            tool_calls_per_minute: 0,
            tool_calls_per_day: 0,
            action: BudgetAction::default(),
            duration: d_duration(),
            scope: d_scope(),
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
    /// How long an automatic halt lasts: a day (`24h`) by default, time
    /// for a person to look at what happened before agents run again,
    /// while halts nobody releases do not pile up (at most 10000 principal
    /// halts are kept); `0s`: until an operator releases it.
    #[serde(default = "d_duration")]
    pub duration: DurationSpec,
    /// Rule ids whose findings count: an exact id, or a prefix ending in
    /// `*`. A finding counts when Shield stopped it (blocked the request
    /// or response, or removed the offending part) or rated it critical;
    /// findings recorded in shadow mode never count.
    #[serde(default = "d_rules")]
    pub rules: Vec<String>,
    /// The scope of the halts it engages. `agents` (default): the
    /// client's agent traffic; `all`: all its requests.
    #[serde(default = "d_scope")]
    pub scope: HaltScope,
}

impl Default for AutoHaltConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: d_threshold(),
            window: d_window(),
            duration: d_duration(),
            rules: d_rules(),
            scope: d_scope(),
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

/// The default `halt.auto.duration` and `halt.budget.duration`.
pub const DEFAULT_AUTO_HALT_DURATION_S: u64 = 86_400;

fn d_duration() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(DEFAULT_AUTO_HALT_DURATION_S))
}

fn d_scope() -> HaltScope {
    HaltScope::Agents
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
    if cfg.agent_principals.len() > MAX_AGENT_PRINCIPALS {
        errors.push(format!(
            "halt.agent_principals must have at most {MAX_AGENT_PRINCIPALS} entries"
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
        assert_eq!(c.auto.duration.0.as_secs(), 86_400, "a day");
        assert!(parse("auto: { duration: 0s }").auto.duration.0.is_zero());
        assert!(errors(&parse("auto: { duration: 0s }")).is_empty());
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
    fn tokenless_egress_counts_every_halt_by_default() {
        let c = HaltConfig::default();
        assert_eq!(c.egress_without_token_halts, EgressWithoutTokenHalts::Any);
        let c = parse("egress_without_token: refuse\negress_without_token_halts: operator");
        assert_eq!(
            c.egress_without_token_halts,
            EgressWithoutTokenHalts::Operator
        );
        assert_eq!(c.egress_without_token_halts.as_str(), "operator");
        assert!(serde_yaml::from_str::<HaltConfig>("egress_without_token_halts: auto").is_err());
    }

    #[test]
    fn automatic_halts_take_the_configured_scope() {
        let c = HaltConfig::default();
        assert_eq!(c.auto.scope, HaltScope::Agents);
        assert_eq!(c.budget.scope, HaltScope::Agents);
        let c = parse("auto: { scope: all }\nbudget: { scope: all }");
        assert_eq!(c.auto.scope, HaltScope::All);
        assert_eq!(c.budget.scope, HaltScope::All);
        assert!(errors(&c).is_empty());
        assert!(serde_yaml::from_str::<HaltConfig>("auto: { scope: some }").is_err());
    }

    #[test]
    fn agent_principals_are_parsed_and_matched() {
        let c = parse(
            "agent_principals: [ 'key:ci-runner', 'user:svc-bot', 'ip:10.20.0.0/16', \
             'ip:192.0.2.7', 'ip:2001:db8:5::/48', 'ip:::ffff:198.51.100.0/120' ]",
        );
        assert!(errors(&c).is_empty());
        let p = &c.agent_principals;
        assert_eq!(p.len(), 6);
        let shown: Vec<String> = p.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown,
            [
                "key:ci-runner",
                "user:svc-bot",
                "ip:10.20.0.0/16",
                "ip:192.0.2.7",
                "ip:2001:db8:5::/48",
                "ip:198.51.100.0/24"
            ]
        );
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert!(p[0].matches(None, Some("ci-runner"), None));
        assert!(!p[0].matches(None, Some("ci-runner2"), Some("ci-runner")));
        assert!(p[1].matches(None, None, Some("svc-bot")));
        assert!(p[2].matches(ip("10.20.255.1"), None, None));
        assert!(p[2].matches(ip("::ffff:10.20.0.9"), None, None), "mapped");
        assert!(!p[2].matches(ip("10.21.0.1"), None, None));
        assert!(p[3].matches(ip("192.0.2.7"), None, None));
        assert!(!p[3].matches(ip("192.0.2.8"), None, None));
        assert!(p[4].matches(ip("2001:db8:5:ffff::1"), None, None));
        assert!(p[5].matches(ip("198.51.100.200"), None, None));
        assert!(!p[2].matches(None, Some("x"), Some("y")));
        // Round trip.
        let yaml = serde_yaml::to_string(&c).unwrap();
        assert_eq!(serde_yaml::from_str::<HaltConfig>(&yaml).unwrap(), c);
        for bad in [
            "agent_principals: [ 'key:' ]",
            "agent_principals: [ 'user' ]",
            "agent_principals: [ 'ip:10.0.0.0/33' ]",
            "agent_principals: [ 'ip:host.example' ]",
            "agent_principals: [ 'group:x' ]",
            "agent_principals: [ \"key:a\\nb\" ]",
        ] {
            assert!(serde_yaml::from_str::<HaltConfig>(bad).is_err(), "{bad}");
        }
        let long = format!("agent_principals: [ 'key:{}' ]", "k".repeat(257));
        assert!(serde_yaml::from_str::<HaltConfig>(&long).is_err());
        let many = HaltConfig {
            agent_principals: vec![AgentPrincipal::Key("k".into()); MAX_AGENT_PRINCIPALS + 1],
            ..HaltConfig::default()
        };
        assert!(errors(&many).join("\n").contains("halt.agent_principals"));
    }

    #[test]
    fn the_budget_is_off_by_default_and_checked() {
        let c = HaltConfig::default();
        assert!(!c.budget.enabled());
        assert_eq!(c.budget.action, BudgetAction::Block);
        assert_eq!(c.budget.duration.0.as_secs(), 86_400, "a day");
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
