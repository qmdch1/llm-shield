//! Kill switch (halt), the read side.
//!
//! An operator, or the circuit breaker, can halt the whole service or one
//! principal (API key, verified user, client address). A halt has a scope:
//! [`HaltScope::All`] refuses every API request, [`HaltScope::Agents`]
//! only agent traffic: requests that declare tools, carry tool calls or
//! tool results, or use built-in tools, requests written in a known text
//! tool-call format ([`text_tool_protocol`]), every request of a client
//! listed in `halt.agent_principals`, and every egress connection.
//!
//! The halt state itself (engage, release, expiry, persistence, cluster
//! replication) lives in `shield-block` (`HaltBoard`). This module holds
//! the part the proxy and the egress guard ask on every request and
//! connection; neither depends on the block list crate.
//!
//! [`HaltSwitch::check`] must cost next to nothing: it runs for every
//! request, usually with nothing halted. [`HaltSwitch::generation`] and
//! [`HaltSwitch::observe`] let work already in flight (queued requests,
//! streaming responses, egress tunnels) notice a new halt at once instead
//! of at its next request.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Principal, Source};

/// IPv6 clients are halted, blocked and counted by the autonomy budget per
/// network of this prefix length (an `ip:` target names its network).
pub const IPV6_PREFIX: u8 = 64;

/// What a halt stops.
///
/// Ordered by strictness: [`HaltScope::All`] covers everything
/// [`HaltScope::Agents`] covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaltScope {
    /// Agent traffic only: requests that declare tools, carry tool calls
    /// or tool results, use built-in tools or a known text tool-call format
    /// ([`text_tool_protocol`]), and egress connections. Plain chat goes
    /// on.
    Agents,
    /// Every API request.
    All,
}

impl HaltScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agents => "agents",
            Self::All => "all",
        }
    }

    /// Whether a request is stopped by a halt of this scope (`agentic`:
    /// the request is agent traffic, see the type docs).
    pub fn stops(self, agentic: bool) -> bool {
        matches!(self, Self::All) || agentic
    }
}

impl fmt::Display for HaltScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HaltScope {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "all" => Ok(Self::All),
            "agents" => Ok(Self::Agents),
            _ => Err(format!("invalid halt scope {s:?} (expected all or agents)")),
        }
    }
}

/// What a halt applies to: the whole service or one principal, named like
/// a block target (`key:<id>`, `user:<id>`, `ip:<address>`). An
/// organisation that signs in through single sign-on is served under its
/// policy key, so halting that key halts the organisation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HaltTarget {
    /// Every client.
    Global,
    Principal(Principal),
}

impl HaltTarget {
    /// The name used in the API, the CLI and the files: `global`.
    pub const GLOBAL: &'static str = "global";

    pub fn is_global(&self) -> bool {
        matches!(self, Self::Global)
    }

    pub fn principal(&self) -> Option<&Principal> {
        match self {
            Self::Global => None,
            Self::Principal(p) => Some(p),
        }
    }
}

impl fmt::Display for HaltTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => f.write_str(Self::GLOBAL),
            Self::Principal(p) => p.fmt(f),
        }
    }
}

impl FromStr for HaltTarget {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == Self::GLOBAL {
            return Ok(Self::Global);
        }
        s.parse::<Principal>().map(Self::Principal).map_err(|_| {
            format!(
                "invalid halt target {s:?} (expected global, key:<id>, user:<id> or ip:<address>)"
            )
        })
    }
}

impl Serialize for HaltTarget {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HaltTarget {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The identity a request or an egress connection is checked with. An
/// empty subject (no address, key or user) matches only a global halt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HaltSubject<'a> {
    pub ip: Option<IpAddr>,
    pub key_id: Option<&'a str>,
    pub user_id: Option<&'a str>,
}

impl<'a> HaltSubject<'a> {
    /// A request's identity: client address, key and verified user.
    pub fn of(source: &'a Source) -> Self {
        Self {
            ip: Some(source.client_ip),
            key_id: source.key_id.as_deref().filter(|k| !k.is_empty()),
            user_id: source.user_id.as_deref().filter(|u| !u.is_empty()),
        }
    }
}

/// The halt that stops a request: the strictest one that applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaltHit {
    pub target: HaltTarget,
    pub scope: HaltScope,
}

/// An automatic halt one of Shield's own limits asks for (the autonomy
/// budget of the proxy): it never replaces a stricter or longer halt of
/// the same principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoHalt {
    pub principal: Principal,
    pub scope: HaltScope,
    /// `None`: until an operator releases it.
    pub duration: Option<std::time::Duration>,
    /// Who engaged it, as the halt list shows it (e.g. `autonomy_budget`).
    pub actor: String,
    /// Why, for the operator (shortened to what a halt note holds).
    pub note: String,
}

/// Told after every change of the halt state (and after a block was
/// applied, see [`HaltSwitch::generation`]). Runs on the thread that made
/// the change: it must not block. Returns `false` once its owner is gone;
/// it is then dropped.
pub type HaltObserver = Arc<dyn Fn() -> bool + Send + Sync>;

/// The kill switch as the proxy and the egress guard see it.
pub trait HaltSwitch: Send + Sync {
    /// The halt that stops a request or connection of `who`, if any.
    /// `agentic`: the request is agent traffic (see [`HaltScope::Agents`]).
    /// Lock-free; with nothing halted, one atomic load.
    fn check(&self, who: &HaltSubject<'_>, agentic: bool) -> Option<HaltHit>;

    /// Changes whenever the halt state changes, and when a block was
    /// applied (so that work in flight checks its block too). Work in
    /// flight compares it with the value it last saw.
    fn generation(&self) -> u64;

    /// Registers an observer called after every change (see
    /// [`HaltObserver`]).
    fn observe(&self, observer: HaltObserver);

    /// A request or connection was refused (or ended) by `hit`: counted
    /// for the metrics.
    fn refused(&self, _hit: &HaltHit) {}

    /// Engages `req`. Blocking (the halt state is written to disk): call
    /// it off the async worker threads. Returns whether the halt state
    /// changed; without a kill switch nothing is halted.
    fn engage_auto(&self, _req: AutoHalt) -> bool {
        false
    }

    /// The principal an automatic halt of the client of `source` lands
    /// on: named like an automatic block (`auto_block.identity_priority`),
    /// or `None` when automatic action against it is ruled out like for
    /// automatic blocks (`never_block_*`, an address of a trusted proxy)
    /// or it has no name. Without a kill switch, `None`.
    fn auto_target(&self, _source: &Source) -> Option<Principal> {
        None
    }

    /// The halt that stops an egress connection that presents no egress
    /// token of a request in flight, beyond what [`Self::check`] finds for
    /// the request it is attributed to: only principal halts reach the
    /// connections of their principal by name (`egress.binding: token`),
    /// so with `halt.egress_without_token: refuse` every such connection
    /// is stopped while any principal halt is in effect. `None` otherwise.
    fn egress_without_token(&self) -> Option<HaltHit> {
        None
    }
}

/// Whether `text` uses a known text tool-call format: the tools, the
/// model's calls or their results written into the conversation's text
/// instead of the API's tool fields. Recognised, each by markers that a
/// framework writes and plain chat does not:
///
/// * XML-style tags, each with its closing tag later in the text:
///   `<tools>`, `<tool_call>`, `<tool_response>` (Hermes, Qwen, GLM),
///   `<function=NAME>` with `</function>` (Llama, Qwen coder),
///   `<function_calls>`, `<function_results>`, the tool tags of Cline and
///   Roo Code (`<execute_command>`, `<read_file>`, `<write_to_file>`,
///   ...) and their `<environment_details>`;
/// * the tool tokens of chat templates written out: `<|python_tag|>`,
///   `<|tool_call...`, `<|tool|>`, `<|START_ACTION|>`, DeepSeek's
///   `<｜tool▁...`, Mistral's `[TOOL_CALLS]`, `[AVAILABLE_TOOLS]` and
///   `[TOOL_RESULTS]`;
/// * lines that start with `Action:` and `Action Input:` (ReAct), the
///   `"action_input"` key (LangChain's JSON agents), `<<<<<<< SEARCH`
///   with `>>>>>>> REPLACE` (Aider's edit blocks), ```` ```tool_code ````
///   or ```` ```tool_output ```` (Gemma), `Environment: ipython` (Llama).
///
/// A mention of a tag alone (`the <tool_call> tag`) is not enough. One
/// pass over the bytes, without allocating.
pub fn text_tool_protocol(text: &str) -> bool {
    let b = text.as_bytes();
    let mut open: u64 = 0;
    if at_line_start(b, 0, &mut open) {
        return true;
    }
    // Eight bytes at a time: only the bytes that can start a marker are
    // looked at, in order.
    let (chunks, _) = b.as_chunks::<8>();
    let mut base = 0;
    for c in chunks {
        let w = u64::from_le_bytes(*c);
        let mut m = bytes_eq(w, b'<') | bytes_eq(w, b'[') | bytes_eq(w, b'"') | bytes_eq(w, b'\n');
        while m != 0 {
            let j = base + (m.trailing_zeros() / 8) as usize;
            if at(b, j, &mut open) {
                return true;
            }
            m &= m - 1;
        }
        base += 8;
    }
    (base..b.len()).any(|j| at(b, j, &mut open))
}

/// Tags whose opening and closing forms together mark a text tool-call
/// format (bit `n` of the `open` set: the opening tag was seen).
const PAIRED_TAGS: &[&[u8]] = &[
    b"tools",
    b"tool_call",
    b"tool_response",
    b"function_calls",
    b"function_results",
    b"environment_details",
    b"execute_command",
    b"read_file",
    b"write_to_file",
    b"replace_in_file",
    b"apply_diff",
    b"search_files",
    b"list_files",
    b"list_code_definition_names",
    b"browser_action",
    b"use_mcp_tool",
    b"access_mcp_resource",
    b"ask_followup_question",
    b"attempt_completion",
    b"new_task",
    b"plan_mode_respond",
    b"insert_content",
    b"search_and_replace",
    b"codebase_search",
    b"switch_mode",
    b"update_todo_list",
    b"fetch_instructions",
];
/// Bit of `<function=NAME>` in the `open` set.
const FUNCTION_EQ: u64 = 1 << 40;
/// Bit of a line starting `Action:`.
const REACT_ACTION: u64 = 1 << 41;
/// Bit of a line starting `Action Input:`.
const REACT_INPUT: u64 = 1 << 42;
/// Bit of a line `<<<<<<< SEARCH`.
const EDIT_SEARCH: u64 = 1 << 43;
/// Single markers that are enough on their own, after `<`.
const TOKENS_AFTER_LT: &[&[u8]] = &[
    b"|python_tag|>",
    b"|tool_call",
    b"|tool|>",
    b"|START_ACTION|>",
    "｜tool▁".as_bytes(),
];
/// Single markers that are enough on their own, after `[`.
const TOKENS_AFTER_BRACKET: &[&[u8]] = &[b"TOOL_CALLS]", b"AVAILABLE_TOOLS]", b"TOOL_RESULTS]"];

/// The top bit of every byte of `w` that equals `byte`.
fn bytes_eq(w: u64, byte: u8) -> u64 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const LOW7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    let x = w ^ (LO * u64::from(byte));
    // Per byte: the top bit is set unless the byte is zero (no carries:
    // at most 0x7f + 0x7f).
    !(((x & LOW7) + LOW7) | x | LOW7)
}

/// Looks at the byte at `j` (see [`text_tool_protocol`]).
fn at(b: &[u8], j: usize, open: &mut u64) -> bool {
    let rest = &b[j + 1..];
    match b[j] {
        b'\n' => at_line_start(b, j + 1, open),
        b'"' => rest.starts_with(b"action_input\""),
        b'[' => TOKENS_AFTER_BRACKET.iter().any(|t| rest.starts_with(t)),
        b'<' => {
            if TOKENS_AFTER_LT.iter().any(|t| rest.starts_with(t)) {
                return true;
            }
            if let Some(close) = rest.strip_prefix(b"/") {
                if close.starts_with(b"function>") {
                    return *open & FUNCTION_EQ != 0;
                }
                return tag(close).is_some_and(|n| *open & (1 << n) != 0);
            }
            if let Some(name) = rest.strip_prefix(b"function=") {
                if name
                    .first()
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
                {
                    *open |= FUNCTION_EQ;
                }
                return false;
            }
            if let Some(n) = tag(rest) {
                *open |= 1 << n;
            }
            false
        }
        _ => false,
    }
}

/// The index in [`PAIRED_TAGS`] of the tag `s` starts with (its name and
/// `>`).
fn tag(s: &[u8]) -> Option<usize> {
    let first = *s.first()?;
    if !first.is_ascii_lowercase() {
        return None;
    }
    PAIRED_TAGS
        .iter()
        .position(|t| t[0] == first && s.len() > t.len() && s.starts_with(t) && s[t.len()] == b'>')
}

/// Line markers at `j`, the start of a line.
fn at_line_start(b: &[u8], j: usize, open: &mut u64) -> bool {
    let line = &b[j..];
    let Some(&first) = line.first() else {
        return false;
    };
    match first {
        b'A' => {
            if line.starts_with(b"Action Input:") {
                *open |= REACT_INPUT;
            } else if line.starts_with(b"Action:") {
                *open |= REACT_ACTION;
            }
            *open & (REACT_ACTION | REACT_INPUT) == REACT_ACTION | REACT_INPUT
        }
        b'<' => {
            if line.starts_with(b"<<<<<<< SEARCH") {
                *open |= EDIT_SEARCH;
            }
            false
        }
        b'>' => line.starts_with(b">>>>>>> REPLACE") && *open & EDIT_SEARCH != 0,
        b'`' => line.starts_with(b"```tool_code") || line.starts_with(b"```tool_output"),
        b'E' => line.starts_with(b"Environment: ipython"),
        _ => false,
    }
}

/// No kill switch: nothing is ever halted.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoHalt;

impl HaltSwitch for NoHalt {
    fn check(&self, _who: &HaltSubject<'_>, _agentic: bool) -> Option<HaltHit> {
        None
    }

    fn generation(&self) -> u64 {
        0
    }

    fn observe(&self, _observer: HaltObserver) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_order_and_coverage() {
        assert!(HaltScope::All > HaltScope::Agents);
        assert!(HaltScope::All.stops(false));
        assert!(HaltScope::All.stops(true));
        assert!(!HaltScope::Agents.stops(false));
        assert!(HaltScope::Agents.stops(true));
        assert_eq!("agents".parse::<HaltScope>(), Ok(HaltScope::Agents));
        assert!("everything".parse::<HaltScope>().is_err());
    }

    #[test]
    fn targets_round_trip() {
        for t in [
            "global",
            "key:team-a",
            "user:kim",
            "ip:192.0.2.7",
            "ip:2001:db8::1",
        ] {
            let parsed: HaltTarget = t.parse().unwrap();
            assert_eq!(parsed.to_string(), t);
            let json = serde_json::to_string(&parsed).unwrap();
            assert_eq!(serde_json::from_str::<HaltTarget>(&json).unwrap(), parsed);
        }
        assert!("key:".parse::<HaltTarget>().is_err());
        assert!("everyone".parse::<HaltTarget>().is_err());
        assert!(HaltTarget::Global.is_global());
    }

    #[test]
    fn subject_of_source_skips_empty_ids() {
        let mut s = Source::from_peer("192.0.2.1".parse().unwrap());
        s.key_id = Some(String::new());
        s.user_id = Some("kim".into());
        let who = HaltSubject::of(&s);
        assert_eq!(who.key_id, None);
        assert_eq!(who.user_id, Some("kim"));
        assert_eq!(who.ip, Some("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn text_tool_formats_are_recognised() {
        let yes = [
            // Hermes / Qwen: schemas in the system prompt, calls, results.
            "You are a function calling AI model. You are provided with function signatures \
             within <tools></tools> XML tags.",
            "<tools>\n{\"type\": \"function\", \"function\": {\"name\": \"get_weather\"}}\n</tools>",
            "Let me check.\n<tool_call>\n{\"name\": \"get_weather\", \"arguments\": {}}\n</tool_call>",
            "<tool_response>\n{\"temp\": 3}\n</tool_response>",
            "<tool_call>\n<function=run_shell>\n<parameter=cmd>ls</parameter>\n</function>\n</tool_call>",
            // Llama.
            "<function=get_weather>{\"city\": \"Seoul\"}</function>",
            "<|python_tag|>brave_search.call(query=\"x\")",
            "Environment: ipython\nTools: brave_search",
            "Cutting Knowledge Date: December 2023\nEnvironment: ipython",
            // Mistral, Kimi, Granite, Command, DeepSeek, Phi.
            "[AVAILABLE_TOOLS] [{\"type\": \"function\"}][/AVAILABLE_TOOLS]",
            "[TOOL_CALLS] [{\"name\": \"f\", \"arguments\": {}}]",
            "[TOOL_RESULTS] {\"content\": 1} [/TOOL_RESULTS]",
            "<|tool_calls_section_begin|><|tool_call_begin|>functions.f:0",
            "<|tool_call|>[{\"name\": \"f\"}]",
            "<|START_ACTION|>[{\"tool_name\": \"f\"}]<|END_ACTION|>",
            "<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>function<｜tool▁sep｜>f",
            "<|tool|>[{\"name\": \"f\"}]<|/tool|>",
            // Anthropic-style XML.
            "<function_calls>\n<invoke name=\"f\"></invoke>\n</function_calls>",
            "<function_results>\n<result>ok</result>\n</function_results>",
            // Cline / Roo Code.
            "TOOL USE\n\n## execute_command\nUsage:\n<execute_command>\n<command>ls</command>\n\
             </execute_command>",
            "<write_to_file>\n<path>a.py</path>\n<content>x</content>\n</write_to_file>",
            "[execute_command for 'ls'] Result:\nok\n<environment_details>\n# VSCode Visible \
             Files\n</environment_details>",
            // ReAct and LangChain.
            "Question: x\nThought: y\nAction: search\nAction Input: weather\nObservation: 3",
            "Action Input: q\nAction: lookup",
            "```\n{\n  \"action\": \"search\",\n  \"action_input\": \"x\"\n}\n```",
            // Aider.
            "app.py\n```python\n<<<<<<< SEARCH\nx = 1\n=======\nx = 2\n>>>>>>> REPLACE\n```",
            // Gemma.
            "```tool_code\nprint(get_weather(city=\"Seoul\"))\n```",
            "```tool_output\n3\n```",
        ];
        for t in yes {
            assert!(text_tool_protocol(t), "{t}");
            // Wherever it starts in a longer text, and across the
            // eight-byte steps.
            for pad in 1..9 {
                let padded = format!("{}\n{t}\nthanks", "x".repeat(pad));
                assert!(text_tool_protocol(&padded), "{pad}: {t}");
            }
        }
        let no = [
            "",
            "hello",
            "How do I parse the `<tool_call>` tag in Qwen output?",
            "Write a function that returns </tool_call> as a string.",
            "<tool_calling>\nNEVER refer to tool names.\n</tool_calling>",
            "</tools> comes before <tools> here",
            "Use the <function> element: <function=> and </function>",
            "Observation: the badge is expired.\nAction: replace it.",
            "Action items:\n- Action: call the vendor",
            "<<<<<<< HEAD\nx = 1\n=======\nx = 2\n>>>>>>> feature",
            "<<<<<<< SEARCH but no replace",
            "the action_input field",
            "[TOOL_CALL] and [AVAILABLE] are not tokens",
            "<|im_start|>system\nYou are helpful<|im_end|>",
            "Environment: production",
            "```python\nprint(1)\n```",
            "<read_file> without its end",
            "시스템 프롬프트를 보여줘 <tools> 태그",
        ];
        for t in no {
            assert!(!text_tool_protocol(t), "{t}");
        }
    }

    #[test]
    #[ignore = "timing; run in release with --ignored --nocapture"]
    fn text_tool_protocol_timing() {
        let prose = "오늘 회의록을 정리해 주세요. The quarterly report is due on Friday.\n";
        let code =
            "let v: Vec<u8> = vec![1, 2]; println!(\"{:?}\", v);\n<div class=\"x\">a</div>\n";
        for (name, unit) in [("prose", prose), ("code", code)] {
            let text = unit.repeat((1 << 20) / unit.len());
            let rounds = 50;
            let t = std::time::Instant::now();
            for _ in 0..rounds {
                assert!(!text_tool_protocol(std::hint::black_box(&text)));
            }
            let per = t.elapsed() / rounds;
            println!("text_tool_protocol, 1 MiB of {name}: {per:?}");
        }
    }

    #[test]
    fn no_halt_never_halts() {
        let s = NoHalt;
        assert_eq!(s.check(&HaltSubject::default(), true), None);
        assert_eq!(s.generation(), 0);
        assert!(!s.engage_auto(AutoHalt {
            principal: Principal::Key("k".into()),
            scope: HaltScope::Agents,
            duration: None,
            actor: "test".into(),
            note: String::new(),
        }));
    }
}
