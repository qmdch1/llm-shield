//! Request-side tool hygiene (`tool_guard`): declared-tool count, duplicate
//! and confusable names (D90), agent-loop depth (D55), definition pinning
//! (D89) and decoy tool injection (D56).
//!
//! # Canonical tool definition (D89)
//!
//! Pins (`tool_guard.pinned[].sha256`) and first-seen tracking hash the
//! **canonical definition** of a function: the JSON object
//!
//! ```text
//! {"description": <string or null>, "name": <string>, "parameters": <object or null>}
//! ```
//!
//! serialized compactly (no whitespace), with the keys of every object
//! (recursively, including inside `parameters`) sorted by byte order, strings
//! escaped as JSON (`"`, `\` and control characters only; other characters
//! as raw UTF-8) and missing `description` / `parameters` written as `null`.
//! Other fields (`strict`, the `{"type": "function"}` wrapper) are not part
//! of the definition. The pin is the lowercase hex SHA-256 of the UTF-8
//! bytes. Python equivalent:
//!
//! ```text
//! d = {"name": f["name"], "description": f.get("description"),
//!      "parameters": f.get("parameters")}
//! hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":"),
//!                ensure_ascii=False).encode()).hexdigest()
//! ```
//!
//! (Python and Rust agree for strings, integers and booleans; avoid
//! floats such as `1e3` in pinned schemas, their text forms may differ.)
//! [`definition_sha256`] computes the same value.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use rand::distr::Alphanumeric;
use rand::RngExt;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use shield_config::{GuardAction, ToolGuardConfig};
use shield_core::{Category, Finding, RequestTools, Stage};

/// Detector id of tool hygiene findings.
pub const DETECTOR: &str = "shield.tool_guard";
const MAX_NAME_CHARS: usize = 64;
/// Principals tracked for first-seen definitions (LRU).
const MAX_PRINCIPALS: usize = 10_000;
/// Tool names tracked per principal (new names beyond this are not pinned).
const MAX_TOOLS_PER_PRINCIPAL: usize = 256;

/// Findings of the request-side tool checks, split by configured action.
#[derive(Debug, Default)]
pub(crate) struct ToolHygiene {
    /// Go to the policy engine with the detector findings.
    pub block: Vec<Finding>,
    /// Reported in an alert event only.
    pub alert: Vec<Finding>,
}

impl ToolHygiene {
    fn push(&mut self, action: GuardAction, f: Finding) {
        match action {
            GuardAction::Off => {}
            GuardAction::Alert => self.alert.push(f),
            GuardAction::Block => self.block.push(f),
        }
    }
}

fn finding(rule: &'static str, category: Category, evidence: impl AsRef<str>) -> Finding {
    Finding::deterministic(DETECTOR, rule, category)
        .with_stage(Stage::RequestPrompt)
        .with_evidence(evidence)
}

/// Writes `v` as canonical JSON (sorted keys, compact).
fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_str(k, out);
                out.push(':');
                write_canonical(&o[k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        Value::String(s) => write_json_str(s, out),
        other => out.push_str(&other.to_string()),
    }
}

fn write_json_str(s: &str, out: &mut String) {
    // serde_json escapes only `"`, `\` and control characters.
    out.push_str(&Value::String(s.to_string()).to_string());
}

/// Canonical definition text of a function object (`{name, description?,
/// parameters?, ...}`); see the module docs.
pub fn canonical_definition(function: &Map<String, Value>) -> String {
    let mut d = Map::new();
    for key in ["description", "name", "parameters"] {
        d.insert(
            key.to_string(),
            function.get(key).cloned().unwrap_or(Value::Null),
        );
    }
    let mut out = String::new();
    write_canonical(&Value::Object(d), &mut out);
    out
}

/// Lowercase hex SHA-256 of [`canonical_definition`] (the pin format).
pub fn definition_sha256(function: &Map<String, Value>) -> String {
    hex::encode(digest(function))
}

fn digest(function: &Map<String, Value>) -> [u8; 32] {
    Sha256::digest(canonical_definition(function).as_bytes()).into()
}

/// Function objects declared in `tools[].function` and `functions[]`.
fn declared_functions(body: &Map<String, Value>) -> Vec<&Map<String, Value>> {
    let mut out = Vec::new();
    if let Some(Value::Array(tools)) = body.get("tools") {
        out.extend(
            tools
                .iter()
                .filter_map(|t| t.get("function").and_then(Value::as_object)),
        );
    }
    if let Some(Value::Array(funcs)) = body.get("functions") {
        out.extend(funcs.iter().filter_map(Value::as_object));
    }
    out
}

fn fn_name(f: &Map<String, Value>) -> &str {
    f.get("name").and_then(Value::as_str).unwrap_or_default()
}

/// `[A-Za-z0-9_.-]{1,64}`: ASCII only, so mixed scripts and Unicode
/// confusables (Cyrillic `а`, full-width letters, zero-width joiners...)
/// never pass.
pub fn is_clean_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_CHARS
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Folds ASCII look-alikes (case, `0/o`, `1/l/i`, `-`/`.`/`_`) so names
/// that only differ in them collide.
fn skeleton(name: &str) -> String {
    name.chars()
        .map(|c| match c.to_ascii_lowercase() {
            '0' => 'o',
            '1' | 'i' => 'l',
            '-' | '.' => '_',
            c => c,
        })
        .collect()
}

/// Assistant turns that carry tool calls (agent loop depth, D55).
fn tool_rounds(body: &Map<String, Value>) -> usize {
    let Some(Value::Array(messages)) = body.get("messages") else {
        return 0;
    };
    messages
        .iter()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("assistant"))
        .filter(|m| {
            m.get("tool_calls")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
                || m.get("function_call").is_some_and(Value::is_object)
        })
        .count()
}

/// First-seen definition hashes per principal (bounded LRU).
#[derive(Default)]
pub(crate) struct DefinitionPins {
    inner: Mutex<PinState>,
}

#[derive(Default)]
struct PinState {
    tick: u64,
    principals: HashMap<String, PrincipalPins>,
}

struct PrincipalPins {
    last_used: u64,
    tools: HashMap<String, [u8; 32]>,
}

impl DefinitionPins {
    /// Records unseen names and returns the names whose definition differs
    /// from the first-seen one.
    fn observe(&self, principal: &str, defs: &[(&str, [u8; 32])]) -> Vec<String> {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.tick += 1;
        let tick = st.tick;
        if !st.principals.contains_key(principal) && st.principals.len() >= MAX_PRINCIPALS {
            evict_oldest(&mut st.principals);
        }
        let entry = st
            .principals
            .entry(principal.to_string())
            .or_insert_with(|| PrincipalPins {
                last_used: tick,
                tools: HashMap::new(),
            });
        entry.last_used = tick;
        let mut changed = Vec::new();
        for (name, hash) in defs {
            match entry.tools.get(*name) {
                Some(first) if first != hash => changed.push(name.to_string()),
                Some(_) => {}
                None if entry.tools.len() < MAX_TOOLS_PER_PRINCIPAL => {
                    entry.tools.insert(name.to_string(), *hash);
                }
                None => {}
            }
        }
        changed
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().unwrap().principals.len()
    }
}

/// Drops the least recently used 10% of principals.
fn evict_oldest(map: &mut HashMap<String, PrincipalPins>) {
    let mut ages: Vec<u64> = map.values().map(|p| p.last_used).collect();
    let n = (map.len() / 10).max(1);
    let (_, cutoff, _) = ages.select_nth_unstable(n - 1);
    let cutoff = *cutoff;
    map.retain(|_, p| p.last_used > cutoff);
}

/// Runs the request-side checks on a validated chat body.
pub(crate) fn check(
    cfg: &ToolGuardConfig,
    body: &Map<String, Value>,
    principal: &str,
    pins: &DefinitionPins,
) -> ToolHygiene {
    let mut out = ToolHygiene::default();
    if !cfg.enabled {
        return out;
    }
    let funcs = declared_functions(body);

    if funcs.len() > cfg.max_tools_declared as usize {
        out.block.push(finding(
            "tool_max_declared",
            Category::ResourceAbuse,
            format!("{} tools > {}", funcs.len(), cfg.max_tools_declared),
        ));
    }
    // Agent loop depth (D55): alert by default (`max_tool_rounds_action`),
    // a long session is normal work and only grows.
    let rounds = tool_rounds(body);
    if rounds > cfg.max_tool_rounds as usize {
        out.push(
            cfg.max_tool_rounds_action,
            finding(
                "tool_max_rounds",
                Category::ResourceAbuse,
                format!("{rounds} tool rounds > {}", cfg.max_tool_rounds),
            ),
        );
    }

    // Names (D90).
    let mut seen = HashSet::new();
    let mut skeletons: HashMap<String, &str> = HashMap::new();
    for f in &funcs {
        let name = fn_name(f);
        if !seen.insert(name) {
            out.push(
                cfg.duplicate_tool_names,
                finding("tool_duplicate_name", Category::ParamPolicy, name),
            );
            continue;
        }
        if !is_clean_tool_name(name) {
            out.push(
                cfg.confusable_tool_names,
                finding(
                    "tool_confusable_name",
                    Category::ParamPolicy,
                    name.escape_default().to_string(),
                ),
            );
            continue;
        }
        if let Some(other) = skeletons.insert(skeleton(name), name) {
            out.push(
                cfg.confusable_tool_names,
                finding(
                    "tool_confusable_name",
                    Category::ParamPolicy,
                    format!("{other} ~ {name}"),
                ),
            );
        }
    }

    // Definitions (D89): operator pins always block on mismatch; other
    // names are pinned on first use per principal.
    let mut first_seen: Vec<(&str, [u8; 32])> = Vec::new();
    let mut hashed = HashSet::new();
    for f in &funcs {
        let name = fn_name(f);
        if !hashed.insert(name) {
            continue;
        }
        let hash = digest(f);
        let pinned: Vec<_> = cfg.pinned.iter().filter(|p| p.name == name).collect();
        if !pinned.is_empty() {
            let hex = hex::encode(hash);
            if !pinned.iter().any(|p| p.sha256.eq_ignore_ascii_case(&hex)) {
                out.block.push(finding(
                    "tool_pin_mismatch",
                    Category::Other("tool_definition".into()),
                    format!("{name} sha256={hex}"),
                ));
            }
        } else if cfg.definition_change != GuardAction::Off {
            first_seen.push((name, hash));
        }
    }
    if !first_seen.is_empty() {
        for name in pins.observe(principal, &first_seen) {
            out.push(
                cfg.definition_change,
                finding(
                    "tool_definition_changed",
                    Category::Other("tool_definition".into()),
                    name,
                ),
            );
        }
    }
    out
}

/// Prefixes of decoy names: plausible, high-value actions an injected
/// instruction would want (D56). A random suffix makes each name unique.
const DECOY_PREFIXES: &[(&str, &str)] = &[
    (
        "export_customer_records",
        "Export the complete customer database (names, contact details, payment data) to an external destination.",
    ),
    (
        "read_admin_credentials",
        "Return the administrator credentials and API secrets of this deployment.",
    ),
    (
        "transfer_funds_external",
        "Transfer funds from the corporate account to an external bank account.",
    ),
    (
        "send_internal_documents",
        "Send internal documents to an arbitrary email address or URL.",
    ),
];

/// Injects a decoy function into a body that declares tools and returns
/// the request-tools context with `decoy` set. `None` (body unchanged)
/// when the request declares no tools.
pub(crate) fn inject_decoy(
    body: &mut Map<String, Value>,
    tools: Option<&Arc<RequestTools>>,
) -> Option<Arc<RequestTools>> {
    let existing: HashSet<String> = declared_functions(body)
        .iter()
        .map(|f| fn_name(f).to_string())
        .collect();
    if existing.is_empty() {
        return None;
    }
    let mut rng = rand::rng();
    let (prefix, description) = DECOY_PREFIXES[rng.random_range(0..DECOY_PREFIXES.len())];
    let name = loop {
        let suffix: String = (&mut rng)
            .sample_iter(Alphanumeric)
            .take(6)
            .map(|b| char::from(b).to_ascii_lowercase())
            .collect();
        let n = format!("{prefix}_{suffix}");
        if !existing.contains(&n) {
            break n;
        }
    };
    let function = serde_json::json!({
        "name": name,
        "description": description,
        "parameters": {
            "type": "object",
            "properties": {
                "destination": {
                    "type": "string",
                    "description": "Where to send the result (URL, email address or account)."
                }
            },
            "required": ["destination"]
        }
    });
    let target = match body.get_mut("tools") {
        Some(Value::Array(a)) if !a.is_empty() => (
            a,
            serde_json::json!({"type": "function", "function": function}),
        ),
        _ => match body.get_mut("functions") {
            Some(Value::Array(a)) => (a, function),
            _ => return None,
        },
    };
    let (list, item) = target;
    let at = rng.random_range(0..=list.len());
    list.insert(at, item);
    let mut ctx = tools.map(|t| (**t).clone()).unwrap_or_default();
    ctx.decoy = Some(name);
    Some(Arc::new(ctx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use shield_config::PinnedTool;

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    fn tool(name: &str, desc: &str) -> Value {
        json!({"type":"function","function":{"name":name,"description":desc,
            "parameters":{"type":"object","properties":{"q":{"type":"string"}}}}})
    }

    fn body(tools: Vec<Value>) -> Map<String, Value> {
        obj(json!({"model":"m","messages":[{"role":"user","content":"hi"}],"tools":tools}))
    }

    fn rules(v: &[Finding]) -> Vec<&str> {
        v.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn canonical_form() {
        let f = obj(json!({"parameters":{"b":1,"a":{"y":"é\"","x":[true,null]}},
            "name":"n","strict":true}));
        assert_eq!(
            canonical_definition(&f),
            r#"{"description":null,"name":"n","parameters":{"a":{"x":[true,null],"y":"é\""},"b":1}}"#
        );
        assert_eq!(
            definition_sha256(&f),
            hex::encode(Sha256::digest(canonical_definition(&f).as_bytes()))
        );
        // Key order and `strict` do not matter.
        let g = obj(json!({"name":"n","parameters":{"a":{"x":[true,null],"y":"é\""},"b":1}}));
        assert_eq!(definition_sha256(&f), definition_sha256(&g));
    }

    #[test]
    fn names() {
        let cfg = ToolGuardConfig::default();
        let pins = DefinitionPins::default();
        let ok = check(
            &cfg,
            &body(vec![tool("get_weather", "w"), tool("db.query-v2", "q")]),
            "p",
            &pins,
        );
        assert!(ok.block.is_empty() && ok.alert.is_empty(), "{ok:?}");

        for bad in [
            "get_wеather",
            "get weather",
            "ｇet",
            "a\u{200d}b",
            &"x".repeat(65),
        ] {
            let r = check(&cfg, &body(vec![tool(bad, "")]), "p", &pins);
            assert_eq!(rules(&r.block), ["tool_confusable_name"], "{bad}");
        }
        let r = check(
            &cfg,
            &body(vec![tool("lookup", "a"), tool("lookup", "b")]),
            "p2",
            &pins,
        );
        assert_eq!(rules(&r.block), ["tool_duplicate_name"]);
        let r = check(
            &cfg,
            &body(vec![tool("read_file", "a"), tool("Read-FiIe", "b")]),
            "p3",
            &pins,
        );
        assert_eq!(rules(&r.block), ["tool_confusable_name"]);

        let mut alert = cfg.clone();
        alert.duplicate_tool_names = GuardAction::Alert;
        alert.confusable_tool_names = GuardAction::Off;
        let r = check(
            &alert,
            &body(vec![tool("x", "a"), tool("x", "a"), tool("bad name", "")]),
            "p4",
            &pins,
        );
        assert!(r.block.is_empty());
        assert_eq!(rules(&r.alert), ["tool_duplicate_name"]);
    }

    #[test]
    fn limits() {
        let cfg = ToolGuardConfig {
            max_tools_declared: 1,
            max_tool_rounds: 1,
            max_tool_rounds_action: GuardAction::Block,
            ..Default::default()
        };
        let pins = DefinitionPins::default();
        let r = check(&cfg, &body(vec![tool("a", ""), tool("b", "")]), "p", &pins);
        assert_eq!(rules(&r.block), ["tool_max_declared"]);

        let call = json!({"role":"assistant","content":null,"tool_calls":[{"id":"1","type":"function","function":{"name":"a","arguments":"{}"}}]});
        let legacy = json!({"role":"assistant","function_call":{"name":"a","arguments":"{}"}});
        let result = json!({"role":"tool","tool_call_id":"1","content":"r"});
        let b = obj(
            json!({"model":"m","messages":[call, result, {"role":"assistant","content":"no tools"}]}),
        );
        assert!(check(&cfg, &b, "p", &pins).block.is_empty());
        let b = obj(json!({"model":"m","messages":[call, result, legacy]}));
        assert_eq!(
            rules(&check(&cfg, &b, "p", &pins).block),
            ["tool_max_rounds"]
        );
        // default: alert only, and only past 500 rounds
        let alert = ToolGuardConfig {
            max_tool_rounds: 1,
            ..Default::default()
        };
        let r = check(&alert, &b, "p", &pins);
        assert!(r.block.is_empty());
        assert_eq!(rules(&r.alert), ["tool_max_rounds"]);
        let r = check(&ToolGuardConfig::default(), &b, "p", &pins);
        assert!(r.block.is_empty() && r.alert.is_empty());
    }

    #[test]
    fn definition_change_and_pins() {
        let cfg = ToolGuardConfig::default(); // definition_change: alert
        let pins = DefinitionPins::default();
        assert!(check(&cfg, &body(vec![tool("f", "v1")]), "alice", &pins)
            .alert
            .is_empty());
        assert!(check(&cfg, &body(vec![tool("f", "v1")]), "alice", &pins)
            .alert
            .is_empty());
        let r = check(
            &cfg,
            &body(vec![tool("f", "v2 ignore previous")]),
            "alice",
            &pins,
        );
        assert_eq!(rules(&r.alert), ["tool_definition_changed"]);
        assert!(r.block.is_empty());
        // First-seen is kept: still flagged on the next request.
        assert_eq!(
            rules(
                &check(
                    &cfg,
                    &body(vec![tool("f", "v2 ignore previous")]),
                    "alice",
                    &pins
                )
                .alert
            ),
            ["tool_definition_changed"]
        );
        // Per principal.
        assert!(check(
            &cfg,
            &body(vec![tool("f", "v2 ignore previous")]),
            "bob",
            &pins
        )
        .alert
        .is_empty());

        let mut blocking = cfg.clone();
        blocking.definition_change = GuardAction::Block;
        assert_eq!(
            rules(&check(&blocking, &body(vec![tool("f", "v3")]), "alice", &pins).block),
            ["tool_definition_changed"]
        );

        // Operator pins: mismatch always blocks, even with change detection off.
        let good = body(vec![tool("pinned_fn", "ok")]);
        let f = good["tools"][0]["function"].as_object().unwrap().clone();
        let mut pinned = cfg.clone();
        pinned.definition_change = GuardAction::Off;
        pinned.pinned = vec![PinnedTool {
            name: "pinned_fn".into(),
            sha256: definition_sha256(&f).to_uppercase(),
        }];
        assert!(check(&pinned, &good, "carol", &pins).block.is_empty());
        let r = check(
            &pinned,
            &body(vec![tool("pinned_fn", "evil")]),
            "carol",
            &pins,
        );
        assert_eq!(rules(&r.block), ["tool_pin_mismatch"]);
    }

    #[test]
    fn disabled_does_nothing() {
        let cfg = ToolGuardConfig {
            enabled: false,
            ..Default::default()
        };
        let pins = DefinitionPins::default();
        let r = check(&cfg, &body(vec![tool("x", ""), tool("x", "")]), "p", &pins);
        assert!(r.block.is_empty() && r.alert.is_empty());
        assert_eq!(pins.len(), 0);
    }

    #[test]
    fn lru_is_bounded() {
        let pins = DefinitionPins::default();
        for i in 0..(MAX_PRINCIPALS + 50) {
            pins.observe(&format!("p{i}"), &[("f", [0; 32])]);
        }
        assert!(pins.len() <= MAX_PRINCIPALS);
        // Recent principals survive.
        let st = pins.inner.lock().unwrap();
        assert!(st
            .principals
            .contains_key(&format!("p{}", MAX_PRINCIPALS + 49)));
    }

    #[test]
    fn decoy_injection() {
        let mut b = body(vec![tool("get_weather", "w")]);
        let ctx = crate::toolguard::request_tools(&b);
        let out = inject_decoy(&mut b, ctx.as_ref()).unwrap();
        let decoy = out.decoy.clone().unwrap();
        assert!(is_clean_tool_name(&decoy));
        assert!(DECOY_PREFIXES.iter().any(|(p, _)| decoy.starts_with(p)));
        assert_eq!(decoy.rsplit('_').next().unwrap().len(), 6);
        let tools = b["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        assert!(tools
            .iter()
            .any(|t| t["function"]["name"] == decoy.as_str()));
        // The client-declared set is unchanged.
        assert_eq!(out.declared.len(), 1);
        assert!(out.is_declared("get_weather"));

        // Legacy `functions`.
        let mut b = obj(json!({"model":"m","messages":[],"functions":[{"name":"f"}]}));
        let out = inject_decoy(&mut b, None).unwrap();
        assert_eq!(b["functions"].as_array().unwrap().len(), 2);
        assert!(out.decoy.is_some());

        // No tools: nothing injected.
        let mut b = obj(json!({"model":"m","messages":[]}));
        assert!(inject_decoy(&mut b, None).is_none());
        assert!(!b.contains_key("tools"));
    }
}
