//! Responses API output: the chat view of an upstream response object, and
//! the response object rebuilt from the inspected view.
//!
//! The response DLP, tool guard, loop breaker, moderation and cross-field
//! scan of the chat path ([`crate::response::inspect_json_response`],
//! [`crate::sse::StreamInspector`]) run on a chat-completions view of the
//! output, so their behaviour is the same on both routes:
//!
//! * every `message` item and every `reasoning` item becomes a choice of its
//!   own (index = its `output_index`): `output_text` -> `content`,
//!   `refusal` -> `refusal`, reasoning summary -> `reasoning`, reasoning
//!   text -> `reasoning_content`;
//! * all `function_call` items of a response go into one choice as
//!   `tool_calls` (the per-response tool-call checks need them together:
//!   call count, D117 session flow), arguments inspected with the
//!   `tool_arguments` role;
//! * output items of allowlisted built-in tools pass only when all their
//!   strings pass the response DLP unchanged, alone and joined with the
//!   output on either side of the item ([`SeamJudge`]: a value split
//!   between a message and a built-in item, or two built-in items, is
//!   judged whole; a block blocks the response, anything else withholds
//!   the item, which cannot be masked in place); any other item type is
//!   dropped.
//!
//! The response object is rebuilt from an allowlist: Shield's response and
//! item ids, the inspected items, numeric usage, a sanitized status /
//! error, and the request fields of the client (never upstream echoes,
//! which would reveal a replaced system prompt or the decoy tool). Token
//! `logprobs` and annotations are not passed on (DLP cannot judge them).
//! When the inspection blocks any item, the whole output is replaced by one
//! message with the blocked notice and the response is `incomplete`
//! (`content_filter`). An upstream `cancelled` status (the answer to a
//! cancellation, or a cancelled response retrieved later) stays
//! `cancelled`, without an error.
//!
//! The output text of a created response, as the client gets it, joins the
//! history of its binding ([`output_text`], `crate::responses_store`).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use serde_json::{json, Map, Value};
use shield_config::ResponsesApiConfig;
use shield_core::{Category, Finding, InspectCtx, RequestTools, Stage};

use crate::error::ApiError;
use crate::request::Endpoint;
use crate::response::{
    inspect_identifier, inspect_json_response, passes_response_dlp, upstream_message_for_client,
    Blocked, ChoiceState, FieldKey, ResponseTracker,
};
use crate::responses_api::{builtin_item_allowed, Fwd};
use crate::responses_store::{valid_id, Binding};
use crate::state::AppState;
use crate::toolguard::{self, ToolPolicy};

/// What an upstream output item is in the chat view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Message,
    Reasoning,
    /// The choice carrying every function call of the response.
    Calls,
    /// An item of an allowlisted built-in tool (DLP-gated, passed as is).
    Other,
    /// Not passed on.
    Dropped,
}

/// How an upstream response ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Terminal {
    Completed,
    /// `incomplete_details.reason` (`max_output_tokens` or `content_filter`).
    Incomplete(&'static str),
    Failed {
        code: String,
        message: Option<String>,
    },
}

impl Terminal {
    pub(crate) fn of(resp: &Map<String, Value>) -> Self {
        match resp.get("status").and_then(Value::as_str) {
            Some("incomplete") => Terminal::Incomplete(
                match resp
                    .get("incomplete_details")
                    .and_then(|d| d.get("reason"))
                    .and_then(Value::as_str)
                {
                    Some("content_filter") => "content_filter",
                    _ => "max_output_tokens",
                },
            ),
            Some("failed") | Some("cancelled") => {
                let err = resp.get("error");
                Terminal::Failed {
                    code: err
                        .and_then(|e| e.get("code"))
                        .and_then(Value::as_str)
                        .filter(|c| is_code(c))
                        .unwrap_or("server_error")
                        .to_string(),
                    message: err
                        .and_then(|e| e.get("message"))
                        .and_then(Value::as_str)
                        .map(str::to_string),
                }
            }
            _ => Terminal::Completed,
        }
    }

    /// The chat `finish_reason` of a choice.
    pub(crate) fn finish_reason(&self, calls: bool) -> &'static str {
        match self {
            Terminal::Incomplete("content_filter") => "content_filter",
            Terminal::Incomplete(_) => "length",
            _ if calls => "tool_calls",
            _ => "stop",
        }
    }
}

/// An error code token (`[a-z0-9_]{1,64}`).
fn is_code(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A short enum-like token.
fn token(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| {
        (1..=64).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    })
}

/// An upstream token the client gets as it is (an id or an enum-like
/// field): passed only when the response inspectors find nothing in it.
/// The charset checks alone leave room for a short secret or canary.
fn clean<'v>(state: &AppState, ctx: &InspectCtx, t: Option<&'v str>) -> Option<&'v str> {
    t.filter(|t| passes_response_dlp(state, ctx, t))
}

/// [`token`] + [`clean`].
fn clean_token<'v>(state: &AppState, ctx: &InspectCtx, v: Option<&'v Value>) -> Option<&'v str> {
    clean(state, ctx, token(v))
}

/// The response object around `output`.
pub(crate) struct Shell {
    pub id: String,
    pub created_at: i64,
    pub model: Option<String>,
    pub echo: Map<String, Value>,
}

pub(crate) fn now_s() -> i64 {
    shield_core::datetime::UtcDateTime::now().unix_timestamp()
}

impl Shell {
    pub(crate) fn object(
        &self,
        status: &str,
        output: Vec<Value>,
        usage: Option<Value>,
        error: Value,
        incomplete: Option<&str>,
    ) -> Value {
        let mut o = Map::new();
        o.insert("id".into(), Value::from(self.id.as_str()));
        o.insert("object".into(), Value::from("response"));
        o.insert("created_at".into(), Value::from(self.created_at));
        o.insert("status".into(), Value::from(status));
        o.insert("error".into(), error);
        o.insert(
            "incomplete_details".into(),
            incomplete.map_or(Value::Null, |r| json!({ "reason": r })),
        );
        o.insert(
            "model".into(),
            self.model.as_deref().map_or(Value::Null, Value::from),
        );
        o.insert("output".into(), Value::Array(output));
        o.insert("usage".into(), usage.unwrap_or(Value::Null));
        for (k, v) in &self.echo {
            o.insert(k.clone(), v.clone());
        }
        Value::Object(o)
    }

    /// Shield's id of the `n`th output item (stable for a response).
    pub(crate) fn item_id(&self, prefix: &str, n: usize) -> String {
        let base = self.id.strip_prefix("resp_").unwrap_or(&self.id);
        format!("{prefix}_{base}{n:02x}")
    }
}

pub(crate) fn message_item(
    id: &str,
    status: &str,
    text: Option<&str>,
    refusal: Option<&str>,
) -> Value {
    let mut content = Vec::new();
    if let Some(t) = text {
        content.push(json!({"type": "output_text", "text": t, "annotations": [], "logprobs": []}));
    }
    if let Some(r) = refusal {
        content.push(json!({"type": "refusal", "refusal": r}));
    }
    json!({"type": "message", "id": id, "status": status, "role": "assistant", "content": content})
}

pub(crate) fn reasoning_item(
    id: &str,
    summary: Option<&str>,
    text: Option<&str>,
    encrypted: Option<&str>,
) -> Value {
    let mut o = Map::new();
    o.insert("type".into(), Value::from("reasoning"));
    o.insert("id".into(), Value::from(id));
    o.insert(
        "summary".into(),
        match summary {
            Some(s) => json!([{"type": "summary_text", "text": s}]),
            None => json!([]),
        },
    );
    if let Some(t) = text {
        o.insert(
            "content".into(),
            json!([{"type": "reasoning_text", "text": t}]),
        );
    }
    if let Some(e) = encrypted {
        o.insert("encrypted_content".into(), Value::from(e));
    }
    Value::Object(o)
}

pub(crate) fn call_item(
    id: &str,
    status: &str,
    call_id: &str,
    name: &str,
    args: &str,
    namespace: Option<&str>,
) -> Value {
    let mut v = json!({"type": "function_call", "id": id, "call_id": call_id, "name": name,
           "arguments": args, "status": status});
    if let Some(ns) = namespace {
        v["namespace"] = Value::from(ns);
    }
    v
}

/// The `namespace` of a function call item (a tool namespace name).
pub(crate) fn call_namespace(item: &Map<String, Value>) -> Option<String> {
    item.get("namespace")
        .and_then(Value::as_str)
        .filter(|n| crate::tool_hygiene::is_clean_tool_name(n))
        .map(str::to_string)
}

/// Responses `usage` -> chat usage (meter, `rebuild_usage`).
pub(crate) fn chat_usage(u: &Value) -> Option<Value> {
    let input = u.get("input_tokens").and_then(Value::as_u64)?;
    let output = u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
    let total = u
        .get("total_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(input.saturating_add(output));
    let mut c = json!({"prompt_tokens": input, "completion_tokens": output, "total_tokens": total});
    if let Some(n) = u
        .pointer("/input_tokens_details/cached_tokens")
        .and_then(Value::as_u64)
    {
        c["prompt_tokens_details"] = json!({ "cached_tokens": n });
    }
    if let Some(n) = u
        .pointer("/output_tokens_details/reasoning_tokens")
        .and_then(Value::as_u64)
    {
        c["completion_tokens_details"] = json!({ "reasoning_tokens": n });
    }
    Some(c)
}

/// Chat usage (rebuilt, numeric) -> Responses `usage`.
pub(crate) fn responses_usage(c: &Value) -> Option<Value> {
    let input = c.get("prompt_tokens").and_then(Value::as_u64)?;
    let output = c
        .get("completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total = c
        .get("total_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(input.saturating_add(output));
    let cached = c
        .pointer("/prompt_tokens_details/cached_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let reasoning = c
        .pointer("/completion_tokens_details/reasoning_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Some(json!({
        "input_tokens": input,
        "input_tokens_details": {"cached_tokens": cached},
        "output_tokens": output,
        "output_tokens_details": {"reasoning_tokens": reasoning},
        "total_tokens": total,
    }))
}

/// Text and refusal of a `message` item (parts concatenated).
pub(crate) fn message_texts(item: &Map<String, Value>) -> (String, String) {
    let mut text = String::new();
    let mut refusal = String::new();
    match item.get("content") {
        Some(Value::String(s)) => text.push_str(s),
        Some(Value::Array(parts)) => {
            for p in parts {
                match p.get("type").and_then(Value::as_str) {
                    Some("output_text") | Some("text") => {
                        if let Some(t) = p.get("text").and_then(Value::as_str) {
                            text.push_str(t);
                        }
                    }
                    Some("refusal") => {
                        if let Some(t) = p.get("refusal").and_then(Value::as_str) {
                            refusal.push_str(t);
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    (text, refusal)
}

/// Summary and reasoning text of a `reasoning` item (parts joined by a
/// blank line).
pub(crate) fn reasoning_texts(item: &Map<String, Value>) -> (String, String) {
    let join = |key: &str| {
        item.get(key)
            .and_then(Value::as_array)
            .map(|parts| {
                parts
                    .iter()
                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n\n")
            })
            .unwrap_or_default()
    };
    (join("summary"), join("content"))
}

/// Arguments of a `function_call` item (a JSON object is serialized).
pub(crate) fn call_args(item: &Map<String, Value>) -> String {
    match item.get("arguments") {
        Some(Value::String(s)) => s.clone(),
        None | Some(Value::Null) => String::new(),
        Some(other) => other.to_string(),
    }
}

#[derive(Debug, Clone, Copy)]
enum Slot {
    Choice(u64, Kind),
    Call(usize),
    Other(usize),
}

/// The chat view of a (non-streamed) response object.
pub(crate) struct View {
    pub chat: Value,
    slots: Vec<Slot>,
    calls_choice: Option<u64>,
    /// `namespace` of each function call (by call position).
    call_ns: Vec<Option<String>>,
    pub upstream_id: Option<String>,
    pub terminal: Terminal,
    /// The upstream status is `cancelled` (a cancelled background
    /// response): shown as such, without an error.
    cancelled: bool,
    created_at: Option<i64>,
    model: Option<String>,
    encrypted: BTreeMap<u64, String>,
    others: Vec<Option<Value>>,
    /// Content the model server fetched ([`toolguard::server_fetch`]): the
    /// number of slots in front of which it was there, and the tool. Read
    /// from every item it sent, also one the client does not get: the model
    /// has read the content either way.
    fetched: Vec<(usize, &'static str)>,
}

impl View {
    /// `None` when `v` is not a response object.
    pub(crate) fn of(v: &Value, rcfg: &ResponsesApiConfig) -> Option<Self> {
        let o = v.as_object()?;
        let output = o.get("output")?.as_array()?;
        let terminal = Terminal::of(o);
        let mut choices: Vec<Option<Value>> = Vec::new();
        let mut calls = Vec::new();
        let mut call_ns = Vec::new();
        let mut calls_choice = None;
        let mut calls_pos = 0;
        let mut slots = Vec::new();
        let mut encrypted = BTreeMap::new();
        let mut others = Vec::new();
        let mut fetched = Vec::new();
        for (i, item) in output.iter().enumerate() {
            let i = i as u64;
            let Some(it) = item.as_object() else { continue };
            match it.get("type").and_then(Value::as_str).unwrap_or_default() {
                "message" => {
                    let (text, refusal) = message_texts(it);
                    let mut m = Map::new();
                    m.insert("role".into(), Value::from("assistant"));
                    m.insert("content".into(), Value::String(text));
                    if !refusal.is_empty() {
                        m.insert("refusal".into(), Value::String(refusal));
                    }
                    choices.push(Some(json!({"index": i, "message": m,
                        "finish_reason": terminal.finish_reason(false)})));
                    slots.push(Slot::Choice(i, Kind::Message));
                }
                "reasoning" => {
                    let (summary, text) = reasoning_texts(it);
                    let mut m = Map::new();
                    m.insert("role".into(), Value::from("assistant"));
                    m.insert("content".into(), Value::Null);
                    if !summary.is_empty() {
                        m.insert("reasoning".into(), Value::String(summary));
                    }
                    if !text.is_empty() {
                        m.insert("reasoning_content".into(), Value::String(text));
                    }
                    if rcfg.allow_encrypted_reasoning {
                        if let Some(e) = it.get("encrypted_content").and_then(Value::as_str) {
                            encrypted.insert(i, e.to_string());
                        }
                    }
                    choices.push(Some(json!({"index": i, "message": m,
                        "finish_reason": terminal.finish_reason(false)})));
                    slots.push(Slot::Choice(i, Kind::Reasoning));
                }
                "function_call" => {
                    if calls_choice.is_none() {
                        calls_choice = Some(i);
                        calls_pos = choices.len();
                        choices.push(None);
                    }
                    let call_id = it
                        .get("call_id")
                        .or_else(|| it.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let name = it.get("name").and_then(Value::as_str).unwrap_or_default();
                    calls.push(json!({"id": call_id, "type": "function",
                        "function": {"name": name, "arguments": call_args(it)}}));
                    call_ns.push(call_namespace(it));
                    slots.push(Slot::Call(calls.len() - 1));
                }
                t if builtin_item_allowed(rcfg, t) => {
                    others.push(Some(item.clone()));
                    slots.push(Slot::Other(others.len() - 1));
                }
                _ => {}
            }
            if let Some(tool) = toolguard::server_fetch(it) {
                fetched.push((slots.len(), tool));
            }
        }
        if let Some(ci) = calls_choice {
            choices[calls_pos] = Some(json!({"index": ci,
                "message": {"role": "assistant", "content": null, "tool_calls": calls},
                "finish_reason": terminal.finish_reason(true)}));
        }
        let mut chat = Map::new();
        chat.insert("object".into(), Value::from("chat.completion"));
        chat.insert(
            "choices".into(),
            Value::Array(choices.into_iter().flatten().collect()),
        );
        if let Some(u) = o.get("usage").and_then(chat_usage) {
            chat.insert("usage".into(), u);
        }
        Some(Self {
            chat: Value::Object(chat),
            slots,
            calls_choice,
            call_ns,
            upstream_id: o
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| valid_id(id))
                .map(str::to_string),
            terminal,
            cancelled: o.get("status").and_then(Value::as_str) == Some("cancelled"),
            created_at: o.get("created_at").and_then(Value::as_i64),
            model: token(o.get("model")).map(str::to_string),
            encrypted,
            others,
            fetched,
        })
    }

    /// Withholds built-in tool items that do not pass the response DLP
    /// unchanged (with an event).
    async fn gate_others(&mut self, state: &AppState, ctx: &InspectCtx) {
        if self.others.is_empty() {
            return;
        }
        let mut tracker = ResponseTracker::default();
        for o in self.others.iter_mut() {
            if o.as_ref().is_some_and(|v| !item_passes(state, ctx, v)) {
                *o = None;
                tracker.findings.push(withheld_finding());
            }
        }
        if let Some(ev) = tracker.take_event(ctx, true) {
            state.registry().publish(&ev).await;
        }
    }

    /// Built-in tool items that act like tool calls (shell commands,
    /// patches, custom tool input: [`toolguard::builtin_call`]) get the tool
    /// guard's per-call checks with the actions a function call gets, in
    /// output order with the function calls (an earlier private-data call
    /// counts for the session-flow check, by the tool's class or by a
    /// credentials file its arguments name; for a function call after a
    /// built-in one: [`ToolPolicy::check_flow_after_builtin`]). The calls
    /// after an item with which the model server fetched untrusted content
    /// are judged in a tainted session ([`ToolPolicy::tainted_by`]): the
    /// function calls too, which the chat view judged without it. A block
    /// replaces the whole output with the blocked notice, like a blocked
    /// function call.
    async fn gate_builtin_calls(&mut self, state: &AppState, ctx: &InspectCtx, notice: &str) {
        let any = self
            .others
            .iter()
            .flatten()
            .any(|o| o.as_object().and_then(toolguard::builtin_call).is_some());
        if !any && self.fetched.is_empty() {
            return;
        }
        let ctx = ctx.with_stage(Stage::ResponseFinal);
        let cfg = &state.config().tool_guard;
        let Some(policy) = ToolPolicy::with_cache(cfg, &ctx, &state.inner.tool_policy) else {
            return;
        };
        let policy = policy.tracking_fetches(cfg);
        // From which slot on the session is tainted by this response.
        let tainted = self
            .fetched
            .iter()
            .find_map(|(at, tool)| Some((*at, policy.tainted_by(tool)?)));
        // The function calls: (name, arguments).
        let calls: Vec<(String, String)> = self
            .calls_choice
            .and_then(|ci| {
                self.chat
                    .get("choices")?
                    .as_array()?
                    .iter()
                    .find(|c| c.get("index").and_then(Value::as_u64) == Some(ci))
            })
            .and_then(|c| c.pointer("/message/tool_calls"))
            .and_then(Value::as_array)
            .map(|calls| {
                calls
                    .iter()
                    .map(|tc| {
                        let field = |k: &str| {
                            tc.pointer(k)
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_string()
                        };
                        (field("/function/name"), field("/function/arguments"))
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Function calls and built-in calls count together toward
        // `max_tool_calls_per_response`.
        policy.count_function_calls(calls.len());
        let mut tracker = ResponseTracker::default();
        // Private-data access so far: by a function call, by a built-in one.
        let (mut by_call, mut by_builtin) = (false, false);
        let mut blocked = false;
        for (n, slot) in self.slots.iter().enumerate() {
            let mut v = Vec::new();
            let tainted = tainted.as_ref().filter(|(at, _)| *at <= n).map(|(_, p)| p);
            match *slot {
                Slot::Call(k) => {
                    let Some((name, args)) = calls.get(k) else {
                        continue;
                    };
                    if let Some(p) = tainted {
                        p.check_flow(name, Some(args), by_call || by_builtin, &mut v);
                    } else if by_builtin {
                        policy.check_flow_after_builtin(name, args, by_call, &mut v);
                    }
                    by_call |= policy.flow_private_call(name, args);
                }
                Slot::Other(j) => {
                    let Some(Some(item)) = self.others.get(j) else {
                        continue;
                    };
                    let Some((name, args)) = item.as_object().and_then(toolguard::builtin_call)
                    else {
                        continue;
                    };
                    policy.check_builtin(&name, &args, &mut v);
                    by_builtin |= tainted.unwrap_or(&policy).check_flow(
                        &name,
                        Some(&args),
                        by_call || by_builtin,
                        &mut v,
                    );
                }
                Slot::Choice(..) => {}
            }
            if toolguard::apply(v, ctx.shadow, &mut tracker).is_err() {
                blocked = true;
                break;
            }
        }
        if blocked {
            if let Some(choices) = self.chat.get_mut("choices").and_then(Value::as_array_mut) {
                choices.push(json!({"index": u64::from(u32::MAX),
                    "message": {"role": "assistant", "content": notice},
                    "finish_reason": "content_filter"}));
            }
        }
        if let Some(ev) = tracker.take_event(&ctx, false) {
            state.registry().publish(&ev).await;
        }
    }

    /// Function-call namespaces are model output the client gets whole,
    /// outside the chat view: inspected like tool names
    /// ([`inspect_identifier`]). A blocked one blocks the response: the
    /// calls choice gets the blocked notice, so [`Self::rebuild`] replaces
    /// the whole output.
    async fn gate_namespaces(&mut self, state: &AppState, ctx: &InspectCtx, notice: &str) {
        if self.call_ns.iter().all(Option::is_none) {
            return;
        }
        let ctx = ctx.with_stage(Stage::ResponseFinal);
        let mut tracker = ResponseTracker::default();
        let blocked = self
            .call_ns
            .iter()
            .flatten()
            .any(|ns| inspect_identifier(state, &ctx, ns, &mut tracker).is_err());
        if blocked {
            tracker.blocked = true;
            let ci = self.calls_choice;
            if let Some(choices) = self.chat.get_mut("choices").and_then(Value::as_array_mut) {
                for c in choices
                    .iter_mut()
                    .filter(|c| c.get("index").and_then(Value::as_u64) == ci)
                {
                    *c = json!({"index": ci,
                        "message": {"role": "assistant", "content": notice},
                        "finish_reason": "content_filter"});
                }
            }
        }
        if let Some(ev) = tracker.take_event(&ctx, false) {
            state.registry().publish(&ev).await;
        }
    }

    /// The output text of each slot as the upstream sent it, taken before
    /// the chat view is inspected (`None`: no built-in item, nothing for
    /// [`Self::gate_seams`] to judge). Built-in items are read when
    /// judged.
    fn raw_slot_texts(&self) -> Option<Vec<String>> {
        if self.others.is_empty() {
            return None;
        }
        let message = |i: u64| -> Option<&Map<String, Value>> {
            self.chat
                .get("choices")?
                .as_array()?
                .iter()
                .find(|c| c.get("index").and_then(Value::as_u64) == Some(i))?
                .get("message")?
                .as_object()
        };
        let calls = self
            .calls_choice
            .and_then(message)
            .and_then(|m| m.get("tool_calls"))
            .and_then(Value::as_array);
        Some(
            self.slots
                .iter()
                .map(|slot| match *slot {
                    Slot::Choice(i, _) => {
                        let mut t = String::new();
                        if let Some(m) = message(i) {
                            // The cross-field scan's order.
                            for k in ["reasoning_content", "reasoning", "content", "refusal"] {
                                if let Some(s) = m.get(k).and_then(Value::as_str) {
                                    t.push_str(s);
                                }
                            }
                        }
                        t
                    }
                    Slot::Call(k) => calls
                        .and_then(|c| c.get(k))
                        .and_then(|c| c.pointer("/function/arguments"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    Slot::Other(_) => String::new(),
                })
                .collect(),
        )
    }

    /// The output is already the blocked notice.
    fn is_blocked(&self, notice: &str) -> bool {
        self.chat
            .get("choices")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|c| {
                c.get("finish_reason").and_then(Value::as_str) == Some("content_filter")
                    && c.pointer("/message/content").and_then(Value::as_str) == Some(notice)
            })
    }

    /// Judges the output across the boundaries of the built-in items that
    /// passed ([`SeamJudge`]), with the raw text of the other items
    /// (`raw`: [`Self::raw_slot_texts`]). A joined value that would be
    /// blocked blocks the response (the blocked notice replaces the whole
    /// output); one that would be masked or reported withholds the
    /// built-in item, which cannot be masked in place.
    async fn gate_seams(
        &mut self,
        state: &AppState,
        ctx: &InspectCtx,
        notice: &str,
        raw: Option<Vec<String>>,
    ) {
        let Some(raw) = raw else { return };
        if self.others.iter().all(Option::is_none) || self.is_blocked(notice) {
            return;
        }
        let Some(mut judge) = SeamJudge::new(state, ctx) else {
            return;
        };
        // (text, built-in item: its position in `others` and its strings)
        type Builtin = Option<(usize, Vec<String>)>;
        let mut texts: Vec<(String, Builtin)> = Vec::new();
        for (slot, text) in self.slots.iter().zip(raw) {
            match *slot {
                Slot::Other(j) => {
                    if let Some(Some(item)) = self.others.get(j) {
                        let strings = builtin_strings(item);
                        texts.push((strings.join("\n"), Some((j, strings))));
                    }
                }
                _ => texts.push((text, None)),
            }
        }
        // The first SEAM_BYTES of the output after each item.
        let mut after = vec![String::new(); texts.len()];
        let mut acc = String::new();
        for k in (0..texts.len()).rev() {
            after[k].clone_from(&acc);
            let mut t = head(&texts[k].0, SEAM_BYTES).to_string();
            t.push_str(&acc);
            acc = head(&t, SEAM_BYTES).to_string();
        }
        let ctx = ctx.with_stage(Stage::ResponseFinal);
        let mut tracker = ResponseTracker::default();
        let mut withheld = false;
        let mut before = String::new();
        for (k, (text, builtin)) in texts.iter().enumerate() {
            if let Some((j, strings)) = builtin {
                let v = judge.item(&before, strings, &after[k]);
                let withhold = matches!(v, Seam::Withhold(_));
                let t = SeamJudge::tracker(v);
                tracker.findings.extend(t.findings);
                tracker.blocked |= t.blocked;
                if withhold {
                    self.others[*j] = None;
                    withheld = true;
                    continue;
                }
            }
            push_tail(&mut before, text);
        }
        if tracker.blocked && !ctx.shadow {
            if let Some(choices) = self.chat.get_mut("choices").and_then(Value::as_array_mut) {
                choices.push(json!({"index": u64::from(u32::MAX),
                    "message": {"role": "assistant", "content": notice},
                    "finish_reason": "content_filter"}));
            }
        }
        if let Some(ev) = tracker.take_event(&ctx, withheld) {
            state.registry().publish(&ev).await;
        }
    }

    /// The response object from the inspected chat view. `notice` is the
    /// blocked-response text the chat view was given
    /// (`messages.response_blocked()` of the same configuration).
    fn rebuild(&self, shell: &Shell, error: Value, notice: &str) -> Value {
        let choices: BTreeMap<u64, &Map<String, Value>> = self
            .chat
            .get("choices")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .filter_map(|c| Some((c.get("index")?.as_u64()?, c)))
            .collect();
        let msg = |c: &Map<String, Value>, k: &str| -> Option<String> {
            c.get("message")
                .and_then(|m| m.get(k))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        fn finish<'m>(c: &&'m Map<String, Value>) -> Option<&'m str> {
            c.get("finish_reason").and_then(Value::as_str)
        }
        let filtered = choices
            .values()
            .any(|c| finish(c) == Some("content_filter"));
        let blocked = choices.values().any(|c| {
            finish(c) == Some("content_filter") && msg(c, "content").as_deref() == Some(notice)
        });
        let (status, incomplete) = if filtered {
            ("incomplete", Some("content_filter"))
        } else if self.cancelled {
            ("cancelled", None)
        } else {
            match &self.terminal {
                Terminal::Completed => ("completed", None),
                Terminal::Incomplete(r) => ("incomplete", Some(*r)),
                Terminal::Failed { .. } => ("failed", None),
            }
        };
        let item_status = if status == "completed" {
            "completed"
        } else {
            "incomplete"
        };
        let mut out = Vec::new();
        if blocked {
            out.push(message_item(
                &shell.item_id("msg", 0),
                "incomplete",
                Some(notice),
                None,
            ));
        } else {
            let calls = self
                .calls_choice
                .and_then(|c| choices.get(&c))
                .and_then(|c| c.get("message"))
                .and_then(|m| m.get("tool_calls"))
                .and_then(Value::as_array);
            for (n, slot) in self.slots.iter().enumerate() {
                match *slot {
                    Slot::Choice(i, kind) => {
                        let Some(c) = choices.get(&i) else { continue };
                        if kind == Kind::Reasoning {
                            out.push(reasoning_item(
                                &shell.item_id("rs", n),
                                msg(c, "reasoning").as_deref(),
                                msg(c, "reasoning_content").as_deref(),
                                self.encrypted.get(&i).map(String::as_str),
                            ));
                        } else {
                            let text = msg(c, "content").unwrap_or_default();
                            out.push(message_item(
                                &shell.item_id("msg", n),
                                item_status,
                                Some(&text),
                                msg(c, "refusal").as_deref(),
                            ));
                        }
                    }
                    Slot::Call(k) => {
                        let Some(tc) = calls.and_then(|a| a.get(k)) else {
                            continue;
                        };
                        let s = |p: &str| tc.pointer(p).and_then(Value::as_str).unwrap_or_default();
                        out.push(call_item(
                            &shell.item_id("fc", n),
                            item_status,
                            s("/id"),
                            s("/function/name"),
                            s("/function/arguments"),
                            self.call_ns.get(k).and_then(Option::as_deref),
                        ));
                    }
                    Slot::Other(j) => {
                        if let Some(Some(item)) = self.others.get(j) {
                            let mut item = item.clone();
                            if let Some(o) = item.as_object_mut() {
                                o.insert("id".into(), Value::from(shell.item_id("bt", n)));
                            }
                            out.push(item);
                        }
                    }
                }
            }
        }
        let usage = self
            .chat
            .get("usage")
            .filter(|u| !u.is_null())
            .and_then(responses_usage);
        shell.object(status, out, usage, error, incomplete)
    }
}

fn withheld_finding() -> Finding {
    Finding::deterministic(
        "shield.proxy",
        "responses_item_withheld",
        Category::ProtocolViolation,
    )
}

/// Every string value under `v`.
fn values_text(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(s);
        }
        Value::Array(a) => a.iter().for_each(|x| values_text(x, out)),
        Value::Object(o) => o.values().for_each(|x| values_text(x, out)),
        _ => {}
    }
}

/// Every object key, string and number under `v` (the item is passed on
/// as is, so its keys and numbers reach the client too).
fn keys_and_values_text(v: &Value, out: &mut String) {
    fn line(out: &mut String, s: &str) {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(s);
    }
    match v {
        Value::String(s) => line(out, s),
        // Digits carry data too (card or account numbers): inspected as
        // the client gets them.
        Value::Number(n) => line(out, &n.to_string()),
        Value::Array(a) => a.iter().for_each(|x| keys_and_values_text(x, out)),
        Value::Object(o) => {
            for (k, x) in o {
                line(out, k);
                keys_and_values_text(x, out);
            }
        }
        _ => {}
    }
}

/// An item passes when all its strings, object keys and numbers included,
/// pass the response DLP unchanged.
pub(crate) fn item_passes(state: &AppState, ctx: &InspectCtx, item: &Value) -> bool {
    let mut text = String::new();
    keys_and_values_text(item, &mut text);
    passes_response_dlp(state, ctx, &text)
}

// ------------------------------------------------------- cross-item seams

/// Bytes of the neighbouring output text, and of each string of a
/// built-in item, that a seam window takes on each side of an item
/// boundary.
pub(crate) const SEAM_BYTES: usize = 512;
/// Seam windows judged per response at most (each at most
/// `2 * SEAM_BYTES`); a built-in item whose seams are not all judged is
/// withheld.
pub(crate) const MAX_SEAM_WINDOWS: usize = 4096;

/// The strings and numbers of a built-in item the client gets, in JSON
/// order (its `id` is Shield's own).
pub(crate) fn builtin_strings(item: &Value) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) if !s.is_empty() => out.push(s.clone()),
            Value::Number(n) => out.push(n.to_string()),
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            Value::Object(o) => o.values().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Some(o) = item.as_object() {
        for (k, v) in o {
            if k != "id" {
                walk(v, &mut out);
            }
        }
    }
    out
}

/// At most the first `n` bytes of `s` (on a character boundary).
pub(crate) fn head(s: &str, n: usize) -> &str {
    if s.len() <= n {
        return s;
    }
    let mut i = n;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    &s[..i]
}

/// At most the last `n` bytes of `s` (on a character boundary).
pub(crate) fn tail(s: &str, n: usize) -> &str {
    if s.len() <= n {
        return s;
    }
    let mut i = s.len() - n;
    while !s.is_char_boundary(i) {
        i += 1;
    }
    &s[i..]
}

/// Keeps the last [`SEAM_BYTES`] of `buf` after appending `text`
/// (trimmed in steps, so appending stays linear).
pub(crate) fn push_tail(buf: &mut String, text: &str) {
    buf.push_str(text);
    if buf.len() > 2 * SEAM_BYTES {
        let keep = tail(buf, SEAM_BYTES).len();
        buf.drain(..buf.len() - keep);
    }
}

/// The verdict on the seams of one built-in item, worst first.
#[derive(Debug)]
pub(crate) enum Seam {
    /// A joined value would be blocked.
    Block(Vec<Finding>),
    /// Not judged within [`MAX_SEAM_WINDOWS`], or a joined value would be
    /// masked or reported: the built-in item (which cannot be masked in
    /// place) is withheld.
    Withhold(Vec<Finding>),
    Pass,
}

impl Seam {
    fn rank(&self) -> u8 {
        match self {
            Seam::Block(_) => 2,
            Seam::Withhold(_) => 1,
            Seam::Pass => 0,
        }
    }

    /// The worse of two verdicts (findings of both kept).
    fn worst(self, other: Seam) -> Seam {
        let (hi, lo) = if other.rank() > self.rank() {
            (other, self)
        } else {
            (self, other)
        };
        match (hi, lo) {
            (Seam::Block(mut a), Seam::Block(b) | Seam::Withhold(b)) => {
                a.extend(b);
                Seam::Block(a)
            }
            (Seam::Withhold(mut a), Seam::Withhold(b)) => {
                a.extend(b);
                Seam::Withhold(a)
            }
            (hi, _) => hi,
        }
    }
}

/// One inspection of a text with a fresh chain, finished.
struct Scan {
    emit: String,
    findings: Vec<Finding>,
    block: bool,
}

/// Judges the response output across item boundaries: a value whose parts
/// lie on both sides of a boundary next to an allowlisted built-in item
/// (in a message and a built-in item, in either order, or in two
/// built-in items) is judged joined, the way the parts of one message are
/// joined. Each string of a built-in item is joined with the text before
/// the item (its start) and after it (its end): a client can take any of
/// them. Text more than [`SEAM_BYTES`] away from the boundary is not part
/// of a window. A window is compared with its two sides inspected alone,
/// so only what the join adds counts.
pub(crate) struct SeamJudge {
    factories: Vec<Arc<dyn shield_core::ResponseInspectorFactory>>,
    ctx: InspectCtx,
    windows: usize,
}

impl SeamJudge {
    /// `None` without response inspectors.
    pub(crate) fn new(state: &AppState, ctx: &InspectCtx) -> Option<Self> {
        let factories = state.registry().response_inspectors.clone();
        let mut ctx = ctx.with_stage(Stage::ResponseFinal);
        // Joined parts are never rendered as one document.
        ctx.role = Some(crate::response::ROLE_COMBINED.into());
        if shield_core::InspectorChain::from_factories(&factories, &ctx).is_empty() {
            return None;
        }
        Some(Self {
            factories,
            ctx,
            windows: 0,
        })
    }

    fn scan(&self, text: &str) -> Scan {
        let mut chain = shield_core::InspectorChain::from_factories(&self.factories, &self.ctx);
        let o = chain.feed(text);
        let mut s = Scan {
            emit: o.emit_text,
            findings: o.findings,
            block: o.block,
        };
        if !s.block {
            let f = chain.finish();
            s.emit.push_str(&f.emit_text);
            s.findings.extend(f.findings);
            s.block = f.block;
        }
        s
    }

    /// `a + b` against `a` and `b` alone. `None`: the window budget is
    /// used up.
    fn pair(&mut self, a: &str, b: &str) -> Option<Seam> {
        if a.is_empty() || b.is_empty() {
            return Some(Seam::Pass);
        }
        if self.windows >= MAX_SEAM_WINDOWS {
            return None;
        }
        self.windows += 1;
        let joined = [a, b].concat();
        let whole = self.scan(&joined);
        if !whole.block && whole.findings.is_empty() && whole.emit == joined {
            return Some(Seam::Pass);
        }
        let (sa, sb) = (self.scan(a), self.scan(b));
        // Findings the join adds (by rule, beyond those of the sides).
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for f in sa.findings.iter().chain(&sb.findings) {
            *counts.entry(f.rule_id.as_str()).or_default() += 1;
        }
        let mut extra = Vec::new();
        for f in &whole.findings {
            match counts.get_mut(f.rule_id.as_str()) {
                Some(n) if *n > 0 => *n -= 1,
                _ => extra.push(f.clone()),
            }
        }
        let sides_block = sa.block || sb.block;
        if whole.block && (!sides_block || !extra.is_empty()) {
            return Some(Seam::Block(extra));
        }
        let rewritten = !whole.block && !sides_block && whole.emit != [sa.emit, sb.emit].concat();
        if rewritten || !extra.is_empty() {
            return Some(Seam::Withhold(extra));
        }
        Some(Seam::Pass)
    }

    /// Judges the strings of a built-in item against the output text
    /// before it (`before`: its last [`SEAM_BYTES`]) and after it
    /// (`after`: its first [`SEAM_BYTES`]).
    pub(crate) fn item(&mut self, before: &str, strings: &[String], after: &str) -> Seam {
        let (before, after) = (tail(before, SEAM_BYTES), head(after, SEAM_BYTES));
        let mut verdict = Seam::Pass;
        for s in strings {
            for (a, b) in [(before, head(s, SEAM_BYTES)), (tail(s, SEAM_BYTES), after)] {
                match self.pair(a, b) {
                    Some(v) => verdict = verdict.worst(v),
                    None => return verdict.worst(Seam::Withhold(Vec::new())),
                }
            }
        }
        verdict
    }

    /// The tracker of a verdict that is not [`Seam::Pass`]: its findings,
    /// and `response_cross_field_leak` (a block) or
    /// `responses_item_withheld`.
    pub(crate) fn tracker(v: Seam) -> ResponseTracker {
        let mut tracker = ResponseTracker::default();
        match v {
            Seam::Block(f) => {
                tracker.findings.extend(f);
                tracker.findings.push(Finding::deterministic(
                    "shield.proxy",
                    "response_cross_field_leak",
                    Category::ProtocolViolation,
                ));
                tracker.blocked = true;
            }
            Seam::Withhold(f) => {
                tracker.findings.extend(f);
                tracker.findings.push(withheld_finding());
            }
            Seam::Pass => {}
        }
        tracker
    }
}

/// Publishes the event for built-in items withheld from a stream.
pub(crate) fn spawn_withheld_event(state: &AppState, ctx: &InspectCtx) {
    let mut tracker = ResponseTracker::default();
    tracker.findings.push(withheld_finding());
    if let Some(ev) = tracker.take_event(ctx, true) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let state = state.clone();
            handle.spawn(async move { state.registry().publish(&ev).await });
        }
    }
}

/// The `error` object of a failed response (the upstream code and message
/// only when they are safe and pass the response DLP).
pub(crate) fn error_object(state: &AppState, ctx: &InspectCtx, t: &Terminal) -> Value {
    match t {
        Terminal::Failed { code, message } => json!({
            // Upstream text too: passed only when the response inspectors
            // find nothing in it.
            "code": if passes_response_dlp(state, ctx, code) {
                code.as_str()
            } else {
                "server_error"
            },
            "message": upstream_message_for_client(state, ctx, message.as_deref())
                .unwrap_or_else(|| "The model server failed to generate the response.".into()),
        }),
        _ => Value::Null,
    }
}

impl View {
    /// The `error` of the rebuilt response (none for a cancelled one).
    fn error(&self, state: &AppState, ctx: &InspectCtx) -> Value {
        if self.cancelled {
            Value::Null
        } else {
            error_object(state, ctx, &self.terminal)
        }
    }
}

/// The text of output items as the client got them, for the chain's
/// history ([`crate::responses_store`]): message text and refusals,
/// reasoning, function call names and arguments, and the strings of
/// passed built-in tool items.
pub(crate) fn output_text(items: &[Value]) -> String {
    let mut out = String::new();
    let mut push = |s: &str| {
        if s.is_empty() {
            return;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(s);
    };
    for item in items {
        let Some(o) = item.as_object() else { continue };
        match o.get("type").and_then(Value::as_str) {
            Some("message") => {
                let (text, refusal) = message_texts(o);
                push(&text);
                push(&refusal);
            }
            Some("reasoning") => {
                let (summary, text) = reasoning_texts(o);
                push(&summary);
                push(&text);
            }
            Some("function_call") => {
                push(o.get("name").and_then(Value::as_str).unwrap_or_default());
                push(&call_args(o));
            }
            _ => {
                let mut text = String::new();
                for (k, v) in o {
                    if !matches!(k.as_str(), "type" | "id" | "status") {
                        values_text(v, &mut text);
                    }
                }
                push(&text);
            }
        }
    }
    out
}

/// The tool calls of output items as the client got them, in order:
/// (call id, name, arguments) of function calls and of the built-in tool
/// items that act like calls ([`toolguard::builtin_call`]). The latter come
/// without their id: a result that answers one stays an unknown tool
/// result, as in a conversation sent in full.
pub(crate) fn output_calls(items: &[Value]) -> Vec<(String, String, String)> {
    items
        .iter()
        .filter_map(Value::as_object)
        .filter_map(|o| {
            let id = o
                .get("call_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            match o.get("type").and_then(Value::as_str) {
                Some("function_call") => Some((
                    id,
                    o.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    call_args(o),
                )),
                _ => toolguard::builtin_call(o).map(|(name, args)| (String::new(), name, args)),
            }
        })
        .collect()
}

/// The tool context to store after a turn: the request's
/// ([`Fwd::tools`]) with the calls of the output the client got and the
/// tools with which the model server fetched content in it (`fetched`; also
/// in items the client did not get, because the conversation the model
/// server keeps holds them).
pub(crate) fn turn_tools(
    fwd: &Fwd,
    items: &[Value],
    fetched: &[&str],
) -> Option<Arc<crate::responses_store::ToolContext>> {
    let mut ctx = fwd.tools.as_deref()?.clone();
    let calls = output_calls(items);
    toolguard::add_output_calls(&mut ctx, &calls);
    toolguard::add_server_results(&mut ctx, fetched);
    // A response that made calls is one more tool round.
    if !calls.is_empty() {
        ctx.rounds = ctx.rounds.saturating_add(1);
    }
    // Nor does the result of a built-in call resolve to a function call
    // with the same id.
    let builtin: HashSet<&str> = items
        .iter()
        .filter_map(Value::as_object)
        .filter(|o| o.get("type").and_then(Value::as_str) != Some("function_call"))
        .filter_map(|o| o.get("call_id")?.as_str())
        .collect();
    ctx.calls.retain(|(id, _)| !builtin.contains(id.as_str()));
    Some(Arc::new(ctx))
}

/// Output tokens estimated from a response object (~2 chars per token).
pub(crate) fn estimate_output_tokens(v: &Value) -> u64 {
    let mut text = String::new();
    if let Some(out) = v.get("output") {
        values_text(out, &mut text);
    }
    (text.chars().count() as u64).div_ceil(2)
}

/// `usage.total_tokens` (or input + output) of a response object.
pub(crate) fn usage_total(v: &Value) -> Option<u64> {
    v.get("usage")
        .and_then(chat_usage)
        .and_then(|u| u.get("total_tokens").and_then(Value::as_u64))
}

/// A created (non-streamed) response: binds the upstream id when stored,
/// inspects the output and rebuilds the response object.
pub(crate) async fn finish_created(
    state: &AppState,
    ctx: &InspectCtx,
    fwd: &Fwd,
    v: Value,
) -> Result<Value, ApiError> {
    let rcfg = &state.config().inbound.responses_api;
    let mut view = View::of(&v, rcfg).ok_or_else(malformed)?;
    drop(v);
    let raw = view.raw_slot_texts();
    // Bound before the inspection (the client may go away meanwhile); the
    // output joins the chain's history once it is what the client gets.
    let store = &state.inner.responses;
    let bound = view.upstream_id.clone().filter(|_| fwd.store);
    if let Some(up) = &bound {
        store.bind(&fwd.shield_id, fwd.binding(up));
    }
    let fetched: Vec<&str> = view.fetched.iter().map(|(_, tool)| *tool).collect();
    let record = |text: &str, items: &[Value]| {
        if let Some(up) = &bound {
            store.set_turn(&fwd.shield_id, up, text, turn_tools(fwd, items, &fetched));
        }
    };
    if inspect_json_response(state, Endpoint::ChatCompletions, ctx, &mut view.chat)
        .await
        .is_err()
    {
        record("", &[]);
        return Err(malformed());
    }
    let notice = state.config().messages.response_blocked();
    view.gate_namespaces(state, ctx, &notice).await;
    view.gate_others(state, ctx).await;
    view.gate_builtin_calls(state, ctx, &notice).await;
    view.gate_seams(state, ctx, &notice, raw).await;
    let shell = Shell {
        id: fwd.shield_id.clone(),
        created_at: now_s(),
        model: ctx.model.clone(),
        echo: fwd.echo.clone(),
    };
    let error = view.error(state, ctx);
    let out = view.rebuild(&shell, error, &notice);
    let items = out
        .get("output")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    record(&output_text(items), items);
    Ok(out)
}

fn malformed() -> ApiError {
    ApiError::upstream(axum::http::StatusCode::BAD_GATEWAY)
}

/// The tool context of a retrieved response, for the tool guard: its
/// declared tools, the decoy of the creating request and the
/// conversation's context before the response (`before`:
/// [`Binding::before`]: earlier calls and results, private-data state,
/// written files and links), as when it was created.
fn retrieval_tools(
    v: &Value,
    decoy: Option<&str>,
    before: Option<&crate::responses_store::ToolContext>,
) -> Option<Arc<RequestTools>> {
    let mut body = Map::new();
    if let Some(Value::Array(tools)) = v.get("tools") {
        let fns: Vec<Value> = tools
            .iter()
            .filter(|t| t.get("type").and_then(Value::as_str) == Some("function"))
            .map(|t| {
                let mut f = Map::new();
                for k in ["name", "description", "parameters"] {
                    if let Some(x) = t.get(k) {
                        f.insert(k.to_string(), x.clone());
                    }
                }
                json!({"type": "function", "function": f})
            })
            .collect();
        if !fns.is_empty() {
            body.insert("tools".into(), Value::Array(fns));
        }
    }
    match v.get("tool_choice") {
        Some(Value::String(s)) => {
            body.insert("tool_choice".into(), Value::from(s.as_str()));
        }
        Some(Value::Object(o)) if o.get("type").and_then(Value::as_str) == Some("function") => {
            if let Some(n) = o.get("name") {
                body.insert(
                    "tool_choice".into(),
                    json!({"type": "function", "function": {"name": n}}),
                );
            }
        }
        _ => {}
    }
    let tools = crate::toolguard::request_tools_with(&body, before);
    match decoy {
        Some(d) => {
            let mut t = tools.map(|t| (*t).clone()).unwrap_or_default();
            t.decoy = Some(d.to_string());
            Some(Arc::new(t))
        }
        None => tools,
    }
}

/// Request fields of a retrieved response: only enum-like and numeric
/// values of the upstream echo (its free text could reveal a replaced
/// system prompt, the decoy tool or other tenants' data).
fn retrieval_echo(
    state: &AppState,
    ctx: &InspectCtx,
    v: &Value,
    b: &Binding,
) -> Map<String, Value> {
    let mut e = Map::new();
    e.insert("instructions".into(), Value::Null);
    e.insert("tools".into(), json!([]));
    e.insert(
        "tool_choice".into(),
        Value::from(clean_token(state, ctx, v.get("tool_choice")).unwrap_or("auto")),
    );
    e.insert(
        "parallel_tool_calls".into(),
        Value::Bool(
            v.get("parallel_tool_calls")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
    );
    e.insert(
        "text".into(),
        json!({"format": {"type": clean_token(state, ctx, v.pointer("/text/format/type")).unwrap_or("text")}}),
    );
    e.insert(
        "reasoning".into(),
        json!({"effort": clean_token(state, ctx, v.pointer("/reasoning/effort")),
               "summary": clean_token(state, ctx, v.pointer("/reasoning/summary"))}),
    );
    e.insert(
        "truncation".into(),
        Value::from(clean_token(state, ctx, v.get("truncation")).unwrap_or("disabled")),
    );
    e.insert("metadata".into(), json!({}));
    for k in ["temperature", "top_p"] {
        e.insert(
            k.into(),
            v.get(k)
                .and_then(Value::as_f64)
                .map_or(Value::Null, Value::from),
        );
    }
    for k in ["max_output_tokens", "max_tool_calls", "top_logprobs"] {
        e.insert(
            k.into(),
            v.get(k)
                .and_then(Value::as_u64)
                .map_or(Value::Null, Value::from),
        );
    }
    e.insert("store".into(), Value::Bool(true));
    e.insert("background".into(), Value::Bool(false));
    e.insert(
        "previous_response_id".into(),
        b.previous.as_deref().map_or(Value::Null, Value::from),
    );
    e
}

/// A retrieved stored response (also the answer to a cancellation):
/// inspected like a created one, with the tool context its conversation
/// had before it ([`Binding::before`]; the caller refuses a retrieval
/// without it while the tool guard is on).
pub(crate) async fn finish_retrieved(
    state: &AppState,
    ctx: &InspectCtx,
    id: &str,
    b: &Binding,
    v: Value,
) -> Result<Value, ApiError> {
    let rcfg = &state.config().inbound.responses_api;
    let mut view = View::of(&v, rcfg).ok_or_else(malformed)?;
    let mut ctx = ctx.clone();
    ctx.model = b
        .model
        .clone()
        .or_else(|| clean(state, &ctx, view.model.as_deref()).map(str::to_string));
    ctx.tools = retrieval_tools(&v, b.decoy.as_deref(), b.before.as_deref());
    let echo = retrieval_echo(state, &ctx, &v, b);
    drop(v);
    let raw = view.raw_slot_texts();
    inspect_json_response(state, Endpoint::ChatCompletions, &ctx, &mut view.chat)
        .await
        .map_err(|_| malformed())?;
    let notice = state.config().messages.response_blocked();
    view.gate_namespaces(state, &ctx, &notice).await;
    view.gate_others(state, &ctx).await;
    view.gate_builtin_calls(state, &ctx, &notice).await;
    view.gate_seams(state, &ctx, &notice, raw).await;
    let shell = Shell {
        id: id.to_string(),
        created_at: view.created_at.unwrap_or_else(now_s),
        model: ctx.model.clone(),
        echo,
    };
    let error = view.error(state, &ctx);
    Ok(view.rebuild(&shell, error, &notice))
}

/// Whole-text response inspection of one field of a listed item.
struct ItemInspector<'a> {
    state: &'a AppState,
    ctx: &'a InspectCtx,
    tracker: ResponseTracker,
    redacted: bool,
}

impl ItemInspector<'_> {
    /// The text the client may see (masked; the blocked notice when the
    /// inspection blocks it).
    fn text(&mut self, text: &str, args: bool) -> String {
        let factories = &self.state.registry().response_inspectors;
        if factories.is_empty() || text.is_empty() {
            return text.to_string();
        }
        let mut st = ChoiceState::new(factories, self.ctx);
        let key = if args {
            FieldKey::ToolArgs(0)
        } else {
            FieldKey::Content
        };
        match st.whole(key, text, self.ctx.shadow, &mut self.tracker) {
            Ok(out) => {
                self.redacted |= st.redacted();
                out
            }
            Err(Blocked) => {
                self.tracker.blocked = true;
                self.state.config().messages.response_blocked()
            }
        }
    }

    /// An identifier (function name): passed only when unchanged.
    fn ident(&mut self, s: &str) -> bool {
        passes_response_dlp(self.state, self.ctx, s)
    }

    fn parts_text(&mut self, parts: &Value) -> Vec<Value> {
        let mut out = Vec::new();
        let Some(parts) = parts.as_array() else {
            return out;
        };
        for p in parts {
            let ty = p.get("type").and_then(Value::as_str).unwrap_or_default();
            match ty {
                "input_text" | "output_text" | "text" => {
                    let t = self.text(p.get("text").and_then(Value::as_str).unwrap_or(""), false);
                    let mut o = json!({"type": ty, "text": t});
                    if ty == "output_text" {
                        o["annotations"] = json!([]);
                    }
                    out.push(o);
                }
                "refusal" => {
                    let t = self.text(
                        p.get("refusal").and_then(Value::as_str).unwrap_or(""),
                        false,
                    );
                    out.push(json!({"type": "refusal", "refusal": t}));
                }
                // The client's own media are not echoed back.
                "input_image" => out.push(json!({"type": "input_image", "image_url": null,
                    "detail": clean(self.state, self.ctx, token(p.get("detail")))})),
                "input_file" => out.push(json!({"type": "input_file", "filename": null})),
                _ => {}
            }
        }
        out
    }

    /// An item left out of the listing (with a finding when the inspectors
    /// refused part of it).
    fn withhold(&mut self, inspected: bool) -> Option<Value> {
        if inspected {
            self.tracker.findings.push(withheld_finding());
            self.redacted = true;
        }
        None
    }

    /// One input item of a listing, rebuilt (or `None`).
    fn item(&mut self, item: &Value, rcfg: &ResponsesApiConfig) -> Option<Value> {
        let o = item.as_object()?;
        let ty = o
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or(if o.contains_key("role") {
                "message"
            } else {
                ""
            });
        let (state, ctx) = (self.state, self.ctx);
        let mut out = Map::new();
        out.insert("type".into(), Value::from(ty));
        let id = o.get("id").and_then(Value::as_str).filter(|i| valid_id(i));
        if let Some(id) = clean(state, ctx, id) {
            out.insert("id".into(), Value::from(id));
        }
        if let Some(s) = clean(state, ctx, token(o.get("status"))) {
            out.insert("status".into(), Value::from(s));
        }
        // `Err(true)`: the call id does not pass the inspectors, and the
        // item is withheld (the id ties a call to its output: it cannot be
        // left out); `Err(false)`: missing or malformed.
        let call_id = |out: &mut Map<String, Value>| -> Result<(), bool> {
            let Some(id) = o.get("call_id").and_then(Value::as_str) else {
                return Err(false);
            };
            let ok = (1..=64).contains(&id.len())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'));
            if !ok {
                return Err(false);
            }
            if !passes_response_dlp(state, ctx, id) {
                return Err(true);
            }
            out.insert("call_id".into(), Value::from(id));
            Ok(())
        };
        match ty {
            "message" => {
                let role = o
                    .get("role")
                    .and_then(Value::as_str)
                    .filter(|r| matches!(*r, "user" | "assistant" | "system" | "developer"))?;
                out.insert("role".into(), Value::from(role));
                let content = match o.get("content") {
                    Some(Value::String(s)) => {
                        json!([{"type": "input_text", "text": self.text(s, false)}])
                    }
                    Some(parts) => Value::Array(self.parts_text(parts)),
                    None => json!([]),
                };
                out.insert("content".into(), content);
            }
            "function_call" => {
                if let Err(inspected) = call_id(&mut out) {
                    return self.withhold(inspected);
                }
                let name = o.get("name").and_then(Value::as_str)?;
                if !self.ident(name) {
                    self.tracker.blocked = true;
                    return None;
                }
                out.insert("name".into(), Value::from(name));
                let args = self.text(&call_args(o), true);
                out.insert("arguments".into(), Value::from(args));
            }
            "function_call_output" => {
                if let Err(inspected) = call_id(&mut out) {
                    return self.withhold(inspected);
                }
                let output = match o.get("output") {
                    Some(Value::String(s)) => Value::from(self.text(s, false)),
                    Some(parts @ Value::Array(_)) => Value::Array(self.parts_text(parts)),
                    _ => Value::from(""),
                };
                out.insert("output".into(), output);
            }
            "reasoning" => {
                let (summary, text) = reasoning_texts(o);
                let summary = self.text(&summary, false);
                out.insert(
                    "summary".into(),
                    if summary.is_empty() {
                        json!([])
                    } else {
                        json!([{"type": "summary_text", "text": summary}])
                    },
                );
                if !text.is_empty() {
                    let text = self.text(&text, false);
                    out.insert(
                        "content".into(),
                        json!([{"type": "reasoning_text", "text": text}]),
                    );
                }
                if rcfg.allow_encrypted_reasoning {
                    if let Some(e) = o.get("encrypted_content").and_then(Value::as_str) {
                        out.insert("encrypted_content".into(), Value::from(e));
                    }
                }
            }
            t if builtin_item_allowed(rcfg, t) => {
                if item_passes(self.state, self.ctx, item) {
                    return Some(item.clone());
                }
                self.tracker.findings.push(withheld_finding());
                self.redacted = true;
                return None;
            }
            _ => return None,
        }
        Some(Value::Object(out))
    }
}

/// A rebuilt `input_items` listing (every text passes the response DLP).
pub(crate) async fn finish_input_items(
    state: &AppState,
    ctx: &InspectCtx,
    v: &Value,
) -> Result<Value, ApiError> {
    let o = v.as_object().ok_or_else(malformed)?;
    let data = o
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(malformed)?;
    let rcfg = &state.config().inbound.responses_api;
    let mut ins = ItemInspector {
        state,
        ctx,
        tracker: ResponseTracker::default(),
        redacted: false,
    };
    let items: Vec<Value> = data.iter().filter_map(|i| ins.item(i, rcfg)).collect();
    let ItemInspector {
        mut tracker,
        redacted,
        ..
    } = ins;
    if tracker.blocked && tracker.findings.is_empty() {
        tracker.findings.push(withheld_finding());
    }
    if let Some(ev) = tracker.take_event(ctx, redacted) {
        state.registry().publish(&ev).await;
    }
    let id = |k: &str| {
        let id = o.get(k).and_then(Value::as_str).filter(|i| valid_id(i));
        clean(state, ctx, id).map_or(Value::Null, Value::from)
    };
    Ok(json!({
        "object": "list",
        "data": items,
        "first_id": id("first_id"),
        "last_id": id("last_id"),
        "has_more": o.get("has_more").and_then(Value::as_bool).unwrap_or(false),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_groups_calls_and_keeps_order() {
        let v = json!({"id":"resp_up","status":"completed","output":[
            {"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"S1"},{"type":"summary_text","text":"S2"}]},
            {"type":"message","id":"m1","role":"assistant","content":[{"type":"output_text","text":"Hi","annotations":[]}]},
            {"type":"function_call","id":"fc1","call_id":"call_1","name":"f","arguments":"{}"},
            {"type":"function_call","id":"fc2","call_id":"call_2","name":"g","arguments":{"a":1}},
            {"type":"web_search_call","id":"ws1","status":"completed"}],
            "usage":{"input_tokens":3,"output_tokens":4,"total_tokens":7}});
        let view = View::of(&v, &ResponsesApiConfig::default()).unwrap();
        let choices = view.chat["choices"].as_array().unwrap();
        assert_eq!(choices.len(), 3);
        assert_eq!(choices[0]["message"]["reasoning"], "S1\n\nS2");
        assert_eq!(choices[2]["index"], 2);
        assert_eq!(choices[2]["finish_reason"], "tool_calls");
        assert_eq!(
            choices[2]["message"]["tool_calls"][1]["function"]["arguments"],
            "{\"a\":1}"
        );
        assert_eq!(view.upstream_id.as_deref(), Some("resp_up"));
        let shell = Shell {
            id: "resp_abc".into(),
            created_at: 1,
            model: Some("m".into()),
            echo: Map::new(),
        };
        let out = view.rebuild(&shell, Value::Null, crate::error::RESPONSE_BLOCKED_MESSAGE);
        let items = out["output"].as_array().unwrap();
        // The web search item is dropped (not allowlisted).
        let types: Vec<&str> = items.iter().map(|i| i["type"].as_str().unwrap()).collect();
        assert_eq!(
            types,
            ["reasoning", "message", "function_call", "function_call"]
        );
        assert_eq!(items[1]["id"], "msg_abc01");
        assert_eq!(items[3]["call_id"], "call_2");
        assert_eq!(out["usage"]["total_tokens"], 7);
        assert_eq!(out["status"], "completed");
    }

    #[test]
    fn output_text_and_cancelled_status() {
        let items = vec![
            json!({"type":"reasoning","id":"rs","summary":[{"type":"summary_text","text":"S"}],
                   "content":[{"type":"reasoning_text","text":"R"}]}),
            json!({"type":"message","id":"m","role":"assistant","content":[
                {"type":"output_text","text":"T"},{"type":"refusal","refusal":"NO"}]}),
            json!({"type":"function_call","id":"f","call_id":"c","name":"lookup","arguments":"{\"q\":1}"}),
            json!({"type":"web_search_call","id":"ws","status":"completed","action":{"query":"Q"}}),
        ];
        assert_eq!(output_text(&items), "S\nR\nT\nNO\nlookup\n{\"q\":1}\nQ");
        assert_eq!(output_text(&[]), "");
        let v = json!({"id":"resp_up","status":"cancelled","output":[
            {"type":"message","id":"m","role":"assistant","content":[{"type":"output_text","text":"part"}]}]});
        let view = View::of(&v, &ResponsesApiConfig::default()).unwrap();
        assert!(view.cancelled);
        let shell = Shell {
            id: "resp_abc".into(),
            created_at: 1,
            model: None,
            echo: Map::new(),
        };
        let out = view.rebuild(&shell, Value::Null, crate::error::RESPONSE_BLOCKED_MESSAGE);
        assert_eq!(out["status"], "cancelled");
        assert_eq!(out["error"], Value::Null);
        assert_eq!(out["output"][0]["status"], "incomplete");
    }

    #[test]
    fn usage_round_trip() {
        let u = json!({"input_tokens":5,"input_tokens_details":{"cached_tokens":2},
                       "output_tokens":7,"output_tokens_details":{"reasoning_tokens":3},"total_tokens":12});
        let c = chat_usage(&u).unwrap();
        assert_eq!(c["prompt_tokens_details"]["cached_tokens"], 2);
        assert_eq!(responses_usage(&c).unwrap(), u);
    }
}
