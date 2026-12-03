//! Response inspection helpers shared by the JSON and SSE paths.
//!
//! Every text-bearing field of a choice is inspected, not only `content`:
//! `reasoning_content`, `reasoning`, `refusal`, legacy `function_call` and
//! each `tool_calls[i]`. Each streamed field gets its own [`InspectorChain`]
//! (per choice, and per tool-call index for arguments) so hold-back buffers
//! of different fields never mix and a pattern split across deltas of the
//! same field is still seen whole.
//!
//! Short identifier-like fields (`function.name`, tool-call `id`) are not
//! held back: the accumulated value is re-inspected as a whole each time a
//! fragment arrives, and any finding that would redact or block it blocks
//! the response (a rewritten function name is never legitimate).
//!
//! Fields outside a conservative allowlist are dropped from the top-level
//! object, from choices and from `delta`/`message`, so text cannot ride in
//! uninspected extension fields.
//!
//! `logprobs` carry the generated tokens (and top alternatives) as plain
//! strings, which would bypass DLP. They are dropped entirely whenever
//! `strip_response_logprobs` is set *or* any response inspector is
//! registered. Redacting token strings in place is not attempted: tokens
//! split secrets arbitrarily, so a per-token scan cannot be made sound.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Map, Value};
use shield_core::{
    severity_for, Action, Category, EventKind, Finding, InspectCtx, InspectorChain,
    ResponseInspectorFactory, SecurityEvent, Severity, Stage,
};

use crate::error::RESPONSE_BLOCKED_MESSAGE;
use crate::moderation::Moderation;
use crate::request::Endpoint;
use crate::state::AppState;
use crate::stream_shape::LoopDetector;
use crate::toolguard::{self, ToolPolicy};

/// Upper bound for an accumulated identifier field (tool name / call id).
const MAX_IDENT_BYTES: usize = 4096;

const TOP_LEVEL_KEYS: &[&str] = &[
    "id",
    "object",
    "created",
    "model",
    "system_fingerprint",
    "choices",
    "usage",
    "service_tier",
];
const CHAT_STREAM_CHOICE_KEYS: &[&str] =
    &["index", "delta", "finish_reason", "logprobs", "stop_reason"];
const CHAT_CHOICE_KEYS: &[&str] = &[
    "index",
    "message",
    "finish_reason",
    "logprobs",
    "stop_reason",
];
const COMPLETION_CHOICE_KEYS: &[&str] =
    &["index", "text", "finish_reason", "logprobs", "stop_reason"];
/// Allowed keys of a chat `delta` (stream) or `message` (non-stream).
const MESSAGE_KEYS: &[&str] = &[
    "role",
    "content",
    "tool_calls",
    "function_call",
    "refusal",
    "reasoning",
    "reasoning_content",
];
/// Free-text fields of a chat message that are inspected with hold-back.
pub(crate) const TEXT_FIELDS: &[(&str, FieldKey)] = &[
    ("content", FieldKey::Content),
    ("reasoning_content", FieldKey::ReasoningContent),
    ("reasoning", FieldKey::Reasoning),
    ("refusal", FieldKey::Refusal),
];
const ROLES: &[&str] = &["assistant", "tool", "user", "system", "developer"];

/// A free-text field of one choice, inspected by its own chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FieldKey {
    Content,
    ReasoningContent,
    Reasoning,
    Refusal,
    FunctionCallArgs,
    ToolArgs(u64),
}

/// An identifier-like field, re-inspected whole on every fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum IdentKey {
    FunctionCallName,
    ToolName(u64),
    ToolId(u64),
}

/// The response must be blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Blocked;

/// Inspector chain for one field of one choice, plus bookkeeping to detect
/// redaction.
pub(crate) struct ChoiceInspect {
    chain: InspectorChain,
    /// Input not yet matched by released output. Released text is compared
    /// with the input as it goes, so only the held-back tail is kept.
    unmatched: String,
    /// Released text differed from the input.
    rewritten: bool,
    pub finished: bool,
}

impl ChoiceInspect {
    pub fn new(factories: &[Arc<dyn ResponseInspectorFactory>], ctx: &InspectCtx) -> Self {
        Self {
            chain: InspectorChain::from_factories(factories, ctx),
            unmatched: String::new(),
            rewritten: false,
            finished: false,
        }
    }

    fn redacted(&self) -> bool {
        self.rewritten || (self.finished && !self.unmatched.is_empty())
    }

    fn take_input(&mut self, text: &str) {
        if !self.rewritten {
            self.unmatched.push_str(text);
        }
    }

    fn released(&mut self, text: &str) {
        if self.rewritten || text.is_empty() {
            return;
        }
        if self.unmatched.starts_with(text) {
            self.unmatched.drain(..text.len());
        } else {
            self.rewritten = true;
            self.unmatched = String::new();
        }
    }

    /// Returns (text to emit, block?). In shadow mode the original text is
    /// emitted and blocks are only recorded.
    pub fn feed(
        &mut self,
        text: &str,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> (String, bool) {
        if shadow {
            if !self.chain.is_blocked() {
                let o = self.chain.feed(text);
                tracker.findings.extend(o.findings);
                tracker.blocked |= o.block;
            }
            return (text.to_string(), false);
        }
        self.take_input(text);
        let o = self.chain.feed(text);
        tracker.findings.extend(o.findings);
        if o.block {
            return (String::new(), true);
        }
        self.released(&o.emit_text);
        (o.emit_text, false)
    }

    pub fn finish(&mut self, shadow: bool, tracker: &mut ResponseTracker) -> (String, bool) {
        self.finished = true;
        if shadow {
            if !self.chain.is_blocked() {
                let o = self.chain.finish();
                tracker.findings.extend(o.findings);
                tracker.blocked |= o.block;
            }
            return (String::new(), false);
        }
        let o = self.chain.finish();
        tracker.findings.extend(o.findings);
        if o.block {
            return (String::new(), true);
        }
        self.released(&o.emit_text);
        (o.emit_text, false)
    }
}

/// All inspection state of one choice: one chain per free-text field and the
/// accumulated identifier fields.
pub(crate) struct ChoiceState {
    factories: Vec<Arc<dyn ResponseInspectorFactory>>,
    ctx: InspectCtx,
    passthrough: bool,
    fields: BTreeMap<FieldKey, ChoiceInspect>,
    idents: BTreeMap<IdentKey, String>,
    /// Identifier keys whose shadow-mode findings were already recorded.
    ident_reported: Vec<IdentKey>,
    pub finished: bool,
}

impl ChoiceState {
    pub fn new(factories: &[Arc<dyn ResponseInspectorFactory>], ctx: &InspectCtx) -> Self {
        let passthrough = InspectorChain::from_factories(factories, ctx).is_empty();
        Self {
            factories: factories.to_vec(),
            ctx: ctx.clone(),
            passthrough,
            fields: BTreeMap::new(),
            idents: BTreeMap::new(),
            ident_reported: Vec::new(),
            finished: false,
        }
    }

    pub fn is_passthrough(&self) -> bool {
        self.passthrough
    }

    pub fn redacted(&self) -> bool {
        self.fields.values().any(ChoiceInspect::redacted)
    }

    /// Feeds a fragment of a free-text field; returns the text to emit now.
    pub fn feed(
        &mut self,
        key: FieldKey,
        text: &str,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> Result<String, Blocked> {
        let ci = self
            .fields
            .entry(key)
            .or_insert_with(|| ChoiceInspect::new(&self.factories, &self.ctx));
        if ci.finished {
            // Data after the field was flushed: it could complete a pattern
            // whose prefix was already released, so fail closed.
            protocol_finding(tracker, "response_data_after_finish");
            return if shadow {
                Ok(text.to_string())
            } else {
                Err(Blocked)
            };
        }
        let (out, block) = ci.feed(text, shadow, tracker);
        if block {
            Err(Blocked)
        } else {
            Ok(out)
        }
    }

    /// Inspects a complete field value (non-streaming) with a fresh chain.
    pub fn whole(
        &mut self,
        key: FieldKey,
        text: &str,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> Result<String, Blocked> {
        let mut out = self.feed(key, text, shadow, tracker)?;
        let ci = self.fields.get_mut(&key).expect("created by feed");
        let (rest, block) = ci.finish(shadow, tracker);
        if block {
            return Err(Blocked);
        }
        out.push_str(&rest);
        Ok(out)
    }

    /// Appends a fragment to an identifier field and re-inspects the whole
    /// accumulated value. Any redaction or block blocks the response; the
    /// fragment itself is emitted unchanged.
    pub fn ident(
        &mut self,
        key: IdentKey,
        fragment: &str,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> Result<(), Blocked> {
        let acc = self.idents.entry(key).or_default();
        acc.push_str(fragment);
        if acc.len() > MAX_IDENT_BYTES {
            protocol_finding(tracker, "response_identifier_too_long");
            return if shadow { Ok(()) } else { Err(Blocked) };
        }
        let acc = acc.clone();
        let mut chain = InspectorChain::from_factories(&self.factories, &self.ctx);
        let mut o = chain.feed(&acc);
        let mut emitted = std::mem::take(&mut o.emit_text);
        let mut findings = o.findings;
        let mut block = o.block;
        if !block {
            let f = chain.finish();
            emitted.push_str(&f.emit_text);
            findings.extend(f.findings);
            block = f.block;
        }
        if !block && emitted == acc {
            // Clean (or alert-only): keep alert findings once.
            if !findings.is_empty() && !self.ident_reported.contains(&key) {
                self.ident_reported.push(key);
                tracker.findings.extend(findings);
            }
            return Ok(());
        }
        if shadow {
            if !self.ident_reported.contains(&key) {
                self.ident_reported.push(key);
                tracker.findings.extend(findings);
                tracker.blocked = true;
            }
            return Ok(());
        }
        tracker.findings.extend(findings);
        Err(Blocked)
    }

    /// Flushes one field (no-op when it was never fed or already finished).
    pub fn finish_field(
        &mut self,
        key: FieldKey,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> Result<String, Blocked> {
        let Some(ci) = self.fields.get_mut(&key) else {
            return Ok(String::new());
        };
        if ci.finished {
            return Ok(String::new());
        }
        let (text, block) = ci.finish(shadow, tracker);
        if block {
            Err(Blocked)
        } else {
            Ok(text)
        }
    }

    /// Flushes every unfinished field; returns the released text per field.
    pub fn finish_all(
        &mut self,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> Result<Vec<(FieldKey, String)>, Blocked> {
        self.finished = true;
        let mut out = Vec::new();
        for (key, ci) in self.fields.iter_mut() {
            if ci.finished {
                continue;
            }
            let (text, block) = ci.finish(shadow, tracker);
            if block {
                return Err(Blocked);
            }
            if !text.is_empty() {
                out.push((*key, text));
            }
        }
        Ok(out)
    }
}

/// Bytes of combined response text re-scanned whole at a checkpoint.
const COMBINED_TAIL_BYTES: usize = 8 * 1024;

/// Cross-field scan of a whole response (RSP-7). The per-field chains of
/// [`ChoiceState`] never see a secret split across fields (`reasoning` +
/// `content`), choices or tool calls, which a client can trivially join
/// again. This scanner runs the same inspector factories over the raw text
/// of every field of the response in arrival order (within one delta:
/// reasoning, content, refusal, function call and tool call arguments by
/// position; see [`message_texts`]). Its
/// output text is discarded: only a block counts, and it blocks the whole
/// response. Per-field masking is unchanged.
///
/// Inspectors may defer a match until more text or `finish` arrives, while
/// the per-field chains release everything they hold when a field
/// finishes. So before any field is flushed the caller runs a
/// [`CombinedScan::checkpoint`]: a fresh chain fed (and finished) with the
/// last [`COMBINED_TAIL_BYTES`] of combined text.
pub(crate) struct CombinedScan {
    factories: Vec<Arc<dyn ResponseInspectorFactory>>,
    ctx: InspectCtx,
    /// `None` without inspectors or once a verdict was reached.
    chain: Option<InspectorChain>,
    tail: String,
    /// Text was fed since the last checkpoint.
    dirty: bool,
}

impl CombinedScan {
    pub fn new(factories: &[Arc<dyn ResponseInspectorFactory>], ctx: &InspectCtx) -> Self {
        let chain = InspectorChain::from_factories(factories, ctx);
        Self {
            factories: factories.to_vec(),
            ctx: ctx.clone(),
            chain: (!chain.is_empty()).then_some(chain),
            tail: String::new(),
            dirty: false,
        }
    }

    pub fn feed(
        &mut self,
        text: &str,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> Result<(), Blocked> {
        let Some(chain) = self.chain.as_mut() else {
            return Ok(());
        };
        if text.is_empty() {
            return Ok(());
        }
        self.tail.push_str(text);
        if self.tail.len() > 2 * COMBINED_TAIL_BYTES {
            let mut cut = self.tail.len() - COMBINED_TAIL_BYTES;
            while !self.tail.is_char_boundary(cut) {
                cut += 1;
            }
            self.tail.drain(..cut);
        }
        self.dirty = true;
        let o = chain.feed(text);
        self.verdict(o.block, o.findings, shadow, tracker)
    }

    /// The raw text fields of a sanitized streamed choice, in scan order
    /// (empty when the scan is off).
    pub fn raw_texts(&self, c: &Map<String, Value>, chat: bool) -> Vec<String> {
        if self.chain.is_none() {
            return Vec::new();
        }
        let texts = if chat {
            match c.get("delta") {
                Some(Value::Object(d)) => message_texts(d),
                _ => Vec::new(),
            }
        } else {
            c.get("text").and_then(Value::as_str).into_iter().collect()
        };
        texts.into_iter().map(str::to_string).collect()
    }

    /// Re-scans the recent combined text with a fresh, finished chain so a
    /// match the long-lived chain still defers is seen before per-field
    /// text is flushed.
    pub fn checkpoint(
        &mut self,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> Result<(), Blocked> {
        if !self.dirty || self.chain.is_none() {
            return Ok(());
        }
        self.dirty = false;
        let mut start = self.tail.len().saturating_sub(COMBINED_TAIL_BYTES);
        while !self.tail.is_char_boundary(start) {
            start += 1;
        }
        let mut probe = InspectorChain::from_factories(&self.factories, &self.ctx);
        let mut o = probe.feed(&self.tail[start..]);
        if !o.block {
            let f = probe.finish();
            o.findings.extend(f.findings);
            o.block = f.block;
        }
        self.verdict(o.block, o.findings, shadow, tracker)
    }

    /// End of a complete (non-streamed) text: finishes the chain.
    pub fn finish(&mut self, shadow: bool, tracker: &mut ResponseTracker) -> Result<(), Blocked> {
        let Some(chain) = self.chain.as_mut() else {
            return Ok(());
        };
        let o = chain.finish();
        self.verdict(o.block, o.findings, shadow, tracker)
    }

    fn verdict(
        &mut self,
        block: bool,
        findings: Vec<Finding>,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> Result<(), Blocked> {
        if !block {
            // Alert/redaction findings are reported by the per-field chains.
            return Ok(());
        }
        self.chain = None;
        self.tail = String::new();
        tracker.findings.extend(findings);
        tracker.findings.push(Finding::deterministic(
            "shield.proxy",
            "response_cross_field_leak",
            Category::ProtocolViolation,
        ));
        tracker.blocked = true;
        if shadow {
            Ok(())
        } else {
            Err(Blocked)
        }
    }
}

/// Records a proxy-side protocol finding (the response is treated as blocked).
fn protocol_finding(tracker: &mut ResponseTracker, rule: &str) {
    tracker.findings.push(Finding::deterministic(
        "shield.proxy",
        rule.to_string(),
        Category::ProtocolViolation,
    ));
    tracker.blocked = true;
}

// ------------------------------------------------------------- sanitizing

fn retain_keys(m: &mut Map<String, Value>, allowed: &[&str]) {
    m.retain(|k, _| allowed.contains(&k.as_str()));
}

/// Shield-owned metadata of one response (RSP-2): the upstream `id`,
/// `object`, `created` and `model` are free text a compromised model server
/// could use as a side channel, so they are replaced. The id is stable for
/// the whole response (every chunk of a stream carries the same one).
#[derive(Debug, Clone)]
pub(crate) struct ResponseMeta {
    id: String,
    object: &'static str,
    created: i64,
    model: Option<String>,
}

impl ResponseMeta {
    pub fn new(endpoint: Endpoint, stream: bool, ctx: &InspectCtx) -> Self {
        let (prefix, object) = match (endpoint, stream) {
            (Endpoint::Completions, _) => ("cmpl", "text_completion"),
            (_, true) => ("chatcmpl", "chat.completion.chunk"),
            (_, false) => ("chatcmpl", "chat.completion"),
        };
        Self {
            id: format!("{prefix}-{}", ctx.request_id.simple()),
            object,
            created: chrono::Utc::now().timestamp(),
            model: ctx.model.clone(),
        }
    }

    /// Writes the Shield-owned fields into a top-level object.
    pub fn apply(&self, obj: &mut Map<String, Value>) {
        obj.insert("id".into(), Value::from(self.id.as_str()));
        obj.insert("object".into(), Value::from(self.object));
        obj.insert("created".into(), Value::from(self.created));
        match &self.model {
            Some(m) => {
                obj.insert("model".into(), Value::from(m.as_str()));
            }
            None => {
                obj.remove("model");
            }
        }
    }
}

const SERVICE_TIERS: &[&str] = &["auto", "default", "flex", "scale", "priority"];
const USAGE_KEYS: &[&str] = &["prompt_tokens", "completion_tokens", "total_tokens"];
const USAGE_DETAIL_KEYS: &[(&str, &[&str])] = &[
    ("prompt_tokens_details", &["cached_tokens", "audio_tokens"]),
    (
        "completion_tokens_details",
        &[
            "reasoning_tokens",
            "audio_tokens",
            "accepted_prediction_tokens",
            "rejected_prediction_tokens",
        ],
    ),
];

/// `fp_` followed by 1..=32 lowercase hex digits.
fn valid_fingerprint(s: &str) -> bool {
    s.strip_prefix("fp_").is_some_and(|h| {
        (1..=32).contains(&h.len()) && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn pick_counts(src: &Map<String, Value>, keys: &[&str]) -> Map<String, Value> {
    keys.iter()
        .filter_map(|k| {
            src.get(*k)
                .and_then(Value::as_u64)
                .map(|n| (k.to_string(), n.into()))
        })
        .collect()
}

/// Rebuilds `usage` from the known non-negative integer counters only, so
/// neither unknown key names nor non-numeric values reach the client.
pub(crate) fn rebuild_usage(v: &Value) -> Option<Value> {
    let src = v.as_object()?;
    let mut out = pick_counts(src, USAGE_KEYS);
    for (name, keys) in USAGE_DETAIL_KEYS {
        if let Some(Value::Object(d)) = src.get(*name) {
            let d = pick_counts(d, keys);
            if !d.is_empty() {
                out.insert(name.to_string(), Value::Object(d));
            }
        }
    }
    Some(Value::Object(out))
}

/// Rebuilds the top-level fields of a completion or chunk: Shield-owned
/// `id`/`object`/`created`/`model`, enum-checked `system_fingerprint` and
/// `service_tier`, numeric-only `usage`; everything else but `choices` is
/// dropped.
pub(crate) fn sanitize_top_level(obj: &mut Map<String, Value>, meta: &ResponseMeta) {
    retain_keys(obj, TOP_LEVEL_KEYS);
    meta.apply(obj);
    if !obj
        .get("system_fingerprint")
        .and_then(Value::as_str)
        .is_some_and(valid_fingerprint)
    {
        obj.remove("system_fingerprint");
    }
    if !obj
        .get("service_tier")
        .and_then(Value::as_str)
        .is_some_and(|t| SERVICE_TIERS.contains(&t))
    {
        obj.remove("service_tier");
    }
    match obj.get("usage") {
        None | Some(Value::Null) => {}
        Some(u) => match rebuild_usage(u) {
            Some(u) => {
                obj.insert("usage".into(), u);
            }
            None => {
                obj.remove("usage");
            }
        },
    }
    if !obj.get("choices").is_none_or(Value::is_array) {
        obj.remove("choices");
    }
}

// ------------------------------------------------------------- embeddings / models

/// Rebuilds an embeddings response from the allowlist (RSP-3): `object`,
/// `data[].{object,index,embedding}` where `embedding` is a number array or
/// a base64 string, Shield-owned `model` and numeric `usage`. `None` when
/// the body does not have that shape (the caller answers 502).
pub(crate) fn rebuild_embeddings(v: &Value, model: Option<&str>) -> Option<Value> {
    let src = v.as_object()?;
    let data = src.get("data")?.as_array()?;
    let mut out_data = Vec::with_capacity(data.len());
    for (pos, item) in data.iter().enumerate() {
        let item = item.as_object()?;
        let embedding = match item.get("embedding")? {
            Value::Array(xs) if xs.iter().all(Value::is_number) => Value::Array(xs.clone()),
            Value::String(b)
                if b.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')) =>
            {
                Value::String(b.clone())
            }
            _ => return None,
        };
        let index = match item.get("index") {
            None => pos as u64,
            Some(i) => i.as_u64()?,
        };
        let mut e = Map::new();
        e.insert("object".into(), Value::from("embedding"));
        e.insert("index".into(), Value::from(index));
        e.insert("embedding".into(), embedding);
        out_data.push(Value::Object(e));
    }
    let mut out = Map::new();
    out.insert("object".into(), Value::from("list"));
    out.insert("data".into(), Value::Array(out_data));
    if let Some(m) = model {
        out.insert("model".into(), Value::from(m));
    }
    if let Some(u) = src.get("usage").and_then(rebuild_usage) {
        out.insert("usage".into(), u);
    }
    Some(Value::Object(out))
}

/// Model id / owner charset of a rebuilt `/v1/models` entry.
fn valid_model_token(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'+' | b'-')
        })
}

/// Rebuilds a `/v1/models` list (RSP-4): `{object:"list", data}` with
/// entries `{id, object:"model", created, owned_by}`. Entries whose `id` (or
/// a present `owned_by`) is outside `[A-Za-z0-9._:/@+-]{1,128}` are dropped.
/// `None` when the body is not a list object.
pub(crate) fn rebuild_models(v: &Value) -> Option<Value> {
    let data = v.as_object()?.get("data")?.as_array()?;
    let entries = data
        .iter()
        .filter_map(|m| {
            let m = m.as_object()?;
            let id = m.get("id")?.as_str().filter(|s| valid_model_token(s))?;
            let mut e = Map::new();
            e.insert("id".into(), Value::from(id));
            e.insert("object".into(), Value::from("model"));
            if let Some(c) = m.get("created").and_then(Value::as_u64) {
                e.insert("created".into(), Value::from(c));
            }
            match m.get("owned_by") {
                None | Some(Value::Null) => {}
                Some(Value::String(o)) if valid_model_token(o) => {
                    e.insert("owned_by".into(), Value::from(o.as_str()));
                }
                Some(_) => return None,
            }
            Some(Value::Object(e))
        })
        .collect();
    let mut out = Map::new();
    out.insert("object".into(), Value::from("list"));
    out.insert("data".into(), Value::Array(entries));
    Some(Value::Object(out))
}

/// Drops non-allowlisted choice fields and normalizes scalar ones.
pub(crate) fn sanitize_choice(
    c: &mut Map<String, Value>,
    endpoint: Endpoint,
    stream: bool,
    drop_logprobs: bool,
) {
    let allowed = match (endpoint, stream) {
        (Endpoint::Completions, _) => COMPLETION_CHOICE_KEYS,
        (_, true) => CHAT_STREAM_CHOICE_KEYS,
        (_, false) => CHAT_CHOICE_KEYS,
    };
    retain_keys(c, allowed);
    if drop_logprobs {
        c.remove("logprobs");
    }
    if !c.get("index").is_none_or(Value::is_u64) {
        c.remove("index");
    }
    // vLLM `stop_reason` may echo a stop string; keep token ids only.
    if !c
        .get("stop_reason")
        .is_none_or(|v| v.is_null() || v.is_number())
    {
        c.remove("stop_reason");
    }
    let finish_ok = c.get("finish_reason").is_none_or(|v| match v {
        Value::Null => true,
        Value::String(s) => s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
        _ => false,
    });
    if !finish_ok {
        c.insert("finish_reason".into(), Value::from("stop"));
    }
}

/// Drops non-allowlisted keys of a chat `delta`/`message` and of its nested
/// `function_call` / `tool_calls` objects; removes wrongly typed values.
pub(crate) fn sanitize_message(m: &mut Map<String, Value>) {
    retain_keys(m, MESSAGE_KEYS);
    if !m
        .get("role")
        .is_none_or(|r| r.as_str().is_some_and(|r| ROLES.contains(&r)))
    {
        m.remove("role");
    }
    for (name, _) in TEXT_FIELDS {
        if !m.get(*name).is_none_or(|v| v.is_string() || v.is_null()) {
            m.remove(*name);
        }
    }
    match m.get_mut("function_call") {
        Some(Value::Object(f)) => sanitize_function(f),
        Some(Value::Null) | None => {}
        Some(_) => {
            m.remove("function_call");
        }
    }
    match m.get_mut("tool_calls") {
        Some(Value::Array(calls)) => {
            calls.retain_mut(|tc| {
                let Value::Object(t) = tc else { return false };
                retain_keys(t, &["index", "id", "type", "function"]);
                if !t.get("index").is_none_or(Value::is_u64) {
                    t.remove("index");
                }
                if !t.get("id").is_none_or(Value::is_string) {
                    t.remove("id");
                }
                if t.get("type").is_some_and(|v| v != "function") {
                    t.remove("type");
                }
                match t.get_mut("function") {
                    Some(Value::Object(f)) => sanitize_function(f),
                    None => {}
                    Some(_) => {
                        t.remove("function");
                    }
                }
                true
            });
        }
        Some(Value::Null) | None => {}
        Some(_) => {
            m.remove("tool_calls");
        }
    }
}

fn sanitize_function(f: &mut Map<String, Value>) {
    retain_keys(f, &["name", "arguments"]);
    if !f.get("name").is_none_or(Value::is_string) {
        f.remove("name");
    }
    match f.get("arguments") {
        None | Some(Value::String(_)) => {}
        // Some servers emit arguments as a JSON object; the spec says string.
        Some(other) => {
            let s = other.to_string();
            f.insert("arguments".into(), Value::String(s));
        }
    }
}

/// Whether any response-side inspection runs (inspectors, moderators, tool
/// guard or loop breaker). When it does, a generation body that is not a
/// completion object is refused instead of forwarded uninspected.
pub(crate) fn inspection_active(state: &AppState) -> bool {
    let cfg = state.config();
    !state.registry().response_inspectors.is_empty()
        || !state.registry().response_moderators.is_empty()
        || cfg.tool_guard.enabled
        || cfg.stream.loop_breaker.action != shield_config::GuardAction::Off
}

/// Whether `logprobs` must be removed from responses (see module docs).
pub(crate) fn drop_logprobs(state: &AppState) -> bool {
    state.config().inbound.params.strip_response_logprobs
        || !state.registry().response_inspectors.is_empty()
        || !state.registry().response_moderators.is_empty()
}

// ------------------------------------------------------------- tracker

#[derive(Debug, Default)]
pub(crate) struct ResponseTracker {
    pub findings: Vec<Finding>,
    pub blocked: bool,
    published: bool,
    /// Minimum severity of the response event (e.g. a decoy tool call).
    severity_floor: Severity,
}

impl ResponseTracker {
    pub fn raise_severity(&mut self, s: Severity) {
        self.severity_floor = self.severity_floor.max(s);
    }

    /// Builds the response event once (if anything was found). `redacted`
    /// tells whether any inspected text was rewritten.
    pub fn take_event(&mut self, ctx: &InspectCtx, redacted: bool) -> Option<SecurityEvent> {
        if self.published || self.findings.is_empty() {
            return None;
        }
        self.published = true;
        let redacted = !ctx.shadow && redacted;
        let (kind, action) = if self.blocked {
            (
                EventKind::ResponseBlocked,
                Action::Block {
                    reason: "response_inspector".into(),
                },
            )
        } else if redacted {
            let spans = self
                .findings
                .iter()
                .filter_map(|f| f.span.clone())
                .collect();
            (EventKind::ResponseRedacted, Action::Redact(spans))
        } else {
            (EventKind::ResponseAlert, Action::AllowWithAlert)
        };
        let findings: Vec<Finding> = std::mem::take(&mut self.findings)
            .into_iter()
            .map(|f| f.with_stage(ctx.stage))
            .collect();
        let severity = severity_for(&findings, &action).max(self.severity_floor);
        Some(
            SecurityEvent::new(kind, ctx.source.clone(), ctx.stage, action)
                .with_severity(severity)
                .with_request(ctx.request_id, ctx.path.clone())
                .with_model(ctx.model.clone())
                .with_findings(findings)
                .with_shadow(ctx.shadow),
        )
    }
}

// ------------------------------------------------------------- non-stream

/// Inspects every text field of a non-streamed chat message in place.
fn inspect_message(
    st: &mut ChoiceState,
    m: &mut Map<String, Value>,
    shadow: bool,
    tracker: &mut ResponseTracker,
) -> Result<(), Blocked> {
    for (name, key) in TEXT_FIELDS {
        if let Some(Value::String(s)) = m.get_mut(*name) {
            *s = st.whole(*key, s, shadow, tracker)?;
        }
    }
    if let Some(Value::Object(f)) = m.get_mut("function_call") {
        if let Some(Value::String(n)) = f.get("name") {
            st.ident(IdentKey::FunctionCallName, n, shadow, tracker)?;
        }
        if let Some(Value::String(a)) = f.get_mut("arguments") {
            *a = st.whole(FieldKey::FunctionCallArgs, a, shadow, tracker)?;
        }
    }
    if let Some(Value::Array(calls)) = m.get_mut("tool_calls") {
        for (pos, tc) in calls.iter_mut().enumerate() {
            let Value::Object(t) = tc else { continue };
            let i = pos as u64;
            if let Some(Value::String(id)) = t.get("id") {
                st.ident(IdentKey::ToolId(i), id, shadow, tracker)?;
            }
            if let Some(Value::Object(f)) = t.get_mut("function") {
                if let Some(Value::String(n)) = f.get("name") {
                    st.ident(IdentKey::ToolName(i), n, shadow, tracker)?;
                }
                if let Some(Value::String(a)) = f.get_mut("arguments") {
                    *a = st.whole(FieldKey::ToolArgs(i), a, shadow, tracker)?;
                }
            }
        }
    }
    Ok(())
}

/// Raw text fields of a sanitized non-streamed choice, in the order the
/// cross-field scan reads them.
fn raw_choice_text(endpoint: Endpoint, c: &Map<String, Value>) -> Vec<String> {
    match endpoint {
        Endpoint::Completions => c
            .get("text")
            .and_then(Value::as_str)
            .map(|t| vec![t.to_string()])
            .unwrap_or_default(),
        _ => match c.get("message") {
            Some(Value::Object(m)) => message_texts(m).into_iter().map(str::to_string).collect(),
            _ => Vec::new(),
        },
    }
}

/// Text fields of a chat `message` / `delta` in cross-field scan order:
/// reasoning, content, refusal, function call and tool call arguments by
/// position. Tool names and call ids are left out: they are inspected whole
/// on their own (any finding blocks), and interleaving them would break up
/// a secret split across the arguments of consecutive calls.
fn message_texts(m: &Map<String, Value>) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for name in ["reasoning_content", "reasoning", "content", "refusal"] {
        if let Some(Value::String(t)) = m.get(name) {
            out.push(t);
        }
    }
    fn args(f: Option<&Value>) -> Option<&str> {
        f.and_then(|f| f.get("arguments")).and_then(Value::as_str)
    }
    out.extend(args(m.get("function_call")));
    if let Some(Value::Array(calls)) = m.get("tool_calls") {
        out.extend(calls.iter().filter_map(|t| args(t.get("function"))));
    }
    out
}

/// Visible text of a (non-streamed) choice for the response moderators.
fn moderated_text(endpoint: Endpoint, c: &Map<String, Value>) -> String {
    let mut out = String::new();
    match endpoint {
        Endpoint::Completions => {
            if let Some(Value::String(t)) = c.get("text") {
                out.push_str(t);
            }
        }
        _ => {
            if let Some(Value::Object(m)) = c.get("message") {
                for name in ["reasoning_content", "reasoning", "content", "refusal"] {
                    if let Some(Value::String(t)) = m.get(name) {
                        out.push_str(t);
                    }
                }
            }
        }
    }
    out
}

/// Replaces a blocked choice with the blocked message.
fn block_choice(endpoint: Endpoint, c: &mut Map<String, Value>) {
    match endpoint {
        Endpoint::Completions => {
            c.insert("text".into(), Value::from(RESPONSE_BLOCKED_MESSAGE));
        }
        _ => {
            // Replace the whole message: tool calls, reasoning etc.
            // of a blocked choice must not leak either.
            let mut m = Map::new();
            m.insert("role".into(), Value::from("assistant"));
            m.insert("content".into(), Value::from(RESPONSE_BLOCKED_MESSAGE));
            c.insert("message".into(), Value::Object(m));
        }
    }
    c.insert("finish_reason".into(), Value::from("content_filter"));
}

/// The upstream body is not a completion object and must not be forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

/// Inspects a non-streaming completion body in place. Fails when inspection
/// is active and the body is not an object with a `choices` array: such a
/// body carries nothing the inspectors would look at, so forwarding it would
/// bypass them (RSP-1).
pub(crate) async fn inspect_json_response(
    state: &AppState,
    endpoint: Endpoint,
    ctx: &InspectCtx,
    body: &mut Value,
) -> Result<(), Malformed> {
    let drop_lp = drop_logprobs(state);
    let factories = &state.registry().response_inspectors;
    let ctx = ctx.with_stage(Stage::ResponseFinal);
    let moderation = Moderation::for_request(state, &ctx);
    let tool_policy = ToolPolicy::new(&state.config().tool_guard, &ctx);
    let mut tracker = ResponseTracker::default();
    let mut redacted = false;

    let well_formed = body
        .as_object()
        .is_some_and(|o| o.get("choices").is_some_and(Value::is_array));
    if !well_formed {
        if !inspection_active(state) {
            if let Some(obj) = body.as_object_mut() {
                sanitize_top_level(obj, &ResponseMeta::new(endpoint, false, &ctx));
            }
            return Ok(());
        }
        protocol_finding(&mut tracker, "response_malformed_body");
        if let Some(ev) = tracker.take_event(&ctx, false) {
            state.registry().publish(&ev).await;
        }
        return Err(Malformed);
    }
    let obj = body.as_object_mut().expect("checked above");
    sanitize_top_level(obj, &ResponseMeta::new(endpoint, false, &ctx));
    let choices = obj
        .get_mut("choices")
        .and_then(Value::as_array_mut)
        .expect("checked above");
    choices.retain(Value::is_object);
    // (position, index, moderated text) of choices that were not blocked.
    let mut to_moderate: Vec<(usize, u64, String)> = Vec::new();
    // (position, raw text fields) for the cross-field scan.
    let mut raw: Vec<(usize, Vec<String>)> = Vec::new();
    let mut blocked_pos: Vec<usize> = Vec::new();
    for (pos, choice) in choices.iter_mut().enumerate() {
        let Some(c) = choice.as_object_mut() else {
            continue;
        };
        sanitize_choice(c, endpoint, false, drop_lp);
        if endpoint != Endpoint::Completions {
            match c.get_mut("message") {
                Some(Value::Object(m)) => sanitize_message(m),
                Some(_) => {
                    c.remove("message");
                }
                None => {}
            }
        } else if !c.get("text").is_none_or(Value::is_string) {
            c.remove("text");
        }
        let index = c.get("index").and_then(Value::as_u64).unwrap_or(pos as u64);
        // Raw text for the cross-field scan, taken before per-field masking.
        if !factories.is_empty() {
            raw.push((pos, raw_choice_text(endpoint, c)));
        }
        let mut res = Ok(());
        if !factories.is_empty() {
            let mut cctx = ctx.clone();
            cctx.message_index = Some(index as usize);
            let mut st = ChoiceState::new(factories, &cctx);
            if !st.is_passthrough() {
                res = match endpoint {
                    Endpoint::Completions => match c.get_mut("text") {
                        Some(Value::String(t)) => st
                            .whole(FieldKey::Content, t, ctx.shadow, &mut tracker)
                            .map(|out| *t = out),
                        _ => Ok(()),
                    },
                    _ => match c.get_mut("message") {
                        Some(Value::Object(m)) => {
                            inspect_message(&mut st, m, ctx.shadow, &mut tracker)
                        }
                        _ => Ok(()),
                    },
                };
                redacted |= st.redacted();
            }
        }
        if let (Ok(()), Some(p), Some(Value::Object(m))) = (&res, &tool_policy, c.get("message")) {
            let mut v = Vec::new();
            p.check_message(m, &mut v);
            res = toolguard::apply(v, ctx.shadow, &mut tracker);
        }
        if res.is_ok() {
            if let Some(mut det) = LoopDetector::new(&state.config().stream.loop_breaker) {
                res = det.check(&moderated_text(endpoint, c), ctx.shadow, &mut tracker);
            }
        }
        if res.is_err() {
            tracker.blocked = true;
            blocked_pos.push(pos);
            block_choice(endpoint, c);
        } else if moderation.is_some() {
            to_moderate.push((pos, index, moderated_text(endpoint, c)));
        }
    }

    // Cross-field / cross-choice scan (RSP-7) of the choices still served.
    if !raw.is_empty() {
        let mut combined = CombinedScan::new(factories, &ctx);
        let mut res = Ok(());
        for (_, texts) in raw.iter().filter(|(p, _)| !blocked_pos.contains(p)) {
            for t in texts {
                res = res.and_then(|()| combined.feed(t, ctx.shadow, &mut tracker));
            }
        }
        res = res.and_then(|()| combined.finish(ctx.shadow, &mut tracker));
        if res.is_err() {
            for (pos, _) in &raw {
                if let Some(c) = choices[*pos].as_object_mut() {
                    block_choice(endpoint, c);
                }
            }
            blocked_pos.extend(raw.iter().map(|(p, _)| *p));
            to_moderate.clear();
        }
    }

    if let Some(m) = &moderation {
        let texts = to_moderate
            .iter()
            .map(|(_, i, t)| (*i, t.clone()))
            .collect();
        let blocked = m.moderate_final(state, &ctx, texts, &mut tracker).await;
        for (pos, index, _) in &to_moderate {
            if blocked.contains(index) {
                if let Some(c) = choices[*pos].as_object_mut() {
                    block_choice(endpoint, c);
                }
            }
        }
    }

    if let Some(ev) = tracker.take_event(&ctx, redacted) {
        state.registry().publish(&ev).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_core::{InspectOutcome, ResponseInspector, Source};
    use std::net::{IpAddr, Ipv4Addr};

    /// Like a coalescing DLP chain: only judges the text at `finish`.
    struct FinishOnly(String);

    impl ResponseInspector for FinishOnly {
        fn feed(&mut self, chunk: &str) -> InspectOutcome {
            self.0.push_str(chunk);
            InspectOutcome::default()
        }
        fn finish(&mut self) -> InspectOutcome {
            if self.0.contains("CANARY-7f3a9") {
                return InspectOutcome::blocked(vec![Finding::deterministic(
                    "t",
                    "canary",
                    Category::Canary,
                )]);
            }
            InspectOutcome::pass(std::mem::take(&mut self.0))
        }
    }

    struct FinishOnlyFactory;

    impl ResponseInspectorFactory for FinishOnlyFactory {
        fn id(&self) -> &'static str {
            "t"
        }
        fn create(&self, _ctx: &InspectCtx) -> Option<Box<dyn ResponseInspector>> {
            Some(Box::new(FinishOnly(String::new())))
        }
    }

    fn ctx() -> InspectCtx {
        InspectCtx::new(
            uuid::Uuid::nil(),
            Source::from_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Stage::ResponseChunk,
            "/v1/chat/completions",
        )
    }

    /// RSP-7: a match the long-lived combined chain still defers is caught
    /// by the checkpoint taken before per-field text is flushed.
    #[test]
    fn combined_checkpoint_catches_deferred_cross_field_match() {
        let factories: Vec<Arc<dyn ResponseInspectorFactory>> = vec![Arc::new(FinishOnlyFactory)];
        let mut scan = CombinedScan::new(&factories, &ctx());
        let mut tracker = ResponseTracker::default();
        let reasoning = json_map(serde_json::json!({"reasoning_content":"x CANARY-7f"}));
        for t in scan.raw_texts(&reasoning, true) {
            scan.feed(&t, false, &mut tracker).unwrap();
        }
        let content = json_map(serde_json::json!({"delta":{"content":"3a9 y"}}));
        for t in scan.raw_texts(&content, true) {
            scan.feed(&t, false, &mut tracker).unwrap();
        }
        assert_eq!(scan.checkpoint(false, &mut tracker), Err(Blocked));
        assert!(tracker.blocked);
        assert!(tracker
            .findings
            .iter()
            .any(|f| f.rule_id == "response_cross_field_leak"));
    }

    fn json_map(v: Value) -> Map<String, Value> {
        // `raw_texts` reads `delta` of a choice; wrap bare deltas.
        let m = v.as_object().unwrap().clone();
        if m.contains_key("delta") {
            m
        } else {
            let mut c = Map::new();
            c.insert("delta".into(), Value::Object(m));
            c
        }
    }
}
