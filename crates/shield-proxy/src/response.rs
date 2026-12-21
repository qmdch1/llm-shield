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

use crate::moderation::Moderation;
use crate::request::Endpoint;
use crate::state::AppState;
use crate::stream_shape::LoopDetector;
use crate::toolguard::{self, ToolPolicy};

/// Upper bound for an accumulated identifier field (tool name / call id).
const MAX_IDENT_BYTES: usize = 4096;
/// Tool calls one choice may carry. Each has its own inspector chain and
/// identifier state, so an upstream that opens more is refused instead of
/// growing them without limit (`response_too_many_tool_calls`). Parallel
/// tool calls of real models come in tens. (A constant; a configuration
/// key would be `stream.max_tool_calls_per_choice`.)
pub(crate) const MAX_TOOL_CALLS: usize = 1024;
/// Choices one streamed response may carry (each has its own inspection
/// state; `response_too_many_choices`). Requests ask for a few (`n`), a
/// Responses API stream has one per output item.
pub(crate) const MAX_STREAM_CHOICES: usize = 1024;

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

/// `InspectCtx::role` of the chains fed tool-call / function-call
/// arguments: code for a program, never rendered, so DLP reports instead of
/// rewriting them (same value as `shield_dlp::ROLE_TOOL_ARGUMENTS`).
pub(crate) const ROLE_TOOL_ARGUMENTS: &str = "tool_arguments";
/// `InspectCtx::role` of the cross-field scan: joined fields are never
/// rendered as one document, only its blocks count (same value as
/// `shield_dlp::ROLE_COMBINED`).
pub(crate) const ROLE_COMBINED: &str = "combined";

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
    /// Tool-call indices seen (at most [`MAX_TOOL_CALLS`]).
    tool_calls: std::collections::BTreeSet<u64>,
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
            tool_calls: std::collections::BTreeSet::new(),
            finished: false,
        }
    }

    /// Admits tool call `i` of this choice: a call beyond
    /// [`MAX_TOOL_CALLS`] refuses the response, in every mode (a bound on
    /// Shield's own state, not an inspection result).
    pub fn admit_tool_call(
        &mut self,
        i: u64,
        tracker: &mut ResponseTracker,
    ) -> Result<(), Blocked> {
        if self.tool_calls.contains(&i) {
            return Ok(());
        }
        if self.tool_calls.len() >= MAX_TOOL_CALLS {
            protocol_finding(tracker, "response_too_many_tool_calls");
            return Err(Blocked);
        }
        self.tool_calls.insert(i);
        Ok(())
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
        if let FieldKey::ToolArgs(i) = key {
            self.admit_tool_call(i, tracker)?;
        }
        let ci = self.fields.entry(key).or_insert_with(|| match key {
            // Tool-call arguments are code for a program, never rendered:
            // DLP keeps them intact (alert instead of rewrite).
            FieldKey::ToolArgs(_) | FieldKey::FunctionCallArgs => {
                let mut ctx = self.ctx.clone();
                ctx.role = Some(ROLE_TOOL_ARGUMENTS.into());
                ChoiceInspect::new(&self.factories, &ctx)
            }
            _ => ChoiceInspect::new(&self.factories, &self.ctx),
        });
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
        if let IdentKey::ToolName(i) | IdentKey::ToolId(i) = key {
            self.admit_tool_call(i, tracker)?;
        }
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
        // Joined fields are never rendered as one document; only blocks of
        // this scan count. Checkpoint chains reuse this context.
        let mut ctx = ctx.clone();
        ctx.role = Some(ROLE_COMBINED.into());
        let chain = InspectorChain::from_factories(factories, &ctx);
        Self {
            factories: factories.to_vec(),
            ctx,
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
pub(crate) fn protocol_finding(tracker: &mut ResponseTracker, rule: &str) {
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
            created: shield_core::datetime::UtcDateTime::now().unix_timestamp(),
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
///
/// The body is parsed straight into typed values (16-byte numbers instead
/// of 32-byte `Value`s, unknown fields skipped without being built), the
/// raw body is released before the output is written, and vectors are
/// moved, not copied: a large batch costs about 2.5x its body size at the
/// peak instead of ~8x. Also returns `usage.total_tokens` for the quota.
pub(crate) fn rebuild_embeddings(
    body: bytes::Bytes,
    model: Option<&str>,
) -> Option<(Vec<u8>, Option<u64>)> {
    let parsed: EmbeddingsIn = serde_json::from_slice(&body).ok()?;
    let len = body.len();
    drop(body);
    let mut data = Vec::with_capacity(parsed.data.len());
    for (pos, item) in parsed.data.into_iter().enumerate() {
        if let Embedding::Base64(b) = &item.embedding {
            if !b
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
            {
                return None;
            }
        }
        data.push(EmbeddingOut {
            object: "embedding",
            index: item.index.unwrap_or(pos as u64),
            embedding: item.embedding,
        });
    }
    let usage = parsed.usage.as_ref().and_then(rebuild_usage);
    let total = usage
        .as_ref()
        .and_then(|u| u.get("total_tokens"))
        .and_then(Value::as_u64);
    let out = EmbeddingsOut {
        object: "list",
        data,
        model,
        usage,
    };
    let mut buf = Vec::with_capacity(len);
    serde_json::to_writer(&mut buf, &out).ok()?;
    Some((buf, total))
}

#[derive(serde::Deserialize)]
struct EmbeddingsIn {
    data: Vec<EmbeddingIn>,
    #[serde(default)]
    usage: Option<Value>,
}

#[derive(serde::Deserialize)]
struct EmbeddingIn {
    embedding: Embedding,
    /// A present `index` must be a non-negative integer (`null` too is
    /// refused); a missing one is the position.
    #[serde(default, deserialize_with = "present_index")]
    index: Option<u64>,
}

fn present_index<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    <u64 as serde::Deserialize>::deserialize(d).map(Some)
}

/// An embedding vector: numbers (kept exactly as `serde_json` would) or a
/// base64 string (`encoding_format: base64`).
#[derive(serde::Serialize)]
#[serde(untagged)]
enum Embedding {
    Numbers(Vec<serde_json::Number>),
    Base64(String),
}

impl<'de> serde::Deserialize<'de> for Embedding {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Embedding;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a number array or a base64 string")
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Embedding, E> {
                Ok(Embedding::Base64(s.to_string()))
            }
            fn visit_string<E: serde::de::Error>(self, s: String) -> Result<Embedding, E> {
                Ok(Embedding::Base64(s))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Embedding, A::Error> {
                let mut v = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(1 << 16));
                while let Some(n) = seq.next_element::<serde_json::Number>()? {
                    v.push(n);
                }
                Ok(Embedding::Numbers(v))
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(serde::Serialize)]
struct EmbeddingsOut<'a> {
    object: &'static str,
    data: Vec<EmbeddingOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<Value>,
}

#[derive(serde::Serialize)]
struct EmbeddingOut {
    object: &'static str,
    index: u64,
    embedding: Embedding,
}

// ------------------------------------------------------------- upstream errors

/// The parts of an upstream error body Shield looks at. Formats seen in
/// the wild: OpenAI / newer vLLM `{"error":{"message","type","code"}}`
/// (vLLM and llama.cpp put the HTTP status, an integer, in `code`), older
/// vLLM `{"object":"error","message","code":400}`, Ollama and TGI
/// `{"error":"text"}`, FastAPI `{"detail":"text"}`, and plain text.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct UpstreamErrorBody {
    pub message: Option<String>,
    /// String `code` (`context_length_exceeded`, `model_not_found`, ...).
    pub code: Option<String>,
    /// Integer `code` (or a numeric string).
    pub int_code: Option<i64>,
    /// `type` / `error_type`.
    pub kind: Option<String>,
}

impl UpstreamErrorBody {
    pub fn from_bytes(b: &[u8]) -> Self {
        match serde_json::from_slice::<Value>(b) {
            Ok(v) => Self::from_value(&v),
            Err(_) => Self {
                message: std::str::from_utf8(b)
                    .ok()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_string),
                ..Self::default()
            },
        }
    }

    pub fn from_value(v: &Value) -> Self {
        let err = v.get("error");
        let obj = err.and_then(Value::as_object);
        let pick = |key: &str| obj.and_then(|o| o.get(key)).or_else(|| v.get(key));
        let message = obj
            .and_then(|o| o.get("message"))
            .and_then(Value::as_str)
            .or_else(|| err.and_then(Value::as_str))
            .or_else(|| v.get("message").and_then(Value::as_str))
            .or_else(|| v.get("detail").and_then(Value::as_str))
            .map(str::to_string);
        let (code, int_code) = match pick("code") {
            Some(Value::String(s)) => match s.trim().parse::<i64>() {
                Ok(n) => (None, Some(n)),
                Err(_) => (Some(s.clone()), None),
            },
            Some(Value::Number(n)) => (None, n.as_i64()),
            _ => (None, None),
        };
        let kind = pick("type")
            .or_else(|| v.get("error_type"))
            .and_then(Value::as_str)
            .map(str::to_string);
        Self {
            message,
            code,
            int_code,
            kind,
        }
    }

    fn message_lc(&self) -> String {
        self.message.as_deref().unwrap_or("").to_ascii_lowercase()
    }

    /// The request did not fit the model's context (any server's wording).
    pub fn context_length(&self) -> bool {
        if self.code.as_deref() == Some("context_length_exceeded")
            || self
                .kind
                .as_deref()
                .is_some_and(|k| k.to_ascii_lowercase().contains("context"))
        {
            return true;
        }
        let m = self.message_lc();
        m.contains("context length")
            || m.contains("context window")
            || m.contains("context size")
            || m.contains("context_length")
            || (m.contains("token")
                && ["exceed", "too long", "too large", "too many", "must be <="]
                    .iter()
                    .any(|w| m.contains(w)))
    }

    /// The error is about the requested model (not a missing route).
    pub fn names_model(&self) -> bool {
        if self.code.as_deref() == Some("model_not_found") {
            return true;
        }
        let m = self.message_lc();
        m.contains("model")
            && [
                "not found",
                "does not exist",
                "not exist",
                "no such",
                "unknown",
                "not available",
                "not loaded",
                "not served",
                "invalid model",
                "try pulling",
            ]
            .iter()
            .any(|w| m.contains(w))
    }
}

/// Longest upstream error message passed to a client.
const MAX_CLIENT_MESSAGE: usize = 512;
/// Longest quoted span (`'...'`, `"..."`, `` `...` ``) in a passed message:
/// a model name fits, a prompt excerpt does not.
const MAX_QUOTED: usize = 64;
/// Longest single token (keys, hashes and blobs are longer).
const MAX_TOKEN: usize = 48;

/// An upstream error message cleaned for a client, or `None` when it must
/// not be shown. Upstream error text skips the normal response path, and
/// servers put prompt excerpts, model paths, hostnames and validation dumps
/// into it (D111), so only short single-line messages without anything
/// that looks like a path, URL, address, host name, file name, long
/// quoted excerpt or opaque token pass. The caller also runs the response
/// DLP over the result ([`passes_response_dlp`]).
pub(crate) fn client_safe_message(raw: &str) -> Option<String> {
    let msg = raw.trim();
    if msg.is_empty() || msg.len() > MAX_CLIENT_MESSAGE {
        return None;
    }
    // Multi-line text is a traceback or a validation dump.
    if msg.chars().any(|c| c.is_control()) {
        return None;
    }
    let lc = msg.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "://",
        "\\",
        "~/",
        "input_value",
        "input=",
        "traceback",
        "file \"",
        "exception:",
        "stack",
    ];
    if MARKERS.iter().any(|m| lc.contains(m)) {
        return None;
    }
    // Markup (`<html>`, `</`, `<!`), but not `<= 4096`.
    let b = msg.as_bytes();
    if b.windows(2)
        .any(|w| w[0] == b'<' && (w[1].is_ascii_alphabetic() || matches!(w[1], b'/' | b'!')))
    {
        return None;
    }
    if quoted_spans(msg).any(|q| q.chars().count() > MAX_QUOTED) {
        return None;
    }
    if msg.split_whitespace().any(unsafe_token) {
        return None;
    }
    Some(msg.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Contents of quoted spans.
fn quoted_spans(msg: &str) -> impl Iterator<Item = &str> {
    let mut rest = msg;
    std::iter::from_fn(move || loop {
        let start = rest.find(['\'', '"', '`'])?;
        let q = rest[start..].chars().next()?;
        let after = &rest[start + 1..];
        // An apostrophe inside a word ("model's") opens nothing.
        let prev = rest[..start].chars().next_back();
        if q == '\'' && prev.is_some_and(char::is_alphanumeric) {
            rest = after;
            continue;
        }
        match after.find(q) {
            Some(end) => {
                rest = &after[end + 1..];
                return Some(&after[..end]);
            }
            None => {
                rest = "";
                return Some(after);
            }
        }
    })
}

/// A whitespace-separated token that looks like a path, address, host or
/// file name, or an opaque blob.
fn unsafe_token(raw: &str) -> bool {
    const EDGE: &[char] = &[
        '.', ',', ';', ':', '!', '?', '(', ')', '[', ']', '{', '}', '\'', '"', '`',
    ];
    let t = raw.trim_matches(EDGE);
    if t.is_empty() {
        return false;
    }
    if t.chars().count() > MAX_TOKEN {
        return true;
    }
    // Absolute path, or a relative one with several components.
    if raw.trim_start_matches(EDGE).starts_with('/') || t.matches('/').count() >= 2 {
        return true;
    }
    // IPv4 address (optionally with a port).
    let host = t.split(':').next().unwrap_or(t);
    let quads: Vec<&str> = host.split('.').collect();
    if quads.len() == 4
        && quads
            .iter()
            .all(|q| !q.is_empty() && q.bytes().all(|c| c.is_ascii_digit()))
    {
        return true;
    }
    // IPv6 address.
    if t.matches(':').count() >= 2
        && t.bytes()
            .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
    {
        return true;
    }
    // host:port
    if let Some((h, port)) = t.rsplit_once(':') {
        if !h.is_empty()
            && (1..=5).contains(&port.len())
            && port.bytes().all(|c| c.is_ascii_digit())
            && h.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        {
            return true;
        }
    }
    // Host or file name: dotted labels ending in an alphabetic label of 2+
    // letters, with a letter before it (`gpu-3.corp`, `config.json`, but
    // not `Llama-3.1-8B`, `3.5` or `e.g`).
    let t = t.rsplit('/').next().unwrap_or(t);
    let labels: Vec<&str> = t.split('.').collect();
    if labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
    {
        let last = labels[labels.len() - 1];
        if last.len() >= 2
            && last.bytes().all(|c| c.is_ascii_alphabetic())
            && labels[..labels.len() - 1]
                .iter()
                .any(|l| l.bytes().any(|c| c.is_ascii_alphabetic()))
        {
            return true;
        }
    }
    false
}

/// Whether `text` passes the response inspectors unchanged and without any
/// finding (a message the DLP would mask or block is not passed on).
pub(crate) fn passes_response_dlp(state: &AppState, ctx: &InspectCtx, text: &str) -> bool {
    let factories = &state.registry().response_inspectors;
    if factories.is_empty() {
        return true;
    }
    let ctx = ctx.with_stage(Stage::ResponseFinal);
    let mut chain = InspectorChain::from_factories(factories, &ctx);
    let o = chain.feed(text);
    if o.block || !o.findings.is_empty() {
        return false;
    }
    let mut out = o.emit_text;
    let f = chain.finish();
    if f.block || !f.findings.is_empty() {
        return false;
    }
    out.push_str(&f.emit_text);
    out == text
}

/// Inspects a short identifier-like text the client gets whole outside the
/// chat view (a function call's tool `namespace`): like a tool name
/// ([`ChoiceState::ident`]), a finding that would mask or block it blocks
/// the response; alert findings are recorded in `tracker`. In shadow mode
/// it never blocks.
pub(crate) fn inspect_identifier(
    state: &AppState,
    ctx: &InspectCtx,
    text: &str,
    tracker: &mut ResponseTracker,
) -> Result<(), Blocked> {
    let factories = &state.registry().response_inspectors;
    if factories.is_empty() || text.is_empty() {
        return Ok(());
    }
    let mut st = ChoiceState::new(factories, ctx);
    if st.is_passthrough() {
        return Ok(());
    }
    st.ident(IdentKey::FunctionCallName, text, ctx.shadow, tracker)
}

/// [`client_safe_message`] + [`passes_response_dlp`].
pub(crate) fn upstream_message_for_client(
    state: &AppState,
    ctx: &InspectCtx,
    raw: Option<&str>,
) -> Option<String> {
    let msg = client_safe_message(raw?)?;
    passes_response_dlp(state, ctx, &msg).then_some(msg)
}

/// An OpenAI-style error event body (`data: {"error": ...}`): SDKs raise
/// it instead of treating the stream as complete.
pub(crate) fn error_event(message: &str, kind: &str, code: &str) -> Value {
    serde_json::json!({
        "error": {"message": message, "type": kind, "param": null, "code": code}
    })
}

/// The client error event for an `error` event sent by the upstream in a
/// stream: a known code and, when safe, the upstream message.
pub(crate) fn upstream_stream_error(state: &AppState, ctx: &InspectCtx, chunk: &Value) -> Value {
    let info = UpstreamErrorBody::from_value(chunk);
    let message = upstream_message_for_client(state, ctx, info.message.as_deref());
    let client_side = info.int_code.is_some_and(|c| (400..500).contains(&c));
    let (kind, code, default) = if info.context_length() {
        (
            "invalid_request_error",
            "context_length_exceeded",
            "The request exceeds the model's context length.",
        )
    } else if client_side {
        (
            "invalid_request_error",
            "upstream_rejected",
            "The model server rejected the request.",
        )
    } else {
        (
            "server_error",
            "upstream_error",
            "The model server reported an error during generation.",
        )
    };
    error_event(message.as_deref().unwrap_or(default), kind, code)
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

/// Findings listed in one response event (the first of every rule are
/// always kept, see [`ResponseTracker::bound`]).
pub(crate) const MAX_EVENT_FINDINGS: usize = 32;

#[derive(Debug, Default)]
pub(crate) struct ResponseTracker {
    pub findings: Vec<Finding>,
    pub blocked: bool,
    published: bool,
    /// Minimum severity of the response event (e.g. a decoy tool call).
    severity_floor: Severity,
    /// Findings left out of the list by [`Self::bound`].
    cut: usize,
}

impl ResponseTracker {
    pub fn raise_severity(&mut self, s: Severity) {
        self.severity_floor = self.severity_floor.max(s);
    }

    /// Keeps the findings list bounded while a long response is inspected
    /// (a stream of many masked values would otherwise grow it, and the
    /// event, with the answer): over twice [`MAX_EVENT_FINDINGS`] it is
    /// cut back to the first finding of every rule (so the event's kinds,
    /// categories and severity stay those of the whole response), its
    /// highest score, and the earliest others up to the limit.
    pub fn bound(&mut self) {
        if self.findings.len() > 2 * MAX_EVENT_FINDINGS {
            self.compact(MAX_EVENT_FINDINGS);
        }
    }

    fn compact(&mut self, limit: usize) {
        let n = self.findings.len();
        if n <= limit {
            return;
        }
        let mut keep = vec![false; n];
        let mut kept = 0;
        let mut rules: Vec<(&str, &str, &Category, shield_core::Method)> = Vec::new();
        for (i, f) in self.findings.iter().enumerate() {
            let key = (
                f.detector.as_str(),
                f.rule_id.as_str(),
                &f.category,
                f.method,
            );
            if !rules.contains(&key) {
                rules.push(key);
                keep[i] = true;
                kept += 1;
            }
        }
        if let Some((i, _)) = self
            .findings
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.score.total_cmp(&b.1.score).then(b.0.cmp(&a.0)))
        {
            if !keep[i] {
                keep[i] = true;
                kept += 1;
            }
        }
        for k in keep.iter_mut() {
            if kept >= limit {
                break;
            }
            if !*k {
                *k = true;
                kept += 1;
            }
        }
        let mut flags = keep.into_iter();
        self.findings.retain(|_| flags.next().unwrap_or(false));
        self.cut += n - self.findings.len();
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
        // Severity from every finding still held, before the final cut.
        let severity = severity_for(&self.findings, &action).max(self.severity_floor);
        self.compact(MAX_EVENT_FINDINGS);
        let findings: Vec<Finding> = std::mem::take(&mut self.findings)
            .into_iter()
            .map(|f| f.with_stage(ctx.stage))
            .collect();
        let mut ev = SecurityEvent::new(kind, ctx.source.clone(), ctx.stage, action)
            .with_severity(severity)
            .with_request(ctx.request_id, ctx.path.clone())
            .with_model(ctx.model.clone())
            .with_findings(findings)
            .with_shadow(ctx.shadow);
        if self.cut > 0 {
            ev.reason_text = Some(format!(
                "{} more findings of the same rules not listed",
                self.cut
            ));
        }
        Some(ev)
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

/// Replaces a blocked choice with the blocked notice (`notice`: the
/// configured `messages.response_blocked()`).
fn block_choice(endpoint: Endpoint, c: &mut Map<String, Value>, notice: &str) {
    match endpoint {
        Endpoint::Completions => {
            c.insert("text".into(), Value::from(notice));
        }
        _ => {
            // Replace the whole message: tool calls, reasoning etc.
            // of a blocked choice must not leak either.
            let mut m = Map::new();
            m.insert("role".into(), Value::from("assistant"));
            m.insert("content".into(), Value::from(notice));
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
    let tool_policy =
        ToolPolicy::with_cache(&state.config().tool_guard, &ctx, &state.inner.tool_policy);
    let mut tracker = ResponseTracker::default();
    let mut redacted = false;
    let notice = state.config().messages.response_blocked();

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
        if let (Ok(()), Some(p)) = (&res, &tool_policy) {
            let mut v = Vec::new();
            if endpoint == Endpoint::Completions {
                // No message and no calls: only the code in the answer.
                if let Some(Value::String(t)) = c.get("text") {
                    p.check_answer(t, &mut v);
                }
            } else if let Some(Value::Object(m)) = c.get("message") {
                p.check_message(m, &mut v);
            }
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
            block_choice(endpoint, c, &notice);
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
                    block_choice(endpoint, c, &notice);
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
                    block_choice(endpoint, c, &notice);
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

    /// A bounded findings list keeps what the event's kind and severity
    /// depend on: every rule (a late canary among thousands of masked
    /// values) and the highest score.
    #[test]
    fn tracker_bound_keeps_every_rule_and_the_top_score() {
        let mut t = ResponseTracker::default();
        for i in 0..5000 {
            t.findings.push(
                Finding::new(
                    "dlp",
                    "pii.email",
                    Category::Pii("email".into()),
                    shield_core::Method::Deterministic,
                    0.5,
                )
                .with_evidence(format!("{i}")),
            );
            if i == 4321 {
                t.findings
                    .push(Finding::deterministic("dlp", "canary", Category::Canary));
            }
            t.bound();
            assert!(t.findings.len() <= 2 * MAX_EVENT_FINDINGS + 1);
        }
        t.blocked = true;
        let ev = t.take_event(&ctx(), false).unwrap();
        assert!(ev.findings.len() <= MAX_EVENT_FINDINGS);
        assert!(ev.findings.iter().any(|f| f.category == Category::Canary));
        assert_eq!(ev.score, Some(1.0));
        assert_eq!(ev.severity, Severity::Critical);
        // The earliest ones stay, in order.
        assert_eq!(ev.findings[0].evidence, "0");
        assert!(ev.reason_text.unwrap().contains("not listed"));
        // A late higher score is kept (the event's score).
        let mut t = ResponseTracker::default();
        for i in 0..5000 {
            let score = if i == 4000 { 0.95 } else { 0.5 };
            t.findings.push(Finding::new(
                "m",
                "flagged",
                Category::Other("x".into()),
                shield_core::Method::Probabilistic,
                score,
            ));
            t.bound();
        }
        let ev = t.take_event(&ctx(), false).unwrap();
        assert_eq!(ev.score, Some(0.95));
        // Short lists are untouched.
        let mut t = ResponseTracker::default();
        t.findings
            .push(Finding::deterministic("dlp", "canary", Category::Canary));
        t.bound();
        let ev = t.take_event(&ctx(), false).unwrap();
        assert_eq!(ev.findings.len(), 1);
        assert_eq!(ev.reason_text, None);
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

/// Upstream error parsing / message safety and the typed embeddings
/// rebuild.
#[cfg(test)]
mod upstream_error_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn error_body_formats() {
        let b = |v: Value| UpstreamErrorBody::from_bytes(v.to_string().as_bytes());
        let e = b(json!({"error":{"message":"m1","type":"BadRequestError","code":400}}));
        assert_eq!(e.message.as_deref(), Some("m1"));
        assert_eq!((e.code, e.int_code), (None, Some(400)));
        assert_eq!(e.kind.as_deref(), Some("BadRequestError"));
        let e = b(json!({"object":"error","message":"m2","code":"400"}));
        assert_eq!((e.message.as_deref(), e.int_code), (Some("m2"), Some(400)));
        let e = b(json!({"error":{"message":"m3","code":"context_length_exceeded"}}));
        assert_eq!(e.code.as_deref(), Some("context_length_exceeded"));
        assert!(e.context_length());
        let e = b(json!({"error":"model \"x\" not found, try pulling it first"}));
        assert!(e.names_model());
        let e = b(json!({"detail":"Not Found"}));
        assert_eq!(e.message.as_deref(), Some("Not Found"));
        assert!(!e.names_model());
        let e = UpstreamErrorBody::from_bytes(b"404 page not found");
        assert_eq!(e.message.as_deref(), Some("404 page not found"));
        assert_eq!(
            UpstreamErrorBody::from_bytes(b""),
            UpstreamErrorBody::default()
        );
    }

    #[test]
    fn context_length_wordings() {
        for m in [
            "This model's maximum context length is 4096 tokens. However, you requested 5000 tokens.",
            "the input length exceeds the context length",
            "the request exceeds the available context size, try increasing it",
            "Input validation error: `inputs` tokens + `max_new_tokens` must be <= 4096",
            "'max_tokens' is too large: 9000",
        ] {
            let e = UpstreamErrorBody {
                message: Some(m.into()),
                ..Default::default()
            };
            assert!(e.context_length(), "{m}");
        }
        let e = UpstreamErrorBody {
            message: Some("temperature must be non-negative".into()),
            ..Default::default()
        };
        assert!(!e.context_length());
    }

    #[test]
    fn safe_messages_pass() {
        for m in [
            "This model's maximum context length is 4096 tokens. However, you requested 5000 \
             tokens (4000 in the messages, 1000 in the completion). Please reduce the length \
             of the messages or completion.",
            "'max_tokens' or 'max_completion_tokens' is too large: 1000. This model's maximum \
             context length is 4096 tokens and your request has 3500 input tokens (1000 > 4096 - 3500).",
            "The model `meta-llama/Llama-3.1-8B-Instruct` does not exist.",
            "model \"qwen2.5:7b\" not found, try pulling it first",
            "Input validation error: `inputs` tokens + `max_new_tokens` must be <= 4096. Given: 4000 `inputs` tokens and 200 `max_new_tokens`",
            "temperature must be non-negative, e.g. 0.7",
            "gpt-3.5-turbo is not served here",
        ] {
            assert!(client_safe_message(m).is_some(), "{m}");
        }
        assert_eq!(
            client_safe_message("  a   b ").as_deref(),
            Some("a b"),
            "whitespace collapsed"
        );
    }

    #[test]
    fn unsafe_messages_are_refused() {
        for m in [
            "",
            "prompt 'TOP SECRET PROMPT' too long for /models/llama-70b",
            "connect to http://10.1.2.3:8000 failed",
            "upstream 10.1.2.3 refused",
            "backend llm-gpu-03:8000 refused",
            "listening on fe80::1ff:fe23",
            "cannot reach vllm.corp.internal",
            "failed to load config.json",
            "weights at models/llama/7b missing",
            "C:\\models\\llama",
            "see ~/vllm.log",
            "line one\nline two",
            "1 validation error: input_value='my whole prompt'",
            "Traceback (most recent call last)",
            "<html><body>502 Bad Gateway</body></html>",
            "quoted 'a span that is far too long to be a model name and so is likely an excerpt of the prompt'",
            "token sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ leaked",
        ] {
            assert!(client_safe_message(m).is_none(), "{m}");
        }
        assert!(
            client_safe_message(&"word ".repeat(200)).is_none(),
            "too long"
        );
    }

    #[test]
    fn embeddings_are_rebuilt_exactly() {
        let body = json!({"object":"list","model":"internal-model","extra":"x",
            "data":[{"object":"embedding","index":0,"embedding":[0.1,-0.2,3,1e-7,0.1234567890123456],"junk":"y"},
                    {"index":1,"embedding":"AAAAAD8AAIA/"},
                    {"embedding":[1]}],
            "usage":{"prompt_tokens":2,"total_tokens":2,"secret":"z"}});
        let (out, total) =
            rebuild_embeddings(bytes::Bytes::from(body.to_string()), Some("m")).unwrap();
        assert_eq!(total, Some(2));
        let got: Value = serde_json::from_slice(&out).unwrap();
        // Same numbers as the old `Value` rebuild.
        assert_eq!(got["data"][0]["embedding"], body["data"][0]["embedding"]);
        assert_eq!(
            got,
            json!({"object":"list","model":"m",
                "data":[{"object":"embedding","index":0,"embedding":body["data"][0]["embedding"].clone()},
                        {"object":"embedding","index":1,"embedding":"AAAAAD8AAIA/"},
                        {"object":"embedding","index":2,"embedding":[1]}],
                "usage":{"prompt_tokens":2,"total_tokens":2}})
        );
        for bad in [
            json!("text"),
            json!({"data":"text"}),
            json!({"data":[{"index":0}]}),
            json!({"data":[{"embedding":[0.1,"x"]}]}),
            json!({"data":[{"embedding":"not base64!"}]}),
            json!({"data":[{"embedding":[0.1],"index":-1}]}),
            json!({"data":[{"embedding":[0.1],"index":null}]}),
            json!({"data":[{"embedding":{"a":1}}]}),
        ] {
            assert!(
                rebuild_embeddings(bytes::Bytes::from(bad.to_string()), None).is_none(),
                "{bad}"
            );
        }
    }
}
