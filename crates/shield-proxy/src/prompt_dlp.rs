//! Request-side DLP (`inbound.dlp`, "prompt DLP"): personal data,
//! credentials and operator keywords in requests, before they reach the
//! model.
//!
//! Not attack detection: a match never counts as a block-list strike,
//! never feeds the risk score, and a refused request is told which *kind*
//! of data was found (403 `sensitive_data_blocked`). The finding itself is
//! done by the [`PromptInspector`]s of the registry (shield-dlp's
//! `PromptDlp`, wired by the binary); this module decides what is judged
//! and rewrites the forwarded body.
//!
//! * **Judged** (`block` / `alert`): segments of a role in
//!   `inbound.dlp.roles` (user = request prompts with role none / `user`,
//!   tool = tool results and RAG context, system = `system` / `developer`,
//!   assistant = `assistant`; tool definitions, response formats and
//!   request parameters never), and with `scope: new` only the segments
//!   [`crate::pipeline::fresh_segments`] returns (so system / assistant
//!   text is judged only under `scope: all`).
//! * **Redact** rewrites every string of a judged role in the body that is
//!   actually forwarded (OpenAI body, native Ollama body, native Responses
//!   API body), whatever `scope` says: clients re-send the whole
//!   conversation every turn. While a body is rewritten, values of `block`
//!   kinds in earlier turns (not judged under `scope: new`) are masked as
//!   well. Only prompt-bearing fields are touched (never
//!   ids, model names, `stop`, schemas, media data, encrypted reasoning).
//!   Text of an image / audio item that is forwarded as media (OCR /
//!   transcript of [`shield_media::Forward::Bytes`]) cannot be rewritten:
//!   a redact match there refuses the request like `block`.
//! * Shadow mode and `inbound.action: alert` record what would have
//!   happened and change nothing.

use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value};
use shield_config::{PromptDlpConfig, PromptDlpRole, PromptDlpScope};
use shield_core::{Finding, PromptAction, PromptInspector, PromptMatch, Stage};

use crate::inspect_gate::Slot;
use crate::request::Segment;

/// Most findings in one event; the rest are counted in its reason.
pub(crate) const MAX_EVENT_FINDINGS: usize = 32;
/// Texts up to this many bytes are scanned on the async runtime.
const INLINE_BYTES: usize = 32 * 1024;
/// Detector id used for inspection failures of the prompt DLP.
pub(crate) const FAILURE_ID: &str = "dlp.prompt";

/// The `inbound.dlp` role of a segment (`None`: never judged).
pub(crate) fn segment_role(s: &Segment) -> Option<PromptDlpRole> {
    match (s.stage, s.role.as_deref()) {
        (Stage::ToolResult | Stage::RagContext, _) => Some(PromptDlpRole::Tool),
        (Stage::RequestPrompt, None | Some("user")) => Some(PromptDlpRole::User),
        (Stage::RequestPrompt, Some(r)) => chat_role(r).filter(|r| *r != PromptDlpRole::User),
        _ => None,
    }
}

/// The `inbound.dlp` role of a chat message role.
fn chat_role(role: &str) -> Option<PromptDlpRole> {
    match role {
        "user" => Some(PromptDlpRole::User),
        "tool" | "function" => Some(PromptDlpRole::Tool),
        "system" | "developer" => Some(PromptDlpRole::System),
        "assistant" | "model" => Some(PromptDlpRole::Assistant),
        _ => None,
    }
}

// ---------------------------------------------------------------- scan

/// What one request asks the inspectors.
pub(crate) struct Job {
    /// (segment index, judged for block / alert) of the segments scanned.
    segs: Vec<(usize, bool)>,
    seg_texts: Vec<String>,
    /// Strings of the forwarded body to rewrite (empty unless some check
    /// redacts and the request is enforced).
    body_texts: Vec<String>,
}

impl Job {
    /// The segments to scan: every segment of a judged role when the body
    /// is rewritten (redact applies to all of them), else only the judged
    /// ones.
    pub(crate) fn new(cfg: &PromptDlpConfig, segments: &[Segment], rewrite: bool) -> Self {
        let fresh = match cfg.scope {
            PromptDlpScope::New => Some(crate::pipeline::fresh_segments(segments)),
            PromptDlpScope::All => None,
        };
        let mut segs = Vec::new();
        let mut seg_texts = Vec::new();
        for (i, s) in segments.iter().enumerate() {
            let Some(role) = segment_role(s) else {
                continue;
            };
            if !cfg.roles.contains(&role) {
                continue;
            }
            let judged = fresh.as_ref().is_none_or(|f| f.binary_search(&i).is_ok());
            if judged || rewrite {
                segs.push((i, judged));
                seg_texts.push(s.text.clone());
            }
        }
        Self {
            segs,
            seg_texts,
            body_texts: Vec::new(),
        }
    }

    pub(crate) fn set_body_texts(&mut self, texts: Vec<String>) {
        self.body_texts = texts;
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.seg_texts.is_empty() && self.body_texts.is_empty()
    }

    /// The scan leaves the async runtime: it needs an inspection slot
    /// (`inbound.inspect_concurrency`).
    pub(crate) fn needs_slot(&self) -> bool {
        self.bytes() > INLINE_BYTES
    }

    fn bytes(&self) -> usize {
        self.seg_texts
            .iter()
            .chain(&self.body_texts)
            .map(String::len)
            .sum()
    }
}

/// The matches of a [`Job`].
pub(crate) struct Scanned {
    segs: Vec<(usize, bool)>,
    seg_matches: Vec<Vec<PromptMatch>>,
    body_matches: Vec<Vec<PromptMatch>>,
}

/// The scan could not complete (deadline or panic): an inspection failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    Timeout,
    Panicked,
}

impl Failure {
    pub(crate) fn error(self) -> shield_core::DetectorError {
        match self {
            Failure::Timeout => shield_core::DetectorError::Timeout,
            Failure::Panicked => {
                shield_core::DetectorError::Failed("prompt DLP scan panicked".into())
            }
        }
    }
}

fn scan_all(inspectors: &[Arc<dyn PromptInspector>], job: Job) -> Scanned {
    let scan = |t: &String| merge(inspectors.iter().map(|i| i.scan(t)).collect());
    Scanned {
        seg_matches: job.seg_texts.iter().map(scan).collect(),
        body_matches: job.body_texts.iter().map(scan).collect(),
        segs: job.segs,
    }
}

/// Runs the inspectors over `job`: inline when small, else off the async
/// runtime ([`crate::pipeline::offload::run`]) under `deadline`, holding
/// `slot` until the scan ends.
pub(crate) async fn scan(
    inspectors: &[Arc<dyn PromptInspector>],
    job: Job,
    slot: Option<Slot>,
    deadline: Duration,
) -> Result<Scanned, Failure> {
    if !job.needs_slot() {
        let r =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scan_all(inspectors, job)));
        return r.map_err(|_| Failure::Panicked);
    }
    let inspectors: Vec<Arc<dyn PromptInspector>> = inspectors.to_vec();
    let run = crate::pipeline::offload::run(move || {
        let _slot = slot;
        scan_all(&inspectors, job)
    });
    match tokio::time::timeout(deadline, run).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(())) => Err(Failure::Panicked),
        Err(_) => Err(Failure::Timeout),
    }
}

/// Matches of several inspectors over one text: one winner per region
/// (stronger action, then longer, then earlier), ascending.
fn merge(mut all: Vec<Vec<PromptMatch>>) -> Vec<PromptMatch> {
    if all.len() == 1 {
        return all.pop().unwrap_or_default();
    }
    let mut cands: Vec<PromptMatch> = all.into_iter().flatten().collect();
    cands.sort_by(|a, b| {
        b.action
            .cmp(&a.action)
            .then((b.span.end - b.span.start).cmp(&(a.span.end - a.span.start)))
            .then(a.span.start.cmp(&b.span.start))
    });
    let mut kept: Vec<PromptMatch> = Vec::new();
    for m in cands {
        let i = kept.partition_point(|k| k.span.end <= m.span.start);
        if kept.get(i).is_some_and(|k| k.span.start < m.span.end) {
            continue;
        }
        kept.insert(i, m);
    }
    kept
}

// ---------------------------------------------------------------- verdict

/// What the request's matches ask for.
#[derive(Debug, Default)]
pub(crate) struct Verdict {
    /// `(kind, count)` of the matches that refuse the request, sorted by
    /// kind (judged `block` matches, and `redact` matches in text that is
    /// forwarded as media).
    pub(crate) block_kinds: Vec<(String, usize)>,
    /// Findings of the refusing matches.
    pub(crate) block: Vec<Finding>,
    /// Findings of judged `alert` matches and of `redact` matches in judged
    /// (new) content.
    pub(crate) alert: Vec<Finding>,
    /// Number of `redact` findings among `alert`.
    pub(crate) redacted: usize,
}

impl Verdict {
    pub(crate) fn blocks(&self) -> bool {
        !self.block.is_empty()
    }

    /// `block_kinds` as the message builder wants them.
    pub(crate) fn kinds(&self) -> Vec<(&str, usize)> {
        self.block_kinds
            .iter()
            .map(|(k, n)| (k.as_str(), *n))
            .collect()
    }
}

/// A finding for an event: the inspector's (masked) finding with the
/// segment's stage and where it was found.
fn event_finding(m: &PromptMatch, s: &Segment, note: &str) -> Finding {
    let role = s.role.as_deref().unwrap_or("prompt");
    let mut f = m.finding.clone().with_stage(s.stage);
    let ev = format!(
        "{} [{role} message {}, {}{note}]",
        f.evidence,
        s.index,
        m.action.as_str()
    );
    f = f.with_evidence(ev);
    f
}

/// What identifies a match that decided something, within one request: its
/// message (stage, role, index), the kind and masked form of the value,
/// the action, and whether it refused media that cannot be rewritten.
type Decided<'a> = (
    Stage,
    Option<&'a str>,
    usize,
    &'a str,
    &'a str,
    PromptAction,
    bool,
);

/// Decides the request from the segment matches. `opaque`: segment indices
/// whose text comes from media forwarded as media (sorted).
pub(crate) fn verdict(scanned: &Scanned, segments: &[Segment], opaque: &[usize]) -> Verdict {
    let mut v = Verdict::default();
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    // One message can be several segments that hold the same content: the
    // text of an attached file is inspected as extracted and, when it
    // differs, as it is forwarded. A value that already decided something
    // for an earlier segment of the same message (same kind, same masked
    // form, same outcome) is not counted or reported again. Values within
    // one segment all count, and a value in media that cannot be rewritten
    // is never taken for the same value in text that can.
    let mut seen: HashSet<Decided<'_>> = HashSet::new();
    for (&(si, judged), ms) in scanned.segs.iter().zip(&scanned.seg_matches) {
        let s = &segments[si];
        let media = opaque.binary_search(&si).is_ok();
        let mut here = Vec::new();
        for m in ms {
            // Matches that decide nothing (an earlier turn that is not
            // judged) are not remembered either.
            let refuses_media = media && m.action == PromptAction::Redact;
            if !judged && !refuses_media {
                continue;
            }
            let key = (
                s.stage,
                s.role.as_deref(),
                s.index,
                m.kind.as_str(),
                m.finding.evidence.as_str(),
                m.action,
                refuses_media,
            );
            if seen.contains(&key) {
                continue;
            }
            here.push(key);
            match m.action {
                PromptAction::Block => {
                    *kinds.entry(m.kind.clone()).or_default() += 1;
                    v.block.push(event_finding(m, s, ""));
                }
                // Cannot be rewritten: refused instead (in every message
                // of a judged role, like any redaction).
                PromptAction::Redact if media => {
                    *kinds.entry(m.kind.clone()).or_default() += 1;
                    v.block.push(event_finding(
                        m,
                        s,
                        ", in media forwarded as media: blocked",
                    ));
                }
                PromptAction::Redact => {
                    v.redacted += 1;
                    v.alert.push(event_finding(m, s, ""));
                }
                PromptAction::Alert => v.alert.push(event_finding(m, s, "")),
            }
        }
        seen.extend(here);
    }
    v.block_kinds = kinds.into_iter().collect();
    v
}

/// Caps `findings` at [`MAX_EVENT_FINDINGS`]; returns how many were cut.
pub(crate) fn cap(findings: &mut Vec<Finding>) -> usize {
    let extra = findings.len().saturating_sub(MAX_EVENT_FINDINGS);
    findings.truncate(MAX_EVENT_FINDINGS);
    extra
}

// ---------------------------------------------------------------- rewrite

/// Applies the `redact` and `block` matches of `ms` to `text` (`ms`
/// ascending and disjoint, spans on char boundaries of `text`). Returns
/// whether it changed.
///
/// `block` matches are masked too: a request with a judged `block` match
/// was refused before anything is rewritten, so a `block` match that is
/// still here sits in content that is not judged (an earlier turn under
/// `scope: new`). The request goes on, but the value does not.
fn apply(text: &mut String, ms: &[PromptMatch]) -> bool {
    let redacts: Vec<&PromptMatch> = ms
        .iter()
        .filter(|m| m.action != PromptAction::Alert && valid_span(text, &m.span))
        .collect();
    if redacts.is_empty() {
        return false;
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for m in redacts {
        if m.span.start < from {
            continue;
        }
        out.push_str(&text[from..m.span.start]);
        out.push_str(&m.replacement);
        from = m.span.end;
    }
    out.push_str(&text[from..]);
    *text = out;
    true
}

fn valid_span(text: &str, r: &Range<usize>) -> bool {
    r.start < r.end
        && r.end <= text.len()
        && text.is_char_boundary(r.start)
        && text.is_char_boundary(r.end)
}

/// Redacts the segments that were scanned (the Responses API keeps the
/// conversation history from them; the history must hold what was
/// forwarded).
pub(crate) fn redact_segments(scanned: &Scanned, segments: &mut [Segment], opaque: &[usize]) {
    for (&(si, _), ms) in scanned.segs.iter().zip(&scanned.seg_matches) {
        if opaque.binary_search(&si).is_err() {
            if let Some(s) = segments.get_mut(si) {
                apply(&mut s.text, ms);
            }
        }
    }
}

/// The rewritable strings of a forwarded body, visited in a fixed order:
/// collected for the scan, then rewritten with the matches in the same
/// order.
pub(crate) struct BodyRef<'a> {
    pub(crate) body: &'a mut Map<String, Value>,
    /// Leading `messages` that Shield wrote itself (replaced system
    /// prompt): never rewritten.
    pub(crate) trusted_messages: usize,
    /// Top-level fields Shield wrote itself (Ollama `system`, Responses
    /// `instructions` under `client_system_role: replace`).
    pub(crate) trusted_fields: &'static [&'static str],
}

/// The strings of `bodies` whose role is in `roles`, in visiting order.
pub(crate) fn collect(bodies: &mut [BodyRef<'_>], roles: &[PromptDlpRole]) -> Vec<String> {
    let mut out = Vec::new();
    for b in bodies.iter_mut() {
        visit(b, roles, &mut |s| out.push(s.clone()));
    }
    out
}

/// Rewrites the strings of `bodies` with `scanned`'s body matches (same
/// visiting order as [`collect`]). Returns, per body, whether it changed.
pub(crate) fn rewrite(
    bodies: &mut [BodyRef<'_>],
    roles: &[PromptDlpRole],
    scanned: &Scanned,
) -> Vec<bool> {
    let mut k = 0usize;
    let mut changed = Vec::with_capacity(bodies.len());
    for b in bodies.iter_mut() {
        let mut c = false;
        visit(b, roles, &mut |s| {
            if let Some(ms) = scanned.body_matches.get(k) {
                c |= apply(s, ms);
            }
            k += 1;
        });
        changed.push(c);
    }
    changed
}

/// Visits every prompt-bearing string of `b` whose role is in `roles`.
fn visit(b: &mut BodyRef<'_>, roles: &[PromptDlpRole], f: &mut dyn FnMut(&mut String)) {
    let on = |r: PromptDlpRole| roles.contains(&r);
    for (k, v) in b.body.iter_mut() {
        if b.trusted_fields.contains(&k.as_str()) {
            continue;
        }
        match k.as_str() {
            "messages" => {
                if let Value::Array(msgs) = v {
                    for m in msgs.iter_mut().skip(b.trusted_messages) {
                        message(m, roles, f);
                    }
                }
            }
            // Completion prompt / suffix, embedding input (strings or
            // lists of strings; token arrays are not text), Ollama
            // `prompt` / `suffix`; Responses API `input` (a string or
            // input items).
            "prompt" | "suffix" | "input" => match v {
                Value::String(s) if on(PromptDlpRole::User) => f(s),
                Value::Array(items) => {
                    for it in items.iter_mut() {
                        match it {
                            Value::String(s) if on(PromptDlpRole::User) => f(s),
                            Value::Object(_) if k == "input" => responses_item(it, roles, f),
                            _ => {}
                        }
                    }
                }
                _ => {}
            },
            // Ollama `/api/generate` system prompt, Responses API
            // instructions.
            "system" | "instructions" => {
                if let (Value::String(s), true) = (v, on(PromptDlpRole::System)) {
                    f(s);
                }
            }
            _ => {}
        }
    }
}

/// Message keys that never hold text the model reads: ids, roles, status
/// and media data (Ollama `images`).
const NON_TEXT_KEYS: &[&str] = &[
    "role",
    "type",
    "id",
    "index",
    "status",
    "call_id",
    "tool_call_id",
    "images",
];

/// A chat message (OpenAI or Ollama) or a Responses API message item:
/// everything the request path judges with the message is rewritten here
/// too (content, `name` / Ollama `tool_name`, refusal and reasoning, the
/// names and arguments of tool calls, and, under `unknown_fields: allow`,
/// unknown keys), so a `redact` value is masked wherever it was found.
fn message(m: &mut Value, roles: &[PromptDlpRole], f: &mut dyn FnMut(&mut String)) {
    let Value::Object(o) = m else { return };
    let Some(role) = o.get("role").and_then(Value::as_str).and_then(chat_role) else {
        return;
    };
    if !roles.contains(&role) {
        return;
    }
    for (k, v) in o.iter_mut() {
        match k.as_str() {
            k if NON_TEXT_KEYS.contains(&k) => {}
            "content" => content(v, f),
            "tool_calls" => {
                if let Value::Array(calls) = v {
                    for c in calls.iter_mut() {
                        if let Some(func) = c.get_mut("function") {
                            function(func, f);
                        }
                    }
                }
            }
            "function_call" => function(v, f),
            _ => strings(v, f),
        }
    }
}

/// A tool call's `{name, arguments}`.
fn function(v: &mut Value, f: &mut dyn FnMut(&mut String)) {
    let Value::Object(o) = v else { return };
    if let Some(Value::String(n)) = o.get_mut("name") {
        f(n);
    }
    if let Some(a) = o.get_mut("arguments") {
        arguments(a, f);
    }
}

/// Message content: a string or text / refusal parts (`text`,
/// `input_text`, `output_text`) and the names of attached files; media
/// data is left alone.
fn content(v: &mut Value, f: &mut dyn FnMut(&mut String)) {
    match v {
        Value::String(s) => f(s),
        Value::Array(parts) => {
            for p in parts.iter_mut() {
                let Value::Object(po) = p else { continue };
                match po.get("type").and_then(Value::as_str) {
                    Some("text" | "input_text" | "output_text") => {
                        if let Some(Value::String(s)) = po.get_mut("text") {
                            f(s);
                        }
                    }
                    Some("refusal") => {
                        if let Some(Value::String(s)) = po.get_mut("refusal") {
                            f(s);
                        }
                    }
                    Some("file") => {
                        if let Some(Value::String(s)) =
                            po.get_mut("file").and_then(|x| x.get_mut("filename"))
                        {
                            f(s);
                        }
                    }
                    Some("input_file") => {
                        if let Some(Value::String(s)) = po.get_mut("filename") {
                            f(s);
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// Tool-call arguments: a JSON string (OpenAI) or an object (Ollama),
/// whose string values and keys are rewritten.
fn arguments(v: &mut Value, f: &mut dyn FnMut(&mut String)) {
    strings(v, f);
}

/// Every string under `v`: values, then the keys of each object (keys are
/// visited after the values and renamed last, so both passes over a body
/// see the same order).
fn strings(v: &mut Value, f: &mut dyn FnMut(&mut String)) {
    match v {
        Value::String(s) => f(s),
        Value::Array(a) => a.iter_mut().for_each(|x| strings(x, f)),
        Value::Object(o) => {
            o.values_mut().for_each(|x| strings(x, f));
            let keys: Vec<String> = o.keys().cloned().collect();
            for k in keys {
                let mut new = k.clone();
                f(&mut new);
                if new != k && !o.contains_key(&new) {
                    if let Some(x) = o.remove(&k) {
                        o.insert(new, x);
                    }
                }
            }
        }
        _ => {}
    }
}

/// A Responses API input item.
fn responses_item(it: &mut Value, roles: &[PromptDlpRole], f: &mut dyn FnMut(&mut String)) {
    let on = |r: PromptDlpRole| roles.contains(&r);
    let ty = match it.get("type") {
        None | Some(Value::Null) => "message".to_string(),
        Some(Value::String(t)) => t.clone(),
        _ => return,
    };
    let Value::Object(o) = it else { return };
    match ty.as_str() {
        "message" => message(it, roles, f),
        "function_call_output" | "custom_tool_call_output" if on(PromptDlpRole::Tool) => {
            if let Some(v) = o.get_mut("output") {
                content(v, f);
            }
        }
        "function_call" if on(PromptDlpRole::Assistant) => {
            if let Some(Value::String(s)) = o.get_mut("name") {
                f(s);
            }
            if let Some(Value::String(s)) = o.get_mut("arguments") {
                f(s);
            }
        }
        "custom_tool_call" if on(PromptDlpRole::Assistant) => {
            for key in ["name", "input"] {
                if let Some(Value::String(s)) = o.get_mut(key) {
                    f(s);
                }
            }
        }
        "reasoning" if on(PromptDlpRole::Assistant) => {
            for key in ["summary", "content"] {
                if let Some(Value::Array(parts)) = o.get_mut(key) {
                    for p in parts.iter_mut() {
                        if let Some(Value::String(s)) = p.get_mut("text") {
                            f(s);
                        }
                    }
                }
            }
        }
        // Items of allowlisted built-in tools: the request path judges all
        // their strings (outputs as tool results, calls as assistant text).
        t if BUILTIN_OUTPUTS.contains(&t) && on(PromptDlpRole::Tool) => builtin_item(o, f),
        t if BUILTIN_CALLS.contains(&t) && on(PromptDlpRole::Assistant) => builtin_item(o, f),
        _ => {}
    }
}

/// Responses API item types of built-in tool outputs (client side).
const BUILTIN_OUTPUTS: &[&str] = &[
    "computer_call_output",
    "local_shell_call_output",
    "shell_call_output",
    "apply_patch_call_output",
    "mcp_approval_response",
];
/// Responses API item types of built-in tool calls (assistant history).
const BUILTIN_CALLS: &[&str] = &[
    "web_search_call",
    "file_search_call",
    "code_interpreter_call",
    "image_generation_call",
    "computer_call",
    "local_shell_call",
    "shell_call",
    "apply_patch_call",
    "mcp_list_tools",
    "mcp_approval_request",
    "mcp_call",
];

/// Every string of a built-in tool item except its ids and type.
fn builtin_item(o: &mut Map<String, Value>, f: &mut dyn FnMut(&mut String)) {
    for (k, v) in o.iter_mut() {
        if !NON_TEXT_KEYS.contains(&k.as_str()) {
            strings(v, f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use shield_core::Category;

    /// Finds `needle` and redacts it as `[X]`; blocks on `BLOCKME`.
    struct Needle;
    impl PromptInspector for Needle {
        fn id(&self) -> &'static str {
            "test.needle"
        }
        fn scan(&self, text: &str) -> Vec<PromptMatch> {
            let mut out = Vec::new();
            for (word, action) in [
                ("SECRET1", PromptAction::Redact),
                ("BLOCKME", PromptAction::Block),
            ] {
                for (i, _) in text.match_indices(word) {
                    out.push(PromptMatch {
                        span: i..i + word.len(),
                        kind: "keyword".into(),
                        action,
                        replacement: "[X]".into(),
                        finding: Finding::deterministic("t", "t", Category::Secret)
                            .with_evidence("S****"),
                    });
                }
            }
            out.sort_by_key(|m| m.span.start);
            out
        }
    }

    fn seg(stage: Stage, role: Option<&str>, index: usize, text: &str) -> Segment {
        Segment {
            stage,
            role: role.map(str::to_string),
            index,
            text: text.into(),
        }
    }

    #[test]
    fn roles_of_segments() {
        use PromptDlpRole::*;
        let cases = [
            (seg(Stage::RequestPrompt, None, 0, ""), Some(User)),
            (seg(Stage::RequestPrompt, Some("user"), 0, ""), Some(User)),
            (seg(Stage::ToolResult, Some("tool"), 0, ""), Some(Tool)),
            (seg(Stage::RagContext, None, 0, ""), Some(Tool)),
            (
                seg(Stage::RequestPrompt, Some("system"), 0, ""),
                Some(System),
            ),
            (
                seg(Stage::RequestPrompt, Some("developer"), 0, ""),
                Some(System),
            ),
            (
                seg(Stage::RequestPrompt, Some("assistant"), 0, ""),
                Some(Assistant),
            ),
            (
                seg(Stage::RequestPrompt, Some("tool_definition"), 0, ""),
                None,
            ),
            (
                seg(Stage::RequestPrompt, Some("response_format"), 0, ""),
                None,
            ),
            (
                seg(Stage::RequestPrompt, Some("request_param"), 0, ""),
                None,
            ),
        ];
        for (s, want) in cases {
            assert_eq!(segment_role(&s), want, "{s:?}");
        }
    }

    #[test]
    fn walker_rewrites_prompt_fields_only() {
        let mut body: Map<String, Value> = serde_json::from_value(json!({
            "model": "SECRET1",
            "stop": ["SECRET1"],
            "messages": [
                {"role": "system", "content": "sys SECRET1"},
                {"role": "user", "name": "SECRET1", "content": [
                    {"type": "text", "text": "a SECRET1 b"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,SECRET1"}}
                ]},
                {"role": "assistant", "content": "SECRET1", "tool_calls": [
                    {"id": "SECRET1", "type": "function", "function": {"name": "f", "arguments": "{\"q\":\"SECRET1\"}"}}
                ]},
                {"role": "tool", "tool_call_id": "SECRET1", "content": "out SECRET1"}
            ],
            "response_format": {"type": "json_schema", "json_schema": {"description": "SECRET1"}}
        }))
        .unwrap();
        let roles = [PromptDlpRole::User, PromptDlpRole::Tool];
        let mut bodies = [BodyRef {
            body: &mut body,
            trusted_messages: 0,
            trusted_fields: &[],
        }];
        let texts = collect(&mut bodies, &roles);
        // The message name is judged with the message: rewritten too.
        assert_eq!(texts, ["a SECRET1 b", "SECRET1", "out SECRET1"]);
        let job = Job {
            segs: Vec::new(),
            seg_texts: Vec::new(),
            body_texts: texts,
        };
        let insp: Vec<Arc<dyn PromptInspector>> = vec![Arc::new(Needle)];
        let scanned = scan_all(&insp, job);
        assert_eq!(rewrite(&mut bodies, &roles, &scanned), [true]);
        let v = Value::Object(body);
        assert_eq!(v["messages"][1]["content"][0]["text"], "a [X] b");
        assert_eq!(v["messages"][3]["content"], "out [X]");
        assert_eq!(v["messages"][1]["name"], "[X]");
        // Untouched: other roles, ids, media data, parameters.
        assert_eq!(v["messages"][0]["content"], "sys SECRET1");
        assert_eq!(
            v["messages"][1]["content"][1]["image_url"]["url"],
            "data:image/png;base64,SECRET1"
        );
        assert_eq!(v["messages"][2]["content"], "SECRET1");
        assert_eq!(v["messages"][3]["tool_call_id"], "SECRET1");
        assert_eq!(v["model"], "SECRET1");
        assert_eq!(v["stop"][0], "SECRET1");
        assert_eq!(
            v["response_format"]["json_schema"]["description"],
            "SECRET1"
        );
    }

    #[test]
    fn walker_covers_every_role_and_shape() {
        let all = [
            PromptDlpRole::User,
            PromptDlpRole::Tool,
            PromptDlpRole::System,
            PromptDlpRole::Assistant,
        ];
        let mut body: Map<String, Value> = serde_json::from_value(json!({
            "instructions": "i SECRET1",
            "system": "s SECRET1",
            "prompt": ["p SECRET1", [1, 2]],
            "suffix": "x SECRET1",
            "input": [
                "e SECRET1",
                {"role": "user", "content": [{"type": "input_text", "text": "u SECRET1"}]},
                {"type": "function_call", "call_id": "c", "name": "SECRET1", "arguments": "{\"a\":\"SECRET1\"}"},
                {"type": "function_call_output", "call_id": "SECRET1", "output": "o SECRET1"},
                {"type": "reasoning", "id": "r", "encrypted_content": "SECRET1",
                 "summary": [{"type": "summary_text", "text": "r SECRET1"}]},
                {"role": "assistant", "content": [{"type": "output_text", "text": "a SECRET1"},
                                                  {"type": "refusal", "refusal": "no SECRET1"}]}
            ],
            "messages": [
                {"role": "system", "content": "trusted SECRET1"},
                {"role": "assistant", "content": "", "thinking": "t SECRET1",
                 "tool_calls": [{"function": {"name": "f", "arguments": {"k": "SECRET1", "n": 1}}}]}
            ]
        }))
        .unwrap();
        let mut bodies = [BodyRef {
            body: &mut body,
            trusted_messages: 1,
            trusted_fields: &["system"],
        }];
        let texts = collect(&mut bodies, &all);
        let job = Job {
            segs: Vec::new(),
            seg_texts: Vec::new(),
            body_texts: texts,
        };
        let insp: Vec<Arc<dyn PromptInspector>> = vec![Arc::new(Needle)];
        let scanned = scan_all(&insp, job);
        rewrite(&mut bodies, &all, &scanned);
        let s = Value::Object(body).to_string();
        // Exactly the identifiers / opaque / trusted occurrences remain (a
        // tool call's name is judged with the call: rewritten too).
        assert_eq!(s.matches("SECRET1").count(), 4, "{s}");
        for keep in [
            "\"call_id\":\"SECRET1\"",
            "\"encrypted_content\":\"SECRET1\"",
            "trusted SECRET1",
            "s SECRET1",
        ] {
            assert!(s.contains(keep), "{keep}: {s}");
        }
    }

    #[test]
    fn walker_rewrites_every_judged_string() {
        let all = [
            PromptDlpRole::User,
            PromptDlpRole::Tool,
            PromptDlpRole::System,
            PromptDlpRole::Assistant,
        ];
        let mut body: Map<String, Value> = serde_json::from_value(json!({
            "messages": [
                {"role": "user", "name": "n SECRET1", "content": [
                    {"type": "file", "file": {"file_data": "data:application/pdf;base64,SECRET1",
                                              "filename": "f SECRET1.pdf"}}]},
                {"role": "user", "content": "c", "x_note": {"SECRET1 key": ["v SECRET1"]},
                 "images": ["SECRET1"]},
                {"role": "tool", "tool_name": "t SECRET1", "content": "r"},
                {"role": "function", "name": "fn SECRET1", "content": "r"},
                {"role": "assistant", "content": null,
                 "function_call": {"name": "g SECRET1", "arguments": "{}"},
                 "tool_calls": [{"id": "SECRET1", "type": "function",
                     "function": {"name": "h SECRET1", "arguments": {"SECRET1": 1}}}]}
            ],
            "input": [
                {"role": "user", "content": [{"type": "input_file", "filename": "i SECRET1.txt",
                                              "file_data": "SECRET1"}]},
                {"type": "shell_call_output", "call_id": "SECRET1", "output": [{"stdout": "o SECRET1"}]},
                {"type": "local_shell_call", "id": "SECRET1", "call_id": "SECRET1",
                 "action": {"command": ["echo", "SECRET1"]}},
                {"type": "custom_tool_call", "call_id": "SECRET1", "name": "SECRET1", "input": "SECRET1"}
            ]
        }))
        .unwrap();
        let mut bodies = [BodyRef {
            body: &mut body,
            trusted_messages: 0,
            trusted_fields: &[],
        }];
        let texts = collect(&mut bodies, &all);
        let job = Job {
            segs: Vec::new(),
            seg_texts: Vec::new(),
            body_texts: texts,
        };
        let insp: Vec<Arc<dyn PromptInspector>> = vec![Arc::new(Needle)];
        let scanned = scan_all(&insp, job);
        rewrite(&mut bodies, &all, &scanned);
        let v = Value::Object(body);
        let s = v.to_string();
        // Only ids and media data keep the value.
        assert_eq!(s.matches("SECRET1").count(), 8, "{s}");
        assert_eq!(v["messages"][1]["x_note"]["[X] key"][0], "v [X]");
        assert_eq!(v["messages"][1]["images"][0], "SECRET1");
        assert_eq!(
            v["messages"][0]["content"][0]["file"]["filename"],
            "f [X].pdf"
        );
        assert_eq!(
            v["messages"][4]["tool_calls"][0]["function"]["arguments"]["[X]"],
            1
        );
        assert_eq!(v["input"][0]["content"][0]["file_data"], "SECRET1");
    }

    #[test]
    fn verdict_scope_and_media() {
        let segments = vec![
            seg(Stage::RequestPrompt, Some("user"), 0, "old BLOCKME SECRET1"),
            seg(Stage::RequestPrompt, Some("assistant"), 1, "fine"),
            seg(Stage::RequestPrompt, Some("user"), 2, "new SECRET1"),
            // OCR text of an image forwarded as an image (message 0).
            seg(Stage::RequestPrompt, Some("user"), 0, "ocr SECRET1"),
        ];
        let cfg = PromptDlpConfig {
            enabled: true,
            ..Default::default()
        };
        let job = Job::new(&cfg, &segments, true);
        // Every user segment is scanned; only message 2 is judged.
        assert_eq!(job.segs, [(0, false), (2, true), (3, false)]);
        let insp: Vec<Arc<dyn PromptInspector>> = vec![Arc::new(Needle)];
        let scanned = scan_all(&insp, job);
        let v = verdict(&scanned, &segments, &[3]);
        // Old BLOCKME is not judged; the image's redaction refuses.
        assert_eq!(v.block_kinds, [("keyword".to_string(), 1)]);
        assert!(v.block[0].evidence.contains("in media forwarded as media"));
        assert_eq!(v.redacted, 1);
        assert_eq!(v.alert.len(), 1);
        assert!(v.alert[0].evidence.contains("user message 2"));
        // Without rewriting only judged segments are scanned.
        let job = Job::new(&cfg, &segments, false);
        assert_eq!(job.segs, [(2, true)]);
        let mut segs = segments.clone();
        redact_segments(&scanned, &mut segs, &[3]);
        // A `block` value in an earlier, unjudged turn is masked with the
        // redactions: the request goes on, the value does not.
        assert_eq!(segs[0].text, "old [X] [X]");
        assert_eq!(segs[2].text, "new [X]");
        assert_eq!(segs[3].text, "ocr SECRET1");
    }

    /// The text of an attached file is two segments of one message (as
    /// extracted, as forwarded): a value in both is counted once. Values
    /// within one segment, in other messages, and a value in an image that
    /// cannot be rewritten all still count.
    #[test]
    fn a_value_in_two_segments_of_one_message_counts_once() {
        let cfg = PromptDlpConfig {
            enabled: true,
            ..Default::default()
        };
        let insp: Vec<Arc<dyn PromptInspector>> = vec![Arc::new(Needle)];
        let run = |segments: &[Segment], opaque: &[usize]| {
            let scanned = scan_all(&insp, Job::new(&cfg, segments, true));
            verdict(&scanned, segments, opaque)
        };

        // A file with one blocked value: extracted text and forwarded text.
        let file = [
            seg(Stage::RequestPrompt, Some("user"), 0, "Summarise the file."),
            seg(Stage::RequestPrompt, Some("user"), 0, "list BLOCKME"),
            seg(
                Stage::RequestPrompt,
                Some("user"),
                0,
                "[list.txt]\nlist BLOCKME",
            ),
        ];
        let v = run(&file, &[]);
        assert_eq!(v.block_kinds, [("keyword".to_string(), 1)]);
        assert_eq!(v.block.len(), 1);

        // Two values in one segment are two.
        let twice = [seg(
            Stage::RequestPrompt,
            Some("user"),
            0,
            "BLOCKME and BLOCKME",
        )];
        assert_eq!(run(&twice, &[]).block_kinds, [("keyword".to_string(), 2)]);

        // Redactions likewise: once per message, again in another message.
        let redacted = [
            seg(Stage::RequestPrompt, Some("user"), 0, "a SECRET1"),
            seg(Stage::RequestPrompt, Some("user"), 0, "[f.txt]\na SECRET1"),
            seg(Stage::RequestPrompt, Some("user"), 1, "b SECRET1"),
        ];
        let v = run(&redacted, &[]);
        assert_eq!(v.redacted, 2);
        assert_eq!(v.alert.len(), 2);
        assert!(v.block.is_empty());

        // The same value typed (masked) and in an image (cannot be masked):
        // the image still refuses the request.
        let image = [
            seg(Stage::RequestPrompt, Some("user"), 0, "typed SECRET1"),
            seg(Stage::RequestPrompt, Some("user"), 0, "ocr SECRET1"),
        ];
        let v = run(&image, &[1]);
        assert_eq!(v.redacted, 1);
        assert_eq!(v.block_kinds, [("keyword".to_string(), 1)]);
        assert!(v.block[0].evidence.contains("in media forwarded as media"));
        // Also when the image comes first.
        let image_first = [
            seg(Stage::RequestPrompt, Some("user"), 0, "ocr SECRET1"),
            seg(Stage::RequestPrompt, Some("user"), 0, "typed SECRET1"),
        ];
        let v = run(&image_first, &[0]);
        assert_eq!(v.redacted, 1);
        assert_eq!(v.block_kinds, [("keyword".to_string(), 1)]);
    }

    #[test]
    fn merge_keeps_one_winner() {
        let m = |s: usize, e: usize, a: PromptAction| PromptMatch {
            span: s..e,
            kind: "k".into(),
            action: a,
            replacement: String::new(),
            finding: Finding::deterministic("t", "t", Category::Secret),
        };
        let out = merge(vec![
            vec![m(0, 4, PromptAction::Alert), m(10, 12, PromptAction::Alert)],
            vec![m(2, 3, PromptAction::Block), m(11, 20, PromptAction::Alert)],
        ]);
        let spans: Vec<_> = out.iter().map(|m| m.span.clone()).collect();
        assert_eq!(spans, [2..3, 11..20]);
    }

    #[test]
    fn cap_counts_the_rest() {
        let mut f = vec![Finding::deterministic("t", "t", Category::Secret); 40];
        assert_eq!(cap(&mut f), 8);
        assert_eq!(f.len(), MAX_EVENT_FINDINGS);
    }
}
