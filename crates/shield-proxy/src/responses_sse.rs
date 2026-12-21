//! Streaming Responses API (`stream: true`).
//!
//! The model server's typed event stream is translated into chat chunks
//! ([`Forward`]) and inspected by the unchanged chat stream inspector
//! ([`crate::sse::StreamInspector`]): per-field DLP chains with hold-back,
//! tool-call names checked as they arrive and arguments held until a call
//! is complete, loop breaker, moderation, cross-field scan, coalescing,
//! the quota meter and its handling of upstream failures (idle / total
//! timeouts, transport errors, overlong events, upstream `error` events).
//! Its output is translated back into typed Responses events built by
//! Shield ([`Back`]); nothing of the upstream events is forwarded as is.
//!
//! * Items keep their boundaries: a `message` or `reasoning` item is a chat
//!   choice of its own (index = `output_index`), finished when the
//!   upstream item is done, so its `*.done` and `response.output_item.done`
//!   events follow at once with the inspected text. All `function_call`
//!   items share one choice (per-response tool checks); a call is done when
//!   the next one starts or the response ends (the guard releases its
//!   arguments only then).
//! * Upstream `*.done` events and the final response object are only used
//!   to complete text that was not streamed as deltas (a strict extension
//!   of what was streamed); the client's `done` events always carry the
//!   inspected text Shield released.
//! * End: `response.completed`; `response.incomplete` when the upstream
//!   ran out of tokens or a filter (Shield's or the upstream's) stopped it
//!   (`incomplete_details.reason: content_filter`); an `error` event and
//!   `response.failed` when the upstream failed or the stream ended before
//!   the upstream's own terminal event (never a silent truncation).
//! * A built-in tool item is judged with the output around it ([`Seams`]):
//!   it is announced when complete and its strings follow once the output
//!   after it was judged too; no text is held back for it.
//! * Stream padding (`stream.padding`) applies to every event; keepalive
//!   comments and the stalled-client abort work as on the chat route.
//! * A stored response is bound when the upstream id is seen; the output
//!   text released to the client joins the binding's history when the
//!   stream ends, fails or the client goes away (`crate::responses_store`).

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use serde_json::{json, Map, Value};
use shield_config::ResponsesApiConfig;
use shield_core::{ActiveRequestGuard, InspectCtx, Stage};
use tokio::sync::OwnedSemaphorePermit;

use crate::quota::StreamMeter;
use crate::request::Endpoint;
use crate::response::{inspect_identifier, ResponseTracker, MAX_STREAM_CHOICES, MAX_TOOL_CALLS};
use crate::responses_api::{builtin_item_allowed, Fwd};
use crate::responses_out::{
    builtin_strings, call_args, call_item, call_namespace, chat_usage, head, item_passes,
    message_item, message_texts, now_s, output_text, push_tail, reasoning_item, reasoning_texts,
    responses_usage, spawn_withheld_event, turn_tools, Kind, Seam, SeamJudge, Shell, Terminal,
    SEAM_BYTES,
};
use crate::responses_store::{valid_id, Store};
use crate::sse::{SseParser, StreamInspector, Upstream, UpstreamFailure, KEEPALIVE};
use crate::state::AppState;
use crate::stream_shape::EventWriter;
use crate::toolguard::{self, ToolPolicy};

/// What the upstream side learned, read by the client side.
#[derive(Default)]
struct Shared {
    kinds: BTreeMap<u64, Kind>,
    calls_choice: Option<u64>,
    terminal: Option<Terminal>,
    encrypted: BTreeMap<u64, String>,
    others: BTreeMap<u64, Value>,
    /// The built-in tool items (output index) that follow a function call
    /// which is private-data access ([`Forward::private_call_before`]).
    after_private: BTreeSet<u64>,
    /// The built-in tool items (output index) that are private-data access
    /// themselves, from the moment the model server completed them; one
    /// the client does not get is taken out again.
    private_builtins: BTreeSet<u64>,
    /// Items with which the model server fetched content (output index ->
    /// tool: [`toolguard::server_fetch`]), from the moment it completed
    /// them; also those the client does not get.
    fetched: BTreeMap<u64, &'static str>,
    /// Output index of each function call, by call index.
    call_items: BTreeMap<u64, u64>,
    /// `namespace` of function calls, by call index.
    call_ns: BTreeMap<u64, String>,
    /// Upstream id the response was bound to (its output text is added
    /// to the binding's history at the end).
    bound: Option<String>,
}

type SharedRef = Arc<Mutex<Shared>>;

fn lock(s: &SharedRef) -> std::sync::MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

/// Chat choice of the stream end when the response had no item.
const EMPTY_CHOICE: u64 = u32::MAX as u64;

/// Streamed state of one upstream item.
struct Track {
    kind: Kind,
    call: Option<u64>,
    text: String,
    refusal: String,
    summary: String,
    summary_idx: Option<u64>,
    rtext: String,
    rtext_idx: Option<u64>,
    /// Name of a function call.
    name: String,
    args: String,
    /// A function call: whether it is private-data access for the
    /// session-flow check, once decided ([`Forward::private_call_before`]).
    private: Option<bool>,
    /// The tool of an item opened as one that fetches content
    /// ([`toolguard::server_fetch`]).
    fetch: Option<&'static str>,
    finished: bool,
}

impl Track {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            call: None,
            text: String::new(),
            refusal: String::new(),
            summary: String::new(),
            summary_idx: None,
            rtext: String::new(),
            rtext_idx: None,
            name: String::new(),
            args: String::new(),
            private: None,
            fetch: None,
            finished: false,
        }
    }
}

/// The part of `full` not streamed yet, when it extends `acc`.
fn remainder(acc: &mut String, full: &str) -> Option<String> {
    if full.len() > acc.len() && full.starts_with(acc.as_str()) {
        let rest = full[acc.len()..].to_string();
        acc.push_str(&rest);
        Some(rest)
    } else {
        None
    }
}

/// Upstream Responses events -> chat chunks (see the module docs).
struct Forward {
    inner: Upstream,
    parser: SseParser,
    shared: SharedRef,
    items: BTreeMap<u64, Track>,
    next_call: u64,
    finishes: usize,
    /// `[DONE]` or an error chunk was emitted: later events are ignored.
    ended: bool,
    eof: bool,
    rcfg: ResponsesApiConfig,
    /// Binding recorded once the upstream id is known (stored responses).
    bind: Option<(Store, Fwd)>,
    out: Vec<u8>,
    /// Bytes of chat chunks written so far: the text this stream keeps
    /// (here and in [`Back`]) for the items' `done` events and the final
    /// response object.
    written: usize,
    /// Most bytes kept, as for a buffered answer
    /// (`upstream.max_response_mb`).
    limit: usize,
    /// Items opened that are not function calls (dropped ones included),
    /// and function-call items: see [`Forward::ensure`].
    opened_items: usize,
    opened_calls: usize,
    /// The tool guard of the response, for
    /// [`Forward::private_call_before`].
    policy: Option<ToolPolicy>,
    /// Built-in tool items (output index) the model server has opened and
    /// not completed that can change how the calls after them are judged.
    open_builtins: BTreeSet<u64>,
    /// Events of calls after such an item ([`Forward::waits`]), in the
    /// order they came, and their size, which counts toward
    /// [`Self::limit`].
    held: Vec<Held>,
    held_bytes: usize,
    /// Counts built-in tool calls against the autonomy budget
    /// (`crate::autonomy`; function calls are counted by the chat stream
    /// inspector). None when it is off.
    budget: Option<crate::autonomy::CallMeter>,
    /// A built-in call did not fit the budget: nothing more is passed on,
    /// and the stream waits until the inspector ends it (with the
    /// budget's error, not as an upstream failure).
    stopped: bool,
}

/// An event that waits for an earlier item.
struct Held {
    /// Its output index.
    at: u64,
    bytes: usize,
    event: Map<String, Value>,
}

/// Whether an item of this type can change how the calls after it are
/// judged once it is complete: a built-in call
/// ([`toolguard::builtin_call`]), fetched content
/// ([`toolguard::server_fetch`]) included.
fn decides_later_calls(item_type: &str) -> bool {
    item_type.ends_with("_call") && !matches!(item_type, "function_call" | "image_generation_call")
}

impl Stream for Forward {
    type Item = Result<Bytes, UpstreamFailure>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            if this.stopped && this.out.is_empty() {
                // The request's stopper wakes the inspector.
                return Poll::Pending;
            }
            if this.eof {
                return Poll::Ready(None);
            }
            match this.inner.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(bytes))) => {
                    match this.parser.push(&bytes) {
                        Ok(events) => {
                            for data in events {
                                this.on_event(&data);
                                this.check_size();
                            }
                        }
                        Err(_) => this.error_chunk(
                            "The model server sent an invalid stream; the response is incomplete.",
                            "upstream_error",
                        ),
                    }
                    if !this.out.is_empty() {
                        return Poll::Ready(Some(Ok(Bytes::from(std::mem::take(&mut this.out)))));
                    }
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(None) => {
                    this.eof = true;
                    if let Some(data) = this.parser.finish() {
                        this.on_event(&data);
                    }
                    if this.out.is_empty() {
                        return Poll::Ready(None);
                    }
                    return Poll::Ready(Some(Ok(Bytes::from(std::mem::take(&mut this.out)))));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl Forward {
    fn write(&mut self, v: &Value) {
        let before = self.out.len();
        self.out.extend_from_slice(b"data: ");
        serde_json::to_writer(&mut self.out, v).expect("serializing a JSON value cannot fail");
        self.out.extend_from_slice(b"\n\n");
        self.written = self.written.saturating_add(self.out.len() - before);
    }

    fn chunk(&mut self, index: u64, delta: Value, finish: Option<&str>) {
        if finish.is_some() {
            self.finishes += 1;
        }
        let v = json!({"choices": [{"index": index, "delta": delta, "finish_reason": finish}]});
        self.write(&v);
    }

    /// Ends the stream once it keeps more than [`Self::limit`] (the items
    /// are held until the response ends, unlike a chat stream's text).
    fn check_size(&mut self) {
        if self.written.saturating_add(self.held_bytes) > self.limit && !self.ended {
            tracing::warn!(
                limit = self.limit,
                "upstream Responses stream exceeds upstream.max_response_mb"
            );
            self.error_chunk(
                "The model server response is too large; the response is incomplete.",
                "upstream_response_too_large",
            );
        }
    }

    fn error_chunk(&mut self, message: &str, code: &str) {
        if self.ended {
            return;
        }
        let v = json!({"error": {"message": message, "type": "server_error", "code": code}});
        self.write(&v);
        self.ended = true;
    }

    fn on_event(&mut self, data: &str) {
        if self.ended {
            return;
        }
        let data = data.trim();
        if data == "[DONE]" {
            self.out.extend_from_slice(b"data: [DONE]\n\n");
            self.ended = true;
            return;
        }
        let Ok(Value::Object(ev)) = serde_json::from_str::<Value>(data) else {
            tracing::debug!("dropping non-JSON SSE event from upstream");
            return;
        };
        if let Some(at) = self.waits(&ev) {
            self.held_bytes = self.held_bytes.saturating_add(data.len());
            self.held.push(Held {
                at,
                bytes: data.len(),
                event: ev,
            });
            return;
        }
        let first = self.open_builtins.first().copied();
        self.take(&ev);
        if first.is_some() && self.open_builtins.first().copied() != first {
            self.release();
        }
    }

    /// The output index of an event that belongs to a call (a function call
    /// or a built-in one) behind a built-in item that is still open: it
    /// waits until that item is complete, which decides how the call is
    /// judged, so that nothing of the call is sent before. Model servers
    /// that send one item after the other never have such an event; text
    /// and reasoning never wait.
    fn waits(&self, ev: &Map<String, Value>) -> Option<u64> {
        let at = ev.get("output_index").and_then(Value::as_u64)?;
        if self.open_builtins.first().is_none_or(|open| *open >= at) {
            return None;
        }
        let call = match ev.get("type").and_then(Value::as_str)? {
            "response.output_item.added" | "response.output_item.done" => {
                let ty = ev.get("item")?.get("type")?.as_str()?;
                ty == "function_call" || decides_later_calls(ty)
            }
            "response.function_call_arguments.delta" | "response.function_call_arguments.done" => {
                true
            }
            _ => false,
        };
        call.then_some(at)
    }

    /// Takes the events that no longer wait, in the order they came: called
    /// when a built-in item is complete.
    fn release(&mut self) {
        let free = |f: &Self, at: u64| f.open_builtins.first().is_none_or(|open| *open >= at);
        while self.held.iter().any(|h| free(self, h.at)) {
            self.held_bytes = 0;
            for h in std::mem::take(&mut self.held) {
                if free(self, h.at) {
                    self.take(&h.event);
                } else {
                    self.held_bytes += h.bytes;
                    self.held.push(h);
                }
            }
        }
    }

    fn take(&mut self, ev: &Map<String, Value>) {
        if self.ended {
            return;
        }
        let ty = ev.get("type").and_then(Value::as_str).unwrap_or_default();
        let idx = ev.get("output_index").and_then(Value::as_u64);
        let delta = ev.get("delta").and_then(Value::as_str).unwrap_or_default();
        match ty {
            "response.created" | "response.in_progress" | "response.queued" => {
                if let Some(Value::Object(r)) = ev.get("response") {
                    self.observe_id(r);
                }
            }
            "response.output_item.added" | "response.output_item.done" => {
                let (Some(idx), Some(Value::Object(item))) = (idx, ev.get("item")) else {
                    return;
                };
                self.ensure(idx, item);
                self.reconcile(idx, item);
                if ty == "response.output_item.done" {
                    // A truncated item (`status: incomplete`) ends like a
                    // chat choice that ran out of tokens.
                    let finish = if item.get("status").and_then(Value::as_str) == Some("incomplete")
                    {
                        "length"
                    } else {
                        "stop"
                    };
                    self.finish_item(idx, item, finish);
                }
            }
            "response.output_text.delta" | "response.refusal.delta" => {
                let Some(idx) = idx else { return };
                self.ensure(idx, &type_only("message"));
                let Some(t) = self.items.get_mut(&idx) else {
                    return;
                };
                if t.kind != Kind::Message || t.finished || delta.is_empty() {
                    return;
                }
                let field = if ty == "response.refusal.delta" {
                    t.refusal.push_str(delta);
                    "refusal"
                } else {
                    t.text.push_str(delta);
                    "content"
                };
                self.chunk(idx, json!({ field: delta }), None);
            }
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                let Some(idx) = idx else { return };
                self.ensure(idx, &type_only("reasoning"));
                let Some(t) = self.items.get_mut(&idx) else {
                    return;
                };
                if t.kind != Kind::Reasoning || t.finished || delta.is_empty() {
                    return;
                }
                let summary = ty == "response.reasoning_summary_text.delta";
                let part = ev
                    .get(if summary {
                        "summary_index"
                    } else {
                        "content_index"
                    })
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let (acc, last) = if summary {
                    (&mut t.summary, &mut t.summary_idx)
                } else {
                    (&mut t.rtext, &mut t.rtext_idx)
                };
                // Parts are joined by a blank line (as in the JSON view).
                let mut piece = String::new();
                if last.is_some_and(|p| p != part) {
                    piece.push_str("\n\n");
                }
                *last = Some(part);
                piece.push_str(delta);
                acc.push_str(&piece);
                let field = if summary {
                    "reasoning"
                } else {
                    "reasoning_content"
                };
                self.chunk(idx, json!({ field: piece }), None);
            }
            "response.function_call_arguments.delta" => {
                let Some(idx) = idx else { return };
                self.ensure(idx, &type_only("function_call"));
                let choice = lock(&self.shared).calls_choice;
                let Some(t) = self.items.get_mut(&idx) else {
                    return;
                };
                let (Some(k), Some(choice)) = (t.call, choice) else {
                    return;
                };
                if t.finished || delta.is_empty() {
                    return;
                }
                t.args.push_str(delta);
                self.chunk(
                    choice,
                    json!({"tool_calls": [{"index": k, "function": {"arguments": delta}}]}),
                    None,
                );
            }
            "response.function_call_arguments.done" => {
                let Some(idx) = idx else { return };
                if let Some(Value::String(a)) = ev.get("arguments") {
                    let mut item = type_only("function_call");
                    item.insert("arguments".into(), Value::from(a.as_str()));
                    self.reconcile(idx, &item);
                }
            }
            "response.completed" | "response.incomplete" => {
                let resp = ev
                    .get("response")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let t = if ty == "response.completed" {
                    Terminal::Completed
                } else {
                    match Terminal::of(&resp) {
                        Terminal::Completed => Terminal::Incomplete("max_output_tokens"),
                        t => t,
                    }
                };
                self.terminal(&resp, t);
            }
            "response.failed" => {
                let resp = ev
                    .get("response")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let t = Terminal::of(&resp);
                let (code, message) = match &t {
                    Terminal::Failed { code, message } => (code.clone(), message.clone()),
                    _ => ("server_error".into(), None),
                };
                lock(&self.shared).terminal = Some(Terminal::Failed {
                    code: code.clone(),
                    message: message.clone(),
                });
                self.error_chunk(
                    message
                        .as_deref()
                        .unwrap_or("The model server failed to generate the response."),
                    &code,
                );
            }
            "error" | "" => {
                // `{"type":"error","code","message"}` or `{"error":{...}}`.
                let err = ev
                    .get("error")
                    .filter(|e| e.is_object())
                    .unwrap_or(&Value::Null);
                let pick = |k: &str| {
                    err.get(k).or_else(|| ev.get(k)).and_then(|v| match v {
                        Value::String(s) => Some(s.clone()),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    })
                };
                if ty.is_empty() && err.is_null() {
                    return;
                }
                let message =
                    pick("message").unwrap_or_else(|| "The model server reported an error.".into());
                let code = pick("code").unwrap_or_else(|| "server_error".into());
                let v =
                    json!({"error": {"message": message, "type": "server_error", "code": code}});
                self.write(&v);
                self.ended = true;
            }
            // Progress of built-in tools, annotations, part events, audio:
            // nothing a client may get unrebuilt.
            _ => {}
        }
    }

    fn observe_id(&mut self, resp: &Map<String, Value>) {
        let Some(id) = resp
            .get("id")
            .and_then(Value::as_str)
            .filter(|i| valid_id(i))
        else {
            return;
        };
        if let Some((store, fwd)) = self.bind.take() {
            store.bind(&fwd.shield_id, fwd.binding(id));
            lock(&self.shared).bound = Some(id.to_string());
        }
    }

    /// Starts tracking an item (emitting its creation chunk). The records
    /// kept per item are bounded like the per-choice and per-call state
    /// of the inspector ([`MAX_STREAM_CHOICES`] items that are not
    /// function calls, dropped ones included; [`MAX_TOOL_CALLS`] function
    /// calls): an upstream that opens more ends the stream with an error.
    fn ensure(&mut self, idx: u64, item: &Map<String, Value>) {
        if self.items.contains_key(&idx) || self.ended {
            return;
        }
        let item_type = item.get("type").and_then(Value::as_str).unwrap_or_default();
        if item_type != "function_call" && crate::autonomy::is_call_item(item_type) {
            if let Some(Err(why)) = self.budget.as_ref().map(|m| m.count(1)) {
                // Ended by the inspector, which owns the stream.
                let (message, code) = match why {
                    crate::halt::Stop::TooManyCalls => (
                        "The answer has more tool calls than the tool-call budget allows at \
                         once; the response is incomplete.",
                        crate::autonomy::TOO_MANY_CALLS,
                    ),
                    _ => (
                        "Tool-call budget exceeded; the response is incomplete.",
                        crate::autonomy::BUDGET_EXCEEDED,
                    ),
                };
                let stopped = self.budget.as_ref().is_some_and(|m| m.stop_request(why));
                if stopped {
                    self.stopped = true;
                    self.ended = true;
                } else {
                    self.error_chunk(message, code);
                }
                return;
            }
        }
        let kind = match item_type {
            "message" => Kind::Message,
            "reasoning" => Kind::Reasoning,
            "function_call" => Kind::Calls,
            t if builtin_item_allowed(&self.rcfg, t) => Kind::Other,
            _ => Kind::Dropped,
        };
        let (opened, max) = if kind == Kind::Calls {
            (&mut self.opened_calls, MAX_TOOL_CALLS)
        } else {
            (&mut self.opened_items, MAX_STREAM_CHOICES)
        };
        if *opened >= max {
            tracing::warn!(
                max,
                "upstream Responses stream opens more output items than Shield keeps"
            );
            self.error_chunk(
                "The model server sent more output items than this gateway accepts; the \
                 response is incomplete.",
                "upstream_response_too_large",
            );
            return;
        }
        *opened += 1;
        let mut track = Track::new(kind);
        track.fetch = toolguard::server_fetch(item);
        let decides = track.fetch.is_some()
            || (kind == Kind::Other
                && item
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(decides_later_calls));
        if decides && self.policy.as_ref().is_some_and(ToolPolicy::follows_flow) {
            self.open_builtins.insert(idx);
        }
        match kind {
            Kind::Message | Kind::Reasoning => {
                lock(&self.shared).kinds.insert(idx, kind);
                self.chunk(idx, json!({"role": "assistant"}), None);
            }
            Kind::Calls => {
                let choice = {
                    let mut sh = lock(&self.shared);
                    let c = *sh.calls_choice.get_or_insert(idx);
                    sh.kinds.insert(c, Kind::Calls);
                    c
                };
                let k = self.next_call;
                self.next_call += 1;
                track.call = Some(k);
                lock(&self.shared).call_items.insert(k, idx);
                if let Some(ns) = call_namespace(item) {
                    lock(&self.shared).call_ns.insert(k, ns);
                }
                let call_id = item
                    .get("call_id")
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
                track.name = name.to_string();
                self.chunk(
                    choice,
                    json!({"tool_calls": [{"index": k, "id": call_id, "type": "function",
                        "function": {"name": name, "arguments": ""}}]}),
                    None,
                );
            }
            Kind::Other => {
                lock(&self.shared).kinds.insert(idx, kind);
            }
            Kind::Dropped => {}
        }
        self.items.insert(idx, track);
    }

    /// Streams what a complete item has beyond the deltas seen so far.
    fn reconcile(&mut self, idx: u64, item: &Map<String, Value>) {
        let choice = lock(&self.shared).calls_choice;
        let Some(t) = self.items.get_mut(&idx) else {
            return;
        };
        if t.finished {
            return;
        }
        let mut chunks: Vec<(u64, Value)> = Vec::new();
        match t.kind {
            Kind::Message => {
                let (text, refusal) = message_texts(item);
                if let Some(r) = remainder(&mut t.text, &text) {
                    chunks.push((idx, json!({ "content": r })));
                }
                if let Some(r) = remainder(&mut t.refusal, &refusal) {
                    chunks.push((idx, json!({ "refusal": r })));
                }
            }
            Kind::Reasoning => {
                let (summary, text) = reasoning_texts(item);
                if let Some(r) = remainder(&mut t.summary, &summary) {
                    chunks.push((idx, json!({ "reasoning": r })));
                }
                if let Some(r) = remainder(&mut t.rtext, &text) {
                    chunks.push((idx, json!({ "reasoning_content": r })));
                }
                if self.rcfg.allow_encrypted_reasoning {
                    if let Some(e) = item.get("encrypted_content").and_then(Value::as_str) {
                        lock(&self.shared).encrypted.insert(idx, e.to_string());
                    }
                }
            }
            Kind::Calls => {
                if let (Some(k), Some(choice)) = (t.call, choice) {
                    if let Some(r) = remainder(&mut t.args, &call_args(item)) {
                        chunks.push((
                            choice,
                            json!({"tool_calls": [{"index": k, "function": {"arguments": r}}]}),
                        ));
                    }
                }
            }
            Kind::Other | Kind::Dropped => {}
        }
        for (c, d) in chunks {
            self.chunk(c, d, None);
        }
    }

    /// The upstream item is done: finishes its choice (function calls
    /// finish with the response).
    fn finish_item(&mut self, idx: u64, item: &Map<String, Value>, finish: &str) {
        let Some(t) = self.items.get_mut(&idx) else {
            return;
        };
        if t.finished {
            return;
        }
        t.finished = true;
        self.open_builtins.remove(&idx);
        // An item the response ended without keeps what it was opened as.
        let fetch = if item.contains_key("type") {
            toolguard::server_fetch(item)
        } else {
            t.fetch
        };
        if let Some(tool) = fetch {
            lock(&self.shared).fetched.insert(idx, tool);
        }
        match t.kind {
            Kind::Message | Kind::Reasoning => self.chunk(idx, json!({}), Some(finish)),
            Kind::Other => {
                let after_private = self.private_call_before(idx);
                let private = self.policy.as_ref().is_some_and(|p| {
                    toolguard::builtin_call(item)
                        .is_some_and(|(name, args)| p.flow_private_call(&name, &args))
                });
                {
                    let mut sh = lock(&self.shared);
                    if after_private {
                        sh.after_private.insert(idx);
                    }
                    if private {
                        sh.private_builtins.insert(idx);
                    }
                    sh.others.insert(idx, Value::Object(item.clone()));
                }
                self.chunk(idx, json!({"role": "assistant"}), Some(finish));
            }
            Kind::Calls | Kind::Dropped => {}
        }
    }

    /// Whether a function call in front of the built-in item `idx` (output
    /// order) is private-data access for the session-flow check, by the
    /// tool's class or by a credentials file its arguments name
    /// ([`ToolPolicy::flow_private_call`]). Read here from the arguments
    /// as the model server sent them: the client side gets the arguments
    /// of a call only when the call is complete, which is after the
    /// built-in item that follows it. A call is read once when it is
    /// finished; one still arriving is read as far as it got.
    fn private_call_before(&mut self, idx: u64) -> bool {
        let Some(policy) = self.policy.as_ref() else {
            return false;
        };
        let mut private = false;
        for t in self.items.range_mut(..idx).map(|(_, t)| t) {
            if t.kind != Kind::Calls {
                continue;
            }
            let p = t.private.unwrap_or_else(|| {
                let p = policy.flow_private_call(&t.name, &t.args);
                if p || t.finished {
                    t.private = Some(p);
                }
                p
            });
            private |= p;
        }
        private
    }

    /// `response.completed` / `response.incomplete`.
    fn terminal(&mut self, resp: &Map<String, Value>, t: Terminal) {
        let empty = Map::new();
        let output: Vec<Map<String, Value>> = resp
            .get("output")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|i| i.as_object().cloned().unwrap_or_default())
                    .collect()
            })
            .unwrap_or_default();
        // Built-in items the response ended without completing, and the
        // calls that waited for them.
        while let Some(idx) = self.open_builtins.first().copied() {
            let item = output.get(idx as usize).unwrap_or(&empty).clone();
            self.finish_item(idx, &item, t.finish_reason(false));
            self.open_builtins.remove(&idx);
            self.release();
        }
        for (i, item) in output.iter().enumerate() {
            self.ensure(i as u64, item);
            self.reconcile(i as u64, item);
        }
        if self.ended {
            return;
        }
        let open: Vec<u64> = self
            .items
            .iter()
            .filter(|(_, t)| !t.finished && t.kind != Kind::Calls)
            .map(|(i, _)| *i)
            .collect();
        for idx in open {
            let item = output.get(idx as usize).unwrap_or(&empty).clone();
            self.finish_item(idx, &item, t.finish_reason(false));
        }
        let calls = lock(&self.shared).calls_choice;
        if let Some(c) = calls {
            self.chunk(c, json!({}), Some(t.finish_reason(true)));
        }
        if self.finishes == 0 {
            lock(&self.shared).kinds.insert(EMPTY_CHOICE, Kind::Dropped);
            self.chunk(EMPTY_CHOICE, json!({}), Some(t.finish_reason(false)));
        }
        if let Some(u) = resp.get("usage").and_then(chat_usage) {
            self.write(&json!({"choices": [], "usage": u}));
        }
        lock(&self.shared).terminal = Some(t);
        self.out.extend_from_slice(b"data: [DONE]\n\n");
        self.ended = true;
    }
}

fn type_only(ty: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("type".into(), Value::from(ty));
    m
}

/// One output item of the client stream.
struct OutItem {
    kind: Kind,
    choice: u64,
    id: String,
    status: &'static str,
    text: String,
    text_part: Option<u64>,
    refusal: String,
    refusal_part: Option<u64>,
    next_part: u64,
    summary: String,
    summary_open: bool,
    rtext: String,
    call_id: String,
    name: String,
    args: String,
    encrypted: Option<String>,
    namespace: Option<String>,
    raw: Option<Value>,
    done: bool,
    /// A function call: whether it is private-data access, once read.
    private: Option<bool>,
}

impl OutItem {
    fn new(kind: Kind, choice: u64, id: String) -> Self {
        Self {
            kind,
            choice,
            id,
            status: "in_progress",
            text: String::new(),
            text_part: None,
            refusal: String::new(),
            refusal_part: None,
            next_part: 0,
            summary: String::new(),
            summary_open: false,
            rtext: String::new(),
            call_id: String::new(),
            name: String::new(),
            args: String::new(),
            encrypted: None,
            namespace: None,
            raw: None,
            done: false,
            private: None,
        }
    }

    /// The item as it stands (`status`: the final one when not done).
    fn json(&self, status: &str) -> Value {
        match self.kind {
            Kind::Message => {
                let mut v = message_item(&self.id, status, None, None);
                let mut parts: Vec<(u64, Value)> = Vec::new();
                if let Some(i) = self.text_part {
                    parts.push((
                        i,
                        json!({"type": "output_text", "text": self.text, "annotations": [], "logprobs": []}),
                    ));
                }
                if let Some(i) = self.refusal_part {
                    parts.push((i, json!({"type": "refusal", "refusal": self.refusal})));
                }
                parts.sort_by_key(|(i, _)| *i);
                v["content"] = Value::Array(parts.into_iter().map(|(_, p)| p).collect());
                v
            }
            Kind::Reasoning => reasoning_item(
                &self.id,
                self.summary_open.then_some(self.summary.as_str()),
                (!self.rtext.is_empty()).then_some(self.rtext.as_str()),
                self.encrypted.as_deref(),
            ),
            Kind::Calls => call_item(
                &self.id,
                status,
                &self.call_id,
                &self.name,
                &self.args,
                self.namespace.as_deref(),
            ),
            Kind::Other | Kind::Dropped => self.raw.clone().unwrap_or(Value::Null),
        }
    }
}

/// Cross-item judging of a stream with allowlisted built-in items
/// ([`SeamJudge`]). A built-in item is judged against the output released
/// before it when it is complete, before any of it is sent; it is then
/// announced (`response.output_item.added` with its type, id and status
/// only) and its strings follow in `response.output_item.done` once the
/// output after it was judged too: [`SEAM_BYTES`] of released text, the
/// next built-in item or the end of the stream. Text is never held for
/// this: what a built-in item could complete is in the item, which is
/// withheld (an item without its strings, `incomplete`) when the join
/// would be masked or reported, and a join that would be blocked ends the
/// response like a block of the inspector.
struct Seams {
    judge: SeamJudge,
    /// The last [`SEAM_BYTES`] of the output released so far.
    recent: String,
    pending: Option<Pending>,
}

/// A built-in item waiting for the output after it.
struct Pending {
    pos: usize,
    item: Value,
    strings: Vec<String>,
    after: String,
}

/// The announced form of a built-in item (type, Shield's id, status).
fn builtin_stub(item: &Value, id: &str, status: &str) -> Value {
    json!({"type": item.get("type").cloned().unwrap_or(Value::Null), "id": id, "status": status})
}

/// Inspected chat chunks -> typed Responses events (see the module docs).
struct Back {
    inner: Pin<Box<dyn Stream<Item = Result<Bytes, Infallible>> + Send>>,
    parser: SseParser,
    shared: SharedRef,
    state: AppState,
    ctx: InspectCtx,
    writer: EventWriter,
    shell: Shell,
    seq: u64,
    items: Vec<OutItem>,
    by_choice: BTreeMap<u64, usize>,
    calls: BTreeMap<u64, usize>,
    usage: Option<Value>,
    filter: bool,
    length: bool,
    started: bool,
    /// The terminal event was sent.
    final_sent: bool,
    eof: bool,
    out: Vec<u8>,
    /// Where the released output text goes (stored responses): recorded
    /// once, at the end of the stream, on failure or when the client goes
    /// away.
    record: Option<(Store, Fwd)>,
    /// The tool guard's policy for built-in tool items that act like tool
    /// calls (`None`: the guard is off).
    policy: Option<ToolPolicy>,
    /// A built-in tool item of this response was classed private-data.
    builtin_private: bool,
    /// Function calls (call index) judged by [`Back::blocks_call`].
    judged_calls: BTreeSet<u64>,
    /// Cross-item judging (`None`: no built-in tool is allowlisted or no
    /// response inspector runs).
    seams: Option<Seams>,
}

impl Drop for Back {
    fn drop(&mut self) {
        self.record_output();
    }
}

impl Stream for Back {
    type Item = Bytes;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        let this = self.get_mut();
        if !this.started {
            this.started = true;
            this.start();
            return Poll::Ready(Some(Bytes::from(std::mem::take(&mut this.out))));
        }
        loop {
            if this.eof {
                return Poll::Ready(None);
            }
            match this.inner.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(bytes))) => {
                    match this.parser.push(&bytes) {
                        Ok(events) => {
                            for data in events {
                                this.on_chunk(&data);
                            }
                        }
                        Err(_) => this.fail(
                            "upstream_error",
                            "The response stream could not be processed; it is incomplete.",
                        ),
                    }
                    if !this.out.is_empty() {
                        return Poll::Ready(Some(Bytes::from(std::mem::take(&mut this.out))));
                    }
                }
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => {
                    this.eof = true;
                    if !this.final_sent {
                        this.fail(
                            "upstream_error",
                            "The model server ended the stream before the response was complete.",
                        );
                    }
                    if this.out.is_empty() {
                        return Poll::Ready(None);
                    }
                    return Poll::Ready(Some(Bytes::from(std::mem::take(&mut this.out))));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl Back {
    /// Adds the output text released to the client to the history of the
    /// stored response (once).
    fn record_output(&mut self) {
        let Some((store, fwd)) = self.record.take() else {
            return;
        };
        let (up, fetched) = {
            let sh = lock(&self.shared);
            let Some(up) = sh.bound.clone() else {
                return;
            };
            (up, sh.fetched.values().copied().collect::<Vec<_>>())
        };
        let items: Vec<Value> = self.items.iter().map(|i| i.json(i.status)).collect();
        store.set_turn(
            &fwd.shield_id,
            &up,
            &output_text(&items),
            turn_tools(&fwd, &items, &fetched),
        );
    }

    fn emit(&mut self, ty: &str, mut fields: Map<String, Value>) {
        fields.insert("type".into(), Value::from(ty));
        fields.insert("sequence_number".into(), Value::from(self.seq));
        self.seq += 1;
        self.out.extend_from_slice(b"event: ");
        self.out.extend_from_slice(ty.as_bytes());
        self.out.push(b'\n');
        self.writer.write(&Value::Object(fields), &mut self.out);
    }

    fn snapshot(&self, status: &str, error: Value, incomplete: Option<&str>) -> Value {
        let item_status = if status == "completed" {
            "completed"
        } else {
            "incomplete"
        };
        let output = self
            .items
            .iter()
            .map(|i| i.json(if i.done { i.status } else { item_status }))
            .collect();
        let usage = self.usage.as_ref().and_then(responses_usage);
        self.shell.object(status, output, usage, error, incomplete)
    }

    fn start(&mut self) {
        let snap = self.snapshot("in_progress", Value::Null, None);
        let mut f = Map::new();
        f.insert("response".into(), snap.clone());
        self.emit("response.created", f);
        let mut f = Map::new();
        f.insert("response".into(), snap);
        self.emit("response.in_progress", f);
    }

    fn on_chunk(&mut self, data: &str) {
        if self.final_sent {
            return;
        }
        let data = data.trim();
        if data == "[DONE]" {
            self.finalize();
            return;
        }
        let Ok(Value::Object(chunk)) = serde_json::from_str::<Value>(data) else {
            return;
        };
        if let Some(err) = chunk.get("error").filter(|e| !e.is_null()) {
            let code = err
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("upstream_error")
                .to_string();
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("The model server reported an error; the response is incomplete.")
                .to_string();
            self.fail(&code, &message);
            return;
        }
        if let Some(u) = chunk.get("usage").filter(|u| !u.is_null()) {
            self.usage = Some(u.clone());
        }
        if let Some(Value::Array(choices)) = chunk.get("choices") {
            for c in choices {
                self.choice(c);
            }
        }
    }

    fn choice(&mut self, c: &Value) {
        if self.final_sent {
            return;
        }
        let idx = c.get("index").and_then(Value::as_u64).unwrap_or(0);
        let empty = Map::new();
        let delta = c.get("delta").and_then(Value::as_object).unwrap_or(&empty);
        let finish = c.get("finish_reason").and_then(Value::as_str);
        let kind = lock(&self.shared).kinds.get(&idx).copied().unwrap_or(
            if delta.contains_key("tool_calls") {
                Kind::Calls
            } else if delta.contains_key("reasoning") || delta.contains_key("reasoning_content") {
                Kind::Reasoning
            } else {
                Kind::Message
            },
        );
        let s = |k: &str| {
            delta
                .get(k)
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
        };
        // A block ends every choice: no new item is opened for it.
        let blocking = finish == Some("content_filter");
        match kind {
            Kind::Calls => {
                if let Some(Value::Array(tcs)) = delta.get("tool_calls") {
                    for tc in tcs {
                        self.call_delta(idx, tc);
                    }
                }
            }
            Kind::Message => {
                if !blocking || self.by_choice.contains_key(&idx) {
                    let pos = self.ensure(idx, Kind::Message);
                    if let Some(t) = s("content") {
                        self.text_delta(pos, t);
                    }
                    if let Some(t) = s("refusal") {
                        self.refusal_delta(pos, t);
                    }
                }
            }
            Kind::Reasoning => {
                if !blocking || self.by_choice.contains_key(&idx) {
                    let pos = self.ensure(idx, Kind::Reasoning);
                    if let Some(t) = s("reasoning") {
                        self.summary_delta(pos, t);
                    }
                    if let Some(t) = s("reasoning_content") {
                        self.rtext_delta(pos, t);
                    }
                }
            }
            Kind::Other | Kind::Dropped => {}
        }
        let Some(f) = finish else { return };
        match f {
            "content_filter" => self.filter = true,
            "length" => self.length = true,
            _ => {}
        }
        match kind {
            Kind::Calls => {
                self.close_calls();
            }
            Kind::Message | Kind::Reasoning => {
                if let Some(&p) = self.by_choice.get(&idx) {
                    self.close(p);
                }
            }
            Kind::Other if !blocking => self.other(idx),
            Kind::Other => {}
            Kind::Dropped => {}
        }
    }

    fn added(&mut self, pos: usize) {
        let item = self.items[pos].json("in_progress");
        let mut f = Map::new();
        f.insert("output_index".into(), Value::from(pos));
        f.insert("item".into(), item);
        self.emit("response.output_item.added", f);
    }

    /// The item of a message / reasoning choice (created on first sight).
    fn ensure(&mut self, choice: u64, kind: Kind) -> usize {
        if let Some(&p) = self.by_choice.get(&choice) {
            return p;
        }
        let pos = self.items.len();
        let prefix = if kind == Kind::Reasoning { "rs" } else { "msg" };
        let id = self.shell.item_id(prefix, pos);
        self.items.push(OutItem::new(kind, choice, id));
        self.by_choice.insert(choice, pos);
        self.added(pos);
        pos
    }

    fn fields(&self, pos: usize) -> Map<String, Value> {
        let mut f = Map::new();
        f.insert("item_id".into(), Value::from(self.items[pos].id.as_str()));
        f.insert("output_index".into(), Value::from(pos));
        f
    }

    fn text_delta(&mut self, pos: usize, t: &str) {
        if self.final_sent {
            return;
        }
        let part = match self.items[pos].text_part {
            Some(i) => i,
            None => {
                let i = self.items[pos].next_part;
                self.items[pos].next_part += 1;
                self.items[pos].text_part = Some(i);
                let mut f = self.fields(pos);
                f.insert("content_index".into(), Value::from(i));
                f.insert(
                    "part".into(),
                    json!({"type": "output_text", "text": "", "annotations": [], "logprobs": []}),
                );
                self.emit("response.content_part.added", f);
                i
            }
        };
        self.items[pos].text.push_str(t);
        let mut f = self.fields(pos);
        f.insert("content_index".into(), Value::from(part));
        f.insert("delta".into(), Value::from(t));
        f.insert("logprobs".into(), json!([]));
        self.emit("response.output_text.delta", f);
        self.seam_text(t);
    }

    fn refusal_delta(&mut self, pos: usize, t: &str) {
        if self.final_sent {
            return;
        }
        let part = match self.items[pos].refusal_part {
            Some(i) => i,
            None => {
                let i = self.items[pos].next_part;
                self.items[pos].next_part += 1;
                self.items[pos].refusal_part = Some(i);
                let mut f = self.fields(pos);
                f.insert("content_index".into(), Value::from(i));
                f.insert("part".into(), json!({"type": "refusal", "refusal": ""}));
                self.emit("response.content_part.added", f);
                i
            }
        };
        self.items[pos].refusal.push_str(t);
        let mut f = self.fields(pos);
        f.insert("content_index".into(), Value::from(part));
        f.insert("delta".into(), Value::from(t));
        self.emit("response.refusal.delta", f);
        self.seam_text(t);
    }

    fn summary_delta(&mut self, pos: usize, t: &str) {
        if self.final_sent {
            return;
        }
        if !self.items[pos].summary_open {
            self.items[pos].summary_open = true;
            let mut f = self.fields(pos);
            f.insert("summary_index".into(), Value::from(0));
            f.insert("part".into(), json!({"type": "summary_text", "text": ""}));
            self.emit("response.reasoning_summary_part.added", f);
        }
        self.items[pos].summary.push_str(t);
        let mut f = self.fields(pos);
        f.insert("summary_index".into(), Value::from(0));
        f.insert("delta".into(), Value::from(t));
        self.emit("response.reasoning_summary_text.delta", f);
        self.seam_text(t);
    }

    fn rtext_delta(&mut self, pos: usize, t: &str) {
        if self.final_sent {
            return;
        }
        self.items[pos].rtext.push_str(t);
        let mut f = self.fields(pos);
        f.insert("content_index".into(), Value::from(0));
        f.insert("delta".into(), Value::from(t));
        self.emit("response.reasoning_text.delta", f);
        self.seam_text(t);
    }

    fn call_delta(&mut self, choice: u64, tc: &Value) {
        if self.final_sent {
            return;
        }
        let k = tc.get("index").and_then(Value::as_u64).unwrap_or(0);
        let name = tc.pointer("/function/name").and_then(Value::as_str);
        let pos = match self.calls.get(&k) {
            Some(&p) => {
                if let Some(n) = name {
                    self.items[p].name.push_str(n);
                }
                p
            }
            None => {
                let namespace = lock(&self.shared).call_ns.get(&k).cloned();
                if namespace
                    .as_deref()
                    .is_some_and(|ns| self.blocks_namespace(ns))
                {
                    return;
                }
                if self.blocks_call_count() {
                    return;
                }
                // A new call: the earlier ones are complete.
                if self.close_calls() {
                    return;
                }
                let pos = self.items.len();
                let mut item = OutItem::new(Kind::Calls, choice, self.shell.item_id("fc", pos));
                item.call_id = tc
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                item.name = name.unwrap_or_default().to_string();
                item.namespace = namespace;
                if self.blocks_call(k, &item.name, None) {
                    return;
                }
                self.items.push(item);
                self.calls.insert(k, pos);
                self.added(pos);
                pos
            }
        };
        if self.items[pos].call_id.is_empty() {
            if let Some(id) = tc.get("id").and_then(Value::as_str) {
                self.items[pos].call_id = id.to_string();
            }
        }
        if let Some(a) = tc
            .pointer("/function/arguments")
            .and_then(Value::as_str)
            .filter(|a| !a.is_empty())
        {
            if self.items[pos].done {
                return;
            }
            let name = self.items[pos].name.clone();
            if self.blocks_call(k, &name, Some(a)) {
                return;
            }
            self.items[pos].args.push_str(a);
            let mut f = self.fields(pos);
            f.insert("delta".into(), Value::from(a));
            self.emit("response.function_call_arguments.delta", f);
            self.seam_text(a);
        }
    }

    /// Inspects the namespace of a new function call like a tool name
    /// ([`inspect_identifier`]: it reaches the client whole, outside the
    /// chat view). A blocked one ends the response like a block of the
    /// inspector (`content_filter`) before the call is shown, and nothing
    /// more is read from the upstream.
    fn blocks_namespace(&mut self, ns: &str) -> bool {
        let mut tracker = ResponseTracker::default();
        let blocked = inspect_identifier(&self.state, &self.ctx, ns, &mut tracker).is_err();
        if blocked {
            tracker.blocked = true;
        }
        if let Some(ev) = tracker.take_event(&self.ctx, false) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let state = self.state.clone();
                handle.spawn(async move { state.registry().publish(&ev).await });
            }
        }
        if blocked {
            self.filter = true;
            self.finalize();
            self.eof = true;
        }
        blocked
    }

    /// Closes the function calls shown so far, which are complete. One
    /// whose arguments never came is judged now, like the empty arguments
    /// it has in a complete response ([`Back::blocks_call`]). `true`: a
    /// block ended the response.
    fn close_calls(&mut self) -> bool {
        let open: Vec<(u64, usize)> = self.calls.iter().map(|(k, p)| (*k, *p)).collect();
        for (k, p) in open {
            if self.items[p].done {
                continue;
            }
            if !self.filter {
                let (name, args) = (self.items[p].name.clone(), self.items[p].args.clone());
                if self.blocks_call(k, &name, Some(&args)) {
                    return true;
                }
            }
            self.close(p);
        }
        false
    }

    /// Emits the `done` events of an item.
    fn close(&mut self, pos: usize) {
        if self.items[pos].done {
            return;
        }
        let status = if self.filter || self.length {
            "incomplete"
        } else {
            "completed"
        };
        self.items[pos].done = true;
        self.items[pos].status = status;
        match self.items[pos].kind {
            Kind::Message => {
                if let Some(i) = self.items[pos].text_part {
                    let text = self.items[pos].text.clone();
                    let mut f = self.fields(pos);
                    f.insert("content_index".into(), Value::from(i));
                    f.insert("text".into(), Value::from(text.as_str()));
                    f.insert("logprobs".into(), json!([]));
                    self.emit("response.output_text.done", f);
                    let mut f = self.fields(pos);
                    f.insert("content_index".into(), Value::from(i));
                    f.insert(
                        "part".into(),
                        json!({"type": "output_text", "text": text, "annotations": [], "logprobs": []}),
                    );
                    self.emit("response.content_part.done", f);
                }
                if let Some(i) = self.items[pos].refusal_part {
                    let refusal = self.items[pos].refusal.clone();
                    let mut f = self.fields(pos);
                    f.insert("content_index".into(), Value::from(i));
                    f.insert("refusal".into(), Value::from(refusal.as_str()));
                    self.emit("response.refusal.done", f);
                    let mut f = self.fields(pos);
                    f.insert("content_index".into(), Value::from(i));
                    f.insert(
                        "part".into(),
                        json!({"type": "refusal", "refusal": refusal}),
                    );
                    self.emit("response.content_part.done", f);
                }
            }
            Kind::Reasoning => {
                if self.items[pos].summary_open {
                    let text = self.items[pos].summary.clone();
                    let mut f = self.fields(pos);
                    f.insert("summary_index".into(), Value::from(0));
                    f.insert("text".into(), Value::from(text.as_str()));
                    self.emit("response.reasoning_summary_text.done", f);
                    let mut f = self.fields(pos);
                    f.insert("summary_index".into(), Value::from(0));
                    f.insert("part".into(), json!({"type": "summary_text", "text": text}));
                    self.emit("response.reasoning_summary_part.done", f);
                }
                if !self.items[pos].rtext.is_empty() {
                    let text = self.items[pos].rtext.clone();
                    let mut f = self.fields(pos);
                    f.insert("content_index".into(), Value::from(0));
                    f.insert("text".into(), Value::from(text));
                    self.emit("response.reasoning_text.done", f);
                }
                let choice = self.items[pos].choice;
                self.items[pos].encrypted = lock(&self.shared).encrypted.get(&choice).cloned();
            }
            Kind::Calls => {
                let mut f = self.fields(pos);
                f.insert(
                    "arguments".into(),
                    Value::from(self.items[pos].args.as_str()),
                );
                f.insert("name".into(), Value::from(self.items[pos].name.as_str()));
                self.emit("response.function_call_arguments.done", f);
            }
            Kind::Other | Kind::Dropped => {}
        }
        let item = self.items[pos].json(status);
        let mut f = Map::new();
        f.insert("output_index".into(), Value::from(pos));
        f.insert("item".into(), item);
        self.emit("response.output_item.done", f);
    }

    /// A finished built-in tool item: passed when it passes the DLP, alone
    /// and joined with the output around it ([`Seams`]).
    fn other(&mut self, choice: u64) {
        let (item, after_private) = {
            let mut sh = lock(&self.shared);
            (sh.others.remove(&choice), sh.after_private.remove(&choice))
        };
        let Some(mut item) = item else {
            return;
        };
        if self.final_sent {
            return;
        }
        if !item_passes(&self.state, &self.ctx, &item) {
            lock(&self.shared).private_builtins.remove(&choice);
            spawn_withheld_event(&self.state, &self.ctx);
            return;
        }
        let strings = self.seams.as_ref().map(|_| builtin_strings(&item));
        if let Some(strings) = &strings {
            // The item before it is judged with this one after it.
            let joined = strings.join("\n");
            if self.pending_after(&joined) || self.settle_pending() {
                self.end_filtered();
                return;
            }
            let seams = self.seams.as_mut().expect("checked");
            let v = seams.judge.item(&seams.recent, strings, "");
            let (block, withhold) = (matches!(v, Seam::Block(_)), matches!(v, Seam::Withhold(_)));
            self.publish(SeamJudge::tracker(v), withhold);
            if withhold {
                lock(&self.shared).private_builtins.remove(&choice);
                return;
            }
            if block && !self.ctx.shadow {
                self.end_filtered();
                return;
            }
        }
        if self.blocks_builtin_call(&item, choice, after_private) {
            return;
        }
        // Function calls after it in the output that the model server
        // started, and Shield showed, before it was complete.
        let shown: Vec<(u64, usize)> = self.calls.iter().map(|(k, p)| (*k, *p)).collect();
        for (k, p) in shown {
            let i = &self.items[p];
            let (name, args) = (i.name.clone(), i.args.clone());
            let known = i.done || !args.is_empty();
            if self.blocks_call(k, &name, known.then_some(args.as_str())) {
                return;
            }
        }
        let pos = self.items.len();
        let id = self.shell.item_id("bt", pos);
        if let Some(o) = item.as_object_mut() {
            o.insert("id".into(), Value::from(id.as_str()));
        }
        if let (Some(strings), Some(seams)) = (strings, self.seams.as_mut()) {
            push_tail(&mut seams.recent, &strings.join("\n"));
            let stub = builtin_stub(&item, &id, "in_progress");
            seams.pending = Some(Pending {
                pos,
                item,
                strings,
                after: String::new(),
            });
            let mut out = OutItem::new(Kind::Other, choice, id);
            out.raw = Some(stub.clone());
            self.items.push(out);
            let mut f = Map::new();
            f.insert("output_index".into(), Value::from(pos));
            f.insert("item".into(), stub);
            self.emit("response.output_item.added", f);
            return;
        }
        let mut out = OutItem::new(Kind::Other, choice, String::new());
        out.raw = Some(item.clone());
        out.done = true;
        out.status = "completed";
        self.items.push(out);
        let mut f = Map::new();
        f.insert("output_index".into(), Value::from(pos));
        f.insert("item".into(), item.clone());
        self.emit("response.output_item.added", f);
        let mut f = Map::new();
        f.insert("output_index".into(), Value::from(pos));
        f.insert("item".into(), item);
        self.emit("response.output_item.done", f);
    }

    /// Publishes a response event (in the background).
    fn publish(&self, mut tracker: ResponseTracker, redacted: bool) {
        if let Some(ev) = tracker.take_event(&self.ctx, redacted) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let state = self.state.clone();
                handle.spawn(async move { state.registry().publish(&ev).await });
            }
        }
    }

    /// Ends the response like a block of the inspector (`content_filter`);
    /// nothing more is read from the upstream.
    fn end_filtered(&mut self) {
        self.filter = true;
        self.finalize();
        self.eof = true;
    }

    /// Released output text: the context of the next built-in item, and
    /// the output after a pending one.
    fn seam_text(&mut self, t: &str) {
        let Some(seams) = self.seams.as_mut() else {
            return;
        };
        push_tail(&mut seams.recent, t);
        if self.pending_after(t) {
            self.end_filtered();
        }
    }

    /// Adds output after the pending built-in item; judges it once
    /// [`SEAM_BYTES`] are there. `true`: the response must end blocked.
    fn pending_after(&mut self, t: &str) -> bool {
        let Some(p) = self.seams.as_mut().and_then(|s| s.pending.as_mut()) else {
            return false;
        };
        let room = SEAM_BYTES.saturating_sub(p.after.len());
        p.after.push_str(head(t, room));
        t.len() >= room && self.settle_pending()
    }

    /// Judges the pending built-in item with the output after it and sends
    /// its `done` event: the item, or (withheld) the item without its
    /// strings. `true`: the response must end blocked.
    fn settle_pending(&mut self) -> bool {
        let Some(seams) = self.seams.as_mut() else {
            return false;
        };
        let Some(p) = seams.pending.take() else {
            return false;
        };
        let v = seams.judge.item("", &p.strings, &p.after);
        let block = matches!(v, Seam::Block(_)) && !self.ctx.shadow;
        let pass = match v {
            Seam::Pass => true,
            Seam::Block(_) => !block,
            Seam::Withhold(_) => false,
        };
        self.publish(SeamJudge::tracker(v), !pass);
        let item = if pass {
            p.item
        } else {
            let id = self.items[p.pos].id.clone();
            builtin_stub(&p.item, &id, "incomplete")
        };
        let out = &mut self.items[p.pos];
        out.raw = Some(item.clone());
        out.done = true;
        out.status = if pass { "completed" } else { "incomplete" };
        let mut f = Map::new();
        f.insert("output_index".into(), Value::from(p.pos));
        f.insert("item".into(), item);
        self.emit("response.output_item.done", f);
        block
    }

    /// The tool guard's per-call checks on a built-in tool item that acts
    /// like a tool call ([`toolguard::builtin_call`]), before any of it is
    /// sent, with the actions a function call gets. The function calls in
    /// front of it count for the session-flow check: those shown so far by
    /// the tool's class, and `after_private`, which the upstream side
    /// found from their arguments as well
    /// ([`Forward::private_call_before`]); `at`: its output index, for what
    /// the model server fetched before it ([`Back::policy_at`]). A block
    /// ends the response like a block of the inspector (`content_filter`),
    /// and nothing more is read from the upstream.
    fn blocks_builtin_call(&mut self, item: &Value, at: u64, after_private: bool) -> bool {
        let Some(policy) = self.policy_at(at) else {
            return false;
        };
        let Some((name, args)) = item.as_object().and_then(toolguard::builtin_call) else {
            return false;
        };
        let private = self.builtin_private
            || after_private
            || self
                .items
                .iter()
                .any(|i| i.kind == Kind::Calls && policy.flow_private(&i.name));
        let mut v = Vec::new();
        policy.check_builtin(&name, &args, &mut v);
        self.builtin_private |= policy.check_flow(&name, Some(&args), private, &mut v);
        self.blocks(v)
    }

    /// Reports what a tool-guard check found (`true`: it blocks, and the
    /// response ended like a block of the inspector).
    fn blocks(&mut self, v: Vec<toolguard::Violation>) -> bool {
        if v.is_empty() {
            return false;
        }
        let mut tracker = ResponseTracker::default();
        let blocked = toolguard::apply(v, self.ctx.shadow, &mut tracker).is_err();
        self.publish(tracker, false);
        if blocked {
            self.end_filtered();
        }
        blocked
    }

    /// The tool guard's policy for the item at output index `at`: in a
    /// session tainted by what the model server fetched with an item in
    /// front of it, when it was not tainted already
    /// ([`ToolPolicy::tainted_by`]).
    fn policy_at(&self, at: u64) -> Option<ToolPolicy> {
        let policy = self.policy.as_ref()?;
        let fetched = lock(&self.shared)
            .fetched
            .range(..at)
            .map(|(_, tool)| *tool)
            .find(|tool| policy.taints(tool));
        fetched
            .and_then(|tool| policy.tainted_by(tool))
            .or_else(|| Some(policy.clone()))
    }

    /// The session-flow check of function call `k` for what the inspector,
    /// which judged it in the chat view, did not know: content the model
    /// server fetched in front of it (the whole decision is made here:
    /// [`Back::policy_at`]), else a built-in call in front of it which is
    /// private-data access ([`ToolPolicy::check_flow_after_builtin`]).
    ///
    /// Decided once: on the name before the call is shown, when that is
    /// enough to block it, else on the arguments before any is sent
    /// (`args`, which the inspector releases whole; `None`: not known yet).
    /// A block ends the response.
    fn blocks_call(&mut self, k: u64, name: &str, args: Option<&str>) -> bool {
        if self.judged_calls.contains(&k) {
            return false;
        }
        let (at, after_private) = {
            let sh = lock(&self.shared);
            let Some(at) = sh.call_items.get(&k).copied() else {
                return false;
            };
            (at, sh.private_builtins.range(..at).next().is_some())
        };
        let Some(policy) = self.policy_at(at) else {
            return false;
        };
        let known = self.policy.as_ref().is_some_and(ToolPolicy::tainted);
        if !policy.tainted()
            || (known && !after_private)
            || (args.is_none() && policy.flow_needs_args(name))
        {
            return false;
        }
        let before = self.private_call_shown(k, &policy);
        let mut v = Vec::new();
        if known {
            policy.check_flow_after_builtin(name, args.unwrap_or_default(), before, &mut v);
        } else {
            policy.check_flow(name, args, before || after_private, &mut v);
            // The arguments may still make it private-data access itself.
            if args.is_none() && !v.iter().any(|v| v.block) {
                return false;
            }
        }
        self.judged_calls.insert(k);
        self.blocks(v)
    }

    /// Whether a function call shown before call `k` is private-data
    /// access: the inspector judged call `k` with it.
    fn private_call_shown(&mut self, k: u64, policy: &ToolPolicy) -> bool {
        let before: Vec<usize> = self.calls.range(..k).map(|(_, p)| *p).collect();
        before.into_iter().any(|p| {
            let i = &mut self.items[p];
            let private = i
                .private
                .unwrap_or_else(|| policy.flow_private_call(&i.name, &i.args));
            if private || i.done {
                i.private = Some(private);
            }
            private
        })
    }

    /// One more function call of the response: function calls and built-in
    /// calls count together toward `max_tool_calls_per_response`
    /// ([`ToolPolicy::count_function_call`]). A block ends the response
    /// like a blocked built-in call.
    fn blocks_call_count(&mut self) -> bool {
        let Some(policy) = self.policy.clone() else {
            return false;
        };
        let mut v = Vec::new();
        policy.count_function_call(&mut v);
        self.blocks(v)
    }

    /// End of the inspected stream (`[DONE]`).
    fn finalize(&mut self) {
        if !self.final_sent && self.settle_pending() {
            self.filter = true;
        }
        let terminal = lock(&self.shared).terminal.clone();
        let outcome = if self.filter {
            Some(("response.incomplete", "incomplete", Some("content_filter")))
        } else {
            match terminal {
                Some(Terminal::Completed) if self.length => Some((
                    "response.incomplete",
                    "incomplete",
                    Some("max_output_tokens"),
                )),
                Some(Terminal::Completed) => Some(("response.completed", "completed", None)),
                Some(Terminal::Incomplete(r)) => {
                    Some(("response.incomplete", "incomplete", Some(r)))
                }
                Some(Terminal::Failed { .. }) | None => None,
            }
        };
        let Some((event, status, reason)) = outcome else {
            self.fail(
                "upstream_error",
                "The model server ended the stream before the response was complete.",
            );
            return;
        };
        self.final_sent = true;
        let open: Vec<usize> = (0..self.items.len())
            .filter(|p| !self.items[*p].done)
            .collect();
        for p in open {
            self.close(p);
        }
        let snap = self.snapshot(status, Value::Null, reason);
        let mut f = Map::new();
        f.insert("response".into(), snap);
        self.emit(event, f);
        self.record_output();
    }

    /// An `error` event, then `response.failed` with what was released.
    fn fail(&mut self, code: &str, message: &str) {
        if self.final_sent {
            return;
        }
        self.settle_pending();
        self.final_sent = true;
        let mut f = Map::new();
        f.insert("code".into(), Value::from(code));
        f.insert("message".into(), Value::from(message));
        f.insert("param".into(), Value::Null);
        self.emit("error", f);
        let snap = self.snapshot("failed", json!({"code": code, "message": message}), None);
        let mut f = Map::new();
        f.insert("response".into(), snap);
        self.emit("response.failed", f);
        self.record_output();
    }
}

/// The streamed response body (see the module docs). `hold` (the in-flight
/// slot) is held until the stream task ends.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_body<H: Send + 'static>(
    state: &AppState,
    upstream: Upstream,
    ctx: InspectCtx,
    fwd: Fwd,
    guard: ActiveRequestGuard,
    permit: OwnedSemaphorePermit,
    meter: StreamMeter,
    hold: H,
) -> Body {
    let shared: SharedRef = Arc::new(Mutex::new(Shared::default()));
    let rcfg = state.config().inbound.responses_api.clone();
    let bind = fwd
        .store
        .then(|| (state.inner.responses.clone(), fwd.clone()));
    let record = fwd
        .store
        .then(|| (state.inner.responses.clone(), fwd.clone()));
    let policy = ToolPolicy::with_cache(
        &state.config().tool_guard,
        &ctx.with_stage(Stage::ResponseChunk),
        &state.inner.tool_policy,
    )
    .map(|p| p.tracking_fetches(&state.config().tool_guard));
    // One count of the response's tool calls: its function calls (the
    // inspector) and its built-in calls (here).
    let calls = crate::autonomy::CallMeter::new(state, &ctx, Stage::ResponseChunk);
    let inspector_calls = calls.as_ref().map(crate::autonomy::CallMeter::total);
    let forward = Forward {
        inner: upstream,
        parser: SseParser::default(),
        shared: shared.clone(),
        items: BTreeMap::new(),
        next_call: 0,
        finishes: 0,
        ended: false,
        eof: false,
        rcfg,
        bind,
        out: Vec::new(),
        written: 0,
        limit: usize::try_from(state.config().upstream.max_response_mb.max(1))
            .unwrap_or(usize::MAX)
            .saturating_mul(1024 * 1024),
        opened_items: 0,
        opened_calls: 0,
        policy: policy.clone(),
        open_builtins: BTreeSet::new(),
        held: Vec::new(),
        held_bytes: 0,
        budget: calls,
        stopped: false,
    };
    let request_id = ctx.request_id;
    let inspector = StreamInspector::new(
        state.clone(),
        Endpoint::ChatCompletions,
        Box::pin(forward),
        ctx.clone(),
        Some(guard),
        Some(permit),
    )
    .counting_calls_with(inspector_calls)
    // Usage chunks reach the translation (rebuilt to numbers by the
    // inspector) for `response.completed`.
    .with_meter(meter, true);
    let back = Back {
        inner: Box::pin(inspector.into_body_stream()),
        parser: SseParser::default(),
        shared,
        state: state.clone(),
        writer: EventWriter::new(state.config().stream.padding),
        shell: Shell {
            id: fwd.shield_id,
            created_at: now_s(),
            model: ctx.model.clone(),
            echo: fwd.echo,
        },
        ctx: ctx.with_stage(Stage::ResponseChunk),
        seq: 0,
        items: Vec::new(),
        by_choice: BTreeMap::new(),
        calls: BTreeMap::new(),
        usage: None,
        filter: false,
        length: false,
        started: false,
        final_sent: false,
        eof: false,
        out: Vec::new(),
        record,
        policy,
        builtin_private: false,
        judged_calls: BTreeSet::new(),
        seams: (!state
            .config()
            .inbound
            .responses_api
            .allow_builtin_tools
            .is_empty())
        .then(|| SeamJudge::new(state, &ctx))
        .flatten()
        .map(|judge| Seams {
            judge,
            recent: String::new(),
            pending: None,
        }),
    };
    client_body(state, request_id, back, hold)
}

/// Stream items queued between the stream task and the connection.
const CLIENT_QUEUE: usize = 4;

/// Ends a client body whose reader stopped reading (not a clean end).
#[derive(Debug, thiserror::Error)]
#[error("client stopped reading the stream")]
struct ClientStalled;

async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

/// The client body: the stream runs in its own task (keepalive comments
/// after `stream.keepalive_s` of silence, abort after `stream.client_stall_s`
/// without the client reading), like the chat route's.
fn client_body<S, H>(state: &AppState, request_id: uuid::Uuid, body: S, hold: H) -> Body
where
    S: Stream<Item = Bytes> + Send + 'static,
    H: Send + 'static,
{
    let cfg = &state.config().stream;
    let keepalive = (cfg.keepalive_s > 0).then(|| Duration::from_secs(cfg.keepalive_s));
    let stall = (cfg.client_stall_s > 0).then(|| Duration::from_secs(cfg.client_stall_s));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(CLIENT_QUEUE);
    let stalled = Arc::new(AtomicBool::new(false));
    let flag = stalled.clone();
    tokio::spawn(async move {
        let _hold = hold;
        futures::pin_mut!(body);
        let mut last = tokio::time::Instant::now();
        loop {
            let next_keepalive = keepalive.map(|k| crate::clock::after(last, k));
            let item = tokio::select! {
                biased;
                () = tx.closed() => return,
                item = body.next() => match item {
                    Some(b) => b,
                    None => return,
                },
                () = sleep_until(next_keepalive), if next_keepalive.is_some() => {
                    Bytes::from_static(KEEPALIVE)
                }
            };
            let sent = match stall {
                None => tx.send(item).await.is_ok(),
                Some(limit) => match tokio::time::timeout(limit, tx.send(item)).await {
                    Ok(r) => r.is_ok(),
                    Err(_) => {
                        tracing::info!(
                            %request_id,
                            "client accepted no stream data for {limit:?}; aborting the response"
                        );
                        flag.store(true, Ordering::Release);
                        false
                    }
                },
            };
            if !sent {
                return;
            }
            last = tokio::time::Instant::now();
        }
    });
    Body::from_stream(futures::stream::poll_fn(
        move |cx| -> Poll<Option<Result<Bytes, ClientStalled>>> {
            match rx.poll_recv(cx) {
                Poll::Ready(Some(b)) => Poll::Ready(Some(Ok(b))),
                Poll::Ready(None) if stalled.swap(false, Ordering::Acquire) => {
                    Poll::Ready(Some(Err(ClientStalled)))
                }
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            }
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_config::{BuiltinToolType, ToolGuardConfig};

    fn forward(limit: usize) -> Forward {
        let cfg = ToolGuardConfig::default();
        let source = shield_core::Source::from_peer("127.0.0.1".parse().unwrap());
        let ctx = InspectCtx::new(uuid::Uuid::nil(), source, Stage::ResponseChunk, "/");
        Forward {
            inner: Box::pin(futures::stream::empty()),
            parser: SseParser::default(),
            shared: SharedRef::default(),
            items: BTreeMap::new(),
            next_call: 0,
            finishes: 0,
            ended: false,
            eof: false,
            rcfg: ResponsesApiConfig {
                allow_builtin_tools: vec![BuiltinToolType::Shell, BuiltinToolType::WebSearch],
                ..Default::default()
            },
            bind: None,
            out: Vec::new(),
            written: 0,
            limit,
            opened_items: 0,
            opened_calls: 0,
            policy: ToolPolicy::new(&cfg, &ctx).map(|p| p.tracking_fetches(&cfg)),
            open_builtins: BTreeSet::new(),
            held: Vec::new(),
            held_bytes: 0,
            budget: None,
            stopped: false,
        }
    }

    /// Takes one event; what went on to the inspection.
    fn push(f: &mut Forward, ev: Value) -> String {
        f.on_event(&ev.to_string());
        f.check_size();
        String::from_utf8(std::mem::take(&mut f.out)).unwrap()
    }

    fn item(ty: &str, at: u64, item: Value) -> Value {
        json!({"type": format!("response.output_item.{ty}"), "output_index": at, "item": item})
    }

    fn args(at: u64, delta: &str) -> Value {
        json!({"type": "response.function_call_arguments.delta", "output_index": at,
            "delta": delta})
    }

    fn call(name: &str) -> Value {
        json!({"type": "function_call", "call_id": name, "name": name, "arguments": ""})
    }

    fn search(status: &str) -> Value {
        json!({"type": "web_search_call", "status": status})
    }

    fn shell() -> Value {
        json!({"type": "shell_call", "call_id": "s", "action": {"commands": ["ls"]}})
    }

    /// Items that arrive one after the other go on at once.
    #[test]
    fn nothing_waits_when_items_come_in_order() {
        let mut f = forward(1 << 20);
        push(&mut f, item("added", 0, search("in_progress")));
        assert!(push(&mut f, item("done", 0, search("completed"))).contains("stop"));
        assert!(push(&mut f, item("added", 1, call("f"))).contains("\"f\""));
        assert!(push(&mut f, args(1, "{}")).contains("{}"));
        push(&mut f, item("done", 1, call("f")));
        push(&mut f, item("added", 2, shell()));
        assert!(push(&mut f, item("done", 2, shell())).contains("stop"));
        assert!(push(&mut f, item("added", 3, call("g"))).contains("\"g\""));
        assert!(f.held.is_empty() && f.open_builtins.is_empty());
    }

    /// Calls wait for the built-in items in front of them, in their order;
    /// text does not.
    #[test]
    fn calls_wait_for_the_open_item_in_front_of_them() {
        let mut f = forward(1 << 20);
        push(&mut f, item("added", 0, search("in_progress")));
        for ev in [
            item("added", 1, shell()),
            item("added", 2, call("f")),
            args(2, "{\"a\":"),
            args(2, "1}"),
            item("done", 2, call("f")),
        ] {
            assert_eq!(push(&mut f, ev), "");
        }
        let text = json!({"type": "response.output_text.delta", "output_index": 3,
            "delta": "still here"});
        assert!(push(&mut f, text).contains("still here"));
        // The search is complete: the shell call opens, the function call
        // waits for it now.
        assert!(!push(&mut f, item("done", 0, search("completed"))).contains("\"f\""));
        assert_eq!(f.held.len(), 4);
        let out = push(&mut f, item("done", 1, shell()));
        let at = |s: &str| out.find(s).unwrap_or_else(|| panic!("{s}: {out}"));
        assert!(at("\"f\"") < at("{\\\"a\\\":") && at("{\\\"a\\\":") < at(":\"1}\""));
        assert!(f.held.is_empty() && f.held_bytes == 0);
        assert_eq!(lock(&f.shared).fetched.get(&0), Some(&"web_search"));
    }

    /// The end of the response completes what is open; what waits counts
    /// toward the size limit.
    #[test]
    fn what_waits_is_bounded_and_ends_with_the_response() {
        let mut f = forward(1 << 20);
        push(&mut f, item("added", 0, search("in_progress")));
        push(&mut f, item("added", 1, call("f")));
        push(&mut f, args(1, "{}"));
        let out = push(
            &mut f,
            json!({"type": "response.completed", "response": {"output": [
                search("completed"), call("f")]}}),
        );
        assert!(out.contains("\"f\"") && out.contains("{}") && out.contains("[DONE]"));
        assert!(f.held.is_empty());

        let mut f = forward(4096);
        push(&mut f, item("added", 0, search("in_progress")));
        push(&mut f, item("added", 1, call("f")));
        let out: String = (0..100)
            .map(|_| push(&mut f, args(1, &"x".repeat(100))))
            .collect();
        assert!(
            f.ended && out.contains("upstream_response_too_large"),
            "{out}"
        );
        assert!(f.held.len() < 40 && !out.contains("xxx"));
    }
}
