//! Server-Sent Events parsing and the streaming response inspector.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::time::Instant;

use bytes::Bytes;
use futures::{FutureExt, Stream, StreamExt};
use serde_json::{json, Map, Value};
use shield_config::GuardAction;
use shield_core::{ActiveRequestGuard, InspectCtx, Stage};
use tokio::sync::OwnedSemaphorePermit;

use crate::moderation::{CheckResult, Moderation, StreamModeration};
use crate::quota::StreamMeter;
use crate::request::Endpoint;
use crate::response::{
    drop_logprobs, sanitize_choice, sanitize_message, sanitize_top_level, Blocked, ChoiceState,
    CombinedScan, FieldKey, IdentKey, ResponseMeta, ResponseTracker, TEXT_FIELDS,
};
use crate::state::AppState;
use crate::stream_shape::{Coalescer, EventWriter, LoopDetector};
use crate::toolguard::{self, CallKey, StreamCalls, ToolPolicy};

const MAX_EVENT_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("SSE event exceeds {MAX_EVENT_BYTES} bytes")]
pub struct SseOverflow;

/// Incremental SSE parser returning the joined `data:` payload of each event.
#[derive(Debug, Default)]
pub struct SseParser {
    buf: Vec<u8>,
    /// Bytes of `buf` already searched for an event terminator.
    scanned: usize,
}

impl SseParser {
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>, SseOverflow> {
        // Raw CR only appears as a line terminator (JSON escapes it).
        self.buf
            .extend(chunk.iter().copied().filter(|b| *b != b'\r'));
        let mut out = Vec::new();
        // Events are cut out by offset and the buffer is compacted once, so
        // a read carrying many small events costs O(read), not O(read²).
        let mut start = 0;
        let mut from = self.scanned.saturating_sub(1);
        while let Some(rel) = find(&self.buf[from..], b"\n\n") {
            let pos = from + rel;
            if let Some(data) = parse_event(&self.buf[start..pos]) {
                out.push(data);
            }
            start = pos + 2;
            from = start;
        }
        self.buf.drain(..start);
        self.scanned = self.buf.len();
        if self.buf.len() > MAX_EVENT_BYTES {
            return Err(SseOverflow);
        }
        Ok(out)
    }

    /// Returns a trailing event not terminated by a blank line.
    pub fn finish(&mut self) -> Option<String> {
        let rest = std::mem::take(&mut self.buf);
        self.scanned = 0;
        parse_event(&rest)
    }
}

/// Position of `needle` (2 bytes) in `hay`.
fn find(hay: &[u8], needle: &[u8; 2]) -> Option<usize> {
    let mut i = 0;
    while let Some(p) = hay[i..].iter().position(|b| *b == needle[0]) {
        let at = i + p;
        match hay.get(at + 1) {
            Some(b) if *b == needle[1] => return Some(at),
            Some(_) => i = at + 1,
            None => return None,
        }
    }
    None
}

fn parse_event(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut data: Option<String> = None;
    for line in text.split('\n') {
        if let Some(rest) = line.strip_prefix("data:") {
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            match &mut data {
                Some(d) => {
                    d.push('\n');
                    d.push_str(rest);
                }
                None => data = Some(rest.to_string()),
            }
        }
    }
    data
}

/// Output size at which draining ready upstream items stops.
const DRAIN_MAX_BYTES: usize = 32 * 1024;
/// Upstream items handled per drain, so a fast upstream cannot starve the
/// runtime.
const DRAIN_MAX_ITEMS: usize = 256;

type Upstream = Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>;

pub(crate) struct StreamInspector {
    state: AppState,
    endpoint: Endpoint,
    upstream: Upstream,
    parser: SseParser,
    ctx: InspectCtx,
    shadow: bool,
    strip_logprobs: bool,
    choices: BTreeMap<u64, ChoiceState>,
    /// Shield-owned id/object/created/model of every chunk.
    meta: ResponseMeta,
    /// Serialized output not yet handed to the client.
    out: Vec<u8>,
    writer: EventWriter,
    coalescer: Option<Coalescer>,
    done: bool,
    saw_done: bool,
    /// Upstream finished (or sent `[DONE]`); waiting for final checks.
    closing: bool,
    /// Send `[DONE]` once closing completes.
    close_with_done: bool,
    tracker: ResponseTracker,
    moderation: Option<StreamModeration>,
    /// Finishing choice objects waiting for their final moderation.
    stash: BTreeMap<u64, Value>,
    tool_policy: Option<ToolPolicy>,
    /// Tool calls per choice (argument text held until complete).
    calls: BTreeMap<u64, StreamCalls>,
    /// Repetition loop detectors per choice (D63); empty when off.
    loops: BTreeMap<u64, LoopDetector>,
    loops_on: bool,
    /// Cross-field / cross-choice scan of the whole response (RSP-7).
    combined: CombinedScan,
    /// Quota meter fed with every upstream chunk (ING-5).
    meter: Option<StreamMeter>,
    /// The client asked for the usage chunk; otherwise Shield's forced
    /// `include_usage` chunk is consumed by the meter and not forwarded.
    client_usage: bool,
    _guard: Option<ActiveRequestGuard>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl StreamInspector {
    pub(crate) fn new(
        state: AppState,
        endpoint: Endpoint,
        upstream: Upstream,
        ctx: InspectCtx,
        guard: Option<ActiveRequestGuard>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        let shadow = ctx.shadow;
        let strip_logprobs = drop_logprobs(&state);
        let ctx = ctx.with_stage(Stage::ResponseChunk);
        let meta = ResponseMeta::new(endpoint, true, &ctx);
        let moderation =
            Moderation::for_request(&state, &ctx).map(|m| StreamModeration::new(m, &ctx));
        let loops_on = state.config().stream.loop_breaker.action != GuardAction::Off;
        let combined = CombinedScan::new(&state.registry().response_inspectors, &ctx);
        let writer = EventWriter::new(state.config().stream.padding);
        let coalescer = Coalescer::new(&state.config().stream, endpoint != Endpoint::Completions);
        let tool_policy = match endpoint {
            Endpoint::Completions => None,
            _ => ToolPolicy::new(&state.config().tool_guard, &ctx),
        };
        Self {
            state,
            endpoint,
            upstream,
            parser: SseParser::default(),
            ctx,
            shadow,
            strip_logprobs,
            choices: BTreeMap::new(),
            meta,
            out: Vec::new(),
            writer,
            coalescer,
            done: false,
            saw_done: false,
            closing: false,
            close_with_done: true,
            tracker: ResponseTracker::default(),
            moderation,
            stash: BTreeMap::new(),
            loops_on,
            tool_policy,
            calls: BTreeMap::new(),
            loops: BTreeMap::new(),
            combined,
            meter: None,
            client_usage: true,
            _guard: guard,
            _permit: permit,
        }
    }

    /// Feeds every upstream chunk to `meter`; strips `usage` from the
    /// client stream unless `client_usage`.
    pub(crate) fn with_meter(mut self, meter: StreamMeter, client_usage: bool) -> Self {
        self.meter = Some(meter);
        self.client_usage = client_usage;
        self
    }

    pub(crate) fn into_body_stream(self) -> impl Stream<Item = Result<Bytes, Infallible>> + Send {
        futures::stream::unfold(Some(self), |st| async move {
            let mut st = st?;
            loop {
                if !st.out.is_empty() {
                    let b = Bytes::from(std::mem::take(&mut st.out));
                    return Some((Ok(b), Some(st)));
                }
                if st.done {
                    st.publish().await;
                    return None;
                }
                if st.closing && st.moderation.as_ref().is_none_or(|m| !m.finals_pending()) {
                    st.finish_close();
                    continue;
                }
                let reading = !st.closing;
                let checking = st.moderation.as_ref().is_some_and(|m| m.has_inflight());
                let deadline = st.coalescer.as_ref().and_then(Coalescer::deadline);
                tokio::select! {
                    biased;
                    r = next_check(&mut st.moderation), if checking => st.on_check(r).await,
                    _ = sleep_until(deadline), if deadline.is_some() => st.flush_coalesced(),
                    item = st.upstream.next(), if reading => {
                        st.on_upstream(item);
                        st.drain_ready();
                    }
                }
            }
        })
    }

    /// Handles further upstream items that are already available, so many
    /// small chunks become one client write. Never waits: stops at the first
    /// pending read, and wherever the `select!` above would have preferred
    /// something else (a moderation result or an elapsed coalescer
    /// deadline), after a close or block, or once enough output is queued.
    /// Items are still handled one at a time, in order, so a block or close
    /// mid-batch ends the drain before anything later is looked at.
    fn drain_ready(&mut self) {
        for _ in 0..DRAIN_MAX_ITEMS {
            if self.done || self.closing || self.out.len() >= DRAIN_MAX_BYTES {
                return;
            }
            if self.moderation.as_ref().is_some_and(|m| m.has_inflight()) {
                return;
            }
            let due = self.coalescer.as_ref().and_then(Coalescer::deadline);
            if due.is_some_and(|d| d <= Instant::now()) {
                return;
            }
            match self.upstream.next().now_or_never() {
                Some(item) => self.on_upstream(item),
                None => return,
            }
        }
    }

    fn on_upstream(&mut self, item: Option<reqwest::Result<Bytes>>) {
        match item {
            Some(Ok(bytes)) => match self.parser.push(&bytes) {
                Ok(events) => {
                    for data in events {
                        self.handle_data(&data);
                        if self.done || self.closing {
                            break;
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "upstream SSE overflow; closing stream");
                    self.done = true;
                }
            },
            Some(Err(e)) => {
                tracing::warn!(error = %e, "upstream stream error");
                self.close(false);
            }
            None => {
                if let Some(data) = self.parser.finish() {
                    self.handle_data(&data);
                }
                if !self.done && !self.closing {
                    self.close(!self.saw_done);
                }
            }
        }
    }

    /// Handles a completed moderator check.
    async fn on_check(&mut self, r: CheckResult) {
        let Some(m) = self.moderation.as_mut() else {
            return;
        };
        if m.is_stale(&r) {
            return;
        }
        let (block, ev) = m.judge(&self.state, &r, &mut self.tracker);
        if let Some(ev) = ev {
            self.state.registry().publish(&ev).await;
        }
        if block {
            self.block_now(r.index);
            return;
        }
        let index = r.index;
        let release = m.complete(r);
        if !release.pieces.is_empty() {
            self.push_choice_value(self.choice_value(index, &release.pieces, None));
        }
        if release.final_done {
            if let Some(c) = self.stash.remove(&index) {
                self.push_choice_value(c);
            }
        }
    }

    /// Upstream is finished: flush held text, start final checks and end
    /// the stream once they pass (`with_done`: send `[DONE]`).
    fn close(&mut self, with_done: bool) {
        self.flush_coalesced();
        if self.done {
            return;
        }
        self.flush_all();
        self.closing = true;
        self.close_with_done = with_done;
    }

    fn finish_close(&mut self) {
        for (_, c) in std::mem::take(&mut self.stash) {
            self.push_choice_value(c);
        }
        if self.close_with_done && !self.saw_done {
            self.push_done();
        }
        self.done = true;
    }

    async fn publish(&mut self) {
        let redacted = self.choices.values().any(ChoiceState::redacted);
        if let Some(ev) = self.tracker.take_event(&self.ctx, redacted) {
            self.state.registry().publish(&ev).await;
        }
    }

    fn push_data(&mut self, v: &Value) {
        self.writer.write(v, &mut self.out);
    }

    /// Emits a chunk carrying one choice object.
    fn push_choice_value(&mut self, choice: Value) {
        let mut chunk = self.chunk_template();
        chunk.insert("choices".into(), Value::Array(vec![choice]));
        self.push_data(&Value::Object(chunk));
    }

    fn push_done(&mut self) {
        self.saw_done = true;
        self.out.extend_from_slice(b"data: [DONE]\n\n");
    }

    fn chunk_template(&self) -> Map<String, Value> {
        let mut m = Map::new();
        self.meta.apply(&mut m);
        m
    }

    fn choice_value(
        &self,
        index: u64,
        flushed: &[(FieldKey, String)],
        finish: Option<&str>,
    ) -> Value {
        match self.endpoint {
            Endpoint::Completions => {
                let text: String = flushed
                    .iter()
                    .filter(|(k, _)| *k == FieldKey::Content)
                    .map(|(_, t)| t.as_str())
                    .collect();
                json!({
                    "index": index,
                    "text": text,
                    "logprobs": null,
                    "finish_reason": finish,
                })
            }
            _ => {
                let mut delta = Map::new();
                for (k, t) in flushed {
                    merge_emit(&mut delta, *k, t);
                }
                json!({ "index": index, "delta": delta, "finish_reason": finish })
            }
        }
    }

    fn new_choice(&self, index: u64) -> ChoiceState {
        let mut ctx = self.ctx.clone();
        ctx.message_index = Some(index as usize);
        ChoiceState::new(&self.state.registry().response_inspectors, &ctx)
    }

    /// Terminates the stream with a `content_filter` finish for every choice.
    fn block_now(&mut self, index: u64) {
        self.tracker.blocked = true;
        self.stash.clear();
        let mut indices: Vec<u64> = self.choices.keys().copied().collect();
        if !indices.contains(&index) {
            indices.push(index);
        }
        let mut chunk = self.chunk_template();
        let choices: Vec<Value> = indices
            .iter()
            .map(|i| self.choice_value(*i, &[], Some("content_filter")))
            .collect();
        chunk.insert("choices".into(), Value::Array(choices));
        self.push_data(&Value::Object(chunk));
        self.push_done();
        self.done = true;
    }

    fn handle_data(&mut self, data: &str) {
        if data.trim() == "[DONE]" {
            self.close(true);
            return;
        }
        let Ok(Value::Object(mut chunk)) = serde_json::from_str::<Value>(data) else {
            tracing::debug!("dropping non-JSON SSE event from upstream");
            return;
        };
        if let Some(m) = self.meter.as_mut() {
            m.observe_chunk(&chunk);
        }
        if !self.client_usage && chunk.remove("usage").is_some_and(|u| !u.is_null()) {
            // Shield-requested usage chunk: consumed, not forwarded.
            let no_choices = chunk
                .get("choices")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty);
            if no_choices {
                return;
            }
        }
        self.sanitize_chunk(&mut chunk);
        match self.coalescer.as_mut() {
            None => self.process_chunk(chunk),
            Some(c) => {
                let mut ready = Vec::new();
                c.push(chunk, Instant::now(), &mut ready);
                for chunk in ready {
                    self.process_chunk(chunk);
                    if self.done {
                        return;
                    }
                }
            }
        }
    }

    /// Emits the pending coalesced delta (timer or end of stream).
    fn flush_coalesced(&mut self) {
        if let Some(chunk) = self.coalescer.as_mut().and_then(Coalescer::flush) {
            if !self.done {
                self.process_chunk(chunk);
            }
        }
    }

    /// Drops non-allowlisted fields of a chunk and of its choices.
    fn sanitize_chunk(&self, chunk: &mut Map<String, Value>) {
        sanitize_top_level(chunk, &self.meta);
        let chat = self.endpoint != Endpoint::Completions;
        let Some(Value::Array(choices)) = chunk.get_mut("choices") else {
            return;
        };
        choices.retain(Value::is_object);
        for choice in choices.iter_mut() {
            let Value::Object(c) = choice else { continue };
            sanitize_choice(c, self.endpoint, true, self.strip_logprobs);
            if chat {
                match c.get_mut("delta") {
                    Some(Value::Object(d)) => sanitize_message(d),
                    Some(_) => {
                        c.insert("delta".into(), Value::Object(Map::new()));
                    }
                    None => {}
                }
            } else if !c.get("text").is_none_or(Value::is_string) {
                c.remove("text");
            }
        }
    }

    /// Inspects a sanitized chunk and emits what may be released.
    fn process_chunk(&mut self, mut chunk: Map<String, Value>) {
        let Some(Value::Array(choices)) = chunk.remove("choices") else {
            self.push_data(&Value::Object(chunk));
            return;
        };
        let had_choices = !choices.is_empty();
        let mut kept = Vec::with_capacity(choices.len());
        for mut choice in choices {
            let Value::Object(c) = &mut choice else {
                continue;
            };
            match self.process_choice(c) {
                Err(Blocked) => {
                    let index = c.get("index").and_then(Value::as_u64).unwrap_or(0);
                    self.block_now(index);
                    return;
                }
                Ok(Emit::Yes) => kept.push(choice),
                Ok(Emit::Skip) => {}
                Ok(Emit::Stash(index)) => {
                    self.stash.insert(index, choice);
                }
            }
        }
        // Nothing left to say in this chunk (all text held back).
        if had_choices && kept.is_empty() && chunk.get("usage").is_none_or(Value::is_null) {
            return;
        }
        chunk.insert("choices".into(), Value::Array(kept));
        self.push_data(&Value::Object(chunk));
    }

    /// Inspects one sanitized streamed choice in place.
    fn process_choice(&mut self, c: &mut Map<String, Value>) -> Result<Emit, Blocked> {
        let chat = self.endpoint != Endpoint::Completions;
        let index = c.get("index").and_then(Value::as_u64).unwrap_or(0);
        let finished = c.get("finish_reason").is_some_and(|v| !v.is_null());

        if !self.choices.contains_key(&index) {
            let st = self.new_choice(index);
            self.choices.insert(index, st);
        }
        let shadow = self.shadow;

        if self.loops_on {
            self.check_loop(index, c, chat)?;
        }
        // Raw text of every field, taken before per-field masking and fed
        // to the cross-field scan after it (RSP-7).
        let raw = self.combined.raw_texts(c, chat);

        // Tool calls: names, call count and which earlier calls a new call
        // completes, on the raw delta.
        let mut completed = Vec::new();
        if let (Some(policy), Some(Value::Object(d))) = (self.tool_policy.as_ref(), c.get("delta"))
        {
            let calls = self.calls.entry(index).or_default();
            let mut v = Vec::new();
            completed = calls.observe(policy, d, &mut v);
            toolguard::apply(v, shadow, &mut self.tracker)?;
        }

        let st = self.choices.get_mut(&index).expect("inserted");
        let tracker = &mut self.tracker;
        if !st.is_passthrough() {
            if chat {
                if let Some(Value::Object(d)) = c.get_mut("delta") {
                    inspect_delta(st, d, shadow, tracker)?;
                }
            } else if let Some(Value::String(t)) = c.get_mut("text") {
                *t = st.feed(FieldKey::Content, t, shadow, tracker)?;
            }
        }
        for t in &raw {
            self.combined.feed(t, shadow, &mut self.tracker)?;
        }
        let mut stripped = false;
        if self.tool_policy.is_some() {
            if let Some(Value::Object(d)) = c.get_mut("delta") {
                stripped |= self.calls.entry(index).or_default().strip(d);
            }
        }
        // Completed calls go out before this chunk (which starts a new
        // call); their inspected text from this delta is already held.
        if !completed.is_empty() {
            let pieces = self.complete_calls(index, &completed)?;
            if !pieces.is_empty() {
                self.push_choice_value(self.choice_value(index, &pieces, None));
            }
        }
        if let Some(m) = self.moderation.as_mut() {
            stripped |= gate_text(m, index, c, chat);
        }
        if finished {
            let flushed = self.finish_fields(index)?;
            if chat {
                let d = c
                    .entry("delta")
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(d) = d {
                    for (k, t) in &flushed {
                        merge_emit(d, *k, t);
                    }
                }
            } else {
                for (_, t) in &flushed {
                    match c.get_mut("text") {
                        Some(Value::String(s)) => s.push_str(t),
                        _ => {
                            c.insert("text".into(), Value::String(t.clone()));
                        }
                    }
                }
            }
            if let Some(m) = self.moderation.as_mut() {
                if m.begin_final(index) {
                    return Ok(Emit::Stash(index));
                }
            }
            return Ok(Emit::Yes);
        }
        if stripped && choice_is_empty(c, chat) {
            return Ok(Emit::Skip);
        }
        Ok(Emit::Yes)
    }

    /// Feeds the raw free text of a choice to its loop detector (D63).
    fn check_loop(
        &mut self,
        index: u64,
        c: &Map<String, Value>,
        chat: bool,
    ) -> Result<(), Blocked> {
        let cfg = &self.state.config().stream.loop_breaker;
        let Some(det) = (match self.loops.entry(index) {
            std::collections::btree_map::Entry::Occupied(e) => Some(e.into_mut()),
            std::collections::btree_map::Entry::Vacant(e) => {
                LoopDetector::new(cfg).map(|d| e.insert(d))
            }
        }) else {
            return Ok(());
        };
        let (slot, names): (Option<&Map<String, Value>>, &[&str]) = if chat {
            (
                c.get("delta").and_then(Value::as_object),
                &["reasoning_content", "reasoning", "content", "refusal"],
            )
        } else {
            (Some(c), &["text"])
        };
        let Some(slot) = slot else { return Ok(()) };
        for name in names {
            if let Some(Value::String(t)) = slot.get(*name) {
                det.check(t, self.shadow, &mut self.tracker)?;
            }
        }
        Ok(())
    }

    /// Completes tool calls of a choice: flushes their inspector fields,
    /// runs the per-call checks and returns the argument text to release.
    fn complete_calls(
        &mut self,
        index: u64,
        keys: &[CallKey],
    ) -> Result<Vec<(FieldKey, String)>, Blocked> {
        let shadow = self.shadow;
        let Some(policy) = self.tool_policy.as_ref() else {
            return Ok(Vec::new());
        };
        // Held text is about to be released: settle deferred cross-field
        // matches first.
        self.combined.checkpoint(shadow, &mut self.tracker)?;
        let st = self.choices.get_mut(&index).expect("exists");
        let calls = self.calls.entry(index).or_default();
        let mut out = Vec::new();
        let mut v = Vec::new();
        for k in keys {
            if !st.is_passthrough() {
                let tail = st.finish_field(k.field(), shadow, &mut self.tracker)?;
                calls.hold(*k, &tail);
            }
            let args = calls.complete(*k, policy, &mut v);
            if !args.is_empty() {
                out.push((k.field(), args));
            }
        }
        toolguard::apply(v, shadow, &mut self.tracker)?;
        Ok(out)
    }

    /// Finishes a choice: flushes every inspector field, completes its tool
    /// calls and passes the released text through the moderation gate.
    fn finish_fields(&mut self, index: u64) -> Result<Vec<(FieldKey, String)>, Blocked> {
        let shadow = self.shadow;
        self.combined.checkpoint(shadow, &mut self.tracker)?;
        let st = self.choices.get_mut(&index).expect("exists");
        let mut flushed = if st.is_passthrough() {
            st.finished = true;
            Vec::new()
        } else {
            st.finish_all(shadow, &mut self.tracker)?
        };
        if self.tool_policy.is_some() {
            if let Some(calls) = self.calls.get_mut(&index) {
                flushed.retain(|(k, t)| match CallKey::of_field(*k) {
                    Some(ck) => {
                        calls.hold(ck, t);
                        false
                    }
                    None => true,
                });
                let keys = calls.incomplete();
                // Inspector fields are already flushed: completing only
                // runs the checks and takes the held text.
                let released = self.complete_calls(index, &keys)?;
                flushed.extend(released);
            }
        }
        if let Some(m) = self.moderation.as_mut() {
            flushed = gate_pieces(m, index, flushed);
        }
        Ok(flushed)
    }

    /// Flushes held-back text of choices that did not finish yet and starts
    /// their final moderation.
    fn flush_all(&mut self) {
        if self.done {
            return;
        }
        let indices: Vec<u64> = self.choices.keys().copied().collect();
        for index in indices {
            if self.choices.get(&index).is_some_and(|st| st.finished) {
                continue;
            }
            let flushed = match self.finish_fields(index) {
                Ok(f) => f,
                Err(Blocked) => {
                    self.block_now(index);
                    return;
                }
            };
            if let Some(m) = self.moderation.as_mut() {
                m.begin_final(index);
            }
            if !flushed.is_empty() {
                self.push_choice_value(self.choice_value(index, &flushed, None));
            }
        }
    }
}

/// What to do with a processed choice.
enum Emit {
    Yes,
    /// Everything in it is held back.
    Skip,
    /// Finishing choice that waits for its final moderation.
    Stash(u64),
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d.into()).await,
        None => std::future::pending().await,
    }
}

async fn next_check(m: &mut Option<StreamModeration>) -> CheckResult {
    match m {
        Some(m) => m.next().await,
        None => std::future::pending().await,
    }
}

/// Passes the inspected free-text fields of a choice through the moderation
/// gate; held text is removed from the choice. Returns true if anything
/// was removed.
fn gate_text(m: &mut StreamModeration, index: u64, c: &mut Map<String, Value>, chat: bool) -> bool {
    let mut stripped = false;
    let mut gate = |slot: &mut Map<String, Value>, name: &str, key: FieldKey| {
        if let Some(Value::String(s)) = slot.get_mut(name) {
            if s.is_empty() {
                return;
            }
            match m.push(index, key, std::mem::take(s)) {
                Some(t) => *s = t,
                None => {
                    slot.remove(name);
                    stripped = true;
                }
            }
        }
    };
    if chat {
        if let Some(Value::Object(d)) = c.get_mut("delta") {
            for (name, key) in TEXT_FIELDS {
                gate(d, name, *key);
            }
        }
    } else {
        gate(c, "text", FieldKey::Content);
    }
    stripped
}

/// Passes released (flushed) pieces through the moderation gate.
fn gate_pieces(
    m: &mut StreamModeration,
    index: u64,
    pieces: Vec<(FieldKey, String)>,
) -> Vec<(FieldKey, String)> {
    pieces
        .into_iter()
        .filter_map(|(k, t)| {
            if TEXT_FIELDS.iter().any(|(_, f)| *f == k) {
                m.push(index, k, t).map(|t| (k, t))
            } else {
                Some((k, t))
            }
        })
        .collect()
}

/// True when a processed choice carries nothing worth a chunk.
fn choice_is_empty(c: &Map<String, Value>, chat: bool) -> bool {
    if c.get("finish_reason").is_some_and(|v| !v.is_null()) {
        return false;
    }
    if chat {
        c.get("delta")
            .and_then(Value::as_object)
            .is_none_or(Map::is_empty)
    } else {
        c.get("text")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    }
}

/// Inspects every text field of a streamed chat `delta` in place. Each
/// field (and each tool-call index) has its own chain inside `st`.
fn inspect_delta(
    st: &mut ChoiceState,
    d: &mut Map<String, Value>,
    shadow: bool,
    tracker: &mut ResponseTracker,
) -> Result<(), Blocked> {
    for (name, key) in TEXT_FIELDS {
        if let Some(Value::String(s)) = d.get_mut(*name) {
            *s = st.feed(*key, s, shadow, tracker)?;
        }
    }
    if let Some(Value::Object(f)) = d.get_mut("function_call") {
        if let Some(Value::String(n)) = f.get("name") {
            st.ident(IdentKey::FunctionCallName, n, shadow, tracker)?;
        }
        if let Some(Value::String(a)) = f.get_mut("arguments") {
            *a = st.feed(FieldKey::FunctionCallArgs, a, shadow, tracker)?;
        }
    }
    if let Some(Value::Array(calls)) = d.get_mut("tool_calls") {
        for (pos, tc) in calls.iter_mut().enumerate() {
            let Value::Object(t) = tc else { continue };
            let i = t.get("index").and_then(Value::as_u64).unwrap_or(pos as u64);
            t.insert("index".into(), Value::from(i));
            if let Some(Value::String(id)) = t.get("id") {
                st.ident(IdentKey::ToolId(i), id, shadow, tracker)?;
            }
            if let Some(Value::Object(f)) = t.get_mut("function") {
                if let Some(Value::String(n)) = f.get("name") {
                    st.ident(IdentKey::ToolName(i), n, shadow, tracker)?;
                }
                if let Some(Value::String(a)) = f.get_mut("arguments") {
                    *a = st.feed(FieldKey::ToolArgs(i), a, shadow, tracker)?;
                }
            }
        }
    }
    Ok(())
}

/// Appends released (held-back) text of `key` to a chat `delta`.
fn merge_emit(delta: &mut Map<String, Value>, key: FieldKey, text: &str) {
    fn append(slot: &mut Map<String, Value>, name: &str, text: &str) {
        match slot.get_mut(name) {
            Some(Value::String(s)) => s.push_str(text),
            _ => {
                slot.insert(name.to_string(), Value::String(text.to_string()));
            }
        }
    }
    fn object<'a>(m: &'a mut Map<String, Value>, name: &str) -> &'a mut Map<String, Value> {
        let v = m
            .entry(name.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !v.is_object() {
            *v = Value::Object(Map::new());
        }
        v.as_object_mut().expect("object")
    }
    match key {
        FieldKey::FunctionCallArgs => append(object(delta, "function_call"), "arguments", text),
        FieldKey::ToolArgs(i) => {
            let calls = delta
                .entry("tool_calls")
                .or_insert_with(|| Value::Array(Vec::new()));
            if !calls.is_array() {
                *calls = Value::Array(Vec::new());
            }
            let calls = calls.as_array_mut().expect("array");
            let pos = calls
                .iter()
                .position(|tc| tc.get("index").and_then(Value::as_u64) == Some(i));
            let pos = pos.unwrap_or_else(|| {
                calls.push(json!({ "index": i }));
                calls.len() - 1
            });
            let entry = calls[pos].as_object_mut().expect("tool call object");
            append(object(entry, "function"), "arguments", text);
        }
        other => {
            let name = TEXT_FIELDS
                .iter()
                .find(|(_, k)| *k == other)
                .map(|(n, _)| *n)
                .unwrap_or("content");
            append(delta, name, text);
        }
    }
}

impl Drop for StreamInspector {
    fn drop(&mut self) {
        // Client disconnected before the end: still record what was found.
        let redacted = self.choices.values().any(ChoiceState::redacted);
        if let Some(ev) = self.tracker.take_event(&self.ctx, redacted) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let state = self.state.clone();
                handle.spawn(async move { state.registry().publish(&ev).await });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_handles_split_and_crlf() {
        let mut p = SseParser::default();
        assert!(p.push(b"data: {\"a\"").unwrap().is_empty());
        let ev = p.push(b":1}\r\n\r\ndata: [DONE]\r").unwrap();
        assert_eq!(ev, vec!["{\"a\":1}"]);
        let ev = p.push(b"\n\r\n").unwrap();
        assert_eq!(ev, vec!["[DONE]"]);
    }

    #[test]
    fn parser_terminator_split_across_reads_and_many_events() {
        let mut p = SseParser::default();
        assert!(p.push(b"data: a\n").unwrap().is_empty());
        assert_eq!(p.push(b"\ndata: b\n\nda").unwrap(), vec!["a", "b"]);
        assert_eq!(p.push(b"ta: c\n\n").unwrap(), vec!["c"]);
        let many: String = (0..500).map(|i| format!("data: {i}\n\n")).collect();
        let ev = p.push(many.as_bytes()).unwrap();
        assert_eq!(ev.len(), 500);
        assert_eq!(ev[499], "499");
        assert!(p.finish().is_none());
    }

    #[test]
    fn parser_multiline_and_comments() {
        let mut p = SseParser::default();
        let ev = p.push(b": ping\n\nevent: x\ndata: a\ndata: b\n\n").unwrap();
        assert_eq!(ev, vec!["a\nb"]);
    }

    // ---- output batching (drain of ready upstream items)

    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use shield_config::Config;
    use shield_core::{Registry, Source};

    fn state(extra: &str) -> AppState {
        let yaml = format!(
            "upstream:\n  url: \"http://127.0.0.1:9\"\nauth:\n  keys:\n    - id: k\n      key: \"client-key-123\"\nintegrity_probe:\n  enabled: false\n{extra}"
        );
        let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("config"));
        AppState::new(config, Registry::new()).expect("state")
    }

    fn inspector(state: AppState, upstream: Upstream) -> StreamInspector {
        let source = Source::from_peer(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let ctx = InspectCtx::new(
            uuid::Uuid::nil(),
            source,
            Stage::ResponseChunk,
            "/v1/chat/completions",
        );
        StreamInspector::new(state, Endpoint::ChatCompletions, upstream, ctx, None, None)
    }

    fn event(content: &str) -> Bytes {
        let v = json!({"id":"c1","object":"chat.completion.chunk","created":1,"model":"m",
            "choices":[{"index":0,"delta":{"content":content},"logprobs":null,"finish_reason":null}]});
        Bytes::from(format!("data: {v}\n\n"))
    }

    fn items(pieces: &[String]) -> Vec<Bytes> {
        let mut v: Vec<Bytes> = pieces.iter().map(|p| event(p)).collect();
        v.push(Bytes::from_static(b"data: [DONE]\n\n"));
        v
    }

    /// Every item is immediately ready.
    fn ready(items: Vec<Bytes>) -> Upstream {
        Box::pin(futures::stream::iter(items.into_iter().map(Ok)))
    }

    /// Every item needs one extra poll, so nothing is ever drained.
    fn trickle(items: Vec<Bytes>) -> Upstream {
        Box::pin(futures::stream::unfold(
            items.into_iter(),
            |mut it| async move {
                tokio::task::yield_now().await;
                it.next().map(|b| (Ok(b), it))
            },
        ))
    }

    async fn collect(st: StreamInspector) -> Vec<Bytes> {
        st.into_body_stream().map(|r| r.unwrap()).collect().await
    }

    /// Events of a body without the per-run random fields.
    fn normalized(body: &[Bytes]) -> Vec<Value> {
        let text = String::from_utf8(body.concat()).unwrap();
        text.split("\n\n")
            .filter(|e| !e.is_empty())
            .map(
                |e| match serde_json::from_str::<Value>(e.strip_prefix("data: ").unwrap()) {
                    Ok(Value::Object(mut m)) => {
                        for k in ["obfuscation", "created", "id"] {
                            m.remove(k);
                        }
                        Value::Object(m)
                    }
                    _ => Value::String(e.to_string()),
                },
            )
            .collect()
    }

    fn pieces(n: usize) -> Vec<String> {
        (0..n).map(|i| format!(" w{i}")).collect()
    }

    #[tokio::test]
    async fn ready_chunks_are_batched_with_identical_body() {
        let p = pieces(200);
        let batched = collect(inspector(state(""), ready(items(&p)))).await;
        let single = collect(inspector(state(""), trickle(items(&p)))).await;
        assert_eq!(normalized(&batched), normalized(&single));
        assert!(
            batched.len() * 4 < single.len(),
            "{} batched vs {} single writes",
            batched.len(),
            single.len()
        );
        assert!(batched.iter().all(|b| b.len() < 32 * 1024 + 4096));
    }

    #[tokio::test]
    async fn block_mid_batch_truncates_like_unbatched() {
        let extra = "stream:\n  loop_breaker:\n    action: block\n";
        let mut p = vec!["Here is a poem: ".to_string()];
        for _ in 0..100 {
            p.push("po".into());
            p.push("em ".into());
        }
        p.extend(pieces(50));
        let batched = collect(inspector(state(extra), ready(items(&p)))).await;
        let single = collect(inspector(state(extra), trickle(items(&p)))).await;
        assert_eq!(normalized(&batched), normalized(&single));
        let text = String::from_utf8(batched.concat()).unwrap();
        assert!(text.contains("content_filter"), "{text}");
        assert!(text.ends_with("data: [DONE]\n\n"));
        // Nothing after the block point reached the client.
        assert!(!text.contains(" w49"), "{text}");
        assert!(text.matches("poem").count() < 60);
    }
}
