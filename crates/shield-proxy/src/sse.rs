//! Server-Sent Events parsing and the streaming response inspector.

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::pin::Pin;

use bytes::Bytes;
use futures::{Stream, StreamExt};
use serde_json::{json, Map, Value};
use shield_core::{ActiveRequestGuard, InspectCtx, Stage};
use tokio::sync::OwnedSemaphorePermit;

use crate::request::Endpoint;
use crate::response::{
    drop_logprobs, sanitize_choice, sanitize_message, sanitize_top_level, Blocked, ChoiceState,
    FieldKey, IdentKey, ResponseTracker, TEXT_FIELDS,
};
use crate::state::AppState;

const MAX_EVENT_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("SSE event exceeds {MAX_EVENT_BYTES} bytes")]
pub struct SseOverflow;

/// Incremental SSE parser returning the joined `data:` payload of each event.
#[derive(Debug, Default)]
pub struct SseParser {
    buf: Vec<u8>,
}

impl SseParser {
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>, SseOverflow> {
        // Raw CR only appears as a line terminator (JSON escapes it).
        self.buf
            .extend(chunk.iter().copied().filter(|b| *b != b'\r'));
        let mut out = Vec::new();
        while let Some(pos) = find(&self.buf, b"\n\n") {
            let event: Vec<u8> = self.buf.drain(..pos + 2).collect();
            if let Some(data) = parse_event(&event[..pos]) {
                out.push(data);
            }
        }
        if self.buf.len() > MAX_EVENT_BYTES {
            return Err(SseOverflow);
        }
        Ok(out)
    }

    /// Returns a trailing event not terminated by a blank line.
    pub fn finish(&mut self) -> Option<String> {
        let rest = std::mem::take(&mut self.buf);
        parse_event(&rest)
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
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
    meta: Map<String, Value>,
    out: VecDeque<Bytes>,
    done: bool,
    saw_done: bool,
    tracker: ResponseTracker,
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
        Self {
            state,
            endpoint,
            upstream,
            parser: SseParser::default(),
            ctx: ctx.with_stage(Stage::ResponseChunk),
            shadow,
            strip_logprobs,
            choices: BTreeMap::new(),
            meta: Map::new(),
            out: VecDeque::new(),
            done: false,
            saw_done: false,
            tracker: ResponseTracker::default(),
            _guard: guard,
            _permit: permit,
        }
    }

    pub(crate) fn into_body_stream(self) -> impl Stream<Item = Result<Bytes, Infallible>> + Send {
        futures::stream::unfold(Some(self), |st| async move {
            let mut st = st?;
            loop {
                if let Some(b) = st.out.pop_front() {
                    return Some((Ok(b), Some(st)));
                }
                if st.done {
                    st.publish().await;
                    return None;
                }
                match st.upstream.next().await {
                    Some(Ok(bytes)) => match st.parser.push(&bytes) {
                        Ok(events) => {
                            for data in events {
                                st.handle_data(&data);
                                if st.done {
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "upstream SSE overflow; closing stream");
                            st.done = true;
                        }
                    },
                    Some(Err(e)) => {
                        tracing::warn!(error = %e, "upstream stream error");
                        st.flush_all();
                        st.done = true;
                    }
                    None => {
                        if let Some(data) = st.parser.finish() {
                            st.handle_data(&data);
                        }
                        if !st.done {
                            st.flush_all();
                            if !st.done && !st.saw_done {
                                st.push_done();
                            }
                            st.done = true;
                        }
                    }
                }
            }
        })
    }

    async fn publish(&mut self) {
        let redacted = self.choices.values().any(ChoiceState::redacted);
        if let Some(ev) = self.tracker.take_event(&self.ctx, redacted) {
            self.state.registry().publish(&ev).await;
        }
    }

    fn push_data(&mut self, v: &Value) {
        let mut s = String::from("data: ");
        s.push_str(&v.to_string());
        s.push_str("\n\n");
        self.out.push_back(Bytes::from(s));
    }

    fn push_done(&mut self) {
        self.saw_done = true;
        self.out.push_back(Bytes::from_static(b"data: [DONE]\n\n"));
    }

    fn chunk_template(&self) -> Map<String, Value> {
        let mut m = Map::new();
        for k in ["id", "object", "created", "model", "system_fingerprint"] {
            if let Some(v) = self.meta.get(k) {
                m.insert(k.to_string(), v.clone());
            }
        }
        if !m.contains_key("object") {
            let obj = match self.endpoint {
                Endpoint::Completions => "text_completion",
                _ => "chat.completion.chunk",
            };
            m.insert("object".into(), obj.into());
        }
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
            self.flush_all();
            if !self.done {
                self.push_done();
                self.done = true;
            }
            return;
        }
        let Ok(Value::Object(mut chunk)) = serde_json::from_str::<Value>(data) else {
            tracing::debug!("dropping non-JSON SSE event from upstream");
            return;
        };
        for k in ["id", "object", "created", "model", "system_fingerprint"] {
            if let Some(v) = chunk.get(k) {
                self.meta.insert(k.to_string(), v.clone());
            }
        }

        sanitize_top_level(&mut chunk);
        let Some(Value::Array(mut choices)) = chunk.remove("choices") else {
            self.push_data(&Value::Object(chunk));
            return;
        };
        choices.retain(Value::is_object);
        for choice in choices.iter_mut() {
            let Value::Object(c) = choice else { continue };
            if let Err(Blocked) = self.process_choice(c) {
                let index = c.get("index").and_then(Value::as_u64).unwrap_or(0);
                self.block_now(index);
                return;
            }
        }
        chunk.insert("choices".into(), Value::Array(choices));
        self.push_data(&Value::Object(chunk));
    }

    /// Sanitizes and inspects one streamed choice in place.
    fn process_choice(&mut self, c: &mut Map<String, Value>) -> Result<(), Blocked> {
        sanitize_choice(c, self.endpoint, true, self.strip_logprobs);
        let chat = self.endpoint != Endpoint::Completions;
        if chat {
            match c.get_mut("delta") {
                Some(Value::Object(d)) => sanitize_message(d),
                Some(_) => {
                    c.insert("delta".into(), Value::Object(Map::new()));
                }
                None => {}
            }
        } else if !c.get("text").map_or(true, Value::is_string) {
            c.remove("text");
        }
        let index = c.get("index").and_then(Value::as_u64).unwrap_or(0);
        let finished = c.get("finish_reason").is_some_and(|v| !v.is_null());

        if !self.choices.contains_key(&index) {
            let st = self.new_choice(index);
            self.choices.insert(index, st);
        }
        let shadow = self.shadow;
        let st = self.choices.get_mut(&index).expect("inserted");
        if st.is_passthrough() {
            return Ok(());
        }
        let tracker = &mut self.tracker;
        if chat {
            if let Some(Value::Object(d)) = c.get_mut("delta") {
                inspect_delta(st, d, shadow, tracker)?;
            }
        } else if let Some(Value::String(t)) = c.get_mut("text") {
            *t = st.feed(FieldKey::Content, t, shadow, tracker)?;
        }
        if finished {
            let flushed = st.finish_all(shadow, tracker)?;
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
        }
        Ok(())
    }

    /// Flushes held-back text of choices that did not finish yet.
    fn flush_all(&mut self) {
        if self.done {
            return;
        }
        let indices: Vec<u64> = self.choices.keys().copied().collect();
        for index in indices {
            let shadow = self.shadow;
            let st = self.choices.get_mut(&index).expect("exists");
            if st.is_passthrough() || st.finished {
                continue;
            }
            let Ok(flushed) = st.finish_all(shadow, &mut self.tracker) else {
                self.block_now(index);
                return;
            };
            if !flushed.is_empty() {
                let mut chunk = self.chunk_template();
                chunk.insert(
                    "choices".into(),
                    Value::Array(vec![self.choice_value(index, &flushed, None)]),
                );
                self.push_data(&Value::Object(chunk));
            }
        }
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
    fn parser_multiline_and_comments() {
        let mut p = SseParser::default();
        let ev = p.push(b": ping\n\nevent: x\ndata: a\ndata: b\n\n").unwrap();
        assert_eq!(ev, vec!["a\nb"]);
    }
}
