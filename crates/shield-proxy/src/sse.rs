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
use crate::response::{ChoiceInspect, ResponseTracker};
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
    choices: BTreeMap<u64, ChoiceInspect>,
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
        let strip_logprobs = state.config().inbound.params.strip_response_logprobs;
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
        if let Some(ev) = self.tracker.take_event(&self.ctx, &self.choices) {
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

    fn choice_value(&self, index: u64, text: Option<&str>, finish: Option<&str>) -> Value {
        match self.endpoint {
            Endpoint::Completions => json!({
                "index": index,
                "text": text.unwrap_or(""),
                "logprobs": null,
                "finish_reason": finish,
            }),
            _ => {
                let delta = match text {
                    Some(t) => json!({ "content": t }),
                    None => json!({}),
                };
                json!({ "index": index, "delta": delta, "finish_reason": finish })
            }
        }
    }

    fn new_choice(&self, index: u64) -> ChoiceInspect {
        let mut ctx = self.ctx.clone();
        ctx.message_index = Some(index as usize);
        ChoiceInspect::new(&self.state.registry().response_inspectors, &ctx)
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
            .map(|i| self.choice_value(*i, None, Some("content_filter")))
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

        let Some(Value::Array(mut choices)) = chunk.remove("choices") else {
            self.push_data(&Value::Object(chunk));
            return;
        };
        for choice in choices.iter_mut() {
            let Value::Object(c) = choice else { continue };
            if self.strip_logprobs {
                c.remove("logprobs");
            }
            let index = c.get("index").and_then(Value::as_u64).unwrap_or(0);
            let finished = c.get("finish_reason").is_some_and(|v| !v.is_null());
            let text = match self.endpoint {
                Endpoint::Completions => c.get("text").and_then(Value::as_str),
                _ => c
                    .get("delta")
                    .and_then(|d| d.get("content"))
                    .and_then(Value::as_str),
            }
            .map(str::to_owned);

            if !self.choices.contains_key(&index) {
                let ci = self.new_choice(index);
                self.choices.insert(index, ci);
            }
            let shadow = self.shadow;
            let ci = self.choices.get_mut(&index).expect("inserted");
            if ci.is_passthrough() {
                continue;
            }
            let mut emit = String::new();
            let mut block = false;
            if let Some(t) = &text {
                let (e, b) = ci.feed(t, shadow, &mut self.tracker);
                emit.push_str(&e);
                block |= b;
            }
            if finished && !block {
                let (e, b) = ci.finish(shadow, &mut self.tracker);
                emit.push_str(&e);
                block |= b;
            }
            if block {
                self.block_now(index);
                return;
            }
            if text.is_some() || !emit.is_empty() {
                match self.endpoint {
                    Endpoint::Completions => {
                        c.insert("text".into(), Value::String(emit));
                    }
                    _ => {
                        let delta = c
                            .entry("delta")
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Value::Object(d) = delta {
                            d.insert("content".into(), Value::String(emit));
                        }
                    }
                }
            }
        }
        chunk.insert("choices".into(), Value::Array(choices));
        self.push_data(&Value::Object(chunk));
    }

    /// Flushes held-back text of choices that did not finish yet.
    fn flush_all(&mut self) {
        if self.done {
            return;
        }
        let indices: Vec<u64> = self.choices.keys().copied().collect();
        for index in indices {
            let shadow = self.shadow;
            let ci = self.choices.get_mut(&index).expect("exists");
            if ci.is_passthrough() || ci.finished {
                continue;
            }
            let (emit, block) = ci.finish(shadow, &mut self.tracker);
            if block {
                self.block_now(index);
                return;
            }
            if !emit.is_empty() {
                let mut chunk = self.chunk_template();
                chunk.insert(
                    "choices".into(),
                    Value::Array(vec![self.choice_value(index, Some(&emit), None)]),
                );
                self.push_data(&Value::Object(chunk));
            }
        }
    }
}

impl Drop for StreamInspector {
    fn drop(&mut self) {
        // Client disconnected before the end: still record what was found.
        if let Some(ev) = self.tracker.take_event(&self.ctx, &self.choices) {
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
