//! Native answers: NDJSON streams through the SSE inspector, JSON answers
//! through the chat completion inspector, embeddings from an allowlist.
//!
//! Stream pipeline (see the module docs of `crate::ollama`):
//!
//! ```text
//! upstream NDJSON --ToSse--> OpenAI chunks (SSE) --StreamInspector--> SSE --ToNdjson--> client
//! ```
//!
//! [`ToSse`] buffers bytes until a full line (lines may be split at any
//! byte), maps `message.content` / `response` to `delta.content`,
//! `thinking` to `delta.reasoning_content` and tool calls (arguments
//! serialized) to `delta.tool_calls`; the `done` line becomes a
//! `finish_reason` chunk, a usage chunk (`prompt_eval_count` /
//! `eval_count`, for the quota meter) and `[DONE]`; an `{"error"}` line
//! becomes an error event. Timing stats of the `done` line are kept aside
//! (numbers only) for the final line. [`ToNdjson`] emits one line per
//! released text delta, the (complete, inspected) tool calls before the
//! final line, and turns error events and `content_filter` blocks into
//! `{"error": "..."}`.

use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::{Stream, StreamExt};
use serde_json::{json, Map, Value};
use shield_core::InspectCtx;

use super::{Hold, Route};
use crate::error::ApiError;
use crate::quota::StreamMeter;
use crate::request::Endpoint;
use crate::sse::{SseParser, StreamInspector, Upstream, UpstreamFailure};
use crate::state::AppState;
use crate::stream_shape::EventWriter;

/// Longest NDJSON line accepted from the upstream.
const MAX_LINE: usize = 1024 * 1024;
/// Lines queued between the inspector task and the connection.
const CLIENT_QUEUE: usize = 4;
/// Timing counters of a `done` line passed to the client.
const STAT_KEYS: &[&str] = &[
    "total_duration",
    "load_duration",
    "prompt_eval_count",
    "prompt_eval_duration",
    "eval_count",
    "eval_duration",
];

/// Shared between the two translators of one stream.
#[derive(Debug, Default)]
struct Shared {
    /// Numeric stats of the upstream `done` line.
    stats: Map<String, Value>,
    /// Tool-call indices whose id came from the upstream (placeholders
    /// are not shown to the client).
    upstream_ids: HashSet<u64>,
}

fn stats_of(o: &Map<String, Value>) -> Map<String, Value> {
    STAT_KEYS
        .iter()
        .filter_map(|k| {
            o.get(*k)
                .and_then(Value::as_u64)
                .map(|n| (k.to_string(), n.into()))
        })
        .collect()
}

fn write_event(out: &mut Vec<u8>, v: &Value) {
    out.extend_from_slice(b"data: ");
    serde_json::to_writer(&mut *out, v).expect("serializing a JSON value cannot fail");
    out.extend_from_slice(b"\n\n");
}

/// A native tool call as an OpenAI tool call (arguments as JSON text).
/// `None` for a malformed call (it is dropped, never forwarded).
fn tool_call(c: &Value, index: u64) -> Option<(Value, bool)> {
    let o = c.as_object()?;
    let f = o.get("function")?.as_object()?;
    let name = f.get("name")?.as_str()?;
    let args = match f.get("arguments") {
        None | Some(Value::Null) => "{}".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
    };
    let (id, upstream) = match o.get("id").and_then(Value::as_str) {
        Some(id) => (id.to_string(), true),
        None => (format!("call_{index}"), false),
    };
    Some((
        json!({"index": index, "id": id, "type": "function",
               "function": {"name": name, "arguments": args}}),
        upstream,
    ))
}

/// Upstream NDJSON -> OpenAI chat chunks as SSE (see the module docs).
pub(crate) struct ToSse {
    generate: bool,
    buf: Vec<u8>,
    started: bool,
    next_tool: u64,
    ended: bool,
    input_tokens: u64,
    shared: Arc<Mutex<Shared>>,
}

impl ToSse {
    fn new(generate: bool, input_tokens: u64, shared: Arc<Mutex<Shared>>) -> Self {
        Self {
            generate,
            buf: Vec::new(),
            started: false,
            next_tool: 0,
            ended: false,
            input_tokens,
            shared,
        }
    }

    /// Translates the complete lines of `chunk` (plus what was buffered).
    pub(crate) fn push(&mut self, chunk: &[u8]) -> Bytes {
        if self.ended {
            return Bytes::new();
        }
        let mut out = Vec::new();
        let scanned = self.buf.len();
        self.buf.extend_from_slice(chunk);
        let mut buf = std::mem::take(&mut self.buf);
        let mut start = 0;
        let mut from = scanned;
        while let Some(rel) = buf[from..].iter().position(|b| *b == b'\n') {
            let end = from + rel;
            self.line(&buf[start..end], &mut out);
            start = end + 1;
            from = start;
            if self.ended {
                return Bytes::from(out);
            }
        }
        buf.drain(..start);
        if buf.len() > MAX_LINE {
            self.overflow(&mut out);
        } else {
            self.buf = buf;
        }
        Bytes::from(out)
    }

    /// The upstream ended: a trailing line without a newline.
    pub(crate) fn finish(&mut self) -> Bytes {
        let mut out = Vec::new();
        let rest = std::mem::take(&mut self.buf);
        if !self.ended {
            self.line(&rest, &mut out);
        }
        Bytes::from(out)
    }

    fn overflow(&mut self, out: &mut Vec<u8>) {
        tracing::warn!("upstream NDJSON line exceeds {MAX_LINE} bytes");
        write_event(
            out,
            &json!({"error": {"message": "The model server sent an invalid stream.",
                              "type": "server_error", "code": 502}}),
        );
        self.ended = true;
    }

    fn line(&mut self, line: &[u8], out: &mut Vec<u8>) {
        if line.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let Ok(Value::Object(o)) = serde_json::from_slice::<Value>(line) else {
            tracing::debug!("dropping non-JSON NDJSON line from upstream");
            return;
        };
        if let Some(e) = o.get("error").filter(|e| !e.is_null()) {
            write_event(out, &json!({ "error": e }));
            self.ended = true;
            return;
        }
        let mut delta = Map::new();
        if !self.started {
            delta.insert("role".into(), Value::from("assistant"));
            self.started = true;
        }
        let msg = if self.generate {
            Some(&o)
        } else {
            o.get("message").and_then(Value::as_object)
        };
        if let Some(m) = msg {
            let (content, thinking) = if self.generate {
                ("response", "thinking")
            } else {
                ("content", "thinking")
            };
            if let Some(Value::String(s)) = m.get(content).filter(|s| s != &"") {
                delta.insert("content".into(), Value::String(s.clone()));
            }
            if let Some(Value::String(s)) = m.get(thinking).filter(|s| s != &"") {
                delta.insert("reasoning_content".into(), Value::String(s.clone()));
            }
            if let (false, Some(Value::Array(calls))) = (self.generate, m.get("tool_calls")) {
                let mut out_calls = Vec::new();
                for c in calls {
                    let index = self.next_tool;
                    if let Some((call, upstream)) = tool_call(c, index) {
                        self.next_tool += 1;
                        if upstream {
                            if let Ok(mut s) = self.shared.lock() {
                                s.upstream_ids.insert(index);
                            }
                        }
                        out_calls.push(call);
                    }
                }
                if !out_calls.is_empty() {
                    delta.insert("tool_calls".into(), Value::Array(out_calls));
                }
            }
        }
        let done = o.get("done") == Some(&Value::Bool(true));
        if !delta.is_empty() {
            write_event(
                out,
                &json!({"choices": [{"index": 0, "delta": delta, "finish_reason": null}]}),
            );
        }
        if done {
            let reason = o
                .get("done_reason")
                .and_then(Value::as_str)
                .filter(|r| !r.is_empty())
                .unwrap_or("stop");
            write_event(
                out,
                &json!({"choices": [{"index": 0, "delta": {}, "finish_reason": reason}]}),
            );
            let stats = stats_of(&o);
            let prompt = stats
                .get("prompt_eval_count")
                .and_then(Value::as_u64)
                .unwrap_or(self.input_tokens);
            if let Some(eval) = stats.get("eval_count").and_then(Value::as_u64) {
                write_event(
                    out,
                    &json!({"choices": [], "usage": {"prompt_tokens": prompt,
                            "completion_tokens": eval, "total_tokens": prompt.saturating_add(eval)}}),
                );
            }
            if let Ok(mut s) = self.shared.lock() {
                s.stats = stats;
            }
            out.extend_from_slice(b"data: [DONE]\n\n");
            self.ended = true;
        }
    }
}

/// Wraps the (watched) upstream body with [`ToSse`].
fn to_sse(upstream: Upstream, tr: ToSse) -> Upstream {
    Box::pin(futures::stream::unfold(
        Some((upstream, tr)),
        |st| async move {
            let (mut up, mut tr) = st?;
            match up.next().await {
                Some(Ok(b)) => {
                    let out = tr.push(&b);
                    Some((Ok(out), Some((up, tr))))
                }
                Some(Err(e)) => Some((Err::<Bytes, UpstreamFailure>(e), None)),
                None => {
                    let out = tr.finish();
                    (!out.is_empty()).then_some((Ok(out), None))
                }
            }
        },
    ))
}

/// A tool call assembled from inspected deltas.
#[derive(Debug, Default)]
struct Call {
    id: Option<String>,
    name: String,
    args: String,
}

/// Inspector SSE output -> NDJSON lines for the client.
pub(crate) struct ToNdjson {
    generate: bool,
    model: Option<String>,
    created_at: String,
    parser: SseParser,
    calls: BTreeMap<u64, Call>,
    finish: Option<String>,
    ended: bool,
    shared: Arc<Mutex<Shared>>,
    writer: Option<EventWriter>,
    /// Error text of a blocked answer (`messages.response_blocked()`).
    notice: String,
    /// Bytes of tool calls kept for the final lines, and their bound (as
    /// for a buffered answer, `upstream.max_response_mb`).
    kept: usize,
    limit: usize,
}

impl ToNdjson {
    fn new(
        generate: bool,
        model: Option<String>,
        shared: Arc<Mutex<Shared>>,
        padding: bool,
        notice: String,
        limit: usize,
    ) -> Self {
        Self {
            generate,
            model,
            created_at: shield_core::datetime::format_rfc3339(
                shield_core::datetime::UtcDateTime::now(),
            ),
            parser: SseParser::default(),
            calls: BTreeMap::new(),
            finish: None,
            ended: false,
            shared,
            writer: padding.then(|| EventWriter::new(true)),
            notice,
            kept: 0,
            limit,
        }
    }

    pub(crate) fn push(&mut self, sse: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if self.ended {
            return out;
        }
        match self.parser.push(sse) {
            Ok(events) => {
                for data in events {
                    self.event(&data, &mut out);
                    if self.ended {
                        break;
                    }
                }
            }
            Err(_) => self.error_line("The response is incomplete.", &mut out),
        }
        out
    }

    /// The inspector stream ended: an unfinished answer gets an error.
    pub(crate) fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.ended {
            if let Some(data) = self.parser.finish() {
                self.event(&data, &mut out);
            }
        }
        if !self.ended {
            self.error_line("The response is incomplete.", &mut out);
        }
        out
    }

    fn event(&mut self, data: &str, out: &mut Vec<u8>) {
        if data.trim() == "[DONE]" {
            self.end_ok(out);
            return;
        }
        let Ok(Value::Object(chunk)) = serde_json::from_str::<Value>(data) else {
            return;
        };
        if let Some(e) = chunk.get("error").filter(|e| !e.is_null()) {
            let msg = e
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| e.as_str())
                .unwrap_or("The model server reported an error.")
                .to_string();
            self.error_line(&msg, out);
            return;
        }
        let Some(Value::Array(choices)) = chunk.get("choices") else {
            return;
        };
        for c in choices {
            let finish = c.get("finish_reason").and_then(Value::as_str);
            if finish == Some("content_filter") {
                let notice = self.notice.clone();
                self.error_line(&notice, out);
                return;
            }
            if let Some(Value::Object(d)) = c.get("delta") {
                let text = |keys: [&str; 2]| -> String {
                    keys.iter()
                        .filter_map(|k| d.get(*k).and_then(Value::as_str))
                        .collect()
                };
                let content = text(["content", "refusal"]);
                let thinking = text(["reasoning_content", "reasoning"]);
                if let Some(Value::Array(calls)) = d.get("tool_calls") {
                    for (pos, tc) in calls.iter().enumerate() {
                        let i = tc
                            .get("index")
                            .and_then(Value::as_u64)
                            .unwrap_or(pos as u64);
                        let call = self.calls.entry(i).or_default();
                        if let Some(id) = tc.get("id").and_then(Value::as_str) {
                            self.kept = self.kept.saturating_add(id.len());
                            call.id = Some(id.to_string());
                        }
                        if let Some(f) = tc.get("function") {
                            if let Some(n) = f.get("name").and_then(Value::as_str) {
                                self.kept = self.kept.saturating_add(n.len());
                                call.name.push_str(n);
                            }
                            if let Some(a) = f.get("arguments").and_then(Value::as_str) {
                                self.kept = self.kept.saturating_add(a.len());
                                call.args.push_str(a);
                            }
                        }
                    }
                    // Calls are held until the final lines: bounded like
                    // a buffered answer.
                    if self.kept > self.limit {
                        tracing::warn!(
                            limit = self.limit,
                            "tool calls of an Ollama stream exceed upstream.max_response_mb"
                        );
                        self.calls.clear();
                        self.error_line(
                            "The model server response is too large; the response is incomplete.",
                            out,
                        );
                        return;
                    }
                }
                if !content.is_empty() || !thinking.is_empty() {
                    self.message_line(&content, &thinking, out);
                }
            }
            if let Some(f) = finish {
                self.finish = Some(f.to_string());
            }
        }
    }

    fn base(&self) -> Map<String, Value> {
        let mut o = Map::new();
        if let Some(m) = &self.model {
            o.insert("model".into(), Value::from(m.as_str()));
        }
        o.insert("created_at".into(), Value::from(self.created_at.as_str()));
        o
    }

    fn message_line(&mut self, content: &str, thinking: &str, out: &mut Vec<u8>) {
        let mut o = self.base();
        if self.generate {
            o.insert("response".into(), Value::from(content));
            if !thinking.is_empty() {
                o.insert("thinking".into(), Value::from(thinking));
            }
        } else {
            let mut m = Map::new();
            m.insert("role".into(), Value::from("assistant"));
            m.insert("content".into(), Value::from(content));
            if !thinking.is_empty() {
                m.insert("thinking".into(), Value::from(thinking));
            }
            o.insert("message".into(), Value::Object(m));
        }
        o.insert("done".into(), Value::Bool(false));
        self.write(&Value::Object(o), out);
    }

    /// `[DONE]`: the tool calls (complete and inspected), then the final
    /// line with Shield-checked stats.
    fn end_ok(&mut self, out: &mut Vec<u8>) {
        let ids = self
            .shared
            .lock()
            .map(|s| s.upstream_ids.clone())
            .unwrap_or_default();
        let calls: Vec<Value> = std::mem::take(&mut self.calls)
            .into_iter()
            .map(|(i, c)| native_tool_call(i, c.id.filter(|_| ids.contains(&i)), &c.name, &c.args))
            .collect();
        if !calls.is_empty() {
            let mut o = self.base();
            o.insert(
                "message".into(),
                json!({"role": "assistant", "content": "", "tool_calls": calls}),
            );
            o.insert("done".into(), Value::Bool(false));
            self.write(&Value::Object(o), out);
        }
        let mut o = self.base();
        if self.generate {
            o.insert("response".into(), Value::from(""));
        } else {
            o.insert(
                "message".into(),
                json!({"role": "assistant", "content": ""}),
            );
        }
        o.insert("done".into(), Value::Bool(true));
        o.insert(
            "done_reason".into(),
            Value::from(self.finish.as_deref().unwrap_or("stop")),
        );
        if let Ok(s) = self.shared.lock() {
            for (k, v) in &s.stats {
                o.insert(k.clone(), v.clone());
            }
        }
        self.write(&Value::Object(o), out);
        self.ended = true;
    }

    fn error_line(&mut self, msg: &str, out: &mut Vec<u8>) {
        self.write(&json!({ "error": msg }), out);
        self.ended = true;
    }

    /// One NDJSON line, padded like SSE events when `stream.padding` is on.
    fn write(&mut self, v: &Value, out: &mut Vec<u8>) {
        match self.writer.as_mut() {
            Some(w) => {
                let mut tmp = Vec::new();
                w.write(v, &mut tmp);
                // `data: <json>\n\n` -> `<json>`
                out.extend_from_slice(&tmp[6..tmp.len() - 2]);
            }
            None => {
                serde_json::to_writer(&mut *out, v).expect("serializing a JSON value cannot fail")
            }
        }
        out.push(b'\n');
    }
}

/// An inspected tool call in Ollama's shape (arguments as an object when
/// they parse, as text otherwise).
fn native_tool_call(index: u64, id: Option<String>, name: &str, args: &str) -> Value {
    let args = serde_json::from_str::<Value>(args).unwrap_or_else(|_| Value::from(args));
    let mut call = json!({"function": {"index": index, "name": name, "arguments": args}});
    if let Some(id) = id {
        call["id"] = Value::from(id);
    }
    call
}

/// Wraps the inspector output with [`ToNdjson`]. The inspector stream is
/// always drained to its end (it publishes the response event there).
fn to_ndjson(
    body: impl Stream<Item = Result<Bytes, Infallible>> + Send + 'static,
    conv: ToNdjson,
) -> impl Stream<Item = Bytes> + Send + 'static {
    futures::stream::unfold(Some((Box::pin(body), conv)), |st| async move {
        let (mut body, mut conv) = st?;
        loop {
            match body.next().await {
                Some(Ok(b)) => {
                    let out = conv.push(&b);
                    if !out.is_empty() {
                        return Some((Bytes::from(out), Some((body, conv))));
                    }
                }
                Some(Err(never)) => match never {},
                None => {
                    let out = conv.finish();
                    return (!out.is_empty()).then(|| (Bytes::from(out), None));
                }
            }
        }
    })
}

/// Ends a client body whose reader stopped reading.
#[derive(Debug, thiserror::Error)]
#[error("client stopped reading the stream")]
struct ClientStalled;

/// The client body: the pipeline runs in its own task (it notices a client
/// that left or stopped reading, `stream.client_stall_s`), holding `hold`
/// until it ends. No keepalive: NDJSON has no comment lines.
fn client_body<H: Send + 'static>(
    state: &AppState,
    request_id: uuid::Uuid,
    body: impl Stream<Item = Bytes> + Send + 'static,
    hold: H,
) -> Body {
    let cfg = &state.config().stream;
    let stall = (cfg.client_stall_s > 0).then(|| Duration::from_secs(cfg.client_stall_s));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(CLIENT_QUEUE);
    let stalled = Arc::new(AtomicBool::new(false));
    let flag = stalled.clone();
    tokio::spawn(async move {
        let _hold = hold;
        let body: Pin<Box<dyn Stream<Item = Bytes> + Send>> = Box::pin(body);
        let mut body = body;
        loop {
            let item = tokio::select! {
                biased;
                () = tx.closed() => return,
                item = body.next() => match item {
                    Some(b) => b,
                    None => return,
                },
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

/// The streaming answer of `/api/chat` / `/api/generate`.
pub(super) fn stream(
    state: &AppState,
    route: Route,
    body: crate::decode::Body,
    ctx: InspectCtx,
    hold: Hold,
    idle: Option<Duration>,
    deadline: Option<(tokio::time::Instant, Duration)>,
) -> Response {
    let Hold {
        guard,
        permit,
        inflight,
        reservation,
        input_tokens,
    } = hold;
    let generate = route == Route::Generate;
    let shared = Arc::new(Mutex::new(Shared::default()));
    // The meter settles the quota from the usage chunk ToSse derives from
    // `prompt_eval_count` / `eval_count`.
    let meter =
        StreamMeter::new(reservation, input_tokens).traced(state.inner.access.get(&ctx.request_id));
    let upstream = to_sse(
        crate::sse::watch(body, idle, deadline),
        ToSse::new(generate, input_tokens, shared.clone()),
    );
    let request_id = ctx.request_id;
    let model = ctx.model.clone();
    let inspector = StreamInspector::new(
        state.clone(),
        Endpoint::ChatCompletions,
        upstream,
        ctx,
        Some(guard),
        Some(permit),
    )
    .with_meter(meter, false);
    let conv = ToNdjson::new(
        generate,
        model,
        shared,
        state.config().stream.padding,
        state.config().messages.response_blocked(),
        usize::try_from(state.config().upstream.max_response_mb.max(1))
            .unwrap_or(usize::MAX)
            .saturating_mul(1024 * 1024),
    );
    let body = client_body(
        state,
        request_id,
        to_ndjson(inspector.into_body_stream(), conv),
        inflight,
    );
    let mut r = (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-ndjson"),
        )],
        body,
    )
        .into_response();
    r.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    r
}

// ------------------------------------------------------------- non-stream

/// A native (non-streamed) answer as a chat completion: message text,
/// thinking and tool calls, `done_reason`, usage. Also returns the stats
/// and which tool-call ids came from the upstream. `None` when the body is
/// not an answer (no `message` / `response`, or an error object).
fn to_completion(
    o: &Map<String, Value>,
    generate: bool,
    input_tokens: u64,
) -> Option<(Value, Map<String, Value>, HashSet<u64>)> {
    if o.get("error").is_some_and(|e| !e.is_null()) {
        return None;
    }
    let src = if generate {
        o.get("response")?;
        o
    } else {
        o.get("message")?.as_object()?
    };
    let mut m = Map::new();
    m.insert("role".into(), Value::from("assistant"));
    let content_key = if generate { "response" } else { "content" };
    m.insert(
        "content".into(),
        src.get(content_key)
            .and_then(Value::as_str)
            .map_or(Value::Null, Value::from),
    );
    if let Some(Value::String(t)) = src.get("thinking") {
        m.insert("reasoning_content".into(), Value::from(t.as_str()));
    }
    let mut ids = HashSet::new();
    if let (false, Some(Value::Array(calls))) = (generate, src.get("tool_calls")) {
        let mut out = Vec::new();
        for c in calls {
            let index = out.len() as u64;
            if let Some((mut call, upstream)) = tool_call(c, index) {
                if upstream {
                    ids.insert(index);
                }
                if let Some(o) = call.as_object_mut() {
                    o.remove("index");
                }
                out.push(call);
            }
        }
        if !out.is_empty() {
            m.insert("tool_calls".into(), Value::Array(out));
        }
    }
    let stats = stats_of(o);
    let reason = o
        .get("done_reason")
        .and_then(Value::as_str)
        .filter(|r| !r.is_empty())
        .unwrap_or("stop");
    let mut v = json!({
        "choices": [{"index": 0, "message": m, "finish_reason": reason}],
    });
    if let Some(eval) = stats.get("eval_count").and_then(Value::as_u64) {
        let prompt = stats
            .get("prompt_eval_count")
            .and_then(Value::as_u64)
            .unwrap_or(input_tokens);
        v["usage"] = json!({"prompt_tokens": prompt, "completion_tokens": eval,
                            "total_tokens": prompt.saturating_add(eval)});
    }
    Some((v, stats, ids))
}

/// The inspected chat completion back in Ollama's shape.
fn from_completion(
    v: &Value,
    generate: bool,
    model: Option<&str>,
    stats: Map<String, Value>,
    ids: &HashSet<u64>,
) -> Value {
    let c = &v["choices"][0];
    let m = &c["message"];
    let mut text = String::new();
    for k in ["content", "refusal"] {
        if let Some(s) = m.get(k).and_then(Value::as_str) {
            text.push_str(s);
        }
    }
    let mut thinking = String::new();
    for k in ["reasoning_content", "reasoning"] {
        if let Some(s) = m.get(k).and_then(Value::as_str) {
            thinking.push_str(s);
        }
    }
    let mut o = Map::new();
    if let Some(model) = model {
        o.insert("model".into(), Value::from(model));
    }
    o.insert(
        "created_at".into(),
        Value::from(shield_core::datetime::format_rfc3339(
            shield_core::datetime::UtcDateTime::now(),
        )),
    );
    if generate {
        o.insert("response".into(), Value::from(text));
        if !thinking.is_empty() {
            o.insert("thinking".into(), Value::from(thinking));
        }
    } else {
        let mut msg = Map::new();
        msg.insert("role".into(), Value::from("assistant"));
        msg.insert("content".into(), Value::from(text));
        if !thinking.is_empty() {
            msg.insert("thinking".into(), Value::from(thinking));
        }
        if let Some(Value::Array(calls)) = m.get("tool_calls") {
            let calls: Vec<Value> = calls
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    let i = i as u64;
                    let f = &t["function"];
                    native_tool_call(
                        i,
                        t.get("id")
                            .and_then(Value::as_str)
                            .filter(|_| ids.contains(&i))
                            .map(str::to_string),
                        f.get("name").and_then(Value::as_str).unwrap_or(""),
                        f.get("arguments").and_then(Value::as_str).unwrap_or("{}"),
                    )
                })
                .collect();
            if !calls.is_empty() {
                msg.insert("tool_calls".into(), Value::Array(calls));
            }
        }
        o.insert("message".into(), Value::Object(msg));
    }
    o.insert("done".into(), Value::Bool(true));
    o.insert(
        "done_reason".into(),
        c.get("finish_reason")
            .and_then(Value::as_str)
            .map_or(Value::from("stop"), Value::from),
    );
    o.extend(stats);
    Value::Object(o)
}

/// Inspects a non-streamed `/api/chat` / `/api/generate` answer; settles
/// the quota and counts its tool calls against the autonomy budget
/// (`halt.budget`). The error is the answer instead: the budget's refusal,
/// or 502 when it is not an answer or inspection refused it.
pub(super) async fn inspect_json(
    state: &AppState,
    route: Route,
    bytes: Bytes,
    ctx: &InspectCtx,
    hold: &mut Hold,
) -> Result<Vec<u8>, ApiError> {
    let generate = route == Route::Generate;
    let refused = || ApiError::upstream(StatusCode::BAD_GATEWAY);
    let parsed = serde_json::from_slice::<Value>(&bytes);
    drop(bytes);
    let Ok(Value::Object(o)) = parsed else {
        return Err(refused());
    };
    let (mut v, stats, ids) = to_completion(&o, generate, hold.input_tokens).ok_or_else(refused)?;
    drop(o);
    if let (Some(t), Some(usage)) = (state.inner.access.get(&ctx.request_id), v.get("usage")) {
        t.set_usage_from(usage);
    }
    if let Some(r) = hold.reservation.take() {
        let actual = v
            .pointer("/usage/total_tokens")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| {
                let chars = v
                    .pointer("/choices/0/message")
                    .map_or(0, |m| m.to_string().chars().count());
                hold.input_tokens.saturating_add(chars.div_ceil(2) as u64)
            });
        r.settle(actual);
    }
    crate::autonomy::charge_answer(state, ctx, crate::autonomy::chat_calls(&v))?;
    crate::response::inspect_json_response(state, Endpoint::ChatCompletions, ctx, &mut v)
        .await
        .map_err(|_| refused())?;
    let out = from_completion(&v, generate, ctx.model.as_deref(), stats, &ids);
    serde_json::to_vec(&out).map_err(|_| refused())
}

// ------------------------------------------------------------- embeddings

/// A number that is a valid non-negative integer, or nothing.
fn opt_count<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let v = <Value as serde::Deserialize>::deserialize(d)?;
    Ok(v.as_u64())
}

#[derive(serde::Deserialize)]
struct EmbedIn {
    embeddings: Vec<Vec<serde_json::Number>>,
    #[serde(default, deserialize_with = "opt_count")]
    total_duration: Option<u64>,
    #[serde(default, deserialize_with = "opt_count")]
    load_duration: Option<u64>,
    #[serde(default, deserialize_with = "opt_count")]
    prompt_eval_count: Option<u64>,
}

#[derive(serde::Serialize)]
struct EmbedOut<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<&'a str>,
    embeddings: Vec<Vec<serde_json::Number>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_duration: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    load_duration: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prompt_eval_count: Option<u64>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct LegacyEmbedding {
    embedding: Vec<serde_json::Number>,
}

/// Rebuilds a `/api/embed` (`{model, embeddings, ...counters}`) or
/// `/api/embeddings` (`{embedding}`) answer from the allowlist (numbers
/// only, Shield-owned `model`). Also returns `prompt_eval_count`.
pub(super) fn rebuild_embeddings(
    route: Route,
    body: Bytes,
    model: Option<&str>,
) -> Option<(Vec<u8>, Option<u64>)> {
    let len = body.len();
    let mut buf = Vec::with_capacity(len);
    if route == Route::Embeddings {
        let v: LegacyEmbedding = serde_json::from_slice(&body).ok()?;
        drop(body);
        serde_json::to_writer(&mut buf, &v).ok()?;
        return Some((buf, None));
    }
    let v: EmbedIn = serde_json::from_slice(&body).ok()?;
    drop(body);
    let count = v.prompt_eval_count;
    let out = EmbedOut {
        model,
        embeddings: v.embeddings,
        total_duration: v.total_duration,
        load_duration: v.load_duration,
        prompt_eval_count: v.prompt_eval_count,
    };
    serde_json::to_writer(&mut buf, &out).ok()?;
    Some((buf, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::RESPONSE_BLOCKED_MESSAGE as BLOCKED;

    fn lines(b: &[u8]) -> Vec<Value> {
        b.split(|c| *c == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap())
            .collect()
    }

    fn sse_events(b: &[u8]) -> Vec<String> {
        let mut p = SseParser::default();
        p.push(b).unwrap()
    }

    #[test]
    fn ndjson_lines_split_anywhere_translate_the_same() {
        let stream = concat!(
            r#"{"model":"x","created_at":"t","message":{"role":"assistant","content":"Hel"},"done":false}"#,
            "\n",
            r#"{"model":"x","created_at":"t","message":{"role":"assistant","content":"lo","thinking":"hm"},"done":false}"#,
            "\n",
            r#"{"model":"x","created_at":"t","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"f","arguments":{"a":1}}}]},"done":false}"#,
            "\n",
            r#"{"model":"x","created_at":"t","message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":5,"eval_duration":7,"context":[1,2]}"#,
            "\n"
        )
        .as_bytes();
        let whole = {
            let mut t = ToSse::new(false, 0, Default::default());
            let mut out = t.push(stream).to_vec();
            out.extend_from_slice(&t.finish());
            out
        };
        let mut t = ToSse::new(false, 0, Default::default());
        let mut split = Vec::new();
        for b in stream {
            split.extend_from_slice(&t.push(std::slice::from_ref(b)));
        }
        split.extend_from_slice(&t.finish());
        assert_eq!(whole, split);
        let ev = sse_events(&whole);
        assert_eq!(ev.last().unwrap(), "[DONE]");
        let chunks: Vec<Value> = ev[..ev.len() - 1]
            .iter()
            .map(|e| serde_json::from_str(e).unwrap())
            .collect();
        assert_eq!(chunks[0]["choices"][0]["delta"]["content"], "Hel");
        assert_eq!(chunks[1]["choices"][0]["delta"]["reasoning_content"], "hm");
        assert_eq!(
            chunks[2]["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"],
            r#"{"a":1}"#
        );
        assert_eq!(chunks[3]["choices"][0]["finish_reason"], "stop");
        assert_eq!(chunks[4]["usage"]["total_tokens"], 8);
    }

    #[test]
    fn error_lines_and_overflow() {
        let mut t = ToSse::new(true, 0, Default::default());
        let out = t.push(
            b"{\"response\":\"a\",\"done\":false}\n{\"error\":\"boom\"}\n{\"response\":\"b\"}\n",
        );
        let ev = sse_events(&out);
        assert_eq!(ev.len(), 2);
        assert!(ev[1].contains("boom"));
        let mut t = ToSse::new(true, 0, Default::default());
        let out = t.push(&vec![b'x'; MAX_LINE + 1]);
        assert!(sse_events(&out)[0].contains("invalid stream"));
        assert!(t.push(b"\n").is_empty());
    }

    #[test]
    fn inspector_output_back_to_ndjson() {
        let shared: Arc<Mutex<Shared>> = Default::default();
        shared.lock().unwrap().stats = stats_of(
            json!({"eval_count": 5, "prompt_eval_count": 3, "context": [1]})
                .as_object()
                .unwrap(),
        );
        let mut c = ToNdjson::new(
            false,
            Some("m".into()),
            shared,
            false,
            BLOCKED.into(),
            usize::MAX,
        );
        let mut out = Vec::new();
        for e in [
            json!({"choices":[{"index":0,"delta":{"role":"assistant","content":"Hi"}}]}),
            json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_0","function":{"name":"f","arguments":"{\"a\":"}}]}}]}),
            json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}}]}}]}),
            json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
        ] {
            let mut ev = Vec::new();
            write_event(&mut ev, &e);
            out.extend(c.push(&ev));
        }
        out.extend(c.push(b"data: [DONE]\n\n"));
        let l = lines(&out);
        assert_eq!(l[0]["message"]["content"], "Hi");
        assert_eq!(l[0]["model"], "m");
        assert_eq!(
            l[1]["message"]["tool_calls"][0]["function"]["arguments"],
            json!({"a": 1})
        );
        assert!(
            l[1]["message"]["tool_calls"][0].get("id").is_none(),
            "placeholder id hidden"
        );
        assert_eq!(l[2]["done"], true);
        assert_eq!(l[2]["eval_count"], 5);
        assert!(l[2].get("context").is_none());
        assert!(c.finish().is_empty());

        // A block and an error event end with an error object.
        for e in [
            json!({"choices":[{"index":0,"delta":{},"finish_reason":"content_filter"}]}),
            json!({"error":{"message":"upstream failed","type":"server_error"}}),
        ] {
            let mut c = ToNdjson::new(
                true,
                None,
                Default::default(),
                true,
                BLOCKED.into(),
                usize::MAX,
            );
            let mut ev = Vec::new();
            write_event(&mut ev, &e);
            let l = lines(&c.push(&ev));
            assert_eq!(l.len(), 1);
            assert!(l[0]["error"].is_string());
            assert!(l[0].get("obfuscation").is_some(), "padded");
        }
        // Ended without [DONE]: incomplete.
        let mut c = ToNdjson::new(
            true,
            None,
            Default::default(),
            false,
            BLOCKED.into(),
            usize::MAX,
        );
        assert!(lines(&c.finish())[0]["error"].is_string());
    }

    #[test]
    fn json_answers_round_trip() {
        let o = json!({"model":"x","response":"hello","thinking":"t","done":true,
                       "done_reason":"length","context":[1,2,3],"eval_count":2,"prompt_eval_count":1});
        let (v, stats, ids) = to_completion(o.as_object().unwrap(), true, 9).unwrap();
        assert_eq!(v["usage"]["total_tokens"], 3);
        let back = from_completion(&v, true, Some("m"), stats, &ids);
        assert_eq!(back["response"], "hello");
        assert_eq!(back["thinking"], "t");
        assert_eq!(back["done_reason"], "length");
        assert_eq!(back["model"], "m");
        assert!(back.get("context").is_none());
        assert!(to_completion(json!({"error":"x"}).as_object().unwrap(), true, 0).is_none());
        assert!(to_completion(json!({"done":true}).as_object().unwrap(), false, 0).is_none());
    }

    #[test]
    fn embeddings_are_rebuilt() {
        let (b, n) = rebuild_embeddings(
            Route::Embed,
            Bytes::from_static(
                br#"{"model":"x","embeddings":[[0.1,2]],"prompt_eval_count":4,"note":"secret"}"#,
            ),
            Some("m"),
        )
        .unwrap();
        assert_eq!(n, Some(4));
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(
            v,
            json!({"model":"m","embeddings":[[0.1,2]],"prompt_eval_count":4})
        );
        assert!(rebuild_embeddings(
            Route::Embed,
            Bytes::from_static(br#"{"embeddings":[["x"]]}"#),
            None
        )
        .is_none());
        let (b, _) = rebuild_embeddings(
            Route::Embeddings,
            Bytes::from_static(br#"{"embedding":[1,2],"x":"y"}"#),
            None,
        )
        .unwrap();
        assert_eq!(b, br#"{"embedding":[1,2]}"#);
    }
}
