//! Server-Sent Events parsing and the streaming response inspector.
//!
//! Upstream timing ([`watch`]): once the stream has started, only a gap
//! between chunks longer than `upstream.idle_timeout_s` (and, if set, the
//! total `upstream.max_stream_s`) ends it. A stream that fails (timeout,
//! transport error, an upstream `error` event, an overlong event, or an
//! end without any response) ends with an OpenAI-style error event
//! (`data: {"error": ...}`, no `[DONE]`) after the held-back text that
//! passed inspection, so SDKs raise instead of returning a silently
//! truncated answer.
//!
//! Client side ([`StreamInspector::into_client_body`]): the inspector runs
//! in its own task feeding a small queue, so it notices a client that
//! disconnected or stopped reading (`stream.client_stall_s`) even while
//! the connection is not polling the body, and sends `: keepalive` SSE
//! comments after `stream.keepalive_s` without output.
//!
//! Install commands in answers (D97, `tool_guard.packages.answers`): the
//! text of each choice (`delta.content`; `text` on legacy completions) is
//! copied as it is released and judged once the choice is complete, as a
//! buffered answer is; no text waits for it.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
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
    drop_logprobs, error_event, protocol_finding, sanitize_choice, sanitize_message,
    sanitize_top_level, upstream_stream_error, Blocked, ChoiceState, CombinedScan, FieldKey,
    IdentKey, ResponseMeta, ResponseTracker, MAX_STREAM_CHOICES, TEXT_FIELDS,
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
/// Scheduler yields per client write while upstream items keep arriving
/// (see [`StreamInspector::gather`]).
const GATHER_MAX_YIELDS: usize = 16;

/// Why an upstream stream ended early.
#[derive(Debug, thiserror::Error)]
pub(crate) enum UpstreamFailure {
    /// The connection failed or the body was cut off.
    #[error("upstream stream error: {0}")]
    Transport(reqwest::Error),
    /// No body data for `upstream.idle_timeout_s`.
    #[error("no upstream data for {0:?}")]
    Idle(Duration),
    /// `upstream.max_stream_s` reached.
    #[error("stream exceeded {0:?}")]
    MaxDuration(Duration),
    /// The compressed body could not be decoded or decodes to too much
    /// ([`crate::decode`]).
    #[error("upstream body: {0}")]
    Decode(crate::decode::DecodeError),
}

impl From<reqwest::Error> for UpstreamFailure {
    fn from(e: reqwest::Error) -> Self {
        Self::Transport(e)
    }
}

impl UpstreamFailure {
    /// The error event sent to the client.
    fn client_event(&self) -> Value {
        match self {
            Self::Transport(_) => error_event(
                "The connection to the model server failed; the response is incomplete.",
                "server_error",
                "upstream_error",
            ),
            Self::Idle(_) => error_event(
                "The model server stopped sending data; the response is incomplete.",
                "server_error",
                "upstream_timeout",
            ),
            Self::MaxDuration(_) => error_event(
                "The response exceeded the maximum stream duration and is incomplete.",
                "server_error",
                "upstream_timeout",
            ),
            Self::Decode(crate::decode::DecodeError::TooLarge { .. }) => error_event(
                "The model server response is too large; the response is incomplete.",
                "server_error",
                "upstream_response_too_large",
            ),
            Self::Decode(_) => error_event(
                "The model server sent a compressed stream that could not be decoded; the \
                 response is incomplete.",
                "server_error",
                "upstream_encoding",
            ),
        }
    }
}

pub(crate) type Upstream = Pin<Box<dyn Stream<Item = Result<Bytes, UpstreamFailure>> + Send>>;

/// Wraps an upstream body with the idle and total stream limits.
///
/// The idle timer runs only while the body is polled and has nothing to
/// give: it is armed at the first empty poll after a chunk and disarmed by
/// the next chunk. Time the reader spends elsewhere (a client that reads
/// slowly) is not charged to the upstream, which in that case is held back
/// by TCP flow control and has data ready when polled again.
///
/// `inner` is the decoded body ([`crate::decode::body`]): the idle timer
/// measures decoded progress, so compressed chunks that decode to nothing
/// do not keep a stream alive, except zstd blocks decoded into the window
/// the decoder holds back (an empty chunk, see [`crate::decode`]).
pub(crate) fn watch<S, E>(
    inner: S,
    idle: Option<Duration>,
    deadline: Option<(tokio::time::Instant, Duration)>,
) -> Upstream
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Into<UpstreamFailure>,
{
    Box::pin(Watchdog {
        inner: Box::pin(inner.map(|r| r.map_err(Into::into))),
        idle: idle.map(|d| (d, Box::pin(tokio::time::sleep(d)), false)),
        deadline: deadline.map(|(at, d)| (Box::pin(tokio::time::sleep_until(at)), d)),
        ended: false,
    })
}

type RawUpstream = Pin<Box<dyn Stream<Item = Result<Bytes, UpstreamFailure>> + Send>>;

struct Watchdog {
    inner: RawUpstream,
    /// (limit, timer, armed)
    idle: Option<(Duration, Pin<Box<tokio::time::Sleep>>, bool)>,
    deadline: Option<(Pin<Box<tokio::time::Sleep>>, Duration)>,
    ended: bool,
}

impl Stream for Watchdog {
    type Item = Result<Bytes, UpstreamFailure>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        if let Some((timer, limit)) = this.deadline.as_mut() {
            if timer.as_mut().poll(cx).is_ready() {
                this.ended = true;
                return Poll::Ready(Some(Err(UpstreamFailure::MaxDuration(*limit))));
            }
        }
        match this.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(b))) => {
                if let Some((_, _, armed)) = this.idle.as_mut() {
                    *armed = false;
                }
                Poll::Ready(Some(Ok(b)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.ended = true;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                this.ended = true;
                Poll::Ready(None)
            }
            Poll::Pending => {
                if let Some((limit, timer, armed)) = this.idle.as_mut() {
                    if !*armed {
                        *armed = true;
                        timer
                            .as_mut()
                            .reset(crate::clock::after(tokio::time::Instant::now(), *limit));
                    }
                    if timer.as_mut().poll(cx).is_ready() {
                        this.ended = true;
                        return Poll::Ready(Some(Err(UpstreamFailure::Idle(*limit))));
                    }
                }
                Poll::Pending
            }
        }
    }
}

/// Resolves once the request of the stream must stop (never without a
/// stopper).
async fn halted(h: &mut Option<crate::halt::Stopper>) -> crate::halt::Stop {
    match h {
        Some(s) => s.stopped().await,
        None => std::future::pending().await,
    }
}

/// The upstream of a stream whose request can be stopped: the halt sweep
/// drops it at once ([`crate::halt::Stopper::on_cut`]). Cut, it never
/// ends (the stopper ends the stream, with the stop's error event).
struct Cuttable(Arc<std::sync::Mutex<Option<Upstream>>>);

impl Cuttable {
    /// `upstream`, cut when `stopper`'s request is stopped by the sweep.
    fn wrap(upstream: Upstream, stopper: &crate::halt::Stopper) -> Upstream {
        let slot = Arc::new(std::sync::Mutex::new(Some(upstream)));
        let weak = Arc::downgrade(&slot);
        stopper.on_cut(move || {
            if let Some(slot) = weak.upgrade() {
                // Dropped outside the lock.
                let cut = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
                drop(cut);
            }
        });
        Box::pin(Cuttable(slot))
    }
}

impl Stream for Cuttable {
    type Item = Result<Bytes, UpstreamFailure>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut slot = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match slot.as_mut() {
            Some(up) => up.as_mut().poll_next(cx),
            None => Poll::Pending,
        }
    }
}

/// Stream items queued between the inspector task and the connection.
/// Small: a client that stops reading is noticed once the socket buffers
/// and this queue are full.
const CLIENT_QUEUE: usize = 4;
/// SSE comment sent when nothing else was sent for `stream.keepalive_s`.
pub(crate) const KEEPALIVE: &[u8] = b": keepalive\n\n";

/// Ends a client body whose reader stopped reading (not a clean end, so a
/// truncated stream is never mistaken for a complete one).
#[derive(Debug, thiserror::Error)]
#[error("client stopped reading the stream")]
struct ClientStalled;

/// Bytes of one choice's answer text kept for the check of its install
/// commands ([`StreamInspector::judge_answer`]).
const MAX_ANSWER_TEXT: usize = 256 * 1024;
/// The same over all unfinished choices of a stream, so that what is kept
/// does not grow with the number of choices the model server sends.
const MAX_ANSWER_TEXTS: usize = 4 * 1024 * 1024;

/// The answer text of the unfinished choices, as it is released to the
/// client (after masking, as a buffered answer is judged). A copy for
/// reading once the choice is complete: no text waits for it.
#[derive(Debug, Default)]
struct AnswerTexts {
    /// (text, cut: nothing more is added, so the text never has a gap)
    choices: BTreeMap<u64, (String, bool)>,
    bytes: usize,
}

impl AnswerTexts {
    fn push(&mut self, index: u64, more: &str) {
        if more.is_empty() {
            return;
        }
        let (text, cut) = self.choices.entry(index).or_default();
        if *cut {
            return;
        }
        let room = (MAX_ANSWER_TEXT - text.len()).min(MAX_ANSWER_TEXTS - self.bytes);
        let mut n = more.len().min(room);
        while !more.is_char_boundary(n) {
            n -= 1;
        }
        *cut = n < more.len();
        text.push_str(&more[..n]);
        self.bytes += n;
    }

    fn take(&mut self, index: u64) -> Option<String> {
        let (text, _) = self.choices.remove(&index)?;
        self.bytes -= text.len();
        Some(text)
    }
}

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
    /// Deltas the upstream sent for choices that had already finished
    /// (dropped).
    late_deltas: u64,
    /// Upstream finished (or sent `[DONE]`); waiting for final checks.
    closing: bool,
    /// Send `[DONE]` once closing completes.
    close_with_done: bool,
    /// Error event sent (instead of `[DONE]`) once closing completes.
    error_event: Option<Value>,
    /// JSON events received from upstream.
    events_seen: u64,
    /// Some upstream choice carried a `finish_reason`.
    saw_finish: bool,
    tracker: ResponseTracker,
    moderation: Option<StreamModeration>,
    /// Finishing choice objects waiting for their final moderation.
    stash: BTreeMap<u64, Value>,
    tool_policy: Option<ToolPolicy>,
    /// Answer texts for the install commands in their code (D97,
    /// `tool_guard.packages.answers`); none when those are not judged.
    answers: Option<AnswerTexts>,
    /// Tool calls per choice (argument text held until complete).
    calls: BTreeMap<u64, StreamCalls>,
    /// Heads (id, type, name) of streamed tool calls held until the name
    /// is whole, by (choice, call), and the calls whose head was released
    /// ([`StreamInspector::hold_heads`]).
    heads: BTreeMap<(u64, CallKey), Head>,
    heads_released: std::collections::BTreeSet<(u64, CallKey)>,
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
    /// Ends the stream when a halt or a block covers the request (kill
    /// switch, `crate::halt`); none outside a request.
    halt: Option<crate::halt::Stopper>,
    /// Counts the tool calls against the autonomy budget
    /// (`crate::autonomy`); none when it is off.
    budget: Option<crate::autonomy::CallMeter>,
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
        // Legacy completions carry no calls; theirs judges the answer text.
        let tool_policy =
            ToolPolicy::with_cache(&state.config().tool_guard, &ctx, &state.inner.tool_policy);
        let guard_cfg = &state.config().tool_guard;
        let answers = (tool_policy.is_some()
            && guard_cfg.enabled
            && guard_cfg.packages.answers != GuardAction::Off)
            .then(AnswerTexts::default);
        let halt = state.inner.halt.stopper(&ctx.request_id);
        let upstream = match &halt {
            Some(s) => Cuttable::wrap(upstream, s),
            None => upstream,
        };
        let budget = match endpoint {
            Endpoint::Completions => None,
            _ => crate::autonomy::CallMeter::new(&state, &ctx, Stage::ResponseChunk),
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
            late_deltas: 0,
            closing: false,
            close_with_done: true,
            error_event: None,
            events_seen: 0,
            saw_finish: false,
            tracker: ResponseTracker::default(),
            moderation,
            stash: BTreeMap::new(),
            loops_on,
            tool_policy,
            answers,
            calls: BTreeMap::new(),
            heads: BTreeMap::new(),
            heads_released: std::collections::BTreeSet::new(),
            loops: BTreeMap::new(),
            combined,
            meter: None,
            client_usage: true,
            halt,
            budget,
            _guard: guard,
            _permit: permit,
        }
    }

    /// Feeds every upstream chunk to `meter`; strips `usage` from the
    /// client stream unless `client_usage`.
    /// Adds up the tool calls this stream counts for the autonomy budget
    /// with those `other` counts for the same response.
    pub(crate) fn counting_calls_with(mut self, total: Option<crate::autonomy::CallTotal>) -> Self {
        if let (Some(m), Some(t)) = (self.budget.as_mut(), total) {
            m.count_with(t);
        }
        self
    }

    pub(crate) fn with_meter(mut self, meter: StreamMeter, client_usage: bool) -> Self {
        self.meter = Some(meter);
        self.client_usage = client_usage;
        self
    }

    /// The response body for the client: the inspector runs in its own
    /// task (see the module docs) together with `hold`, which is dropped
    /// with it (when the stream ends, the client disconnects or the client
    /// stalls).
    pub(crate) fn into_client_body<H: Send + 'static>(self, hold: H) -> Body {
        let cfg = &self.state.config().stream;
        let keepalive = (cfg.keepalive_s > 0).then(|| Duration::from_secs(cfg.keepalive_s));
        let stall = (cfg.client_stall_s > 0).then(|| Duration::from_secs(cfg.client_stall_s));
        let request_id = self.ctx.request_id;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(CLIENT_QUEUE);
        let stalled = Arc::new(AtomicBool::new(false));
        let flag = stalled.clone();
        tokio::spawn(async move {
            let _hold = hold;
            let body = self.into_body_stream();
            futures::pin_mut!(body);
            let mut last = tokio::time::Instant::now();
            // One keepalive and one stall timer per stream, re-armed rather
            // than created per item: registering and dropping a timer takes
            // the runtime's timer lock, which busy streams contend for.
            // The keepalive timer is not moved on per item; when it fires
            // early (data was sent since it was armed) it is re-armed for
            // `last + keepalive`, so a keepalive still goes out exactly
            // when nothing was sent for `keepalive_s`.
            let idle = Duration::from_secs(365 * 24 * 3600);
            let keepalive_timer =
                tokio::time::sleep_until(crate::clock::after(last, keepalive.unwrap_or(idle)));
            let stall_timer = tokio::time::sleep_until(crate::clock::after(last, idle));
            tokio::pin!(keepalive_timer, stall_timer);
            loop {
                let item = tokio::select! {
                    biased;
                    () = tx.closed() => return,
                    item = body.next() => match item {
                        Some(Ok(b)) => b,
                        Some(Err(never)) => match never {},
                        None => return,
                    },
                    () = &mut keepalive_timer, if keepalive.is_some() => {
                        let due = crate::clock::after(last, keepalive.unwrap_or(idle));
                        if due > tokio::time::Instant::now() {
                            keepalive_timer.as_mut().reset(due);
                            continue;
                        }
                        Bytes::from_static(KEEPALIVE)
                    }
                };
                // Room in the queue (the usual case): no timer involved.
                let item = match tx.try_send(item) {
                    Ok(()) => {
                        last = tokio::time::Instant::now();
                        continue;
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
                    Err(tokio::sync::mpsc::error::TrySendError::Full(item)) => item,
                };
                let sent = match stall {
                    None => tx.send(item).await.is_ok(),
                    Some(limit) => {
                        stall_timer
                            .as_mut()
                            .reset(crate::clock::after(tokio::time::Instant::now(), limit));
                        tokio::select! {
                            biased;
                            r = tx.send(item) => r.is_ok(),
                            () = &mut stall_timer => {
                                tracing::info!(
                                    %request_id,
                                    "client accepted no stream data for {limit:?}; aborting the response"
                                );
                                flag.store(true, Ordering::Release);
                                false
                            }
                        }
                    }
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
                let halting = st.halt.is_some();
                tokio::select! {
                    biased;
                    why = halted(&mut st.halt), if halting => st.halt_now(&why),
                    r = next_check(&mut st.moderation), if checking => st.on_check(r).await,
                    _ = sleep_until(deadline), if deadline.is_some() => st.flush_coalesced(),
                    item = st.upstream.next(), if reading => {
                        st.on_upstream(item);
                        st.drain_ready();
                        st.gather().await;
                    }
                }
            }
        })
    }

    /// Before output is handed to the client, lets the upstream connection
    /// pass on what it has already received, so one client write carries
    /// many upstream chunks instead of one each.
    ///
    /// The upstream body hands over one chunk at a time: the HTTP client's
    /// connection task decodes the next chunk only after the previous one
    /// was taken, and it usually runs on this worker, after this task
    /// yields. Without a yield [`Self::drain_ready`] mostly found a single
    /// chunk, so nearly every SSE event became its own client write (a
    /// syscall each, about half of the proxy's CPU time in shield-bench
    /// `stream`; ~340 writes for a 514-event response, ~22 with this).
    /// Here each yield lets the other ready tasks, the upstream reader
    /// among them, run (and, once the worker is idle, the I/O driver be
    /// polled) before draining again; output goes out as soon as a yield
    /// brings nothing new, after [`GATHER_MAX_YIELDS`], or once
    /// [`DRAIN_MAX_BYTES`] are queued. A token that arrives on its own
    /// waits one scheduler pass. Inspection is unchanged: every item is
    /// still handled in order, and the drain stops wherever it would have
    /// stopped before (block, close, moderation check, coalescer deadline).
    async fn gather(&mut self) {
        for _ in 0..GATHER_MAX_YIELDS {
            if self.out.is_empty() || !self.may_drain() {
                return;
            }
            tokio::task::yield_now().await;
            if self.drain_ready() == 0 {
                return;
            }
        }
    }

    /// Whether [`Self::drain_ready`] may handle another upstream item now.
    fn may_drain(&self) -> bool {
        if self.done || self.closing || self.out.len() >= DRAIN_MAX_BYTES {
            return false;
        }
        if self.moderation.as_ref().is_some_and(|m| m.has_inflight()) {
            return false;
        }
        let due = self.coalescer.as_ref().and_then(Coalescer::deadline);
        !due.is_some_and(|d| d <= Instant::now())
    }

    /// Handles further upstream items that are already available, so many
    /// small chunks become one client write. Never waits: stops at the first
    /// pending read, and wherever the `select!` above would have preferred
    /// something else (a moderation result or an elapsed coalescer
    /// deadline), after a close or block, or once enough output is queued.
    /// Items are still handled one at a time, in order, so a block or close
    /// mid-batch ends the drain before anything later is looked at.
    /// Returns the number of items handled.
    fn drain_ready(&mut self) -> usize {
        let mut handled = 0;
        while handled < DRAIN_MAX_ITEMS && self.may_drain() {
            match self.upstream.next().now_or_never() {
                Some(item) => self.on_upstream(item),
                None => break,
            }
            handled += 1;
        }
        handled
    }

    fn on_upstream(&mut self, item: Option<Result<Bytes, UpstreamFailure>>) {
        self.handle_upstream(item);
        self.tracker.bound();
    }

    fn handle_upstream(&mut self, item: Option<Result<Bytes, UpstreamFailure>>) {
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
                    let id = self.ctx.request_id;
                    tracing::warn!(request_id = %id, error = %e, "upstream SSE overflow");
                    self.fail(error_event(
                        "The model server sent an invalid stream; the response is incomplete.",
                        "server_error",
                        "upstream_error",
                    ));
                }
            },
            Some(Err(e)) => {
                let id = self.ctx.request_id;
                tracing::warn!(request_id = %id, error = %e, "upstream stream failed");
                self.fail(e.client_event());
            }
            None => {
                if let Some(data) = self.parser.finish() {
                    self.handle_data(&data);
                }
                if self.done || self.closing {
                    return;
                }
                // Ended without `[DONE]` (some servers omit it). A stream
                // that finished its choices is complete; anything else
                // (nothing parseable at all, e.g. a compressed body, or
                // cut off mid-answer) is not.
                let id = self.ctx.request_id;
                if self.events_seen == 0 {
                    tracing::warn!(request_id = %id, "upstream stream ended without any event");
                    self.fail(error_event(
                        "The model server ended the stream without a response.",
                        "server_error",
                        "upstream_error",
                    ));
                } else if !self.saw_finish {
                    tracing::warn!(request_id = %id, "upstream stream ended unfinished");
                    self.fail(error_event(
                        "The model server ended the stream before the response was complete.",
                        "server_error",
                        "upstream_error",
                    ));
                } else {
                    self.close(true);
                }
            }
        }
    }

    /// A halt or a block covers the request (`crate::halt`): the upstream
    /// body is dropped at once, which closes its connection so the model
    /// server stops generating; held text and pending checks are given up
    /// and the stream ends with an error event (no `[DONE]`).
    fn halt_now(&mut self, why: &crate::halt::Stop) {
        self.halt = None;
        if self.done {
            return;
        }
        let id = self.ctx.request_id;
        tracing::info!(request_id = %id, reason = ?why, "stream ended: request stopped");
        self.upstream = Box::pin(futures::stream::empty());
        self.moderation = None;
        self.stash.clear();
        self.closing = false;
        self.error_event = None;
        let event = why.event(&self.state.config().messages);
        self.push_data(&event);
        self.done = true;
    }

    /// Upstream failed: release what passed inspection, then end with
    /// `event` instead of `[DONE]`.
    fn fail(&mut self, event: Value) {
        if self.done || self.closing {
            return;
        }
        self.error_event = Some(event);
        self.close(false);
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
        if let Some(e) = self.error_event.take() {
            self.push_data(&e);
        } else if self.close_with_done && !self.saw_done {
            self.push_done();
        }
        self.done = true;
    }

    async fn publish(&mut self) {
        self.judge_unfinished_answers();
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
    /// With `messages.stream_notice` that last chunk also carries the block
    /// notice as content (after a blank line: text may already be on the
    /// client's screen), so the user is told why the answer stops.
    fn block_now(&mut self, index: u64) {
        self.tracker.blocked = true;
        self.stash.clear();
        let mut indices: Vec<u64> = self.choices.keys().copied().collect();
        if !indices.contains(&index) {
            indices.push(index);
        }
        let notice: Vec<(FieldKey, String)> = {
            let cfg = self.state.config();
            if cfg.messages.stream_notice {
                vec![(
                    FieldKey::Content,
                    format!("\n\n{}", cfg.messages.response_blocked()),
                )]
            } else {
                Vec::new()
            }
        };
        let mut chunk = self.chunk_template();
        let choices: Vec<Value> = indices
            .iter()
            .map(|i| self.choice_value(*i, &notice, Some("content_filter")))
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
        self.events_seen += 1;
        if chunk.get("error").is_some_and(|e| !e.is_null())
            || chunk.get("object").and_then(Value::as_str) == Some("error")
        {
            // An in-stream upstream error: forwarded as an error event (a
            // known code, the message only when it is safe and passes the
            // response DLP), never as a chunk without `choices`.
            let id = self.ctx.request_id;
            tracing::warn!(request_id = %id, "upstream sent an error event mid-stream");
            let event = upstream_stream_error(&self.state, &self.ctx, &Value::Object(chunk));
            self.fail(event);
            return;
        }
        if let Some(Value::Array(cs)) = chunk.get("choices") {
            self.saw_finish |= cs
                .iter()
                .any(|c| c.get("finish_reason").is_some_and(|f| !f.is_null()));
        }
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
            if self.done {
                // Ended while the choice was inspected (autonomy budget).
                return;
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

        // A finished choice gets no more content: whatever the upstream
        // sends for it afterwards is dropped (counted, logged once per
        // stream, rate-limited).
        if self.choices.get(&index).is_some_and(|st| st.finished) {
            self.late_deltas = self.late_deltas.saturating_add(1);
            if self.late_deltas == 1 {
                if let Some(n) = crate::handler::UPSTREAM_LOG.admit() {
                    tracing::warn!(
                        suppressed = n,
                        choice = index,
                        "the model server sent a delta for a choice after its finish_reason; \
                         dropped"
                    );
                }
            }
            return Ok(Emit::Skip);
        }

        if !self.choices.contains_key(&index) {
            // Shield's state per choice is bounded, in every mode.
            if self.choices.len() >= MAX_STREAM_CHOICES {
                protocol_finding(&mut self.tracker, "response_too_many_choices");
                return Err(Blocked);
            }
            let st = self.new_choice(index);
            self.choices.insert(index, st);
        }
        let shadow = self.shadow;

        // Tool calls are admitted before any state is kept for them (the
        // tool guard's included).
        if let Some(Value::Array(calls)) = c.get("delta").and_then(|d| d.get("tool_calls")) {
            let st = self.choices.get_mut(&index).expect("inserted");
            for (pos, tc) in calls.iter().enumerate() {
                let i = tc
                    .get("index")
                    .and_then(Value::as_u64)
                    .unwrap_or(pos as u64);
                st.admit_tool_call(i, &mut self.tracker)?;
            }
        }
        if self.loops_on {
            self.check_loop(index, c, chat)?;
        }
        // Calls of this delta as the upstream sent them: which carry an
        // argument fragment, and which are new (see `hold_heads`).
        let raw_calls = if chat { raw_calls(c) } else { Vec::new() };
        let new_calls: Vec<CallKey> = raw_calls
            .iter()
            .map(|(k, _)| *k)
            .filter(|k| {
                !self.heads.contains_key(&(index, *k))
                    && !self.heads_released.contains(&(index, *k))
            })
            .collect();
        // Autonomy budget: a call that does not fit ends the stream before
        // any of it is passed on.
        if let Some(Err(why)) = self.budget.as_ref().map(|m| m.count(new_calls.len())) {
            self.halt_now(&why);
            return Ok(Emit::Skip);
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
        if let Some(a) = self.answers.as_mut() {
            let content = if chat {
                c.get("delta").and_then(|d| d.get("content"))
            } else {
                c.get("text")
            };
            if let Some(t) = content.and_then(Value::as_str) {
                a.push(index, t);
            }
        }
        let mut stripped = false;
        if self.tool_policy.is_some() {
            if let Some(Value::Object(d)) = c.get_mut("delta") {
                stripped |= self.calls.entry(index).or_default().strip(d);
            }
        }
        // Tool-call heads are held until the name is whole: released with
        // the call's first argument fragment, when the next call starts or
        // when the choice ends.
        let mut release: Vec<CallKey> = Vec::new();
        if chat {
            if let Some(Value::Object(d)) = c.get_mut("delta") {
                stripped |= self.hold_heads(index, d);
            }
            release.extend(raw_calls.iter().filter(|(_, args)| *args).map(|(k, _)| *k));
            if !new_calls.is_empty() || finished {
                release.extend(
                    self.heads
                        .range((index, CallKey::Legacy)..=(index, CallKey::Tool(u64::MAX)))
                        .map(|((_, k), _)| *k)
                        .filter(|k| finished || !new_calls.contains(k)),
                );
            }
        }
        // Completed calls go out before this chunk (which starts a new
        // call); their inspected text from this delta is already held.
        if !completed.is_empty() {
            let pieces = self.complete_calls(index, &completed)?;
            let heads = self.take_heads(index, |k| completed.contains(&k));
            if !pieces.is_empty() || !heads.is_empty() {
                let mut v = self.choice_value(index, &pieces, None);
                if let Some(Value::Object(d)) = v.get_mut("delta") {
                    put_heads(d, heads);
                }
                self.push_choice_value(v);
            }
        }
        if !release.is_empty() {
            let heads = self.take_heads(index, |k| release.contains(&k));
            if !heads.is_empty() {
                let d = c
                    .entry("delta")
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(d) = d {
                    put_heads(d, heads);
                }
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

    /// Moves the heads (`id`, `type`, `function.name`) of the calls of
    /// `d` whose head was not released yet into [`Self::heads`] (a name
    /// may come in fragments: each was inspected on the accumulated name,
    /// but none is sent before the whole name was seen). Returns whether
    /// anything was removed from `d`.
    fn hold_heads(&mut self, index: u64, d: &mut Map<String, Value>) -> bool {
        let mut removed = false;
        if let Some(Value::Object(f)) = d.get_mut("function_call") {
            let key = (index, CallKey::Legacy);
            if !self.heads_released.contains(&key) {
                let h = self.heads.entry(key).or_default();
                removed |= take_head(h, None, f);
                if f.is_empty() {
                    d.remove("function_call");
                }
            }
        }
        if let Some(Value::Array(calls)) = d.get_mut("tool_calls") {
            for (pos, tc) in calls.iter_mut().enumerate() {
                let Value::Object(t) = tc else { continue };
                let i = t.get("index").and_then(Value::as_u64).unwrap_or(pos as u64);
                let key = (index, CallKey::Tool(i));
                if self.heads_released.contains(&key) {
                    continue;
                }
                let h = self.heads.entry(key).or_default();
                let mut f = match t.remove("function") {
                    Some(Value::Object(f)) => f,
                    Some(other) => {
                        t.insert("function".into(), other);
                        Map::new()
                    }
                    None => Map::new(),
                };
                removed |= take_head(h, Some(t), &mut f);
                if !f.is_empty() {
                    t.insert("function".into(), Value::Object(f));
                }
            }
            let before = calls.len();
            calls.retain(|tc| {
                tc.as_object()
                    .is_some_and(|t| t.keys().any(|k| k != "index"))
            });
            removed |= calls.len() != before;
            if calls.is_empty() {
                d.remove("tool_calls");
            }
        }
        removed
    }

    /// Takes the held heads of the calls of choice `index` that `which`
    /// selects, marking them released.
    fn take_heads(&mut self, index: u64, which: impl Fn(CallKey) -> bool) -> Vec<(CallKey, Head)> {
        let keys: Vec<CallKey> = self
            .heads
            .range((index, CallKey::Legacy)..=(index, CallKey::Tool(u64::MAX)))
            .map(|((_, k), _)| *k)
            .filter(|k| which(*k))
            .collect();
        keys.into_iter()
            .filter_map(|k| {
                self.heads_released.insert((index, k));
                self.heads.remove(&(index, k)).map(|h| (k, h))
            })
            .collect()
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

    /// D97 in the text of an answer: the check a buffered answer gets, on
    /// what was kept of it. It only reports (`check_answer` makes every
    /// finding an alert); the text has been released or is about to be.
    fn judge_answer(&mut self, text: &str) -> Result<(), Blocked> {
        let Some(policy) = self.tool_policy.as_ref() else {
            return Ok(());
        };
        let mut v = Vec::new();
        policy.check_answer(text, &mut v);
        toolguard::apply(v, self.shadow, &mut self.tracker)
    }

    /// The answers of choices that never finished (the stream was blocked
    /// or halted, or the client left): the client may have their commands.
    fn judge_unfinished_answers(&mut self) {
        let Some(answers) = self.answers.take() else {
            return;
        };
        for (text, _) in answers.choices.into_values() {
            // Alerts only, and the stream is over: nothing left to block.
            let _ = self.judge_answer(&text);
        }
    }

    /// Finishes a choice: flushes every inspector field, completes its tool
    /// calls, judges the code of its answer and passes the released text
    /// through the moderation gate.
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
        if let Some(a) = self.answers.as_mut() {
            // The text the inspectors held back until now.
            for (_, t) in flushed.iter().filter(|(k, _)| *k == FieldKey::Content) {
                a.push(index, t);
            }
        }
        if let Some(text) = self.answers.as_mut().and_then(|a| a.take(index)) {
            self.judge_answer(&text)?;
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
            let heads = self.take_heads(index, |_| true);
            if !flushed.is_empty() || !heads.is_empty() {
                let mut v = self.choice_value(index, &flushed, None);
                if let Some(Value::Object(d)) = v.get_mut("delta") {
                    put_heads(d, heads);
                }
                self.push_choice_value(v);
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

/// The head of a streamed tool call held until its name is whole.
#[derive(Debug, Default)]
struct Head {
    id: Option<Value>,
    ty: Option<Value>,
    name: String,
}

/// The calls of a raw streamed chat choice: (call, carries a non-empty
/// argument fragment).
fn raw_calls(c: &Map<String, Value>) -> Vec<(CallKey, bool)> {
    let Some(Value::Object(d)) = c.get("delta") else {
        return Vec::new();
    };
    let args = |f: Option<&Value>| {
        f.and_then(|f| f.get("arguments"))
            .and_then(Value::as_str)
            .is_some_and(|a| !a.is_empty())
    };
    let mut out = Vec::new();
    if let Some(f) = d.get("function_call").filter(|f| f.is_object()) {
        out.push((CallKey::Legacy, args(Some(f))));
    }
    if let Some(Value::Array(calls)) = d.get("tool_calls") {
        for (pos, tc) in calls.iter().enumerate() {
            let i = tc
                .get("index")
                .and_then(Value::as_u64)
                .unwrap_or(pos as u64);
            out.push((CallKey::Tool(i), args(tc.get("function"))));
        }
    }
    out
}

/// Moves `id` / `type` (of a tool call `t`) and the name fragment of its
/// function `f` into `h`; an `arguments: ""` left alone is dropped (it
/// only gave the head its shape, which the released head gets again).
/// Returns whether anything was taken.
fn take_head(h: &mut Head, t: Option<&mut Map<String, Value>>, f: &mut Map<String, Value>) -> bool {
    let mut taken = false;
    if let Some(t) = t {
        if let Some(id) = t.remove("id") {
            h.id.get_or_insert(id);
            taken = true;
        }
        if let Some(ty) = t.remove("type") {
            h.ty.get_or_insert(ty);
            taken = true;
        }
    }
    if let Some(n) = f.remove("name") {
        if let Value::String(n) = n {
            h.name.push_str(&n);
        }
        taken = true;
    }
    if taken && f.len() == 1 && f.get("arguments").and_then(Value::as_str) == Some("") {
        f.remove("arguments");
    }
    taken
}

/// Puts released heads into a chat `delta`, in front of the call's other
/// fields, with the shape of a call's first delta (`arguments` present).
fn put_heads(d: &mut Map<String, Value>, heads: Vec<(CallKey, Head)>) {
    for (k, h) in heads {
        match k {
            CallKey::Legacy => {
                let f = d
                    .entry("function_call")
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(f) = f {
                    let mut head = Map::new();
                    head.insert("name".into(), Value::String(h.name));
                    head.insert(
                        "arguments".into(),
                        f.remove("arguments").unwrap_or_else(|| Value::from("")),
                    );
                    head.append(f);
                    *f = head;
                }
            }
            CallKey::Tool(i) => {
                let calls = d
                    .entry("tool_calls")
                    .or_insert_with(|| Value::Array(Vec::new()));
                if !calls.is_array() {
                    *calls = Value::Array(Vec::new());
                }
                let Value::Array(calls) = calls else { continue };
                let pos = calls
                    .iter()
                    .position(|tc| tc.get("index").and_then(Value::as_u64) == Some(i));
                let pos = match pos {
                    Some(p) => p,
                    None => {
                        let at = calls
                            .iter()
                            .position(|tc| {
                                tc.get("index")
                                    .and_then(Value::as_u64)
                                    .is_some_and(|j| j > i)
                            })
                            .unwrap_or(calls.len());
                        calls.insert(at, json!({ "index": i }));
                        at
                    }
                };
                let Some(Value::Object(t)) = calls.get_mut(pos) else {
                    continue;
                };
                let mut entry = Map::new();
                entry.insert("index".into(), Value::from(i));
                if let Some(id) = h.id {
                    entry.insert("id".into(), id);
                }
                if let Some(ty) = h.ty {
                    entry.insert("type".into(), ty);
                }
                let mut f = Map::new();
                f.insert("name".into(), Value::String(h.name));
                let mut old_f = match t.remove("function") {
                    Some(Value::Object(o)) => o,
                    _ => Map::new(),
                };
                f.insert(
                    "arguments".into(),
                    old_f.remove("arguments").unwrap_or_else(|| Value::from("")),
                );
                f.append(&mut old_f);
                t.remove("index");
                entry.insert("function".into(), Value::Object(f));
                entry.append(t);
                *t = entry;
            }
        }
    }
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
        self.judge_unfinished_answers();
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
    fn answer_texts_are_bounded_and_cut_without_gaps() {
        let mut a = AnswerTexts::default();
        a.push(0, &"a".repeat(MAX_ANSWER_TEXT - 1));
        // A character that does not fit whole is left out, and so is
        // everything after it, even what would fit.
        a.push(0, "é");
        a.push(0, "b");
        assert_eq!(a.take(0).unwrap(), "a".repeat(MAX_ANSWER_TEXT - 1));
        assert_eq!(a.bytes, 0);

        let chunk = "x".repeat(MAX_ANSWER_TEXT);
        for i in 0..100 {
            a.push(i, &chunk);
        }
        assert_eq!(a.bytes, MAX_ANSWER_TEXTS);
        assert_eq!(a.take(0).unwrap().len(), MAX_ANSWER_TEXT);
        assert_eq!(a.take(99).unwrap(), "");
        assert_eq!(a.bytes, MAX_ANSWER_TEXTS - MAX_ANSWER_TEXT);
    }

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

    /// The bound is on what an incomplete event keeps buffered, not on a
    /// complete event: the translations that re-parse the inspector's
    /// output (whole events, written by Shield) accept any released chunk,
    /// while an upstream event that is still incomplete past the bound
    /// fails.
    #[test]
    fn parser_bounds_incomplete_events_only() {
        let big = format!("data: {}\n\n", "x".repeat(3 * MAX_EVENT_BYTES));
        let mut p = SseParser::default();
        let out = p.push(big.as_bytes()).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), 3 * MAX_EVENT_BYTES);
        let mut p = SseParser::default();
        assert!(p.push(&big.as_bytes()[..MAX_EVENT_BYTES + 16]).is_err());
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

    /// The chunk that ends a blocked stream: no text by default, the block
    /// notice with `messages.stream_notice` (as `delta.content` on chat
    /// completions, as `text` on completions).
    #[tokio::test]
    async fn the_block_chunk_carries_the_notice_when_configured() {
        const BLOCK: &str = "stream:\n  loop_breaker:\n    action: block\n";
        const NOTICE: &str = "messages: { stream_notice: true, contact: 'ext. 1234' }\n";
        let mut p = vec!["Here is a poem: ".to_string()];
        for _ in 0..100 {
            p.push("po".into());
            p.push("em ".into());
        }
        let last_chunk = |body: Vec<Bytes>| -> Value {
            let events = normalized(&body);
            let n = events.len();
            assert_eq!(events[n - 1], Value::String("data: [DONE]".into()));
            events[n - 2].clone()
        };

        // Chat completions, default: the stream only ends.
        let last = last_chunk(collect(inspector(state(BLOCK), ready(items(&p)))).await);
        assert_eq!(last["choices"][0]["finish_reason"], "content_filter");
        assert_eq!(last["choices"][0]["delta"], json!({}));

        // Chat completions with the notice.
        let extra = format!("{BLOCK}{NOTICE}");
        let last = last_chunk(collect(inspector(state(&extra), ready(items(&p)))).await);
        assert_eq!(last["choices"][0]["finish_reason"], "content_filter");
        let want = format!("\n\n{} ext. 1234", shield_config::RESPONSE_BLOCKED_EN);
        assert_eq!(last["choices"][0]["delta"]["content"], want.as_str());

        // Completions: the same text in `text`.
        let completion_items: Vec<Bytes> = p
            .iter()
            .map(|t| {
                let v = json!({"id":"c1","object":"text_completion","created":1,"model":"m",
                    "choices":[{"index":0,"text":t,"logprobs":null,"finish_reason":null}]});
                Bytes::from(format!("data: {v}\n\n"))
            })
            .chain([Bytes::from_static(b"data: [DONE]\n\n")])
            .collect();
        let source = Source::from_peer(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let ctx = InspectCtx::new(
            uuid::Uuid::nil(),
            source,
            Stage::ResponseChunk,
            "/v1/completions",
        );
        let st = StreamInspector::new(
            state(&extra),
            Endpoint::Completions,
            ready(completion_items),
            ctx,
            None,
            None,
        );
        let last = last_chunk(collect(st).await);
        assert_eq!(last["choices"][0]["finish_reason"], "content_filter");
        assert_eq!(last["choices"][0]["text"], want.as_str());
    }
}

/// Upstream timing, failure events and the client body task.
#[cfg(test)]
mod upstream_tests {
    use super::*;
    use futures::channel::mpsc;
    use std::net::{IpAddr, Ipv4Addr};

    use shield_config::Config;
    use shield_core::{Registry, Source};

    const S: Duration = Duration::from_secs(1);

    fn raw_channel() -> (
        mpsc::UnboundedSender<reqwest::Result<Bytes>>,
        mpsc::UnboundedReceiver<reqwest::Result<Bytes>>,
    ) {
        mpsc::unbounded()
    }

    fn b(s: &'static str) -> reqwest::Result<Bytes> {
        Ok(Bytes::from_static(s.as_bytes()))
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timer_fires_after_silence() {
        let (tx, rx) = raw_channel();
        let mut up = watch(rx, Some(5 * S), None);
        tx.unbounded_send(b("a")).unwrap();
        assert!(matches!(up.next().await, Some(Ok(_))));
        let t0 = tokio::time::Instant::now();
        assert!(matches!(
            up.next().await,
            Some(Err(UpstreamFailure::Idle(d))) if d == 5 * S
        ));
        assert_eq!(t0.elapsed(), 5 * S);
        assert!(up.next().await.is_none());
        drop(tx);
    }

    /// Data that arrived while the reader was busy elsewhere is returned,
    /// however long that took; the timer restarts at the next empty poll.
    #[tokio::test(start_paused = true)]
    async fn reader_time_is_not_charged_to_the_upstream() {
        let (tx, rx) = raw_channel();
        let mut up = watch(rx, Some(5 * S), None);
        tx.unbounded_send(b("a")).unwrap();
        assert!(matches!(up.next().await, Some(Ok(_))));
        // An empty poll arms the timer, then the reader is away for 20 s.
        assert!(up.next().now_or_never().is_none());
        tokio::time::sleep(20 * S).await;
        tx.unbounded_send(b("b")).unwrap();
        assert!(matches!(up.next().await, Some(Ok(x)) if x == "b"));
        // Chunks 4 s apart never trip a 5 s idle limit.
        let feeder = tokio::spawn(async move {
            for _ in 0..3 {
                tokio::time::sleep(4 * S).await;
                tx.unbounded_send(b("c")).unwrap();
            }
            tx
        });
        for _ in 0..3 {
            assert!(matches!(up.next().await, Some(Ok(_))));
        }
        let _tx = feeder.await.unwrap();
        assert!(matches!(
            up.next().await,
            Some(Err(UpstreamFailure::Idle(_)))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn total_deadline_cuts_a_flowing_stream() {
        let (tx, rx) = raw_channel();
        let start = tokio::time::Instant::now();
        let mut up = watch(rx, Some(5 * S), Some((start + 3 * S, 3 * S)));
        tokio::spawn(async move {
            loop {
                if tx.unbounded_send(b("x")).is_err() {
                    break;
                }
                tokio::time::sleep(S / 2).await;
            }
        });
        let mut n = 0;
        let end = loop {
            match up.next().await {
                Some(Ok(_)) => n += 1,
                other => break other,
            }
        };
        assert!(matches!(end, Some(Err(UpstreamFailure::MaxDuration(_)))));
        assert_eq!(start.elapsed(), 3 * S);
        assert!((5..=7).contains(&n), "{n}");
    }

    fn state(stream: &str) -> AppState {
        let yaml = format!(
            "upstream:\n  url: \"http://127.0.0.1:9\"\nauth:\n  keys:\n    - id: k\n      key: \"client-key-123\"\nintegrity_probe:\n  enabled: false\nstream:\n  padding: false\n{stream}"
        );
        let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("config"));
        AppState::new(config, Registry::new()).expect("state")
    }

    fn inspector(state: AppState, items: Vec<Result<Bytes, UpstreamFailure>>) -> StreamInspector {
        inspector_from(state, Box::pin(futures::stream::iter(items)))
    }

    fn inspector_from(state: AppState, upstream: Upstream) -> StreamInspector {
        let ctx = InspectCtx::new(
            uuid::Uuid::nil(),
            Source::from_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Stage::ResponseChunk,
            "/v1/chat/completions",
        );
        StreamInspector::new(state, Endpoint::ChatCompletions, upstream, ctx, None, None)
    }

    fn ev(v: Value) -> Result<Bytes, UpstreamFailure> {
        Ok(Bytes::from(format!("data: {v}\n\n")))
    }

    fn content(t: &str) -> Result<Bytes, UpstreamFailure> {
        ev(json!({"choices":[{"index":0,"delta":{"content":t},"finish_reason":null}]}))
    }

    fn finish() -> Result<Bytes, UpstreamFailure> {
        ev(json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}))
    }

    async fn text(st: StreamInspector) -> String {
        let parts: Vec<Bytes> = st.into_body_stream().map(|r| r.unwrap()).collect().await;
        String::from_utf8(parts.concat()).unwrap()
    }

    /// (content text, last event; `None` for `[DONE]`).
    fn outcome(text: &str) -> (String, Option<Value>) {
        let mut out = String::new();
        let mut last = None;
        for e in text.split("\n\n").filter_map(|e| e.strip_prefix("data: ")) {
            if e == "[DONE]" {
                last = None;
                continue;
            }
            let v: Value = serde_json::from_str(e).unwrap();
            if let Some(t) = v["choices"][0]["delta"]["content"].as_str() {
                out.push_str(t);
            }
            last = Some(v);
        }
        (out, last)
    }

    fn code(last: &Option<Value>) -> &str {
        last.as_ref()
            .and_then(|v| v["error"]["code"].as_str())
            .unwrap_or("<none>")
    }

    #[tokio::test]
    async fn failures_end_with_an_error_event() {
        type Items = Vec<Result<Bytes, UpstreamFailure>>;
        let cases: Vec<(Items, &str, &str)> = vec![
            (
                vec![content("Hel"), content("lo"), Err(UpstreamFailure::Idle(S))],
                "Hello",
                "upstream_timeout",
            ),
            (
                vec![content("Hi"), Err(UpstreamFailure::MaxDuration(S))],
                "Hi",
                "upstream_timeout",
            ),
            // An upstream error event, then `[DONE]`: not a success.
            (
                vec![
                    content("Hi"),
                    ev(json!({"error":{"message":"engine died","code":500}})),
                    Ok(Bytes::from_static(b"data: [DONE]\n\n")),
                ],
                "Hi",
                "upstream_error",
            ),
            // Older vLLM shape.
            (
                vec![ev(json!({"object":"error","message":"bad","code":400}))],
                "",
                "upstream_rejected",
            ),
            // Nothing parseable (e.g. a compressed body).
            (
                vec![Ok(Bytes::from_static(b"\x1f\x8b\x08\x00garbage"))],
                "",
                "upstream_error",
            ),
            // Cut off cleanly before any choice finished.
            (vec![content("par")], "par", "upstream_error"),
        ];
        for (items, want_text, want_code) in cases {
            let t = text(inspector(state(""), items)).await;
            let (got, last) = outcome(&t);
            assert_eq!(got, want_text, "{t}");
            assert_eq!(code(&last), want_code, "{t}");
            assert!(!t.contains("[DONE]"), "{t}");
        }
    }

    #[tokio::test]
    async fn upstream_error_message_passes_when_safe() {
        let items = vec![ev(json!({"error":{"message":"engine died","code":500}}))];
        let (_, last) = outcome(&text(inspector(state(""), items)).await);
        assert_eq!(last.unwrap()["error"]["message"], "engine died");
        let items = vec![ev(
            json!({"error":{"message":"see /opt/vllm/log.txt","code":500}}),
        )];
        let (_, last) = outcome(&text(inspector(state(""), items)).await);
        assert_eq!(
            last.unwrap()["error"]["message"],
            "The model server reported an error during generation."
        );
    }

    #[tokio::test]
    async fn overlong_event_ends_with_an_error_event() {
        let big = format!("data: {}", "x".repeat(MAX_EVENT_BYTES + 10));
        let items = vec![content("ok "), Ok(Bytes::from(big))];
        let (got, last) = outcome(&text(inspector(state(""), items)).await);
        assert_eq!(got, "ok ");
        assert_eq!(code(&last), "upstream_error");
    }

    /// Completed streams are unchanged: `[DONE]` is added when the
    /// upstream omits it.
    #[tokio::test]
    async fn finished_stream_without_done_gets_done() {
        let t = text(inspector(state(""), vec![content("ok"), finish()])).await;
        assert!(t.ends_with("data: [DONE]\n\n"), "{t}");
        assert!(!t.contains("error"), "{t}");
    }

    /// A silent upstream: keepalive comments every `keepalive_s`, then the
    /// answer.
    #[tokio::test(start_paused = true)]
    async fn client_body_sends_keepalives_while_silent() {
        let st = state("  keepalive_s: 15\n");
        let upstream: Upstream = Box::pin(
            futures::stream::once(async {
                tokio::time::sleep(40 * S).await;
                content("late")
            })
            .chain(futures::stream::iter(vec![finish()])),
        );
        let body = inspector_from(st, upstream).into_client_body(());
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let t = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(t.starts_with(": keepalive\n\n: keepalive\n\ndata: "), "{t}");
        assert_eq!(t.matches("keepalive").count(), 2, "{t}");
        assert_eq!(outcome(&t).0, "late");
        assert!(t.ends_with("data: [DONE]\n\n"));
    }

    /// Nobody reads the body: after `client_stall_s` the task ends, drops
    /// what it holds (permits, upstream), and the body ends with an error.
    #[tokio::test(start_paused = true)]
    async fn client_body_aborts_a_stalled_reader() {
        let st = state("  client_stall_s: 30\n  keepalive_s: 0\n");
        let upstream: Upstream = Box::pin(futures::stream::unfold(0u64, |i| async move {
            tokio::time::sleep(S / 10).await;
            Some((content(&format!("{i} ")), i + 1))
        }));
        let (hold, released) = tokio::sync::oneshot::channel::<()>();
        let body = inspector_from(st, upstream).into_client_body(hold);
        let t0 = tokio::time::Instant::now();
        let _ = released.await;
        assert!(
            t0.elapsed() >= 30 * S && t0.elapsed() < 32 * S,
            "{:?}",
            t0.elapsed()
        );
        let mut s = body.into_data_stream();
        let mut items = 0;
        let mut errored = false;
        while let Some(r) = s.next().await {
            match r {
                Ok(_) => items += 1,
                Err(_) => {
                    errored = true;
                    break;
                }
            }
        }
        assert!(errored, "a stalled body never ends cleanly");
        assert!(items <= CLIENT_QUEUE, "{items}");
    }

    /// Upstream chunks handed over one at a time by another task (as the
    /// HTTP client's connection task does) leave in a few client writes,
    /// not one write each, complete and in order.
    #[tokio::test]
    async fn chunks_handed_over_one_at_a_time_are_gathered() {
        const N: usize = 200;
        let st = state("");
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, UpstreamFailure>>(1);
        tokio::spawn(async move {
            for i in 0..N {
                if tx.send(content(&format!("w{i} "))).await.is_err() {
                    return;
                }
            }
            let _ = tx.send(finish()).await;
            let _ = tx.send(Ok(Bytes::from_static(b"data: [DONE]\n\n"))).await;
        });
        let upstream: Upstream = Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        }));
        let parts: Vec<Bytes> = inspector_from(st, upstream)
            .into_body_stream()
            .map(|r| r.unwrap())
            .collect()
            .await;
        assert!(
            parts.len() <= N / 8,
            "{} writes for {N} chunks",
            parts.len()
        );
        let t = String::from_utf8(parts.concat()).unwrap();
        let want: String = (0..N).map(|i| format!("w{i} ")).collect();
        assert_eq!(outcome(&t).0, want);
        assert!(t.ends_with("data: [DONE]\n\n"), "{t}");
    }

    /// A departed client (body dropped) ends the task at once.
    #[tokio::test(start_paused = true)]
    async fn client_body_ends_when_the_client_leaves() {
        let st = state("");
        let upstream: Upstream = Box::pin(futures::stream::pending());
        let (hold, released) = tokio::sync::oneshot::channel::<()>();
        let body = inspector_from(st, upstream).into_client_body(hold);
        tokio::time::sleep(S).await;
        drop(body);
        let t0 = tokio::time::Instant::now();
        let _ = released.await;
        assert!(t0.elapsed() < S, "{:?}", t0.elapsed());
    }
}
