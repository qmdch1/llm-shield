//! Access records: one [`AccessRecord`] per API request, handed to the
//! registry's [`shield_core::RequestRecorder`]s (the history store's
//! `request_log`, syslog) when the response is finished: for a stream,
//! when the stream ends or the client goes away.
//!
//! A request is traced from the moment it arrives ([`AccessTable::begin`]).
//! While it is handled, the code that learns something about it tells the
//! trace: the handler the client identity and the model, the stream meter
//! the token usage, and every security event of the request its verdict
//! (through [`VerdictSink`], so no publisher has to know about traces).
//! [`Recorded`] wraps the response body and writes the record when the
//! body is done. A request that never gets a response (the client went
//! away while it was handled, or the handler panicked) is recorded by
//! [`Pending`] when it is dropped, with status 499: no request stays in
//! the table.
//!
//! The record is metadata only: never the prompt, the response or a
//! credential. The liveness path (`/healthz`) is not recorded: a load
//! balancer polls it every few seconds.
//!
//! The verdict of a refused request comes from its error code (a security
//! decision is `block`, everything else `error`), not from events: events
//! of floods are aggregated, so not every refused request has one.
//!
//! Records of floods are bounded too ([`RefusalGate`]): a request that is
//! refused before it names a model (wrong key, rate limit, unknown path,
//! blocked client, malformed body) costs its sender nothing, so only the
//! first [`REFUSED_RECORDS_PER_WINDOW`] such records per client address
//! and window are written and the rest is counted. Requests that are
//! served, and refusals of requests that were parsed and inspected, are
//! always recorded.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use dashmap::DashMap;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use shield_core::datetime::UtcDateTime;
use shield_core::{
    AccessRecord, AccessVerdict, Action, EventKind, EventSink, RequestRecorder, SecurityEvent,
    Source,
};
use uuid::Uuid;

/// Error codes of refusals that are security decisions (verdict `block`).
const BLOCK_CODES: &[&str] = &[
    "request_blocked",
    "media_attack_detected",
    "sensitive_data_blocked",
];

/// HTTP status of a request that ended without a response (the client
/// closed the connection first): nginx's "client closed request".
pub(crate) const CLIENT_CLOSED_STATUS: u16 = 499;
/// Its pseudo error code (verdict `error`).
const CLIENT_CLOSED_CODE: &str = "client_closed_request";

/// Longest path / method / model kept in a record, in characters.
const MAX_FIELD_CHARS: usize = 512;

/// Records of requests refused before they named a model: at most this
/// many per client address per [`REFUSED_WINDOW`].
pub(crate) const REFUSED_RECORDS_PER_WINDOW: u32 = 60;
const REFUSED_WINDOW: Duration = Duration::from_secs(60);
/// Client addresses tracked at once; refusals of further addresses are
/// not recorded until entries expire.
const REFUSED_MAX_CLIENTS: usize = 16_384;
/// Shortest time between two sweeps of a full table.
const REFUSED_SWEEP_EVERY: Duration = Duration::from_secs(1);

/// The address a client is counted under: an IPv4 address, or the /64 of
/// an IPv6 address (one host or site can use all of it).
fn client_key(addr: IpAddr) -> IpAddr {
    match addr.to_canonical() {
        IpAddr::V6(v6) => {
            let mut s = v6.segments();
            s[4..].fill(0);
            IpAddr::V6(Ipv6Addr::from(s))
        }
        v4 => v4,
    }
}

#[derive(Debug)]
struct RefusalClients {
    /// Window start and records admitted in it, per client.
    map: HashMap<IpAddr, (Instant, u32)>,
    last_sweep: Option<Instant>,
}

/// Bounds the records of cheaply refused requests per client address
/// (see the module docs).
#[derive(Debug)]
struct RefusalGate {
    clients: Mutex<RefusalClients>,
    suppressed: AtomicU64,
}

impl Default for RefusalGate {
    fn default() -> Self {
        Self {
            clients: Mutex::new(RefusalClients {
                map: HashMap::new(),
                last_sweep: None,
            }),
            suppressed: AtomicU64::new(0),
        }
    }
}

impl RefusalGate {
    /// Whether the record of a refusal from `addr` is written now.
    fn admit(&self, addr: IpAddr, now: Instant) -> bool {
        let admitted = self.admit_inner(client_key(addr), now);
        if !admitted {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
        }
        admitted
    }

    fn admit_inner(&self, key: IpAddr, now: Instant) -> bool {
        let mut c = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((start, n)) = c.map.get_mut(&key) {
            if now.duration_since(*start) >= REFUSED_WINDOW {
                (*start, *n) = (now, 1);
                return true;
            }
            if *n < REFUSED_RECORDS_PER_WINDOW {
                *n += 1;
                return true;
            }
            return false;
        }
        if c.map.len() >= REFUSED_MAX_CLIENTS {
            // Make room from expired windows, but never scan the table
            // for every request of a flood from many addresses.
            let due = c
                .last_sweep
                .is_none_or(|t| now.duration_since(t) >= REFUSED_SWEEP_EVERY);
            if due {
                c.last_sweep = Some(now);
                c.map
                    .retain(|_, (start, _)| now.duration_since(*start) < REFUSED_WINDOW);
            }
            if c.map.len() >= REFUSED_MAX_CLIENTS {
                return false;
            }
        }
        c.map.insert(key, (now, 1));
        true
    }
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_FIELD_CHARS).collect()
}

/// How strong a verdict is: the strongest one of a request wins.
fn rank(v: AccessVerdict) -> u8 {
    match v {
        AccessVerdict::Allow => 0,
        AccessVerdict::Error => 1,
        AccessVerdict::Alert => 2,
        AccessVerdict::Redact => 3,
        AccessVerdict::Block => 4,
    }
}

/// What a security event says about its request (`None`: nothing).
fn verdict_of(e: &SecurityEvent) -> Option<AccessVerdict> {
    match e.kind {
        // Recorded only (shadow mode): the request went on.
        EventKind::InboundBlocked | EventKind::ResponseBlocked if e.shadow => {
            Some(AccessVerdict::Alert)
        }
        EventKind::InboundBlocked | EventKind::ResponseBlocked => Some(AccessVerdict::Block),
        EventKind::ResponseRedacted if e.shadow => Some(AccessVerdict::Alert),
        EventKind::ResponseRedacted => Some(AccessVerdict::Redact),
        EventKind::InboundAlert | EventKind::ResponseAlert => {
            if matches!(e.action, Action::Redact(_)) && !e.shadow {
                Some(AccessVerdict::Redact)
            } else {
                Some(AccessVerdict::Alert)
            }
        }
        EventKind::EgressBlocked
        | EventKind::PrincipalQuarantined
        | EventKind::PrincipalReleased
        | EventKind::SystemDegraded
        | EventKind::ModelIntegrity
        | EventKind::ConfigReload
        | EventKind::Halted
        | EventKind::Resumed => None,
    }
}

#[derive(Debug, Default)]
struct Facts {
    source: Option<Source>,
    model: Option<String>,
    stream: bool,
    /// Strongest verdict of the request's events.
    verdict: Option<AccessVerdict>,
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
    /// The record was written.
    done: bool,
}

/// One request being handled.
#[derive(Debug)]
pub(crate) struct Trace {
    request_id: Uuid,
    ts: UtcDateTime,
    started: Instant,
    method: String,
    path: String,
    peer: IpAddr,
    facts: Mutex<Facts>,
}

impl Trace {
    fn facts(&self) -> std::sync::MutexGuard<'_, Facts> {
        self.facts.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The client identity as far as it is known (addresses first, key and
    /// user once authenticated).
    pub(crate) fn set_source(&self, source: &Source) {
        self.facts().source = Some(source.clone());
    }

    pub(crate) fn set_model(&self, model: Option<&str>) {
        self.facts().model = model.map(clip);
    }

    pub(crate) fn set_stream(&self, stream: bool) {
        self.facts().stream = stream;
    }

    /// Token counts: Shield's estimate first, the upstream's `usage` when
    /// it arrives. `None` leaves a side as it is.
    pub(crate) fn set_usage(&self, prompt: Option<u64>, completion: Option<u64>) {
        let mut f = self.facts();
        if prompt.is_some() {
            f.prompt_tokens = prompt;
        }
        if completion.is_some() {
            f.completion_tokens = completion;
        }
    }

    /// Token counts from an OpenAI-style `usage` object (`prompt_tokens` /
    /// `completion_tokens`, or the Responses API's `input_tokens` /
    /// `output_tokens`).
    pub(crate) fn set_usage_from(&self, usage: &serde_json::Value) {
        let n = |a: &str, b: &str| {
            usage
                .get(a)
                .or_else(|| usage.get(b))
                .and_then(serde_json::Value::as_u64)
        };
        self.set_usage(
            n("prompt_tokens", "input_tokens"),
            n("completion_tokens", "output_tokens"),
        );
    }

    /// A decision about the request (the strongest one stays). Normally
    /// taken from the request's security events ([`VerdictSink`]); called
    /// directly for a decision that has no event of its own.
    pub(crate) fn note(&self, verdict: AccessVerdict) {
        let mut f = self.facts();
        if f.verdict.is_none_or(|v| rank(verdict) > rank(v)) {
            f.verdict = Some(verdict);
        }
    }
}

/// The requests being handled, by request id.
#[derive(Debug, Default)]
pub(crate) struct AccessTable {
    live: DashMap<Uuid, Arc<Trace>>,
    refusals: RefusalGate,
}

impl AccessTable {
    /// Starts tracing a request. The returned [`Pending`] writes the
    /// record: through the response body ([`Pending::respond`]), or when
    /// it is dropped without one.
    pub(crate) fn begin(
        self: &Arc<Self>,
        request_id: Uuid,
        method: &str,
        path: &str,
        peer: IpAddr,
        recorders: Vec<Arc<dyn RequestRecorder>>,
    ) -> Pending {
        let trace = Arc::new(Trace {
            request_id,
            ts: UtcDateTime::now(),
            started: Instant::now(),
            method: clip(method),
            path: clip(path),
            peer,
            facts: Mutex::new(Facts::default()),
        });
        self.live.insert(request_id, trace.clone());
        Pending {
            table: self.clone(),
            trace,
            recorders,
            responded: false,
        }
    }

    /// The trace of a request that is still being handled.
    pub(crate) fn get(&self, request_id: &Uuid) -> Option<Arc<Trace>> {
        self.live.get(request_id).map(|t| t.clone())
    }

    /// Requests being traced (for tests and leak checks).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.live.len()
    }

    /// Records of cheaply refused requests that were not written because
    /// their client address had used up its allowance (see the module
    /// docs), since start.
    pub(crate) fn suppressed(&self) -> u64 {
        self.refusals.suppressed.load(Ordering::Relaxed)
    }

    /// Writes the record of `trace` (once) and forgets the request.
    /// `refused`: the error code when the handler refused the request.
    fn finish(
        &self,
        trace: &Trace,
        status: u16,
        refused: Option<&str>,
        recorders: &[Arc<dyn RequestRecorder>],
    ) {
        self.live.remove(&trace.request_id);
        let record = {
            let mut f = trace.facts();
            if f.done {
                return;
            }
            f.done = true;
            let verdict = match refused {
                Some(code) if BLOCK_CODES.contains(&code) => AccessVerdict::Block,
                Some(_) => AccessVerdict::Error,
                None => match f.verdict {
                    Some(v) => v,
                    None if status >= 400 => AccessVerdict::Error,
                    None => AccessVerdict::Allow,
                },
            };
            AccessRecord {
                request_id: trace.request_id,
                ts: trace.ts,
                source: f
                    .source
                    .take()
                    .unwrap_or_else(|| Source::from_peer(trace.peer)),
                method: trace.method.clone(),
                path: trace.path.clone(),
                model: f.model.take(),
                status,
                verdict,
                stream: f.stream,
                prompt_tokens: f.prompt_tokens,
                completion_tokens: f.completion_tokens,
                latency_ms: u64::try_from(trace.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            }
        };
        // A refusal before the request named a model is free for its
        // sender: a flood of them must not fill the request log.
        if refused.is_some()
            && record.model.is_none()
            && !self.refusals.admit(record.source.client_ip, Instant::now())
        {
            return;
        }
        for r in recorders {
            r.record(&record);
        }
    }
}

/// A traced request that has no response yet.
pub(crate) struct Pending {
    table: Arc<AccessTable>,
    trace: Arc<Trace>,
    recorders: Vec<Arc<dyn RequestRecorder>>,
    responded: bool,
}

impl Pending {
    /// The response is ready: its body writes the record when it is done.
    /// `refused`: the error code when the handler refused the request.
    pub(crate) fn respond(
        mut self,
        body: Body,
        status: u16,
        refused: Option<&'static str>,
    ) -> Body {
        self.responded = true;
        Recorded::wrap(
            body,
            self.table.clone(),
            self.trace.clone(),
            std::mem::take(&mut self.recorders),
            status,
            refused,
        )
    }
}

impl Drop for Pending {
    /// No response was produced: the client closed the connection while
    /// the request was handled (its future was dropped), or the handler
    /// panicked. Recorded all the same, and forgotten.
    fn drop(&mut self) {
        if !self.responded {
            self.table.finish(
                &self.trace,
                CLIENT_CLOSED_STATUS,
                Some(CLIENT_CLOSED_CODE),
                &self.recorders,
            );
        }
    }
}

/// Tells the trace of a request what its security events decided.
/// Registered by `AppState` next to the registry's own sinks.
pub(crate) struct VerdictSink(pub(crate) Arc<AccessTable>);

#[async_trait]
impl EventSink for VerdictSink {
    fn name(&self) -> &'static str {
        "access"
    }

    async fn publish(&self, event: &SecurityEvent) {
        let (Some(id), Some(verdict)) = (event.request_id, verdict_of(event)) else {
            return;
        };
        if let Some(trace) = self.0.get(&id) {
            trace.note(verdict);
        }
    }
}

/// Writes the access record when the response is finished.
struct Finisher {
    table: Arc<AccessTable>,
    trace: Arc<Trace>,
    recorders: Vec<Arc<dyn RequestRecorder>>,
    status: u16,
    refused: Option<&'static str>,
}

impl Finisher {
    fn finish(&self) {
        self.table
            .finish(&self.trace, self.status, self.refused, &self.recorders);
    }
}

/// A response body that writes the access record of its request when it
/// ends: after the last frame, on an error, or when it is dropped (the
/// client went away mid-stream). Size hint and end-of-stream are the inner
/// body's, so a buffered response keeps its `Content-Length`.
pub(crate) struct Recorded {
    /// `None` once the inner body is finished (dropped first, so what it
    /// settles on drop, e.g. the token usage, is in the record).
    inner: Option<Body>,
    finisher: Finisher,
}

impl Recorded {
    /// Wraps `body`; the record is written when it is done. `refused`: the
    /// error code when the handler refused the request.
    fn wrap(
        body: Body,
        table: Arc<AccessTable>,
        trace: Arc<Trace>,
        recorders: Vec<Arc<dyn RequestRecorder>>,
        status: u16,
        refused: Option<&'static str>,
    ) -> Body {
        Body::new(Recorded {
            inner: Some(body),
            finisher: Finisher {
                table,
                trace,
                recorders,
                status,
                refused,
            },
        })
    }

    fn done(&mut self) {
        // The inner body first: a stream meter settles its usage on drop.
        self.inner = None;
        self.finisher.finish();
    }
}

impl HttpBody for Recorded {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(None);
        };
        match Pin::new(inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Some(Err(e))) => {
                self.done();
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                self.done();
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(HttpBody::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            Some(b) => b.size_hint(),
            None => SizeHint::with_exact(0),
        }
    }
}

impl Drop for Recorded {
    fn drop(&mut self) {
        self.done();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use shield_core::{Finding, Stage};

    #[derive(Default)]
    struct Rec(Mutex<Vec<AccessRecord>>);
    impl RequestRecorder for Rec {
        fn record(&self, r: &AccessRecord) {
            self.0.lock().unwrap().push(r.clone());
        }
    }

    fn setup() -> (Arc<AccessTable>, Arc<Rec>, Vec<Arc<dyn RequestRecorder>>) {
        let rec = Arc::new(Rec::default());
        let recorders: Vec<Arc<dyn RequestRecorder>> = vec![rec.clone()];
        (Arc::new(AccessTable::default()), rec, recorders)
    }

    fn begin(table: &Arc<AccessTable>, recorders: &[Arc<dyn RequestRecorder>]) -> Pending {
        table.begin(
            Uuid::now_v7(),
            "POST",
            "/v1/chat/completions",
            "10.0.0.9".parse().unwrap(),
            recorders.to_vec(),
        )
    }

    fn event(trace: &Trace, kind: EventKind, action: Action, shadow: bool) -> SecurityEvent {
        SecurityEvent::new(
            kind,
            Source::from_peer(trace.peer),
            Stage::RequestPrompt,
            action,
        )
        .with_request(trace.request_id, "/v1/chat/completions")
        .with_findings(vec![Finding::deterministic(
            "t",
            "r",
            shield_core::Category::Other("x".into()),
        )])
        .with_shadow(shadow)
    }

    /// Records of cheap refusals are bounded per client address and
    /// window; the rest is counted.
    #[test]
    fn refusal_gate_bounds_records_per_client() {
        let gate = RefusalGate::default();
        let t0 = Instant::now();
        let a: IpAddr = "10.0.0.9".parse().unwrap();
        let b: IpAddr = "10.0.0.10".parse().unwrap();
        let limit = REFUSED_RECORDS_PER_WINDOW as usize;
        let admitted = (0..limit + 25).filter(|_| gate.admit(a, t0)).count();
        assert_eq!(admitted, limit);
        assert_eq!(gate.suppressed.load(Ordering::Relaxed), 25);
        // Another client has its own allowance.
        assert!(gate.admit(b, t0));
        // An IPv4-mapped address is the IPv4 client.
        assert!(!gate.admit("::ffff:10.0.0.9".parse().unwrap(), t0));
        // A new window starts when the old one is over.
        assert!(!gate.admit(a, t0 + REFUSED_WINDOW - Duration::from_millis(1)));
        assert!(gate.admit(a, t0 + REFUSED_WINDOW));
        // One IPv6 /64 is one client.
        let v6 = |host: u16| -> IpAddr { format!("2001:db8:1:2::{host:x}").parse().unwrap() };
        let admitted = (0..(limit as u16) + 10)
            .filter(|i| gate.admit(v6(*i + 1), t0))
            .count();
        assert_eq!(admitted, limit);
        assert!(gate.admit("2001:db8:1:3::1".parse().unwrap(), t0));
    }

    /// A full table refuses records of further clients (counted) until
    /// windows expire, and is not swept for every request.
    #[test]
    fn refusal_gate_table_is_bounded() {
        let gate = RefusalGate::default();
        let t0 = Instant::now();
        let ip = |n: usize| IpAddr::from([10, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
        for n in 0..REFUSED_MAX_CLIENTS {
            assert!(gate.admit(ip(n), t0));
        }
        assert!(!gate.admit(ip(REFUSED_MAX_CLIENTS), t0));
        assert_eq!(gate.clients.lock().unwrap().map.len(), REFUSED_MAX_CLIENTS);
        // Known clients keep their allowance.
        assert!(gate.admit(ip(0), t0));
        // Once the windows are over there is room again.
        let later = t0 + REFUSED_WINDOW + REFUSED_SWEEP_EVERY;
        assert!(gate.admit(ip(REFUSED_MAX_CLIENTS), later));
        assert_eq!(gate.clients.lock().unwrap().map.len(), 1);
    }

    /// Only refusals before a model was named are limited: served requests
    /// and refusals of parsed requests are always recorded.
    #[tokio::test]
    async fn only_cheap_refusals_are_limited() {
        let (table, rec, recorders) = setup();
        let limit = REFUSED_RECORDS_PER_WINDOW as usize;
        // Refused before a model was named (for example a wrong key).
        for _ in 0..limit + 30 {
            let pending = begin(&table, &recorders);
            drop(pending.respond(Body::empty(), 401, Some("invalid_api_key")));
        }
        assert_eq!(rec.0.lock().unwrap().len(), limit);
        assert_eq!(table.suppressed(), 30);
        // From the same client: served requests, and a refusal of a
        // request that was parsed (it named its model).
        for refused in [None, Some("request_blocked")] {
            for _ in 0..limit + 5 {
                let pending = begin(&table, &recorders);
                let trace = table.get(&pending.trace.request_id).unwrap();
                trace.set_model(Some("llama3"));
                let status = if refused.is_some() { 403 } else { 200 };
                drop(pending.respond(Body::empty(), status, refused));
            }
        }
        assert_eq!(rec.0.lock().unwrap().len(), limit + 2 * (limit + 5));
        assert_eq!(table.suppressed(), 30);
        assert_eq!(table.len(), 0, "suppressed requests leave no trace entry");
    }

    #[tokio::test]
    async fn the_record_is_written_once_when_the_body_ends() {
        let (table, rec, recorders) = setup();
        let pending = begin(&table, &recorders);
        let trace = table.get(&pending.trace.request_id).expect("traced");
        let mut source = Source::from_peer("10.0.0.9".parse().unwrap());
        source.key_id = Some("team-a".into());
        source.user_id = Some("kim".into());
        trace.set_source(&source);
        trace.set_model(Some("llama3"));
        trace.set_stream(true);
        trace.set_usage(Some(100), None);
        trace.set_usage_from(&serde_json::json!({"prompt_tokens": 120, "completion_tokens": 40}));
        assert_eq!(table.len(), 1);

        let body = pending.respond(Body::from("hello"), 200, None);
        // A buffered body keeps its exact length (Content-Length).
        assert_eq!(body.size_hint().exact(), Some(5));
        assert!(rec.0.lock().unwrap().is_empty(), "not before the body ends");
        let bytes = body.collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"hello");

        let records = rec.0.lock().unwrap().clone();
        assert_eq!(records.len(), 1, "exactly one record (end + drop)");
        let r = &records[0];
        assert_eq!(r.verdict, AccessVerdict::Allow);
        assert_eq!(r.status, 200);
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/v1/chat/completions");
        assert_eq!(r.model.as_deref(), Some("llama3"));
        assert_eq!(r.source.key_id.as_deref(), Some("team-a"));
        assert_eq!(r.source.user_id.as_deref(), Some("kim"));
        assert!(r.stream);
        assert_eq!(
            (r.prompt_tokens, r.completion_tokens),
            (Some(120), Some(40))
        );
        assert_eq!(table.len(), 0, "the request is forgotten");
    }

    #[tokio::test]
    async fn a_dropped_stream_is_recorded_too() {
        let (table, rec, recorders) = setup();
        let pending = begin(&table, &recorders);
        let stream = futures::stream::pending::<Result<Bytes, std::io::Error>>();
        let body = pending.respond(Body::from_stream(stream), 200, None);
        assert!(rec.0.lock().unwrap().is_empty());
        drop(body);
        let records = rec.0.lock().unwrap().clone();
        assert_eq!(records.len(), 1);
        // No identity was learnt: the peer address stands in.
        assert_eq!(records[0].source.client_ip.to_string(), "10.0.0.9");
        assert_eq!(records[0].status, 200);
        assert_eq!(table.len(), 0);
    }

    /// The client hangs up (the handler's future is dropped) or the
    /// handler panics before there is a response: still one record, and
    /// the table does not keep the request.
    #[test]
    fn a_request_without_a_response_is_recorded_and_forgotten() {
        let (table, rec, recorders) = setup();
        for _ in 0..3 {
            let pending = begin(&table, &recorders);
            let trace = table.get(&pending.trace.request_id).expect("traced");
            trace.set_model(Some("llama3"));
            assert_eq!(table.len(), 1);
            drop(pending);
            assert_eq!(table.len(), 0, "no entry is left behind");
        }
        let records = rec.0.lock().unwrap().clone();
        assert_eq!(records.len(), 3);
        for r in &records {
            assert_eq!(r.status, CLIENT_CLOSED_STATUS);
            assert_eq!(r.verdict, AccessVerdict::Error);
            assert_eq!(r.model.as_deref(), Some("llama3"));
        }
        // Unwinding drops it the same way.
        let t2 = table.clone();
        let r2 = recorders.clone();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _pending = begin(&t2, &r2);
            panic!("handler bug");
        }));
        assert!(panicked.is_err());
        assert_eq!(table.len(), 0);
        assert_eq!(rec.0.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn events_and_error_codes_decide_the_verdict() {
        let (table, rec, recorders) = setup();
        let sink = VerdictSink(table.clone());
        let finish = |pending: Pending, status: u16, refused: Option<&'static str>| {
            drop(pending.respond(Body::empty(), status, refused));
            rec.0.lock().unwrap().last().unwrap().verdict
        };
        let start = || {
            let pending = begin(&table, &recorders);
            let trace = table.get(&pending.trace.request_id).expect("traced");
            (pending, trace)
        };

        // Refusals: by error code, whatever events there were.
        for (code, want) in [
            ("request_blocked", AccessVerdict::Block),
            ("sensitive_data_blocked", AccessVerdict::Block),
            ("media_attack_detected", AccessVerdict::Block),
            ("rate_limit_exceeded", AccessVerdict::Error),
            ("invalid_api_key", AccessVerdict::Error),
        ] {
            assert_eq!(finish(start().0, 403, Some(code)), want, "{code}");
        }

        // Forwarded requests: the strongest event wins.
        let allow = Action::Allow;
        let block = || Action::Block { reason: "x".into() };
        assert_eq!(finish(start().0, 200, None), AccessVerdict::Allow);
        let (p, t) = start();
        sink.publish(&event(
            &t,
            EventKind::InboundAlert,
            Action::AllowWithAlert,
            false,
        ))
        .await;
        assert_eq!(finish(p, 200, None), AccessVerdict::Alert);
        let (p, t) = start();
        sink.publish(&event(
            &t,
            EventKind::InboundAlert,
            Action::AllowWithAlert,
            false,
        ))
        .await;
        sink.publish(&event(
            &t,
            EventKind::ResponseRedacted,
            allow.clone(),
            false,
        ))
        .await;
        assert_eq!(finish(p, 200, None), AccessVerdict::Redact);
        // A response blocked mid-stream is a 200 with the verdict `block`.
        let (p, t) = start();
        sink.publish(&event(&t, EventKind::ResponseBlocked, block(), false))
            .await;
        sink.publish(&event(
            &t,
            EventKind::ResponseAlert,
            Action::AllowWithAlert,
            false,
        ))
        .await;
        assert_eq!(finish(p, 200, None), AccessVerdict::Block);
        // Shadow mode: recorded, not enforced.
        let (p, t) = start();
        sink.publish(&event(&t, EventKind::InboundBlocked, block(), true))
            .await;
        assert_eq!(finish(p, 200, None), AccessVerdict::Alert);
        // An upstream failure passed on, with no event.
        assert_eq!(finish(start().0, 502, None), AccessVerdict::Error);
        // System events say nothing about the request.
        let (p, t) = start();
        sink.publish(&event(&t, EventKind::SystemDegraded, allow, false))
            .await;
        assert_eq!(finish(p, 200, None), AccessVerdict::Allow);
        // An event of a request that is no longer traced is ignored.
        let (p, t) = start();
        let late = event(&t, EventKind::ResponseBlocked, block(), false);
        assert_eq!(finish(p, 200, None), AccessVerdict::Allow);
        sink.publish(&late).await;
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn long_client_text_is_cut() {
        let (table, _rec, recorders) = setup();
        let pending = table.begin(
            Uuid::now_v7(),
            "POST",
            &"/x".repeat(2000),
            "10.0.0.9".parse().unwrap(),
            recorders,
        );
        assert_eq!(pending.trace.path.chars().count(), MAX_FIELD_CHARS);
        pending.trace.set_model(Some(&"m".repeat(5000)));
        assert_eq!(
            pending.trace.facts().model.as_ref().unwrap().len(),
            MAX_FIELD_CHARS
        );
    }
}
