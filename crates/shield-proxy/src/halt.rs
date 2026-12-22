//! Kill switch in the proxy: refusing new requests of a halted service or
//! principal, and ending the ones in flight.
//!
//! The halt state is the registry's [`HaltSwitch`] (`shield-block`'s
//! `HaltBoard`). A request is checked twice on its way in: once its
//! identity is known (`all`-scope halts), and once its body is parsed and
//! it is known to be agent traffic or not ([`agentic`], `agents`-scope
//! halts). Both checks are one atomic load when nothing is halted.
//!
//! Requests already past those checks are kept in a table ([`HaltTable`],
//! one entry per request, shared by every configuration snapshot). When
//! the halt state changes, or a block is applied (the binary wakes the
//! switch then), one task sweeps the table: every request that a halt now
//! covers, or whose principal is now blocked (an anonymous request's
//! principal is its address), is told to stop. Its
//! handler stops wherever it waits ([`RequestScope::race`]: in the
//! inspection queue, during inspection, while the upstream answers or the
//! answer is read), which drops the upstream connection so the model
//! server stops generating, and the client gets the refusal. A streamed
//! answer ([`Stopper`], in the stream inspector) ends with an error event
//! at once, without waiting for the next chunk; its upstream connection is
//! dropped by the sweep itself ([`Stopper::on_cut`]).
//!
//! The table costs a map insert and remove per request; nothing is done
//! per chunk but polling a one-shot receiver of the request's own.
//!
//! The client is told 403 with code `service_halted` (scope `all`) or
//! `agents_halted` (scope `agents`), whether the service or only this
//! caller is halted: a halted key's holder learns no more than that. Not
//! 503 or 429: clients and agent frameworks retry those on their own,
//! which would turn a halt into a retry storm, and monitoring would read
//! an operator's decision as an outage.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use axum::http::StatusCode;
use dashmap::DashMap;
use serde_json::{Map, Value};
use shield_config::MessagesConfig;
use shield_core::{BlockList, HaltHit, HaltScope, HaltSubject, HaltSwitch, Source};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::error::ApiError;

/// Error code of a request refused, or a response ended, by a halt of
/// scope `all`.
pub const SERVICE_HALTED: &str = "service_halted";
/// Error code of an agent request refused, or its response ended, by a
/// halt of scope `agents`.
pub const AGENTS_HALTED: &str = "agents_halted";

/// The directory of the halt record: the state files' directory, next to
/// the history database; `None` with an in-memory history (halts then
/// last until a restart).
pub fn state_dir(config: &shield_config::Config) -> Option<std::path::PathBuf> {
    crate::state::sqlite_dir(&config.history.url)
}

/// The base key of the state files when `history.raw_encryption_key_file`
/// is not set, in [`state_dir`] (created by the first write that needs
/// it). The halt record is sealed with a key derived from it.
pub const STATE_KEY_FILE: &str = crate::responses_store::KEY_FILE;

/// Why a request in flight must stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stop {
    Halted(HaltHit),
    /// Its principal was blocked after it started.
    Blocked,
    /// Its tool calls do not fit the autonomy budget (`crate::autonomy`).
    Budget {
        retry_after_s: u64,
    },
    /// Its answer has more tool calls than a cap of the autonomy budget
    /// allows at once: it never fits.
    TooManyCalls,
}

impl Stop {
    /// The refusal of a request that has not answered yet.
    pub(crate) fn error(&self, messages: &MessagesConfig) -> ApiError {
        match self {
            Self::Halted(hit) => refusal(hit, messages),
            Self::Blocked => ApiError::blocked(messages),
            Self::Budget { retry_after_s } => crate::autonomy::exceeded(*retry_after_s),
            Self::TooManyCalls => crate::autonomy::too_many_calls(),
        }
    }

    /// The error event that ends a streamed answer.
    pub(crate) fn event(&self, messages: &MessagesConfig) -> Value {
        let e = self.error(messages);
        crate::response::error_event(&e.message, e.kind, e.code)
    }
}

/// The 403 of a request refused by `hit`.
pub(crate) fn refusal(hit: &HaltHit, messages: &MessagesConfig) -> ApiError {
    let (code, message) = match hit.scope {
        HaltScope::All => (SERVICE_HALTED, messages.halted()),
        HaltScope::Agents => (AGENTS_HALTED, messages.agents_halted()),
    };
    ApiError::new(
        StatusCode::FORBIDDEN,
        "invalid_request_error",
        code,
        message,
    )
}

/// The refusal of a new request of `source` (`agentic`: it is agent
/// traffic), counted for the metrics; `None` when nothing halts it.
pub(crate) fn check(
    halts: &dyn HaltSwitch,
    source: &Source,
    agentic: bool,
    messages: &MessagesConfig,
) -> Option<ApiError> {
    let hit = halts.check(&HaltSubject::of(source), agentic)?;
    halts.refused(&hit);
    Some(refusal(&hit, messages))
}

/// Whether a parsed request is agent traffic: it declares tools (function
/// tools, or built-in tool types, which `tool_names` lists for the
/// Responses API), or its conversation carries tool calls or tool
/// results, or it continues a stored Responses conversation that did, or
/// its text uses a known text tool-call format
/// ([`shield_core::halt::text_tool_protocol`]: in any message, or the
/// prompt of `/v1/completions`). Stops at the first sign, without
/// allocating.
pub(crate) fn agentic(
    body: &Map<String, Value>,
    tool_names: &[String],
    prior_tool_use: bool,
) -> bool {
    if prior_tool_use || !tool_names.is_empty() {
        return true;
    }
    let non_empty = |v: Option<&Value>| match v {
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Null) | None => false,
        Some(_) => true,
    };
    if non_empty(body.get("tools")) || non_empty(body.get("functions")) {
        return true;
    }
    let messages = match body.get("messages") {
        Some(Value::Array(m)) => m.as_slice(),
        _ => &[],
    };
    let structured = messages.iter().any(|m| {
        let Some(m) = m.as_object() else {
            return false;
        };
        matches!(
            m.get("role").and_then(Value::as_str),
            Some("tool" | "function")
        ) || non_empty(m.get("tool_calls"))
            || non_empty(m.get("function_call"))
    });
    structured
        || messages
            .iter()
            .any(|m| m.get("content").is_some_and(text_protocol))
        || body.get("prompt").is_some_and(text_protocol)
}

/// Whether a message content or a prompt (a string, text parts, or a list
/// of strings) uses a text tool-call format.
fn text_protocol(v: &Value) -> bool {
    match v {
        Value::String(s) => shield_core::halt::text_tool_protocol(s),
        Value::Array(parts) => parts.iter().any(|p| match p {
            Value::String(s) => shield_core::halt::text_tool_protocol(s),
            Value::Object(o) => o
                .get("text")
                .and_then(Value::as_str)
                .is_some_and(shield_core::halt::text_tool_protocol),
            _ => false,
        }),
        _ => false,
    }
}

/// Whether a stored Responses conversation that a request continues
/// already used tools.
pub(crate) fn prior_tool_use(p: &crate::responses_store::ToolContext) -> bool {
    !p.called.is_empty() || !p.calls.is_empty() || !p.results.is_empty()
}

/// Drops the upstream of a streamed answer ([`Stopper::on_cut`]).
type Cut = Box<dyn FnOnce() + Send>;

/// One request in flight (see the module docs). Shared by its handler and
/// its streamed answer; the entry leaves the table with the last of them.
pub(crate) struct Inflight {
    id: Uuid,
    table: Weak<HaltTable>,
    /// The TCP peer: before the request is authenticated only a global
    /// halt or one of this address applies.
    peer: IpAddr,
    source: OnceLock<Source>,
    agentic: AtomicBool,
    stop: OnceLock<Stop>,
    waiters: Mutex<Vec<oneshot::Sender<()>>>,
    /// What drops the upstream of its streamed answer; `None` once run.
    cuts: Mutex<Option<Vec<Cut>>>,
}

impl Inflight {
    fn stop(&self, why: Stop) {
        if self.stop.set(why).is_err() {
            return;
        }
        let waiters = std::mem::take(&mut *self.waiters.lock().unwrap_or_else(|e| e.into_inner()));
        for w in waiters {
            let _ = w.send(());
        }
    }

    /// Drops the upstream of the request's streamed answer at once,
    /// whatever its stream task is doing; the stream itself ends with the
    /// stop's error event as before. Run by the sweep only, which never
    /// holds the stream's lock; a stop asked for from inside the stream
    /// (the autonomy budget of a Responses stream) is seen by the stream
    /// itself at its next poll.
    fn cut(&self) {
        let cuts = self.cuts.lock().unwrap_or_else(|e| e.into_inner()).take();
        for c in cuts.into_iter().flatten() {
            c();
        }
    }

    /// A receiver that completes once the request must stop (at once when
    /// it already must).
    fn subscribe(&self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        if self.stop.get().is_some() {
            let _ = tx.send(());
        } else {
            waiters.push(tx);
        }
        rx
    }

    /// Whether `halts` or `blocklist` now stop this request.
    async fn judge(&self, halts: &dyn HaltSwitch, blocklist: &dyn BlockList) -> Option<Stop> {
        let agentic = self.agentic.load(Ordering::SeqCst);
        let Some(source) = self.source.get() else {
            let who = HaltSubject {
                ip: Some(self.peer),
                key_id: None,
                user_id: None,
            };
            return halts.check(&who, agentic).map(Stop::Halted);
        };
        if let Some(hit) = halts.check(&HaltSubject::of(source), agentic) {
            return Some(Stop::Halted(hit));
        }
        // Like the block checks of a new request: a request with an
        // identity by that identity (step 6), an anonymous one by its
        // address (as before authentication).
        if blocklist.is_blocked(source).await.is_some() {
            return Some(Stop::Blocked);
        }
        None
    }
}

impl Drop for Inflight {
    fn drop(&mut self) {
        if let Some(t) = self.table.upgrade() {
            t.map.remove(&self.id);
        }
    }
}

/// The requests in flight (see the module docs).
#[derive(Default)]
pub(crate) struct HaltTable {
    map: DashMap<Uuid, Weak<Inflight>>,
    /// A sweep task runs; `again`: a change came in while it ran.
    sweeping: AtomicBool,
    again: AtomicBool,
}

impl std::fmt::Debug for HaltTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaltTable")
            .field("inflight", &self.map.len())
            .finish_non_exhaustive()
    }
}

impl HaltTable {
    /// A table swept on every change of `halts` (and every block applied,
    /// see [`HaltSwitch::generation`]).
    pub(crate) fn watching(
        halts: &Arc<dyn HaltSwitch>,
        blocklist: &Arc<dyn BlockList>,
    ) -> Arc<Self> {
        let table = Arc::new(Self::default());
        let (t, h, b) = (
            Arc::downgrade(&table),
            Arc::downgrade(halts),
            Arc::downgrade(blocklist),
        );
        // Weak references only: the switch holds this observer, and the
        // block list holds the switch (apply hook).
        halts.observe(Arc::new(move || {
            let (Some(t), Some(h), Some(b)) = (t.upgrade(), h.upgrade(), b.upgrade()) else {
                return false;
            };
            t.wake(h, b);
            true
        }));
        table
    }

    /// Requests in flight.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    /// Starts a sweep, or asks the running one for another pass.
    fn wake(self: Arc<Self>, halts: Arc<dyn HaltSwitch>, blocklist: Arc<dyn BlockList>) {
        self.again.store(true, Ordering::SeqCst);
        if self.sweeping.swap(true, Ordering::SeqCst) {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            // No runtime, so no request in flight either.
            self.sweeping.store(false, Ordering::SeqCst);
            return;
        };
        rt.spawn(async move {
            loop {
                self.again.store(false, Ordering::SeqCst);
                self.sweep(&*halts, &*blocklist).await;
                if !self.again.load(Ordering::SeqCst) {
                    self.sweeping.store(false, Ordering::SeqCst);
                    // A change between the check and the store: go on
                    // unless another task took over.
                    if !self.again.load(Ordering::SeqCst)
                        || self.sweeping.swap(true, Ordering::SeqCst)
                    {
                        return;
                    }
                }
            }
        });
    }

    /// One pass over the requests in flight.
    async fn sweep(&self, halts: &dyn HaltSwitch, blocklist: &dyn BlockList) {
        // Pairs with the fence after a request's identity or kind is set:
        // either the sweep sees it, or that request's own check sees the
        // new state.
        std::sync::atomic::fence(Ordering::SeqCst);
        let live: Vec<Arc<Inflight>> = self
            .map
            .iter()
            .filter_map(|e| e.value().upgrade())
            .collect();
        for r in live {
            if r.stop.get().is_some() {
                continue;
            }
            if let Some(why) = r.judge(halts, blocklist).await {
                if let Stop::Halted(hit) = &why {
                    halts.refused(hit);
                }
                tracing::info!(target: "shield::halt", request_id = %r.id, reason = ?why, "request in flight stopped");
                r.stop(why);
                r.cut();
            }
        }
    }

    fn register(self: &Arc<Self>, id: Uuid, peer: IpAddr) -> Arc<Inflight> {
        let r = Arc::new(Inflight {
            id,
            table: Arc::downgrade(self),
            peer,
            source: OnceLock::new(),
            agentic: AtomicBool::new(false),
            stop: OnceLock::new(),
            waiters: Mutex::new(Vec::new()),
            cuts: Mutex::new(Some(Vec::new())),
        });
        self.map.insert(id, Arc::downgrade(&r));
        r
    }

    /// Stops request `id` for `why` (the autonomy budget ending a
    /// Responses stream from where it is translated). False when the
    /// request is not in flight.
    pub(crate) fn stop(&self, id: &Uuid, why: Stop) -> bool {
        // The map's guard is released before the entry can be dropped
        // (its drop removes it from the map).
        let r = self.map.get(id).and_then(|e| e.value().upgrade());
        match r {
            Some(r) => {
                r.stop(why);
                true
            }
            None => false,
        }
    }

    /// The stopper of the streamed answer of request `id`, when it is in
    /// flight.
    pub(crate) fn stopper(&self, id: &Uuid) -> Option<Stopper> {
        let r = self.map.get(id)?.value().upgrade()?;
        let rx = r.subscribe();
        Some(Stopper { request: r, rx })
    }
}

/// A request's handle on the table, held by its handler.
pub(crate) struct RequestScope {
    request: Arc<Inflight>,
    rx: Mutex<Option<oneshot::Receiver<()>>>,
}

impl RequestScope {
    pub(crate) fn new(table: &Arc<HaltTable>, id: Uuid, peer: IpAddr) -> Self {
        let request = table.register(id, peer);
        let rx = request.subscribe();
        Self {
            request,
            rx: Mutex::new(Some(rx)),
        }
    }

    /// The request's identity is known (call before checking it).
    pub(crate) fn identify(&self, source: &Source) {
        let _ = self.request.source.set(source.clone());
        std::sync::atomic::fence(Ordering::SeqCst);
    }

    /// The request is agent traffic (call before checking it).
    pub(crate) fn set_agentic(&self, agentic: bool) {
        self.request.agentic.store(agentic, Ordering::SeqCst);
        std::sync::atomic::fence(Ordering::SeqCst);
    }

    /// Runs the handler until it answers or the request must stop; then
    /// the handler is dropped where it waits (see the module docs).
    pub(crate) async fn race<F>(
        &self,
        handler: F,
        messages: &MessagesConfig,
    ) -> Result<axum::response::Response, ApiError>
    where
        F: std::future::Future<Output = Result<axum::response::Response, ApiError>>,
    {
        let rx = self.rx.lock().unwrap_or_else(|e| e.into_inner()).take();
        let Some(mut rx) = rx else {
            return handler.await;
        };
        tokio::select! {
            biased;
            r = handler => r,
            Ok(()) = &mut rx => {
                let why = self.request.stop.get().cloned().unwrap_or(Stop::Blocked);
                Err(why.error(messages))
            }
        }
    }
}

/// Ends a streamed answer when its request must stop (held by the stream
/// inspector, see [`HaltTable::stopper`]).
pub(crate) struct Stopper {
    request: Arc<Inflight>,
    rx: oneshot::Receiver<()>,
}

impl Stopper {
    /// Registers what drops the stream's upstream when the sweep stops the
    /// request (see `Inflight::cut`); run at once when it already did.
    /// Must not block, and must not be called with the lock `cut` takes
    /// held.
    pub(crate) fn on_cut(&self, cut: impl FnOnce() + Send + 'static) {
        let mut cuts = self.request.cuts.lock().unwrap_or_else(|e| e.into_inner());
        match cuts.as_mut() {
            Some(list) => list.push(Box::new(cut)),
            None => {
                drop(cuts);
                cut();
            }
        }
    }

    /// Completes once the request must stop, with the reason. Cancel safe.
    pub(crate) async fn stopped(&mut self) -> Stop {
        if (&mut self.rx).await.is_err() {
            // The sender was dropped without a stop: cannot happen while
            // the request is held; never resolve.
            std::future::pending::<()>().await;
        }
        self.request.stop.get().cloned().unwrap_or(Stop::Blocked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn body(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn agent_traffic_is_recognised() {
        let plain = body(json!({"messages": [{"role": "user", "content": "hi"}]}));
        assert!(!agentic(&plain, &[], false));
        assert!(agentic(&plain, &["web_search".into()], false));
        assert!(
            agentic(&plain, &[], true),
            "stored conversation with tool use"
        );
        assert!(agentic(
            &body(json!({"tools": [{"type": "function"}], "messages": []})),
            &[],
            false
        ));
        assert!(!agentic(
            &body(json!({"tools": [], "messages": []})),
            &[],
            false
        ));
        assert!(agentic(
            &body(json!({"messages": [{"role": "tool", "content": "42", "tool_call_id": "c"}]})),
            &[],
            false
        ));
        assert!(agentic(
            &body(json!({"messages": [{"role": "assistant", "tool_calls": [{"id": "c"}]}]})),
            &[],
            false
        ));
        assert!(agentic(
            &body(json!({"messages": [{"role": "assistant", "function_call": {"name": "f"}}]})),
            &[],
            false
        ));
        assert!(!agentic(
            &body(json!({"messages": [{"role": "assistant", "content": "x", "tool_calls": []}]})),
            &[],
            false
        ));
    }

    #[test]
    fn text_tool_formats_are_agent_traffic() {
        let cline = "You are Cline.\n\nTOOL USE\n<execute_command>\n<command>ls</command>\n\
                     </execute_command>";
        assert!(agentic(
            &body(json!({"messages": [{"role": "system", "content": cline},
                {"role": "user", "content": "fix the build"}]})),
            &[],
            false
        ));
        // Text parts, any role.
        assert!(agentic(
            &body(json!({"messages": [{"role": "user", "content": [
                {"type": "text", "text": "hi"},
                {"type": "text", "text": "<tool_response>\n42\n</tool_response>"}]}]})),
            &[],
            false
        ));
        assert!(agentic(
            &body(json!({"messages": [{"role": "assistant",
                "content": "<tool_call>\n{\"name\": \"f\"}\n</tool_call>"}]})),
            &[],
            false
        ));
        // The prompt of /v1/completions, a string or a list of strings.
        let react = "Answer the question.\nThought: look it up\nAction: search\nAction Input: x";
        assert!(agentic(&body(json!({"prompt": react})), &[], false));
        assert!(agentic(&body(json!({"prompt": ["a", react]})), &[], false));
        assert!(!agentic(&body(json!({"prompt": [1, 2, 3]})), &[], false));
        assert!(!agentic(
            &body(json!({"prompt": "Once upon a time"})),
            &[],
            false
        ));
        // A question about a format is plain chat.
        assert!(!agentic(
            &body(json!({"messages": [{"role": "user",
                "content": "How do I parse the `<tool_call>` tag in Qwen output?"}]})),
            &[],
            false
        ));
    }

    #[test]
    fn refusal_codes_and_texts() {
        let m = MessagesConfig::default();
        let all = refusal(
            &HaltHit {
                target: shield_core::HaltTarget::Global,
                scope: HaltScope::All,
            },
            &m,
        );
        assert_eq!(
            (all.status, all.code),
            (StatusCode::FORBIDDEN, SERVICE_HALTED)
        );
        assert_eq!(all.message, m.halted());
        let agents = Stop::Halted(HaltHit {
            target: shield_core::HaltTarget::Global,
            scope: HaltScope::Agents,
        });
        assert_eq!(agents.error(&m).code, AGENTS_HALTED);
        assert_eq!(agents.event(&m)["error"]["code"], AGENTS_HALTED);
        assert_eq!(Stop::Blocked.error(&m).code, "request_blocked");
        let budget = Stop::Budget { retry_after_s: 7 }.error(&m);
        assert_eq!(
            (budget.status, budget.code, budget.retry_after_s),
            (
                StatusCode::TOO_MANY_REQUESTS,
                crate::autonomy::BUDGET_EXCEEDED,
                Some(7)
            )
        );
        let over = Stop::TooManyCalls.error(&m);
        assert_eq!(
            (over.status, over.code, over.retry_after_s),
            (StatusCode::FORBIDDEN, crate::autonomy::TOO_MANY_CALLS, None)
        );
    }

    #[tokio::test]
    async fn entries_leave_with_their_last_holder() {
        let halts: Arc<dyn HaltSwitch> = Arc::new(shield_core::NoHalt);
        let blocks: Arc<dyn BlockList> = Arc::new(shield_core::NoopBlockList);
        let table = HaltTable::watching(&halts, &blocks);
        let id = Uuid::now_v7();
        let scope = RequestScope::new(&table, id, "192.0.2.1".parse().unwrap());
        assert_eq!(table.len(), 1);
        let stopper = table.stopper(&id).unwrap();
        drop(scope);
        assert_eq!(table.len(), 1, "the stream still holds it");
        drop(stopper);
        assert_eq!(table.len(), 0);
        assert!(table.stopper(&id).is_none());
    }

    /// Cost the table adds to every request: registering it, setting its
    /// identity and kind, and removing it, with 1000 others in flight.
    #[tokio::test]
    #[ignore = "timing; run in release with --ignored --nocapture"]
    async fn request_scope_timing() {
        use std::hint::black_box;
        let halts: Arc<dyn HaltSwitch> = Arc::new(shield_core::NoHalt);
        let blocks: Arc<dyn BlockList> = Arc::new(shield_core::NoopBlockList);
        let table = HaltTable::watching(&halts, &blocks);
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let others: Vec<RequestScope> = (0..1000)
            .map(|_| RequestScope::new(&table, Uuid::now_v7(), peer))
            .collect();
        let mut source = Source::from_peer(peer);
        source.key_id = Some("team-a".into());
        const N: u32 = 1_000_000;
        let ids: Vec<Uuid> = (0..N).map(|_| Uuid::now_v7()).collect();
        let start = std::time::Instant::now();
        for id in &ids {
            let scope = RequestScope::new(&table, *id, peer);
            scope.identify(black_box(&source));
            scope.set_agentic(black_box(false));
            black_box(&scope);
        }
        let ns = start.elapsed().as_secs_f64() * 1e9 / f64::from(N);
        println!("request scope (register, identify, set kind, remove): {ns:.0} ns per request");
        assert_eq!(table.len(), others.len());
    }

    #[tokio::test]
    async fn a_stop_reaches_every_holder_even_late_ones() {
        let halts: Arc<dyn HaltSwitch> = Arc::new(shield_core::NoHalt);
        let blocks: Arc<dyn BlockList> = Arc::new(shield_core::NoopBlockList);
        let table = HaltTable::watching(&halts, &blocks);
        let id = Uuid::now_v7();
        let scope = RequestScope::new(&table, id, "192.0.2.1".parse().unwrap());
        let mut early = table.stopper(&id).unwrap();
        scope.request.stop(Stop::Blocked);
        let mut late = table.stopper(&id).unwrap();
        assert_eq!(early.stopped().await, Stop::Blocked);
        assert_eq!(late.stopped().await, Stop::Blocked);
        let r = scope
            .race(std::future::pending(), &MessagesConfig::default())
            .await
            .unwrap_err();
        assert_eq!(r.code, "request_blocked");
    }
}
