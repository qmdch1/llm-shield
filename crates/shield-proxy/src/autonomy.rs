//! Autonomy budget (`halt.budget`, see `shield_config::ToolBudgetConfig`):
//! a cap on the tool calls the model's responses to one client carry per
//! minute and per day.
//!
//! # Counting
//!
//! Calls are counted from the model's responses as they arrive: a streamed
//! call when it starts (chat tool calls and legacy function calls, which
//! the chat stream inspector sees for the Responses API too, and the
//! built-in tool items of a Responses stream, where it is translated), the
//! calls of a buffered response once it is complete. The client is named
//! like an automatic block (`auto_block.identity_priority`: the verified
//! user, the API key, or the client address with IPv6 aggregated like
//! blocks and halts, `shield_core::halt::IPV6_PREFIX`, so a halt covers
//! every address counted under its name); a request without such an
//! identity is not counted. The
//! budget is a volume limit like the rate limits: the exemptions of
//! automatic blocks (`never_block_*`) do not apply.
//!
//! Each cap is a token bucket (GCRA, the rate limiter's buckets, one cell
//! per call): up to the cap at once, refilling at the cap per minute or per
//! day. With `cluster.share.rate_limits` the counts go to the cluster's
//! peers like rate-limit usage (limiters `tool_calls_minute` and
//! `tool_calls_day`), and theirs are added here; an instance that does not
//! know these limiters drops them.
//!
//! # Actions
//!
//! * `alert`: every call is counted; a count over a cap publishes a
//!   `response.alert` event.
//! * `block`: calls that do not fit are refused and not counted. A
//!   buffered response is replaced by 429 `tool_call_budget_exceeded`
//!   with `Retry-After`; a stream ends with that error event before the
//!   call that does not fit is passed on (the agent never receives it
//!   whole, so it does not run it); the client's agent requests are
//!   refused with the same 429 until one call fits again. Plain chat goes
//!   on. 429 because the budget refills: agent frameworks wait for
//!   `Retry-After` and go on by themselves. An answer whose calls alone
//!   are more than a cap would never fit, however long the client waits:
//!   it is refused with 403 `too_many_tool_calls` and no `Retry-After`
//!   (a stream ends with that error at its first call over the cap), so
//!   that clients do not retry it.
//! * `halt`: as `block`, and the client is halted through the kill switch
//!   (`HaltSwitch::engage_auto`, scope `halt.budget.scope`: its agent
//!   traffic by default, or all its requests), until an operator releases
//!   it or for `halt.budget.duration`; the response ends with the halt's
//!   error. The halt is named like the circuit breaker's
//!   (`HaltSwitch::auto_target`), with the exemptions of automatic blocks
//!   (`never_block_*`, trusted proxies): an exempt client is refused as
//!   with `block` instead.
//!
//! Over-budget events (`response.alert` or `response.blocked`, category
//! `rate_limit`, which never counts as a strike for automatic blocks) are
//! published at most once per client and minute; each refused agent
//! request also leaves a low-severity event, as a rate-limited one does.
//!
//! # Bounds
//!
//! The buckets keep one entry per client with calls in the current window
//! (pruned with the rate limits); at most [`MAX_NOTED`] clients are
//! remembered for the event interval. The settings are per configuration
//! snapshot; a reload keeps the buckets of a cap that did not change, a
//! changed cap counts afresh.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::Value;
use shield_config::{BudgetAction, Config, Identity, ToolBudgetConfig};
use shield_core::{
    Action, AutoHalt, Category, EventKind, Finding, HaltHit, HaltTarget, InspectCtx, Principal,
    SecurityEvent, Severity, Source, Stage,
};
use uuid::Uuid;

use crate::error::ApiError;
use crate::halt::Stop;
use crate::ratelimit::{ip_key, Charged, Gcra};
use crate::share::{Limiter, Share, SharedRate};
use crate::state::AppState;

/// Error code of a response or an agent request refused by the budget.
pub const BUDGET_EXCEEDED: &str = "tool_call_budget_exceeded";
/// Error code of an answer whose tool calls alone are more than a cap.
pub const TOO_MANY_CALLS: &str = "too_many_tool_calls";
/// Rule id of the per-minute cap's events.
pub const RULE_PER_MINUTE: &str = "autonomy.tool_calls_per_minute";
/// Rule id of the per-day cap's events.
pub const RULE_PER_DAY: &str = "autonomy.tool_calls_per_day";
/// The actor of the halts the budget engages.
pub const ACTOR: &str = "autonomy_budget";
/// Detector name of the budget's findings.
const DETECTOR: &str = "autonomy";
/// At most one over-budget event per client within this time.
const EVENT_INTERVAL: Duration = Duration::from_secs(60);
/// Most clients remembered for [`EVENT_INTERVAL`].
pub const MAX_NOTED: usize = 50_000;

/// One of the two caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Period {
    Minute,
    Day,
}

impl Period {
    fn rule(self) -> &'static str {
        match self {
            Self::Minute => RULE_PER_MINUTE,
            Self::Day => RULE_PER_DAY,
        }
    }

    fn limiter(self) -> Limiter {
        match self {
            Self::Minute => Limiter::ToolCallsMinute,
            Self::Day => Limiter::ToolCallsDay,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Minute => "minute",
            Self::Day => "day",
        }
    }

    fn length(self) -> Duration {
        match self {
            Self::Minute => Duration::from_secs(60),
            Self::Day => Duration::from_secs(86_400),
        }
    }
}

/// Counters of the budget (`/admin/status`, `/admin/metrics`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ToolBudgetStats {
    pub enabled: bool,
    pub tool_calls_per_minute: u32,
    pub tool_calls_per_day: u32,
    pub action: &'static str,
    /// Clients with calls counted in a current window.
    pub clients: usize,
    /// Tool calls in the model's responses to this instance since the
    /// start, refused ones included.
    pub calls: u64,
    /// Responses and agent requests refused.
    pub refused: u64,
    /// Over-budget events published.
    pub events: u64,
    /// Halts the budget engaged (or made stricter).
    pub halts: u64,
}

/// What every configuration snapshot shares.
#[derive(Default)]
struct Shared {
    /// When an over-budget event was last published, per client.
    noted: Mutex<HashMap<String, Instant>>,
    calls: AtomicU64,
    refused: AtomicU64,
    events: AtomicU64,
    halts: AtomicU64,
}

/// Outcome of counting calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Fits,
    /// Over the cap of `period`; `by`: until one call fits again
    /// (`block`, `halt`), or how far over it the count is (`alert`).
    Over {
        period: Period,
        by: Duration,
    },
    /// The calls of one answer alone are more than the cap of `period`
    /// (`block`, `halt`): they never fit.
    OverCap {
        period: Period,
    },
}

/// The budget of one configuration snapshot (see the module docs).
pub(crate) struct ToolBudget {
    cfg: ToolBudgetConfig,
    identity: Vec<Identity>,
    minute: Option<Arc<Gcra<String>>>,
    day: Option<Arc<Gcra<String>>>,
    share: Arc<Share>,
    shared: Arc<Shared>,
}

fn bucket(period: Period, n: u32) -> Option<Arc<Gcra<String>>> {
    (n > 0).then(|| Arc::new(Gcra::per(period.length(), n)))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whole seconds until `d` has passed, at least 1.
fn seconds(d: Duration) -> u64 {
    (d.as_secs() + u64::from(d.subsec_nanos() > 0)).max(1)
}

/// The 403 of an answer whose tool calls alone are more than a cap: no
/// `Retry-After`, as waiting never makes it fit.
pub(crate) fn too_many_calls() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "invalid_request_error",
        TOO_MANY_CALLS,
        "The answer has more tool calls than the tool-call budget allows at once; retrying will \
         not help. Ask for fewer tool calls per turn (for example parallel_tool_calls: false).",
    )
}

/// The 429 of a response or request refused by the budget.
pub(crate) fn exceeded(retry_after_s: u64) -> ApiError {
    let mut e = ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limit_error",
        BUDGET_EXCEEDED,
        "Tool-call budget exceeded; retry later.",
    );
    e.retry_after_s = Some(retry_after_s.max(1));
    e
}

impl ToolBudget {
    pub(crate) fn new(config: &Config, share: Arc<Share>) -> Self {
        let b = &config.halt.budget;
        Self {
            cfg: b.clone(),
            identity: config.auto_block.identity_priority.clone(),
            minute: bucket(Period::Minute, b.tool_calls_per_minute),
            day: bucket(Period::Day, b.tool_calls_per_day),
            share,
            shared: Arc::default(),
        }
    }

    /// The budget of a reloaded configuration: the buckets of a cap that
    /// did not change are kept.
    pub(crate) fn reconfigured(&self, config: &Config) -> Self {
        let b = &config.halt.budget;
        let keep = |old: &Option<Arc<Gcra<String>>>, was: u32, now: u32, period| {
            if was == now {
                old.clone()
            } else {
                bucket(period, now)
            }
        };
        Self {
            cfg: b.clone(),
            identity: config.auto_block.identity_priority.clone(),
            minute: keep(
                &self.minute,
                self.cfg.tool_calls_per_minute,
                b.tool_calls_per_minute,
                Period::Minute,
            ),
            day: keep(
                &self.day,
                self.cfg.tool_calls_per_day,
                b.tool_calls_per_day,
                Period::Day,
            ),
            share: self.share.clone(),
            shared: self.shared.clone(),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.minute.is_some() || self.day.is_some()
    }

    fn buckets(&self) -> impl Iterator<Item = (Period, &Gcra<String>)> {
        [(Period::Minute, &self.minute), (Period::Day, &self.day)]
            .into_iter()
            .filter_map(|(p, b)| b.as_deref().map(|b| (p, b)))
    }

    fn cap(&self, period: Period) -> u32 {
        match period {
            Period::Minute => self.cfg.tool_calls_per_minute,
            Period::Day => self.cfg.tool_calls_per_day,
        }
    }

    /// The client whose calls are counted (see the module docs).
    pub(crate) fn principal(&self, source: &Source) -> Option<Principal> {
        for id in &self.identity {
            match id {
                Identity::SignedUser => {
                    if let Some(u) = source.user_id.as_ref().filter(|u| !u.is_empty()) {
                        return Some(Principal::User(u.clone()));
                    }
                }
                Identity::ApiKey => {
                    if let Some(k) = source.key_id.as_ref().filter(|k| !k.is_empty()) {
                        return Some(Principal::Key(k.clone()));
                    }
                }
                Identity::Ip => {
                    return Some(Principal::Ip(ip_key(
                        &source.client_ip,
                        shield_core::halt::IPV6_PREFIX,
                    )));
                }
            }
        }
        None
    }

    /// The refusal of a new agent request of `source` while its budget has
    /// no room for one call (`block`, `halt`), with the rule id for its
    /// event. Nothing is counted.
    pub(crate) fn refusal(&self, source: &Source) -> Option<(&'static str, ApiError)> {
        if !self.enabled() || self.cfg.action == BudgetAction::Alert {
            return None;
        }
        let key = self.principal(source)?.to_string();
        let (period, wait) = self.worst(&key, 1, Instant::now())?;
        self.shared.refused.fetch_add(1, Ordering::Relaxed);
        Some((period.rule(), exceeded(seconds(wait))))
    }

    /// A cap that `total` calls of one answer are more than, if any.
    fn over_cap(&self, total: u32) -> Option<Period> {
        self.buckets()
            .map(|(p, _)| p)
            .find(|p| total > self.cap(*p))
    }

    /// The cap with the longest wait for `n` more calls, if any has no
    /// room.
    fn worst(&self, key: &String, n: u32, now: Instant) -> Option<(Period, Duration)> {
        let mut worst: Option<(Period, Duration)> = None;
        for (period, b) in self.buckets() {
            if let Err(wait) = b.fits(key, n, now) {
                if worst.is_none_or(|(_, w)| wait > w) {
                    worst = Some((period, wait));
                }
            }
        }
        worst
    }

    /// Counts `n` calls of the client `key` (see the module docs: with
    /// `block` and `halt` the calls are counted only when every cap has
    /// room).
    fn count(&self, key: &String, n: u32, now: Instant) -> Outcome {
        if self.cfg.action == BudgetAction::Alert {
            let mut over = Outcome::Fits;
            for (period, b) in self.buckets() {
                // At most one window of calls over the cap is remembered.
                let by = b.add(key, n, now, b.tau.saturating_mul(2));
                self.report(period, b, key, n, now);
                if over == Outcome::Fits && !by.is_zero() {
                    over = Outcome::Over { period, by };
                }
            }
            return over;
        }
        if let Some((period, by)) = self.worst(key, n, now) {
            return Outcome::Over { period, by };
        }
        // Two counts of one client at the same moment may both pass the
        // check above: the cap can be passed by the calls of responses
        // that arrive together.
        for (period, b) in self.buckets() {
            b.add(key, n, now, b.tau);
            self.report(period, b, key, n, now);
        }
        Outcome::Fits
    }

    /// Hands counted calls to the cluster's peers (`cluster.share`).
    fn report(&self, period: Period, b: &Gcra<String>, key: &str, n: u32, now: Instant) {
        if self.share.rates_on() {
            self.share
                .record_rates(period.limiter(), || vec![key.to_string()], n, b.cell, now);
        }
    }

    /// Adds calls a cluster peer counted (`None`: not a cap of this
    /// budget, or a key that cannot be one).
    pub(crate) fn charge_shared(
        &self,
        r: &SharedRate,
        now: Instant,
        instances: usize,
        max_keys: usize,
    ) -> Option<Charged> {
        let b = match r.limiter {
            Limiter::ToolCallsMinute => self.minute.as_ref()?,
            Limiter::ToolCallsDay => self.day.as_ref()?,
            _ => return None,
        };
        let [key] = r.key.as_slice() else {
            return None;
        };
        let n = u32::try_from(instances.max(1)).unwrap_or(u32::MAX);
        Some(b.charge(
            key.clone(),
            r.n,
            r.v,
            now,
            b.tau.saturating_mul(n),
            max_keys,
        ))
    }

    /// Whether an over-budget event of `key` may be published now (at
    /// most one per client and [`EVENT_INTERVAL`]).
    fn note(&self, key: &str, now: Instant) -> bool {
        let mut m = lock(&self.shared.noted);
        if m.get(key)
            .is_some_and(|t| now.saturating_duration_since(*t) < EVENT_INTERVAL)
        {
            return false;
        }
        if m.len() >= MAX_NOTED && !m.contains_key(key) {
            m.retain(|_, t| now.saturating_duration_since(*t) < EVENT_INTERVAL);
            if m.len() >= MAX_NOTED {
                return false;
            }
        }
        m.insert(key.to_string(), now);
        true
    }

    /// Drops buckets that are full again and old event times.
    pub(crate) fn housekeeping(&self) {
        let now = Instant::now();
        for (_, b) in self.buckets() {
            b.retain_recent(now);
        }
        lock(&self.shared.noted).retain(|_, t| now.saturating_duration_since(*t) < EVENT_INTERVAL);
    }

    pub(crate) fn stats(&self) -> ToolBudgetStats {
        ToolBudgetStats {
            enabled: self.enabled(),
            tool_calls_per_minute: self.cfg.tool_calls_per_minute,
            tool_calls_per_day: self.cfg.tool_calls_per_day,
            action: self.cfg.action.as_str(),
            clients: self.buckets().map(|(_, b)| b.len()).max().unwrap_or(0),
            calls: self.shared.calls.load(Ordering::Relaxed),
            refused: self.shared.refused.load(Ordering::Relaxed),
            events: self.shared.events.load(Ordering::Relaxed),
            halts: self.shared.halts.load(Ordering::Relaxed),
        }
    }
}

/// The tool calls of one response counted so far, shared by its meters
/// ([`CallMeter::count_with`]).
#[derive(Clone, Default)]
pub(crate) struct CallTotal(Arc<AtomicU32>);

/// Counts the tool calls of one response (see the module docs).
pub(crate) struct CallMeter {
    seen: CallTotal,
    state: AppState,
    principal: Principal,
    key: String,
    source: Source,
    request_id: Uuid,
    path: String,
    model: Option<String>,
    stage: Stage,
}

impl CallMeter {
    /// The meter of a response to the request of `ctx`; `None` when the
    /// budget is off or the client has no name.
    pub(crate) fn new(state: &AppState, ctx: &InspectCtx, stage: Stage) -> Option<Self> {
        let b = &state.inner.budget;
        if !b.enabled() {
            return None;
        }
        let principal = b.principal(&ctx.source)?;
        Some(Self {
            seen: CallTotal::default(),
            state: state.clone(),
            key: principal.to_string(),
            principal,
            source: ctx.source.clone(),
            request_id: ctx.request_id,
            path: ctx.path.clone(),
            model: ctx.model.clone(),
            stage,
        })
    }

    /// The calls of the response this meter counted so far.
    pub(crate) fn total(&self) -> CallTotal {
        self.seen.clone()
    }

    /// Adds up the calls of its response with another meter's `total` (a
    /// translated Responses stream counts its function calls and its
    /// built-in calls in two places).
    pub(crate) fn count_with(&mut self, total: CallTotal) {
        self.seen = total;
    }

    /// Counts `n` more calls; the reason to end the response when they do
    /// not fit (`block`, `halt`).
    pub(crate) fn count(&self, n: usize) -> Result<(), Stop> {
        if n == 0 {
            return Ok(());
        }
        let b = &self.state.inner.budget;
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        b.shared.calls.fetch_add(u64::from(n), Ordering::Relaxed);
        let now = Instant::now();
        let total = self
            .seen
            .0
            .fetch_add(n, Ordering::Relaxed)
            .saturating_add(n);
        let outcome = match b.over_cap(total) {
            Some(period) if b.cfg.action != BudgetAction::Alert => Outcome::OverCap { period },
            _ => b.count(&self.key, n, now),
        };
        let (period, wait) = match outcome {
            Outcome::Fits => return Ok(()),
            Outcome::Over { period, by } => (period, Some(by)),
            Outcome::OverCap { period } => (period, None),
        };
        // A client exempt from automatic action is refused, not halted.
        let target = match b.cfg.action {
            BudgetAction::Halt => self.state.registry().halts.auto_target(&self.source),
            _ => None,
        };
        let action = match (b.cfg.action, &target) {
            (BudgetAction::Halt, None) => BudgetAction::Block,
            (a, _) => a,
        };
        if b.note(&self.key, now) {
            self.publish(b, period, action, wait.is_none().then_some(total));
        }
        match (action, target) {
            (BudgetAction::Alert, _) => Ok(()),
            (BudgetAction::Halt, Some(target)) => {
                b.shared.refused.fetch_add(1, Ordering::Relaxed);
                self.halt(b, period, target.clone());
                Err(Stop::Halted(HaltHit {
                    target: HaltTarget::Principal(target),
                    scope: b.cfg.scope,
                }))
            }
            _ => {
                b.shared.refused.fetch_add(1, Ordering::Relaxed);
                Err(match wait {
                    Some(by) => Stop::Budget {
                        retry_after_s: seconds(by),
                    },
                    None => Stop::TooManyCalls,
                })
            }
        }
    }

    /// Ends the request in flight for `why` (a stream the meter's owner
    /// does not drive itself, see `crate::halt::HaltTable::stop`). False
    /// when the request is not in flight.
    pub(crate) fn stop_request(&self, why: Stop) -> bool {
        self.state.inner.halt.stop(&self.request_id, why)
    }

    /// `whole`: the calls of an answer that alone are more than the cap.
    fn publish(&self, b: &ToolBudget, period: Period, action: BudgetAction, whole: Option<u32>) {
        let (kind, act, severity) = match action {
            BudgetAction::Alert => (
                EventKind::ResponseAlert,
                Action::AllowWithAlert,
                Severity::Medium,
            ),
            BudgetAction::Block => (
                EventKind::ResponseBlocked,
                Action::Block {
                    reason: "tool-call budget".into(),
                },
                Severity::Medium,
            ),
            BudgetAction::Halt => (
                EventKind::ResponseBlocked,
                Action::Block {
                    reason: "tool-call budget".into(),
                },
                Severity::High,
            ),
        };
        let cap = format!("{} per {}", b.cap(period), period.name());
        let ev = SecurityEvent::new(kind, self.source.clone(), self.stage, act)
            .with_severity(severity)
            .with_request(self.request_id, self.path.clone())
            .with_model(self.model.clone())
            .with_findings(vec![Finding::deterministic(
                DETECTOR,
                period.rule(),
                Category::RateLimit,
            )
            .with_stage(self.stage)
            .with_evidence(&cap)])
            .with_reason(match whole {
                None => format!(
                    "tool calls of {} over the budget of {cap} (action {})",
                    self.principal,
                    action.as_str()
                ),
                Some(n) => format!(
                    "an answer to {} with {n} tool calls, more than the budget of {cap} allows \
                     at once (action {})",
                    self.principal,
                    action.as_str()
                ),
            });
        b.shared.events.fetch_add(1, Ordering::Relaxed);
        let registry = self.state.registry().clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move { registry.publish(&ev).await });
        }
    }

    /// Engages the halt of `action: halt` on `target` off the async
    /// workers (the halt state is written to disk).
    fn halt(&self, b: &ToolBudget, period: Period, target: Principal) {
        let halts = self.state.registry().halts.clone();
        let duration = (!b.cfg.duration.0.is_zero()).then_some(b.cfg.duration.0);
        let req = AutoHalt {
            principal: target,
            scope: b.cfg.scope,
            duration,
            actor: ACTOR.into(),
            note: format!(
                "autonomy budget: more than {} tool calls per {}",
                b.cap(period),
                period.name()
            ),
        };
        let shared = b.shared.clone();
        let engage = move || {
            let shown = req.principal.to_string();
            if halts.engage_auto(req) {
                shared.halts.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    target: "shield::halt",
                    halted = %shown,
                    "autonomy budget used up: agent traffic halted"
                );
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn_blocking(engage);
            }
            Err(_) => engage(),
        }
    }
}

/// Counts the calls of a buffered response (`n`, see [`chat_calls`] and
/// [`responses_calls`]); the error to answer instead when they do not
/// fit.
pub(crate) fn charge_answer(state: &AppState, ctx: &InspectCtx, n: usize) -> Result<(), ApiError> {
    if n == 0 {
        return Ok(());
    }
    let Some(meter) = CallMeter::new(state, ctx, Stage::ResponseFinal) else {
        return Ok(());
    };
    meter
        .count(n)
        .map_err(|why| why.error(&state.config().messages))
}

/// Tool calls of a buffered chat completion: the `tool_calls` entries
/// and legacy `function_call`s of its choices' messages.
pub(crate) fn chat_calls(v: &Value) -> usize {
    let Some(Value::Array(choices)) = v.get("choices") else {
        return 0;
    };
    choices
        .iter()
        .filter_map(|c| c.get("message"))
        .map(|m| {
            m.get("tool_calls")
                .and_then(Value::as_array)
                .map_or(0, |a| a.iter().filter(|c| c.is_object()).count())
                + usize::from(m.get("function_call").is_some_and(Value::is_object))
        })
        .sum()
}

/// Tool calls of a buffered Responses answer: its `function_call` and
/// built-in tool call output items.
pub(crate) fn responses_calls(v: &Value) -> usize {
    let Some(Value::Array(output)) = v.get("output") else {
        return 0;
    };
    output
        .iter()
        .filter(|i| {
            i.get("type")
                .and_then(Value::as_str)
                .is_some_and(is_call_item)
        })
        .count()
}

/// Whether a Responses output item type is a tool call: `function_call`,
/// or a built-in tool's call (`web_search_call`, `mcp_call`, ...).
pub(crate) fn is_call_item(item_type: &str) -> bool {
    item_type.ends_with("_call")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(yaml: &str) -> Config {
        Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: \
                 secret }} ] }}\nhistory: {{ url: 'sqlite::memory:' }}\n{yaml}"
            ),
            |_| None,
        )
        .unwrap()
    }

    fn budget(yaml: &str) -> ToolBudget {
        ToolBudget::new(&config(yaml), Arc::new(Share::default()))
    }

    fn source(key: Option<&str>, user: Option<&str>) -> Source {
        let mut s = Source::from_peer("2001:db8:1:2::7".parse().unwrap());
        s.key_id = key.map(str::to_string);
        s.user_id = user.map(str::to_string);
        s
    }

    #[test]
    fn calls_of_buffered_answers_are_found() {
        let chat = json!({"choices": [
            {"message": {"tool_calls": [{"id": "a"}, {"id": "b"}, "junk"]}},
            {"message": {"function_call": {"name": "f"}}},
            {"message": {"content": "hi", "tool_calls": []}},
        ]});
        assert_eq!(chat_calls(&chat), 3);
        assert_eq!(chat_calls(&json!({"choices": [{"text": "x"}]})), 0);
        let responses = json!({"output": [
            {"type": "message"}, {"type": "reasoning"}, {"type": "function_call"},
            {"type": "web_search_call"}, {"type": "mcp_list_tools"}, {"type": "mcp_call"},
        ]});
        assert_eq!(responses_calls(&responses), 3);
        assert_eq!(responses_calls(&json!({"output": "x"})), 0);
    }

    #[test]
    fn clients_are_named_like_automatic_blocks() {
        let b = budget("halt: { budget: { tool_calls_per_minute: 5 } }");
        let p = |k, u| b.principal(&source(k, u)).map(|p| p.to_string());
        assert_eq!(p(Some("k"), Some("u")).as_deref(), Some("user:u"));
        assert_eq!(p(Some("k"), None).as_deref(), Some("key:k"));
        assert_eq!(p(None, None).as_deref(), Some("ip:2001:db8:1:2::"));
        let b = budget(
            "halt: { budget: { tool_calls_per_minute: 5 } }\n\
             auto_block: { identity_priority: [api_key] }",
        );
        assert_eq!(
            b.principal(&source(Some("k"), Some("u"))),
            Some(Principal::Key("k".into()))
        );
        assert_eq!(b.principal(&source(None, Some("u"))), None);
    }

    /// IPv6 clients are counted per the networks halts and blocks name,
    /// whatever prefix the rate limits use.
    #[test]
    fn ipv6_clients_are_counted_like_halts_name_them() {
        let b = budget(
            "halt: { budget: { tool_calls_per_minute: 5 } }\n\
             inbound: { rate_limit: { ipv6_prefix: 56 } }",
        );
        assert_eq!(
            b.principal(&source(None, None)).map(|p| p.to_string()),
            Some("ip:2001:db8:1:2::".into())
        );
    }

    #[test]
    fn block_counts_only_what_fits() {
        let b = budget("halt: { budget: { tool_calls_per_minute: 3, tool_calls_per_day: 100 } }");
        let k = "key:k".to_string();
        let now = Instant::now();
        assert_eq!(b.count(&k, 2, now), Outcome::Fits);
        let Outcome::Over { period, by } = b.count(&k, 2, now) else {
            panic!("over")
        };
        assert_eq!(period, Period::Minute);
        assert_eq!(by, Duration::from_secs(20), "one call refills in 20 s");
        assert_eq!(
            b.count(&k, 1, now),
            Outcome::Fits,
            "refused calls are not counted"
        );
        assert!(b.count(&k, 1, now) != Outcome::Fits);
        assert_eq!(b.count(&"key:other".to_string(), 3, now), Outcome::Fits);
        assert_eq!(b.count(&k, 1, now + Duration::from_secs(20)), Outcome::Fits);
        // A new agent request waits for room.
        let (rule, e) = b.refusal(&source(Some("k"), None)).unwrap();
        assert_eq!((rule, e.code), (RULE_PER_MINUTE, BUDGET_EXCEEDED));
        assert_eq!(e.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(e.retry_after_s.is_some_and(|s| (1..=40).contains(&s)));
        assert!(b.refusal(&source(Some("fresh"), None)).is_none());
        assert_eq!(b.stats().refused, 1);
    }

    #[test]
    fn the_day_cap_applies_on_its_own() {
        let b = budget("halt: { budget: { tool_calls_per_day: 2 } }");
        let k = "user:u".to_string();
        let now = Instant::now();
        assert_eq!(b.count(&k, 2, now), Outcome::Fits);
        let Outcome::Over { period, by } = b.count(&k, 1, now + Duration::from_secs(3600)) else {
            panic!("over")
        };
        assert_eq!(period, Period::Day);
        assert_eq!(by, Duration::from_secs(43_200 - 3600));
    }

    #[test]
    fn alert_counts_everything_and_remembers_at_most_a_window() {
        let b = budget("halt: { budget: { tool_calls_per_minute: 2, action: alert } }");
        let k = "key:k".to_string();
        let now = Instant::now();
        assert_eq!(b.count(&k, 2, now), Outcome::Fits);
        let Outcome::Over { by, .. } = b.count(&k, 100, now) else {
            panic!("over")
        };
        assert_eq!(by, Duration::from_secs(60), "capped at one window over");
        assert!(
            b.refusal(&source(Some("k"), None)).is_none(),
            "never refused"
        );
    }

    #[test]
    fn events_are_spaced_per_client() {
        let b = budget("halt: { budget: { tool_calls_per_minute: 2 } }");
        let now = Instant::now();
        assert!(b.note("key:a", now));
        assert!(!b.note("key:a", now + Duration::from_secs(59)));
        assert!(b.note("key:b", now));
        assert!(b.note("key:a", now + Duration::from_secs(60)));
    }

    #[test]
    fn a_reload_keeps_the_counts_of_an_unchanged_cap() {
        let cfg = config("halt: { budget: { tool_calls_per_minute: 2, tool_calls_per_day: 10 } }");
        let b = ToolBudget::new(&cfg, Arc::new(Share::default()));
        let k = "key:k".to_string();
        let now = Instant::now();
        assert_eq!(b.count(&k, 2, now), Outcome::Fits);
        let same = b.reconfigured(&cfg);
        assert!(same.count(&k, 1, now) != Outcome::Fits, "kept");
        let wider = b.reconfigured(&config(
            "halt: { budget: { tool_calls_per_minute: 3, tool_calls_per_day: 10 } }",
        ));
        assert_eq!(
            wider.count(&k, 3, now),
            Outcome::Fits,
            "a new cap counts afresh"
        );
        let off = b.reconfigured(&config(""));
        assert!(!off.enabled());
        assert!(off.refusal(&source(Some("k"), None)).is_none());
    }

    #[test]
    fn counts_are_shared_with_the_peers_and_back() {
        let share = Arc::new(Share::default());
        share.enable(&shield_config::ClusterShareConfig::default(), 1);
        let cfg = config("halt: { budget: { tool_calls_per_minute: 4 } }");
        let a = ToolBudget::new(&cfg, share.clone());
        let now = Instant::now();
        assert_eq!(a.count(&"key:k".to_string(), 3, now), Outcome::Fits);
        let usage = share.drain();
        assert_eq!(usage.rates.len(), 1);
        let r = &usage.rates[0];
        assert_eq!(
            (r.limiter, r.n, r.key.as_slice()),
            (Limiter::ToolCallsMinute, 3, &["key:k".to_string()][..])
        );
        // Another instance adds them to its own count.
        let b = ToolBudget::new(&cfg, Arc::new(Share::default()));
        assert_eq!(b.charge_shared(r, now, 2, 100), Some(Charged::Applied));
        assert!(b.count(&"key:k".to_string(), 2, now) != Outcome::Fits);
        // Not a cap of this budget, or a key it cannot use.
        let rate = SharedRate {
            limiter: Limiter::Key,
            ..r.clone()
        };
        assert_eq!(b.charge_shared(&rate, now, 2, 100), None);
        let parts = SharedRate {
            key: vec!["a".into(), "b".into()],
            ..r.clone()
        };
        assert_eq!(b.charge_shared(&parts, now, 2, 100), None);
        let day = SharedRate {
            limiter: Limiter::ToolCallsDay,
            ..r.clone()
        };
        assert_eq!(b.charge_shared(&day, now, 2, 100), None, "no day cap here");
    }

    /// Cost the budget adds: the check of an agent request (`refusal`)
    /// with the budget off and on (10 000 clients counted), and counting
    /// one streamed call.
    #[test]
    #[ignore = "timing; run in release with --ignored --nocapture"]
    fn check_timing() {
        use std::hint::black_box;
        const N: usize = 1_000_000;
        let time = |what: &str, f: &mut dyn FnMut(usize)| {
            let start = Instant::now();
            for i in 0..N {
                f(i);
            }
            let ns = start.elapsed().as_secs_f64() * 1e9 / N as f64;
            println!("{what}: {ns:.1} ns");
        };
        let off = budget("");
        let on = budget(
            "halt: { budget: { tool_calls_per_minute: 1000000, tool_calls_per_day: 100000000 } }",
        );
        let keys: Vec<String> = (0..10_000).map(|i| format!("key:k{i}")).collect();
        let now = Instant::now();
        for k in &keys {
            assert_eq!(on.count(k, 1, now), Outcome::Fits);
        }
        let s = source(Some("k5"), None);
        time("agent request, budget off", &mut |_| {
            assert!(black_box(&off).refusal(black_box(&s)).is_none());
        });
        time("agent request, budget on, 10000 clients", &mut |_| {
            assert!(black_box(&on).refusal(black_box(&s)).is_none());
        });
        time("one streamed call counted", &mut |i| {
            let k = &keys[i % keys.len()];
            assert_eq!(black_box(&on).count(k, 1, Instant::now()), Outcome::Fits);
        });
    }
}
