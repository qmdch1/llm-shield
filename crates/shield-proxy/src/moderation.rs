//! Driving `shield_core::ResponseModerator`s (guard models) from the
//! streaming and non-streaming response paths.
//!
//! * Non-streaming: one `final_ = true` call per choice and moderator, all
//!   concurrently, before the response is sent ([`Moderation::moderate_final`]).
//! * Streaming ([`StreamModeration`]): the text of every choice that passed
//!   the inspector chain is accumulated. Whenever a moderator's
//!   `stream_interval_chars` new characters have arrived, a check of the
//!   whole text so far is started (at most one in flight per choice and
//!   moderator; when it completes and enough new text is pending, the next
//!   one starts at once). Checks run concurrently with the stream. When the
//!   choice finishes (or the stream ends), every moderator is called once
//!   more with `final_ = true` and the terminating chunk waits for it.
//! * `hold_back`: while any applicable moderator holds back, text is queued
//!   and released only once every holding moderator has passed a check that
//!   covers it (or after the final checks).
//!
//! Findings go through the registry's policy engine (stage `ResponseChunk`
//! for interval checks, `ResponseFinal` for final ones). A blocking decision
//! ends the response with `content_filter` (stream) or the blocked message
//! (non-stream) and is recorded in the response event. Errors, timeouts and
//! panics follow `guard.failure_policy` (closed blocks, open passes; default
//! open, independent of the global `failure_policy`: response moderators are
//! guard models) and are reported once per moderator and response as
//! `system.degraded`. In
//! shadow mode nothing is blocked; findings are only recorded.
//!
//! The moderated text of a choice is the concatenation, in arrival order, of
//! its free-text fields (`content`, `reasoning_content`, `reasoning`,
//! `refusal`; `text` for completions). Tool-call arguments are covered by
//! the tool-call guard instead.

use std::collections::{BTreeMap, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures::future::{join_all, BoxFuture};
use futures::stream::{FuturesUnordered, StreamExt};
use futures::FutureExt;
use shield_core::{
    Action, Category, DetectorError, EventKind, Finding, InspectCtx, Method, ResponseModerator,
    SecurityEvent, Severity, Stage,
};

use crate::response::{FieldKey, ResponseTracker};
use crate::state::AppState;

/// The moderators that apply to one response.
#[derive(Clone)]
pub(crate) struct Moderation {
    mods: Vec<Arc<dyn ResponseModerator>>,
    timeout: Duration,
    fail_closed: bool,
    shadow: bool,
}

/// Outcome of one moderator call.
pub(crate) struct CheckResult {
    pub index: u64,
    moderator: usize,
    /// Byte length of the text that was judged.
    upto: usize,
    final_: bool,
    result: Result<Vec<Finding>, DetectorError>,
}

impl Moderation {
    /// Applicable moderators for this request, or `None`.
    pub fn for_request(state: &AppState, ctx: &InspectCtx) -> Option<Self> {
        let mods: Vec<_> = state
            .registry()
            .response_moderators
            .iter()
            .filter(|m| m.applies(ctx))
            .cloned()
            .collect();
        if mods.is_empty() {
            return None;
        }
        Some(Self {
            mods,
            timeout: Duration::from_millis(state.config().stream.moderation_timeout_ms),
            fail_closed: state.config().guard.failure_policy
                == shield_config::FailurePolicy::Closed,
            shadow: ctx.shadow,
        })
    }

    fn check(
        &self,
        base: &InspectCtx,
        index: u64,
        moderator: usize,
        text: String,
        final_: bool,
    ) -> BoxFuture<'static, CheckResult> {
        let m = self.mods[moderator].clone();
        let timeout = self.timeout;
        let mut ctx = base.with_stage(stage(final_));
        ctx.message_index = Some(index as usize);
        async move {
            let upto = text.len();
            let call = AssertUnwindSafe(m.moderate(&ctx, &text, final_)).catch_unwind();
            let result = match tokio::time::timeout(timeout, call).await {
                Ok(Ok(r)) => r,
                Ok(Err(_)) => Err(DetectorError::Failed("moderator panicked".into())),
                Err(_) => Err(DetectorError::Timeout),
            };
            CheckResult {
                index,
                moderator,
                upto,
                final_,
                result,
            }
        }
        .boxed()
    }

    /// Applies one result: records findings / failures in `tracker` and
    /// returns (enforced block?, `system.degraded` event to publish).
    fn judge(
        &self,
        state: &AppState,
        base: &InspectCtx,
        r: &CheckResult,
        tracker: &mut ResponseTracker,
        degraded: &mut Vec<&'static str>,
    ) -> (bool, Option<SecurityEvent>) {
        let stage = stage(r.final_);
        let mut ctx = base.with_stage(stage);
        ctx.message_index = Some(r.index as usize);
        let id = self.mods[r.moderator].id();
        match &r.result {
            Ok(findings) if findings.is_empty() => (false, None),
            Ok(findings) => {
                let action = state.registry().policy.decide(&ctx, findings);
                if action == Action::Allow {
                    return (false, None);
                }
                tracker
                    .findings
                    .extend(findings.iter().cloned().map(|f| f.with_stage(stage)));
                if action.is_blocking() {
                    tracker.blocked = true;
                    return (!self.shadow, None);
                }
                (false, None)
            }
            Err(e) => {
                let finding = Finding::new(
                    id,
                    "moderator_failure",
                    Category::DetectorFailure,
                    Method::Deterministic,
                    1.0,
                )
                .with_stage(stage)
                .with_evidence(e.to_string());
                let ev = (!degraded.contains(&id)).then(|| {
                    degraded.push(id);
                    degraded_event(&ctx, finding.clone(), self.fail_closed)
                });
                if self.fail_closed {
                    tracker.findings.push(finding);
                    tracker.blocked = true;
                    (!self.shadow, ev)
                } else {
                    (false, ev)
                }
            }
        }
    }

    /// Non-streaming: judges each `(index, text)` with every moderator
    /// (`final_ = true`, all concurrently). Returns the indices to block.
    pub async fn moderate_final(
        &self,
        state: &AppState,
        ctx: &InspectCtx,
        texts: Vec<(u64, String)>,
        tracker: &mut ResponseTracker,
    ) -> Vec<u64> {
        let mut checks = Vec::new();
        for (index, text) in texts {
            if text.is_empty() {
                continue;
            }
            for m in 0..self.mods.len() {
                checks.push(self.check(ctx, index, m, text.clone(), true));
            }
        }
        let results = join_all(checks).await;
        let mut degraded = Vec::new();
        let mut blocked = Vec::new();
        for r in &results {
            let (block, ev) = self.judge(state, ctx, r, tracker, &mut degraded);
            if let Some(ev) = ev {
                state.registry().publish(&ev).await;
            }
            if block && !blocked.contains(&r.index) {
                blocked.push(r.index);
            }
        }
        blocked
    }
}

fn stage(final_: bool) -> Stage {
    if final_ {
        Stage::ResponseFinal
    } else {
        Stage::ResponseChunk
    }
}

fn degraded_event(ctx: &InspectCtx, finding: Finding, fail_closed: bool) -> SecurityEvent {
    let (action, reason) = if fail_closed {
        (
            Action::Block {
                reason: "moderator_failure".into(),
            },
            "response moderator failure (fail-closed)",
        )
    } else {
        (Action::Allow, "response moderator failure (fail-open)")
    };
    SecurityEvent::new(
        EventKind::SystemDegraded,
        ctx.source.clone(),
        ctx.stage,
        action,
    )
    .with_severity(Severity::High)
    .with_request(ctx.request_id, ctx.path.clone())
    .with_model(ctx.model.clone())
    .with_findings(vec![finding])
    .with_shadow(ctx.shadow)
    .with_reason(reason)
}

// ------------------------------------------------------------- streaming

#[derive(Default)]
struct Progress {
    /// `chars` of the choice when the last interval check was started.
    sched_chars: usize,
    inflight: bool,
    /// Bytes of text covered by a passed check.
    ok_upto: usize,
}

#[derive(Default)]
struct ModChoice {
    text: String,
    chars: usize,
    progress: Vec<Progress>,
    /// Text waiting for moderation: (field, text, end offset in `text`).
    held: VecDeque<(FieldKey, String, usize)>,
    final_started: bool,
    finals_left: usize,
    /// Byte length of the text the final checks judge: text that arrives
    /// after they started (an upstream that keeps sending for a finished
    /// choice) is never covered by a check and never released.
    final_upto: usize,
}

/// What a completed check releases for one choice.
#[derive(Default)]
pub(crate) struct Release {
    pub pieces: Vec<(FieldKey, String)>,
    /// All final checks of the choice passed: its terminating chunk may go.
    pub final_done: bool,
}

/// Per-response streaming moderation state.
pub(crate) struct StreamModeration {
    m: Moderation,
    /// Indices of moderators that hold text back.
    holders: Vec<usize>,
    ctx: InspectCtx,
    choices: BTreeMap<u64, ModChoice>,
    inflight: FuturesUnordered<BoxFuture<'static, CheckResult>>,
    degraded: Vec<&'static str>,
}

impl StreamModeration {
    pub fn new(m: Moderation, ctx: &InspectCtx) -> Self {
        let holders = (0..m.mods.len())
            .filter(|i| m.mods[*i].hold_back())
            .collect();
        Self {
            m,
            holders,
            ctx: ctx.clone(),
            choices: BTreeMap::new(),
            inflight: FuturesUnordered::new(),
            degraded: Vec::new(),
        }
    }

    fn choice(&mut self, index: u64) -> &mut ModChoice {
        let n = self.m.mods.len();
        self.choices.entry(index).or_insert_with(|| ModChoice {
            progress: (0..n).map(|_| Progress::default()).collect(),
            ..Default::default()
        })
    }

    /// Adds inspected text of a choice. Returns the text to emit now, or
    /// `None` when it is held back until moderated.
    pub fn push(&mut self, index: u64, key: FieldKey, text: String) -> Option<String> {
        if text.is_empty() {
            return Some(text);
        }
        let hold = !self.holders.is_empty();
        let ch = self.choice(index);
        ch.text.push_str(&text);
        ch.chars += text.chars().count();
        let end = ch.text.len();
        self.schedule(index);
        if !hold {
            return Some(text);
        }
        self.choice(index).held.push_back((key, text, end));
        None
    }

    /// Starts interval checks that are due for `index`.
    fn schedule(&mut self, index: u64) {
        let Some(ch) = self.choices.get_mut(&index) else {
            return;
        };
        if ch.final_started {
            return;
        }
        for (i, p) in ch.progress.iter_mut().enumerate() {
            let interval = self.m.mods[i].stream_interval_chars();
            if interval == 0 || p.inflight || ch.chars - p.sched_chars < interval {
                continue;
            }
            p.sched_chars = ch.chars;
            p.inflight = true;
            self.inflight
                .push(self.m.check(&self.ctx, index, i, ch.text.clone(), false));
        }
    }

    /// Starts the final checks of a choice. Returns false when there is
    /// nothing to moderate (the choice may finish at once).
    pub fn begin_final(&mut self, index: u64) -> bool {
        let n = self.m.mods.len();
        let ch = self.choice(index);
        if ch.final_started {
            return ch.finals_left > 0;
        }
        ch.final_started = true;
        ch.final_upto = ch.text.len();
        if ch.text.is_empty() {
            return false;
        }
        ch.finals_left = n;
        let text = ch.text.clone();
        for i in 0..n {
            self.inflight
                .push(self.m.check(&self.ctx, index, i, text.clone(), true));
        }
        true
    }

    /// True while some choice waits for its final checks.
    pub fn finals_pending(&self) -> bool {
        self.choices.values().any(|c| c.finals_left > 0)
    }

    /// An interval check that completed after the choice's final checks
    /// passed: the final verdict already covers its text.
    pub fn is_stale(&self, r: &CheckResult) -> bool {
        !r.final_
            && self
                .choices
                .get(&r.index)
                .is_some_and(|c| c.final_started && c.finals_left == 0)
    }

    pub fn has_inflight(&self) -> bool {
        !self.inflight.is_empty()
    }

    /// Next completed check (pending forever when none is in flight).
    pub async fn next(&mut self) -> CheckResult {
        match self.inflight.next().await {
            Some(r) => r,
            None => std::future::pending().await,
        }
    }

    /// Judges a completed check (see [`Moderation::judge`]).
    pub fn judge(
        &mut self,
        state: &AppState,
        r: &CheckResult,
        tracker: &mut ResponseTracker,
    ) -> (bool, Option<SecurityEvent>) {
        self.m
            .judge(state, &self.ctx, r, tracker, &mut self.degraded)
    }

    /// Records a check that did not block; returns what it releases.
    pub fn complete(&mut self, r: CheckResult) -> Release {
        let holders = self.holders.clone();
        let Some(ch) = self.choices.get_mut(&r.index) else {
            return Release::default();
        };
        let p = &mut ch.progress[r.moderator];
        p.ok_upto = p.ok_upto.max(r.upto);
        let mut final_done = false;
        if r.final_ {
            ch.finals_left = ch.finals_left.saturating_sub(1);
            final_done = ch.finals_left == 0;
        } else {
            p.inflight = false;
        }
        let safe = if final_done {
            ch.final_upto
        } else {
            holders
                .iter()
                .map(|i| ch.progress[*i].ok_upto)
                .min()
                .unwrap_or(usize::MAX)
        };
        let mut pieces: Vec<(FieldKey, String)> = Vec::new();
        while ch.held.front().is_some_and(|(_, _, end)| *end <= safe) {
            let (k, t, _) = ch.held.pop_front().expect("front exists");
            match pieces.last_mut() {
                Some((lk, lt)) if *lk == k => lt.push_str(&t),
                _ => pieces.push((k, t)),
            }
        }
        if !r.final_ {
            self.schedule(r.index);
        }
        Release { pieces, final_done }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;

    struct Fixed {
        hold: bool,
        interval: usize,
    }

    #[async_trait]
    impl ResponseModerator for Fixed {
        fn id(&self) -> &'static str {
            "test.fixed"
        }
        fn stream_interval_chars(&self) -> usize {
            self.interval
        }
        fn hold_back(&self) -> bool {
            self.hold
        }
        async fn moderate(
            &self,
            _ctx: &InspectCtx,
            _response: &str,
            _final_: bool,
        ) -> Result<Vec<Finding>, DetectorError> {
            Ok(Vec::new())
        }
    }

    fn ctx() -> InspectCtx {
        InspectCtx::new(
            uuid::Uuid::now_v7(),
            shield_core::Source::from_peer("127.0.0.1".parse().unwrap()),
            Stage::ResponseChunk,
            "/v1/chat/completions",
        )
    }

    fn sm(hold: bool, interval: usize) -> StreamModeration {
        let m = Moderation {
            mods: vec![Arc::new(Fixed { hold, interval })],
            timeout: Duration::from_secs(1),
            fail_closed: true,
            shadow: false,
        };
        StreamModeration::new(m, &ctx())
    }

    #[tokio::test]
    async fn hold_back_releases_after_check() {
        let mut s = sm(true, 4);
        assert_eq!(s.push(0, FieldKey::Content, "ab".into()), None);
        assert!(!s.has_inflight());
        assert_eq!(s.push(0, FieldKey::Content, "cd".into()), None);
        assert!(s.has_inflight());
        // Arrives while the first check is in flight: stays held.
        assert_eq!(s.push(0, FieldKey::Content, "ef".into()), None);
        let r = s.next().await;
        let rel = s.complete(r);
        assert_eq!(rel.pieces, vec![(FieldKey::Content, "abcd".to_string())]);
        assert!(!rel.final_done);
        // "ef" is below the interval: released by the final check.
        assert!(s.begin_final(0));
        let r = s.next().await;
        let rel = s.complete(r);
        assert_eq!(rel.pieces, vec![(FieldKey::Content, "ef".to_string())]);
        assert!(rel.final_done);
        assert!(!s.finals_pending());
    }

    #[tokio::test]
    async fn text_after_the_final_checks_started_is_never_released() {
        let mut s = sm(true, 0);
        assert_eq!(s.push(0, FieldKey::Content, "ok".into()), None);
        assert!(s.begin_final(0));
        // More text for the finished choice while its final check runs.
        assert_eq!(s.push(0, FieldKey::Content, " late".into()), None);
        let r = s.next().await;
        let rel = s.complete(r);
        assert_eq!(rel.pieces, vec![(FieldKey::Content, "ok".to_string())]);
        assert!(rel.final_done);
        // And after it passed.
        assert_eq!(s.push(0, FieldKey::Content, " later".into()), None);
        assert!(!s.has_inflight());
    }

    #[tokio::test]
    async fn no_hold_back_emits_immediately() {
        let mut s = sm(false, 2);
        assert_eq!(
            s.push(0, FieldKey::Content, "abc".into()).as_deref(),
            Some("abc")
        );
        assert!(s.has_inflight());
        assert!(!s.begin_final(7), "empty choice has nothing to moderate");
    }
}
