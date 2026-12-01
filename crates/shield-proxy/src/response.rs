//! Response inspection helpers shared by the JSON and SSE paths.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;
use shield_core::{
    severity_for, Action, EventKind, Finding, InspectCtx, InspectorChain, ResponseInspectorFactory,
    SecurityEvent, Stage,
};

use crate::error::RESPONSE_BLOCKED_MESSAGE;
use crate::request::Endpoint;
use crate::state::AppState;

/// Inspector chain for one choice index, plus bookkeeping to detect redaction.
pub(crate) struct ChoiceInspect {
    chain: InspectorChain,
    input: String,
    output: String,
    pub finished: bool,
}

impl ChoiceInspect {
    pub fn new(factories: &[Arc<dyn ResponseInspectorFactory>], ctx: &InspectCtx) -> Self {
        Self {
            chain: InspectorChain::from_factories(factories, ctx),
            input: String::new(),
            output: String::new(),
            finished: false,
        }
    }

    pub fn is_passthrough(&self) -> bool {
        self.chain.is_empty()
    }

    fn redacted(&self) -> bool {
        self.input != self.output
    }

    /// Returns (text to emit, block?). In shadow mode the original text is
    /// emitted and blocks are only recorded.
    pub fn feed(
        &mut self,
        text: &str,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> (String, bool) {
        self.input.push_str(text);
        if shadow {
            if !self.chain.is_blocked() {
                let o = self.chain.feed(text);
                tracker.findings.extend(o.findings);
                tracker.blocked |= o.block;
            }
            self.output.push_str(text);
            return (text.to_string(), false);
        }
        let o = self.chain.feed(text);
        tracker.findings.extend(o.findings);
        if o.block {
            return (String::new(), true);
        }
        self.output.push_str(&o.emit_text);
        (o.emit_text, false)
    }

    pub fn finish(&mut self, shadow: bool, tracker: &mut ResponseTracker) -> (String, bool) {
        self.finished = true;
        if shadow {
            if !self.chain.is_blocked() {
                let o = self.chain.finish();
                tracker.findings.extend(o.findings);
                tracker.blocked |= o.block;
            }
            return (String::new(), false);
        }
        let o = self.chain.finish();
        tracker.findings.extend(o.findings);
        if o.block {
            return (String::new(), true);
        }
        self.output.push_str(&o.emit_text);
        (o.emit_text, false)
    }
}

#[derive(Debug, Default)]
pub(crate) struct ResponseTracker {
    pub findings: Vec<Finding>,
    pub blocked: bool,
    published: bool,
}

impl ResponseTracker {
    /// Builds the response event once (if anything was found).
    pub fn take_event(
        &mut self,
        ctx: &InspectCtx,
        choices: &BTreeMap<u64, ChoiceInspect>,
    ) -> Option<SecurityEvent> {
        if self.published || self.findings.is_empty() {
            return None;
        }
        self.published = true;
        let redacted = !ctx.shadow && choices.values().any(ChoiceInspect::redacted);
        let (kind, action) = if self.blocked {
            (
                EventKind::ResponseBlocked,
                Action::Block {
                    reason: "response_inspector".into(),
                },
            )
        } else if redacted {
            let spans = self
                .findings
                .iter()
                .filter_map(|f| f.span.clone())
                .collect();
            (EventKind::ResponseRedacted, Action::Redact(spans))
        } else {
            (EventKind::ResponseAlert, Action::AllowWithAlert)
        };
        let findings: Vec<Finding> = std::mem::take(&mut self.findings)
            .into_iter()
            .map(|f| f.with_stage(ctx.stage))
            .collect();
        let severity = severity_for(&findings, &action);
        Some(
            SecurityEvent::new(kind, ctx.source.clone(), ctx.stage, action)
                .with_severity(severity)
                .with_request(ctx.request_id, ctx.path.clone())
                .with_model(ctx.model.clone())
                .with_findings(findings)
                .with_shadow(ctx.shadow),
        )
    }
}

/// Inspects a non-streaming completion body in place.
pub(crate) async fn inspect_json_response(
    state: &AppState,
    endpoint: Endpoint,
    ctx: &InspectCtx,
    body: &mut Value,
) {
    let strip = state.config().inbound.params.strip_response_logprobs;
    let factories = &state.registry().response_inspectors;
    let ctx = ctx.with_stage(Stage::ResponseFinal);
    let mut tracker = ResponseTracker::default();
    let mut inspected = BTreeMap::new();

    let Some(choices) = body.get_mut("choices").and_then(Value::as_array_mut) else {
        return;
    };
    for (pos, choice) in choices.iter_mut().enumerate() {
        let Some(c) = choice.as_object_mut() else {
            continue;
        };
        if strip {
            c.remove("logprobs");
        }
        if factories.is_empty() {
            continue;
        }
        let index = c.get("index").and_then(Value::as_u64).unwrap_or(pos as u64);
        let slot = match endpoint {
            Endpoint::Completions => c.get_mut("text"),
            _ => c.get_mut("message").and_then(|m| m.get_mut("content")),
        };
        let Some(Value::String(text)) = slot else {
            continue;
        };

        let mut cctx = ctx.clone();
        cctx.message_index = Some(index as usize);
        let mut ci = ChoiceInspect::new(factories, &cctx);
        if ci.is_passthrough() {
            continue;
        }
        let (mut out, mut block) = ci.feed(text, ctx.shadow, &mut tracker);
        if !block {
            let (rest, b) = ci.finish(ctx.shadow, &mut tracker);
            out.push_str(&rest);
            block = b;
        }
        if block {
            tracker.blocked = true;
            *text = RESPONSE_BLOCKED_MESSAGE.to_string();
            c.insert("finish_reason".into(), Value::from("content_filter"));
        } else if !ctx.shadow {
            *text = out;
        }
        inspected.insert(index, ci);
    }

    if let Some(ev) = tracker.take_event(&ctx, &inspected) {
        state.registry().publish(&ev).await;
    }
}
