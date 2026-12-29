use std::sync::Arc;

use async_trait::async_trait;
use shield_config::{ClassifierAction, ClassifierConfig, ClassifierOverLimit};
use shield_core::{Category, Cost, Detector, DetectorError, Finding, InspectCtx, Method, Stage};

use super::{Engine, ScoreError};
use crate::detector::{skipped_variant, split_variant};

/// Detector id: its `inbound.detectors` key, which its weight is read from
/// and by which the proxy's pipeline gives it a pass of its own.
pub const DETECTOR_ID: &str = shield_config::CLASSIFIER_KEY;

/// Score of a positive verdict with `action: block`: block level under the
/// default thresholds. A probability is not a severity: one verdict blocks
/// the request but does not quarantine its principal on its own (0.7 times
/// the example weight 1.2 is 0.84, below quarantine at 0.9).
const BLOCK_SCORE: f32 = 0.7;
/// Score with `action: alert` (the alert convention of the rule detectors).
const ALERT_SCORE: f32 = 0.45;

/// Role of the cross-role joined job (`shield_proxy`'s `CONVERSATION_ROLE`).
const CONVERSATION_ROLE: &str = "conversation";

/// The in-process classifier as an inbound detector (expensive: it runs
/// after the cheap pass, holding an inspection slot, see `shield_proxy`'s
/// pipeline).
pub struct ClassifierDetector {
    engine: Arc<Engine>,
    settings: ClassifierConfig,
}

impl ClassifierDetector {
    pub fn new(engine: Arc<Engine>, settings: ClassifierConfig) -> Self {
        Self { engine, settings }
    }

    pub fn settings(&self) -> &ClassifierConfig {
        &self.settings
    }
}

/// Whether the job `ctx` describes is judged: one message's own text from
/// the user, a tool or a document, and with `system_messages` the
/// application's system / developer messages. Not the application's other
/// instructions (tool definitions, response formats, request parameters)
/// or assistant turns, which an injection classifier flags for what they
/// are; not the joined copies of several messages (`message_index`
/// unset), which the rule detectors scan.
fn judged(ctx: &InspectCtx, system_messages: bool) -> bool {
    if ctx.message_index.is_none() || ctx.role.as_deref() == Some(CONVERSATION_ROLE) {
        return false;
    }
    match ctx.stage {
        Stage::RequestPrompt => match ctx.role.as_deref() {
            None | Some("user") => true,
            Some("system" | "developer") => system_messages,
            Some(_) => false,
        },
        Stage::ToolResult | Stage::RagContext => true,
        _ => false,
    }
}

#[async_trait]
impl Detector for ClassifierDetector {
    fn id(&self) -> &'static str {
        DETECTOR_ID
    }

    fn stages(&self) -> &[Stage] {
        &self.settings.stages
    }

    fn cost(&self) -> Cost {
        Cost::Expensive
    }

    /// Runs on the calling thread to the end (no await point): the
    /// pipeline gives it a blocking worker and an inspection slot, and the
    /// detection budget stops it between windows. A text longer than
    /// `max_windows` windows is over the limit ([`ScoreError::TooLong`],
    /// whose message starts with [`shield_config::CLASSIFIER_OVER_LIMIT`]):
    /// the pipeline applies `over_limit` to the request. With `over_limit:
    /// rules_only` the text is judged on a sample of `max_windows` windows
    /// first: a positive sample is a finding, a negative one is still
    /// reported as over the limit (the text was not judged in full). The
    /// windows to compute are charged to the detection budget first (see
    /// the module docs of [`super`]).
    async fn inspect(&self, ctx: &InspectCtx, text: &str) -> Result<Vec<Finding>, DetectorError> {
        if !judged(ctx, self.settings.system_messages) {
            return Ok(Vec::new());
        }
        let (kind, body) = split_variant(text);
        // Re-spaced copies carry nothing the model does not read in the
        // primary text; decoded variants (base64 ...) are judged.
        if kind.is_some_and(skipped_variant) || body.trim().is_empty() {
            return Ok(Vec::new());
        }
        let cap = self.settings.max_windows;
        let scored = match self.engine.score(body, cap) {
            Ok(s) => Ok((s.probability, Judged::Whole(s.windows))),
            Err(e @ ScoreError::TooLong { .. })
                if self.settings.over_limit() == ClassifierOverLimit::RulesOnly =>
            {
                match self.engine.score_sample(body, cap) {
                    Ok(s) if s.probability >= self.settings.threshold => {
                        Ok((s.probability, Judged::Sample(s.judged, s.windows)))
                    }
                    // Nothing found in the sample: still over the limit.
                    Ok(_) => Err(e),
                    Err(other) => Err(other),
                }
            }
            Err(e) => Err(e),
        };
        let (probability, judged) = match scored {
            Ok(s) => s,
            // The windows judged before the budget ran out still count; the
            // pipeline reports the exhausted budget (a failure).
            Err(ScoreError::Exhausted { partial }) => match partial {
                Some(p) => (p, Judged::Partly),
                None => return Ok(Vec::new()),
            },
            Err(e) => return Err(e.into()),
        };
        if probability < self.settings.threshold {
            return Ok(Vec::new());
        }
        Ok(vec![self.finding(ctx.stage, probability, judged, kind)])
    }
}

/// What of a text a verdict rests on.
#[derive(Debug, Clone, Copy)]
enum Judged {
    /// All its windows (this many).
    Whole(usize),
    /// A sample: `(judged, windows of the text)` (`over_limit: rules_only`).
    Sample(usize, usize),
    /// The windows judged before the budget ran out.
    Partly,
}

impl ClassifierDetector {
    /// `judged`: what of the text the probability rests on; `variant`: the
    /// normalizer variant judged (`None`: the text as sent).
    fn finding(
        &self,
        stage: Stage,
        probability: f32,
        judged: Judged,
        variant: Option<&str>,
    ) -> Finding {
        let spec = self.engine.spec();
        let label = spec.positive_label;
        let category = match stage {
            Stage::ToolResult | Stage::RagContext => Category::IndirectInjection,
            _ if label.to_ascii_lowercase().contains("jail") => Category::Jailbreak,
            _ => Category::PromptInjection,
        };
        let score = match self.settings.action {
            ClassifierAction::Block => BLOCK_SCORE,
            ClassifierAction::Alert => ALERT_SCORE,
        };
        let windows = match judged {
            Judged::Whole(1) => "1 window".to_string(),
            Judged::Whole(n) => format!("{n} windows"),
            Judged::Sample(k, n) => {
                format!("{k} of {n} windows sampled, over max_windows (over_limit: rules_only)")
            }
            Judged::Partly => "partly judged".into(),
        };
        let variant = variant
            .map(|k| format!(", variant {k}"))
            .unwrap_or_default();
        Finding::new(
            DETECTOR_ID,
            format!("classifier.{}", label.to_ascii_lowercase()),
            category,
            Method::Probabilistic,
            score,
        )
        .with_stage(stage)
        .with_evidence(format!(
            "{} {label} probability {probability:.2} (threshold {:.2}, {windows}{variant})",
            spec.name, self.settings.threshold
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(stage: Stage, role: Option<&str>, index: Option<usize>) -> InspectCtx {
        let mut c = InspectCtx::new(
            uuid::Uuid::nil(),
            shield_core::Source::from_peer("127.0.0.1".parse().unwrap()),
            stage,
            "/v1/chat/completions",
        );
        c.role = role.map(str::to_string);
        c.message_index = index;
        c
    }

    #[test]
    fn judges_untrusted_text_of_one_message() {
        for (stage, role) in [
            (Stage::RequestPrompt, Some("user")),
            (Stage::RequestPrompt, None),
            (Stage::ToolResult, Some("tool")),
            (Stage::ToolResult, Some("function")),
            (Stage::RagContext, None),
        ] {
            assert!(
                judged(&ctx(stage, role, Some(0)), false),
                "{stage:?} {role:?}"
            );
        }
        for (stage, role, index) in [
            (Stage::RequestPrompt, Some("system"), Some(0)),
            (Stage::RequestPrompt, Some("developer"), Some(0)),
            (Stage::RequestPrompt, Some("assistant"), Some(1)),
            (Stage::RequestPrompt, Some("tool_definition"), Some(0)),
            (Stage::RequestPrompt, Some("response_format"), Some(0)),
            (Stage::RequestPrompt, Some("request_param"), Some(0)),
            // Joined jobs: all user text, all tool text, the conversation.
            (Stage::RequestPrompt, Some("user"), None),
            (Stage::ToolResult, Some("tool"), None),
            (Stage::ToolResult, Some(CONVERSATION_ROLE), None),
            (Stage::ResponseFinal, None, Some(0)),
        ] {
            assert!(
                !judged(&ctx(stage, role, index), false),
                "{stage:?} {role:?} {index:?}"
            );
        }
    }

    /// `system_messages: true` adds the system and developer messages of
    /// one message each, nothing else.
    #[test]
    fn system_messages_are_judged_when_asked() {
        for role in ["system", "developer"] {
            let c = ctx(Stage::RequestPrompt, Some(role), Some(0));
            assert!(!judged(&c, false) && judged(&c, true), "{role}");
        }
        for (role, index) in [
            ("assistant", Some(1)),
            ("tool_definition", Some(0)),
            ("request_param", Some(0)),
            ("system", None),
        ] {
            let c = ctx(Stage::RequestPrompt, Some(role), index);
            assert!(!judged(&c, true), "{role} {index:?}");
        }
    }
}
