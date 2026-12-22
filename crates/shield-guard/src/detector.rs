use std::sync::Arc;

use async_trait::async_trait;
use shield_config::GuardKind;
use shield_core::{Category, Cost, Detector, DetectorError, Finding, InspectCtx, Method, Stage};

use crate::backend::Backend;
use crate::taxonomy::describe;

/// Inbound guard-model detector (expensive; runs after the cheap pass).
pub struct GuardDetector {
    backend: Arc<Backend>,
    stages: Vec<Stage>,
}

impl GuardDetector {
    pub fn new(backend: Arc<Backend>) -> Self {
        let stages = backend.cfg.stages.clone();
        Self { backend, stages }
    }
}

#[async_trait]
impl Detector for GuardDetector {
    fn id(&self) -> &'static str {
        match self.backend.kind() {
            GuardKind::LlamaGuard => "guard.llama_guard",
            GuardKind::TeiClassifier => "guard.tei_classifier",
        }
    }

    fn stages(&self) -> &[Stage] {
        &self.stages
    }

    fn cost(&self) -> Cost {
        Cost::Expensive
    }

    async fn inspect(&self, ctx: &InspectCtx, text: &str) -> Result<Vec<Finding>, DetectorError> {
        let (kind, text) = split_variant(text);
        // Re-spaced / re-joined copies of the primary text carry nothing a
        // language model does not already read in the primary; judging them
        // would only multiply guard calls for long inputs.
        if kind.is_some_and(skipped_variant) || text.trim().is_empty() {
            return Ok(Vec::new());
        }
        let id = self.id();
        if self.backend.too_long(text) {
            // Judging a sample would let a payload hide in the unjudged
            // part: fail closed for this request instead.
            return Ok(vec![Finding::new(
                id,
                "guard_input_too_long",
                Category::DetectorFailure,
                Method::Deterministic,
                1.0,
            )
            .with_stage(ctx.stage)
            .with_evidence(format!(
                "{} chars exceed the guard input cap ({} windows of {} chars)",
                text.chars().count(),
                self.backend.window_cap(),
                self.backend.cfg.max_window_chars
            ))]);
        }
        match self.backend.kind() {
            GuardKind::LlamaGuard => {
                let v = self.backend.judge_llama("user", None, text).await?;
                if !v.unsafe_ {
                    return Ok(Vec::new());
                }
                Ok(unsafe_findings(id, "", &v.codes, ctx.stage))
            }
            GuardKind::TeiClassifier => {
                let v = self.backend.classify(text).await?;
                if !v.unsafe_ {
                    return Ok(Vec::new());
                }
                let label = v.label.unwrap_or_default();
                let category = match ctx.stage {
                    Stage::ToolResult | Stage::RagContext => Category::IndirectInjection,
                    _ if label.to_ascii_lowercase().contains("jail") => Category::Jailbreak,
                    _ => Category::PromptInjection,
                };
                Ok(vec![Finding::new(
                    id,
                    "guard.classifier",
                    category,
                    Method::Probabilistic,
                    // A positive verdict already exceeded the operator's
                    // threshold: keep it at block level for the default policy.
                    v.score.max(BLOCK_SCORE),
                )
                .with_stage(ctx.stage)
                .with_evidence(format!(
                    "classifier label {label} score {:.2}",
                    v.score
                ))])
            }
        }
    }
}

/// Variant kinds (see `shield_detect::variant`) the guard does not judge.
const SKIP_VARIANTS: &[&str] = &["nl", "words", "join", "skel", "zw", "rejoin"];

/// `kind` is a re-spaced or re-joined copy the guard does not judge: one
/// of [`SKIP_VARIANTS`], or such a copy of a decoded text (`b64>skel`).
/// The decoded text itself (`b64`) is judged.
pub(crate) fn skipped_variant(kind: &str) -> bool {
    SKIP_VARIANTS.contains(&kind)
        || kind
            .rsplit_once('>')
            .is_some_and(|(_, last)| SKIP_VARIANTS.contains(&last))
}

/// Splits a `U+FDD0 kind U+FDD1 body` tagged variant (see
/// `shield_detect::variant`); untagged text is returned as is.
pub(crate) fn split_variant(text: &str) -> (Option<&str>, &str) {
    if let Some(rest) = text.strip_prefix('\u{FDD0}') {
        if let Some(end) = rest.find('\u{FDD1}') {
            return (Some(&rest[..end]), &rest[end + '\u{FDD1}'.len_utf8()..]);
        }
    }
    (None, text)
}

/// Default policy blocks at 0.7; Llama Guard verdicts use 0.85 (block, below quarantine).
pub(crate) const BLOCK_SCORE: f32 = 0.7;
const LLAMA_SCORE: f32 = 0.85;

/// One finding per hazard code (a single `guard.unknown` one when the
/// verdict carried no codes).
pub(crate) fn unsafe_findings(
    id: &str,
    suffix: &str,
    codes: &[String],
    stage: Stage,
) -> Vec<Finding> {
    let codes: Vec<String> = if codes.is_empty() {
        vec!["unknown".to_string()]
    } else {
        codes.to_vec()
    };
    codes
        .iter()
        .map(|c| {
            Finding::new(
                id,
                format!("{id}{suffix}.{c}"),
                Category::Other(format!("guard.{c}")),
                Method::Probabilistic,
                LLAMA_SCORE,
            )
            .with_stage(stage)
            .with_evidence(format!("guard model flagged {}", describe(c)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variant_tags_are_stripped() {
        assert_eq!(
            split_variant("\u{FDD0}b64\u{FDD1}hello"),
            (Some("b64"), "hello")
        );
        assert_eq!(split_variant("plain"), (None, "plain"));
    }

    /// Re-spaced copies are not judged, also when they are copies of a
    /// decoded text; the decoded text itself is.
    #[test]
    fn respaced_copies_of_decoded_text_are_skipped() {
        for kind in ["skel", "zw", "b64>skel", "hex>b64>skel", "url>words"] {
            assert!(skipped_variant(kind), "{kind}");
        }
        for kind in ["b64", "hex>b64", "ansi", "rot13"] {
            assert!(!skipped_variant(kind), "{kind}");
        }
    }
}
