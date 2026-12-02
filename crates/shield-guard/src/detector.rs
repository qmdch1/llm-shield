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
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }
        let id = self.id();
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
