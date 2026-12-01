//! Inbound detector pipeline: normalize -> cheap detectors (parallel) ->
//! expensive detectors (only if not already blocking).

use std::sync::Arc;
use std::time::Duration;

use futures::future::join_all;
use shield_core::{Cost, Detector, DetectorError, Finding, InspectCtx, Registry};

use crate::request::Segment;

#[derive(Debug, Default)]
pub struct InboundResult {
    pub findings: Vec<Finding>,
    /// (detector id, error) for detectors that failed or timed out.
    pub failures: Vec<(&'static str, DetectorError)>,
    /// Normalized user-visible prompt text (for response correlation).
    pub prompt_text: String,
    /// Raw text of `system` role segments (for response leakage checks).
    pub system_text: String,
}

struct Job {
    ctx: InspectCtx,
    texts: Vec<String>,
}

pub async fn run_inbound(
    registry: &Registry,
    base: &InspectCtx,
    segments: &[Segment],
    timeout: Duration,
) -> InboundResult {
    let mut result = InboundResult::default();
    let mut jobs = Vec::with_capacity(segments.len());

    for seg in segments {
        if seg.role.as_deref() == Some("system") {
            if !result.system_text.is_empty() {
                result.system_text.push('\n');
            }
            result.system_text.push_str(&seg.text);
        }
        let normalized = registry.normalizer.normalize(&seg.text);
        let mut ctx = base.with_stage(seg.stage);
        ctx.role = seg.role.clone();
        ctx.message_index = Some(seg.index);
        result.findings.extend(
            normalized
                .findings
                .into_iter()
                .map(|f| f.with_stage(seg.stage)),
        );
        if seg.stage == shield_core::Stage::RequestPrompt {
            if !result.prompt_text.is_empty() {
                result.prompt_text.push('\n');
            }
            result.prompt_text.push_str(&normalized.primary);
        }
        let mut texts = vec![normalized.primary];
        for v in normalized.variants {
            if !texts.contains(&v) {
                texts.push(v);
            }
        }
        jobs.push(Job { ctx, texts });
    }

    run_pass(registry, &jobs, Cost::Cheap, timeout, &mut result).await;

    let has_expensive = registry
        .detectors
        .iter()
        .any(|d| d.cost() == Cost::Expensive);
    if has_expensive {
        let decided_block = registry.policy.decide(base, &result.findings).is_blocking();
        if !decided_block {
            run_pass(registry, &jobs, Cost::Expensive, timeout, &mut result).await;
        }
    }
    result
}

async fn run_pass(
    registry: &Registry,
    jobs: &[Job],
    cost: Cost,
    timeout: Duration,
    result: &mut InboundResult,
) {
    let mut futs = Vec::new();
    for job in jobs {
        for det in registry.detectors.iter().filter(|d| d.cost() == cost) {
            if !det.stages().contains(&job.ctx.stage) {
                continue;
            }
            for text in &job.texts {
                futs.push(run_one(det.clone(), &job.ctx, text, timeout));
            }
        }
    }
    for (id, stage, outcome) in join_all(futs).await {
        match outcome {
            Ok(findings) => result
                .findings
                .extend(findings.into_iter().map(|f| f.with_stage(stage))),
            Err(e) => {
                if !result.failures.iter().any(|(d, _)| *d == id) {
                    result.failures.push((id, e));
                }
            }
        }
    }
}

async fn run_one(
    det: Arc<dyn Detector>,
    ctx: &InspectCtx,
    text: &str,
    timeout: Duration,
) -> (
    &'static str,
    shield_core::Stage,
    Result<Vec<Finding>, DetectorError>,
) {
    let id = det.id();
    let out = match tokio::time::timeout(timeout, det.inspect(ctx, text)).await {
        Ok(r) => r,
        Err(_) => Err(DetectorError::Timeout),
    };
    (id, ctx.stage, out)
}
