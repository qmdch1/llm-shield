//! Policy engine extension point and a simple default implementation.

use serde::{Deserialize, Serialize};

use crate::types::{Action, Finding, InspectCtx, Method};

/// Maps findings to an action.
pub trait PolicyEngine: Send + Sync {
    fn decide(&self, ctx: &InspectCtx, findings: &[Finding]) -> Action;
}

/// Score thresholds (docs/02 section 1).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Thresholds {
    pub alert: f32,
    pub block: f32,
    pub quarantine: f32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            alert: 0.4,
            block: 0.7,
            quarantine: 0.9,
        }
    }
}

/// Default policy: the maximum finding score is compared against the
/// thresholds; any deterministic finding with score 1.0 blocks.
///
/// `shield-policy` replaces this with weighted aggregation and strikes.
#[derive(Debug, Clone, Default)]
pub struct ThresholdPolicy {
    pub thresholds: Thresholds,
}

impl ThresholdPolicy {
    pub fn new(thresholds: Thresholds) -> Self {
        Self { thresholds }
    }
}

impl PolicyEngine for ThresholdPolicy {
    fn decide(&self, _ctx: &InspectCtx, findings: &[Finding]) -> Action {
        let Some(top) = findings.iter().max_by(|a, b| a.score.total_cmp(&b.score)) else {
            return Action::Allow;
        };
        let t = &self.thresholds;
        if top.method == Method::Deterministic && top.score >= 1.0 {
            return Action::Block {
                reason: format!("deterministic:{}", top.rule_id),
            };
        }
        if top.score >= t.block {
            let tier = if top.score >= t.quarantine {
                "quarantine"
            } else {
                "block"
            };
            Action::Block {
                reason: format!("{tier}:{}:{:.2}", top.rule_id, top.score),
            }
        } else if top.score >= t.alert {
            Action::AllowWithAlert
        } else {
            Action::Allow
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Category, Source, Stage};

    fn ctx() -> InspectCtx {
        InspectCtx::new(
            uuid::Uuid::now_v7(),
            Source::from_peer("127.0.0.1".parse().unwrap()),
            Stage::RequestPrompt,
            "/v1/chat/completions",
        )
    }

    #[test]
    fn thresholds() {
        let p = ThresholdPolicy::default();
        let f = |s| {
            Finding::new(
                "d",
                "r",
                Category::PromptInjection,
                Method::Probabilistic,
                s,
            )
        };
        assert_eq!(p.decide(&ctx(), &[]), Action::Allow);
        assert_eq!(p.decide(&ctx(), &[f(0.1)]), Action::Allow);
        assert_eq!(p.decide(&ctx(), &[f(0.5)]), Action::AllowWithAlert);
        assert!(p.decide(&ctx(), &[f(0.8)]).is_blocking());
        let d = Finding::deterministic("d", "r", Category::SpecialTokenInjection);
        assert!(p.decide(&ctx(), &[d]).is_blocking());
    }
}
