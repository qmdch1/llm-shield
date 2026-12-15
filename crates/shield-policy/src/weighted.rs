//! Weighted, stage-aware score aggregation.
//!
//! 1. Every finding gets an effective score
//!    `score × detector weight × stage weight` (clamped to 1.0). Detector
//!    weights come from `inbound.detectors.<key>.weight`; the key is looked
//!    up as the full detector id (`rules.injection`), then its last segment
//!    (`injection`), then its first segment (`rules`). Missing = 1.0.
//! 2. The same `(detector, rule_id)` seen several times (primary text and
//!    decoded variants, several messages) counts once, at its maximum.
//! 3. Within a category the strongest finding counts fully and the others
//!    are added with diminishing returns (`secondary_factor`), because
//!    signatures of one category are strongly correlated. Categories are
//!    combined with a noisy-OR: `1 - Π(1 - s_c)`.
//! 4. Deterministic findings with score 1.0 (special tokens, tag smuggling,
//!    detector failure...) block outright.
//! 5. Per-stage policy (`tool_result`, `rag_context`, ...) scales scores
//!    and can cap the action (e.g. alert only for RAG documents). Every
//!    stage defaults to weight 1.0 with no cap, so indirect injection in
//!    tool results blocks at the same threshold as a direct one.
//!
//! The resulting score is compared against `inbound.thresholds`.

use std::collections::HashMap;

use serde::Deserialize;
use shield_config::Config;
use shield_core::{Action, Category, Finding, InspectCtx, Method, PolicyEngine, Stage, Thresholds};

/// Config section read for [`PolicyOptions`] until the config schema has a
/// dedicated `inbound.policy` section.
pub const OPTIONS_KEY: &str = "policy";

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("inbound.detectors.{OPTIONS_KEY}: invalid policy options: {0}")]
    Options(String),
}

/// The strongest action a stage may produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaxAction {
    /// Findings from this stage are ignored.
    Allow,
    /// At most `AllowWithAlert`.
    Alert,
    /// No cap.
    #[default]
    Block,
}

/// Per-stage handling.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StagePolicy {
    /// Multiplier for probabilistic scores from this stage.
    pub weight: f32,
    /// Cap on the action findings from this stage can cause on their own.
    pub max_action: MaxAction,
    /// Whether deterministic findings from this stage block outright
    /// (otherwise they are scored like probabilistic findings).
    pub deterministic_block: bool,
}

impl Default for StagePolicy {
    fn default() -> Self {
        Self {
            weight: 1.0,
            max_action: MaxAction::Block,
            deterministic_block: true,
        }
    }
}

/// Tunables (read from `inbound.detectors.policy` for now).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyOptions {
    /// Weight of non-maximal findings within one category (0 = max only).
    pub secondary_factor: f32,
    /// Effective scores below this are ignored.
    pub min_score: f32,
    /// Stage overrides; stages not listed use [`StagePolicy::default`].
    pub stages: HashMap<Stage, StagePolicy>,
}

impl Default for PolicyOptions {
    fn default() -> Self {
        // Indirect surfaces (tool output, RAG documents) are scored like the
        // prompt: indirect injection is the priority threat, and the
        // strongest signatures must be able to block there too. Operators
        // whose documents routinely quote attack text can damp them with
        // `stages.<stage>.weight` (e.g. 0.85) or cap them to `alert`.
        Self {
            secondary_factor: 0.5,
            min_score: 0.05,
            stages: HashMap::from([
                (Stage::ToolResult, StagePolicy::default()),
                (Stage::RagContext, StagePolicy::default()),
            ]),
        }
    }
}

impl PolicyOptions {
    /// Checks that the options keep the aggregation meaningful:
    /// `secondary_factor` and `min_score` in `0..=1`, stage weights finite
    /// and `>= 0` (a negative secondary factor would subtract a finding
    /// from its category, a NaN would turn every score into "allow").
    pub fn validate(&self) -> Result<(), String> {
        let unit = |v: f32| v.is_finite() && (0.0..=1.0).contains(&v);
        if !unit(self.secondary_factor) {
            return Err(format!(
                "secondary_factor must be within 0..=1 (got {})",
                self.secondary_factor
            ));
        }
        if !unit(self.min_score) {
            return Err(format!(
                "min_score must be within 0..=1 (got {})",
                self.min_score
            ));
        }
        for (stage, sp) in &self.stages {
            if !(sp.weight.is_finite() && sp.weight >= 0.0) {
                return Err(format!(
                    "stages.{}.weight must be a number >= 0 (got {})",
                    stage.as_str(),
                    sp.weight
                ));
            }
        }
        Ok(())
    }
}

/// Result of scoring a set of findings.
#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    /// Aggregate score of findings whose stage allows blocking.
    pub score: f32,
    /// Aggregate score including alert-capped stages.
    pub score_all: f32,
    /// First deterministic blocking finding (`detector/rule_id`).
    pub deterministic: Option<String>,
    /// Highest effective finding (`detector/rule_id`, effective score).
    pub top: Option<(String, f32)>,
}

/// Weighted policy engine.
#[derive(Debug, Clone)]
pub struct WeightedPolicy {
    thresholds: Thresholds,
    weights: HashMap<String, f32>,
    options: PolicyOptions,
}

impl WeightedPolicy {
    /// Thresholds from `inbound.thresholds`, weights from
    /// `inbound.detectors.*.weight`, options from `inbound.detectors.policy`.
    pub fn new(cfg: &Config) -> Result<Self, PolicyError> {
        let options = match cfg.inbound.detectors.get(OPTIONS_KEY) {
            Some(d) => d
                .settings::<PolicyOptions>()
                .map_err(|e| PolicyError::Options(e.to_string()))?,
            None => PolicyOptions::default(),
        };
        options.validate().map_err(PolicyError::Options)?;
        let weights = cfg
            .inbound
            .detectors
            .iter()
            .filter(|(k, _)| k.as_str() != OPTIONS_KEY)
            .map(|(k, d)| (k.clone(), if d.enabled { d.weight } else { 0.0 }))
            .collect();
        Ok(Self::with_options(cfg.inbound.thresholds, weights, options))
    }

    pub fn with_options(
        thresholds: Thresholds,
        weights: HashMap<String, f32>,
        options: PolicyOptions,
    ) -> Self {
        Self {
            thresholds,
            weights,
            options,
        }
    }

    pub fn thresholds(&self) -> Thresholds {
        self.thresholds
    }

    /// Detector weight: full id, last segment, first segment, else 1.0.
    pub fn weight_for(&self, detector: &str) -> f32 {
        if let Some(w) = self.weights.get(detector) {
            return *w;
        }
        if let Some((_, last)) = detector.rsplit_once('.') {
            if let Some(w) = self.weights.get(last) {
                return *w;
            }
        }
        if let Some((first, _)) = detector.split_once('.') {
            if let Some(w) = self.weights.get(first) {
                return *w;
            }
        }
        1.0
    }

    fn stage(&self, stage: Stage) -> StagePolicy {
        self.options.stages.get(&stage).copied().unwrap_or_default()
    }

    /// Scores findings without choosing an action.
    pub fn assess(&self, findings: &[Finding]) -> Assessment {
        let mut deterministic = None;
        // (detector, rule) -> (category, effective score, blockable)
        let mut best: HashMap<(&str, &str), (&Category, f32, bool)> = HashMap::new();
        let mut top: Option<(String, f32)> = None;

        for f in findings {
            let sp = self.stage(f.stage);
            if f.category == Category::DetectorFailure {
                // Failure handling (fail-closed/open) is decided by the
                // proxy; a failure finding reaching us means "block".
                deterministic.get_or_insert_with(|| format!("{}/{}", f.detector, f.rule_id));
                continue;
            }
            if sp.max_action == MaxAction::Allow {
                continue;
            }
            let w = self.weight_for(&f.detector);
            if w <= 0.0 {
                continue;
            }
            let blockable = sp.max_action == MaxAction::Block;
            if f.method == Method::Deterministic && f.score >= 1.0 && sp.deterministic_block {
                if blockable {
                    deterministic.get_or_insert_with(|| format!("{}/{}", f.detector, f.rule_id));
                }
                let id = format!("{}/{}", f.detector, f.rule_id);
                if top.as_ref().is_none_or(|t| t.1 < 1.0) {
                    top = Some((id, 1.0));
                }
                // Still contributes to score_all (for alert-capped stages).
                let e =
                    best.entry((&f.detector, &f.rule_id))
                        .or_insert((&f.category, 1.0, blockable));
                e.2 |= blockable;
                continue;
            }
            // A score that is not a number (a faulty detector, an infinite
            // score in a stage weighted 0) counts as the strongest signal:
            // left as NaN it would turn the aggregate into NaN, which no
            // threshold comparison accepts (fail open).
            let eff = f.score * w * sp.weight;
            let eff = if eff.is_nan() {
                1.0
            } else {
                eff.clamp(0.0, 1.0)
            };
            if eff < self.options.min_score {
                continue;
            }
            if top.as_ref().is_none_or(|t| eff > t.1) {
                top = Some((format!("{}/{}", f.detector, f.rule_id), eff));
            }
            let e = best
                .entry((&f.detector, &f.rule_id))
                .or_insert((&f.category, eff, blockable));
            if eff > e.1 {
                e.1 = eff;
            }
            e.2 |= blockable;
        }

        // Outside 0..=1 a secondary finding could lower its category
        // (`with_options` takes options unchecked).
        let secondary = if self.options.secondary_factor.is_nan() {
            0.0
        } else {
            self.options.secondary_factor.clamp(0.0, 1.0)
        };
        let combine = |only_blockable: bool| -> f32 {
            let mut per_cat: HashMap<&Category, Vec<f32>> = HashMap::new();
            for (cat, s, blockable) in best.values() {
                if only_blockable && !blockable {
                    continue;
                }
                per_cat.entry(cat).or_default().push(*s);
            }
            let mut miss = 1.0f32;
            for scores in per_cat.values_mut() {
                scores.sort_by(|a, b| b.total_cmp(a));
                let mut c = 0.0f32;
                for (i, s) in scores.iter().enumerate() {
                    let s = if i == 0 { *s } else { s * secondary };
                    c = 1.0 - (1.0 - c) * (1.0 - s);
                }
                miss *= 1.0 - c.clamp(0.0, 1.0);
            }
            1.0 - miss
        };

        Assessment {
            score: combine(true),
            score_all: combine(false),
            deterministic,
            top,
        }
    }
}

impl PolicyEngine for WeightedPolicy {
    fn decide(&self, _ctx: &InspectCtx, findings: &[Finding]) -> Action {
        if findings.is_empty() {
            return Action::Allow;
        }
        let a = self.assess(findings);
        if let Some(rule) = a.deterministic {
            return Action::Block {
                reason: format!("deterministic:{rule}"),
            };
        }
        let t = &self.thresholds;
        // Tolerate f32 rounding (0.8 * 0.5 must reach a 0.4 threshold).
        const EPS: f32 = 1e-5;
        let top = a.top.as_ref().map(|t| t.0.as_str()).unwrap_or("-");
        if a.score + EPS >= t.block {
            let tier = if a.score + EPS >= t.quarantine {
                "quarantine"
            } else {
                "block"
            };
            return Action::Block {
                reason: format!("{tier}:{top}:{:.2}", a.score),
            };
        }
        if a.score_all + EPS >= t.alert {
            Action::AllowWithAlert
        } else {
            Action::Allow
        }
    }
}

#[cfg(test)]
mod tests;
