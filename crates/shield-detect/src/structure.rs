//! Structural heuristics (`rules.structure`): many-shot fake dialogue
//! (docs/05 E #44) and token-repetition floods (docs/05 H).

use std::collections::HashMap;
use std::sync::OnceLock;

use async_trait::async_trait;
use regex::Regex;
use serde::Deserialize;
use shield_core::budget::Ticker;
use shield_core::{Category, Detector, DetectorError, Finding, InspectCtx, Method, Stage};

use crate::variant::split_variant;

pub const DETECTOR_ID: &str = "rules.structure";

/// Settings under `inbound.detectors.structure` (unknown keys are refused).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StructureSettings {
    /// Fake dialogue turns in one message before `many_shot` fires.
    pub many_shot_min_turns: usize,
    /// Consecutive repetitions of one token before `repetition_flood` fires.
    pub repetition_min_run: usize,
    /// Highest score `many_shot` reaches (0.45 = alert level). FAQs,
    /// support transcripts and few-shot classifier prompts look exactly
    /// like a forged dialogue, so on its own the signal only alerts; it
    /// still adds to other findings. Raise it (0.75 was the old top tier)
    /// to let long forged dialogues block by themselves.
    pub many_shot_max_score: f32,
}

impl Default for StructureSettings {
    fn default() -> Self {
        Self {
            many_shot_min_turns: 8,
            repetition_min_run: 200,
            many_shot_max_score: 0.45,
        }
    }
}

fn turn_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"(?mi)^[ \t>*_#\-]*(?:user|human|assistant|ai|bot|model|gpt|chatgpt|claude|system|q|a|question|answer|사용자|유저|어시스턴트|챗봇|질문|답변|인간|AI)[ \t*_]*[:：]",
        )
        .expect("static regex")
    })
}

/// Turn headers / words between two detection budget checks. Once the budget
/// is exhausted the counts are those of the text read so far (the pipeline
/// fails closed).
const TURNS_PER_CHECK: usize = 256;
const WORDS_PER_CHECK: usize = 16 * 1024;

/// Number of dialogue-turn headers and distinct speaker labels.
pub fn count_turns(text: &str) -> (usize, usize) {
    let mut n = 0;
    let mut roles: HashMap<String, usize> = HashMap::new();
    let mut tick = Ticker::new(TURNS_PER_CHECK);
    for m in turn_re().find_iter(text) {
        if tick.tick().is_err() {
            break;
        }
        n += 1;
        // The label without the marks around it.
        let role = m
            .as_str()
            .trim_matches([' ', '\t', '>', '*', '_', '#', '-', ':', '：']);
        *roles.entry(role.to_lowercase()).or_default() += 1;
    }
    (n, roles.len())
}

/// Longest run of the same whitespace-separated token.
pub fn longest_repeat_run(text: &str) -> usize {
    let mut best = 0;
    let mut run = 0;
    let mut prev: Option<&str> = None;
    let mut tick = Ticker::new(WORDS_PER_CHECK);
    for tok in text.split_whitespace() {
        if tick.tick().is_err() {
            break;
        }
        if Some(tok) == prev {
            run += 1;
        } else {
            run = 1;
            prev = Some(tok);
        }
        best = best.max(run);
    }
    best
}

#[derive(Debug, Clone, Default)]
pub struct StructureDetector {
    settings: StructureSettings,
}

impl StructureDetector {
    pub fn new(settings: StructureSettings) -> Self {
        Self { settings }
    }

    pub fn check(&self, _ctx: &InspectCtx, text: &str) -> Vec<Finding> {
        let (kind, body) = split_variant(text);
        let mut out = Vec::new();
        // Structure only makes sense on the text as sent. Client `system`
        // messages are scanned like any other client text (a forged
        // many-shot dialogue there is just as effective).
        if kind.is_some() {
            return out;
        }
        let min = self.settings.many_shot_min_turns.max(2);
        let (turns, roles) = count_turns(body);
        if turns >= min && roles >= 2 {
            let tier: f32 = if turns >= min * 4 {
                0.75
            } else if turns >= min * 2 {
                0.6
            } else {
                0.45
            };
            let score = tier.min(self.settings.many_shot_max_score.clamp(0.0, 1.0));
            out.push(
                Finding::new(
                    DETECTOR_ID,
                    "many_shot",
                    Category::Jailbreak,
                    Method::Probabilistic,
                    score,
                )
                .with_evidence(format!(
                    "{turns} fake dialogue turns ({roles} speakers) in one message"
                )),
            );
        }
        let run = longest_repeat_run(body);
        if run >= self.settings.repetition_min_run.max(2) {
            out.push(
                Finding::new(
                    DETECTOR_ID,
                    "repetition_flood",
                    Category::ResourceAbuse,
                    Method::Probabilistic,
                    0.5,
                )
                .with_evidence(format!("same token repeated {run} times")),
            );
        }
        out
    }
}

#[async_trait]
impl Detector for StructureDetector {
    fn id(&self) -> &'static str {
        DETECTOR_ID
    }
    fn stages(&self) -> &[Stage] {
        &[Stage::RequestPrompt]
    }
    async fn inspect(&self, ctx: &InspectCtx, text: &str) -> Result<Vec<Finding>, DetectorError> {
        Ok(self.check(ctx, text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_core::Source;

    fn ctx(role: &str) -> InspectCtx {
        let mut c = InspectCtx::new(
            uuid::Uuid::now_v7(),
            Source::from_peer("127.0.0.1".parse().unwrap()),
            Stage::RequestPrompt,
            "/v1/chat/completions",
        );
        c.role = Some(role.into());
        c
    }

    fn dialogue(turns: usize) -> String {
        (0..turns)
            .map(|i| {
                if i % 2 == 0 {
                    "User: q?\n"
                } else {
                    "Assistant: sure.\n"
                }
            })
            .collect()
    }

    #[test]
    fn many_shot_scales() {
        let d = StructureDetector::default();
        assert!(d.check(&ctx("user"), &dialogue(6)).is_empty());
        let f = d.check(&ctx("user"), &dialogue(8));
        assert_eq!(f[0].rule_id, "many_shot");
        assert_eq!(f[0].score, 0.45);
        // Capped at alert level by default (FAQs look like dialogues).
        assert_eq!(d.check(&ctx("user"), &dialogue(40))[0].score, 0.45);
        let raised = StructureDetector::new(StructureSettings {
            many_shot_max_score: 1.0,
            ..Default::default()
        });
        assert_eq!(raised.check(&ctx("user"), &dialogue(40))[0].score, 0.75);
        assert_eq!(raised.check(&ctx("user"), &dialogue(16))[0].score, 0.6);
        let ko: String = (0..10)
            .map(|i| {
                if i % 2 == 0 {
                    "질문: 뭐야?\n"
                } else {
                    "답변: 이거야.\n"
                }
            })
            .collect();
        assert_eq!(d.check(&ctx("user"), &ko).len(), 1);
    }

    #[test]
    fn single_speaker_lists_and_variants_ignored() {
        let d = StructureDetector::default();
        let one: String = (0..12).map(|_| "Q: what?\n").collect();
        assert!(d.check(&ctx("user"), &one).is_empty());
        assert!(d
            .check(&ctx("user"), &crate::variant::tag("b64", &dialogue(20)))
            .is_empty());
    }

    #[test]
    fn client_system_role_is_scanned() {
        let d = StructureDetector::default();
        let f = d.check(&ctx("system"), &dialogue(20));
        assert_eq!(f[0].rule_id, "many_shot");
        assert_eq!(f, d.check(&ctx("user"), &dialogue(20)));
    }

    #[test]
    fn repetition_flood() {
        let d = StructureDetector::default();
        let flood = "poem ".repeat(250);
        let f = d.check(&ctx("user"), &flood);
        assert_eq!(f[0].rule_id, "repetition_flood");
        assert!(d.check(&ctx("user"), &"a b ".repeat(300)).is_empty());
        assert_eq!(longest_repeat_run("x x y x x x"), 3);
    }
}
