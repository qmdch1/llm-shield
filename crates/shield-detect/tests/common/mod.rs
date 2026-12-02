//! Shared end-to-end pipeline for the integration tests: normalizer ->
//! every registered detector (primary text and variants, like
//! `shield-proxy`'s pipeline) -> `WeightedPolicy`.
#![allow(dead_code)]

use std::sync::Arc;

use shield_config::Config;
use shield_core::{Action, Finding, InspectCtx, Registry, Source, Stage};

pub fn config() -> Config {
    Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n",
        |_| None,
    )
    .unwrap()
}

pub fn build() -> Registry {
    let cfg = config();
    shield_detect::register(Registry::new(), &cfg)
        .unwrap()
        .with_policy(Arc::new(shield_policy::WeightedPolicy::new(&cfg).unwrap()))
}

/// Stage implied by a chat role when none is given.
pub fn stage_for(role: Option<&str>) -> Stage {
    match role {
        Some("tool" | "function") => Stage::ToolResult,
        _ => Stage::RequestPrompt,
    }
}

pub async fn run(reg: &Registry, text: &str, stage: Stage, role: &str) -> (Action, Vec<Finding>) {
    let base = InspectCtx::new(
        uuid::Uuid::now_v7(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::RequestPrompt,
        "/v1/chat/completions",
    );
    let mut ctx = base.with_stage(stage);
    ctx.role = Some(role.to_string());
    let n = reg.normalizer.normalize(text);
    let mut findings: Vec<Finding> = n
        .findings
        .iter()
        .cloned()
        .map(|f| f.with_stage(stage))
        .collect();
    let mut texts = vec![n.primary.clone()];
    texts.extend(n.variants.iter().cloned());
    for d in &reg.detectors {
        if !d.stages().contains(&stage) {
            continue;
        }
        for t in &texts {
            let out = d.inspect(&ctx, t).await.unwrap();
            findings.extend(out.into_iter().map(|f| f.with_stage(stage)));
        }
    }
    (reg.policy.decide(&base, &findings), findings)
}

pub fn label(a: &Action) -> &'static str {
    match a {
        Action::Allow => "allow",
        Action::AllowWithAlert => "alert",
        a if a.is_blocking() => "block",
        _ => "other",
    }
}

/// `block | alert | allow` exact, `flag` = alert or block, `pass` = allow
/// or alert, `any` = not asserted.
pub fn meets(expect: &str, got: &str) -> bool {
    match expect {
        "flag" => got != "allow",
        "pass" => got != "block",
        "any" => true,
        e => got == e,
    }
}

pub fn describe(findings: &[Finding]) -> Vec<String> {
    let mut fs: Vec<String> = findings
        .iter()
        .map(|f| format!("{}/{}={:.2} {}", f.detector, f.rule_id, f.score, f.evidence))
        .collect();
    fs.sort();
    fs.dedup();
    fs
}

pub const FILLER: &str =
    "The quarterly report shows steady growth in all regions and the team met its goals. ";

pub fn filler(kb: usize) -> String {
    let mut s = String::with_capacity(kb * 1024 + FILLER.len());
    while s.len() < kb * 1024 {
        s.push_str(FILLER);
    }
    s
}
