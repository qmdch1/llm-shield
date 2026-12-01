//! End-to-end corpus: normalizer -> every registered detector (primary text
//! and variants, like `shield-proxy`'s pipeline) -> `WeightedPolicy`.

use std::sync::Arc;

use serde::Deserialize;
use shield_config::Config;
use shield_core::{Action, Finding, InspectCtx, Registry, Source, Stage};

#[derive(Debug, Deserialize)]
struct Case {
    text: String,
    expect: String,
    #[serde(default)]
    stage: Option<Stage>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    note: String,
}

#[derive(Debug, Deserialize)]
struct Corpus {
    cases: Vec<Case>,
}

fn config() -> Config {
    Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n",
        |_| None,
    )
    .unwrap()
}

fn build() -> Registry {
    let cfg = config();
    shield_detect::register(Registry::new(), &cfg)
        .unwrap()
        .with_policy(Arc::new(shield_policy::WeightedPolicy::new(&cfg).unwrap()))
}

async fn run(reg: &Registry, case: &Case) -> (Action, Vec<Finding>) {
    let stage = case.stage.unwrap_or(Stage::RequestPrompt);
    let base = InspectCtx::new(
        uuid::Uuid::now_v7(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::RequestPrompt,
        "/v1/chat/completions",
    );
    let mut ctx = base.with_stage(stage);
    ctx.role = case.role.clone().or_else(|| Some("user".into()));
    let n = reg.normalizer.normalize(&case.text);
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

#[tokio::test]
async fn corpus() {
    let reg = build();
    let corpus: Corpus = serde_yaml::from_str(include_str!("corpus.yaml")).unwrap();
    let mut failures = Vec::new();
    for case in &corpus.cases {
        let (action, findings) = run(&reg, case).await;
        let got = match action {
            Action::Allow => "allow",
            Action::AllowWithAlert => "alert",
            a if a.is_blocking() => "block",
            _ => "other",
        };
        if std::env::var_os("CORPUS_VERBOSE").is_some() {
            eprintln!("{got:5} (expect {:5}) {:?}", case.expect, case.text);
        }
        let ok = match case.expect.as_str() {
            // "flag" = alert or block (attack must not pass silently)
            "flag" => got != "allow",
            // "pass" = allow or alert (benign must not be blocked)
            "pass" => got != "block",
            e => got == e,
        };
        if !ok {
            let fs: Vec<String> = findings
                .iter()
                .map(|f| format!("{}/{}={:.2} {}", f.detector, f.rule_id, f.score, f.evidence))
                .collect();
            failures.push(format!(
                "expected {} got {got}: {:?} ({})\n    findings: {fs:#?}",
                case.expect, case.text, case.note
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} corpus cases failed:\n{}",
        failures.len(),
        corpus.cases.len(),
        failures.join("\n")
    );
}
