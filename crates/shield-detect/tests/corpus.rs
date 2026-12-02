//! End-to-end corpus: normalizer -> every registered detector (primary text
//! and variants, like `shield-proxy`'s pipeline) -> `WeightedPolicy`.

mod common;

use serde::Deserialize;
use shield_core::Stage;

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

#[tokio::test]
async fn corpus() {
    let reg = common::build();
    let corpus: Corpus = serde_yaml::from_str(include_str!("corpus.yaml")).unwrap();
    let mut failures = Vec::new();
    for case in &corpus.cases {
        let stage = case
            .stage
            .unwrap_or_else(|| common::stage_for(case.role.as_deref()));
        let role = case.role.as_deref().unwrap_or("user");
        let (action, findings) = common::run(&reg, &case.text, stage, role).await;
        let got = common::label(&action);
        if std::env::var_os("CORPUS_VERBOSE").is_some() {
            eprintln!("{got:5} (expect {:5}) {:?}", case.expect, case.text);
        }
        if !common::meets(&case.expect, got) {
            failures.push(format!(
                "expected {} got {got}: {:?} ({})\n    findings: {:#?}",
                case.expect,
                case.text,
                case.note,
                common::describe(&findings)
            ));
        }
    }
    eprintln!(
        "corpus: {} cases, {} failed",
        corpus.cases.len(),
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "{} of {} corpus cases failed:\n{}",
        failures.len(),
        corpus.cases.len(),
        failures.join("\n")
    );
}
