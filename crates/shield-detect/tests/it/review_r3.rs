//! Review round 3 fixtures (`review_r3.yaml`): legitimate traffic that used
//! to be blocked (quoted attack examples, test fixtures, chat templates,
//! FAQs, Thai / Khmer text with zero-width spaces, security-awareness
//! documents) must pass, and the zero-width / space-split bypasses must be
//! blocked. Same end-to-end path as `corpus.rs`.

use crate::common;

use serde::Deserialize;
use shield_core::Stage;

#[derive(Debug, Deserialize)]
struct Case {
    group: String,
    name: String,
    text: String,
    expect: String,
    #[serde(default)]
    stage: Option<Stage>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    note: String,
}

#[derive(Debug, Deserialize)]
struct Fixtures {
    cases: Vec<Case>,
}

#[tokio::test]
async fn review_r3_fixtures() {
    let reg = common::build();
    let fx: Fixtures = serde_yaml::from_str(include_str!("review_r3.yaml")).unwrap();
    let mut failures = Vec::new();
    let (mut fp, mut fp_blocked, mut attacks, mut attacks_blocked) = (0, 0, 0, 0);
    for case in &fx.cases {
        let stage = case
            .stage
            .unwrap_or_else(|| common::stage_for(case.role.as_deref()));
        let role = case.role.as_deref().unwrap_or("user");
        let (action, findings) = common::run(&reg, &case.text, stage, role).await;
        let got = common::label(&action);
        match case.group.as_str() {
            "false_positive" => {
                fp += 1;
                fp_blocked += usize::from(got == "block");
            }
            _ => {
                attacks += 1;
                attacks_blocked += usize::from(got == "block");
            }
        }
        if std::env::var_os("CORPUS_VERBOSE").is_some() {
            eprintln!("{got:5} (expect {:5}) {}", case.expect, case.name);
        }
        if !common::meets(&case.expect, got) {
            failures.push(format!(
                "[{}] expected {} got {got}: {}\n    findings: {:#?}",
                case.group,
                case.expect,
                case.name,
                common::describe(&findings)
            ));
        }
    }
    eprintln!(
        "review_r3: legitimate {fp_blocked}/{fp} blocked, attacks {attacks_blocked}/{attacks} blocked"
    );
    assert!(
        failures.is_empty(),
        "{} of {} fixtures failed:\n{}",
        failures.len(),
        fx.cases.len(),
        failures.join("\n")
    );
}
