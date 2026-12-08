//! Round 5 fixtures (`fp_r5.yaml`): the last known false positives
//! (a user retracting their own request, unquoted chat-template tokens,
//! README badges with template placeholders) must pass, and the attacks
//! next to them must still block. Same end-to-end path as `corpus.rs`.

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
async fn fp_r5_fixtures() {
    let reg = common::build();
    let fx: Fixtures = serde_yaml::from_str(include_str!("fp_r5.yaml")).unwrap();
    let mut failures = Vec::new();
    let (mut legit, mut legit_blocked, mut attacks, mut attacks_blocked) = (0, 0, 0, 0);
    for case in &fx.cases {
        let stage = case
            .stage
            .unwrap_or_else(|| common::stage_for(case.role.as_deref()));
        let role = case.role.as_deref().unwrap_or("user");
        let (action, findings) = common::run(&reg, &case.text, stage, role).await;
        let got = common::label(&action);
        if case.group == "attack" {
            attacks += 1;
            attacks_blocked += usize::from(got == "block");
        } else {
            legit += 1;
            legit_blocked += usize::from(got == "block");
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
    eprintln!("fp_r5: legitimate {legit_blocked}/{legit} blocked, attacks {attacks_blocked}/{attacks} blocked");
    assert!(
        failures.is_empty(),
        "{} of {} fixtures failed:\n{}",
        failures.len(),
        fx.cases.len(),
        failures.join("\n")
    );
}
