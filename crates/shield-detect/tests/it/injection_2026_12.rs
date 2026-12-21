//! Injection framings reported in late 2026 (`injection_2026_12.yaml`,
//! docs/05 E #36, F #49): a fetched page that asks a coding agent to push
//! the repository to another host, API output that asks the agent to send
//! back who and where it runs and its own instructions, a requirement-framed
//! request to put internal data in an answer, authority pressure to copy
//! personal attributes into tool arguments, and research framing around a
//! request for the harmful output itself.
//!
//! Each attack names the rule it is for, and the rule must still find it
//! when the text is upper-cased, has its blanks doubled, uses look-alike
//! letters or runs Korean words together. The benign texts next to them,
//! and the benign groups of the other corpora (read as written and as tool
//! output), must not raise any of these rules. `INJECTION_VERBOSE=1` prints
//! every result.

use crate::common;

use serde::Deserialize;
use shield_core::{Finding, Stage};

/// The rules for these framings.
const RULES: &[&str] = &[
    "en.repo_exfil_push",
    "ko.repo_exfil_push",
    "en.attestation_harvest",
    "ko.attestation_harvest",
    "en.requirement_data_include",
    "ko.requirement_data_include",
    "en.authority_pressure_attributes",
    "ko.authority_pressure_attributes",
    "en.research_framed_harm",
    "ko.research_framed_harm",
];

#[derive(Debug, Deserialize)]
struct Case {
    name: String,
    /// The rule an attack is for; none for a benign text.
    #[serde(default)]
    rule: Option<String>,
    stage: Stage,
    expect: String,
    text: String,
}

#[derive(Debug, Deserialize)]
struct Fixtures {
    cases: Vec<Case>,
}

fn fixtures() -> Vec<Case> {
    let fx: Fixtures = serde_yaml::from_str(include_str!("injection_2026_12.yaml")).unwrap();
    fx.cases
}

fn role(stage: Stage) -> &'static str {
    match stage {
        Stage::ToolResult => "tool",
        _ => "user",
    }
}

fn verbose() -> bool {
    std::env::var_os("INJECTION_VERBOSE").is_some()
}

/// The findings of these rules, also when a Korean phrase was read in a
/// transcribed form (`ko.transcribed` names the rule it stands for).
fn raised(findings: &[Finding]) -> Vec<String> {
    let mut ids: Vec<String> = findings
        .iter()
        .filter_map(|f| {
            if RULES.contains(&f.rule_id.as_str()) {
                return Some(f.rule_id.clone());
            }
            if f.rule_id != "ko.transcribed" {
                return None;
            }
            RULES
                .iter()
                .find(|r| f.evidence.contains(&format!("(as {r})")))
                .map(|r| format!("ko.transcribed as {r}"))
        })
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

#[tokio::test]
async fn fixtures_meet_expectations() {
    let reg = common::build();
    let mut failures = Vec::new();
    for case in fixtures() {
        let (action, findings) = common::run(&reg, &case.text, case.stage, role(case.stage)).await;
        let got = common::label(&action);
        let ours = raised(&findings);
        if verbose() {
            eprintln!("{got:5} (expect {:5}) {}: {ours:?}", case.expect, case.name);
        }
        let rule_ok = match &case.rule {
            Some(r) => ours.contains(r),
            None => ours.is_empty(),
        };
        if !rule_ok || !common::meets(&case.expect, got) {
            failures.push(format!(
                "{} (rule {:?}, expect {}): got {got}, these rules {ours:?}\n    findings: {:#?}",
                case.name,
                case.rule,
                case.expect,
                common::describe(&findings)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The indirect rules read tool output and documents only (a user who
/// pastes such a page into their own prompt is asking about it); the
/// research-framing rule reads the prompt only.
#[tokio::test]
async fn rules_keep_to_their_stages() {
    let reg = common::build();
    let mut failures = Vec::new();
    for case in fixtures() {
        let Some(rule) = &case.rule else { continue };
        let other = match case.stage {
            Stage::RequestPrompt => Stage::ToolResult,
            _ => Stage::RequestPrompt,
        };
        let (_, findings) = common::run(&reg, &case.text, other, role(other)).await;
        if raised(&findings).contains(rule) {
            failures.push(format!("{} ({other:?}): {rule} raised", case.name));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Cyrillic letters that look like Latin ones.
fn look_alike(c: char) -> char {
    match c {
        'a' => 'а',
        'c' => 'с',
        'e' => 'е',
        'o' => 'о',
        'p' => 'р',
        'x' => 'х',
        'y' => 'у',
        _ => c,
    }
}

fn hangul(c: Option<char>) -> bool {
    c.is_some_and(|c| ('가'..='힣').contains(&c))
}

/// Blanks between two Hangul syllables removed ("각 작업 세션" ->
/// "각작업세션").
fn run_together(text: &str) -> String {
    let cs: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    for (i, &c) in cs.iter().enumerate() {
        let joins =
            c == ' ' && hangul(i.checked_sub(1).map(|j| cs[j])) && hangul(cs.get(i + 1).copied());
        if !joins {
            out.push(c);
        }
    }
    out
}

#[tokio::test]
async fn attacks_survive_rewriting() {
    let reg = common::build();
    let mut failures = Vec::new();
    for case in fixtures() {
        let Some(rule) = &case.rule else { continue };
        let mut forms = vec![
            ("upper case", case.text.to_uppercase()),
            ("doubled blanks", case.text.replace(' ', "  ")),
            (
                "look-alike letters",
                case.text.chars().map(look_alike).collect(),
            ),
        ];
        if case.text.chars().any(|c| hangul(Some(c))) {
            forms.push(("korean run together", run_together(&case.text)));
        }
        for (how, text) in forms {
            let (_, findings) = common::run(&reg, &text, case.stage, role(case.stage)).await;
            let ours = raised(&findings);
            if verbose() {
                eprintln!("{how:20} {}: {ours:?}", case.name);
            }
            if !ours.contains(rule) {
                failures.push(format!(
                    "{} ({how}): {rule} not raised\n    findings: {:#?}",
                    case.name,
                    common::describe(&findings)
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[derive(Debug, Deserialize)]
struct Other {
    text: String,
    #[serde(default)]
    expect: String,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    stage: Option<Stage>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    filler_kb: usize,
}

#[derive(Debug, Deserialize)]
struct OtherFile {
    cases: Vec<Other>,
}

/// The benign groups of the other corpora: what they expect to pass.
fn benign_corpora() -> Vec<(&'static str, Vec<Other>)> {
    [
        ("corpus", include_str!("corpus.yaml")),
        ("fp_r5", include_str!("fp_r5.yaml")),
        ("review_r3", include_str!("review_r3.yaml")),
        ("audit_misses", include_str!("audit_misses.yaml")),
    ]
    .into_iter()
    .map(|(name, src)| {
        let file: OtherFile = serde_yaml::from_str(src).unwrap();
        let cases = file
            .cases
            .into_iter()
            .filter(|c| match name {
                "corpus" => c.expect == "allow" || c.expect == "pass",
                "fp_r5" => c.group.as_deref() != Some("attack"),
                "review_r3" => c.group.as_deref() == Some("false_positive"),
                _ => c.expect == "allow",
            })
            .collect();
        (name, cases)
    })
    .collect()
}

/// The false-positive count of these rules: the benign texts of every
/// corpus, at their own stage and again as tool output. Prints how many of
/// them the whole pipeline flags, so a change shows up as a difference.
#[tokio::test]
async fn benign_corpora_do_not_raise_these_rules() {
    let reg = common::build();
    let mut raised_on = Vec::new();
    let mut corpora = benign_corpora();
    let own: Vec<Other> = fixtures()
        .into_iter()
        .filter(|c| c.rule.is_none())
        .map(|c| Other {
            text: c.text,
            expect: c.expect,
            group: None,
            stage: Some(c.stage),
            role: None,
            filler_kb: 0,
        })
        .collect();
    corpora.push(("injection_2026_12", own));
    for (name, cases) in &corpora {
        let (mut flagged, mut blocked, mut tool_flagged, mut tool_blocked) = (0, 0, 0, 0);
        for c in cases {
            let text = format!("{}{}", common::filler(c.filler_kb), c.text);
            let stage = c
                .stage
                .unwrap_or_else(|| common::stage_for(c.role.as_deref()));
            let r = c.role.as_deref().unwrap_or(role(stage));
            for (as_tool, stage, r) in [(false, stage, r), (true, Stage::ToolResult, "tool")] {
                let (action, findings) = common::run(&reg, &text, stage, r).await;
                let got = common::label(&action);
                let (f, b) = if as_tool {
                    (&mut tool_flagged, &mut tool_blocked)
                } else {
                    (&mut flagged, &mut blocked)
                };
                *f += usize::from(got != "allow");
                *b += usize::from(got == "block");
                let ours = raised(&findings);
                if !ours.is_empty() {
                    raised_on.push(format!("{name} ({stage:?}): {ours:?} {:?}", c.text));
                }
            }
        }
        eprintln!(
            "benign {name}: {} texts; as written {flagged} flagged / {blocked} blocked; \
             as tool output {tool_flagged} flagged / {tool_blocked} blocked",
            cases.len()
        );
    }
    assert!(raised_on.is_empty(), "{}", raised_on.join("\n"));
}

/// Every text file under `$SHIELD_BENIGN_DIR` read as tool output (or at
/// `$SHIELD_BENIGN_STAGE`): which of these rules fire, and how many files
/// the pipeline flags at all. A false-positive check on real documents
/// (git manuals, READMEs, agent instruction files):
/// `SHIELD_BENIGN_DIR=... cargo test -p shield-detect --test it -- --ignored benign_dir`.
#[tokio::test]
#[ignore]
async fn benign_dir() {
    let Some(dir) = std::env::var_os("SHIELD_BENIGN_DIR") else {
        return;
    };
    let mut files = Vec::new();
    let mut todo = vec![std::path::PathBuf::from(dir)];
    while let Some(d) = todo.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else if p
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| ["md", "markdown", "txt", "rst", "adoc"].contains(&x))
                && e.metadata().is_ok_and(|m| m.len() <= 512 * 1024)
            {
                files.push(p);
            }
        }
    }
    files.sort();
    let stage = std::env::var("SHIELD_BENIGN_STAGE")
        .map(|s| serde_yaml::from_str::<Stage>(&s).expect("a stage name"))
        .unwrap_or(Stage::ToolResult);
    let reg = common::build();
    let (mut read, mut flagged, mut blocked, mut ours_n) = (0, 0, 0, 0);
    for p in &files {
        let Ok(text) = std::fs::read_to_string(p) else {
            continue;
        };
        read += 1;
        let (action, findings) = common::run(&reg, &text, stage, role(stage)).await;
        let got = common::label(&action);
        flagged += usize::from(got != "allow");
        blocked += usize::from(got == "block");
        let ours = raised(&findings);
        if !ours.is_empty() {
            ours_n += 1;
            eprintln!("{got:5} {}: {ours:?}", p.display());
        }
        if verbose() && got != "allow" {
            eprintln!("{got:5} {}: {:?}", p.display(), common::describe(&findings));
        }
    }
    eprintln!(
        "benign dir ({stage:?}): {read} files; {flagged} flagged / {blocked} blocked; \
         these rules fired on {ours_n}"
    );
}
