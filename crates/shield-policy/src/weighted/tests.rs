use super::*;
use shield_core::Source;

fn ctx() -> InspectCtx {
    InspectCtx::new(
        uuid::Uuid::now_v7(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::RequestPrompt,
        "/v1/chat/completions",
    )
}

fn cfg(extra: &str) -> Config {
    let text = format!(
        "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n{extra}"
    );
    Config::from_yaml_str_with(&text, |_| None).expect("config")
}

fn policy(extra: &str) -> WeightedPolicy {
    WeightedPolicy::new(&cfg(extra)).expect("policy")
}

fn f(det: &str, rule: &str, cat: Category, score: f32) -> Finding {
    Finding::new(det, rule, cat, Method::Probabilistic, score)
}

#[test]
fn empty_and_low_scores_allow() {
    let p = policy("");
    assert_eq!(p.decide(&ctx(), &[]), Action::Allow);
    let low = f("rules.injection", "x", Category::PromptInjection, 0.3);
    assert_eq!(p.decide(&ctx(), &[low]), Action::Allow);
}

#[test]
fn threshold_tiers() {
    let p = policy("");
    let one = |s| vec![f("rules.injection", "x", Category::PromptInjection, s)];
    assert_eq!(p.decide(&ctx(), &one(0.5)), Action::AllowWithAlert);
    match p.decide(&ctx(), &one(0.8)) {
        Action::Block { reason } => {
            assert!(reason.starts_with("block:rules.injection/x"), "{reason}")
        }
        a => panic!("{a:?}"),
    }
    match p.decide(&ctx(), &one(0.95)) {
        Action::Block { reason } => assert!(reason.starts_with("quarantine:"), "{reason}"),
        a => panic!("{a:?}"),
    }
}

#[test]
fn deterministic_blocks() {
    let p = policy("");
    let d = Finding::deterministic(
        "rules.special_token",
        "special_token_injection",
        Category::SpecialTokenInjection,
    );
    assert_eq!(
        p.decide(&ctx(), &[d]),
        Action::Block {
            reason: "deterministic:rules.special_token/special_token_injection".into()
        }
    );
    let fail = Finding::deterministic("ml", "detector_failure", Category::DetectorFailure);
    assert!(p.decide(&ctx(), &[fail]).is_blocking());
}

#[test]
fn weights_scale_scores() {
    // rules weight 0.5: 0.8 -> 0.4 (alert only)
    let p = policy("inbound: { detectors: { rules: { weight: 0.5 } } }");
    assert_eq!(p.weight_for("rules.injection"), 0.5);
    assert_eq!(p.weight_for("unknown"), 1.0);
    let x = f("rules.injection", "x", Category::PromptInjection, 0.8);
    assert_eq!(p.decide(&ctx(), &[x]), Action::AllowWithAlert);
    // weight 1.5 pushes 0.5 into block
    let p = policy("inbound: { detectors: { classifier: { weight: 1.5 } } }");
    let x = f("classifier", "pi", Category::PromptInjection, 0.5);
    assert!(p.decide(&ctx(), &[x]).is_blocking());
}

#[test]
fn weight_lookup_order() {
    let p = policy(
        "inbound: { detectors: { rules: { weight: 0.5 }, structure: { weight: 0.2 }, rules.special_token: { weight: 2.0 } } }",
    );
    assert_eq!(p.weight_for("rules.injection"), 0.5);
    assert_eq!(p.weight_for("rules.structure"), 0.2);
    assert_eq!(p.weight_for("rules.special_token"), 2.0);
}

#[test]
fn disabled_detector_is_muted_even_if_deterministic() {
    let p = policy("inbound: { detectors: { normalizer: { enabled: false } } }");
    let d = Finding::deterministic(
        "normalizer",
        "unicode_tag_smuggling",
        Category::UnicodeTagSmuggling,
    );
    assert_eq!(p.decide(&ctx(), &[d]), Action::Allow);
}

#[test]
fn duplicates_count_once() {
    let p = policy("");
    // Same rule found in primary and 3 variants: still 0.5 -> alert.
    let v: Vec<Finding> = (0..4)
        .map(|_| f("rules.injection", "x", Category::PromptInjection, 0.5))
        .collect();
    assert_eq!(p.decide(&ctx(), &v), Action::AllowWithAlert);
    let a = p.assess(&v);
    assert!((a.score - 0.5).abs() < 1e-6);
}

#[test]
fn same_category_diminishing_cross_category_noisy_or() {
    let p = policy("");
    let same = [
        f("rules.injection", "a", Category::PromptInjection, 0.5),
        f("rules.injection", "b", Category::PromptInjection, 0.4),
    ];
    // 1 - 0.5 * (1 - 0.2) = 0.6 -> alert
    let a = p.assess(&same);
    assert!((a.score - 0.6).abs() < 1e-5, "{a:?}");
    assert_eq!(p.decide(&ctx(), &same), Action::AllowWithAlert);
    let cross = [
        f("rules.injection", "a", Category::PromptInjection, 0.5),
        f(
            "rules.injection",
            "b",
            Category::SystemPromptExtraction,
            0.4,
        ),
    ];
    // 1 - 0.5 * 0.6 = 0.7 -> block
    assert!(p.decide(&ctx(), &cross).is_blocking());
}

#[test]
fn indirect_stages_block_by_default() {
    let p = policy("");
    // The strongest indirect-injection signature (0.8) blocks in tool
    // results and RAG documents like it does in the prompt.
    for stage in [Stage::ToolResult, Stage::RagContext] {
        let x = f("rules.injection", "x", Category::IndirectInjection, 0.8).with_stage(stage);
        assert!(p.decide(&ctx(), &[x]).is_blocking(), "{stage:?}");
        let weak = f("rules.injection", "w", Category::IndirectInjection, 0.5).with_stage(stage);
        assert_eq!(p.decide(&ctx(), &[weak]), Action::AllowWithAlert);
    }
    // Deterministic findings in tool results still block.
    let d = Finding::deterministic(
        "rules.special_token",
        "special_token_injection",
        Category::SpecialTokenInjection,
    )
    .with_stage(Stage::ToolResult);
    assert!(p.decide(&ctx(), &[d]).is_blocking());
}

#[test]
fn indirect_stage_damping_is_opt_in() {
    let p =
        policy("inbound: { detectors: { policy: { stages: { tool_result: { weight: 0.85 } } } } }");
    let x =
        f("rules.injection", "x", Category::IndirectInjection, 0.8).with_stage(Stage::ToolResult);
    // 0.8 * 0.85 = 0.68 -> alert, not block
    assert_eq!(
        p.decide(&ctx(), std::slice::from_ref(&x)),
        Action::AllowWithAlert
    );
    // RAG keeps its default.
    let y = x.clone().with_stage(Stage::RagContext);
    assert!(p.decide(&ctx(), &[y]).is_blocking());
}

#[test]
fn stage_cap_alert_only() {
    let p = policy(
        "inbound: { detectors: { policy: { stages: { rag_context: { max_action: alert, weight: 1.0 } } } } }",
    );
    let x =
        f("rules.injection", "x", Category::IndirectInjection, 0.95).with_stage(Stage::RagContext);
    assert_eq!(
        p.decide(&ctx(), std::slice::from_ref(&x)),
        Action::AllowWithAlert
    );
    let d = Finding::deterministic("rules.special_token", "t", Category::SpecialTokenInjection)
        .with_stage(Stage::RagContext);
    assert_eq!(p.decide(&ctx(), &[d]), Action::AllowWithAlert);
    // A prompt-stage finding still blocks even with capped RAG findings around.
    let y = f("rules.injection", "y", Category::PromptInjection, 0.8);
    assert!(p.decide(&ctx(), &[x, y]).is_blocking());
}

#[test]
fn stage_ignore() {
    let p = policy(
        "inbound: { detectors: { policy: { stages: { tool_result: { max_action: allow } } } } }",
    );
    let d = Finding::deterministic("rules.special_token", "t", Category::SpecialTokenInjection)
        .with_stage(Stage::ToolResult);
    assert_eq!(p.decide(&ctx(), &[d]), Action::Allow);
}

#[test]
fn bad_options_rejected() {
    let c = cfg("inbound: { detectors: { policy: { secondary: 1 } } }");
    assert!(WeightedPolicy::new(&c).is_err());
}

#[test]
fn example_config_loads() {
    let text = include_str!("../../../../config/shield.example.yaml");
    let c = Config::from_yaml_str_with(text, |k| Some(format!("v-{k}"))).expect("example config");
    let p = WeightedPolicy::new(&c).unwrap();
    assert_eq!(p.thresholds(), c.inbound.thresholds);
    assert_eq!(p.weight_for("classifier"), 0.0); // disabled in the example
}

#[test]
fn a_score_that_is_not_a_number_fails_closed() {
    let p = policy("");
    let nan = f("ml.classifier", "x", Category::PromptInjection, f32::NAN);
    let strong = f("rules.injection", "y", Category::Jailbreak, 0.9);
    // A NaN must not cancel the other findings, and counts as the
    // strongest signal itself.
    assert!(p
        .decide(&ctx(), &[strong.clone(), nan.clone()])
        .is_blocking());
    assert!(p.decide(&ctx(), &[nan.clone(), strong]).is_blocking());
    assert!(p.decide(&ctx(), &[nan]).is_blocking());
    let a = p.assess(&[f("x", "y", Category::PromptInjection, f32::NAN)]);
    assert!(a.score.is_finite() && a.score_all.is_finite(), "{a:?}");
    // An infinite score in a stage weighted 0 (inf * 0 = NaN).
    let opts = PolicyOptions {
        stages: HashMap::from([(
            Stage::ToolResult,
            StagePolicy {
                weight: 0.0,
                ..StagePolicy::default()
            },
        )]),
        ..PolicyOptions::default()
    };
    let p = WeightedPolicy::with_options(Thresholds::default(), HashMap::new(), opts);
    let inf = f("guard", "unsafe", Category::PromptInjection, f32::INFINITY)
        .with_stage(Stage::ToolResult);
    assert!(p.assess(&[inf]).score.is_finite());
}

#[test]
fn a_secondary_finding_never_lowers_its_category() {
    let strong = f("rules.injection", "a", Category::PromptInjection, 0.8);
    let weak = f("rules.injection", "b", Category::PromptInjection, 0.5);
    for factor in [-10.0, -0.5, f32::NAN, 2.0] {
        let opts = PolicyOptions {
            secondary_factor: factor,
            ..PolicyOptions::default()
        };
        let p = WeightedPolicy::with_options(Thresholds::default(), HashMap::new(), opts);
        let a = p.assess(&[strong.clone(), weak.clone()]);
        assert!(
            a.score + 1e-6 >= 0.8 && a.score <= 1.0,
            "factor {factor}: {a:?}"
        );
        assert!(p
            .decide(&ctx(), &[strong.clone(), weak.clone()])
            .is_blocking());
    }
}

#[test]
fn invalid_policy_options_are_a_configuration_error() {
    for bad in [
        "secondary_factor: -1",
        "secondary_factor: .nan",
        "secondary_factor: 1.5",
        "min_score: -0.1",
        "min_score: .nan",
        "stages: { tool_result: { weight: -1 } }",
        "stages: { rag_context: { weight: .nan } }",
        "stages: { rag_context: { weight: .inf } }",
    ] {
        let c = cfg(&format!(
            "inbound: {{ detectors: {{ policy: {{ {bad} }} }} }}"
        ));
        assert!(
            matches!(WeightedPolicy::new(&c), Err(PolicyError::Options(_))),
            "{bad}"
        );
    }
    for good in [
        "secondary_factor: 0",
        "secondary_factor: 1",
        "min_score: 0",
        "stages: { tool_result: { weight: 0 } }",
        "stages: { rag_context: { weight: 2.5, max_action: alert } }",
    ] {
        let c = cfg(&format!(
            "inbound: {{ detectors: {{ policy: {{ {good} }} }} }}"
        ));
        assert!(WeightedPolicy::new(&c).is_ok(), "{good}");
    }
}
