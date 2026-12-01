use super::*;

fn example_env(k: &str) -> Option<String> {
    match k {
        "UPSTREAM_API_KEY" | "RND_TEAM_KEY" | "SHIELD_USER_HMAC_SECRET" | "SOC_HOOK_SECRET" => {
            Some(format!("value-of-{k}"))
        }
        _ => None,
    }
}

#[test]
fn example_config_parses() {
    let text = include_str!("../../../config/shield.example.yaml");
    let cfg = Config::from_yaml_str_with(text, example_env).expect("example config must load");
    assert_eq!(cfg.mode, Mode::Enforce);
    assert_eq!(cfg.inbound.allowed_paths.len(), 4);
    assert_eq!(cfg.auth.keys.len(), 2);
    // plaintext key hashed and dropped
    let rnd = &cfg.auth.keys[1];
    assert!(rnd.key.is_none());
    assert_eq!(rnd.sha256.as_ref().unwrap().len(), 64);
    assert!(rnd.allows_model("llama-3.3-70b"));
    assert!(!rnd.allows_model("other"));
    assert_eq!(cfg.auto_block.escalation.len(), 4);
    assert_eq!(cfg.auto_block.escalation[3], EscalationStep::Manual);
    assert_eq!(cfg.response_dlp.pii.get("card"), Some(&DlpAction::Block));
    assert_eq!(
        cfg.notify.targets[1].secret.as_deref(),
        Some("value-of-SOC_HOOK_SECRET")
    );
    let rules = &cfg.inbound.detectors["rules"];
    #[derive(serde::Deserialize)]
    struct RulesSettings {
        files: Vec<String>,
    }
    let s: RulesSettings = rules.settings().unwrap();
    assert_eq!(s.files.len(), 2);
    assert!(cfg.tls.as_ref().unwrap().enabled);
}

#[test]
fn missing_env_var_fails() {
    let text = include_str!("../../../config/shield.example.yaml");
    let err = Config::from_yaml_str_with(text, |_| None).unwrap_err();
    assert!(matches!(err, ConfigError::Env(_)), "{err}");
}

#[test]
fn minimal_config_with_defaults() {
    let cfg = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n",
        |_| None,
    )
    .unwrap();
    assert_eq!(cfg.inbound.max_body_kb, 512);
    assert_eq!(cfg.inbound.params.deny.len(), 3);
    assert!(cfg.tls.is_none());
}

#[test]
fn unknown_field_rejected() {
    let err = Config::from_yaml_str_with(
        "upstream: { url: 'http://x', bogus: 1 }\nauth: { required: false }\n",
        |_| None,
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::Yaml(_)));
}

#[test]
fn validation_errors_collected() {
    let err = Config::from_yaml_str_with(
        "upstream: { url: 'ftp://x' }\ninbound: { allowed_paths: ['/admin'], thresholds: { alert: 0.9, block: 0.5, quarantine: 0.95 } }\n",
        |_| None,
    )
    .unwrap_err();
    let ConfigError::Invalid(errs) = err else {
        panic!("expected validation error")
    };
    assert!(errs.len() >= 4, "{errs:?}");
}

#[test]
fn interpolation_rules() {
    let look = |k: &str| (k == "A").then(|| "1".to_string());
    assert_eq!(interpolate_env("x${A}y", &look).unwrap(), "x1y");
    assert_eq!(interpolate_env("$$x", &look).unwrap(), "$x");
    assert_eq!(interpolate_env("a$b", &look).unwrap(), "a$b");
    assert!(interpolate_env("${B}", &look).is_err());
    assert!(interpolate_env("${A", &look).is_err());
}

#[test]
fn durations() {
    assert_eq!(parse_duration("10m").unwrap().as_secs(), 600);
    assert_eq!(parse_duration("24h").unwrap().as_secs(), 86400);
    assert!(parse_duration("5x").is_err());
}
