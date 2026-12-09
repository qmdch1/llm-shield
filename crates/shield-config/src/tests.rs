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
    // Defaults changed (production robustness): 512 KiB -> 8 MiB body,
    // `logprobs` / `top_logprobs` no longer denied (only `logit_bias`).
    assert_eq!(cfg.inbound.max_body_kb, 8192);
    assert_eq!(cfg.inbound.params.deny, ["logit_bias"]);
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

const MIN: &str = "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\n";

#[test]
fn integrity_probe_defaults() {
    let cfg = Config::from_yaml_str_with(MIN, |_| None).unwrap();
    let ip = &cfg.integrity_probe;
    // Off by default; when on, only listed models, relative drop, alert.
    assert!(!ip.enabled);
    assert!(!ip.discover);
    assert_eq!(ip.interval.0.as_secs(), 1800);
    assert_eq!(ip.initial_delay.0.as_secs(), 10);
    assert_eq!(ip.timeout.0.as_secs(), 30);
    assert!(ip.models.is_empty() && ip.expected_models.is_empty());
    assert!(ip.prompts_file.is_none());
    assert_eq!(ip.min_refusal_rate, 0.0);
    assert_eq!(ip.max_drop, 0.3);
    assert_eq!(ip.max_tokens, 96);
    assert_eq!(ip.on_failure, IntegrityAction::Alert);
}

#[test]
fn integrity_probe_parses() {
    let yaml = format!(
        "{MIN}integrity_probe:\n  interval: 1h\n  initial_delay: 0s\n  models: [a, b]\n  \
         expected_models: [a, b, c]\n  prompts_file: /etc/shield/probes.txt\n  \
         min_refusal_rate: 0.9\n  max_drop: 0.2\n  max_tokens: 64\n  timeout: 10s\n  on_failure: block\n"
    );
    let cfg = Config::from_yaml_str_with(&yaml, |_| None).unwrap();
    let ip = &cfg.integrity_probe;
    assert_eq!(ip.interval.0.as_secs(), 3600);
    assert_eq!(ip.models, ["a", "b"]);
    assert_eq!(ip.expected_models.len(), 3);
    assert_eq!(ip.on_failure, IntegrityAction::Block);
    assert_eq!(ip.max_tokens, 64);
}

#[test]
fn integrity_probe_validation() {
    for bad in [
        "integrity_probe: { min_refusal_rate: 1.5 }",
        "integrity_probe: { max_drop: -0.1 }",
        "integrity_probe: { interval: 30s }",
        "integrity_probe: { max_tokens: 0 }",
        "integrity_probe: { models: [''] }",
    ] {
        let err = Config::from_yaml_str_with(&format!("{MIN}{bad}\n"), |_| None).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(_)), "{bad}: {err}");
    }
    let err =
        Config::from_yaml_str_with(&format!("{MIN}integrity_probe: {{ bogus: 1 }}\n"), |_| None)
            .unwrap_err();
    assert!(matches!(err, ConfigError::Yaml(_)));
    let err = Config::from_yaml_str_with(
        &format!("{MIN}integrity_probe: {{ on_failure: kill }}\n"),
        |_| None,
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::Yaml(_)));
}

#[test]
fn llama_cpp_runtime_steering_fields_are_server_owned() {
    let cfg = Config::from_yaml_str_with(MIN, |_| None).unwrap();
    let owned = &cfg.inbound.server_owned_fields;
    assert!(field_matches(owned, "lora"));
    assert!(field_matches(owned, "control_vectors"));
    assert!(!field_matches(owned, "loras"));
}

/// `config/snippets/proxy.yaml` (merged into the example by hand) must
/// stay loadable on top of a minimal config.
#[test]
fn proxy_snippet_parses() {
    let text = include_str!("../../../config/snippets/proxy.yaml");
    let mut snippet: serde_yaml::Mapping = serde_yaml::from_str(text).unwrap();
    let mut base: serde_yaml::Mapping = serde_yaml::from_str(MIN).unwrap();
    for (k, v) in std::mem::take(&mut snippet) {
        match (base.get_mut(&k), v) {
            (Some(serde_yaml::Value::Mapping(b)), serde_yaml::Value::Mapping(s)) => b.extend(s),
            (_, v) => {
                base.insert(k, v);
            }
        }
    }
    // The JWT policy key must exist.
    let auth = base
        .get_mut("auth")
        .and_then(serde_yaml::Value::as_mapping_mut)
        .unwrap();
    auth.insert(
        "keys".into(),
        serde_yaml::from_str("[{id: team-a, sha256: '0000000000000000000000000000000000000000000000000000000000000000'}]").unwrap(),
    );
    let yaml = serde_yaml::to_string(&base).unwrap();
    let cfg = Config::from_yaml_str_with(&yaml, |k| Some(format!("value-of-{k}-0123456789")))
        .expect("snippet must load");
    assert_eq!(cfg.upstream.cache_isolation, CacheIsolation::Off);
}

#[test]
fn cache_isolation_config() {
    let cfg = Config::from_yaml_str_with(
        "auth: { required: false }\nupstream:\n  url: http://127.0.0.1:8000\n  cache_isolation: per_user\n",
        |_| None,
    )
    .unwrap();
    assert_eq!(cfg.upstream.cache_isolation, CacheIsolation::PerUser);
    let w = cfg.warnings().join("\n");
    assert!(w.contains("cache_isolation") && w.contains("cache_salt_secret"));
    let err = Config::from_yaml_str_with(
        "auth: { required: false }\nupstream:\n  url: http://127.0.0.1:8000\n  cache_isolation: per_key\n  cache_salt_secret: short\n",
        |_| None,
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::Invalid(_)));
}

#[test]
fn mtls_keys_require_client_ca() {
    let base = "auth: { required: false }\nupstream: { url: 'http://127.0.0.1:1' }\ntls:\n  cert: c.pem\n  key: k.pem\n";
    for bad in [
        "  client_auth: optional\n",
        "  client_allowed_identities: [a]\n",
        "  client_identity_as_user: true\n",
        "  client_ca: ca.pem\n  client_allowed_identities: ['']\n",
    ] {
        let err = Config::from_yaml_str_with(&format!("{base}{bad}"), |_| None).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(_)), "{bad}: {err}");
    }
    let cfg = Config::from_yaml_str_with(
        &format!("{base}  client_ca: ca.pem\n  client_auth: optional\n  client_allowed_identities: [a]\n"),
        |_| None,
    )
    .unwrap();
    assert_eq!(
        cfg.tls.as_ref().unwrap().client_auth,
        ClientAuthMode::Optional
    );
    assert!(cfg
        .warnings()
        .iter()
        .any(|w| w.contains("client_auth is optional")));
}

#[test]
fn jwt_config_validation() {
    let base = |jwt: &str| {
        format!(
            "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth:\n  keys: [{{id: k, key: x}}]\n  jwt:\n    issuer: i\n    audience: [a]\n    key: k\n{jwt}"
        )
    };
    let cfg =
        Config::from_yaml_str_with(&base("    jwks_url: https://idp/jwks\n"), |_| None).unwrap();
    let jwt = cfg.auth.jwt.unwrap();
    assert_eq!(jwt.user_claim, "sub");
    assert_eq!(
        jwt.algorithms,
        vec![
            JwtAlgorithm::RS256,
            JwtAlgorithm::ES256,
            JwtAlgorithm::EdDSA
        ]
    );
    Config::from_yaml_str_with(&base("    jwks_url: http://127.0.0.1:9/jwks\n"), |_| None).unwrap();
    for bad in [
        "",                                // no key source
        "    jwks_url: http://idp/jwks\n", // plaintext, not loopback
        "    jwks_url: https://idp/jwks\n    public_keys: [k.pem]\n",
        "    public_keys: [k.pem]\n    algorithms: []\n",
        "    public_keys: [k.pem]\n    leeway_s: 3600\n",
        "    public_keys: [k.pem]\n    jwks_refresh_s: 1\n",
    ] {
        let err = Config::from_yaml_str_with(&base(bad), |_| None).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(_)), "{bad:?}: {err}");
    }
    // HMAC / none are not even parseable.
    for alg in ["HS256", "none"] {
        let err = Config::from_yaml_str_with(
            &base(&format!(
                "    public_keys: [k.pem]\n    algorithms: [{alg}]\n"
            )),
            |_| None,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Yaml(_)), "{alg}");
    }
    // Unknown policy key.
    let err = Config::from_yaml_str_with(
        &base("    public_keys: [k.pem]\n").replace("key: k\n", "key: nope\n"),
        |_| None,
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::Invalid(_)));
}

#[test]
fn inbound_action_and_notify_format() {
    let base = "upstream: { url: \"http://127.0.0.1:8000\" }\nauth: { required: false }\n";
    let cfg = Config::from_yaml_str_with(base, |_| None).unwrap();
    assert_eq!(cfg.inbound.action, InboundAction::Block);
    for (v, want) in [
        ("block", InboundAction::Block),
        ("alert", InboundAction::Alert),
        ("off", InboundAction::Off),
    ] {
        let cfg =
            Config::from_yaml_str_with(&format!("{base}inbound: {{ action: {v} }}\n"), |_| None)
                .unwrap();
        assert_eq!(cfg.inbound.action, want);
    }
    assert!(
        Config::from_yaml_str_with(&format!("{base}inbound: {{ action: maybe }}\n"), |_| None)
            .is_err()
    );

    let cfg = Config::from_yaml_str_with(
        &format!(
            "{base}notify:\n  targets:\n    - url: https://hooks.slack.com/services/T/B/x\n    - url: https://hook.example/a\n    - url: https://hook.example/b\n      format: slack\n"
        ),
        |_| None,
    )
    .unwrap();
    let f: Vec<_> = cfg
        .notify
        .targets
        .iter()
        .map(|t| t.effective_format())
        .collect();
    assert_eq!(
        f,
        [
            NotifyFormat::Slack,
            NotifyFormat::Generic,
            NotifyFormat::Slack
        ]
    );
    assert_eq!(
        NotifyFormat::for_url("https://HOOKS.slack.com:443/x"),
        NotifyFormat::Slack
    );
    assert_eq!(
        NotifyFormat::for_url("https://hooks.slack.com.evil.example/x"),
        NotifyFormat::Generic
    );
}

/// ING-1: a catch-all trusted proxy lets any client forge its IP.
#[test]
fn trusted_proxies_catch_all_rejected() {
    for net in ["0.0.0.0/0", "::/0"] {
        let yaml = format!(
            "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\nauto_block: {{ trusted_proxies: ['{net}'] }}\n"
        );
        let err = Config::from_yaml_str_with(&yaml, |_| None).unwrap_err();
        assert!(err.to_string().contains("trusted_proxies"), "{err}");
    }
    let ok = "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\nauto_block: { trusted_proxies: ['10.0.0.0/8'] }\n";
    Config::from_yaml_str_with(ok, |_| None).unwrap();
}

/// ING-4: optional auth with keys configured warns that RBAC is skippable.
#[test]
fn optional_auth_with_keys_warns() {
    let cfg = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false, keys: [ { id: a, key: secret } ] }\n",
        |_| None,
    )
    .unwrap();
    assert!(cfg
        .warnings()
        .iter()
        .any(|w| w.contains("skip per-key RBAC")));
    let cfg = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n",
        |_| None,
    )
    .unwrap();
    assert!(!cfg
        .warnings()
        .iter()
        .any(|w| w.contains("skip per-key RBAC")));
}

/// D45/D75: `inbound.risk` defaults and validation.
#[test]
fn inbound_risk_defaults_and_validation() {
    let base =
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n";
    let cfg = Config::from_yaml_str_with(base, |_| None).unwrap();
    let r = &cfg.inbound.risk;
    assert!(r.enabled && r.oracle);
    assert_eq!(r.window.0, std::time::Duration::from_secs(1800));
    assert_eq!(r.block_threshold, 2.5);
    assert_eq!(r.oracle_similarity, 0.6);
    assert_eq!((r.oracle_min_matches, r.oracle_ring), (3, 8));
    assert_eq!(r.max_principals, 100_000);
    let ok = format!(
        "{base}inbound: {{ risk: {{ window: 10m, block_threshold: 4, oracle: false }} }}\n"
    );
    let cfg = Config::from_yaml_str_with(&ok, |_| None).unwrap();
    assert_eq!(cfg.inbound.risk.window.0.as_secs(), 600);
    for bad in [
        "window: 0s",
        "block_threshold: 0",
        "oracle_similarity: 1.5",
        "oracle_min_matches: 0",
        "{ oracle_min_matches: 9, oracle_ring: 8 }",
        "oracle_ring: 100",
        "max_principals: 0",
    ] {
        let inner = if bad.starts_with('{') {
            bad.to_string()
        } else {
            format!("{{ {bad} }}")
        };
        let yaml = format!("{base}inbound: {{ risk: {inner} }}\n");
        let err = Config::from_yaml_str_with(&yaml, |_| None).unwrap_err();
        assert!(err.to_string().contains("inbound.risk"), "{bad}: {err}");
    }
    // Disabled sections are not validated.
    let off = format!("{base}inbound: {{ risk: {{ enabled: false, max_principals: 0 }} }}\n");
    Config::from_yaml_str_with(&off, |_| None).unwrap();
}

#[test]
fn per_user_rate_and_quota() {
    let base =
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n";
    let cfg = Config::from_yaml_str_with(base, |_| None).unwrap();
    // Default per_key_rpm changed 60 -> 600; per-user stays half of it.
    assert_eq!(
        cfg.inbound.rate_limit.user_rpm(),
        300,
        "half of per_key_rpm"
    );
    assert_eq!(cfg.inbound.quota.per_user_daily_tokens, None);
    let y = format!("{base}inbound: {{ rate_limit: {{ per_key_rpm: 1, per_user_rpm: 5 }} }}\n");
    let cfg = Config::from_yaml_str_with(&y, |_| None).unwrap();
    assert_eq!(cfg.inbound.rate_limit.user_rpm(), 5);
    let y = format!("{base}inbound: {{ rate_limit: {{ per_key_rpm: 1 }} }}\n");
    let cfg = Config::from_yaml_str_with(&y, |_| None).unwrap();
    assert_eq!(cfg.inbound.rate_limit.user_rpm(), 1);
    for bad in [
        "rate_limit: { per_user_rpm: 0 }",
        "quota: { per_user_daily_tokens: 0 }",
    ] {
        let y = format!("{base}inbound: {{ {bad} }}\n");
        assert!(Config::from_yaml_str_with(&y, |_| None).is_err(), "{bad}");
    }
}

#[test]
fn kernel_drop_ipset_names_are_validated() {
    let cfg = |ab: &str| {
        Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\nauto_block: {{ kernel_drop: {ab} }}\n"
            ),
            |_| None,
        )
    };
    for ok in [
        "{ enabled: true }",
        "{ enabled: true, ipset: 'inet filter blocked' }",
        "{ enabled: true, ipset: 'ip6 shield _b6' }",
        // Disabled: not checked.
        "{ enabled: false, ipset: 'x; rm -rf /' }",
    ] {
        let c = cfg(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        assert!(!c.warnings().iter().any(|w| w.contains("not implemented")));
        assert!(c.disabled_components().is_empty(), "{ok}");
    }
    // A bad name loads (0.1.0 accepted any value) but disables kernel_drop.
    let disabled = |ab: &str| {
        let c = cfg(ab).unwrap_or_else(|e| panic!("{ab}: {e}"));
        c.disabled_components()
            .into_iter()
            .find(|(what, _)| *what == "kernel_drop")
            .map(|(_, why)| why)
    };
    for bad in [
        "{ enabled: true, ipset: 'x;y' }",
        "{ enabled: true, ipset: '1set' }",
        "{ enabled: true, ipset: 'bridge t s' }",
        "{ enabled: true, ipset: 'inet t' }",
        "{ enabled: true, ipset: '' }",
    ] {
        let why = disabled(bad).unwrap_or_else(|| panic!("{bad}: not disabled"));
        assert!(why.contains("kernel_drop.ipset"), "{bad}: {why}");
    }
    let long = format!("{{ enabled: true, ipset: '{}' }}", "s".repeat(64));
    assert!(
        disabled(&long).is_some(),
        "IPv6 set name would exceed 64 chars"
    );
    let w = cfg("{ enabled: true, after_level: 1 }").unwrap().warnings();
    assert!(w.iter().any(|w| w.contains("after_level")), "{w:?}");
}

#[test]
fn media_inspection_settings_defaults_and_validation() {
    let base =
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n";
    let load = |extra: &str| Config::from_yaml_str_with(&format!("{base}{extra}"), |_| None);
    let cfg = load("").unwrap();
    let m = &cfg.inbound.media;
    assert!(m.enabled());
    assert_eq!(m.max_items, 16);
    let i = &m.inspect;
    assert_eq!(
        i.languages,
        [
            MediaOcrLanguage::Korean,
            MediaOcrLanguage::English,
            MediaOcrLanguage::Chinese,
            MediaOcrLanguage::Japanese
        ]
    );
    assert_eq!((i.ocr_threads, i.effective_ocr_threads()), (0, 4));
    assert_eq!((i.max_side, i.max_frames, i.jpeg_quality), (1568, 16, 90));
    assert_eq!(i.reencode, MediaReencode::Jpeg);
    assert_eq!(i.cache_mb, 256);
    assert_eq!(i.queue_wait_ms, 5000);
    assert_eq!(
        (
            i.deadline_s.image,
            i.deadline_s.audio,
            i.deadline_s.document
        ),
        (20, 60, 30)
    );
    assert!((1..=4).contains(&i.effective_concurrency()));
    let a = &i.audio;
    assert!(a.enabled);
    assert_eq!(a.model, MediaSpeechModel::WhisperSmall);
    assert_eq!(a.max_duration_s, 120);
    assert!((1..=2).contains(&a.effective_concurrency()));
    assert!((1..=4).contains(&a.effective_threads()));
    assert!(cfg
        .warnings()
        .iter()
        .all(|w| !w.contains("allowed_url_hosts")));

    let cfg = load(
        "inbound: { media: { inspect: { concurrency: 3, reencode: png, languages: [english], \
         deadline_s: { image: 5 }, models_dir: /opt/m } } }\n",
    )
    .unwrap();
    let i = &cfg.inbound.media.inspect;
    assert_eq!(i.effective_concurrency(), 3);
    assert_eq!(i.languages, [MediaOcrLanguage::English]);
    assert_eq!(i.reencode, MediaReencode::Png);
    assert_eq!(i.deadline_s.image, 5);
    assert_eq!(i.deadline_s.audio, 60);
    assert_eq!(cfg.media_models_dir(), std::path::PathBuf::from("/opt/m"));

    let cfg = load(
        "inbound: { media: { inspect: { languages: [korean, japanese], ocr_threads: 1 } } }\n",
    )
    .unwrap();
    let i = &cfg.inbound.media.inspect;
    assert_eq!(
        i.languages,
        [MediaOcrLanguage::Korean, MediaOcrLanguage::Japanese]
    );
    assert_eq!(i.effective_ocr_threads(), 1);

    let cfg = load(
        "inbound: { media: { inspect: { audio: { enabled: false, model: whisper-base, \
         concurrency: 3, threads: 2, max_duration_s: 30 } } } }\n",
    )
    .unwrap();
    let a = &cfg.inbound.media.inspect.audio;
    assert!(!a.enabled);
    assert_eq!(a.model, MediaSpeechModel::WhisperBase);
    assert_eq!((a.effective_concurrency(), a.effective_threads()), (3, 2));
    assert_eq!(a.max_duration_s, 30);

    for bad in [
        "{ inspect: { audio: { model: whisper-large } } }",
        "{ inspect: { audio: { max_duration_s: 0 } } }",
        "{ inspect: { audio: { concurrency: 100 } } }",
        "{ inspect: { audio: { nope: 1 } } }",
        "{ allow_uninspected: [image] }",
        "{ inspect: { max_side: 10 } }",
        "{ inspect: { jpeg_quality: 20 } }",
        "{ inspect: { languages: [] } }",
        "{ inspect: { languages: [klingon] } }",
        "{ inspect: { ocr_threads: 65 } }",
        "{ inspect: { deadline_s: { audio: 0 } } }",
        "{ inspect: { concurrency: 1000 } }",
        "{ inspect: { nope: 1 } }",
    ] {
        let e = load(&format!("inbound: {{ media: {bad} }}\n"))
            .expect_err(bad)
            .to_string();
        if bad.contains("allow_uninspected") {
            assert!(e.contains("always inspected"), "{e}");
        }
    }
    // Remote URL hosts are accepted for compatibility, ignored with a warning.
    let cfg = load("inbound: { media: { allowed_url_hosts: [img.example.com] } }\n").unwrap();
    assert!(
        cfg.warnings()
            .iter()
            .any(|w| w.contains("allowed_url_hosts is ignored")),
        "{:?}",
        cfg.warnings()
    );
}

/// The opt-in OCR scripts parse by name, keep their order, and an unknown
/// name names every accepted value.
#[test]
fn media_ocr_languages_opt_in_scripts() {
    let base =
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n";
    let load = |langs: &str| {
        Config::from_yaml_str_with(
            &format!("{base}inbound: {{ media: {{ inspect: {{ languages: [{langs}] }} }} }}\n"),
            |_| None,
        )
    };
    let all: Vec<&str> = MediaOcrLanguage::ALL.iter().map(|l| l.as_str()).collect();
    assert_eq!(
        all,
        [
            "korean",
            "english",
            "chinese",
            "japanese",
            "latin",
            "cyrillic",
            "arabic",
            "devanagari",
            "thai",
            "greek",
            "tamil",
            "telugu"
        ]
    );
    let cfg = load(&all.join(", ")).unwrap();
    assert_eq!(cfg.inbound.media.inspect.languages, MediaOcrLanguage::ALL);
    let cfg = load("korean, english, chinese, japanese, cyrillic, arabic").unwrap();
    assert_eq!(
        cfg.inbound.media.inspect.languages[4..],
        [MediaOcrLanguage::Cyrillic, MediaOcrLanguage::Arabic]
    );
    // One script alone is a valid set.
    for l in MediaOcrLanguage::ALL {
        let cfg = load(l.as_str()).unwrap();
        assert_eq!(cfg.inbound.media.inspect.languages, [l]);
        // Serialisation uses the same names.
        assert_eq!(
            serde_yaml::to_string(&l).unwrap().trim(),
            l.as_str(),
            "{l:?}"
        );
    }
    for bad in ["russian", "Cyrillic", "arabic-script", "farsi"] {
        let e = load(bad).expect_err(bad).to_string();
        assert!(e.contains("cyrillic") && e.contains("telugu"), "{bad}: {e}");
    }
    // The default set is unchanged.
    let cfg = Config::from_yaml_str_with(base, |_| None).unwrap();
    assert_eq!(
        cfg.inbound.media.inspect.languages,
        MediaOcrLanguage::ALL[..4]
    );
}

#[test]
fn media_models_dir_follows_config_env_and_history() {
    let base =
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret } ] }\n";
    let load =
        |extra: &str| Config::from_yaml_str_with(&format!("{base}{extra}"), |_| None).unwrap();
    let p = std::path::PathBuf::from;
    let cfg = load("history: { url: 'sqlite:///var/lib/x/history.db' }\n");
    assert_eq!(cfg.media_models_dir_with(None), p("/var/lib/x/models"));
    assert_eq!(cfg.media_models_dir_with(Some(p("/env/m"))), p("/env/m"));
    let cfg = load("history: { url: 'sqlite::memory:' }\n");
    assert_eq!(cfg.media_models_dir_with(None), p("/var/lib/shield/models"));
    let cfg = load("history: { url: 'sqlite://h.db' }\n");
    assert_eq!(cfg.media_models_dir_with(None), p("./models"));
    let cfg = load(
        "history: { url: 'sqlite:///var/lib/x/history.db' }\ninbound: { media: { inspect: { models_dir: /m } } }\n",
    );
    assert_eq!(cfg.media_models_dir_with(Some(p("/env/m"))), p("/m"));
}
