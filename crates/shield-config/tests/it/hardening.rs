//! Settings that load but do not do what the operator wrote: values that
//! overflow, switch a protection off without a message or make the
//! service misbehave are refused or reported.

use shield_config::{parse_duration, Config, ConfigError};

const MIN: &str =
    "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret-a } ] }\n";

fn load(extra: &str) -> Result<Config, ConfigError> {
    Config::from_yaml_str_with(&format!("{MIN}{extra}"), |_| None)
}

fn errors(extra: &str) -> String {
    match load(extra) {
        Ok(_) => panic!("{extra:?} must be refused"),
        Err(e) => e.to_string(),
    }
}

/// A duration whose seconds do not fit in 64 bits is an error naming the
/// value, never an arithmetic overflow (a panic, or a silently wrapped
/// small duration in a release build).
#[test]
fn durations_that_overflow_are_refused() {
    for bad in [
        "213503982334602d",
        "5124095576030432h",
        "307445734561825861m",
        "18446744073709551616s",
        "18446744073709551616",
    ] {
        let e = parse_duration(bad).expect_err(bad);
        assert!(e.contains(bad), "{bad}: {e}");
    }
    // The largest representable values still parse.
    assert_eq!(
        parse_duration("213503982334601d").unwrap().as_secs(),
        213_503_982_334_601 * 86_400
    );
    assert_eq!(
        parse_duration("18446744073709551615s").unwrap().as_secs(),
        u64::MAX
    );
    let e = errors("auto_block: { window: 213503982334602d }\n");
    assert!(e.contains("213503982334602d"), "{e}");
}

/// A `${...}` problem names the key it is in and never quotes the value:
/// the value may be a secret, and the message goes to the log, the
/// terminal and the reload report.
#[test]
fn interpolation_errors_name_the_key_and_hide_the_value() {
    let cfg = |auth: &str| {
        Config::from_yaml_str_with(
            &format!("upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {auth}\n"),
            |k| (k == "SET").then(|| "v".to_string()),
        )
        .map(|_| ())
        .unwrap_err()
        .to_string()
    };
    let e = cfg("{ keys: [ { id: a, key: secret-a } ], signed_user_secret: 'Xy7-s3cret${oops' }");
    assert!(e.contains("auth.signed_user_secret"), "{e}");
    assert!(!e.contains("s3cret") && !e.contains("oops"), "{e}");

    let e = cfg("{ keys: [ { id: a, key: 'pa${ss w}rd' } ] }");
    assert!(e.contains("auth.keys[0].key"), "{e}");
    assert!(!e.contains("ss w") && !e.contains("rd"), "{e}");

    // An unset variable is named (it is the operator's variable, not the
    // secret), with the key that uses it.
    let e = cfg("{ keys: [ { id: a, key: '${UNSET_TEAM_KEY}' } ] }");
    assert!(e.contains("auth.keys[0].key"), "{e}");
    assert!(e.contains("UNSET_TEAM_KEY"), "{e}");
    assert!(matches!(
        Config::from_yaml_str_with("upstream: { url: '${NOPE}' }\n", |_| None),
        Err(ConfigError::Env(_))
    ));
}

fn sha256_hex(s: &str) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(s.as_bytes()))
}

fn load_with(yaml: &str) -> Result<Config, ConfigError> {
    Config::from_yaml_str_with(
        &format!("upstream: {{ url: 'http://127.0.0.1:1' }}\n{yaml}"),
        |_| None,
    )
}

/// The proxy and the admin API compare a presented secret with every
/// entry and keep the last match: of two entries with one secret, the
/// earlier one is never used (its models, networks, limits, role or
/// second factor silently do not apply). An admin token with the secret
/// of an API key gives every holder of that key the admin API.
#[test]
fn entries_that_share_a_secret_are_refused() {
    let h = sha256_hex("shared-secret");
    let upper = h.to_ascii_uppercase();
    for (yaml, want) in [
        (
            "auth: { keys: [ { id: a, key: shared-secret }, { id: b, key: shared-secret, models: [small] } ] }\n".to_string(),
            "auth.keys",
        ),
        (
            format!("auth: {{ keys: [ {{ id: a, sha256: '{h}' }}, {{ id: b, sha256: '{upper}' }} ] }}\n"),
            "auth.keys",
        ),
        (
            format!("auth: {{ keys: [ {{ id: a, key: shared-secret }}, {{ id: b, sha256: '{h}', enabled: false }} ] }}\n"),
            "auth.keys",
        ),
        (
            format!(
                "auth: {{ keys: [ {{ id: app, key: shared-secret }} ] }}\nadmin: {{ tokens: [ {{ id: ops, sha256: '{h}' }} ] }}\n"
            ),
            "admin.tokens",
        ),
    ] {
        let e = load_with(&yaml).map(|_| ()).expect_err(&yaml).to_string();
        assert!(e.contains(want) && e.contains("same secret"), "{yaml}: {e}");
        assert!(!e.contains(&h) && !e.contains(&upper), "{e}");
    }
    // Two admin tokens with one secret load (the compliance report counts
    // them as one account) with a warning naming the token that is used.
    let c = load_with(&format!(
        "auth: {{ keys: [ {{ id: a, key: other }} ] }}\nadmin: {{ tokens: [ \
         {{ id: ops, sha256: '{h}', role: auditor, totp_secret_file: /etc/shield/ops.totp }}, \
         {{ id: lee, sha256: '{upper}' }} ] }}\n"
    ))
    .unwrap();
    let w: Vec<String> = c
        .warnings()
        .into_iter()
        .filter(|w| w.contains("same secret"))
        .collect();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].contains("admin.tokens") && w[0].contains("\"lee\" is ever matched"),
        "{w:?}"
    );
    assert!(!w[0].contains(&h) && !w[0].contains(&upper), "{w:?}");
    // Distinct secrets load.
    load_with(&format!(
        "auth: {{ keys: [ {{ id: a, key: one }}, {{ id: b, key: two }} ] }}\nadmin: {{ tokens: [ {{ id: ops, sha256: '{}' }}, {{ id: lee, sha256: '{h}' }} ] }}\n",
        sha256_hex("three")
    ))
    .unwrap();
}

/// Auto-block settings that load but never block: a `0s` window keeps no
/// earlier strike or failed login (no threshold above 1 is ever reached),
/// an escalation step of `0s` blocks for no time, and a duration beyond
/// the supported range counts as zero in the block list.
#[test]
fn auto_block_values_that_never_block_are_refused() {
    for (bad, want) in [
        ("auto_block: { window: 0s }\n", "auto_block.window"),
        (
            "auto_block: { window: 200000000000d }\n",
            "auto_block.window",
        ),
        (
            "auto_block: { escalation: [0s, 1h, manual] }\n",
            "auto_block.escalation",
        ),
        (
            "auto_block: { escalation: [10m, 0s] }\n",
            "auto_block.escalation",
        ),
        (
            "auto_block: { escalation: [200000000000d] }\n",
            "auto_block.escalation",
        ),
    ] {
        let e = errors(bad);
        assert!(e.contains(want), "{bad}: {e}");
    }
    let c = load("auto_block: { window: 1s, escalation: [1s, 36500d, manual] }\n").unwrap();
    assert_eq!(c.auto_block.escalation.len(), 3);
    // `strike_dedup_window: 0s` stays the documented "off".
    load("auto_block: { strike_dedup_window: 0s }\n").unwrap();
}

/// `inbound.detector_timeout_ms: 0` gives the normalizer and the cheap
/// detectors a deadline that has passed before they start: every request
/// with text fails inspection (503 with `failure_policy: closed`, and with
/// `open` every request is forwarded uninspected).
#[test]
fn zero_detector_timeout_is_refused() {
    for policy in ["closed", "open"] {
        let e = errors(&format!(
            "failure_policy: {policy}\ninbound: {{ detector_timeout_ms: 0 }}\n"
        ));
        assert!(e.contains("inbound.detector_timeout_ms"), "{e}");
    }
    // A fixed timeout without the per-MiB part stays valid.
    load("inbound: { detector_timeout_ms: 1, detector_timeout_per_mib_ms: 0 }\n").unwrap();
}

fn warned(c: &Config, needle: &str) -> bool {
    c.warnings().iter().any(|w| w.contains(needle))
}

/// Protections that are configured but never count: a section filled in
/// without its `enabled: true`, a classifier whose findings weigh nothing,
/// per-user limits without any source of user identity. Each loads (the
/// configuration may be staged on purpose) and says so in a warning.
#[test]
fn configured_protections_that_never_run_warn() {
    for (yaml, needle) in [
        (
            "inbound: { dlp: { pii: { rrn: block, phone: redact } } }\n",
            "inbound.dlp",
        ),
        (
            "inbound: { dlp: { enabled: false, keywords: [ { id: c, terms: [Confidential], action: block } ] } }\n",
            "inbound.dlp",
        ),
        (
            "guard: { kind: llama_guard, endpoint: 'http://127.0.0.1:8000', failure_policy: closed }\n",
            "guard",
        ),
        (
            "integrity_probe: { models: [llama-3.3-70b], on_failure: block }\n",
            "integrity_probe",
        ),
        (
            "inbound: { detectors: { classifier: { enabled: true, weight: 0 } } }\n",
            "inbound.detectors.classifier",
        ),
        (
            "inbound: { quota: { per_user_daily_tokens: 1000 } }\n",
            "per_user",
        ),
        (
            "inbound: { rate_limit: { per_user_rpm: 10 } }\n",
            "per_user",
        ),
    ] {
        let c = load(yaml).unwrap();
        assert!(warned(&c, needle), "{yaml}: {:?}", c.warnings());
    }
    // Not warned: the defaults, an explicitly enabled section, the
    // example's disabled classifier, per-user limits with a user source.
    for yaml in [
        "",
        "inbound: { dlp: { enabled: false } }\n",
        "inbound: { dlp: { enabled: true, pii: { rrn: block } } }\n",
        "guard: { enabled: false }\n",
        "guard: { enabled: true, endpoint: 'http://127.0.0.1:8000' }\n",
        "integrity_probe: { enabled: false, interval: 30m }\n",
        "inbound: { detectors: { classifier: { enabled: false, weight: 1.2, model: m.onnx } } }\n",
    ] {
        let c = load(yaml).unwrap();
        for needle in [
            "inbound.dlp",
            "guard.",
            "integrity_probe",
            "classifier",
            "per_user",
        ] {
            assert!(!warned(&c, needle), "{yaml}: {:?}", c.warnings());
        }
    }
    let users = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: secret-a } ], signed_user_secret: s3cret }\ninbound: { quota: { per_user_daily_tokens: 1000 } }\n",
        |_| None,
    )
    .unwrap();
    assert!(!warned(&users, "per_user"), "{:?}", users.warnings());
}

/// The in-process classifier (D40) is implemented: an enabled one with a
/// model Shield does not know is refused (it would refuse to start), not
/// warned about; a disabled one is not read.
#[test]
fn enabled_classifier_settings_are_checked() {
    let e = errors(
        "inbound: { detectors: { classifier: { enabled: true, model: m.onnx, threshold: 0.8 } } }\n",
    );
    assert!(
        e.contains("inbound.detectors.classifier.model")
            && e.contains("prompt-injection-guard-small"),
        "{e}"
    );
    let e = errors("inbound: { detectors: { classifier: { enabled: true, max_window: 4 } } }\n");
    assert!(e.contains("max_window"), "{e}");
    let c = load("inbound: { detectors: { classifier: { enabled: true, threshold: 0.9 } } }\n")
        .unwrap();
    assert!(!warned(&c, "classifier"), "{:?}", c.warnings());
}

/// Phrases of the warnings and disabled-component reasons added by these
/// checks: none may appear for the shipped example or snippets.
const NEW_FINDINGS: &[&str] = &[
    "inbound.dlp is configured",
    "guard is configured",
    "integrity_probe is configured",
    "inbound.detectors.classifier",
    "per_user",
    "header_read_timeout_s is 0",
    "body_read_timeout_s is 0",
    "connect_timeout_s is 0",
    "max_headers is 0",
    "http2_max_concurrent_streams is 0",
    "jwt_org_rpm is 0",
    "same address and port",
    "is reserved",
    "empty secret",
    "same secret",
];

fn example_env(k: &str) -> Option<String> {
    Some(format!("value-of-{k}-0123456789"))
}

/// `snippet` merged section by section over a minimal configuration (as
/// the snippets' headers tell operators to do).
fn with_snippet(snippet: &str) -> Config {
    let mut base: serde_yaml::Mapping = serde_yaml::from_str(
        "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: team-a, sha256: '0000000000000000000000000000000000000000000000000000000000000000' } ] }\n",
    )
    .unwrap();
    let snippet: serde_yaml::Mapping = serde_yaml::from_str(snippet).unwrap();
    for (k, v) in snippet {
        match (base.get_mut(&k), v) {
            (Some(serde_yaml::Value::Mapping(b)), serde_yaml::Value::Mapping(s)) => b.extend(s),
            (_, v) => {
                base.insert(k, v);
            }
        }
    }
    let yaml = serde_yaml::to_string(&base).unwrap();
    Config::from_yaml_str_with(&yaml, example_env).expect("snippet loads")
}

#[test]
fn shipped_configurations_raise_none_of_the_new_findings() {
    let mut configs = vec![(
        "example",
        Config::from_yaml_str_with(
            include_str!("../../../../config/shield.example.yaml"),
            example_env,
        )
        .expect("example loads"),
    )];
    for (name, text) in [
        (
            "egress",
            include_str!("../../../../config/snippets/egress.yaml"),
        ),
        (
            "guard",
            include_str!("../../../../config/snippets/guard.yaml"),
        ),
        (
            "proxy",
            include_str!("../../../../config/snippets/proxy.yaml"),
        ),
        (
            "response",
            include_str!("../../../../config/snippets/response.yaml"),
        ),
    ] {
        configs.push((name, with_snippet(text)));
    }
    for (name, c) in &configs {
        let mut found: Vec<String> = c.warnings();
        found.extend(c.disabled_components().into_iter().map(|(_, why)| why));
        for f in &found {
            assert!(!NEW_FINDINGS.iter().any(|n| f.contains(n)), "{name}: {f}");
        }
    }
}

/// Zero values that load but make the service misbehave: they do not mean
/// "off" for these keys. A zero header timeout fails every TLS handshake
/// and every HTTP/1 request whose head is not read at once; a zero body
/// timeout refuses bodies still on their way; a zero connect timeout fails
/// every upstream connection; zero headers or streams refuse every
/// request; a zero JWT organisation rate still lets one request a minute
/// through for all JWT users together.
#[test]
fn zero_values_that_break_the_service_warn() {
    for (yaml, needle) in [
        (
            "inbound: { http: { header_read_timeout_s: 0 } }\n",
            "inbound.http.header_read_timeout_s is 0",
        ),
        (
            "inbound: { http: { body_read_timeout_s: 0 } }\n",
            "inbound.http.body_read_timeout_s is 0",
        ),
        (
            "inbound: { http: { max_headers: 0 } }\n",
            "inbound.http.max_headers is 0",
        ),
        (
            "inbound: { http: { http2_max_concurrent_streams: 0 } }\n",
            "inbound.http.http2_max_concurrent_streams is 0",
        ),
        (
            "inbound: { rate_limit: { jwt_org_rpm: 0 } }\n",
            "inbound.rate_limit.jwt_org_rpm is 0",
        ),
    ] {
        let c = load(yaml).unwrap();
        assert!(warned(&c, needle), "{yaml}: {:?}", c.warnings());
    }
    let c = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1', connect_timeout_s: 0 }\nauth: { required: false }\n",
        |_| None,
    )
    .unwrap();
    assert!(
        warned(&c, "upstream.connect_timeout_s is 0"),
        "{:?}",
        c.warnings()
    );
    // Keys whose 0 is documented as "off" stay silent.
    let c = load(
        "inbound: { http: { max_connections: 0, http2_idle_timeout_s: 0, max_connection_age_s: 0, \
         min_body_rate_bps: 0, http2_max_streams_per_sec: 0 } }\n",
    )
    .unwrap();
    for n in NEW_FINDINGS {
        assert!(!warned(&c, n), "{n}: {:?}", c.warnings());
    }
}

fn disabled(c: &Config, component: &str) -> Option<String> {
    c.disabled_components()
        .into_iter()
        .find(|(name, _)| *name == component)
        .map(|(_, why)| why)
}

/// Listeners that cannot both bind (the same port on the same address, or
/// on an address and the wildcard), and admin token ids the admin API
/// refuses at start: `shield --check` reports the component that will
/// not start instead of passing.
#[test]
fn listener_clashes_and_reserved_admin_ids_are_reported() {
    for yaml in [
        "listen: { api: '127.0.0.1:8443', admin: '127.0.0.1:8443' }\n",
        "listen: { api: '0.0.0.0:8443', admin: '127.0.0.1:8443' }\n",
        "listen: { api: '[::]:8443', admin: '127.0.0.1:8443' }\n",
    ] {
        let c = load(yaml).unwrap();
        let why = disabled(&c, "admin").unwrap_or_else(|| panic!("{yaml}"));
        assert!(why.contains("same address and port"), "{why}");
    }
    for id in ["env", "sso:kim"] {
        let c = load(&format!(
            "listen: {{ admin: '127.0.0.1:9000' }}\nadmin: {{ tokens: [ {{ id: '{id}', sha256: '{}' }} ] }}\n",
            sha256_hex("admin-token-0123456789")
        ))
        .unwrap();
        let why = disabled(&c, "admin").unwrap_or_else(|| panic!("{id}"));
        assert!(
            why.contains("is reserved") && why.contains("NOT started"),
            "{why}"
        );
    }
    let c = load(
        "listen: { api: '127.0.0.1:8443', admin: '127.0.0.1:9000' }\ncluster: { listen: '127.0.0.1:9000', \
         secret_file: /etc/shield/cluster.key, peers: [ { name: b, url: 'https://10.0.0.2:9443' } ] }\n",
    )
    .unwrap();
    let why = disabled(&c, "cluster").expect("cluster");
    assert!(why.contains("same address and port"), "{why}");
    let c = load("listen: { api: '0.0.0.0:8443', egress: '10.0.0.5:8443' }\n").unwrap();
    assert!(warned(&c, "same address and port"), "{:?}", c.warnings());

    // Different ports, or different addresses of one family, are fine.
    for yaml in [
        "listen: { api: '0.0.0.0:8443', admin: '127.0.0.1:9000', egress: '10.0.0.5:3128' }\n",
        "listen: { api: '10.0.0.5:8443', admin: '127.0.0.1:8443' }\n",
        "listen: { api: '0.0.0.0:8443', admin: '[::1]:8443' }\n",
    ] {
        let c = load(yaml).unwrap();
        assert!(disabled(&c, "admin").is_none(), "{yaml}");
        assert!(!warned(&c, "same address and port"), "{yaml}");
    }
    // Without listen.admin the token ids are not looked at here.
    load("admin: { tokens: [ { id: env, sha256: '0000000000000000000000000000000000000000000000000000000000000001' } ] }\n").unwrap();
}

/// A file saved with a UTF-8 byte-order mark (Windows editors) is the
/// same configuration; it was refused as "more than one document".
#[test]
fn a_leading_byte_order_mark_is_ignored() {
    let c = Config::from_yaml_str_with(&format!("\u{feff}{MIN}mode: shadow\n"), |_| None)
        .expect("loads");
    assert_eq!(c.mode, shield_config::Mode::Shadow);
    // Only a leading one: elsewhere it stays part of the text.
    assert!(Config::from_yaml_str_with(&format!("{MIN}\u{feff}mode: shadow\n"), |_| None).is_err());
}

/// Deeply nested flow collections (`[[[[...`) cost the YAML parser time
/// that grows with the square of the depth before it reports its
/// recursion limit (60 000 levels: seconds; a megabyte of brackets:
/// about an hour), on every start, `--check` and reload. They are refused
/// before parsing, with the line.
#[test]
fn deeply_nested_collections_are_refused_quickly() {
    let n = 60_000;
    let deep = format!(
        "{MIN}inbound:\n  detectors:\n    rules:\n      x: {}{}\n",
        "[".repeat(n),
        "]".repeat(n)
    );
    let t = std::time::Instant::now();
    let e = Config::from_yaml_str_with(&deep, |_| None)
        .map(|_| ())
        .unwrap_err()
        .to_string();
    assert!(
        t.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        t.elapsed()
    );
    assert!(e.contains("line 6") && e.contains("nested"), "{e}");
    let deep = format!("{MIN}x: {}{}\n", "{a: ".repeat(n), "}".repeat(n));
    let e = Config::from_yaml_str_with(&deep, |_| None)
        .map(|_| ())
        .unwrap_err()
        .to_string();
    assert!(e.contains("line 3") && e.contains("nested"), "{e}");

    // Brackets inside quoted strings, comments and block scalars are
    // text, not nesting.
    let c = load(&format!(
        "# {open}\ninbound:\n  system_prompt: \"{open} it's \\\" {open}\"\n  server_owned_fields: ['{open}''x', \"{brace}\"]\nadmin:\n  console:\n    notice: |\n      {short}\n",
        open = "[".repeat(3000),
        brace = "{".repeat(3000),
        short = "[".repeat(1500),
    ))
    .expect("loads");
    assert!(c.inbound.system_prompt.unwrap().starts_with("[[["));
}

/// A secret written as a number, a list or a map is refused without
/// repeating it (the error reaches the log and the terminal) and with the
/// key it belongs to.
#[test]
fn secret_values_of_the_wrong_type_are_not_repeated() {
    for (yaml, key) in [
        (
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: 98765432123 } ] }\n",
            "auth.keys[].key",
        ),
        (
            "upstream: { url: 'http://127.0.0.1:1', api_key: 98765432123 }\nauth: { required: false }\n",
            "upstream.api_key",
        ),
        (
            "upstream: { url: 'http://127.0.0.1:1', cache_salt_secret: 98765432123.5 }\nauth: { required: false }\n",
            "upstream.cache_salt_secret",
        ),
        (
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false, signed_user_secret: 98765432123 }\n",
            "auth.signed_user_secret",
        ),
        (
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\nnotify: { targets: [ { url: 'https://x.example', secret: 98765432123 } ] }\n",
            "notify.targets[].secret",
        ),
        (
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\nguard: { api_key: [98765432123] }\n",
            "guard.api_key",
        ),
    ] {
        let e = Config::from_yaml_str_with(yaml, |_| None)
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(!e.contains("98765432123"), "{yaml}: {e}");
        assert!(e.contains(key), "{yaml}: {e}");
    }
    // Strings (quoted numbers included) and null are accepted as before.
    let c = Config::from_yaml_str_with(
        "upstream: { url: 'http://127.0.0.1:1', api_key: '98765432123', cache_salt_secret: null }\nauth: { keys: [ { id: a, key: \"0123\" } ], signed_user_secret: s3cret }\n",
        |_| None,
    )
    .unwrap();
    assert_eq!(c.upstream.api_key.as_deref(), Some("98765432123"));
    assert_eq!(
        c.auth.keys[0].sha256.as_deref(),
        Some(sha256_hex("0123").as_str())
    );
}

/// An empty secret, typically an environment variable that exists but is
/// empty: the user-signature key `""` is known to everybody, so anyone
/// could sign `X-Shield-User` for any user (escape a block, get someone
/// else blocked, use another user's quota). An empty API key or webhook
/// secret never authenticates anything / proves nothing.
#[test]
fn empty_secrets_are_refused_or_reported() {
    let env = |k: &str| (k == "EMPTY").then(String::new);
    let load_env = |yaml: &str| {
        Config::from_yaml_str_with(
            &format!("upstream: {{ url: 'http://127.0.0.1:1' }}\n{yaml}"),
            env,
        )
    };
    for secret in ["'${EMPTY}'", "''", "'  '"] {
        let e = load_env(&format!(
            "auth: {{ keys: [ {{ id: a, key: k }} ], signed_user_secret: {secret} }}\n"
        ))
        .map(|_| ())
        .unwrap_err()
        .to_string();
        assert!(e.contains("auth.signed_user_secret"), "{secret}: {e}");
    }
    let c =
        load_env("auth: { keys: [ { id: a, key: '${EMPTY}' }, { id: b, key: k } ] }\n").unwrap();
    assert!(
        c.warnings()
            .iter()
            .any(|w| w.contains("auth key \"a\"") && w.contains("empty secret")),
        "{:?}",
        c.warnings()
    );
    let c = load_env(
        "auth: { keys: [ { id: a, key: k } ] }\nnotify: { targets: [ { url: 'https://x.example', secret: '${EMPTY}' } ] }\n",
    )
    .unwrap();
    assert!(
        c.warnings()
            .iter()
            .any(|w| w.contains("notify.targets[0].secret") && w.contains("empty secret")),
        "{:?}",
        c.warnings()
    );
}

/// Finding scores are at most 1.0: an `inbound.risk.min_score` above it
/// keeps every finding out of the cumulative risk score, which then never
/// blocks. Checked like the other risk values.
#[test]
fn risk_min_score_out_of_range_is_refused() {
    for bad in ["1.5", "-0.1", ".nan", ".inf"] {
        let e = errors(&format!("inbound: {{ risk: {{ min_score: {bad} }} }}\n"));
        assert!(e.contains("inbound.risk.min_score"), "{bad}: {e}");
    }
    for ok in ["0", "0.5", "1"] {
        load(&format!("inbound: {{ risk: {{ min_score: {ok} }} }}\n")).unwrap();
    }
    // Not checked while the risk tracker is off (like its other values).
    load("inbound: { risk: { enabled: false, min_score: 1.5 } }\n").unwrap();
}

/// `admin.jwt.revoked` entries are matched exactly (after trimming) with
/// the id claim value or, after `jti:`, with the token's `jti`. An entry
/// copied from the audit trail (`sso:kim`) or written with a space after
/// `jti:` never matches, so the token it was meant to shut out keeps
/// working.
#[test]
fn revocation_entries_that_never_match_are_refused() {
    let jwt = |revoked: &str| {
        format!(
            "admin: {{ jwt: {{ issuer: i, audience: [a], jwks_url: 'https://sso.example/jwks', \
             roles: {{ admin: [x] }}, revoked: {revoked} }} }}\n"
        )
    };
    for bad in ["['jti: 3f9c']", "['jti:3f9c ', 'sso:kim']", "[' sso:lee ']"] {
        let e = errors(&jwt(bad));
        assert!(e.contains("admin.jwt.revoked"), "{bad}: {e}");
    }
    let c = load(&jwt("[kim, ' lee ', 'jti:3f9c', ' jti:t-1 ']")).unwrap();
    assert_eq!(c.admin.jwt.unwrap().revoked.len(), 4);
}

/// YAML merge keys (`<<: *anchor`) are not applied by the parser. In a
/// typed section they failed as an unknown field `<<`; in a free-form map
/// (detector settings) they loaded and the merged settings silently did
/// not apply. Both are now one clear error that names where.
#[test]
fn merge_keys_are_refused_with_their_location() {
    for (yaml, at) in [
        (
            "inbound:\n  detectors:\n    rules: &r { enabled: false }\n    structure: { <<: *r, many_shot_max_score: 0.8 }\n",
            "inbound.detectors.structure",
        ),
        (
            "inbound:\n  rate_limit: &rl { per_key_rpm: 5 }\n  quota: { <<: *rl }\n",
            "inbound.quota",
        ),
    ] {
        let e = errors(yaml);
        assert!(e.contains("<<") && e.contains(at), "{yaml}: {e}");
    }
    // Anchors and aliases themselves keep working.
    let c = load("inbound:\n  params: { deny: &d [logit_bias, logprobs] }\nauto_block: { no_strike_rules: *d }\n").unwrap();
    assert_eq!(c.auto_block.no_strike_rules, ["logit_bias", "logprobs"]);
}

/// The proxy looks the signed user header up by name; a value that is not
/// an HTTP header name never matches a header, so no request ever carries
/// a signed user (per-user blocks, quotas and rate limits silently do not
/// apply).
#[test]
fn signed_user_header_must_be_a_header_name() {
    for bad in [
        "'X Shield User'",
        "'X-Shield-User:'",
        "'X-Shield-Üser'",
        "'X-User\\t'",
    ] {
        let e = errors(&format!("auto_block: {{ signed_user_header: {bad} }}\n"));
        assert!(e.contains("auto_block.signed_user_header"), "{bad}: {e}");
    }
    for ok in ["X-Shield-User", "x-app-user", "X_User"] {
        load(&format!("auto_block: {{ signed_user_header: {ok} }}\n")).unwrap();
    }
}

/// Counts that become tokio semaphores or channels panic above
/// 2^61 - 1 (at start), and timeouts that are added to the current
/// instant overflow it near `u64::MAX` seconds (a panic on every
/// request). Such values are refused; the largest workable ones load.
#[test]
fn values_that_overflow_at_runtime_are_refused() {
    const MAX_COUNT: u64 = (usize::MAX >> 3) as u64;
    const MAX_SECS: u64 = (i64::MAX / 2) as u64;
    for key in [
        "inbound: { http: { max_concurrent_requests: N } }",
        "admin: { max_connections: N }",
        "listen: { egress: '127.0.0.1:3128' }\negress: { max_tunnels: N }",
        "history: { queue_size: N }",
        "guard: { enabled: true, endpoint: 'http://127.0.0.1:8000', max_concurrency: N }",
    ] {
        let e = errors(&format!(
            "{}\n",
            key.replace('N', &(MAX_COUNT + 1).to_string())
        ));
        assert!(e.contains("too large"), "{key}: {e}");
        load(&format!("{}\n", key.replace('N', &MAX_COUNT.to_string()))).unwrap();
    }
    for key in [
        "inbound: { http: { header_read_timeout_s: N } }",
        "inbound: { http: { body_read_timeout_s: N } }",
    ] {
        let e = errors(&format!("{}\n", key.replace('N', &u64::MAX.to_string())));
        assert!(e.contains("too large"), "{key}: {e}");
        load(&format!("{}\n", key.replace('N', &MAX_SECS.to_string()))).unwrap();
    }
    for key in [
        "timeout_s",
        "connect_timeout_s",
        "idle_timeout_s",
        "max_stream_s",
        "max_response_s",
    ] {
        let up = |n: u64| {
            Config::from_yaml_str_with(
                &format!("upstream: {{ url: 'http://127.0.0.1:1', {key}: {n} }}\nauth: {{ required: false }}\n"),
                |_| None,
            )
        };
        let e = up(u64::MAX).map(|_| ()).unwrap_err().to_string();
        assert!(
            e.contains(&format!("upstream.{key}")) && e.contains("too large"),
            "{e}"
        );
        up(MAX_SECS).unwrap();
    }
}

/// URLs carry secrets (a webhook path is the webhook's credential, user
/// info may hold a password): a URL that fails validation is described by
/// its key and scheme, never repeated.
#[test]
fn url_errors_do_not_repeat_the_url() {
    for (yaml, key) in [
        (
            "upstream: { url: 'htp://user:hunter2@model.corp/v1' }\nauth: { required: false }\n",
            "upstream.url",
        ),
        (
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\nnotify: { targets: [ { url: 'htps://hooks.slack.com/services/T0/B0/hunter2' } ] }\n",
            "notify.targets[0].url",
        ),
        (
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\nnotify: { admin_base_url: 'admin.corp/hunter2' }\n",
            "notify.admin_base_url",
        ),
        (
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: k } ], jwt: { issuer: i, audience: [a], key: a, jwks_url: 'http://u:hunter2@idp.corp/jwks' } }\n",
            "auth.jwt.jwks_url",
        ),
        (
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\nadmin: { jwt: { issuer: i, audience: [a], roles: { admin: [x] }, jwks_url: 'http://u:hunter2@idp.corp/jwks' } }\n",
            "admin.jwt.jwks_url",
        ),
        (
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\ncluster: { listen: '127.0.0.1:9443', secret_file: /etc/shield/c.key, peers: [ { name: b, url: 'http://u:hunter2@10.0.0.2:9443' } ] }\n",
            "cluster.peers[0].url",
        ),
    ] {
        let e = Config::from_yaml_str_with(yaml, |_| None)
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(e.contains(key), "{yaml}: {e}");
        assert!(!e.contains("hunter2"), "{yaml}: {e}");
    }
}
