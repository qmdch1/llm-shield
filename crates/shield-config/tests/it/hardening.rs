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
                "auth: {{ keys: [ {{ id: a, key: other }} ] }}\nadmin: {{ tokens: [ \
                 {{ id: ops, sha256: '{h}', role: auditor, totp_secret_file: /etc/shield/ops.totp }}, \
                 {{ id: lee, sha256: '{upper}' }} ] }}\n"
            ),
            "admin.tokens",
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
