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
