//! `auth.keys[].expires_at` (RFC 3339) accepts and rejects exactly what the
//! chrono based parser did, normalizes to UTC and serializes with the same
//! text (golden values recorded with chrono 0.4.45).

use shield_config::{Config, ConfigError};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn load(expires_at: &str) -> Result<Config, ConfigError> {
    Config::from_yaml_str_with(
        &format!(
            "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth:\n  keys:\n    - id: k1\n      sha256: {SHA}\n      expires_at: {expires_at}\n"
        ),
        |_| None,
    )
}

fn expires_text(cfg: &Config) -> String {
    let y = serde_yaml::to_string(&cfg.auth.keys[0]).unwrap();
    y.lines()
        .find_map(|l| l.strip_prefix("expires_at: "))
        .unwrap_or_else(|| panic!("{y}"))
        .to_string()
}

#[test]
fn expires_at_input_forms_and_text() {
    for (raw, want) in [
        ("2026-12-31T23:59:59Z", "2026-12-31T23:59:59Z"),
        ("'2026-12-31T23:59:59Z'", "2026-12-31T23:59:59Z"),
        ("\"2026-12-31t23:59:59z\"", "2026-12-31T23:59:59Z"),
        ("2027-01-01T08:59:59+09:00", "2026-12-31T23:59:59Z"),
        ("2026-12-31T18:29:59-05:30", "2026-12-31T23:59:59Z"),
        ("2027-01-01T08:59:59+0900", "2026-12-31T23:59:59Z"),
        ("'2026-12-31 23:59:59.5Z'", "2026-12-31T23:59:59.500Z"),
        ("2026-12-31T23:59:59.12Z", "2026-12-31T23:59:59.120Z"),
        ("2026-12-31T23:59:59.1234Z", "2026-12-31T23:59:59.123400Z"),
        (
            "2026-12-31T23:59:59.123456789-00:00",
            "2026-12-31T23:59:59.123456789Z",
        ),
        (
            "2026-12-31T23:59:59.1234567891Z",
            "2026-12-31T23:59:59.123456789Z",
        ),
        ("2026-12-31T23:59:59.000Z", "2026-12-31T23:59:59Z"),
        ("2026-12-31T23:59:59UTC", "2026-12-31T23:59:59Z"),
        ("'2026-1-2T3:4:5Z'", "2026-01-02T03:04:05Z"),
        ("'+10000-01-01T00:00:00Z'", "+10000-01-01T00:00:00Z"),
    ] {
        let cfg = load(raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
        assert_eq!(expires_text(&cfg), want, "{raw}");
    }
    for raw in ["null", "~"] {
        let cfg = load(raw).unwrap();
        assert!(cfg.auth.keys[0].expires_at.is_none());
    }
}

#[test]
fn expires_at_rejections_keep_their_messages() {
    for (raw, want) in [
        ("2026-12-31", "premature end of input"),
        ("2026-12-31T23:59:59", "premature end of input"),
        ("2026-02-30T00:00:00Z", "input is out of range"),
        ("2026-12-31T24:00:00Z", "input is out of range"),
        ("2026-12-31T23:59:59+24:00", "input is out of range"),
        ("2026-12-31T23:59:59Zx", "trailing input"),
        ("tomorrow", "input contains invalid characters"),
        (
            "1767225599",
            "invalid type: integer `1767225599`, expected an RFC 3339 formatted date and time string",
        ),
        (
            "[2026]",
            "invalid type: sequence, expected an RFC 3339 formatted date and time string",
        ),
    ] {
        let err = load(raw).map(|_| ()).unwrap_err().to_string();
        assert_eq!(err, format!("invalid YAML: {want}"), "{raw}");
    }
}
