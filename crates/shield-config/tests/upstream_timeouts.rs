//! `upstream` timing / size keys and the `stream` keepalive / client stall
//! keys: 0.1.0 configs keep loading with the new defaults, new keys are
//! read and checked.

use shield_config::{Config, ConfigError, StreamConfig};

const AUTH: &str = "auth: { required: false }\n";

fn load(upstream: &str, extra: &str) -> Result<Config, ConfigError> {
    Config::from_yaml_str_with(
        &format!("upstream:\n  url: 'http://127.0.0.1:1'\n{upstream}{AUTH}{extra}"),
        |_| None,
    )
}

#[test]
fn released_config_keeps_loading_with_defaults() {
    // The 0.1.0 example's upstream section.
    let cfg = load(
        "  timeout_s: 120\n  connect_timeout_s: 5\n  require_request_id_echo: false\n  cache_isolation: off\n",
        "",
    )
    .expect("loads");
    let u = &cfg.upstream;
    assert_eq!((u.timeout_s, u.connect_timeout_s), (120, 5));
    assert_eq!(u.idle_timeout_s, 300);
    assert_eq!(u.max_stream_s, 0);
    assert_eq!(u.max_response_s, 1800);
    assert_eq!(u.max_response_mb, 64);
    assert_eq!(u.max_buffered_response_mb, 512);
    assert!(u.validate().is_empty());
    assert_eq!(cfg.stream.keepalive_s, 15);
    assert_eq!(cfg.stream.client_stall_s, 120);
    let d = StreamConfig::default();
    assert_eq!((d.keepalive_s, d.client_stall_s), (15, 120));
}

#[test]
fn new_keys_are_read() {
    let cfg = load(
        "  idle_timeout_s: 60\n  max_stream_s: 3600\n  max_response_s: 0\n  max_response_mb: 128\n  max_buffered_response_mb: 0\n",
        "stream: { keepalive_s: 0, client_stall_s: 30 }\n",
    )
    .unwrap();
    let u = &cfg.upstream;
    assert_eq!(
        (u.idle_timeout_s, u.max_stream_s, u.max_response_s),
        (60, 3600, 0)
    );
    assert_eq!((u.max_response_mb, u.max_buffered_response_mb), (128, 0));
    assert_eq!((cfg.stream.keepalive_s, cfg.stream.client_stall_s), (0, 30));
}

#[test]
fn out_of_range_values_are_reported() {
    for stream in [
        "stream: { keepalive_s: 3601 }\n",
        "stream: { client_stall_s: 86401 }\n",
    ] {
        assert!(
            matches!(load("", stream), Err(ConfigError::Invalid(_))),
            "{stream}"
        );
    }
    // The upstream section's own checks are part of loading.
    match load("  max_response_mb: 0\n", "") {
        Err(ConfigError::Invalid(e)) => {
            assert!(e.iter().any(|m| m.contains("max_response_mb")), "{e:?}")
        }
        other => panic!(
            "max_response_mb: 0 must be invalid: {:?}",
            other.map(|_| ())
        ),
    }
    let cfg = load("  idle_timeout_s: 5\n", "stream: { client_stall_s: 3 }\n").unwrap();
    assert!(!cfg.upstream.warnings().is_empty());
    assert!(cfg.warnings().iter().any(|w| w.contains("client_stall_s")));
    assert!(cfg.warnings().iter().any(|w| w.contains("idle_timeout_s")));
}
