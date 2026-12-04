//! `admin.max_connections` / `admin.max_connections_per_ip` (D83): safe
//! defaults, overrides, and validation.

use shield_config::{AdminConfig, Config, ConfigError};

const MIN: &str = "upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\n";

fn load(extra: &str) -> Result<Config, ConfigError> {
    Config::from_yaml_str_with(&format!("{MIN}{extra}"), |_| None)
}

#[test]
fn defaults_apply_with_and_without_an_admin_section() {
    for extra in [
        "",
        "admin: {}\n",
        "admin: { allowed_hosts: [admin.example] }\n",
    ] {
        let cfg = load(extra).expect("loads");
        assert_eq!(cfg.admin.max_connections, 64, "{extra:?}");
        assert_eq!(cfg.admin.max_connections_per_ip, 16, "{extra:?}");
    }
    let d = AdminConfig::default();
    assert_eq!((d.max_connections, d.max_connections_per_ip), (64, 16));
}

#[test]
fn overrides_are_read() {
    let cfg = load("admin: { max_connections: 8, max_connections_per_ip: 2 }\n").unwrap();
    assert_eq!(cfg.admin.max_connections, 8);
    assert_eq!(cfg.admin.max_connections_per_ip, 2);
}

#[test]
fn zero_caps_are_rejected() {
    for extra in [
        "admin: { max_connections: 0 }\n",
        "admin: { max_connections_per_ip: 0 }\n",
    ] {
        match load(extra) {
            Err(ConfigError::Invalid(errs)) => assert!(
                errs.iter().any(|e| e.contains("admin.max_connections")),
                "{extra:?}: {errs:?}"
            ),
            other => panic!("{extra:?}: expected a validation error, got {other:?}"),
        }
    }
}
