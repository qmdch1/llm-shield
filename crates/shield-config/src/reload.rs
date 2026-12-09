//! Configuration reload planning: which keys a running Shield can take
//! over without a restart (SIGHUP, `POST /admin/reload`, `shield reload`).
//!
//! [`plan`] compares the running configuration with one freshly loaded
//! (and validated) from the file and returns the configuration to run
//! next: the running one with every *reloadable* key copied over from the
//! file. Every other key keeps its running value until a restart, so the
//! result is always a coherent configuration: code that reads a
//! restart-required key at request time sees the same value as the
//! long-lived component (listener, block list, history store, ...) that
//! was built from it at startup.
//!
//! The reloadable set is an allowlist ([`reloadable_keys`]). A key that is
//! not on it, including any key added to the schema later, keeps its
//! running value and is reported as needing a restart. That is the safe
//! default: a key is reloadable only once the components that read it are
//! rebuilt (or read it per request) on reload.
//!
//! Changed keys are found by comparing the serialised forms of the two
//! configurations (plus the secrets the schema does not serialise), and
//! reported as dotted paths (`auth.keys`, `inbound.rate_limit.per_ip_rpm`).
//! Values are never reported: secrets stay out of logs, responses and the
//! history.

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use crate::{Config, ConfigError};

/// One reloadable key: its dotted path and how its value is copied from
/// the loaded configuration into the next running one.
struct Key {
    path: &'static str,
    apply: fn(&mut Config, &Config),
}

/// Copies one field path (`a.b.c`) from `$n` (loaded) into `$e` (next).
macro_rules! key {
    ($path:literal, $($f:ident).+) => {
        Key {
            path: $path,
            apply: |e, n| e.$($f).+ = n.$($f).+.clone(),
        }
    };
}

/// The reloadable keys (see the module docs). Sections copied whole are
/// read per request or rebuilt on every reload; the rest are single
/// fields of sections whose other fields feed long-lived components.
const RELOADABLE: &[Key] = &[
    // API keys, clients, signed users, JWT.
    key!("auth", auth),
    // Certificate rotation: the files of an already enabled listener.
    Key {
        path: "tls.cert",
        apply: |e, n| {
            if let (Some(e), Some(n)) = (e.tls.as_mut(), n.tls.as_ref()) {
                e.cert = n.cert.clone();
            }
        },
    },
    Key {
        path: "tls.key",
        apply: |e, n| {
            if let (Some(e), Some(n)) = (e.tls.as_mut(), n.tls.as_ref()) {
                e.key = n.key.clone();
            }
        },
    },
    Key {
        path: "admin.tls.cert",
        apply: |e, n| {
            if let (Some(e), Some(n)) = (e.admin.tls.as_mut(), n.admin.tls.as_ref()) {
                e.cert = n.cert.clone();
            }
        },
    },
    Key {
        path: "admin.tls.key",
        apply: |e, n| {
            if let (Some(e), Some(n)) = (e.admin.tls.as_mut(), n.admin.tls.as_ref()) {
                e.key = n.key.clone();
            }
        },
    },
    // Upstream timeouts and limits, tenant cache isolation.
    key!("upstream.timeout_s", upstream.timeout_s),
    key!("upstream.connect_timeout_s", upstream.connect_timeout_s),
    key!("upstream.idle_timeout_s", upstream.idle_timeout_s),
    key!("upstream.max_stream_s", upstream.max_stream_s),
    key!("upstream.max_response_s", upstream.max_response_s),
    key!("upstream.max_response_mb", upstream.max_response_mb),
    key!(
        "upstream.max_buffered_response_mb",
        upstream.max_buffered_response_mb
    ),
    key!("upstream.cache_isolation", upstream.cache_isolation),
    key!("upstream.cache_salt_secret", upstream.cache_salt_secret),
    key!(
        "upstream.require_request_id_echo",
        upstream.require_request_id_echo
    ),
    // Request policy and detection.
    key!("inbound.action", inbound.action),
    key!("inbound.max_body_kb", inbound.max_body_kb),
    key!("inbound.max_messages", inbound.max_messages),
    key!("inbound.max_input_tokens", inbound.max_input_tokens),
    key!(
        "inbound.max_embedding_input_tokens",
        inbound.max_embedding_input_tokens
    ),
    key!(
        "inbound.max_embedding_batch_tokens",
        inbound.max_embedding_batch_tokens
    ),
    key!("inbound.json_max_depth", inbound.json_max_depth),
    key!("inbound.unknown_fields", inbound.unknown_fields),
    key!("inbound.client_system_role", inbound.client_system_role),
    key!("inbound.system_prompt", inbound.system_prompt),
    key!("inbound.allowed_paths", inbound.allowed_paths),
    key!("inbound.ip_allow", inbound.ip_allow),
    key!("inbound.ip_deny", inbound.ip_deny),
    key!("inbound.server_owned_fields", inbound.server_owned_fields),
    key!("inbound.server_owned_action", inbound.server_owned_action),
    key!("inbound.params", inbound.params),
    key!("inbound.http.browser", inbound.http.browser),
    key!("inbound.detector_timeout_ms", inbound.detector_timeout_ms),
    key!(
        "inbound.detector_timeout_per_mib_ms",
        inbound.detector_timeout_per_mib_ms
    ),
    key!("inbound.detect_budget_bytes", inbound.detect_budget_bytes),
    key!("inbound.detect_budget_scale", inbound.detect_budget_scale),
    key!("inbound.detectors", inbound.detectors),
    key!("inbound.ollama", inbound.ollama),
    // Rate limits (the buckets are kept, see shield-proxy `reload`) and
    // token quotas (the counters are kept).
    key!(
        "inbound.rate_limit.per_key_rpm",
        inbound.rate_limit.per_key_rpm
    ),
    key!(
        "inbound.rate_limit.per_ip_rpm",
        inbound.rate_limit.per_ip_rpm
    ),
    key!(
        "inbound.rate_limit.per_ip_authenticated_rpm",
        inbound.rate_limit.per_ip_authenticated_rpm
    ),
    key!(
        "inbound.rate_limit.per_user_rpm",
        inbound.rate_limit.per_user_rpm
    ),
    key!(
        "inbound.rate_limit.jwt_org_rpm",
        inbound.rate_limit.jwt_org_rpm
    ),
    key!("inbound.rate_limit.burst", inbound.rate_limit.burst),
    key!(
        "inbound.quota.per_key_daily_tokens",
        inbound.quota.per_key_daily_tokens
    ),
    key!(
        "inbound.quota.per_user_daily_tokens",
        inbound.quota.per_user_daily_tokens
    ),
    key!(
        "inbound.quota.per_key_monthly_tokens",
        inbound.quota.per_key_monthly_tokens
    ),
    key!(
        "inbound.quota.per_user_monthly_tokens",
        inbound.quota.per_user_monthly_tokens
    ),
    // Response DLP (rebuilt; re-reads the canary tokens file).
    key!("response_dlp", response_dlp),
    // Webhook targets (synced into the history database).
    key!("notify.targets", notify.targets),
    // Stream shaping, tool policy.
    key!("stream", stream),
    key!("tool_guard", tool_guard),
];

/// Dotted paths of the reloadable keys (a changed key below one of them is
/// reloadable too).
pub fn reloadable_keys() -> impl Iterator<Item = &'static str> {
    RELOADABLE.iter().map(|k| k.path)
}

/// Whether a changed key (dotted path) is taken over by a reload.
pub fn is_reloadable(path: &str) -> bool {
    RELOADABLE.iter().any(|k| covers(k.path, path))
}

/// `key` is `path` or one of its parents.
fn covers(key: &str, path: &str) -> bool {
    path == key
        || path
            .strip_prefix(key)
            .is_some_and(|rest| rest.starts_with('.'))
}

/// What a reload does with a newly loaded configuration.
#[derive(Debug, Clone)]
pub struct ReloadPlan {
    /// The configuration to run next: the running one with the reloadable
    /// keys of the loaded one. Validated.
    pub effective: Config,
    /// Changed keys that take effect.
    pub applied: Vec<String>,
    /// Changed keys that keep their running value until a restart.
    pub restart_required: Vec<String>,
}

/// Plans a reload from `running` to `loaded` (already loaded and validated
/// like at startup, e.g. by [`Config::load`]). Fails when the combination
/// of the reloadable keys of `loaded` with the restart-required keys of
/// `running` does not validate (e.g. a new `auth.jwt.key` that names a key
/// only a restart would add); nothing is applied then.
pub fn plan(running: &Config, loaded: &Config) -> Result<ReloadPlan, ConfigError> {
    let mut effective = running.clone();
    for k in RELOADABLE {
        (k.apply)(&mut effective, loaded);
    }
    let errors = crate::validate::validate(&effective);
    if !errors.is_empty() {
        return Err(ConfigError::Invalid(
            errors
                .into_iter()
                .map(|e| {
                    format!("{e} (with the settings that keep their running value until a restart)")
                })
                .collect(),
        ));
    }
    let (applied, restart_required) = changed_keys(running, loaded)
        .into_iter()
        .partition(|p| is_reloadable(p));
    Ok(ReloadPlan {
        effective,
        applied,
        restart_required,
    })
}

/// Dotted paths of the keys whose values differ between `a` and `b`
/// (sorted). Lists and scalars are compared whole; maps key by key. The
/// secrets the schema does not serialise are compared directly.
pub fn changed_keys(a: &Config, b: &Config) -> Vec<String> {
    let mut out = Vec::new();
    match (serde_yaml::to_value(a), serde_yaml::to_value(b)) {
        (Ok(va), Ok(vb)) => diff(&va, &vb, &mut String::new(), &mut out),
        // Not expected (the schema serialises); report the whole file as
        // changed so nothing is silently skipped.
        _ => out.push(String::new()),
    }
    if a.upstream.cache_salt_secret != b.upstream.cache_salt_secret {
        out.push("upstream.cache_salt_secret".into());
    }
    out.retain(|p| !p.is_empty());
    out.sort();
    out.dedup();
    out
}

fn diff(a: &Value, b: &Value, path: &mut String, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Mapping(ma), Value::Mapping(mb)) => {
            let keys: Vec<&Value> = ma.keys().chain(mb.keys()).collect();
            let len = path.len();
            let mut seen: Vec<&Value> = Vec::with_capacity(keys.len());
            for k in keys {
                if seen.contains(&k) {
                    continue;
                }
                seen.push(k);
                let name = match k {
                    Value::String(s) => s.clone(),
                    other => serde_yaml::to_string(other)
                        .map(|s| s.trim_end().to_string())
                        .unwrap_or_default(),
                };
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(&name);
                match (ma.get(k), mb.get(k)) {
                    (Some(x), Some(y)) => diff(x, y, path, out),
                    // Present on one side only (an optional key, a map entry).
                    (Some(x), None) | (None, Some(x)) if !x.is_null() => out.push(path.clone()),
                    _ => {}
                }
                path.truncate(len);
            }
        }
        (Value::Tagged(ta), Value::Tagged(tb)) if ta.tag == tb.tag => {
            diff(&ta.value, &tb.value, path, out)
        }
        _ if a == b => {}
        _ => out.push(path.clone()),
    }
}

/// Outcome of one reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadOutcome {
    /// The new configuration runs (possibly with keys still waiting for a
    /// restart).
    Applied,
    /// Nothing changed: the running configuration stays.
    Rejected,
}

impl ReloadOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReloadOutcome::Applied => "applied",
            ReloadOutcome::Rejected => "rejected",
        }
    }
}

/// Report of one reload: the `POST /admin/reload` response body, printed
/// by `shield reload`, logged and recorded (without values) in history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadReport {
    pub outcome: ReloadOutcome,
    /// What started it: `sighup`, or `admin:<admin token id>`.
    pub trigger: String,
    /// The configuration file that was read.
    pub config: String,
    /// Changed keys now in effect (dotted paths), including certificate
    /// files whose content changed under the same path.
    pub applied: Vec<String>,
    /// Changed keys that keep their running value until a restart.
    pub restart_required: Vec<String>,
    /// Findings that did not stop the reload: permissions, components a
    /// restart would not start, webhook targets that could not be stored.
    pub warnings: Vec<String>,
    /// Why the new configuration was refused (`rejected` only).
    pub error: Option<String>,
    pub duration_ms: u64,
}

impl ReloadReport {
    /// One line for logs and the history event: outcome, trigger and key
    /// names; never values (the `error` text is not included).
    pub fn summary(&self) -> String {
        let list = |v: &[String]| {
            const MAX: usize = 12;
            let mut s = v.iter().take(MAX).cloned().collect::<Vec<_>>().join(", ");
            if v.len() > MAX {
                s.push_str(&format!(", +{} more", v.len() - MAX));
            }
            s
        };
        match self.outcome {
            ReloadOutcome::Rejected => format!(
                "configuration reload ({}) rejected; the running configuration stays",
                self.trigger
            ),
            ReloadOutcome::Applied => {
                let mut s = format!("configuration reloaded ({})", self.trigger);
                if self.applied.is_empty() {
                    s.push_str(": no setting changed");
                } else {
                    s.push_str(&format!(": applied {}", list(&self.applied)));
                }
                if !self.restart_required.is_empty() {
                    s.push_str(&format!(
                        "; restart required for {}",
                        list(&self.restart_required)
                    ));
                }
                s
            }
        }
    }
}

/// Reload counters for `/admin/metrics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReloadStats {
    /// Reloads that applied a configuration since startup.
    pub applied_total: u64,
    /// Reloads that were rejected since startup.
    pub rejected_total: u64,
    /// The last reload (or the startup) succeeded.
    pub last_successful: bool,
    /// Unix time (seconds) of the last successful reload, or of the startup.
    pub last_success_unix_s: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "upstream: { url: 'http://127.0.0.1:1' }\n\
                        auth: { keys: [ { id: a, key: secret-a } ] }\n\
                        history: { url: 'sqlite::memory:' }\n";

    fn cfg(extra: &str) -> Config {
        Config::from_yaml_str_with(&format!("{BASE}{extra}"), |_| None).unwrap()
    }

    fn value_at(c: &Config, path: &str) -> Value {
        let mut v = serde_yaml::to_value(c).unwrap();
        for seg in path.split('.') {
            v = match v {
                Value::Mapping(m) => m.get(seg).cloned().unwrap_or(Value::Null),
                _ => Value::Null,
            };
        }
        v
    }

    #[test]
    fn no_change_plans_nothing() {
        let a = cfg("");
        let p = plan(&a, &cfg("")).unwrap();
        assert!(p.applied.is_empty(), "{:?}", p.applied);
        assert!(p.restart_required.is_empty(), "{:?}", p.restart_required);
        assert!(changed_keys(&a, &p.effective).is_empty());
    }

    #[test]
    fn keys_are_classified_and_only_reloadable_ones_applied() {
        let running = cfg("listen: { api: '127.0.0.1:8443', shutdown_grace_s: 25 }\n");
        let loaded = cfg("listen: { api: '127.0.0.1:9443', shutdown_grace_s: 10 }\n\
             inbound: { rate_limit: { per_key_rpm: 5, ipv6_prefix: 56 }, max_messages: 7 }\n\
             mode: shadow\n");
        let p = plan(&running, &loaded).unwrap();
        assert_eq!(
            p.applied,
            vec!["inbound.max_messages", "inbound.rate_limit.per_key_rpm"]
        );
        assert_eq!(
            p.restart_required,
            vec![
                "inbound.rate_limit.ipv6_prefix",
                "listen.api",
                "listen.shutdown_grace_s",
                "mode"
            ]
        );
        let e = &p.effective;
        assert_eq!(e.inbound.rate_limit.per_key_rpm, 5);
        assert_eq!(e.inbound.max_messages, 7);
        assert_eq!(e.inbound.rate_limit.ipv6_prefix, 64, "kept");
        assert_eq!(e.listen.api, running.listen.api, "kept");
        assert_eq!(e.mode, running.mode, "kept");
    }

    /// Every reloadable key is copied (and reported), every other changed
    /// key keeps its running value (and is reported as restart-required).
    #[test]
    fn every_reloadable_key_applies_and_nothing_else() {
        let running = cfg("tls: { cert: /etc/a.pem, key: /etc/a.key }\n\
             listen: { admin: '127.0.0.1:9000' }\n\
             admin: { tls: { cert: /etc/b.pem, key: /etc/b.key } }\n");
        let loaded = Config::from_yaml_str_with(
            "upstream: { url: 'http://127.0.0.1:2', timeout_s: 7, connect_timeout_s: 2, \
               idle_timeout_s: 40, max_stream_s: 90, max_response_s: 99, max_response_mb: 9, \
               max_buffered_response_mb: 99, cache_isolation: per_key, \
               cache_salt_secret: 0123456789abcdef0123, require_request_id_echo: true, \
               flavor: ollama, api_key: up }\n\
             auth: { keys: [ { id: b, key: secret-b } ], legacy_user_signature: true }\n\
             history: { url: 'sqlite::memory:', queue_size: 99 }\n\
             tls: { cert: /etc/c.pem, key: /etc/c.key, min_version: '1.3' }\n\
             listen: { admin: '127.0.0.1:9001', shutdown_grace_s: 9 }\n\
             admin: { tls: { cert: /etc/d.pem, key: /etc/d.key }, max_connections: 9 }\n\
             mode: shadow\nfailure_policy: open\n\
             inbound:\n  action: alert\n  max_body_kb: 99\n  max_messages: 9\n\
             \x20 max_input_tokens: 999\n  max_embedding_input_tokens: 999\n\
             \x20 max_embedding_batch_tokens: 9999\n  json_max_depth: 9\n\
             \x20 unknown_fields: reject\n  client_system_role: reject\n\
             \x20 system_prompt: be nice\n  allowed_paths: [/v1/chat/completions]\n\
             \x20 ip_allow: [10.0.0.0/8]\n  ip_deny: [192.0.2.0/24]\n\
             \x20 server_owned_fields: [x_field]\n  server_owned_action: reject\n\
             \x20 params: { max_tokens_cap: 99 }\n\
             \x20 http: { browser: { action: alert }, max_connections_per_ip: 9 }\n\
             \x20 detector_timeout_ms: 99\n  detector_timeout_per_mib_ms: 99\n\
             \x20 detect_budget_bytes: 2097152\n  detect_budget_scale: 3\n\
             \x20 detectors: { structure: { enabled: false } }\n\
             \x20 ollama: { allow_raw: true }\n\
             \x20 rate_limit: { per_key_rpm: 9, per_ip_rpm: 9, per_ip_authenticated_rpm: 99, \
               per_user_rpm: 9, jwt_org_rpm: 9, burst: 9, ipv6_prefix: 48 }\n\
             \x20 quota: { per_key_daily_tokens: 9, per_user_daily_tokens: 9, \
               per_key_monthly_tokens: 99, per_user_monthly_tokens: 99, persist: false }\n\
             \x20 thresholds: { alert: 0.3, block: 0.8, quarantine: 0.9 }\n\
             response_dlp: { holdback_chars: 99 }\n\
             notify: { targets: [ { url: 'https://hooks.example.com/x' } ], rate_burst: 9 }\n\
             stream: { coalesce_ms: 9 }\n\
             tool_guard: { enabled: false }\n\
             auto_block: { strike_threshold: 9 }\n",
            |_| None,
        )
        .unwrap();
        let p = plan(&running, &loaded).unwrap();
        for key in reloadable_keys() {
            assert!(
                p.applied.iter().any(|a| covers(key, a)),
                "{key} not changed by the test or not reported: {:?}",
                p.applied
            );
            assert_eq!(
                value_at(&p.effective, key),
                value_at(&loaded, key),
                "{key} not applied"
            );
        }
        // cache_salt_secret is not serialised: compared directly.
        assert_eq!(
            p.effective.upstream.cache_salt_secret,
            loaded.upstream.cache_salt_secret
        );
        assert!(!p.restart_required.is_empty());
        for key in &p.restart_required {
            assert!(!is_reloadable(key), "{key}");
            assert_eq!(
                value_at(&p.effective, key),
                value_at(&running, key),
                "{key} must keep its running value"
            );
        }
        for key in [
            "upstream.url",
            "upstream.flavor",
            "upstream.api_key",
            "history.queue_size",
            "tls.min_version",
            "listen.admin",
            "listen.shutdown_grace_s",
            "admin.max_connections",
            "mode",
            "failure_policy",
            "inbound.http.max_connections_per_ip",
            "inbound.rate_limit.ipv6_prefix",
            "inbound.quota.persist",
            "inbound.thresholds.alert",
            "notify.rate_burst",
            "auto_block.strike_threshold",
        ] {
            assert!(
                p.restart_required.iter().any(|r| r == key),
                "{key}: {:?}",
                p.restart_required
            );
        }
        // Applied twice: the second plan finds only the restart keys.
        let again = plan(&p.effective, &loaded).unwrap();
        assert!(again.applied.is_empty(), "{:?}", again.applied);
        assert_eq!(again.restart_required, p.restart_required);
    }

    /// Enabling TLS (or the admin TLS) is a listener change: restart.
    #[test]
    fn enabling_tls_needs_a_restart() {
        let running = cfg("");
        let loaded = cfg("tls: { cert: /etc/a.pem, key: /etc/a.key }\n");
        let p = plan(&running, &loaded).unwrap();
        assert!(p.applied.is_empty(), "{:?}", p.applied);
        assert_eq!(p.restart_required, vec!["tls"]);
        assert!(p.effective.tls.is_none());
    }

    /// A combination that does not validate is refused as a whole.
    #[test]
    fn invalid_combination_is_rejected() {
        let running = cfg("");
        // Hand-built (a loaded file would not validate either): the
        // effective configuration fails validation.
        let mut bad = cfg("");
        bad.auth.keys.clear();
        let err = plan(&running, &bad).unwrap_err().to_string();
        assert!(err.contains("auth.keys must not be empty"), "{err}");
        assert!(err.contains("restart"), "{err}");
    }

    #[test]
    fn secrets_are_reported_by_name_only() {
        let c = |auth: &str| {
            Config::from_yaml_str_with(
                &format!("upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {auth}\n"),
                |_| None,
            )
            .unwrap()
        };
        let a = c("{ keys: [ { id: a, key: secret-a } ], signed_user_secret: s1 }");
        let b = c("{ keys: [ { id: a, key: secret-b } ], signed_user_secret: s2 }");
        let keys = changed_keys(&a, &b);
        assert_eq!(keys, vec!["auth.keys", "auth.signed_user_secret"]);
        let report = ReloadReport {
            outcome: ReloadOutcome::Applied,
            trigger: "sighup".into(),
            config: "/etc/shield/shield.yaml".into(),
            applied: keys,
            restart_required: vec!["listen.api".into()],
            warnings: vec![],
            error: None,
            duration_ms: 1,
        };
        let s = report.summary();
        assert_eq!(
            s,
            "configuration reloaded (sighup): applied auth.keys, auth.signed_user_secret; \
             restart required for listen.api"
        );
        assert!(!s.contains("s1") && !s.contains("s2") && !s.contains("secret-"));
    }

    #[test]
    fn covers_is_segment_wise() {
        assert!(covers("auth", "auth.keys"));
        assert!(covers("auth", "auth"));
        assert!(!covers("auth", "authx"));
        assert!(!covers("tls.cert", "tls"));
        assert!(is_reloadable("inbound.detectors.rules.disabled_rules"));
        assert!(!is_reloadable("inbound.http.max_connections"));
        assert!(is_reloadable("inbound.http.browser.allowed_hosts"));
    }
}
