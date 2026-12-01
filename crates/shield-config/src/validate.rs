use std::collections::HashSet;

use crate::schema::*;

pub(crate) fn validate(cfg: &Config) -> Vec<String> {
    let mut e = Vec::new();

    // upstream
    if !(cfg.upstream.url.starts_with("http://") || cfg.upstream.url.starts_with("https://")) {
        e.push(format!(
            "upstream.url must start with http:// or https:// (got {:?})",
            cfg.upstream.url
        ));
    }
    if cfg.upstream.timeout_s == 0 {
        e.push("upstream.timeout_s must be > 0".into());
    }

    // tls
    if let Some(tls) = &cfg.tls {
        if tls.enabled && (tls.cert.as_os_str().is_empty() || tls.key.as_os_str().is_empty()) {
            e.push("tls.cert and tls.key are required when tls.enabled".into());
        }
    }

    // auth
    if cfg.auth.required && cfg.auth.keys.is_empty() {
        e.push("auth.keys must not be empty when auth.required is true".into());
    }
    let mut ids = HashSet::new();
    for k in &cfg.auth.keys {
        if k.id.is_empty() {
            e.push("auth.keys[].id must not be empty".into());
        }
        if !ids.insert(&k.id) {
            e.push(format!("duplicate auth key id {:?}", k.id));
        }
        match &k.sha256 {
            None => e.push(format!(
                "auth key {:?}: one of sha256 or key is required",
                k.id
            )),
            Some(h) => {
                if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                    e.push(format!("auth key {:?}: sha256 must be 64 hex chars", k.id));
                }
            }
        }
        if k.models.is_empty() {
            e.push(format!("auth key {:?}: models must not be empty", k.id));
        }
    }

    // inbound
    let ib = &cfg.inbound;
    if ib.max_body_kb == 0 {
        e.push("inbound.max_body_kb must be > 0".into());
    }
    if ib.max_messages == 0 {
        e.push("inbound.max_messages must be > 0".into());
    }
    if ib.json_max_depth < 4 {
        e.push("inbound.json_max_depth must be >= 4".into());
    }
    for p in &ib.allowed_paths {
        if !SUPPORTED_PATHS.contains(&p.as_str()) {
            e.push(format!(
                "inbound.allowed_paths: unsupported path {p:?} (supported: {SUPPORTED_PATHS:?})"
            ));
        }
    }
    if ib.rate_limit.per_key_rpm == 0 || ib.rate_limit.per_ip_rpm == 0 {
        e.push("inbound.rate_limit values must be > 0".into());
    }
    if ib.rate_limit.burst == Some(0) {
        e.push("inbound.rate_limit.burst must be > 0".into());
    }
    if ib.params.max_tokens_cap == 0 {
        e.push("inbound.params.max_tokens_cap must be > 0".into());
    }
    if ib.client_system_role == SystemRolePolicy::Replace && ib.system_prompt.is_none() {
        e.push("inbound.system_prompt is required when client_system_role is replace".into());
    }
    let t = ib.thresholds;
    let in_range = |v: f32| (0.0..=1.0).contains(&v);
    if !(in_range(t.alert) && in_range(t.block) && in_range(t.quarantine))
        || !(t.alert <= t.block && t.block <= t.quarantine)
    {
        e.push("inbound.thresholds must satisfy 0 <= alert <= block <= quarantine <= 1".into());
    }
    if ib.http.max_header_bytes < 8192 {
        e.push("inbound.http.max_header_bytes must be >= 8192".into());
    }
    if ib.http.max_concurrent_requests == 0 {
        e.push("inbound.http.max_concurrent_requests must be > 0".into());
    }
    for (name, d) in &ib.detectors {
        if !(d.weight.is_finite() && d.weight >= 0.0) {
            e.push(format!("inbound.detectors.{name}.weight must be >= 0"));
        }
    }

    // auto_block
    if cfg.auto_block.signed_user_header.is_empty() {
        e.push("auto_block.signed_user_header must not be empty".into());
    }
    if cfg.auto_block.escalation.is_empty() {
        e.push("auto_block.escalation must not be empty".into());
    }

    // notify
    for t in &cfg.notify.targets {
        if !(t.url.starts_with("https://") || t.url.starts_with("http://")) {
            e.push(format!("notify target url must be http(s): {:?}", t.url));
        }
    }

    e
}
