use std::collections::HashSet;

use crate::schema::*;
use crate::{EgressConfig, EscalationStep};

pub(crate) fn validate(cfg: &Config) -> Vec<String> {
    let mut e = Vec::new();
    // Per-section validation of the modular sections.
    e.extend(cfg.egress.validate());
    e.extend(cfg.guard.validate());
    e.extend(cfg.tool_guard.validate());
    e.extend(cfg.stream.validate());
    e.extend(cfg.upstream.validate());
    crate::siem::validate(&cfg.siem, &mut e);
    crate::prompt_dlp::validate(&cfg.inbound.dlp, &mut e);
    crate::messages::validate(&cfg.messages, &mut e);
    crate::admin_auth::validate(
        &cfg.admin.mfa,
        cfg.admin.jwt.as_ref(),
        &cfg.admin.console,
        &mut e,
    );
    crate::cluster::validate(&cfg.cluster, &mut e);
    crate::halt::validate(&cfg.halt, &mut e);

    // upstream
    if !(cfg.upstream.url.starts_with("http://") || cfg.upstream.url.starts_with("https://")) {
        e.push(format!(
            "upstream.url must start with http:// or https:// ({})",
            url_scheme_hint(&cfg.upstream.url)
        ));
    }
    if cfg.upstream.timeout_s == 0 {
        e.push("upstream.timeout_s must be > 0".into());
    }
    if cfg
        .upstream
        .cache_salt_secret
        .as_ref()
        .is_some_and(|s| s.len() < 16)
    {
        e.push("upstream.cache_salt_secret must be at least 16 bytes".into());
    }

    // tls
    if let Some(tls) = &cfg.tls {
        if tls.enabled && (tls.cert.as_os_str().is_empty() || tls.key.as_os_str().is_empty()) {
            e.push("tls.cert and tls.key are required when tls.enabled".into());
        }
        if tls.client_ca.is_none()
            && (tls.client_auth != ClientAuthMode::Required
                || !tls.client_allowed_identities.is_empty()
                || tls.client_identity_as_user)
        {
            e.push(
                "tls.client_auth / client_allowed_identities / client_identity_as_user require tls.client_ca"
                    .into(),
            );
        }
        if tls.client_allowed_identities.iter().any(|i| i.is_empty()) {
            e.push("tls.client_allowed_identities must not contain empty names".into());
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
        } else if !valid_principal_id(&k.id) {
            e.push(format!(
                "auth key id {:?}: must be at most 128 chars without ':', '|', control \
                 chars or surrounding whitespace (it is part of principal strings)",
                k.id
            ));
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
        if k.max_tokens_cap == Some(0)
            || k.max_n == Some(0)
            || k.daily_tokens == Some(0)
            || k.monthly_tokens == Some(0)
            || k.max_input_tokens == Some(0)
        {
            e.push(format!(
                "auth key {:?}: max_tokens_cap / max_n / daily_tokens / monthly_tokens / \
                 max_input_tokens must be > 0",
                k.id
            ));
        }
        if k.deny.iter().any(|d| d.trim().is_empty()) {
            e.push(format!(
                "auth key {:?}: deny entries must not be empty",
                k.id
            ));
        }
        if k.client_system_role == Some(SystemRolePolicy::Replace)
            && cfg.inbound.system_prompt.is_none()
        {
            e.push(format!(
                "auth key {:?}: client_system_role replace needs inbound.system_prompt",
                k.id
            ));
        }
    }

    // HMAC with an empty key: everybody can sign `X-Shield-User` for any
    // user (typically `${VAR}` of a variable that exists but is empty).
    if cfg
        .auth
        .signed_user_secret
        .as_deref()
        .is_some_and(|s| s.trim().is_empty())
    {
        e.push(
            "auth.signed_user_secret is empty: anyone could sign the user header for any user; \
             set a long random secret, or remove the key to ignore the header"
                .into(),
        );
    }

    if let Some(jwt) = &cfg.auth.jwt {
        if jwt.issuer.is_empty() {
            e.push("auth.jwt.issuer must not be empty".into());
        }
        if jwt.audience.is_empty() || jwt.audience.iter().any(String::is_empty) {
            e.push("auth.jwt.audience must list at least one non-empty value".into());
        }
        if jwt.algorithms.is_empty() {
            e.push("auth.jwt.algorithms must not be empty".into());
        }
        if jwt.user_claim.is_empty() {
            e.push("auth.jwt.user_claim must not be empty".into());
        }
        match (&jwt.jwks_url, jwt.public_keys.is_empty()) {
            (Some(_), false) | (None, true) => {
                e.push("auth.jwt: set exactly one of jwks_url or public_keys".into())
            }
            (Some(u), true) => {
                let loopback_http =
                    u.starts_with("http://") && url_host(u).is_some_and(|h| is_loopback_host(&h));
                if !(u.starts_with("https://") || loopback_http) {
                    e.push(format!(
                        "auth.jwt.jwks_url must be https:// (http only on loopback; {})",
                        url_scheme_hint(u)
                    ));
                }
            }
            (None, false) => {}
        }
        if !cfg.auth.keys.iter().any(|k| k.id == jwt.key) {
            e.push(format!(
                "auth.jwt.key {:?} must name an entry of auth.keys",
                jwt.key
            ));
        }
        if jwt.leeway_s > 600 {
            e.push("auth.jwt.leeway_s must be <= 600".into());
        }
        if jwt.jwks_max_age_s < jwt.jwks_refresh_s {
            e.push("auth.jwt.jwks_max_age_s must be >= jwks_refresh_s".into());
        }
        if jwt.jwks_refresh_s < 30 {
            e.push("auth.jwt.jwks_refresh_s must be >= 30".into());
        }
    }

    let key_ids: Vec<&str> = cfg.auth.keys.iter().map(|k| k.id.as_str()).collect();
    crate::cloudflare_access::validate(cfg.auth.cloudflare_access.as_ref(), &key_ids, &mut e);
    if let Some(p) = &cfg.auth.key_fetch_proxy {
        if let Err(why) = check_proxy_url(p) {
            e.push(format!(
                "auth.key_fetch_proxy {why}; write it as http://host:port or https://host:port \
                 (optionally user:password@host), the value is not repeated here"
            ));
        }
    }

    // admin
    let mut admin_ids = HashSet::new();
    for t in &cfg.admin.tokens {
        if t.id.is_empty() {
            e.push("admin.tokens[].id must not be empty".into());
        }
        if !admin_ids.insert(&t.id) {
            e.push(format!("duplicate admin token id {:?}", t.id));
        }
        if t.sha256.len() != 64 || !t.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            e.push(format!(
                "admin token {:?}: sha256 must be 64 hex chars",
                t.id
            ));
        }
    }
    shared_secrets(cfg, &mut e);
    // A non-loopback `listen.admin` without `admin.allow_non_loopback` (D83)
    // and an invalid `auto_block.kernel_drop.ipset` are not load errors:
    // they disable that one component (see `disabled_components`), so a
    // 0.1.0 configuration still starts the proxy after an upgrade.
    if cfg.admin.max_connections == 0 || cfg.admin.max_connections_per_ip == 0 {
        e.push("admin.max_connections / admin.max_connections_per_ip must be > 0".into());
    }
    for h in &cfg.admin.allowed_hosts {
        if let Err(err) = validate_host_entry(h) {
            e.push(format!("admin.allowed_hosts entry {h:?}: {err}"));
        }
    }
    if let Some(tls) = cfg.admin.tls.as_ref().filter(|t| t.enabled) {
        if tls.cert.as_os_str().is_empty() || tls.key.as_os_str().is_empty() {
            e.push("admin.tls.cert and admin.tls.key are required when admin.tls.enabled".into());
        }
        if tls.client_ca.is_none() && !tls.client_allowed_identities.is_empty() {
            e.push("admin.tls.client_allowed_identities needs admin.tls.client_ca".into());
        }
    }

    // Counts that become tokio semaphores or channels, which panic above
    // this many permits (at start), and seconds that are added to the
    // current instant on every connection or request, which overflows it
    // (a panic) near `u64::MAX`. Only values no deployment can use.
    const MAX_COUNT: usize = usize::MAX >> 3;
    for (key, v, used) in [
        (
            "inbound.http.max_concurrent_requests",
            cfg.inbound.http.max_concurrent_requests,
            true,
        ),
        ("admin.max_connections", cfg.admin.max_connections, true),
        (
            "egress.max_tunnels",
            cfg.egress.max_tunnels,
            cfg.listen.egress.is_some(),
        ),
        ("history.queue_size", cfg.history.queue_size, true),
        (
            "guard.max_concurrency",
            cfg.guard.max_concurrency,
            cfg.guard.enabled,
        ),
    ] {
        if used && v > MAX_COUNT {
            e.push(format!("{key} is too large (at most {MAX_COUNT})"));
        }
    }
    const MAX_SECS: u64 = (i64::MAX / 2) as u64;
    let up = &cfg.upstream;
    for (key, v) in [
        (
            "inbound.http.header_read_timeout_s",
            cfg.inbound.http.header_read_timeout_s,
        ),
        (
            "inbound.http.body_read_timeout_s",
            cfg.inbound.http.body_read_timeout_s,
        ),
        ("upstream.timeout_s", up.timeout_s),
        ("upstream.connect_timeout_s", up.connect_timeout_s),
        ("upstream.idle_timeout_s", up.idle_timeout_s),
        ("upstream.max_stream_s", up.max_stream_s),
        ("upstream.max_response_s", up.max_response_s),
    ] {
        if v > MAX_SECS {
            e.push(format!("{key} is too large (at most {MAX_SECS} seconds)"));
        }
    }

    if !(1..=3600).contains(&cfg.listen.shutdown_grace_s) {
        e.push("listen.shutdown_grace_s must be in 1..=3600".into());
    }

    // inbound
    let ib = &cfg.inbound;
    if ib.max_body_kb == 0 {
        e.push("inbound.max_body_kb must be > 0".into());
    }
    if ib.max_messages == 0 {
        e.push("inbound.max_messages must be > 0".into());
    }
    // `detector_timeout_per_mib_ms: 0` and `detect_budget_scale: 0` are
    // meaningful (a fixed detector timeout / scan allowance).
    // `detector_timeout_ms: 0` is not: the deadline of the normalizer and
    // the cheap detectors has passed before they start, so every request
    // with text fails inspection (503 under `failure_policy: closed`,
    // forwarded uninspected under `open`).
    if ib.detector_timeout_ms == 0 {
        e.push(
            "inbound.detector_timeout_ms must be > 0: with 0 no request text can be inspected \
             in time"
                .into(),
        );
    }
    if ib.max_embedding_input_tokens == 0 || ib.max_embedding_batch_tokens == 0 {
        e.push(
            "inbound.max_embedding_input_tokens / max_embedding_batch_tokens must be > 0".into(),
        );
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
    if ib.rate_limit.ipv6_prefix == 0 || ib.rate_limit.ipv6_prefix > 128 {
        e.push("inbound.rate_limit.ipv6_prefix must be in 1..=128".into());
    }
    for f in &ib.params.allow_extra {
        if field_matches(&ib.server_owned_fields, f) {
            e.push(format!(
                "inbound.params.allow_extra: {f:?} is a server-owned field; remove it from inbound.server_owned_fields first"
            ));
        }
    }
    if ib.rate_limit.per_user_rpm == Some(0) {
        e.push("inbound.rate_limit.per_user_rpm must be > 0".into());
    }
    if ib.rate_limit.per_ip_authenticated_rpm == Some(0) {
        e.push("inbound.rate_limit.per_ip_authenticated_rpm must be > 0".into());
    }
    if ib.quota.per_user_daily_tokens == Some(0) {
        e.push("inbound.quota.per_user_daily_tokens must be > 0".into());
    }
    if ib.quota.per_key_daily_tokens == Some(0) {
        e.push("inbound.quota.per_key_daily_tokens must be > 0".into());
    }
    if ib.quota.per_key_monthly_tokens == Some(0) || ib.quota.per_user_monthly_tokens == Some(0) {
        e.push("inbound.quota monthly token limits must be > 0".into());
    }
    if ib.params.max_stop_len == 0 {
        e.push("inbound.params.max_stop_len must be > 0".into());
    }
    if ib.params.max_schema_bytes < 1024 {
        e.push("inbound.params.max_schema_bytes must be >= 1024".into());
    }
    if ib.detect_budget_bytes < 1024 * 1024 {
        e.push("inbound.detect_budget_bytes must be >= 1048576 (1 MiB)".into());
    }
    // 0 is meaningful in both: one slot per detection thread, no waiting.
    if ib.inspect_concurrency > 1024 {
        e.push("inbound.inspect_concurrency must be in 0..=1024".into());
    }
    if ib.inspect_queue_wait_ms > 60_000 {
        e.push("inbound.inspect_queue_wait_ms must be in 0..=60000".into());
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
    let r = &ib.risk;
    if r.enabled {
        if r.window.0.is_zero() {
            e.push("inbound.risk.window must be > 0".into());
        }
        if !(r.block_threshold.is_finite() && r.block_threshold > 0.0) {
            e.push("inbound.risk.block_threshold must be > 0".into());
        }
        if !(r.oracle_similarity > 0.0 && r.oracle_similarity <= 1.0) {
            e.push("inbound.risk.oracle_similarity must be in (0, 1]".into());
        }
        if r.oracle_min_matches == 0 || r.oracle_ring < r.oracle_min_matches {
            e.push("inbound.risk: need 1 <= oracle_min_matches <= oracle_ring".into());
        }
        if r.oracle_ring > 64 {
            e.push("inbound.risk.oracle_ring must be <= 64".into());
        }
        if r.max_principals == 0 {
            e.push("inbound.risk.max_principals must be > 0".into());
        }
        // Finding scores are 0..=1: above 1 no finding would ever count.
        if !(0.0..=1.0).contains(&r.min_score) {
            e.push("inbound.risk.min_score must be in [0, 1]".into());
        }
    }
    if ib.http.max_header_bytes < 8192 {
        e.push("inbound.http.max_header_bytes must be >= 8192".into());
    }
    if ib.http.max_concurrent_requests == 0
        || ib.http.max_connections_per_ip == 0
        || ib.http.max_inflight_per_client == 0
    {
        e.push(
            "inbound.http.max_concurrent_requests / max_connections_per_ip / max_inflight_per_client must be > 0"
                .into(),
        );
    }
    if ib.http.max_inflight_per_client_authenticated == Some(0) {
        e.push("inbound.http.max_inflight_per_client_authenticated must be > 0".into());
    }
    for (name, d) in &ib.detectors {
        if !(d.weight.is_finite() && d.weight >= 0.0) {
            e.push(format!("inbound.detectors.{name}.weight must be >= 0"));
        }
    }
    // The in-process classifier (D40): its settings are checked only while
    // it is enabled (the example lists it disabled with an old file path).
    match crate::ClassifierConfig::from_detectors(&ib.detectors) {
        Ok(Some(c)) => e.extend(c.validate()),
        Ok(None) => {}
        Err(msg) => e.push(msg),
    }
    if let Some(he) = &cfg.response_dlp.secrets_high_entropy {
        if he.min_len < 16 {
            e.push("response_dlp.secrets_high_entropy.min_len must be >= 16".into());
        }
        if !(he.min_entropy.is_finite() && he.min_entropy > 0.0 && he.min_entropy <= 6.0) {
            e.push("response_dlp.secrets_high_entropy.min_entropy must be in (0, 6]".into());
        }
    }

    // auto_block
    let user_header = &cfg.auto_block.signed_user_header;
    if user_header.is_empty() {
        e.push("auto_block.signed_user_header must not be empty".into());
    } else if !user_header
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        // Looked up by name: anything but an HTTP token never matches a
        // header, so no request would ever carry a signed user.
        e.push(format!(
            "auto_block.signed_user_header {user_header:?} is not an HTTP header name (letters, \
             digits and -, no spaces or colon)"
        ));
    }
    if cfg.auto_block.escalation.is_empty() {
        e.push("auto_block.escalation must not be empty".into());
    }
    // The block list keeps no strike older than `window` and blocks for
    // each step's duration. A duration it cannot represent (above
    // `i64::MAX` milliseconds) becomes one day for the window and zero for
    // a step there. A zero step or a zero window never blocks anybody.
    let representable =
        |d: std::time::Duration| shield_core::datetime::duration_from_std(d).is_some();
    let window = cfg.auto_block.window.0;
    if window.is_zero() {
        e.push(
            "auto_block.window must be > 0: with 0s no earlier strike or failed login is kept, so \
             strike_threshold, ip_strike_threshold and auth_failure_threshold are never reached"
                .into(),
        );
    } else if !representable(window) {
        e.push("auto_block.window is too large (beyond the supported range)".into());
    }
    for (i, step) in cfg.auto_block.escalation.iter().enumerate() {
        if let EscalationStep::For(d) = step {
            if d.is_zero() {
                e.push(format!(
                    "auto_block.escalation[{i}] is 0s: a block of that level would last no time; \
                     use a positive duration or manual"
                ));
            } else if !representable(*d) {
                e.push(format!(
                    "auto_block.escalation[{i}] is too large (beyond the supported range); \
                     use manual for an indefinite block"
                ));
            }
        }
    }
    for n in &cfg.auto_block.trusted_proxies {
        if n.prefix_len() == 0 {
            e.push(format!(
                "auto_block.trusted_proxies must not contain {n}: every client could forge \
                 X-Forwarded-For and choose its own client IP; list your proxies' addresses"
            ));
        }
    }

    // notify
    for (i, t) in cfg.notify.targets.iter().enumerate() {
        if !(t.url.starts_with("https://") || t.url.starts_with("http://")) {
            e.push(format!(
                "notify target url must be http(s): notify.targets[{i}].url ({})",
                url_scheme_hint(&t.url)
            ));
        }
    }
    if let Some(u) = &cfg.notify.admin_base_url {
        if !(u.starts_with("https://") || u.starts_with("http://")) {
            e.push(format!(
                "notify.admin_base_url must be http(s) ({})",
                url_scheme_hint(u)
            ));
        }
    }

    // history
    if cfg.history.queue_size == 0 {
        e.push("history.queue_size must be > 0".into());
    }
    // Raw request bodies are only ever stored encrypted: without a key the
    // history store refuses to start, so say it here (`shield --check`)
    // instead of at the next restart.
    if cfg.history.store_raw && cfg.history.raw_encryption_key_file.is_none() {
        e.push(
            "history.store_raw: true requires history.raw_encryption_key_file (32 random bytes, \
             e.g. `openssl rand -hex 32 > /etc/shield/secrets/raw.key`, mode 0600); or set \
             history.store_raw: false"
                .into(),
        );
    }

    validate_history_url(&cfg.history, &mut e);

    // integrity_probe
    let ip = &cfg.integrity_probe;
    let rate_ok = |v: f64| v.is_finite() && (0.0..=1.0).contains(&v);
    if !rate_ok(ip.min_refusal_rate) {
        e.push("integrity_probe.min_refusal_rate must be in [0, 1]".into());
    }
    if !rate_ok(ip.max_drop) {
        e.push("integrity_probe.max_drop must be in [0, 1]".into());
    }
    if ip.interval.0 < std::time::Duration::from_secs(60) {
        e.push("integrity_probe.interval must be >= 1m".into());
    }
    if ip.timeout.0.is_zero() {
        e.push("integrity_probe.timeout must be > 0".into());
    }
    if ip.max_tokens == 0 {
        e.push("integrity_probe.max_tokens must be > 0".into());
    }
    if ip
        .models
        .iter()
        .chain(&ip.expected_models)
        .any(|m| m.trim().is_empty())
    {
        e.push("integrity_probe.models / expected_models must not contain empty names".into());
    }

    e
}

/// Hex SHA-256 → bytes (`None` when malformed; reported elsewhere).
fn secret_digest(hex_hash: &str) -> Option<[u8; 32]> {
    hex::decode(hex_hash).ok()?.try_into().ok()
}

/// Entries that share a secret, errors part. The proxy and the admin API
/// compare the presented secret with every entry and keep the last match,
/// so of two API keys with one secret the earlier is never used: its
/// models, networks and limits silently do not apply. An admin token with
/// the secret of an API key opens the admin API to every holder of that
/// key. Hashes are compared as bytes (hex case does not matter); values
/// are never quoted. Two admin tokens with one secret are a warning (see
/// [`warnings`]): the compliance report counts them as one account.
fn shared_secrets(cfg: &Config, e: &mut Vec<String>) {
    let mut keys: Vec<([u8; 32], &str)> = Vec::new();
    for k in &cfg.auth.keys {
        let Some(d) = k.sha256.as_deref().and_then(secret_digest) else {
            continue;
        };
        if let Some((_, first)) = keys.iter().find(|(h, _)| *h == d) {
            e.push(format!(
                "auth.keys {first:?} and {:?} have the same secret: only one of them is ever \
                 matched, so the other's settings never apply; give each key its own secret",
                k.id
            ));
        } else {
            keys.push((d, &k.id));
        }
    }
    for t in &cfg.admin.tokens {
        let Some(d) = secret_digest(&t.sha256) else {
            continue;
        };
        if let Some((_, key)) = keys.iter().find(|(h, _)| *h == d) {
            e.push(format!(
                "admin.tokens {:?} has the same secret as auth.keys {key:?}: whoever holds the API \
                 key could use the admin API; give the admin token its own secret",
                t.id
            ));
        }
    }
}

/// Two admin tokens with one secret: only the later entry is ever matched,
/// so the earlier one's role, expiry, networks and second factor never
/// apply.
fn shared_admin_secrets(cfg: &Config, w: &mut Vec<String>) {
    let mut tokens: Vec<([u8; 32], &str)> = Vec::new();
    for t in &cfg.admin.tokens {
        let Some(d) = secret_digest(&t.sha256) else {
            continue;
        };
        if let Some((_, first)) = tokens.iter().find(|(h, _)| *h == d) {
            w.push(format!(
                "admin.tokens {first:?} and {:?} have the same secret: only {:?} is ever \
                 matched, so the role, expiry, networks and second factor of {first:?} never \
                 apply; give each administrator their own token",
                t.id, t.id
            ));
        } else {
            tokens.push((d, &t.id));
        }
    }
}

/// Optional components the configuration disables: `(component, reason)`.
/// The proxy starts without them; the caller logs each reason as an error
/// (and `--check` / `shield doctor` report it). Not repeated in
/// [`warnings`].
pub(crate) fn disabled_components(cfg: &Config) -> Vec<(&'static str, String)> {
    let mut d = Vec::new();
    // D83: the admin API stays on loopback unless the operator opts in.
    // 0.1.0 only warned (and `shield init --admin <addr>` wrote such
    // configs), so this must not refuse the whole configuration; the admin
    // listener is simply not started, never silently exposed.
    if let Some(admin) = cfg.listen.admin {
        if !admin.ip().to_canonical().is_loopback() && !cfg.admin.allow_non_loopback {
            d.push((
                "admin",
                format!(
                    "listen.admin {admin} is not a loopback address and \
                     admin.allow_non_loopback is not set: the admin API is NOT started (the \
                     proxy runs normally). Keep the admin API on 127.0.0.1 and reach it through \
                     SSH, or set admin.allow_non_loopback: true together with admin.tls (in a \
                     container: publish the port on the host's loopback only, e.g. \
                     -p 127.0.0.1:9000:9000) (D83)"
                ),
            ));
        }
    }
    if let Some(admin) = cfg.listen.admin {
        if same_listener(admin, cfg.listen.api) {
            d.push((
                "admin",
                format!(
                    "listen.admin {admin} and listen.api {} use the same address and port, so \
                     both cannot listen: the admin API is NOT started (the proxy runs normally); \
                     give listen.admin its own port",
                    cfg.listen.api
                ),
            ));
        }
        // shield-admin refuses these ids when it starts (the admin API is
        // then not started); say it here too, so `--check` reports it.
        for t in &cfg.admin.tokens {
            let reserved = if t.id == "env" {
                Some("for the SHIELD_ADMIN_TOKEN environment variable")
            } else if t.id.starts_with("sso:") {
                Some("for single sign-on administrators (ids starting with \"sso:\")")
            } else {
                None
            };
            if let Some(what) = reserved {
                d.push((
                    "admin",
                    format!(
                        "admin token id {:?} is reserved {what}: the admin API is NOT started \
                         (the proxy runs normally); give the token another id",
                        t.id
                    ),
                ));
            }
        }
    }
    if let Some(peer) = cfg.cluster.listen.filter(|_| cfg.cluster.enabled()) {
        let taken = [
            Some(("listen.api", cfg.listen.api)),
            cfg.listen.admin.map(|a| ("listen.admin", a)),
            cfg.listen.egress.map(|a| ("listen.egress", a)),
        ];
        for (name, addr) in taken.into_iter().flatten() {
            if same_listener(peer, addr) {
                d.push((
                    "cluster",
                    format!(
                        "cluster.listen {peer} and {name} {addr} use the same address and port, \
                         so both cannot listen: block-state replication is NOT started (the \
                         proxy runs normally); give cluster.listen its own port"
                    ),
                ));
            }
        }
    }
    // auto_block.kernel_drop.ipset reaches the nft command line: same rule
    // as shield-block's parser (which cannot be called from here). 0.1.0
    // accepted any value (kernel_drop was a no-op there).
    if cfg.auto_block.kernel_drop.enabled {
        if let Some(msg) = kernel_drop_ipset_error(&cfg.auto_block.kernel_drop.ipset) {
            d.push((
                "kernel_drop",
                format!(
                    "{msg}; auto_block.kernel_drop is disabled (Shield still refuses blocked \
                     clients itself, but their packets are not dropped in the kernel)"
                ),
            ));
        }
    }
    d
}

/// Two listeners that cannot both bind: the same port on the same address,
/// or on an address and the wildcard of its family (`[::]` also covers
/// IPv4: dual-stack).
fn same_listener(a: std::net::SocketAddr, b: std::net::SocketAddr) -> bool {
    let covers = |wild: std::net::IpAddr, other: std::net::IpAddr| {
        wild.is_unspecified() && (wild.is_ipv6() || other.is_ipv4())
    };
    let (ia, ib) = (a.ip().to_canonical(), b.ip().to_canonical());
    a.port() == b.port() && (ia == ib || covers(a.ip(), ib) || covers(b.ip(), ia))
}

/// Non-fatal findings: insecure-but-legal settings and configured keys
/// that are not implemented yet.
pub(crate) fn warnings(cfg: &Config) -> Vec<String> {
    let mut w = Vec::new();
    crate::siem::warnings(&cfg.siem, &mut w);
    // Only while the egress guard listens: its settings mean nothing
    // otherwise, and a warning about them on every start is noise.
    if cfg.listen.egress.is_some() {
        w.extend(cfg.egress.warnings());
    }
    w.extend(cfg.guard.warnings());
    w.extend(cfg.tool_guard.warnings());
    w.extend(cfg.stream.warnings());
    w.extend(cfg.upstream.warnings());
    crate::cloudflare_access::warnings(cfg.auth.cloudflare_access.as_ref(), &mut w);
    if cfg.auth.key_fetch_proxy.is_some()
        && cfg.auth.cloudflare_access.is_none()
        && cfg.auth.jwt.as_ref().is_none_or(|j| j.jwks_url.is_none())
        && cfg.admin.jwt.as_ref().is_none_or(|j| j.jwks_url.is_none())
    {
        w.push(
            "auth.key_fetch_proxy is set but no keys are fetched (no auth.jwt.jwks_url, no \
             auth.cloudflare_access, no admin.jwt.jwks_url): it is not used"
                .into(),
        );
    }
    if cfg.auth.check_before_routing && !cfg.auth.required {
        w.push(
            "auth.check_before_routing is set but auth.required is false: requests without \
             credentials are still routed (404 lists the served routes); only wrong credentials \
             are refused before the route is looked up"
                .into(),
        );
    }
    let ib = &cfg.inbound;
    shared_admin_secrets(cfg, &mut w);

    // Changes through the admin API need a request that passed a second
    // factor: with none configured, every change is refused.
    if cfg.admin.manage.enabled {
        if cfg.listen.admin.is_none() {
            w.push(
                "admin.manage.enabled has no effect: the admin API is off (listen.admin is not \
                 set)"
                    .into(),
            );
        } else if !cfg.admin.second_factor_configured() {
            w.push(
                "admin.manage.enabled is set but no admin token has a totp_secret_file and \
                 admin.jwt.require_amr is empty: every token or configuration change through \
                 the admin API will be refused (second_factor_required); enrol a second factor \
                 with `shield totp new`"
                    .into(),
            );
        }
    }

    // The signed user header covers "<t>.<key id or ->.<user>": a key id
    // with a '.' or named "-" makes two (key, user) pairs sign the same
    // string (key "a.b" + user "c" = key "a" + user "b.c"; key "-" = no key).
    if cfg.auth.signed_user_secret.is_some() {
        for k in &cfg.auth.keys {
            if k.id.contains('.') || k.id == "-" {
                w.push(format!(
                    "auth key id {:?}: with auth.signed_user_secret set, a key id containing '.' \
                     or equal to '-' lets a user signature made for one key and user verify for \
                     another; rename the key (letters, digits, '-', '_')",
                    k.id
                ));
            }
        }
    }

    // Secrets that are empty (an empty `${VAR}`): an API key or admin
    // token that is the hash of "" never matches (an empty bearer token is
    // refused); a webhook signed with an empty key proves nothing.
    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    for k in &cfg.auth.keys {
        if k.sha256
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(EMPTY_SHA256))
        {
            w.push(format!(
                "auth key {:?} has an empty secret (an empty ${{VAR}}?): it can never be used",
                k.id
            ));
        }
    }
    for t in &cfg.admin.tokens {
        if t.sha256.eq_ignore_ascii_case(EMPTY_SHA256) {
            w.push(format!(
                "admin token {:?} has an empty secret (an empty ${{VAR}}?): it can never be used",
                t.id
            ));
        }
    }
    for (i, t) in cfg.notify.targets.iter().enumerate() {
        if t.secret.as_deref().is_some_and(str::is_empty) {
            w.push(format!(
                "notify.targets[{i}].secret is an empty secret: its webhook signatures prove \
                 nothing; set the secret or remove the key"
            ));
        }
    }
    if !ib.media.allowed_url_hosts.is_empty() {
        w.push(
            "inbound.media.allowed_url_hosts is ignored: remote image URLs are always refused, \
             because Shield cannot inspect what the model server would fetch; clients must send \
             images inline (data:<type>;base64,...). Remove the setting"
                .into(),
        );
    }
    if ib.client_system_role == SystemRolePolicy::Allow {
        w.push(
            "inbound.client_system_role is allow: client-supplied system/developer messages are \
             forwarded with system authority and can override the operator's instructions; \
             prefer reject or replace"
                .into(),
        );
    }
    if cfg.upstream.cache_isolation != CacheIsolation::Off {
        w.push(
            "upstream.cache_isolation sets the vLLM-specific `cache_salt` field; other \
             backends may reject or ignore it"
                .into(),
        );
        if cfg.upstream.cache_salt_secret.is_none() {
            w.push(
                "upstream.cache_salt_secret is not set: a random key is generated at startup, \
                 so cache salts change on restart and differ between replicas"
                    .into(),
            );
        }
    }
    if let Some(tls) = cfg
        .tls
        .as_ref()
        .filter(|t| t.enabled && t.client_ca.is_some())
    {
        if tls.client_auth == ClientAuthMode::Optional && !tls.client_allowed_identities.is_empty()
        {
            w.push(
                "tls.client_auth is optional: clients without a certificate are not subject to \
                 tls.client_allowed_identities"
                    .into(),
            );
        }
    }
    if let Some(tls) = cfg
        .admin
        .tls
        .as_ref()
        .filter(|t| t.enabled && t.client_ca.is_some())
    {
        if tls.client_auth == ClientAuthMode::Optional && !tls.client_allowed_identities.is_empty()
        {
            w.push(
                "admin.tls.client_auth is optional: admin clients without a certificate are not \
                 subject to admin.tls.client_allowed_identities (only the admin token is checked); \
                 use client_auth: required for mTLS"
                    .into(),
            );
        }
    }
    if let Some(admin) = cfg.listen.admin {
        let tls = cfg.admin.tls.as_ref().is_some_and(|t| t.enabled);
        // Not started at all without allow_non_loopback (disabled_components).
        if !admin.ip().to_canonical().is_loopback() && !tls && cfg.admin.allow_non_loopback {
            w.push(format!(
                "listen.admin {admin} is not loopback and admin.tls is off: the admin token \
                 travels in plaintext; enable admin.tls or keep the admin API on 127.0.0.1 (D83)"
            ));
        }
    }
    if let Some(host) = url_host(&cfg.upstream.url) {
        if !is_loopback_host(&host) {
            w.push(format!(
                "upstream.url host {host:?} is not loopback; make sure the model server is \
                 reachable only through Shield (D11)"
            ));
        }
    }
    if let Some(egress) = cfg.listen.egress {
        for (name, addr) in [
            Some(("listen.api", cfg.listen.api)),
            cfg.listen.admin.map(|a| ("listen.admin", a)),
        ]
        .into_iter()
        .flatten()
        {
            if same_listener(egress, addr) {
                w.push(format!(
                    "listen.egress {egress} and {name} {addr} use the same address and port, so \
                     both cannot listen: the egress guard will not start; give listen.egress its \
                     own port"
                ));
            }
        }
    }
    // Zero values that do not mean "off" for these keys and make the
    // service misbehave (keys whose 0 means "off" are documented as such).
    let http = &ib.http;
    for (zero, text) in [
        (
            http.header_read_timeout_s == 0,
            "inbound.http.header_read_timeout_s is 0: every TLS handshake and every request \
             head not read at once times out immediately (it does not turn the limit off)",
        ),
        (
            http.body_read_timeout_s == 0,
            "inbound.http.body_read_timeout_s is 0: request bodies still on their way are \
             refused at once (it does not turn the limit off)",
        ),
        (
            http.max_headers == 0,
            "inbound.http.max_headers is 0: every HTTP/1 request is refused",
        ),
        (
            http.http2_max_concurrent_streams == 0,
            "inbound.http.http2_max_concurrent_streams is 0: HTTP/2 clients cannot send any \
             request",
        ),
        (
            ib.rate_limit.jwt_org_rpm == Some(0),
            "inbound.rate_limit.jwt_org_rpm is 0: all JWT users together get one request per \
             minute; remove the key for no shared ceiling",
        ),
    ] {
        if zero {
            w.push(text.into());
        }
    }
    // Protections filled in but switched off by their own `enabled` flag
    // (`inbound.dlp` and `guard` are off by default, so a section without
    // `enabled: true` looks configured and does nothing).
    let mut dlp = ib.dlp.clone();
    dlp.enabled = false;
    if !ib.dlp.enabled && !is_default(&dlp, &crate::PromptDlpConfig::default()) {
        w.push(
            "inbound.dlp is configured but inbound.dlp.enabled is false: request-side DLP does \
             not run; set enabled: true"
                .into(),
        );
    }
    let mut guard = cfg.guard.clone();
    guard.enabled = false;
    if !cfg.guard.enabled && !is_default(&guard, &crate::GuardConfig::default()) {
        w.push(
            "guard is configured but guard.enabled is false: the guard model is not used; set \
             enabled: true"
                .into(),
        );
    }
    let mut probe = cfg.integrity_probe.clone();
    probe.enabled = false;
    if !cfg.integrity_probe.enabled && !is_default(&probe, &IntegrityProbeConfig::default()) {
        w.push(
            "integrity_probe is configured but integrity_probe.enabled is false: no probe runs; \
             set enabled: true"
                .into(),
        );
    }
    if let Ok(Some(c)) = crate::ClassifierConfig::from_detectors(&ib.detectors) {
        w.extend(c.warnings());
        if cfg.failure_policy == crate::FailurePolicy::Open && c.over_limit.is_none() {
            w.push(
                "failure_policy is open, but a request over the classifier's size limits \
                 (max_windows, max_request_windows of inbound.detectors.classifier) is refused: \
                 inbound.detectors.classifier.over_limit is refuse unless set. Set over_limit: \
                 rules_only to forward such requests judged by the rule detectors and a sample \
                 of their windows, or over_limit: refuse to keep the refusal without this note"
                    .into(),
            );
        }
        if c.concurrency > 0
            && ib.inspect_concurrency > 1
            && c.concurrency >= ib.inspect_concurrency
        {
            w.push(format!(
                "inbound.detectors.classifier.concurrency {} is not below \
                 inbound.inspect_concurrency {}: at most {} requests run the classifier at once, \
                 so one inspection slot always stays for the other inspections",
                c.concurrency,
                ib.inspect_concurrency,
                ib.inspect_concurrency - 1
            ));
        }
    }
    // The in-process classifier runs but its findings would count for
    // nothing: it only costs CPU.
    if let Some(d) = ib.detectors.get(crate::CLASSIFIER_KEY) {
        if d.enabled && d.weight == 0.0 {
            w.push(
                "inbound.detectors.classifier.weight is 0: the classifier runs on every \
                 request but its findings do not count; disable it instead"
                    .into(),
            );
        }
    }
    // Per-user limits need an end-user identity: a JWT, a client
    // certificate used as the user, or a signed user header.
    let user_source = cfg.auth.signed_user_secret.is_some()
        || cfg.auth.jwt.is_some()
        || cfg
            .tls
            .as_ref()
            .is_some_and(|t| t.enabled && t.client_ca.is_some() && t.client_identity_as_user);
    if !user_source
        && (ib.quota.per_user_daily_tokens.is_some()
            || ib.quota.per_user_monthly_tokens.is_some()
            || ib.rate_limit.per_user_rpm.is_some())
    {
        w.push(
            "inbound.quota.per_user_* / inbound.rate_limit.per_user_rpm never apply: no request \
             carries an end-user identity (set auth.signed_user_secret, auth.jwt or \
             tls.client_identity_as_user)"
                .into(),
        );
    }
    if cfg.listen.egress.is_none() && !is_default(&cfg.egress, &EgressConfig::default()) {
        w.push(
            "egress.* is configured but listen.egress is not set; the egress guard is not \
             running (D76)"
                .into(),
        );
    }
    if cfg.auto_block.kernel_drop.enabled && cfg.auto_block.kernel_drop.after_level < 3 {
        w.push(format!(
            "auto_block.kernel_drop.after_level {} drops an IP in the kernel early; an \
             unauthenticated-IP block there also cuts off authenticated users behind the same \
             NAT, so keep it at 3 or more (or list shared addresses in never_block_ip)",
            cfg.auto_block.kernel_drop.after_level
        ));
    }
    w.extend(history_url_warnings(&cfg.history));
    if !matches!(&cfg.tls, Some(t) if t.enabled) {
        w.push("TLS is disabled; API keys and prompts travel in plaintext".into());
    }
    if !cfg.response_dlp.enabled {
        w.push("response_dlp.enabled is false: responses are not inspected".into());
    }
    if cfg.auth.legacy_user_signature {
        w.push(
            "auth.legacy_user_signature is true: unsigned-timestamp X-Shield-User signatures \
             are accepted and can be replayed with any key; migrate app servers to \
             t=<unix>,v1=<hmac> and turn it off"
                .into(),
        );
    }
    if !cfg.auth.required && !cfg.auth.keys.is_empty() {
        w.push(
            "auth.required is false but auth.keys are configured: requests without an \
             Authorization header are accepted anonymously and skip per-key RBAC (models, \
             allow_tools, max_tokens_cap, max_n, daily_tokens); set auth.required: true to \
             enforce key policies"
                .into(),
        );
    }
    if ib.unknown_fields == UnknownFieldsPolicy::Allow {
        w.push("inbound.unknown_fields is allow: unvalidated fields reach the backend".into());
    }
    let system_kwargs: Vec<&str> = ib
        .params
        .chat_template_kwargs_allow
        .iter()
        .map(String::as_str)
        .filter(|k| SYSTEM_TEXT_TEMPLATE_KWARGS.contains(k))
        .collect();
    if !system_kwargs.is_empty() {
        w.push(format!(
            "inbound.params.chat_template_kwargs_allow lists {system_kwargs:?}: chat templates \
             render these keys as system text (identity, instructions, documents, tool \
             definitions), so clients can write into the system prompt past \
             client_system_role; allow only mode switches such as enable_thinking"
        ));
    }
    w
}

/// `chat_template_kwargs` keys that common chat templates (gpt-oss, Llama
/// 3.x, Command R, Hermes, SmolLM3, ...) render into the system prompt.
const SYSTEM_TEXT_TEMPLATE_KWARGS: &[&str] = &[
    "model_identity",
    "system_message",
    "system_prompt",
    "custom_instructions",
    "documents",
    "tools",
    "custom_tools",
    "builtin_tools",
    "xml_tools",
    "python_tools",
    "tools_in_user_message",
    "date_string",
];

fn is_default<T: serde::Serialize>(a: &T, b: &T) -> bool {
    serde_yaml::to_value(a).ok() == serde_yaml::to_value(b).ok()
}

/// How a URL that failed validation is described in a message: by its
/// scheme only. The URL itself is never repeated: a webhook's path is its
/// credential, user info may hold a password, and the message reaches the
/// log, the terminal and the reload report.
pub(crate) fn url_scheme_hint(u: &str) -> String {
    match u.split_once("://") {
        Some((scheme, _))
            if !scheme.is_empty()
                && scheme.len() <= 16
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) =>
        {
            format!("the value starts with {scheme:?}; the URL is not repeated here")
        }
        _ => "the value has no scheme://; the URL is not repeated here".into(),
    }
}

/// Checks an outbound proxy URL (`auth.key_fetch_proxy`): `http://` or
/// `https://`, a host (name, IPv4 or bracketed IPv6) with an optional
/// port, optional `user[:password]@`, no path (a lone `/` aside), query or
/// fragment, no whitespace or control characters. The error never quotes
/// the value (user info may hold a password).
pub(crate) fn check_proxy_url(url: &str) -> Result<(), &'static str> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("must not contain spaces or control characters");
    }
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or("must start with http:// or https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if !(tail.is_empty() || tail == "/") {
        return Err("must not have a path, query or fragment");
    }
    let host_port = match authority.rsplit_once('@') {
        Some((user, hp)) => {
            if user.is_empty() || user.starts_with(':') {
                return Err("has an empty user name before @");
            }
            hp
        }
        None => authority,
    };
    let port = if let Some(v6) = host_port.strip_prefix('[') {
        let (addr, after) = v6.split_once(']').ok_or("has an unclosed [ in the host")?;
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("has an invalid IPv6 address");
        }
        match after {
            "" => None,
            p => Some(
                p.strip_prefix(':')
                    .ok_or("has text after the IPv6 address")?,
            ),
        }
    } else {
        let (host, port) = match host_port.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (host_port, None),
        };
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|l| {
                !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if !host_ok {
            return Err("has no valid host");
        }
        port
    };
    if let Some(p) = port {
        if !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().map_or(true, |n| n == 0) {
            return Err("has an invalid port");
        }
    }
    Ok(())
}

/// Host part of an http(s) URL (brackets removed for IPv6).
fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn is_loopback_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Key ids are embedded in principal strings (`key:<id>`,
/// `user:<key>:<user>`, block targets): `:` / `|` would make them
/// ambiguous. Same rule as the proxy's user ids.
/// `"<set>"` or `"<family> <table> <set>"`, family in inet/ip/ip6, names
/// `[A-Za-z_][A-Za-z0-9_]{0,63}` and `<set>6` (the IPv6 set) within 64.
fn kernel_drop_ipset_error(ipset: &str) -> Option<String> {
    fn valid(s: &str) -> bool {
        let b = s.as_bytes();
        !b.is_empty()
            && b.len() <= 64
            && (b[0].is_ascii_alphabetic() || b[0] == b'_')
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    }
    let parts: Vec<&str> = ipset.split_whitespace().collect();
    let (table, set) = match parts.as_slice() {
        [set] => ("shield", *set),
        [fam, table, set] if matches!(*fam, "inet" | "ip" | "ip6") => (*table, *set),
        _ => {
            return Some(format!(
                "auto_block.kernel_drop.ipset {ipset:?}: expected \"<set>\" or \
                 \"<inet|ip|ip6> <table> <set>\""
            ))
        }
    };
    (!valid(table) || !valid(set) || !valid(&format!("{set}6"))).then(|| {
        format!(
            "auto_block.kernel_drop.ipset {ipset:?}: table and set names must match \
             [A-Za-z_][A-Za-z0-9_]{{0,62}}"
        )
    })
}

fn valid_principal_id(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 128
        && s.trim() == s
        && !s.chars().any(|c| c == ':' || c == '|' || c.is_control())
}

/// `history.driver`, `history.url`, `history.password_file`: the URL
/// matches the driver, a PostgreSQL URL parses and carries no password in
/// its query, and a PostgreSQL history has the key its audit chain and
/// kill switch record are derived from. Messages never quote the URL.
fn validate_history_url(h: &HistoryConfig, e: &mut Vec<String>) {
    let pg = PostgresUrl::is_postgres(&h.url);
    match (h.driver, pg) {
        (HistoryDriver::Sqlite, true) => e.push(
            "history.url is a PostgreSQL URL but history.driver is sqlite (the default): set \
             history.driver: postgres"
                .into(),
        ),
        (HistoryDriver::Postgres, false) => {
            e.push("history.driver is postgres but history.url is not a postgres:// URL".into())
        }
        _ => {}
    }
    if h.url.starts_with("postgres:") && !pg {
        e.push(
            "history.url: write a PostgreSQL URL as postgres://[user@]host[:port]/dbname".into(),
        );
    }
    match PostgresUrl::parse(&h.url) {
        Some(Err(why)) => e.push(why),
        Some(Ok(u)) => {
            if h.password_file.is_some() && u.has_password() {
                e.push(
                    "history.password_file is set and history.url holds a password too: keep \
                     one (the file)"
                        .into(),
                );
            }
            if h.raw_encryption_key_file.is_none() {
                e.push(
                    "a PostgreSQL history needs history.raw_encryption_key_file (32 random \
                     bytes, e.g. `openssl rand -hex 32 > /etc/shield/secrets/raw.key`, mode \
                     0600): the audit chain key and the kill switch record key are derived \
                     from it (there is no data directory next to the database to keep them in)"
                        .into(),
                );
            }
        }
        None => {
            if h.password_file.is_some() {
                e.push("history.password_file is only used with a PostgreSQL history.url".into());
            }
        }
    }
}

/// Warnings about a PostgreSQL history: TLS that is not required (or
/// does not verify the server) to a server on another machine, and the
/// settings that apply to a SQLite history only.
pub(crate) fn history_url_warnings(h: &HistoryConfig) -> Vec<String> {
    let mut w = Vec::new();
    let Some(Ok(u)) = PostgresUrl::parse(&h.url) else {
        return w;
    };
    let env = |k: &str| std::env::var(k).ok();
    if !u.host_is_local(env) {
        match u.sslmode(env).as_str() {
            "verify-full" => {}
            "verify-ca" => w.push(
                "history.url: sslmode=verify-ca checks the PostgreSQL server's certificate \
                 chain but not its name; use sslmode=verify-full"
                    .into(),
            ),
            "require" => w.push(
                "history.url: sslmode=require encrypts the PostgreSQL connection but does not \
                 verify the server's certificate (anyone on the path can stand in for it); use \
                 sslmode=verify-full with sslrootcert=<CA file>"
                    .into(),
            ),
            mode => w.push(format!(
                "history.url: the PostgreSQL server is on another machine and sslmode={mode} \
                 does not require TLS: the audit history and the database password can travel \
                 in plaintext; set sslmode=verify-full with sslrootcert=<CA file>"
            )),
        }
    }
    if h.max_db_mb > 0 {
        w.push(
            "history.max_db_mb applies to a SQLite history only; size a PostgreSQL history \
             with history.retention and the database's own quotas"
                .into(),
        );
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_ids_must_be_principal_safe() {
        let yaml = |id: &str| {
            format!("upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: {id:?}, key: secret }} ] }}\n")
        };
        for bad in ["a:b", "team|x", " a", "a\tb"] {
            let err = crate::Config::from_yaml_str_with(&yaml(bad), |_| None).unwrap_err();
            assert!(err.to_string().contains("principal"), "{bad:?}: {err}");
        }
        crate::Config::from_yaml_str_with(&yaml("team-a_1.prod@x"), |_| None).unwrap();
    }

    fn load(extra: &str) -> Result<crate::Config, crate::ConfigError> {
        crate::Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n{extra}"
            ),
            |_| None,
        )
    }

    /// A classifier `max_windows` below the default loads, with a warning
    /// that longer texts fail.
    #[test]
    fn small_classifier_window_caps_load_with_a_warning() {
        let cfg = |windows: &str| {
            load(&format!(
                "inbound: {{ detectors: {{ classifier: {{ enabled: true{windows} }} }} }}\n"
            ))
            .unwrap()
        };
        let warned = |c: &crate::Config| {
            c.warnings()
                .iter()
                .any(|w| w.contains("classifier.max_windows"))
        };
        let low = cfg(", max_windows: 16");
        assert!(warned(&low));
        assert!(low
            .warnings()
            .iter()
            .any(|w| w.contains("max_windows 16") && w.contains("about 7395 tokens")));
        assert!(!warned(&cfg("")));
        assert!(!warned(&cfg(", max_windows: 128")));
        // A classifier concurrency that is not below the inspection slots.
        let slots = |n: usize| {
            load(&format!(
                "inbound: {{ inspect_concurrency: 4, detectors: {{ classifier: {{ enabled: true, \
                 concurrency: {n} }} }} }}\n"
            ))
            .unwrap()
            .warnings()
            .iter()
            .any(|w| w.contains("classifier.concurrency"))
        };
        assert!(slots(4) && slots(9));
        assert!(!slots(3) && !slots(0));
        assert!(load(
            "inbound: { detectors: { classifier: { enabled: true, max_windows: 129 } } }\n"
        )
        .is_err());
    }

    /// `failure_policy: open` with the classifier on and `over_limit`
    /// unset: a note that requests over its size limits are refused anyway.
    /// Setting `over_limit` (either way), `failure_policy: closed` or the
    /// classifier off: no note.
    #[test]
    fn classifier_over_limit_is_noted_under_failure_policy_open() {
        let noted = |extra: &str| {
            load(extra)
                .unwrap()
                .warnings()
                .iter()
                .any(|w| w.contains("over_limit is refuse unless set"))
        };
        let on = |settings: &str| {
            format!("inbound: {{ detectors: {{ classifier: {{ enabled: true{settings} }} }} }}\n")
        };
        assert!(noted(&format!("failure_policy: open\n{}", on(""))));
        assert!(!noted(&format!(
            "failure_policy: open\n{}",
            on(", over_limit: refuse")
        )));
        assert!(!noted(&format!(
            "failure_policy: open\n{}",
            on(", over_limit: rules_only")
        )));
        assert!(!noted(&on("")));
        assert!(!noted("failure_policy: open\n"));
    }

    /// Raw bodies are stored encrypted or not at all: `store_raw` without
    /// a key is refused when the configuration is checked, not at the next
    /// start of the history store.
    #[test]
    fn store_raw_needs_an_encryption_key() {
        let err = load("history: { store_raw: true }\n").unwrap_err();
        assert!(
            err.to_string()
                .contains("history.store_raw: true requires history.raw_encryption_key_file"),
            "{err}"
        );
        load("history: { store_raw: true, raw_encryption_key_file: /etc/shield/raw.key }\n")
            .unwrap();
        // A key without raw storage is fine (the Responses state key is
        // derived from it too).
        load("history: { store_raw: false, raw_encryption_key_file: /etc/shield/raw.key }\n")
            .unwrap();
        load("history: { store_raw: false }\n").unwrap();
    }

    /// A PostgreSQL history: the driver matches the URL, the URL parses,
    /// has no password query parameter or unknown parameter, the raw key
    /// is set, the password is in the URL or the file (not both). No
    /// message quotes the URL or a value of it.
    #[test]
    fn postgres_history_settings_are_checked() {
        let pw = ["s3", "cr3t", "-pw"].concat();
        let pg = |url: &str, more: &str| {
            format!(
                "history: {{ driver: postgres, url: \"{url}\", \
                 raw_encryption_key_file: /etc/shield/raw.key{more} }}\n"
            )
        };
        load(&pg(
            "postgres://shield@db.example.com:5432/shield?sslmode=verify-full&sslrootcert=/etc/shield/pg-ca.pem",
            ", password_file: /etc/shield/secrets/pg-password",
        ))
        .unwrap();
        load(&pg(
            &format!("postgresql://shield:{pw}@127.0.0.1/shield"),
            "",
        ))
        .unwrap();
        let refused = |yaml: String, want: &str| {
            let err = load(&yaml).unwrap_err().to_string();
            assert!(err.contains(want), "{want:?} not in {err}");
            assert!(!err.contains(&pw), "the password is shown: {err}");
        };
        refused(
            format!(
                "history: {{ url: \"postgres://shield:{pw}@db.example.com/shield\", \
                 raw_encryption_key_file: /k }}\n"
            ),
            "set history.driver: postgres",
        );
        refused(
            "history: { driver: postgres, url: \"sqlite:///var/lib/shield/h.db\" }\n".into(),
            "not a postgres:// URL",
        );
        refused(
            pg(
                &format!("postgres://shield@db.example.com/shield?password={pw}"),
                "",
            ),
            "password= query parameter",
        );
        refused(
            pg(
                &format!("postgres://shield@db.example.com/shield?pasword={pw}"),
                "",
            ),
            "\"pasword\"",
        );
        refused(
            pg("postgres://shield@db.example.com/shield?sslmode=on", ""),
            "sslmode must be one of",
        );
        refused(
            pg(
                &format!("postgres://shield:{pw}@db.example.com/shield"),
                ", password_file: /p",
            ),
            "keep one",
        );
        refused(
            format!(
                "history: {{ driver: postgres, url: \"postgres://shield:{pw}@db.example.com/s\" }}\n"
            ),
            "needs history.raw_encryption_key_file",
        );
        refused(
            "history: { url: \"sqlite:///var/lib/shield/h.db\", password_file: /p }\n".into(),
            "only used with a PostgreSQL",
        );
        refused(
            pg(
                "postgres://shield@db1.example.com,db2.example.com/shield",
                "",
            ),
            "several hosts",
        );
    }

    /// TLS to a PostgreSQL server on another machine: required and
    /// verified, or warned about; a local server needs none.
    #[test]
    fn postgres_history_tls_is_warned_about() {
        let warnings = |url: &str| {
            load(&format!(
                "history: {{ driver: postgres, url: \"{url}\", \
                 raw_encryption_key_file: /etc/shield/raw.key }}\n"
            ))
            .unwrap()
            .warnings()
            .into_iter()
            .filter(|w| w.starts_with("history.url"))
            .collect::<Vec<_>>()
        };
        assert!(warnings("postgres://s@db.example.com/s?sslmode=verify-full").is_empty());
        for local in [
            "postgres://s@127.0.0.1/s",
            "postgres://s@localhost:5433/s?sslmode=disable",
            "postgres://s@[::1]/s",
            "postgres:///s?host=/var/run/postgresql",
        ] {
            assert!(warnings(local).is_empty(), "{local}");
        }
        for (url, want) in [
            (
                "postgres://s@db.example.com/s?sslmode=require",
                "does not verify",
            ),
            (
                "postgres://s@db.example.com/s?sslmode=verify-ca",
                "not its name",
            ),
            ("postgres://s@10.0.0.5/s?sslmode=disable", "plaintext"),
        ] {
            let w = warnings(url);
            assert!(w.iter().any(|w| w.contains(want)), "{url}: {w:?}");
        }
    }

    /// The URL as shown: the password is never part of it.
    #[test]
    fn postgres_history_url_is_shown_without_the_password() {
        let pw = ["p%40ss", "word"].concat();
        let h = crate::HistoryConfig {
            url: format!("postgres://shield:{pw}@db.example.com:5432/shield?sslmode=verify-full"),
            ..Default::default()
        };
        assert_eq!(
            h.url_for_display(),
            "postgres://shield:<redacted>@db.example.com:5432/shield?sslmode=verify-full"
        );
        let bad = crate::HistoryConfig {
            url: format!("postgres://shield:{pw}@db.example.com/s?x=1"),
            ..Default::default()
        };
        assert_eq!(bad.url_for_display(), "postgres://<not shown>");
        let u = PostgresUrl::parse("postgres://shield@db.example.com/shield")
            .unwrap()
            .unwrap();
        assert_eq!(
            u.connect_string(Some("a b@c/d")),
            "postgres://shield:a%20b%40c%2Fd@db.example.com/shield?application_name=llm-shield"
        );
        assert!(!format!("{u:?}").contains("a%20b"));
    }

    /// `admin.manage.enabled` without a second factor anyone can pass
    /// refuses every change: said at startup and by `--check`.
    #[test]
    fn manage_without_a_second_factor_is_warned() {
        let warned = |yaml: &str| {
            load(yaml)
                .unwrap()
                .warnings()
                .iter()
                .any(|w| w.contains("admin.manage.enabled"))
        };
        let admin = "listen: { admin: '127.0.0.1:9000' }\n";
        assert!(!warned(admin));
        assert!(warned(&format!(
            "{admin}admin: {{ manage: {{ enabled: true }} }}\n"
        )));
        assert!(
            warned("admin: { manage: { enabled: true } }\n"),
            "no admin API"
        );
        let hash = "0".repeat(64);
        assert!(!warned(&format!(
            "{admin}admin: {{ manage: {{ enabled: true }}, tokens: [{{ id: kim, sha256: '{hash}', \
             totp_secret_file: /etc/shield/kim.totp }}] }}\n"
        )));
        assert!(!warned(&format!(
            "{admin}admin: {{ manage: {{ enabled: true }}, jwt: {{ issuer: i, audience: [a], \
             jwks_url: 'https://x/jwks', roles: {{ admin: [x] }}, require_amr: [mfa] }} }}\n"
        )));
        assert!(load("admin: { manage: { enabled: true, other: 1 } }\n").is_err());
        assert!(
            !load("mode: enforce\n").unwrap().admin.manage.enabled,
            "off by default"
        );
    }

    /// 0.1.0 (and `shield init --admin 0.0.0.0:..` there) wrote non-loopback
    /// admin listeners without `allow_non_loopback`: the config must still
    /// load; only the admin listener is disabled.
    #[test]
    fn non_loopback_admin_disables_admin_only() {
        let c = load("listen: { api: '0.0.0.0:8443', admin: '0.0.0.0:19000' }\n").unwrap();
        let d = c.disabled_components();
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].0, "admin");
        assert!(d[0].1.contains("allow_non_loopback"), "{}", d[0].1);
        assert!(d[0].1.contains("NOT started"), "{}", d[0].1);
        // Not repeated as a warning (the caller logs it as an error).
        assert!(!c.warnings().iter().any(|w| w.contains("listen.admin")));

        // Dual-stack spelling of loopback is loopback.
        let c = load("listen: { admin: '[::ffff:127.0.0.1]:9000' }\n").unwrap();
        assert!(c.disabled_components().is_empty());
        let c = load("listen: { admin: '127.0.0.1:9000' }\n").unwrap();
        assert!(c.disabled_components().is_empty());

        // Opted in: started; without admin.tls it warns about plaintext.
        let c = load("listen: { admin: '0.0.0.0:9000' }\nadmin: { allow_non_loopback: true }\n")
            .unwrap();
        assert!(c.disabled_components().is_empty());
        assert!(c.warnings().iter().any(|w| w.contains("plaintext")));
    }

    /// `admin.tls.client_auth: optional` lets connections without a
    /// certificate past `client_allowed_identities` (the bearer token
    /// still applies): warned like the same setting on the API listener.
    #[test]
    fn optional_admin_client_auth_with_identities_warns() {
        let tls = |auth: &str| {
            format!(
                "listen: {{ admin: '127.0.0.1:9000' }}\nadmin: {{ tls: {{ cert: /c.pem, key: /k.pem, \
                 client_ca: /ca.pem, client_auth: {auth}, client_allowed_identities: [ops] }} }}\n"
            )
        };
        let warned = |c: &crate::Config| {
            c.warnings()
                .iter()
                .any(|w| w.contains("admin.tls.client_auth is optional"))
        };
        assert!(warned(&load(&tls("optional")).unwrap()));
        assert!(!warned(&load(&tls("required")).unwrap()));
    }

    /// A key id with '.' (or "-") makes signed-user payloads ambiguous:
    /// warned when user signatures are verified, silent otherwise.
    #[test]
    fn dotted_key_ids_warn_with_signed_users() {
        let cfg = |id: &str, secret: bool| {
            let secret = if secret {
                ", signed_user_secret: s3cret"
            } else {
                ""
            };
            crate::Config::from_yaml_str_with(
                &format!(
                    "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: {id:?}, key: secret }} ]{secret} }}\n"
                ),
                |_| None,
            )
            .unwrap()
        };
        let warned = |c: &crate::Config| {
            c.warnings()
                .iter()
                .any(|w| w.contains("signed_user_secret"))
        };
        assert!(warned(&cfg("team.prod", true)));
        assert!(warned(&cfg("-", true)));
        assert!(!warned(&cfg("team-prod", true)));
        assert!(!warned(&cfg("team.prod", false)));
    }

    #[test]
    fn shutdown_grace_bounds_and_split() {
        let c = load("").unwrap();
        assert_eq!(c.listen.shutdown_grace_s, 25);
        assert_eq!(c.listen.shutdown_grace().as_secs(), 25);
        assert_eq!(c.listen.drain_timeout().as_secs(), 20);
        let c = load("listen: { shutdown_grace_s: 4 }\n").unwrap();
        assert_eq!(c.listen.drain_timeout().as_secs(), 3);
        let c = load("listen: { shutdown_grace_s: 1 }\n").unwrap();
        assert!(c.listen.drain_timeout().is_zero());
        let c = load("listen: { shutdown_grace_s: 600 }\n").unwrap();
        assert_eq!(c.listen.drain_timeout().as_secs(), 595);
        for bad in [0, 3601] {
            let err = load(&format!("listen: {{ shutdown_grace_s: {bad} }}\n")).unwrap_err();
            assert!(err.to_string().contains("shutdown_grace_s"), "{err}");
        }
    }

    #[test]
    fn request_policy_zero_values_are_rejected_where_meaningless() {
        for (bad, key) in [
            (
                "inbound: { max_embedding_input_tokens: 0 }",
                "max_embedding_input_tokens",
            ),
            (
                "inbound: { max_embedding_batch_tokens: 0 }",
                "max_embedding_batch_tokens",
            ),
            (
                "inbound: { rate_limit: { per_ip_authenticated_rpm: 0 } }",
                "per_ip_authenticated_rpm",
            ),
            (
                "inbound: { http: { max_inflight_per_client_authenticated: 0 } }",
                "max_inflight_per_client_authenticated",
            ),
            (
                "inbound: { inspect_concurrency: 1025 }",
                "inspect_concurrency",
            ),
            (
                "inbound: { inspect_queue_wait_ms: 60001 }",
                "inspect_queue_wait_ms",
            ),
        ] {
            let err = load(&format!("{bad}\n")).map(|_| ()).unwrap_err();
            assert!(err.to_string().contains(key), "{bad}: {err}");
        }
        // 0 = fixed timeout / fixed scan allowance.
        let c =
            load("inbound: { detector_timeout_per_mib_ms: 0, detect_budget_scale: 0 }\n").unwrap();
        assert_eq!(c.inbound.detect_budget_scale, 0);
        let c = load("").unwrap();
        assert_eq!(c.inbound.inspect_concurrency, 0);
        assert_eq!(c.inbound.inspect_queue_wait_ms, 2000);
        for (slots, wait) in [(0, 0), (1024, 60_000)] {
            let c = load(&format!(
                "inbound: {{ inspect_concurrency: {slots}, inspect_queue_wait_ms: {wait} }}\n"
            ))
            .unwrap();
            assert_eq!(c.inbound.inspect_concurrency, slots);
            assert_eq!(c.inbound.inspect_queue_wait_ms, wait);
        }
    }

    #[test]
    fn system_text_template_kwargs_warn() {
        let c = load("").unwrap();
        assert!(!c
            .warnings()
            .iter()
            .any(|w| w.contains("chat_template_kwargs_allow")));
        let c = load(
            "inbound: { params: { chat_template_kwargs_allow: [enable_thinking, model_identity, documents] } }\n",
        )
        .unwrap();
        let w: Vec<String> = c
            .warnings()
            .into_iter()
            .filter(|w| w.contains("chat_template_kwargs_allow"))
            .collect();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("model_identity") && w[0].contains("documents"),
            "{w:?}"
        );
        assert!(!w[0].contains("\"enable_thinking\""), "{w:?}");
    }

    /// `UpstreamConfig::validate` / `warnings` are part of the config-wide
    /// checks.
    #[test]
    fn upstream_section_checks_apply() {
        let up = |extra: &str| {
            crate::Config::from_yaml_str_with(
                &format!(
                    "upstream: {{ url: 'http://127.0.0.1:1', {extra} }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n"
                ),
                |_| None,
            )
        };
        for bad in [
            "max_response_mb: 0",
            "max_response_mb: 5000",
            "max_buffered_response_mb: 2000000",
        ] {
            let err = up(bad).map(|_| ()).unwrap_err();
            let key = bad.split(':').next().unwrap();
            assert!(err.to_string().contains(key), "{bad}: {err}");
        }
        let c = up("idle_timeout_s: 10").unwrap();
        assert!(
            c.warnings().iter().any(|w| w.contains("idle_timeout_s")),
            "{:?}",
            c.warnings()
        );
        let c = up("timeout_s: 120").unwrap();
        assert!(!c.warnings().iter().any(|w| w.contains("idle_timeout_s")));
    }

    #[test]
    fn hosts() {
        assert_eq!(
            url_host("http://127.0.0.1:8000/v1").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            url_host("https://u:p@Model.corp/x").as_deref(),
            Some("model.corp")
        );
        assert_eq!(url_host("http://[::1]:80").as_deref(), Some("::1"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("10.0.0.2"));
    }

    #[test]
    fn key_fetch_proxy_urls() {
        for ok in [
            "http://proxy.example.com:3128",
            "https://proxy.example.com",
            "http://proxy.example.com:3128/",
            "http://user:p%40ss@proxy.example.com:8080",
            "http://10.0.0.1:3128",
            "http://[2001:db8::1]:3128",
            "http://[::1]",
        ] {
            assert_eq!(check_proxy_url(ok), Ok(()), "{ok}");
        }
        for bad in [
            "proxy.example.com:3128",
            "socks5://proxy.example.com:1080",
            "ftp://proxy.example.com",
            "http://proxy.example.com:3128/path",
            "http://proxy.example.com/?x=1",
            "http://proxy.example.com#f",
            "http://",
            "http://:3128",
            "http://@proxy.example.com",
            "http://proxy.example.com:0",
            "http://proxy.example.com:99999",
            "http://proxy.example.com:x",
            "http://[2001:db8::1",
            "http://[nothex]:1",
            "http://[::1]x",
            "http://proxy example.com",
            "http://pro_xy.example.com",
        ] {
            assert!(check_proxy_url(bad).is_err(), "{bad}");
        }
    }

    /// `auth.key_fetch_proxy` is checked at load, and the error never
    /// repeats the value (its user info may hold a password).
    #[test]
    fn key_fetch_proxy_is_validated_without_repeating_it() {
        let secret = ["hunter", "2-proxy"].concat();
        let err = crate::Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: k }} ], \
                 key_fetch_proxy: 'http://u:{secret}@proxy.example.com/x' }}\n"
            ),
            |_| None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("auth.key_fetch_proxy"), "{err}");
        assert!(!err.contains(&secret), "{err}");

        // Valid, but nothing fetches keys: a warning.
        let c = crate::Config::from_yaml_str_with(
            "upstream: { url: 'http://127.0.0.1:1' }\n\
             auth: { keys: [ { id: a, key: k } ], key_fetch_proxy: 'http://proxy.example.com:3128' }\n",
            |_| None,
        )
        .unwrap();
        assert_eq!(
            c.auth.key_fetch_proxy.as_deref(),
            Some("http://proxy.example.com:3128")
        );
        assert!(c.warnings().iter().any(|w| w.contains("key_fetch_proxy")));
        let c = crate::Config::from_yaml_str_with(
            "upstream: { url: 'http://127.0.0.1:1' }\n\
             auth: { keys: [ { id: a, key: k } ], key_fetch_proxy: 'http://proxy.example.com:3128', \
             cloudflare_access: { team_domain: example.cloudflareaccess.com, audience: [x] } }\n",
            |_| None,
        )
        .unwrap();
        assert!(!c.warnings().iter().any(|w| w.contains("key_fetch_proxy")));
        // Unset by default.
        assert!(load("").unwrap().auth.key_fetch_proxy.is_none());
    }

    /// `auth.check_before_routing`: off by default; without
    /// `auth.required` it only refuses wrong credentials first (a warning).
    #[test]
    fn check_before_routing_defaults_off_and_warns_without_required_auth() {
        let c = load("").unwrap();
        assert!(!c.auth.check_before_routing);
        assert!(!c
            .warnings()
            .iter()
            .any(|w| w.contains("check_before_routing")));
        let on = |required: bool| {
            crate::Config::from_yaml_str_with(
                &format!(
                    "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ required: {required}, \
                     keys: [ {{ id: a, key: k }} ], check_before_routing: true }}\n"
                ),
                |_| None,
            )
            .unwrap()
        };
        let c = on(true);
        assert!(c.auth.check_before_routing);
        assert!(!c
            .warnings()
            .iter()
            .any(|w| w.contains("check_before_routing")));
        assert!(on(false)
            .warnings()
            .iter()
            .any(|w| w.contains("check_before_routing")));
    }

    fn upstream(fields: &str) -> Result<crate::Config, crate::ConfigError> {
        crate::Config::from_yaml_str_with(
            &format!("upstream: {{ {fields} }}\nauth: {{ required: false }}\n"),
            |_| None,
        )
    }

    #[test]
    fn url_replaces_v1_maps_paths_and_is_validated() {
        // Default: the client path is appended unchanged.
        let c = upstream("url: 'https://gw.example.com/base'").unwrap();
        assert!(!c.upstream.url_replaces_v1);
        assert_eq!(
            c.upstream.upstream_path("/v1/chat/completions"),
            "/v1/chat/completions"
        );
        let c = upstream("url: 'https://gw.example.com/v1/acct/gw/compat', url_replaces_v1: true")
            .unwrap();
        let u = &c.upstream;
        assert_eq!(u.upstream_path("/v1/chat/completions"), "/chat/completions");
        assert_eq!(u.upstream_path("/v1/models"), "/models");
        assert_eq!(u.upstream_path("/v1"), "");
        assert_eq!(
            u.upstream_path("/v1/responses/resp_1/input_items?limit=2"),
            "/responses/resp_1/input_items?limit=2"
        );
        assert_eq!(u.upstream_path("/v1?x"), "?x");
        // Only a whole leading `/v1` segment.
        assert_eq!(u.upstream_path("/v10/x"), "/v10/x");
        assert_eq!(u.upstream_path("/api/chat"), "/api/chat");
        assert!(!c.warnings().iter().any(|w| w.contains("/v1/v1")));

        for (fields, want) in [
            (
                "url: 'https://gw.example.com', url_replaces_v1: true",
                "with a path",
            ),
            (
                "url: 'https://gw.example.com/', url_replaces_v1: true",
                "with a path",
            ),
            (
                "url: 'https://gw.example.com/x', url_replaces_v1: true, flavor: ollama",
                "flavor: openai",
            ),
            (
                "url: 'https://gw.example.com/x', url_replaces_v1: true, flavor: auto",
                "flavor: openai",
            ),
        ] {
            let err = upstream(fields).unwrap_err().to_string();
            assert!(err.contains(want), "{fields}: {err}");
        }
        // The integrity probe maps its paths the same way.
        crate::Config::from_yaml_str_with(
            "upstream: { url: 'https://gw.example.com/x', url_replaces_v1: true }\n\
             auth: { required: false }\nintegrity_probe: { enabled: true }\n",
            |_| None,
        )
        .unwrap();

        // A base that ends in /v1 without the option: a warning.
        let c = upstream("url: 'https://gw.example.com/openai/v1/'").unwrap();
        assert!(c.warnings().iter().any(|w| w.contains("/v1/v1")));
        let c = upstream("url: 'https://gw.example.com/openai/v1', url_replaces_v1: true").unwrap();
        assert_eq!(
            c.upstream.upstream_path("/v1/chat/completions"),
            "/chat/completions"
        );
        assert!(!c.warnings().iter().any(|w| w.contains("/v1/v1")));
    }
}
