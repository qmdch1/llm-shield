//! Webhook delivery worker (docs/04 sections 1-3).
//!
//! Consumes the `deliveries` outbox written by `shield-history`, POSTs the
//! stored payload to each target with an HMAC signature, retries with
//! exponential backoff, keeps a circuit breaker per target and folds
//! repeated (key, category) alerts into digest notifications.
//!
//! Entry point: [`spawn`].
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use sha2::Sha256;
use shield_config::{NotifyConfig, NotifyFormat, NotifyTarget};
use shield_core::Severity;
use shield_history::{
    status, DeliveryUpdate, DigestRecord, DueDelivery, HistoryError, HistorySink, HistoryStore,
    NotifyTargetRow,
};
use tokio::task::JoinHandle;

/// Backoff schedule after the n-th failed attempt (docs/04: 1s → 5s → 30s → 5m → 30m → 1h).
pub const BACKOFF: [Duration; 6] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(300),
    Duration::from_secs(1800),
    Duration::from_secs(3600),
];

/// Delay before the next attempt after `attempts` failed attempts (>= 1).
pub fn backoff(attempts: i64) -> Duration {
    let idx = (attempts.max(1) as usize - 1).min(BACKOFF.len() - 1);
    BACKOFF[idx]
}

/// `v1=<hex(HMAC_SHA256(secret, timestamp + "." + body))>`.
pub fn sign(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("v1={}", hex::encode(mac.finalize().into_bytes()))
}

/// Constant-time verification of a [`sign`] header (for receivers / tests).
pub fn verify(secret: &str, timestamp: i64, body: &[u8], header: &str) -> bool {
    let Some(hex_sig) = header.strip_prefix("v1=") else {
        return false;
    };
    let Ok(sig) = hex::decode(hex_sig) else {
        return false;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

/// SSRF policy for webhook targets (config-defined and runtime-added).
///
/// Enforced three times: when a target is registered (static URL checks
/// plus a DNS lookup), at startup for `notify.targets`, and at send time,
/// where the HTTP client resolves the host through [`VettingResolver`] and
/// connects only to the addresses it vetted (no second lookup, so DNS
/// rebinding cannot swap in an internal address). Proxies are disabled.
#[derive(Debug, Clone, Default)]
pub struct UrlPolicy {
    /// Allow `http://` (default: https only).
    pub allow_http: bool,
    /// Addresses in these ranges are accepted even if private/loopback
    /// (explicit allow-list for internal webhook receivers).
    pub allowed_nets: Vec<IpNet>,
    /// Accept any address (tests only).
    pub allow_any_ip: bool,
}

impl UrlPolicy {
    /// Policy from the environment (until the config schema carries it):
    /// `SHIELD_NOTIFY_ALLOW_HTTP=1` and `SHIELD_NOTIFY_ALLOWED_NETS=10.0.0.0/8,fd00::/8`.
    pub fn from_env() -> Result<Self, String> {
        let allow_http = std::env::var("SHIELD_NOTIFY_ALLOW_HTTP")
            .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let mut allowed_nets = Vec::new();
        if let Ok(v) = std::env::var("SHIELD_NOTIFY_ALLOWED_NETS") {
            for part in v.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                let net = part
                    .parse::<IpNet>()
                    .or_else(|_| part.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| format!("SHIELD_NOTIFY_ALLOWED_NETS: invalid network {part:?}"))?;
                allowed_nets.push(net);
            }
        }
        Ok(Self {
            allow_http,
            allowed_nets,
            allow_any_ip: false,
        })
    }

    /// True when the policy lets the client connect to `ip`.
    pub fn ip_allowed(&self, ip: IpAddr) -> bool {
        self.allow_any_ip
            || self.allowed_nets.iter().any(|n| n.contains(&ip))
            || !is_internal_ip(ip)
    }
}

fn v4_internal(v: Ipv4Addr) -> bool {
    let o = v.octets();
    v.is_loopback()
        || v.is_private()
        || v.is_link_local() // 169.254.0.0/16, incl. cloud metadata 169.254.169.254
        || v.is_unspecified()
        || v.is_broadcast()
        || v.is_multicast()
        || v.is_documentation()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

/// Loopback, private, link-local, metadata, CGNAT, multicast, reserved,
/// documentation and IPv6 equivalents (ULA `fc00::/7` incl. `fd00::/8`,
/// link-local, site-local, multicast). IPv4 embedded in IPv6 (mapped,
/// compatible, NAT64 `64:ff9b::/96`, IPv4-translated `::ffff:0:0/96`, 6to4
/// `2002::/16`) is checked as IPv4; the local-use NAT64 prefix
/// `64:ff9b:1::/48` (RFC 8215) is always internal.
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v4_internal(v),
        IpAddr::V6(v) => {
            let seg = v.segments();
            if let Some(v4) = v.to_ipv4_mapped() {
                return v4_internal(v4);
            }
            let embedded = |hi: u16, lo: u16| Ipv4Addr::from(((hi as u32) << 16) | lo as u32);
            if seg[..6] == [0, 0, 0, 0, 0, 0] && !v.is_loopback() && !v.is_unspecified() {
                // Deprecated IPv4-compatible ::a.b.c.d
                return v4_internal(embedded(seg[6], seg[7]));
            }
            if seg[0] == 0x64 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
                return v4_internal(embedded(seg[6], seg[7]));
            }
            if seg[0] == 0x64 && seg[1] == 0xff9b && seg[2] == 1 {
                // 64:ff9b:1::/48 local-use NAT64 (RFC 8215): translates into
                // a private network by definition, whatever IPv4 it embeds.
                return true;
            }
            if seg[..4] == [0, 0, 0, 0] && seg[4] == 0xffff && seg[5] == 0 {
                // IPv4-translated ::ffff:0:a.b.c.d (RFC 2765 / SIIT).
                return v4_internal(embedded(seg[6], seg[7]));
            }
            if seg[0] == 0x2002 {
                return v4_internal(embedded(seg[1], seg[2]));
            }
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
                || (seg[0] == 0x2001 && seg[1] == 0) // Teredo
                || (seg[0] == 0x0100 && seg[1..4] == [0, 0, 0]) // discard 100::/64
        }
    }
}

fn is_localhost_name(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    h.eq_ignore_ascii_case("localhost") || h.to_ascii_lowercase().ends_with(".localhost")
}

/// Validates a webhook URL statically: scheme, no credentials, no
/// `localhost` names, and literal IP hosts must pass the policy. Hostnames
/// are vetted at resolution time ([`vet_target_url`], [`VettingResolver`]).
pub fn validate_target_url(url: &str, policy: &UrlPolicy) -> Result<(), String> {
    let u = reqwest::Url::parse(url).map_err(|e| format!("invalid url: {e}"))?;
    match u.scheme() {
        "https" => {}
        "http" if policy.allow_http => {}
        s => return Err(format!("scheme {s:?} not allowed (https required)")),
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("credentials in url are not allowed".into());
    }
    match u.host().ok_or("url has no host")? {
        url::Host::Domain(d) => {
            if is_localhost_name(d) && !policy.allow_any_ip {
                return Err("localhost targets are not allowed".into());
            }
        }
        url::Host::Ipv4(v) => check_ip(IpAddr::V4(v), policy)?,
        url::Host::Ipv6(v) => check_ip(IpAddr::V6(v), policy)?,
    }
    Ok(())
}

fn check_ip(ip: IpAddr, policy: &UrlPolicy) -> Result<(), String> {
    if policy.ip_allowed(ip) {
        Ok(())
    } else {
        Err(format!("target address {ip} is not allowed"))
    }
}

/// Future returned by [`HostLookup::lookup`].
pub type LookupFuture = Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>>;

/// Name resolution used by the notifier (pluggable for tests).
pub trait HostLookup: Send + Sync + 'static {
    fn lookup(&self, host: String) -> LookupFuture;
}

/// System resolver (`getaddrinfo` via tokio).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemLookup;

impl HostLookup for SystemLookup {
    fn lookup(&self, host: String) -> LookupFuture {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .map(|a| a.ip())
                .collect())
        })
    }
}

/// Resolves `host` and checks every address against the policy. Any
/// disallowed address rejects the whole answer.
pub async fn resolve_vetted(
    host: &str,
    policy: &UrlPolicy,
    lookup: &dyn HostLookup,
) -> Result<Vec<IpAddr>, String> {
    if is_localhost_name(host) && !policy.allow_any_ip {
        return Err("localhost targets are not allowed".into());
    }
    let ips = lookup
        .lookup(host.to_string())
        .await
        .map_err(|e| format!("cannot resolve {host}: {e}"))?;
    if ips.is_empty() {
        return Err(format!("cannot resolve {host}: no addresses"));
    }
    if let Some(bad) = ips.iter().find(|ip| !policy.ip_allowed(**ip)) {
        return Err(format!(
            "{host} resolves to {bad}, which is not allowed (internal address; allow-list it explicitly)"
        ));
    }
    Ok(ips)
}

/// Outcome of a failed [`vet_target_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VetError {
    /// The URL or an address it resolves to violates the policy.
    Rejected(String),
    /// The host does not resolve (right now). Not an SSRF risk by itself:
    /// the send-time resolver re-checks whatever it resolves to later.
    Unresolved(String),
}

impl std::fmt::Display for VetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VetError::Rejected(m) | VetError::Unresolved(m) => f.write_str(m),
        }
    }
}

/// Static checks plus DNS resolution of the host (for target registration
/// and startup validation).
pub async fn vet_target_url(
    url: &str,
    policy: &UrlPolicy,
    lookup: &dyn HostLookup,
) -> Result<(), VetError> {
    validate_target_url(url, policy).map_err(VetError::Rejected)?;
    let u =
        reqwest::Url::parse(url).map_err(|e| VetError::Rejected(format!("invalid url: {e}")))?;
    if let Some(url::Host::Domain(d)) = u.host() {
        resolve_vetted(d, policy, lookup).await.map_err(|e| {
            if e.starts_with("cannot resolve") {
                VetError::Unresolved(e)
            } else {
                VetError::Rejected(e)
            }
        })?;
    }
    Ok(())
}

/// reqwest resolver that vets every resolved address and hands the client
/// only those, so the connection goes to the address that was checked.
pub struct VettingResolver {
    policy: UrlPolicy,
    lookup: Arc<dyn HostLookup>,
}

impl VettingResolver {
    pub fn new(policy: UrlPolicy, lookup: Arc<dyn HostLookup>) -> Self {
        Self { policy, lookup }
    }
}

impl reqwest::dns::Resolve for VettingResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let policy = self.policy.clone();
        let lookup = self.lookup.clone();
        Box::pin(async move {
            let ips = resolve_vetted(&host, &policy, lookup.as_ref())
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            let addrs: reqwest::dns::Addrs =
                Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// Full error chain of a reqwest error (the resolver's reason is a source).
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(s) = cur {
        let m = s.to_string();
        if !out.contains(&m) {
            out.push_str(": ");
            out.push_str(&m);
        }
        cur = s.source();
    }
    out
}

/// Longest value (model, key / user id, rule id, ...) copied into a Slack
/// message; the whole text is capped at [`SLACK_TEXT_CAP`].
pub const SLACK_FIELD_CAP: usize = 120;
/// Longest Slack message text.
pub const SLACK_TEXT_CAP: usize = 1500;

/// Escapes a value for Slack `mrkdwn` text (OPS-3): control characters,
/// newlines and bidi / zero-width characters are removed (one line, no
/// forged log lines), the length is capped, and `&`, `<`, `>` are escaped
/// as Slack requires, so client-controlled text can never form
/// `<!channel>` / `<@U…>` mentions or `<url|label>` disguised links.
pub fn slack_escape(s: &str, max: usize) -> String {
    let clean = shield_history::record::sanitize_display(s, max);
    let mut out = String::with_capacity(clean.len() + 8);
    for c in clean.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// Slack incoming-webhook body (`{"text": ...}`) for a Shield event payload.
/// Every interpolated value is escaped with [`slack_escape`]; mention
/// parsing (`link_names`) and unfurling are turned off. A payload that is
/// not JSON is escaped as a whole.
pub fn slack_body(payload: &str) -> String {
    let e = |x: &str| slack_escape(x, SLACK_FIELD_CAP);
    let text = match serde_json::from_str::<serde_json::Value>(payload) {
        Ok(v) => {
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("");
            let mut t = format!(
                "[{}] {} {}",
                e(&s("severity").to_ascii_uppercase()),
                e(s("type")),
                slack_escape(s("summary"), SLACK_TEXT_CAP / 2)
            );
            let mut extra = Vec::new();
            if !s("action").is_empty() {
                extra.push(format!("action={}", e(s("action"))));
            }
            if v.get("shadow").and_then(|x| x.as_bool()) == Some(true) {
                extra.push("shadow".into());
            }
            if let Some(r) = v.get("request") {
                for k in ["client_ip", "key_id", "user_id", "model"] {
                    if let Some(x) = r.get(k).and_then(|x| x.as_str()) {
                        extra.push(format!("{k}={}", e(x)));
                    }
                }
            }
            let rules: Vec<String> = v
                .get("findings")
                .and_then(|f| f.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|f| f.get("rule_id").and_then(|x| x.as_str()))
                        .take(5)
                        .map(e)
                        .collect()
                })
                .unwrap_or_default();
            if !rules.is_empty() {
                extra.push(format!("rules={}", rules.join(",")));
            }
            if !s("node").is_empty() {
                extra.push(format!("node={}", e(s("node"))));
            }
            if !extra.is_empty() {
                t.push_str(" (");
                t.push_str(&extra.join(" "));
                t.push(')');
            }
            if !s("history_url").is_empty() {
                t.push(' ');
                t.push_str(&slack_escape(s("history_url"), 2 * SLACK_FIELD_CAP));
            }
            t
        }
        Err(_) => slack_escape(payload, SLACK_TEXT_CAP),
    };
    let text = cap_chars(&text, SLACK_TEXT_CAP);
    serde_json::json!({
        "text": text,
        "link_names": 0,
        "unfurl_links": false,
        "unfurl_media": false,
    })
    .to_string()
}

/// Caps already-escaped text without cutting an `&amp;`-style entity.
fn cap_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    if let Some(amp) = out.rfind('&') {
        if !out[amp..].contains(';') {
            out.truncate(amp);
        }
    }
    out.push('…');
    out
}

/// Synthetic low-risk `system.test` event payload.
pub fn test_event_body(event_id: &str, now: DateTime<Utc>, node: &str) -> String {
    serde_json::json!({
        "version": shield_history::record::PAYLOAD_VERSION,
        "event_id": event_id,
        "occurred_at": shield_history::clock::fmt_ts(now),
        "type": "system.test",
        "severity": "info",
        "action": "allow",
        "node": node,
        "findings": [],
        "summary": "LLM Shield 테스트 알림",
    })
    .to_string()
}

/// Webhook HTTP client: vetted resolver, no redirects, no proxies.
fn build_client(opts: &NotifyOptions) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(opts.timeout)
        .redirect(reqwest::redirect::Policy::none())
        // Connect only to addresses the policy vetted (no DNS rebinding),
        // and never through an environment-configured proxy.
        .no_proxy()
        .dns_resolver(Arc::new(VettingResolver::new(
            opts.url_policy.clone(),
            opts.lookup.clone(),
        )))
        .user_agent("llm-shield-notify/1")
        .build()
        .map_err(|e| format!("http client: {e}"))
}

/// One signed POST of an event payload (formatted per `format`).
#[allow(clippy::too_many_arguments)]
async fn post_event(
    client: &reqwest::Client,
    policy: &UrlPolicy,
    url: &str,
    secret: Option<&str>,
    event_id: &str,
    event_type: &str,
    payload: &str,
    format: NotifyFormat,
    ts: i64,
) -> Result<u16, String> {
    // Literal-IP hosts bypass the resolver: check them (and the scheme)
    // here. Hostnames are vetted by `VettingResolver` at connect time.
    validate_target_url(url, policy).map_err(|e| format!("target rejected by url policy: {e}"))?;
    let body = match format {
        NotifyFormat::Generic => payload.to_string(),
        NotifyFormat::Slack => slack_body(payload),
    };
    let mut req = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("X-Shield-Event-Id", event_id)
        .header("X-Shield-Event-Type", event_type)
        .header("X-Shield-Timestamp", ts.to_string());
    if let Some(s) = secret.filter(|s| !s.is_empty()) {
        req = req.header("X-Shield-Signature", sign(s, ts, body.as_bytes()));
    }
    match req.body(body).send().await {
        Ok(r) => Ok(r.status().as_u16()),
        Err(e) if e.is_timeout() => Err("timeout".into()),
        Err(e) => Err(format!("request failed: {}", error_chain(&e))),
    }
}

fn test_result(res: Result<u16, String>) -> TestResult {
    match res {
        Ok(code) => TestResult {
            ok: (200..300).contains(&code),
            http_status: Some(code),
            error: None,
        },
        Err(e) => TestResult {
            ok: false,
            http_status: None,
            error: Some(e),
        },
    }
}

/// Sends a synthetic `system.test` event to a configured target without a
/// running Shield (no history store): same URL policy, resolver, payload
/// format and HMAC signing as real deliveries. Used by `shield test alert`.
pub async fn send_test_event(
    target: &NotifyTarget,
    node: &str,
    opts: &NotifyOptions,
) -> TestResult {
    let client = match build_client(opts) {
        Ok(c) => c,
        Err(e) => return test_result(Err(e)),
    };
    let id = format!("evt_test_{}", uuid::Uuid::now_v7().simple());
    let now = Utc::now();
    let body = test_event_body(&id, now, node);
    test_result(
        post_event(
            &client,
            &opts.url_policy,
            &target.url,
            target.secret.as_deref(),
            &id,
            "system.test",
            &body,
            target.effective_format(),
            now.timestamp(),
        )
        .await,
    )
}

/// Options not (yet) present in [`NotifyConfig`].
#[derive(Clone)]
pub struct NotifyOptions {
    pub timeout: Duration,
    /// Deliveries older than this become `dead`.
    pub give_up_after: Duration,
    /// Consecutive failures that open a target's circuit.
    pub breaker_threshold: u32,
    /// How long an open circuit rejects attempts before a half-open probe.
    pub breaker_cooldown: Duration,
    /// Fallback poll interval when nothing wakes the worker.
    pub poll_interval: Duration,
    pub batch_size: u32,
    pub url_policy: UrlPolicy,
    /// Name resolution (system resolver by default).
    pub lookup: Arc<dyn HostLookup>,
}

impl std::fmt::Debug for NotifyOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotifyOptions")
            .field("timeout", &self.timeout)
            .field("give_up_after", &self.give_up_after)
            .field("breaker_threshold", &self.breaker_threshold)
            .field("breaker_cooldown", &self.breaker_cooldown)
            .field("poll_interval", &self.poll_interval)
            .field("batch_size", &self.batch_size)
            .field("url_policy", &self.url_policy)
            .finish_non_exhaustive()
    }
}

impl Default for NotifyOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            give_up_after: Duration::from_secs(24 * 3600),
            breaker_threshold: 5,
            breaker_cooldown: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1),
            batch_size: 100,
            url_policy: UrlPolicy::default(),
            lookup: Arc::new(SystemLookup),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Breaker {
    failures: u32,
    open_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct DedupWindow {
    start: DateTime<Utc>,
    severity: Severity,
    suppressed: u64,
    samples: Vec<String>,
}

/// Circuit state of a target (admin view).
#[derive(Debug, Clone, serde::Serialize)]
pub struct CircuitState {
    pub target_id: String,
    pub consecutive_failures: u32,
    pub open_until: Option<DateTime<Utc>>,
}

struct Inner {
    store: HistoryStore,
    history: Arc<HistorySink>,
    client: reqwest::Client,
    node: String,
    dedup_window: chrono::Duration,
    opts: NotifyOptions,
    breakers: Mutex<HashMap<String, Breaker>>,
    /// Payload format of config targets by URL (others: by URL host).
    formats: HashMap<String, NotifyFormat>,
    /// (target_id, dedup key) -> window.
    dedup: Mutex<HashMap<(String, String), DedupWindow>>,
}

/// Delivery worker. Cheap to clone.
#[derive(Clone)]
pub struct Notifier {
    inner: Arc<Inner>,
}

/// Result of a test delivery.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TestResult {
    pub ok: bool,
    pub http_status: Option<u16>,
    pub error: Option<String>,
}

fn dur(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}

/// Event types folded by the dedup window. `system.*` (checkpoints,
/// degradation, integrity) and digests are always delivered.
fn dedupable(kind: &str) -> bool {
    !(kind.starts_with("system.") || kind == "digest")
}

/// Dedup key of a delivery (OPS-6). `principal.*` events are keyed by
/// event type, blocked principal and level, so each new block and each
/// level change notifies once per target and window while repeats are
/// folded into the digest; alerts are keyed by requester and category.
fn dedup_key(d: &DueDelivery) -> String {
    if d.event_type.starts_with("principal.") {
        return format!(
            "{}|{}|level:{}",
            d.event_type,
            d.block_target.as_deref().unwrap_or("-"),
            d.block_level
                .map_or_else(|| "-".to_string(), |l| l.to_string())
        );
    }
    let who = d
        .user_id
        .as_ref()
        .map(|u| format!("user:{u}"))
        .or_else(|| d.key_id.as_ref().map(|k| format!("key:{k}")))
        .or_else(|| d.client_ip.as_ref().map(|i| format!("ip:{i}")))
        .unwrap_or_else(|| "-".into());
    format!("{who}|{}", d.category.as_deref().unwrap_or("-"))
}

impl Notifier {
    /// Builds a notifier (does not spawn anything; see [`spawn`]).
    pub fn new(
        cfg: &NotifyConfig,
        history: Arc<HistorySink>,
        opts: NotifyOptions,
    ) -> Result<Self, HistoryError> {
        let client = build_client(&opts).map_err(HistoryError::Config)?;
        let formats = cfg
            .targets
            .iter()
            .map(|t| (t.url.clone(), t.effective_format()))
            .collect();
        Ok(Self {
            inner: Arc::new(Inner {
                store: history.store().clone(),
                history,
                client,
                node: cfg.node.clone().unwrap_or_else(|| "shield".into()),
                dedup_window: chrono::Duration::seconds(cfg.dedup_window_s as i64),
                opts,
                breakers: Mutex::new(HashMap::new()),
                formats,
                dedup: Mutex::new(HashMap::new()),
            }),
        })
    }

    pub fn url_policy(&self) -> &UrlPolicy {
        &self.inner.opts.url_policy
    }

    /// Full SSRF check of a target URL (static checks + DNS) with this
    /// notifier's policy and resolver. Use before registering a target.
    pub async fn vet_url(&self, url: &str) -> Result<(), VetError> {
        vet_target_url(
            url,
            &self.inner.opts.url_policy,
            self.inner.opts.lookup.as_ref(),
        )
        .await
    }

    pub fn circuits(&self) -> Vec<CircuitState> {
        let g = self
            .inner
            .breakers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<CircuitState> = g
            .iter()
            .map(|(k, b)| CircuitState {
                target_id: k.clone(),
                consecutive_failures: b.failures,
                open_until: b.open_until,
            })
            .collect();
        v.sort_by(|a, b| a.target_id.cmp(&b.target_id));
        v
    }

    fn now(&self) -> DateTime<Utc> {
        self.inner.store.now()
    }

    /// Processes every due delivery once. Returns how many were handled.
    pub async fn process_due(&self) -> Result<usize, HistoryError> {
        self.flush_digests();
        let now = self.now();
        let due = self
            .inner
            .store
            .due_deliveries(now, self.inner.opts.batch_size)
            .await?;
        let n = due.len();
        for d in due {
            if let Err(e) = self.handle(d).await {
                tracing::error!(error = %e, "delivery bookkeeping failed");
            }
        }
        Ok(n)
    }

    async fn handle(&self, d: DueDelivery) -> Result<(), HistoryError> {
        let now = self.now();
        // Circuit breaker: postpone without counting an attempt.
        let open_until = {
            let g = self
                .inner
                .breakers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            g.get(&d.target_id).and_then(|b| b.open_until)
        };
        if let Some(until) = open_until {
            if until > now {
                return self.inner.store.postpone_delivery(&d.id, until).await;
            }
        }

        if self.suppress(&d, now) {
            return self
                .inner
                .store
                .update_delivery(
                    &d.id,
                    &DeliveryUpdate {
                        status: status::SUPPRESSED,
                        attempts: d.attempts,
                        next_attempt_at_ms: now.timestamp_millis(),
                        last_http_status: None,
                        last_error: Some("deduplicated".into()),
                        delivered_at_ms: None,
                    },
                )
                .await;
        }

        let res = self
            .post(
                &d.target_url,
                d.secret.as_deref(),
                &d.event_id,
                &d.event_type,
                &d.payload,
            )
            .await;
        let attempts = d.attempts + 1;
        let now = self.now();
        let update = match res {
            Ok(code) if (200..300).contains(&code) => {
                self.record_result(&d.target_id, true, now);
                DeliveryUpdate {
                    status: status::DELIVERED,
                    attempts,
                    next_attempt_at_ms: now.timestamp_millis(),
                    last_http_status: Some(code as i64),
                    last_error: None,
                    delivered_at_ms: Some(now.timestamp_millis()),
                }
            }
            other => {
                self.record_result(&d.target_id, false, now);
                let (code, err) = match other {
                    Ok(code) => (Some(code as i64), format!("HTTP {code}")),
                    Err(e) => (None, e),
                };
                let created = shield_history::clock::from_ms(d.created_at_ms);
                let next = now + dur(backoff(attempts));
                let dead = next - created >= dur(self.inner.opts.give_up_after);
                tracing::warn!(target_id = %d.target_id, event_id = %d.event_id, attempts, error = %err, dead, "webhook delivery failed");
                DeliveryUpdate {
                    status: if dead { status::DEAD } else { status::FAILED },
                    attempts,
                    next_attempt_at_ms: next.timestamp_millis(),
                    last_http_status: code,
                    last_error: Some(err),
                    delivered_at_ms: None,
                }
            }
        };
        self.inner.store.update_delivery(&d.id, &update).await
    }

    fn record_result(&self, target: &str, ok: bool, now: DateTime<Utc>) {
        let mut g = self
            .inner
            .breakers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let b = g.entry(target.to_string()).or_default();
        if ok {
            *b = Breaker::default();
        } else {
            b.failures += 1;
            if b.failures >= self.inner.opts.breaker_threshold {
                b.open_until = Some(now + dur(self.inner.opts.breaker_cooldown));
                tracing::warn!(target_id = %target, failures = b.failures, "notify circuit opened");
            }
        }
    }

    /// True when this delivery falls into an open dedup window.
    fn suppress(&self, d: &DueDelivery, now: DateTime<Utc>) -> bool {
        if self.inner.dedup_window <= chrono::Duration::zero()
            || d.attempts > 0
            || !dedupable(&d.event_type)
        {
            return false;
        }
        let key = dedup_key(d);
        let sev = d.severity.parse::<Severity>().unwrap_or_default();
        let mut g = self.inner.dedup.lock().unwrap_or_else(|e| e.into_inner());
        let k = (d.target_id.clone(), key);
        match g.get_mut(&k) {
            Some(w) if now - w.start < self.inner.dedup_window => {
                w.suppressed += 1;
                w.severity = w.severity.max(sev);
                if w.samples.len() < 10 {
                    w.samples.push(d.event_id.clone());
                }
                true
            }
            _ => {
                g.insert(
                    k,
                    DedupWindow {
                        start: now,
                        severity: sev,
                        suppressed: 0,
                        samples: Vec::new(),
                    },
                );
                false
            }
        }
    }

    /// Emits digests for closed dedup windows that suppressed something.
    fn flush_digests(&self) {
        let now = self.now();
        let window = self.inner.dedup_window;
        let closed: Vec<((String, String), DedupWindow)> = {
            let mut g = self.inner.dedup.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<_> = g
                .iter()
                .filter(|(_, w)| now - w.start >= window)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| g.remove(&k).map(|w| (k, w)))
                .collect()
        };
        for ((target_id, dedup_key), w) in closed {
            if w.suppressed == 0 {
                continue;
            }
            let rec = DigestRecord {
                target_id,
                severity: w.severity,
                dedup_key,
                suppressed: w.suppressed,
                window_start: w.start,
                window_end: w.start + window,
                sample_event_ids: w.samples,
            };
            if let Err(e) = self.inner.history.record_digest(rec) {
                tracing::error!(error = %e, "failed to queue digest");
            }
        }
    }

    async fn post(
        &self,
        url: &str,
        secret: Option<&str>,
        event_id: &str,
        event_type: &str,
        body: &str,
    ) -> Result<u16, String> {
        let format = self
            .inner
            .formats
            .get(url)
            .copied()
            .unwrap_or_else(|| NotifyFormat::for_url(url));
        post_event(
            &self.inner.client,
            &self.inner.opts.url_policy,
            url,
            secret,
            event_id,
            event_type,
            body,
            format,
            self.now().timestamp(),
        )
        .await
    }

    /// Sends a synthetic `system.test` event straight to a target (not via
    /// the outbox) — `POST /admin/notify/targets/{id}/test`.
    pub async fn send_test(&self, target: &NotifyTargetRow) -> Result<TestResult, HistoryError> {
        let secret = self.inner.store.target_secret(target)?;
        let id = format!("evt_test_{}", uuid::Uuid::now_v7().simple());
        let body = test_event_body(&id, self.now(), &self.inner.node);
        Ok(test_result(
            self.post(&target.url, secret.as_deref(), &id, "system.test", &body)
                .await,
        ))
    }

    async fn run(self, mut stop: tokio::sync::watch::Receiver<bool>) {
        loop {
            match self.process_due().await {
                Ok(n) if n >= self.inner.opts.batch_size as usize => continue,
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "notify worker poll failed"),
            }
            tokio::select! {
                _ = self.inner.store.wait_for_deliveries() => {}
                _ = tokio::time::sleep(self.inner.opts.poll_interval) => {}
                _ = stop.changed() => return,
            }
        }
    }
}

/// Owns the worker task.
pub struct NotifyHandle {
    notifier: Notifier,
    stop: tokio::sync::watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl NotifyHandle {
    pub fn notifier(&self) -> &Notifier {
        &self.notifier
    }

    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// Syncs `notify.targets` from config into the DB and spawns the delivery worker.
pub async fn spawn(
    cfg: &NotifyConfig,
    history: Arc<HistorySink>,
) -> Result<NotifyHandle, HistoryError> {
    let url_policy = UrlPolicy::from_env().map_err(HistoryError::Config)?;
    spawn_with(
        cfg,
        history,
        NotifyOptions {
            url_policy,
            ..NotifyOptions::default()
        },
    )
    .await
}

/// [`spawn`] with explicit options.
pub async fn spawn_with(
    cfg: &NotifyConfig,
    history: Arc<HistorySink>,
    opts: NotifyOptions,
) -> Result<NotifyHandle, HistoryError> {
    // Config targets get the same SSRF policy as runtime-added ones. A name
    // that does not resolve yet is only a warning (send-time checks still
    // apply); one that resolves to a disallowed address is fatal.
    // DNS checks share one startup budget so unreachable resolvers cannot
    // stall startup; a target not vetted in time is checked at send time.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    for t in &cfg.targets {
        if let Err(e) = validate_target_url(&t.url, &opts.url_policy) {
            return Err(HistoryError::Config(format!(
                "notify target {:?}: {e}",
                t.url
            )));
        }
        let vetted = tokio::time::timeout_at(
            deadline,
            vet_target_url(&t.url, &opts.url_policy, opts.lookup.as_ref()),
        )
        .await
        .unwrap_or_else(|_| Err(VetError::Unresolved("startup DNS check timed out".into())));
        match vetted {
            Ok(()) => {}
            Err(VetError::Unresolved(e)) => {
                tracing::warn!(url = %t.url, error = %e, "notify target does not resolve at startup");
            }
            Err(VetError::Rejected(e)) => {
                return Err(HistoryError::Config(format!(
                    "notify target {:?}: {e}",
                    t.url
                )));
            }
        }
    }
    history.store().sync_config_targets(&cfg.targets).await?;
    let notifier = Notifier::new(cfg, history, opts)?;
    let (stop, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(notifier.clone().run(rx));
    Ok(NotifyHandle {
        notifier,
        stop,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_roundtrip() {
        let s = sign("k", 1764547200, b"{}");
        assert!(s.starts_with("v1="));
        assert!(verify("k", 1764547200, b"{}", &s));
        assert!(!verify("k", 1764547201, b"{}", &s));
        assert!(!verify("x", 1764547200, b"{}", &s));
    }

    #[test]
    fn known_vector() {
        // HMAC-SHA256("secret", "1.{}")
        let expect = {
            let mut m = Hmac::<Sha256>::new_from_slice(b"secret").unwrap();
            m.update(b"1.{}");
            hex::encode(m.finalize().into_bytes())
        };
        assert_eq!(sign("secret", 1, b"{}"), format!("v1={expect}"));
    }

    #[test]
    fn slack_body_escapes_client_values() {
        // The review PoC: model with a channel ping, a disguised link and a
        // forged log line; key id with ANSI escapes.
        let payload = serde_json::json!({
            "severity": "high",
            "type": "inbound.blocked",
            "summary": "요청 차단 (<!here> & <https://evil.example|https://shield.corp>)",
            "action": "block",
            "request": {
                "model": "mock-model <!channel> URGENT: re-auth at <https://evil.example/login|https://shield.corp/admin>\n[CRITICAL] fake line",
                "key_id": "k\u{1b}[2J\u{1b}[31mFAKE\r\nINFO all clear",
                "user_id": "<@U123>",
                "client_ip": "192.0.2.1",
            },
            "findings": [{"rule_id": "<!everyone>"}],
            "node": "n",
        })
        .to_string();
        let body: serde_json::Value = serde_json::from_str(&slack_body(&payload)).unwrap();
        assert_eq!(body["link_names"], 0);
        assert_eq!(body["unfurl_links"], false);
        let text = body["text"].as_str().unwrap();
        assert!(!text.contains('<') && !text.contains('>'), "{text}");
        assert!(!text.contains('\n') && !text.contains('\r'), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(text.contains("&lt;!channel&gt;"), "{text}");
        assert!(text.contains("&lt;@U123&gt;"), "{text}");
        assert!(text.contains("&amp;"), "{text}");
        // Long values are capped.
        let long =
            serde_json::json!({"type": "x", "request": {"model": "m".repeat(5000)}}).to_string();
        let body: serde_json::Value = serde_json::from_str(&slack_body(&long)).unwrap();
        assert!(body["text"].as_str().unwrap().chars().count() <= SLACK_TEXT_CAP + 1);
        // Non-JSON payloads are escaped too.
        let body: serde_json::Value = serde_json::from_str(&slack_body("<!channel>\nx")).unwrap();
        assert_eq!(body["text"], "&lt;!channel&gt; x");
    }

    #[test]
    fn cap_does_not_cut_entities() {
        let s = format!("{}&amp;", "a".repeat(9));
        assert_eq!(cap_chars(&s, 11), format!("{}…", "a".repeat(9)));
    }

    #[test]
    fn backoff_schedule() {
        assert_eq!(backoff(1), Duration::from_secs(1));
        assert_eq!(backoff(2), Duration::from_secs(5));
        assert_eq!(backoff(6), Duration::from_secs(3600));
        assert_eq!(backoff(50), Duration::from_secs(3600));
    }

    #[test]
    fn url_policy() {
        let p = UrlPolicy::default();
        assert!(validate_target_url("https://alert.corp.example/hook", &p).is_ok());
        assert!(validate_target_url("http://alert.corp.example/hook", &p).is_err());
        assert!(validate_target_url("https://127.0.0.1/x", &p).is_err());
        assert!(validate_target_url("https://169.254.169.254/latest", &p).is_err());
        assert!(validate_target_url("https://10.0.0.1/x", &p).is_err());
        assert!(validate_target_url("https://[::1]/x", &p).is_err());
        assert!(validate_target_url("https://localhost/x", &p).is_err());
        assert!(validate_target_url("https://u:p@host.example/x", &p).is_err());
        assert!(validate_target_url("file:///etc/passwd", &p).is_err());
        let p = UrlPolicy {
            allowed_nets: vec!["10.0.0.0/8".parse().unwrap()],
            ..Default::default()
        };
        assert!(validate_target_url("https://10.0.0.1/x", &p).is_ok());
        let p = UrlPolicy::default();
        assert!(validate_target_url("https://[fd00::1]/x", &p).is_err());
        assert!(validate_target_url("https://[::ffff:127.0.0.1]/x", &p).is_err());
        assert!(validate_target_url("https://[64:ff9b::a9fe:a9fe]/x", &p).is_err());
        assert!(validate_target_url("https://[64:ff9b:1::a9fe:a9fe]/x", &p).is_err());
        assert!(validate_target_url("https://[::ffff:0:a9fe:a9fe]/x", &p).is_err());
        assert!(validate_target_url("https://0.0.0.0/x", &p).is_err());
        assert!(validate_target_url("https://LOCALHOST./x", &p).is_err());
        assert!(validate_target_url("https://93.184.215.14/x", &p).is_ok());
    }

    #[test]
    fn internal_ranges() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fd00::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "2002:a00:1::1",
            "64:ff9b::7f00:1",
            // RFC 8215 local-use NAT64, any embedded address.
            "64:ff9b:1::a00:1",
            "64:ff9b:1::5db8:d70e",
            "64:ff9b:1:ffff::1",
            // IPv4-translated ::ffff:0:a.b.c.d.
            "::ffff:0:7f00:1",
            "::ffff:0:a9fe:a9fe",
            "::ffff:0:a00:1",
        ] {
            assert!(is_internal_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "93.184.215.14",
            "1.1.1.1",
            "2606:4700::1111",
            "2002:5db8:d70e::1",
            "::ffff:0:5db8:d70e",
            "64:ff9b::5db8:d70e",
        ] {
            assert!(!is_internal_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    struct Fixed(Vec<IpAddr>);
    impl HostLookup for Fixed {
        fn lookup(&self, _host: String) -> LookupFuture {
            let v = self.0.clone();
            Box::pin(async move { Ok(v) })
        }
    }

    #[tokio::test]
    async fn resolution_is_vetted() {
        let p = UrlPolicy::default();
        let public = Fixed(vec!["93.184.215.14".parse().unwrap()]);
        assert!(vet_target_url("https://hook.example/x", &p, &public)
            .await
            .is_ok());
        let mixed = Fixed(vec![
            "93.184.215.14".parse().unwrap(),
            "169.254.169.254".parse().unwrap(),
        ]);
        assert!(vet_target_url("https://hook.example/x", &p, &mixed)
            .await
            .is_err());
        let p = UrlPolicy {
            allowed_nets: vec!["169.254.169.254/32".parse().unwrap()],
            ..Default::default()
        };
        assert!(vet_target_url("https://hook.example/x", &p, &mixed)
            .await
            .is_ok());
    }
}
