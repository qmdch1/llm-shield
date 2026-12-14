//! Webhook delivery worker (docs/04 sections 1-3).
//!
//! Consumes the `deliveries` outbox written by `shield-history`, POSTs the
//! stored payload to each target with an HMAC signature, retries with
//! exponential backoff, keeps a circuit breaker per target and folds
//! repeated (key, category) alerts into digest notifications.
//!
//! Entry point: [`spawn`].
//!
//! # Reconfiguration
//!
//! [`Notifier::reconfigure`] (configuration reload) swaps the delivery
//! settings of `notify`: `dedup_window_s` (digest window), `rate_per_minute`
//! and `rate_burst`, `max_pending_per_target` and the payload format of the
//! configured targets. The outbox (pending, failed and leased deliveries),
//! open dedup and rate-limit windows, token buckets, circuit breakers and
//! counters are kept: pending deliveries are sent under the new settings,
//! a bucket keeps its tokens (capped at a lowered burst, never refilled by
//! a raised one), and an open digest window closes when the new window
//! says so. `node`, `admin_base_url` (written into payloads by the history
//! store) and `allowed_nets` (the SSRF policy of the HTTP client and of the
//! targets vetted at startup) need a restart; the retry schedule, timeouts
//! and breaker settings are [`NotifyOptions`], not configuration.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use hmac::{Hmac, KeyInit, Mac};
use ipnet::IpNet;
use sha2::Sha256;
use shield_config::{NotifyConfig, NotifyFormat, NotifyTarget};
use shield_core::datetime::{self, SignedDuration, UtcDateTime};
use shield_core::Severity;
use shield_history::{
    status, DeliveryUpdate, DigestRecord, DueDelivery, HistoryError, HistorySink, HistoryStore,
    LogThrottle, NotifyTargetRow,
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
        let (policy, invalid) = Self::from_env_lenient();
        match invalid.into_iter().next() {
            Some(e) => Err(e),
            None => Ok(policy),
        }
    }

    /// [`Self::from_env`] that skips invalid `SHIELD_NOTIFY_ALLOWED_NETS`
    /// entries and returns one message per skipped entry (the running proxy
    /// must not stop over a typo there; the affected target is refused and
    /// reported instead).
    pub fn from_env_lenient() -> (Self, Vec<String>) {
        let allow_http = std::env::var("SHIELD_NOTIFY_ALLOW_HTTP")
            .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let (allowed_nets, invalid) = std::env::var("SHIELD_NOTIFY_ALLOWED_NETS")
            .map(|v| parse_allowed_nets(&v))
            .unwrap_or_default();
        (
            Self {
                allow_http,
                allowed_nets,
                allow_any_ip: false,
            },
            invalid,
        )
    }

    /// Adds `notify.allowed_nets` from the (trusted) config file. Entries
    /// that would open loopback, link-local or cloud-metadata addresses
    /// (or everything) are refused unless they name loopback exactly: any
    /// entry that overlaps a link-local network ([`LINK_LOCAL_NETS`]) or
    /// holds a known metadata address. Returns one message per refused
    /// entry.
    pub fn with_config_nets(mut self, nets: &[IpNet]) -> (Self, Vec<String>) {
        let mut refused = Vec::new();
        for n in nets {
            match config_net_problem(n) {
                None => self.allowed_nets.push(*n),
                Some(why) => refused.push(format!(
                    "notify.allowed_nets entry {n} ignored: {why}; list the receiver's network \
                     more narrowly"
                )),
            }
        }
        (self, refused)
    }

    /// [`Self::from_env`] plus `notify.allowed_nets` (see
    /// [`Self::with_config_nets`]), for tools that vet target URLs outside
    /// the running notifier (`shield set alert`, `shield test alert`).
    pub fn from_env_and_config(cfg: &NotifyConfig) -> Result<(Self, Vec<String>), String> {
        Ok(Self::from_env()?.with_config_nets(&cfg.allowed_nets))
    }

    /// True when the policy lets the client connect to `ip`.
    pub fn ip_allowed(&self, ip: IpAddr) -> bool {
        self.allow_any_ip
            || self.allowed_nets.iter().any(|n| n.contains(&ip))
            || !is_internal_ip(ip)
    }
}

/// Parses a comma-separated network list (`SHIELD_NOTIFY_ALLOWED_NETS`):
/// valid entries and one message per invalid one.
fn parse_allowed_nets(v: &str) -> (Vec<IpNet>, Vec<String>) {
    let mut nets = Vec::new();
    let mut invalid = Vec::new();
    for part in v.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part
            .parse::<IpNet>()
            .or_else(|_| part.parse::<IpAddr>().map(IpNet::from))
        {
            // The same rules as `notify.allowed_nets` (docs/04): never a
            // catch-all, link-local / metadata or broader-than-loopback entry.
            Ok(n) => match config_net_problem(&n) {
                None => nets.push(n),
                Some(why) => invalid.push(format!(
                    "SHIELD_NOTIFY_ALLOWED_NETS entry {n} ignored: {why}; list the receiver's \
                     network more narrowly"
                )),
            },
            Err(_) => invalid.push(format!(
                "SHIELD_NOTIFY_ALLOWED_NETS: invalid network {part:?} (ignored)"
            )),
        }
    }
    (nets, invalid)
}

/// Link-local networks (docs/04: they stay refused in `notify.allowed_nets`
/// and `SHIELD_NOTIFY_ALLOWED_NETS`): IPv4 169.254.0.0/16, IPv6 fe80::/10,
/// and every IPv6 form of IPv4 link-local that [`is_internal_ip`] reads as
/// IPv4 (mapped, compatible, translated, NAT64, 6to4).
const LINK_LOCAL_NETS: &[&str] = &[
    "169.254.0.0/16",
    "fe80::/10",
    "::ffff:169.254.0.0/112",
    "::169.254.0.0/112",
    "::ffff:0:169.254.0.0/112",
    "64:ff9b::169.254.0.0/112",
    "2002:a9fe::/32",
];

/// Why a `notify.allowed_nets` entry is refused, if it is.
fn config_net_problem(n: &IpNet) -> Option<String> {
    if n.prefix_len() == 0 {
        return Some("it allows every address".into());
    }
    for l in LINK_LOCAL_NETS {
        let ll: IpNet = l.parse().expect("static network");
        // Two prefixes overlap exactly when one contains the other.
        if n.contains(&ll) || ll.contains(n) {
            return Some(format!(
                "it overlaps the link-local network {ll} (cloud metadata services live there), \
                 which always stays refused"
            ));
        }
    }
    const METADATA: &[&str] = &[
        "169.254.169.254",
        "169.254.170.2",
        "169.254.0.1",
        "fe80::1",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "::ffff:0:a9fe:a9fe",
        "2002:a9fe:a9fe::1",
    ];
    for m in METADATA {
        let ip: IpAddr = m.parse().expect("static address");
        if n.contains(&ip) {
            return Some(format!(
                "it contains the link-local / cloud metadata address {ip}, which always stays refused"
            ));
        }
    }
    const LOOPBACK: &[&str] = &["127.0.0.1", "::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1"];
    let loopback_only = match n {
        IpNet::V4(v) => v.network().octets()[0] == 127 && v.prefix_len() >= 8,
        IpNet::V6(v) => v.prefix_len() == 128 && v.network().is_loopback(),
    };
    if !loopback_only {
        for m in LOOPBACK {
            let ip: IpAddr = m.parse().expect("static address");
            if n.contains(&ip) {
                return Some(format!(
                    "it contains the loopback address {ip} (list loopback on its own, e.g. 127.0.0.1/32, if a local receiver is intended)"
                ));
            }
        }
    }
    None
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
/// compatible, NAT64 `64:ff9b::/96`, IPv4-translated `::ffff:0:0:0/96`, 6to4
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

/// Characters a link finder may read as the dot of a domain name.
fn is_dot(c: char) -> bool {
    matches!(c, '.' | '\u{3002}' | '\u{ff0e}' | '\u{ff61}')
}

/// Renders client-chosen text so that Slack finds no link in it. Slack
/// links bare URLs, `www.` names, domain names and e-mail addresses in
/// message text by itself; `unfurl_links` only stops the preview. The
/// usual defanging is applied: `://` becomes `[:]//` and a dot followed
/// by a letter (a domain label) becomes `[.]`, so
/// `https://evil.example/x` reads `https[:]//evil[.]example/x`. Dots
/// between digits (versions, IPv4 addresses, times) are left alone, so
/// model names such as `llama-3.3-70b` read as before.
fn slack_unlink(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ':' && out.ends_with(|p: char| p.is_ascii_alphanumeric()) {
            let mut ahead = chars.clone();
            if ahead.next() == Some('/') && ahead.next() == Some('/') {
                out.push_str("[:]");
                continue;
            }
        }
        if is_dot(c) && chars.peek().is_some_and(|n| n.is_alphabetic()) {
            out.push('[');
            out.push(c);
            out.push(']');
            continue;
        }
        out.push(c);
    }
    out
}

/// Slack incoming-webhook body (`{"text": ...}`) for a Shield event payload.
/// Every interpolated value is escaped with [`slack_escape`]; mention
/// parsing (`link_names`) and unfurling are turned off, and values a
/// client chooses (the summary, which quotes them, user and key id,
/// model) go through [`slack_unlink`] so that Slack links none of them.
/// Shield's own `history_url` stays a link. A payload that is not JSON is
/// escaped and unlinked as a whole.
pub fn slack_body(payload: &str) -> String {
    let e = |x: &str| slack_escape(x, SLACK_FIELD_CAP);
    let client = |x: &str| slack_unlink(&e(x));
    let text = match serde_json::from_str::<serde_json::Value>(payload) {
        Ok(v) => {
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("");
            let mut t = format!(
                "[{}] {} {}",
                e(&s("severity").to_ascii_uppercase()),
                e(s("type")),
                slack_unlink(&slack_escape(s("summary"), SLACK_TEXT_CAP / 2))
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
                        extra.push(format!("{k}={}", client(x)));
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
        Err(_) => slack_unlink(&slack_escape(payload, SLACK_TEXT_CAP)),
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
pub fn test_event_body(event_id: &str, now: UtcDateTime, node: &str) -> String {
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
    // reqwest has no built-in crypto provider (`rustls-no-provider`, see
    // the workspace Cargo.toml): install rustls' ring provider first (a
    // no-op when one is installed already).
    shield_tls::install_crypto_provider();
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

/// One signed POST of an event payload (formatted per `format`). Errors
/// never contain the target URL (webhook paths are often credentials).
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
        Err(e) => Err(shield_history::scrub_urls(&format!(
            "request failed: {}",
            error_chain(&e.without_url())
        ))),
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
    let now = UtcDateTime::now();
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
            now.unix_timestamp(),
        )
        .await,
    )
}

/// Options not (yet) present in [`NotifyConfig`].
#[derive(Clone)]
pub struct NotifyOptions {
    /// Per-request timeout of a webhook POST.
    pub timeout: Duration,
    /// Deliveries older than this become `dead`.
    pub give_up_after: Duration,
    /// Consecutive failures that open a target's circuit.
    pub breaker_threshold: u32,
    /// How long an open circuit rejects attempts before a half-open probe.
    pub breaker_cooldown: Duration,
    /// Fallback poll interval when nothing wakes the worker.
    pub poll_interval: Duration,
    /// Deliveries one target lane sends before yielding.
    pub batch_size: u32,
    pub url_policy: UrlPolicy,
    /// Name resolution (system resolver by default).
    pub lookup: Arc<dyn HostLookup>,
    /// Targets worked on at the same time (one sequential lane per target,
    /// so a slow receiver only delays its own deliveries).
    pub max_concurrent_targets: usize,
    /// How long a delivery claimed for sending stays leased; after a crash
    /// mid-send it becomes due again after this (at most one duplicate).
    pub lease: Duration,
    /// How often the per-target backlog cap is enforced.
    pub backlog_check_interval: Duration,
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
            .field("max_concurrent_targets", &self.max_concurrent_targets)
            .field("lease", &self.lease)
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
            max_concurrent_targets: 8,
            lease: Duration::from_secs(120),
            backlog_check_interval: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Breaker {
    failures: u32,
    open_until: Option<UtcDateTime>,
}

#[derive(Debug, Clone)]
struct DedupWindow {
    start: UtcDateTime,
    severity: Severity,
    suppressed: u64,
    samples: Vec<String>,
}

impl DedupWindow {
    /// The digest of a window that folded something (`end`: when it closed).
    fn digest(
        self,
        target_id: String,
        dedup_key: String,
        end: UtcDateTime,
    ) -> Option<DigestRecord> {
        (self.suppressed > 0).then_some(DigestRecord {
            target_id,
            severity: self.severity,
            dedup_key,
            suppressed: self.suppressed,
            window_start: self.start,
            window_end: end,
            sample_event_ids: self.samples,
        })
    }
}

/// Most dedup windows kept at once, over all targets (one per target and
/// principal / category per `notify.dedup_window_s`; about 0.5 KiB each).
/// Principals are client-controlled (every source address of an IPv6
/// prefix is one), so without a bound the table grows with the event rate.
/// When it is full, closed windows are flushed first, then the oldest
/// tenth of the open ones is closed early: their digests are queued at
/// once (nothing folded is lost) and those principals may notify again
/// before their window would have ended, still under the per-target rate
/// limit. A constant until it needs tuning (proposed key:
/// `notify.max_dedup_windows`).
const MAX_DEDUP_WINDOWS: usize = 10_000;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: UtcDateTime,
}

/// Circuit state of a target (admin view).
#[derive(Debug, Clone, serde::Serialize)]
pub struct CircuitState {
    pub target_id: String,
    pub consecutive_failures: u32,
    #[serde(with = "shield_core::datetime::serde_rfc3339::option")]
    pub open_until: Option<UtcDateTime>,
}

/// Worker counters (admin view).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct NotifyStats {
    /// Undelivered rows dropped by the per-target backlog cap.
    pub backlog_dropped: u64,
    /// Rows given up while a target was unreachable (budget exhausted).
    pub given_up: u64,
    /// Deliveries folded into a rate-limit digest.
    pub rate_limited: u64,
    /// Failed outbox bookkeeping (DB) operations; the worker backs off.
    pub bookkeeping_failures: u64,
    /// Seconds the worker still waits before touching the DB again.
    pub backoff_remaining_s: u64,
}

#[derive(Debug, Default)]
struct DbBackoff {
    streak: u32,
    until: Option<std::time::Instant>,
}

/// The reloadable delivery settings ([`Notifier::reconfigure`]).
struct Settings {
    dedup_window: SignedDuration,
    /// Payload format of config targets by URL (others: by URL host).
    formats: HashMap<String, NotifyFormat>,
    /// Per-target rate limit: (tokens per second, burst); `None` = off.
    rate: Option<(f64, f64)>,
    overflow_window: SignedDuration,
    max_pending: u32,
}

impl Settings {
    fn from_config(cfg: &NotifyConfig) -> Self {
        let dedup_window = SignedDuration::seconds(cfg.dedup_window_s.min(i64::MAX as u64) as i64);
        Self {
            dedup_window,
            formats: cfg
                .targets
                .iter()
                .map(|t| (t.url.clone(), t.effective_format()))
                .collect(),
            rate: (cfg.rate_per_minute > 0).then(|| {
                (
                    f64::from(cfg.rate_per_minute) / 60.0,
                    f64::from(cfg.rate_burst.max(1)),
                )
            }),
            overflow_window: dedup_window.max(SignedDuration::seconds(60)),
            max_pending: cfg.max_pending_per_target,
        }
    }
}

struct Inner {
    store: HistoryStore,
    history: Arc<HistorySink>,
    /// `None` when the HTTP client could not be built (the worker is then
    /// not started and nothing is sent).
    client: Option<reqwest::Client>,
    node: String,
    opts: NotifyOptions,
    /// Reloadable settings, loaded once per use.
    settings: ArcSwap<Settings>,
    breakers: Mutex<HashMap<String, Breaker>>,
    /// (target_id, dedup key) -> window.
    dedup: Mutex<HashMap<(String, String), DedupWindow>>,
    buckets: Mutex<HashMap<String, Bucket>>,
    /// (target_id, event type) -> rate-limited deliveries of the window.
    overflow: Mutex<HashMap<(String, String), DedupWindow>>,
    last_backlog_check: Mutex<Option<std::time::Instant>>,
    backoff: Mutex<DbBackoff>,
    /// Targets with a running lane.
    busy: Mutex<HashSet<String>>,
    stats: Mutex<NotifyStats>,
    log_throttle: LogThrottle,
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

fn dur(d: Duration) -> SignedDuration {
    datetime::duration_from_std(d).unwrap_or(datetime::MAX_DURATION)
}

/// Event types folded by the dedup window and the rate limit. `system.*`
/// (checkpoints, degradation, integrity) and digests are always delivered.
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

/// Removes the windows of `map` that closed by `now` and returns the
/// digests of those that folded something (`key` names the digest).
fn take_closed(
    map: &mut HashMap<(String, String), DedupWindow>,
    window: SignedDuration,
    now: UtcDateTime,
    key: &dyn Fn(&str) -> String,
) -> Vec<DigestRecord> {
    let closed: Vec<_> = map
        .iter()
        .filter(|(_, w)| now - w.start >= window)
        .map(|(k, _)| k.clone())
        .collect();
    let mut out = Vec::new();
    for k in closed {
        let Some(w) = map.remove(&k) else { continue };
        let end = datetime::saturating_add(w.start, window);
        out.extend(w.digest(k.0, key(&k.1), end));
    }
    out
}

/// Frees room in a full dedup table ([`MAX_DEDUP_WINDOWS`]): closed windows
/// first, then the oldest tenth of the open ones, closed early at `now`.
/// Returns the digests of the removed windows that folded something.
fn make_room(
    map: &mut HashMap<(String, String), DedupWindow>,
    window: SignedDuration,
    now: UtcDateTime,
) -> Vec<DigestRecord> {
    let mut out = take_closed(map, window, now, &|k| k.to_string());
    if map.len() < MAX_DEDUP_WINDOWS {
        return out;
    }
    let mut by_age: Vec<(UtcDateTime, (String, String))> =
        map.iter().map(|(k, w)| (w.start, k.clone())).collect();
    let n = (MAX_DEDUP_WINDOWS / 10).max(1).min(by_age.len());
    by_age.select_nth_unstable_by(n - 1, |a, b| a.0.cmp(&b.0));
    by_age.truncate(n);
    for (_, k) in by_age {
        let Some(w) = map.remove(&k) else { continue };
        out.extend(w.digest(k.0, k.1, now));
    }
    static FULL: std::sync::OnceLock<LogThrottle> = std::sync::OnceLock::new();
    if let Some(suppressed) = FULL
        .get_or_init(|| LogThrottle::new(Duration::from_secs(60)))
        .admit()
    {
        tracing::warn!(
            max = MAX_DEDUP_WINDOWS,
            closed_early = n,
            suppressed,
            "notify dedup table full (many distinct principals within the dedup window); the \
             oldest windows were closed early and their digests sent"
        );
    }
    out
}

/// Host of a URL for messages (never the path: it can be a credential).
fn host_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "?".into())
}

/// Removes a target from the busy set when its lane ends (also on abort).
struct BusyGuard {
    inner: Arc<Inner>,
    target: String,
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.inner
            .busy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.target);
    }
}

impl Notifier {
    /// Builds a notifier (does not spawn anything; see [`spawn`]). Adds
    /// `notify.allowed_nets` to the URL policy.
    pub fn new(
        cfg: &NotifyConfig,
        history: Arc<HistorySink>,
        opts: NotifyOptions,
    ) -> Result<Self, HistoryError> {
        let (n, client_err) = Self::build(cfg, history, opts);
        match client_err {
            Some(e) => Err(HistoryError::Internal(e)),
            None => Ok(n),
        }
    }

    /// Like [`Self::new`] but never fails: a client that cannot be built
    /// is returned as the error message next to a notifier that sends
    /// nothing.
    fn build(
        cfg: &NotifyConfig,
        history: Arc<HistorySink>,
        mut opts: NotifyOptions,
    ) -> (Self, Option<String>) {
        let (policy, refused) = opts.url_policy.clone().with_config_nets(&cfg.allowed_nets);
        for msg in refused {
            history.report_degraded("notify_allowed_nets", &msg, Severity::High);
        }
        opts.url_policy = policy;
        let (client, client_err) = match build_client(&opts) {
            Ok(c) => (Some(c), None),
            Err(e) => (None, Some(e)),
        };
        let n = Self {
            inner: Arc::new(Inner {
                store: history.store().clone(),
                history,
                client,
                node: cfg.node.clone().unwrap_or_else(|| "shield".into()),
                opts,
                settings: ArcSwap::from_pointee(Settings::from_config(cfg)),
                breakers: Mutex::new(HashMap::new()),
                dedup: Mutex::new(HashMap::new()),
                buckets: Mutex::new(HashMap::new()),
                overflow: Mutex::new(HashMap::new()),
                last_backlog_check: Mutex::new(None),
                backoff: Mutex::new(DbBackoff::default()),
                busy: Mutex::new(HashSet::new()),
                stats: Mutex::new(NotifyStats::default()),
                log_throttle: LogThrottle::new(Duration::from_secs(30)),
            }),
        };
        (n, client_err)
    }

    pub fn url_policy(&self) -> &UrlPolicy {
        &self.inner.opts.url_policy
    }

    /// Applies the reloadable settings of `cfg` (see the crate docs,
    /// "Reconfiguration"): `dedup_window_s`, `rate_per_minute`,
    /// `rate_burst`, `max_pending_per_target` and the targets' payload
    /// formats. `node`, `admin_base_url` and `allowed_nets` in `cfg` are
    /// ignored (restart-required). The outbox, open windows, token buckets,
    /// breakers and counters are kept; the change applies to the next
    /// delivery the worker handles. One atomic swap, never fails.
    pub fn reconfigure(&self, cfg: &NotifyConfig) {
        let next = Settings::from_config(cfg);
        let cap_changed = self.inner.settings.load().max_pending != next.max_pending;
        self.inner.settings.store(Arc::new(next));
        if cap_changed {
            // A new backlog cap applies at the next pass, not after the
            // check interval.
            *self
                .inner
                .last_backlog_check
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }
        tracing::info!(target: "shield::notify", "notifier settings reconfigured (outbox and delivery state kept)");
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

    /// Worker counters.
    pub fn stats(&self) -> NotifyStats {
        let mut s = self
            .inner
            .stats
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        s.backoff_remaining_s = self.backoff_remaining().map_or(0, |d| d.as_secs().max(1));
        s
    }

    fn stat(&self, f: impl FnOnce(&mut NotifyStats)) {
        f(&mut self.inner.stats.lock().unwrap_or_else(|e| e.into_inner()));
    }

    fn now(&self) -> UtcDateTime {
        self.inner.store.now()
    }

    /// Remaining back-off after outbox bookkeeping failures.
    fn backoff_remaining(&self) -> Option<Duration> {
        let g = self.inner.backoff.lock().unwrap_or_else(|e| e.into_inner());
        g.until
            .and_then(|u| u.checked_duration_since(std::time::Instant::now()))
            .filter(|d| !d.is_zero())
    }

    /// An outbox read/write failed: stop touching the DB (and sending) for
    /// an exponentially growing time (1 s .. 60 s).
    fn bookkeeping_failed(&self, e: &HistoryError) {
        let wait = {
            let mut g = self.inner.backoff.lock().unwrap_or_else(|e| e.into_inner());
            g.streak = g.streak.saturating_add(1);
            let wait = Duration::from_secs((1u64 << (g.streak - 1).min(6)).min(60));
            g.until = Some(std::time::Instant::now() + wait);
            wait
        };
        self.stat(|s| s.bookkeeping_failures += 1);
        if let Some(suppressed) = self.inner.log_throttle.admit() {
            tracing::error!(
                error = %e,
                retry_in_s = wait.as_secs(),
                suppressed,
                "notify outbox bookkeeping failed; webhook sending paused (nothing is sent while \
                 the history database is not writable)"
            );
        }
        self.inner.history.report_degraded(
            "notify_outbox",
            "webhook outbox cannot be updated (history database not writable); sending paused",
            Severity::High,
        );
    }

    fn bookkeeping_ok(&self) {
        let mut g = self.inner.backoff.lock().unwrap_or_else(|e| e.into_inner());
        if g.streak > 0 {
            g.streak = 0;
            g.until = None;
            drop(g);
            self.inner.history.clear_degraded("notify_outbox");
        }
    }

    /// Targets whose circuit is open at `now`.
    fn open_targets(&self, now: UtcDateTime) -> Vec<String> {
        self.inner
            .breakers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, b)| b.open_until.is_some_and(|u| u > now))
            .map(|(k, _)| k.clone())
            .collect()
    }

    fn circuit_open(&self, target: &str, now: UtcDateTime) -> bool {
        self.inner
            .breakers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(target)
            .and_then(|b| b.open_until)
            .is_some_and(|u| u > now)
    }

    /// Housekeeping shared by [`Self::process_due`] and the worker loop:
    /// digests of closed windows, backlog caps. Returns false when the DB
    /// is backed off.
    async fn housekeeping(&self) -> bool {
        self.flush_digests();
        self.prune_target_state();
        if self.backoff_remaining().is_some() {
            return false;
        }
        if let Err(e) = self.enforce_backlog().await {
            self.bookkeeping_failed(&e);
            return false;
        }
        true
    }

    /// Drops circuit-breaker and rate-limit state of targets that no longer
    /// exist (removed from the config or through the admin API), so these
    /// per-target maps stay bounded by the targets that do.
    fn prune_target_state(&self) {
        let ids: HashSet<String> = self
            .inner
            .store
            .targets()
            .into_iter()
            .map(|t| t.id)
            .collect();
        let mut breakers = self
            .inner
            .breakers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if breakers.len() > ids.len() {
            breakers.retain(|k, _| ids.contains(k));
        }
        drop(breakers);
        let mut buckets = self.inner.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if buckets.len() > ids.len() {
            buckets.retain(|k, _| ids.contains(k));
        }
    }

    /// Caps undelivered rows per target (drops the oldest lowest-severity).
    async fn enforce_backlog(&self) -> Result<(), HistoryError> {
        let max_pending = self.inner.settings.load().max_pending;
        if max_pending == 0 {
            return Ok(());
        }
        {
            let mut g = self
                .inner
                .last_backlog_check
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if g.is_some_and(|t| t.elapsed() < self.inner.opts.backlog_check_interval) {
                return Ok(());
            }
            *g = Some(std::time::Instant::now());
        }
        let cap = i64::from(max_pending);
        for (target, n) in self.inner.store.pending_per_target().await? {
            if n <= cap {
                continue;
            }
            let dropped = self.inner.store.drop_backlog(&target, n - cap).await?;
            self.stat(|s| s.backlog_dropped += dropped);
            tracing::warn!(
                target_id = %target,
                dropped,
                cap,
                "webhook backlog above notify.max_pending_per_target; dropped the oldest \
                 lowest-severity deliveries"
            );
        }
        Ok(())
    }

    /// Processes every due delivery once (one concurrent lane per target)
    /// and waits for it. Returns how many deliveries were handled.
    pub async fn process_due(&self) -> Result<usize, HistoryError> {
        if !self.housekeeping().await {
            return Ok(0);
        }
        let now = self.now();
        let mut exclude = self.open_targets(now);
        exclude.extend(
            self.inner
                .busy
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .cloned(),
        );
        let targets = match self.inner.store.due_targets(now, &exclude, 256).await {
            Ok(t) => t,
            Err(e) => {
                self.bookkeeping_failed(&e);
                return Err(e);
            }
        };
        let limit = Arc::new(tokio::sync::Semaphore::new(
            self.inner.opts.max_concurrent_targets.max(1),
        ));
        let mut set = tokio::task::JoinSet::new();
        for t in targets {
            let Some(guard) = self.mark_busy(&t) else {
                continue;
            };
            let (me, limit) = (self.clone(), limit.clone());
            set.spawn(async move {
                let _permit = limit.acquire_owned().await;
                me.lane(guard).await
            });
        }
        let mut n = 0;
        while let Some(r) = set.join_next().await {
            n += r.unwrap_or(0);
        }
        Ok(n)
    }

    fn mark_busy(&self, target: &str) -> Option<BusyGuard> {
        let mut g = self.inner.busy.lock().unwrap_or_else(|e| e.into_inner());
        if !g.insert(target.to_string()) {
            return None;
        }
        Some(BusyGuard {
            inner: self.inner.clone(),
            target: target.to_string(),
        })
    }

    /// Sends one target's due deliveries in order. Stops at the first
    /// bookkeeping failure or when the target's circuit opens.
    async fn lane(&self, guard: BusyGuard) -> usize {
        let target = guard.target.clone();
        let rows = match self
            .inner
            .store
            .due_deliveries_for(self.now(), self.inner.opts.batch_size, Some(&target), &[])
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.bookkeeping_failed(&e);
                return 0;
            }
        };
        let mut n = 0;
        for d in rows {
            if self.circuit_open(&target, self.now()) || self.backoff_remaining().is_some() {
                break;
            }
            match self.handle(d).await {
                Ok(()) => {
                    self.bookkeeping_ok();
                    n += 1;
                }
                Err(e) => {
                    self.bookkeeping_failed(&e);
                    break;
                }
            }
        }
        drop(guard);
        n
    }

    async fn handle(&self, d: DueDelivery) -> Result<(), HistoryError> {
        let now = self.now();
        let created = shield_history::clock::from_ms(d.created_at_ms);
        let give_up_after = dur(self.inner.opts.give_up_after);
        let gave_up = |next: UtcDateTime| next - created >= give_up_after;
        // A secret that cannot be decrypted: never send unsigned.
        if let Some(err) = &d.secret_error {
            let attempts = d.attempts + 1;
            let next = datetime::saturating_add(now, dur(backoff(attempts)));
            let dead = gave_up(next);
            if let Some(suppressed) = self.inner.log_throttle.admit() {
                tracing::error!(
                    target_id = %d.target_id,
                    error = %err,
                    suppressed,
                    "notify target signing secret cannot be decrypted (key changed?); delivery \
                     failed instead of sending it unsigned"
                );
            }
            return self
                .inner
                .store
                .update_delivery(
                    &d.id,
                    &DeliveryUpdate {
                        status: if dead { status::DEAD } else { status::FAILED },
                        attempts,
                        next_attempt_at_ms: datetime::unix_millis(next),
                        last_http_status: None,
                        last_error: Some(
                            "signing secret cannot be decrypted; not sent unsigned".into(),
                        ),
                        delivered_at_ms: None,
                    },
                )
                .await;
        }

        if self.suppress(&d, now) {
            return self.mark_suppressed(&d, now, "deduplicated").await;
        }
        if self.rate_limited(&d, now) {
            self.stat(|s| s.rate_limited += 1);
            return self
                .mark_suppressed(&d, now, "rate limited (folded into a digest)")
                .await;
        }

        // Claim before sending: if this bookkeeping fails nothing is sent,
        // and a failure after the send cannot make the row due right away.
        if !self
            .inner
            .store
            .claim_delivery(
                &d,
                datetime::saturating_add(now, dur(self.inner.opts.lease)),
            )
            .await?
        {
            return Ok(());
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
        let (update, opened) = match res {
            Ok(code) if (200..300).contains(&code) => {
                self.record_result(&d.target_id, true, now);
                (
                    DeliveryUpdate {
                        status: status::DELIVERED,
                        attempts,
                        next_attempt_at_ms: datetime::unix_millis(now),
                        last_http_status: Some(code as i64),
                        last_error: None,
                        delivered_at_ms: Some(datetime::unix_millis(now)),
                    },
                    None,
                )
            }
            other => {
                let opened = self.record_result(&d.target_id, false, now);
                let (code, err) = match other {
                    Ok(code) => (Some(code as i64), format!("HTTP {code}")),
                    Err(e) => (None, e),
                };
                let next = datetime::saturating_add(now, dur(backoff(attempts)));
                let dead = gave_up(next);
                tracing::warn!(target_id = %d.target_id, event_id = %d.event_id, attempts, error = %err, dead, "webhook delivery failed");
                (
                    DeliveryUpdate {
                        status: if dead { status::DEAD } else { status::FAILED },
                        attempts,
                        next_attempt_at_ms: datetime::unix_millis(next),
                        last_http_status: code,
                        last_error: Some(err),
                        delivered_at_ms: None,
                    },
                    opened,
                )
            }
        };
        self.inner.store.update_delivery(&d.id, &update).await?;
        if let Some(until) = opened {
            self.on_circuit_open(&d.target_id, now, until).await?;
        }
        Ok(())
    }

    async fn mark_suppressed(
        &self,
        d: &DueDelivery,
        now: UtcDateTime,
        why: &str,
    ) -> Result<(), HistoryError> {
        self.inner
            .store
            .update_delivery(
                &d.id,
                &DeliveryUpdate {
                    status: status::SUPPRESSED,
                    attempts: d.attempts,
                    next_attempt_at_ms: datetime::unix_millis(now),
                    last_http_status: None,
                    last_error: Some(why.into()),
                    delivered_at_ms: None,
                },
            )
            .await
    }

    /// A target's circuit just opened: give up rows past the delivery
    /// budget, then move the rest past the cooldown, one UPDATE each, so
    /// the due query does not keep returning them.
    async fn on_circuit_open(
        &self,
        target: &str,
        now: UtcDateTime,
        until: UtcDateTime,
    ) -> Result<(), HistoryError> {
        let cutoff = datetime::saturating_sub(now, dur(self.inner.opts.give_up_after));
        let gave_up = self
            .inner
            .store
            .give_up_target(
                target,
                cutoff,
                "gave up: delivery budget exhausted while the target was unreachable",
            )
            .await?;
        if gave_up > 0 {
            self.stat(|s| s.given_up += gave_up);
        }
        let moved = self.inner.store.postpone_target(target, until).await?;
        tracing::warn!(target_id = %target, postponed = moved, gave_up, "notify circuit open; deliveries postponed until it closes");
        Ok(())
    }

    /// Records an attempt; returns the cooldown end when the circuit opened.
    fn record_result(&self, target: &str, ok: bool, now: UtcDateTime) -> Option<UtcDateTime> {
        let mut g = self
            .inner
            .breakers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let b = g.entry(target.to_string()).or_default();
        if ok {
            *b = Breaker::default();
            return None;
        }
        b.failures = b.failures.saturating_add(1);
        if b.failures >= self.inner.opts.breaker_threshold {
            let until = datetime::saturating_add(now, dur(self.inner.opts.breaker_cooldown));
            b.open_until = Some(until);
            tracing::warn!(target_id = %target, failures = b.failures, "notify circuit opened");
            return Some(until);
        }
        None
    }

    /// True when this delivery falls into an open dedup window.
    fn suppress(&self, d: &DueDelivery, now: UtcDateTime) -> bool {
        let dedup_window = self.inner.settings.load().dedup_window;
        if dedup_window <= SignedDuration::ZERO || d.attempts > 0 || !dedupable(&d.event_type) {
            return false;
        }
        let key = dedup_key(d);
        let sev = d.severity.parse::<Severity>().unwrap_or_default();
        let mut evicted = Vec::new();
        let suppressed = {
            let mut g = self.inner.dedup.lock().unwrap_or_else(|e| e.into_inner());
            let k = (d.target_id.clone(), key);
            match g.get_mut(&k) {
                Some(w) if now - w.start < dedup_window => {
                    w.suppressed += 1;
                    w.severity = w.severity.max(sev);
                    if w.samples.len() < 10 {
                        w.samples.push(d.event_id.clone());
                    }
                    true
                }
                _ => {
                    if !g.contains_key(&k) && g.len() >= MAX_DEDUP_WINDOWS {
                        evicted = make_room(&mut g, dedup_window, now);
                    }
                    if let Some(old) = g.insert(
                        k.clone(),
                        DedupWindow {
                            start: now,
                            severity: sev,
                            suppressed: 0,
                            samples: Vec::new(),
                        },
                    ) {
                        // The key's previous window has closed: its digest
                        // goes out now instead of being overwritten.
                        let end = datetime::saturating_add(old.start, dedup_window);
                        evicted.extend(old.digest(k.0, k.1, end));
                    }
                    false
                }
            }
        };
        for rec in evicted {
            if let Err(e) = self.inner.history.record_digest(rec) {
                tracing::error!(error = %e, "failed to queue digest");
            }
        }
        suppressed
    }

    /// Per-target token bucket for first attempts of foldable events;
    /// over-budget deliveries are counted into a digest per event type.
    fn rate_limited(&self, d: &DueDelivery, now: UtcDateTime) -> bool {
        let Some((per_sec, burst)) = self.inner.settings.load().rate else {
            return false;
        };
        if d.attempts > 0 || !dedupable(&d.event_type) {
            return false;
        }
        {
            let mut g = self.inner.buckets.lock().unwrap_or_else(|e| e.into_inner());
            let b = g.entry(d.target_id.clone()).or_insert(Bucket {
                tokens: burst,
                last: now,
            });
            let elapsed = (now - b.last).whole_milliseconds().max(0) as f64 / 1000.0;
            b.tokens = (b.tokens + elapsed * per_sec).min(burst);
            b.last = now;
            if b.tokens >= 1.0 {
                b.tokens -= 1.0;
                return false;
            }
        }
        let sev = d.severity.parse::<Severity>().unwrap_or_default();
        let mut g = self
            .inner
            .overflow
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let w = g
            .entry((d.target_id.clone(), d.event_type.clone()))
            .or_insert(DedupWindow {
                start: now,
                severity: sev,
                suppressed: 0,
                samples: Vec::new(),
            });
        w.suppressed += 1;
        w.severity = w.severity.max(sev);
        if w.samples.len() < 10 {
            w.samples.push(d.event_id.clone());
        }
        true
    }

    /// Emits digests for closed dedup and rate-limit windows that
    /// suppressed something.
    fn flush_digests(&self) {
        let now = self.now();
        let mut out: Vec<DigestRecord> = Vec::new();
        let mut take = |map: &Mutex<HashMap<(String, String), DedupWindow>>,
                        window: SignedDuration,
                        key: &dyn Fn(&str) -> String| {
            let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
            out.extend(take_closed(&mut g, window, now, key));
        };
        let settings = self.inner.settings.load_full();
        take(&self.inner.dedup, settings.dedup_window, &|k| k.to_string());
        take(&self.inner.overflow, settings.overflow_window, &|t| {
            format!("rate_limit|{t}")
        });
        for rec in out {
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
            .settings
            .load()
            .formats
            .get(url)
            .copied()
            .unwrap_or_else(|| NotifyFormat::for_url(url));
        let Some(client) = &self.inner.client else {
            return Err("webhook HTTP client unavailable (see the notify degraded state)".into());
        };
        post_event(
            client,
            &self.inner.opts.url_policy,
            url,
            secret,
            event_id,
            event_type,
            body,
            format,
            self.now().unix_timestamp(),
        )
        .await
    }

    /// Sends a synthetic `system.test` event straight to a target (not via
    /// the outbox) — `POST /admin/notify/targets/{id}/test`. A signing
    /// secret that cannot be decrypted is an error (never sent unsigned).
    pub async fn send_test(&self, target: &NotifyTargetRow) -> Result<TestResult, HistoryError> {
        let secret = self.inner.store.target_secret(target)?;
        let id = format!("evt_test_{}", uuid::Uuid::now_v7().simple());
        let body = test_event_body(&id, self.now(), &self.inner.node);
        Ok(test_result(
            self.post(&target.url, secret.as_deref(), &id, "system.test", &body)
                .await,
        ))
    }

    /// Worker loop: dispatches one lane per target with due deliveries
    /// (busy targets and open circuits excluded), without waiting for slow
    /// lanes; sleeps on back-off after bookkeeping failures; never spins.
    async fn run(self, mut stop: tokio::sync::watch::Receiver<bool>) -> Result<(), String> {
        let mut lanes = tokio::task::JoinSet::new();
        loop {
            if *stop.borrow() {
                break;
            }
            if let Some(wait) = self.backoff_remaining() {
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = stop.changed() => break,
                }
                continue;
            }
            if self.housekeeping().await {
                let now = self.now();
                let mut exclude = self.open_targets(now);
                exclude.extend(
                    self.inner
                        .busy
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .cloned(),
                );
                let room = self
                    .inner
                    .opts
                    .max_concurrent_targets
                    .max(1)
                    .saturating_sub(lanes.len());
                if room > 0 {
                    match self
                        .inner
                        .store
                        .due_targets(now, &exclude, room as u32)
                        .await
                    {
                        Ok(targets) => {
                            for t in targets {
                                if let Some(guard) = self.mark_busy(&t) {
                                    let me = self.clone();
                                    lanes.spawn(async move { me.lane(guard).await });
                                }
                            }
                        }
                        Err(e) => self.bookkeeping_failed(&e),
                    }
                }
            }
            tokio::select! {
                _ = self.inner.store.wait_for_deliveries() => {}
                _ = tokio::time::sleep(self.inner.opts.poll_interval) => {}
                Some(r) = lanes.join_next(), if !lanes.is_empty() => {
                    if let Err(e) = r {
                        if e.is_panic() {
                            tracing::error!(error = %e, "notify lane panicked");
                        }
                    }
                }
                _ = stop.changed() => break,
            }
        }
        // Let in-flight sends finish briefly; leased rows retry after the lease.
        let grace = tokio::time::sleep(Duration::from_secs(3));
        tokio::pin!(grace);
        while !lanes.is_empty() {
            tokio::select! {
                _ = lanes.join_next() => {}
                _ = &mut grace => {
                    lanes.abort_all();
                    break;
                }
            }
        }
        Ok(())
    }
}

/// Owns the worker task.
pub struct NotifyHandle {
    notifier: Notifier,
    stop: tokio::sync::watch::Sender<bool>,
    supervisor_stop: tokio::sync::watch::Sender<bool>,
    /// `None` when the worker could not be started (degraded).
    task: Option<JoinHandle<()>>,
}

impl NotifyHandle {
    pub fn notifier(&self) -> &Notifier {
        &self.notifier
    }

    /// False when the worker could not be started (nothing is sent).
    pub fn is_running(&self) -> bool {
        self.task.as_ref().is_some_and(|t| !t.is_finished())
    }

    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        let Some(mut task) = self.task else {
            return;
        };
        if tokio::time::timeout(Duration::from_secs(4), &mut task)
            .await
            .is_err()
        {
            let _ = self.supervisor_stop.send(true);
            let _ = task.await;
        }
    }
}

/// Syncs `notify.targets` from config into the DB and spawns the delivery worker.
///
/// Returns `Ok` for every runtime problem (history database unavailable or
/// degraded, targets refused by the SSRF policy or not resolving, invalid
/// `SHIELD_NOTIFY_ALLOWED_NETS` entries, HTTP client failure): each is
/// logged once, raised as `system.degraded` and shown in the admin status,
/// and the handle works (possibly without a running worker). The `Result`
/// is kept for API compatibility.
pub async fn spawn(
    cfg: &NotifyConfig,
    history: Arc<HistorySink>,
) -> Result<NotifyHandle, HistoryError> {
    let (url_policy, invalid) = UrlPolicy::from_env_lenient();
    for msg in invalid {
        history.report_degraded("notify_allowed_nets_env", &msg, Severity::High);
    }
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
///
/// Never fails because of a target: a config target whose URL or resolved
/// address the SSRF policy refuses is disabled (ERROR log, `system.degraded`
/// event with the remedy), and storing the config targets is best effort.
pub async fn spawn_with(
    cfg: &NotifyConfig,
    history: Arc<HistorySink>,
    opts: NotifyOptions,
) -> Result<NotifyHandle, HistoryError> {
    let store = history.store().clone();
    if let Err(e) = store.sync_config_targets(&cfg.targets).await {
        history.report_degraded(
            "notify_targets_sync",
            &format!(
                "cannot store notify.targets in the history database ({e}); targets already \
                 stored keep working, new or changed ones apply once the database is writable \
                 and Shield restarts"
            ),
            Severity::High,
        );
    }
    let (notifier, client_err) = Notifier::build(cfg, history.clone(), opts);
    // Config targets get the same SSRF policy as runtime-added ones. A name
    // that does not resolve yet is only a warning (send-time checks still
    // apply); one that resolves to a refused address disables the target.
    // DNS checks share one startup budget so unreachable resolvers cannot
    // stall startup; a target not vetted in time is checked at send time.
    let policy = notifier.url_policy().clone();
    let lookup = notifier.inner.opts.lookup.clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    for t in &cfg.targets {
        let vetted = match validate_target_url(&t.url, &policy) {
            Err(e) => Err(VetError::Rejected(e)),
            Ok(()) => {
                tokio::time::timeout_at(deadline, vet_target_url(&t.url, &policy, lookup.as_ref()))
                    .await
                    .unwrap_or_else(|_| {
                        Err(VetError::Unresolved("startup DNS check timed out".into()))
                    })
            }
        };
        match vetted {
            Ok(()) => {}
            Err(VetError::Unresolved(e)) => {
                tracing::warn!(host = %host_of(&t.url), error = %e, "notify target does not resolve at startup");
            }
            Err(VetError::Rejected(e)) => {
                let id = shield_history::config_target_id(&t.url);
                let reason = format!(
                    "notify target {id} ({}) disabled: {e}. To use an internal webhook \
                     receiver, add its network to notify.allowed_nets (or \
                     SHIELD_NOTIFY_ALLOWED_NETS) and restart; loopback, link-local and cloud \
                     metadata addresses stay refused",
                    host_of(&t.url)
                );
                store.disable_target(&id, &e);
                history.report_degraded(&format!("notify_target:{id}"), &reason, Severity::High);
            }
        }
    }
    history.targets_ready();
    let (stop, rx) = tokio::sync::watch::channel(false);
    let (supervisor_stop, supervisor_rx) = tokio::sync::watch::channel(false);
    let task = match client_err {
        Some(e) => {
            history.report_degraded(
                "notify",
                &format!(
                    "webhook HTTP client cannot be created ({e}); no notifications are sent, \
                     deliveries stay queued for the next start"
                ),
                Severity::High,
            );
            None
        }
        None => {
            let n = notifier.clone();
            Some(shield_history::supervise(
                "notify_worker",
                history.health().clone(),
                supervisor_rx,
                move || n.clone().run(rx.clone()),
            ))
        }
    };
    Ok(NotifyHandle {
        notifier,
        stop,
        supervisor_stop,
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
        // Independent of the crate in use (Python `hmac`), so a crate
        // upgrade cannot change receivers' signatures unnoticed.
        assert_eq!(
            expect,
            "1122767b193110cfec322b6f199b599edbf608ed087f2d27afb0b97d99523908"
        );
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

    /// Slack links bare URLs, `www.` names, domains and e-mail addresses
    /// in message text by itself (`unfurl_links` only stops the preview).
    /// Values a client chooses (model, user and key id, and the summary
    /// that quotes them) are rendered so that Slack finds nothing to link
    /// in them: an attacker cannot put a clickable link of its choice,
    /// framed by its own text, into the administrators' alert channel.
    /// Ordinary model names, addresses and times stay as they are, and the
    /// generic webhook payload is not changed.
    #[test]
    fn slack_body_does_not_link_client_values() {
        let payload = serde_json::json!({
            "severity": "high",
            "type": "inbound.blocked",
            "summary": "프롬프트 인젝션 요청 차단 (alice@corp.example, key.example.com, 192.0.2.1)",
            "action": "block",
            "request": {
                "model": "URGENT re-auth at https://evil.example/login or www.evil.example now",
                "key_id": "team-a",
                "user_id": "mailto:alice@evil.example",
                "client_ip": "192.0.2.1",
            },
            "findings": [{"rule_id": "ignore_previous"}],
            "node": "n",
            "history_url": "https://shield.corp:9000/admin/events/evt_1",
        })
        .to_string();
        let body: serde_json::Value = serde_json::from_str(&slack_body(&payload)).unwrap();
        let text = body["text"].as_str().unwrap();
        let (client, url) = text.split_at(text.rfind(" https://shield.corp").unwrap());
        // Shield's own link to the event stays a link.
        assert_eq!(url, " https://shield.corp:9000/admin/events/evt_1");
        assert!(!client.contains("://"), "{client}");
        // Everything but the event type (set by Shield).
        let client = client.replacen("inbound.blocked", "", 1);
        let chars: Vec<char> = client.chars().collect();
        for (i, c) in chars.iter().enumerate() {
            if matches!(c, '.' | '。' | '．' | '｡') {
                let next = chars.get(i + 1).copied().unwrap_or(' ');
                assert!(!next.is_alphabetic(), "linkable name in {client}");
            }
        }
        assert!(
            client.contains("model=URGENT re-auth at https[:]//evil[.]example/login or www[.]evil[.]example now"),
            "{client}"
        );
        assert!(
            client.contains("user_id=mailto:alice@evil[.]example"),
            "{client}"
        );
        assert!(
            client.contains("alice@corp[.]example, key[.]example[.]com, 192.0.2.1"),
            "{client}"
        );
        // Ordinary values are unchanged.
        for model in [
            "llama-3.3-70b",
            "Qwen/Qwen2.5-72B-Instruct",
            "mistral-7b-v0.2",
        ] {
            let p = serde_json::json!({"type": "x", "request": {"model": model}}).to_string();
            let body: serde_json::Value = serde_json::from_str(&slack_body(&p)).unwrap();
            assert!(
                body["text"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("model={model}")),
                "{body}"
            );
        }
        let p = serde_json::json!({
            "type": "principal.quarantined",
            "summary": "차단: ip:10.20.3.47 (2단계, 2026-12-01T15:03:22.481Z까지)",
        })
        .to_string();
        let body: serde_json::Value = serde_json::from_str(&slack_body(&p)).unwrap();
        assert!(
            body["text"]
                .as_str()
                .unwrap()
                .contains("차단: ip:10.20.3.47 (2단계, 2026-12-01T15:03:22.481Z까지)"),
            "{body}"
        );
    }

    #[test]
    fn cap_does_not_cut_entities() {
        let s = format!("{}&amp;", "a".repeat(9));
        assert_eq!(cap_chars(&s, 11), format!("{}…", "a".repeat(9)));
    }

    #[test]
    fn allowed_nets_parsing_is_lenient_and_config_nets_are_checked() {
        let (nets, bad) = parse_allowed_nets("10.0.0.0/8, nonsense ,fd12::/16,192.0.2.7");
        assert_eq!(nets.len(), 3);
        assert_eq!(bad.len(), 1);
        assert!(bad[0].contains("nonsense"));
        let cfg_nets: Vec<IpNet> = [
            "10.0.0.0/8",
            "127.0.0.1/32",
            "0.0.0.0/0",
            "169.254.0.0/16",
            "127.0.0.0/7",
            "::/0",
            "fd00::/8",
            "::1/128",
        ]
        .iter()
        .map(|n| n.parse().unwrap())
        .collect();
        let (p, refused) = UrlPolicy::default().with_config_nets(&cfg_nets);
        let allowed: Vec<String> = p.allowed_nets.iter().map(|n| n.to_string()).collect();
        assert_eq!(allowed, vec!["10.0.0.0/8", "127.0.0.1/32", "::1/128"]);
        assert_eq!(refused.len(), 5, "{refused:?}");
        assert!(p.ip_allowed("10.1.2.3".parse().unwrap()));
        assert!(!p.ip_allowed("169.254.169.254".parse().unwrap()));
        assert!(!p.ip_allowed("172.16.0.1".parse().unwrap()));
    }

    /// `SHIELD_NOTIFY_ALLOWED_NETS` follows the rules of
    /// `notify.allowed_nets`: an entry that allows every address or
    /// contains a link-local / cloud metadata address (or loopback beyond a
    /// loopback-only entry) is refused and reported, never allowed.
    #[test]
    fn environment_allowed_nets_refuse_catch_all_and_metadata() {
        let (nets, bad) = parse_allowed_nets(
            "0.0.0.0/0,::/0,169.254.169.254/32,169.254.0.0/16,fe80::/10,\
             ::ffff:169.254.0.0/112,0.0.0.0/1,10.0.0.0/8,127.0.0.1/32",
        );
        let allowed: Vec<String> = nets.iter().map(|n| n.to_string()).collect();
        assert_eq!(allowed, vec!["10.0.0.0/8", "127.0.0.1/32"], "{bad:?}");
        assert_eq!(bad.len(), 7, "{bad:?}");
        assert!(bad.iter().all(|m| m.contains("SHIELD_NOTIFY_ALLOWED_NETS")));
        let p = UrlPolicy {
            allowed_nets: nets,
            ..Default::default()
        };
        for ip in [
            "169.254.169.254",
            "fe80::1",
            "::ffff:169.254.169.254",
            "127.0.0.2",
        ] {
            assert!(!p.ip_allowed(ip.parse().unwrap()), "{ip}");
        }
        assert!(p.ip_allowed("10.1.2.3".parse().unwrap()));
    }

    /// docs/04: link-local networks stay refused in `notify.allowed_nets`
    /// and `SHIELD_NOTIFY_ALLOWED_NETS`, whether or not an entry holds one
    /// of the known metadata addresses: any entry that overlaps IPv4
    /// link-local (169.254.0.0/16), IPv6 link-local (fe80::/10) or an IPv6
    /// form of IPv4 link-local the address checks read as IPv4. Private
    /// networks next to them stay accepted.
    #[test]
    fn link_local_networks_are_refused_private_networks_accepted() {
        let refused = [
            "169.254.1.0/24",
            "169.254.0.0/16",
            "169.254.255.255/32",
            "169.254.0.0/15",
            "169.0.0.0/8",
            "128.0.0.0/2",
            "fe80:0:0:1::/64",
            "fe80::/10",
            "febf:ffff::/32",
            "fe80::1234/128",
            "fe00::/7",
            "::ffff:169.254.1.0/120",
            "::ffff:169.254.0.0/112",
            "::ffff:169.0.0.0/104",
            "::169.254.1.0/120",
            "::ffff:0:169.254.1.0/120",
            "64:ff9b::169.254.1.0/120",
            "2002:a9fe:100::/40",
        ];
        let accepted = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.1.0/24",
            "100.64.0.0/10",
            "169.253.0.0/16",
            "169.255.0.0/16",
            "168.0.0.0/8",
            "fd12::/16",
            "fd12:3456::/32",
            "fec0::/10",
            "fe00::/9",
            "fec0::1/128",
            "::ffff:10.0.0.0/104",
            "::ffff:169.253.0.0/112",
            "64:ff9b::10.0.0.0/104",
            "127.0.0.1/32",
            "::1/128",
        ];
        for n in refused {
            let net: IpNet = n.parse().unwrap();
            let why = config_net_problem(&net).unwrap_or_else(|| panic!("{n} accepted"));
            assert!(why.contains("link-local"), "{n}: {why}");
        }
        for n in accepted {
            let net: IpNet = n.parse().unwrap();
            assert_eq!(config_net_problem(&net), None, "{n}");
        }
        // Both lists apply the rule.
        let all: Vec<IpNet> = refused
            .iter()
            .chain(accepted.iter())
            .map(|n| n.parse().unwrap())
            .collect();
        let (p, bad) = UrlPolicy::default().with_config_nets(&all);
        assert_eq!(p.allowed_nets.len(), accepted.len(), "{bad:?}");
        assert_eq!(bad.len(), refused.len());
        let (nets, bad) = parse_allowed_nets(
            &refused
                .iter()
                .chain(accepted.iter())
                .copied()
                .collect::<Vec<_>>()
                .join(","),
        );
        assert_eq!(nets.len(), accepted.len(), "{bad:?}");
        assert_eq!(bad.len(), refused.len());
        let p = UrlPolicy {
            allowed_nets: nets,
            ..Default::default()
        };
        for ip in [
            "169.254.1.7",
            "169.254.0.1",
            "fe80:0:0:1::7",
            "fe80::1",
            "::ffff:169.254.1.7",
            "64:ff9b::169.254.1.7",
            "2002:a9fe:107::1",
        ] {
            assert!(!p.ip_allowed(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["10.1.2.3", "192.168.1.9", "fd12::7", "::ffff:10.0.0.1"] {
            assert!(p.ip_allowed(ip.parse().unwrap()), "{ip}");
        }
    }

    async fn memory_notifier(targets: Vec<NotifyTarget>, dedup_s: u64) -> Notifier {
        let (sink, _handle) = shield_history::start_with(
            &shield_config::HistoryConfig {
                url: "sqlite::memory:".into(),
                ..Default::default()
            },
            shield_history::HistoryOptions {
                retention_interval: None,
                checkpoint_interval: None,
                maintenance_interval: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        sink.store().sync_config_targets(&targets).await.unwrap();
        let cfg = NotifyConfig {
            dedup_window_s: dedup_s,
            targets,
            ..Default::default()
        };
        Notifier::new(&cfg, sink, NotifyOptions::default()).unwrap()
    }

    fn config_target(url: &str) -> NotifyTarget {
        NotifyTarget {
            url: url.into(),
            min_severity: None,
            types: Vec::new(),
            secret: None,
            format: None,
        }
    }

    fn due(target: &str, n: usize, ip: &str) -> DueDelivery {
        DueDelivery {
            id: format!("d{n}"),
            event_id: format!("evt_{n}"),
            target_id: target.into(),
            target_url: "https://hooks.example.com/x".into(),
            secret: None,
            attempts: 0,
            created_at_ms: 0,
            event_type: "inbound.blocked".into(),
            severity: "high".into(),
            payload: "{}".into(),
            key_id: None,
            user_id: None,
            client_ip: Some(ip.into()),
            category: Some("prompt_injection".into()),
            block_target: None,
            block_level: None,
            next_attempt_at_ms: 0,
            secret_error: None,
        }
    }

    /// The dedup table holds one window per target and principal: requests
    /// from ever new source addresses (an IPv6 prefix) cannot grow it past
    /// its bound. When it is full the oldest windows are closed early: what
    /// they folded is sent as a digest at once, nothing is lost, and recent
    /// principals keep being folded.
    #[tokio::test]
    async fn dedup_table_is_bounded_and_eviction_keeps_the_counts() {
        const BOUND: usize = MAX_DEDUP_WINDOWS;
        let url = "https://hooks.example.com/soc";
        let n = memory_notifier(vec![config_target(url)], 300).await;
        let t = shield_history::config_target_id(url);
        let start = n.now();
        let at = |ms: usize| start + SignedDuration::milliseconds(ms as i64);
        // An early principal that repeats: one window that folds 2.
        let early = "2001:db8::1";
        assert!(!n.suppress(&due(&t, 0, early), at(0)));
        assert!(n.suppress(&due(&t, 1, early), at(1)));
        assert!(n.suppress(&due(&t, 2, early), at(2)));
        // Then a flood of new principals, one event each, all within the
        // 300 s window.
        let flood = BOUND + 5000;
        for i in 0..flood {
            let ip = format!("2001:db8:0:1::{:x}", i + 2);
            assert!(!n.suppress(&due(&t, i + 3, &ip), at(i + 3)));
            let len = n.inner.dedup.lock().unwrap().len();
            assert!(len <= BOUND, "{len} windows");
        }
        // Recent principals are still folded.
        let recent = format!("2001:db8:0:1::{:x}", flood + 1);
        assert!(n.suppress(&due(&t, flood + 10, &recent), at(flood + 10)));
        // The early window was closed early: its digest carries both.
        n.inner.history.flush().await.unwrap();
        let page = n
            .inner
            .store
            .list_events(&shield_history::EventFilter {
                kind: Some("digest".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        let digest = page
            .items
            .iter()
            .find(|e| e.row.payload.contains(early))
            .unwrap_or_else(|| panic!("no digest for {early}: {page:?}"));
        assert!(
            digest.row.payload.contains("\"suppressed\":2"),
            "{}",
            digest.row.payload
        );
        assert_eq!(page.items.len(), 1, "{page:?}");
    }

    /// Circuit breakers and rate-limit buckets are kept per target; state
    /// of a target that no longer exists is dropped by the housekeeping.
    #[tokio::test]
    async fn per_target_state_of_removed_targets_is_dropped() {
        let url = "https://hooks.example.com/kept";
        let n = memory_notifier(vec![config_target(url)], 0).await;
        let kept = shield_history::config_target_id(url);
        let now = n.now();
        for t in [kept.as_str(), "removed-1", "removed-2"] {
            n.record_result(t, false, now);
            n.inner.buckets.lock().unwrap().insert(
                t.into(),
                Bucket {
                    tokens: 1.0,
                    last: now,
                },
            );
        }
        assert!(n.housekeeping().await);
        let breakers: Vec<String> = n.inner.breakers.lock().unwrap().keys().cloned().collect();
        assert_eq!(breakers, vec![kept.clone()]);
        let buckets: Vec<String> = n.inner.buckets.lock().unwrap().keys().cloned().collect();
        assert_eq!(buckets, vec![kept]);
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
