//! `egress` section: forward proxy for outbound traffic of the LLM host
//! (docs/02 section 3, defenses D76–D80, D119). Owned by the egress guard.
//!
//! The allow-entry grammar and hostname normalization live here so that
//! config validation and the proxy (`shield-egress`) share one parser.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::duration::DurationSpec;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressDefault {
    /// Only destinations matching `egress.allow` may be reached (D77).
    #[default]
    Deny,
    /// Any destination passes the allowlist step. The SSRF, request-context,
    /// SNI and DNS-label checks still apply. Not recommended.
    Allow,
}

/// How an outbound connection is tied to an in-flight user request (D78).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressBinding {
    /// Allowed while at least one request is in flight. Each connection is
    /// attributed to one in-flight request (per-request tunnel and upload
    /// caps), but *which* request cannot be verified: unsafe on multi-tenant
    /// hosts, where one tenant's request opens egress for everyone's code.
    #[default]
    AnyActive,
    /// The client must present the in-flight request's **egress token** (a
    /// 128-bit random secret, never the request id, which is forwarded to the
    /// LLM host) in `Proxy-Authorization: Bearer <token>` (or Basic with the
    /// token as user or password) or `X-Shield-Egress-Token: <token>`.
    Token,
}

/// How the per-request egress token reaches the egress caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressTokenDelivery {
    /// Not sent anywhere; trusted integrations read it from the active
    /// request table (`ActiveRequestTable::egress_token`).
    #[default]
    None,
    /// Added to the upstream request as `X-Shield-Egress-Token`. This hands
    /// the token to the LLM host; only useful when the egress caller is a
    /// trusted tool runner in front of the model, not the model server.
    UpstreamHeader,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressConfig {
    #[serde(default)]
    pub default: EgressDefault,
    /// Destinations: `host`, `*.suffix`, `10.0.0.0/8`, `1.2.3.4`, each with
    /// an optional `:port` or `:*` (any port). Without a port only
    /// `default_ports` are allowed. IPv6 with a port: `[2001:db8::/32]:443`.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Ports allowed for entries without an explicit port.
    #[serde(default = "d_ports")]
    pub default_ports: Vec<u16>,
    #[serde(default = "d_true")]
    pub require_request_context: bool,
    #[serde(default)]
    pub binding: EgressBinding,
    /// Where the per-request egress token is delivered (`binding: token`).
    #[serde(default)]
    pub token_delivery: EgressTokenDelivery,
    /// Internal ranges (loopback, RFC 1918, link-local, ULA, ...) that may
    /// be reached. Everything internal is denied by default (D119).
    #[serde(default)]
    pub allow_private: Vec<IpNet>,
    /// Allow CONNECT tunnels whose first bytes are not a TLS ClientHello.
    #[serde(default)]
    pub allow_non_tls_connect: bool,
    /// Per-connection cap on client -> remote bytes.
    #[serde(default = "d_upload")]
    pub max_upload_bytes: u64,
    /// Per-connection cap on bytes in both directions (unset = unlimited).
    #[serde(default)]
    pub max_total_bytes: Option<u64>,
    #[serde(default = "d_connect_timeout")]
    pub connect_timeout: DurationSpec,
    /// A connection with no traffic in either direction for this long is closed.
    #[serde(default = "d_idle_timeout")]
    pub idle_timeout: DurationSpec,
    /// Time allowed for the request head (and, for CONNECT, the ClientHello).
    #[serde(default = "d_header_timeout")]
    pub header_timeout: DurationSpec,
    #[serde(default = "d_header_bytes")]
    pub max_header_bytes: usize,
    /// Concurrent client connections (including open tunnels).
    #[serde(default = "d_tunnels")]
    pub max_tunnels: usize,
    /// Concurrent egress connections attributed to one in-flight request.
    #[serde(default = "d_tunnels_per_request")]
    pub max_tunnels_per_request: usize,
    /// Client -> remote bytes over all connections attributed to one
    /// in-flight request.
    #[serde(default = "d_upload")]
    pub max_upload_bytes_per_request: u64,
    /// Identical denials (same destination and reason) within this window
    /// are reported as one event with a count.
    #[serde(default = "d_event_window")]
    pub event_window: DurationSpec,
    #[serde(default)]
    pub dns_guard: DnsGuardConfig,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            default: EgressDefault::Deny,
            allow: Vec::new(),
            default_ports: d_ports(),
            require_request_context: true,
            binding: EgressBinding::default(),
            token_delivery: EgressTokenDelivery::default(),
            allow_private: Vec::new(),
            allow_non_tls_connect: false,
            max_upload_bytes: d_upload(),
            max_total_bytes: None,
            connect_timeout: d_connect_timeout(),
            idle_timeout: d_idle_timeout(),
            header_timeout: d_header_timeout(),
            max_header_bytes: d_header_bytes(),
            max_tunnels: d_tunnels(),
            max_tunnels_per_request: d_tunnels_per_request(),
            max_upload_bytes_per_request: d_upload(),
            event_window: d_event_window(),
            dns_guard: DnsGuardConfig::default(),
        }
    }
}

/// Hostname label guard (D80, partial): long or encoded-looking labels are a
/// classic way to smuggle data out through names under a wildcard entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsGuardConfig {
    #[serde(default = "d_label_len")]
    pub max_label_len: usize,
    /// Check labels below a matched `*.suffix` entry for high entropy /
    /// encoded data.
    #[serde(default = "d_true")]
    pub entropy_check: bool,
    /// Labels shorter than this are never flagged by the entropy check.
    #[serde(default = "d_entropy_min_len")]
    pub entropy_min_len: usize,
    /// Shannon entropy (bits per character) at or above which a label of 20+
    /// characters is treated as encoded data. Hex runs (16+ chars) and labels
    /// that alternate letters and digits are flagged regardless.
    #[serde(default = "d_max_entropy")]
    pub max_entropy: f64,
}

impl Default for DnsGuardConfig {
    fn default() -> Self {
        Self {
            max_label_len: d_label_len(),
            entropy_check: true,
            entropy_min_len: d_entropy_min_len(),
            max_entropy: d_max_entropy(),
        }
    }
}

fn d_label_len() -> usize {
    50
}
fn d_entropy_min_len() -> usize {
    12
}
fn d_max_entropy() -> f64 {
    4.0
}
fn d_true() -> bool {
    true
}
fn d_ports() -> Vec<u16> {
    vec![80, 443]
}
fn d_upload() -> u64 {
    10 * 1024 * 1024
}
fn d_connect_timeout() -> DurationSpec {
    DurationSpec(Duration::from_secs(10))
}
fn d_idle_timeout() -> DurationSpec {
    DurationSpec(Duration::from_secs(120))
}
fn d_header_timeout() -> DurationSpec {
    DurationSpec(Duration::from_secs(10))
}
fn d_header_bytes() -> usize {
    16 * 1024
}
fn d_tunnels() -> usize {
    32
}
fn d_tunnels_per_request() -> usize {
    4
}
fn d_event_window() -> DurationSpec {
    DurationSpec(Duration::from_secs(60))
}

impl EgressConfig {
    /// True when the API proxy must add `X-Shield-Egress-Token` to upstream
    /// requests (`token_delivery: upstream_header`).
    pub fn deliver_token_upstream(&self) -> bool {
        self.token_delivery == EgressTokenDelivery::UpstreamHeader
    }

    /// Fatal configuration errors for this section.
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        for (i, entry) in self.allow.iter().enumerate() {
            if let Err(msg) = AllowEntry::parse(entry) {
                e.push(format!("egress.allow[{i}] {entry:?}: {msg}"));
            }
        }
        if self.default_ports.is_empty() {
            e.push("egress.default_ports must not be empty".into());
        }
        if self.default_ports.contains(&0) {
            e.push("egress.default_ports must not contain 0".into());
        }
        if self.max_upload_bytes == 0 {
            e.push("egress.max_upload_bytes must be > 0".into());
        }
        if self.max_total_bytes == Some(0) {
            e.push("egress.max_total_bytes must be > 0 (omit it for no limit)".into());
        }
        for (name, d) in [
            ("connect_timeout", self.connect_timeout),
            ("idle_timeout", self.idle_timeout),
            ("header_timeout", self.header_timeout),
            ("event_window", self.event_window),
        ] {
            if d.0.is_zero() {
                e.push(format!("egress.{name} must be > 0"));
            }
        }
        if self.max_header_bytes < 1024 {
            e.push("egress.max_header_bytes must be >= 1024".into());
        }
        if self.max_tunnels == 0 {
            e.push("egress.max_tunnels must be > 0".into());
        }
        if self.max_tunnels_per_request == 0 {
            e.push("egress.max_tunnels_per_request must be > 0".into());
        }
        if self.max_upload_bytes_per_request == 0 {
            e.push("egress.max_upload_bytes_per_request must be > 0".into());
        }
        let g = &self.dns_guard;
        if g.max_label_len == 0 || g.max_label_len > 63 {
            e.push("egress.dns_guard.max_label_len must be within 1..=63".into());
        }
        if !(g.max_entropy > 0.0 && g.max_entropy.is_finite()) {
            e.push("egress.dns_guard.max_entropy must be a positive number".into());
        }
        e
    }

    /// Non-fatal warnings for this section.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if self.default == EgressDefault::Allow {
            w.push(
                "egress.default is allow: the egress allowlist is not enforced and the LLM host \
                 may reach any public destination (D77)"
                    .into(),
            );
        }
        if !self.require_request_context {
            w.push(
                "egress.require_request_context is false: outbound traffic is allowed even when \
                 no user request is in flight (D78)"
                    .into(),
            );
            if self.binding == EgressBinding::Token {
                w.push(
                    "egress.binding token has no effect while require_request_context is false"
                        .into(),
                );
            }
        }
        if self.require_request_context && self.binding == EgressBinding::AnyActive {
            w.push(
                "egress.binding is any_active: any in-flight request authorizes egress for every \
                 process on the LLM host (capped per request by max_tunnels_per_request and \
                 max_upload_bytes_per_request); unsafe on multi-tenant hosts, use binding: token \
                 there (D78)"
                    .into(),
            );
        }
        if self.token_delivery == EgressTokenDelivery::UpstreamHeader {
            w.push(
                "egress.token_delivery is upstream_header: every upstream request carries its \
                 egress token, so the LLM host itself can authorize egress; use it only when the \
                 egress caller is a trusted tool runner in front of the model"
                    .into(),
            );
        }
        if self.allow_non_tls_connect {
            w.push(
                "egress.allow_non_tls_connect is true: CONNECT tunnels without TLS (no SNI \
                 check) are allowed"
                    .into(),
            );
        }
        for net in &self.allow_private {
            if net.prefix_len() == 0 {
                w.push(format!(
                    "egress.allow_private contains {net}: every internal address (including \
                     cloud metadata) is reachable"
                ));
            }
        }
        for entry in &self.allow {
            if let Ok(AllowEntry {
                target: AllowTarget::Suffix(s),
                ..
            }) = AllowEntry::parse(entry)
            {
                if !s.contains('.') {
                    w.push(format!(
                        "egress.allow entry {entry:?} covers a whole top-level domain"
                    ));
                }
            }
            if let Ok(AllowEntry {
                target: AllowTarget::Net(n),
                ..
            }) = AllowEntry::parse(entry)
            {
                if n.prefix_len() == 0 {
                    w.push(format!("egress.allow entry {entry:?} allows every address"));
                }
            }
        }
        if !self.dns_guard.entropy_check {
            w.push(
                "egress.dns_guard.entropy_check is false: encoded subdomains under wildcard \
                 entries are not flagged (D80)"
                    .into(),
            );
        }
        w
    }
}

// ---------------------------------------------------------------------------
// Hostnames
// ---------------------------------------------------------------------------

/// A normalized destination host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// Lowercase ASCII name without trailing dot (IDNA stays as punycode).
    Name(String),
    Ip(IpAddr),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(n) => f.write_str(n),
            Host::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
            Host::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// Normalizes a host (no port): lowercase, one trailing dot removed, literal
/// IPs parsed (`[v6]` brackets accepted). Rejects non-ASCII names (use
/// punycode), invalid labels and non-canonical numeric IPv4 encodings such
/// as `2130706433`, `0x7f.1`, `017700000001` or `127.1` (D119).
pub fn normalize_host(raw: &str) -> Result<Host, String> {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('[') {
        let inner = inner
            .strip_suffix(']')
            .ok_or_else(|| "unterminated '[' in host".to_string())?;
        return inner
            .parse::<std::net::Ipv6Addr>()
            .map(|v| Host::Ip(IpAddr::V6(v)))
            .map_err(|_| format!("invalid IPv6 address {inner:?}"));
    }
    if s.contains(':') {
        return s
            .parse::<std::net::Ipv6Addr>()
            .map(|v| Host::Ip(IpAddr::V6(v)))
            .map_err(|_| format!("invalid host {s:?}"));
    }
    let lower = s.to_ascii_lowercase();
    let name = lower.strip_suffix('.').unwrap_or(&lower);
    if name.is_empty() {
        return Err("empty host".into());
    }
    if !name.is_ascii() {
        return Err("non-ASCII host; use the punycode (xn--) form".into());
    }
    if let Ok(v4) = name.parse::<Ipv4Addr>() {
        return Ok(Host::Ip(IpAddr::V4(v4)));
    }
    if name.len() > 253 {
        return Err("host longer than 253 characters".into());
    }
    let labels: Vec<&str> = name.split('.').collect();
    for label in &labels {
        if label.is_empty() {
            return Err("empty label in host".into());
        }
        if label.len() > 63 {
            return Err("label longer than 63 characters".into());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("invalid character in host label {label:?}"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("host label {label:?} starts or ends with '-'"));
        }
    }
    // WHATWG URL rule: a host whose last label is numeric is an IPv4 address.
    // Anything that got here is not canonical dotted decimal, so it is one of
    // the alternate encodings resolvers accept (inet_aton) -> reject.
    if labels.last().is_some_and(|l| is_numeric_label(l)) {
        return Err(format!(
            "non-canonical numeric IP encoding {name:?}; write the address in dotted decimal"
        ));
    }
    Ok(Host::Name(name.to_string()))
}

fn is_numeric_label(l: &str) -> bool {
    if let Some(hex) = l.strip_prefix("0x") {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// Allow entries
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowTarget {
    /// Exact hostname.
    Exact(String),
    /// `*.suffix`: any name strictly below `suffix` (not `suffix` itself).
    Suffix(String),
    /// Literal IP or CIDR (matches literal-IP destinations only).
    Net(IpNet),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortSpec {
    /// `egress.default_ports`.
    Default,
    Any,
    One(u16),
}

/// One parsed `egress.allow` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    pub target: AllowTarget,
    pub port: PortSpec,
}

impl AllowEntry {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty entry".into());
        }
        if s.contains("://") || s.contains(['?', '#', '@']) {
            return Err("write a host, *.suffix or CIDR, not a URL".into());
        }
        let (host, port) = split_entry_port(s)?;
        let port = match port {
            None => PortSpec::Default,
            Some("*") => PortSpec::Any,
            Some(p) => match p.parse::<u16>() {
                Ok(n) if n > 0 => PortSpec::One(n),
                _ => return Err(format!("invalid port {p:?}")),
            },
        };
        let target = if host.contains('/') {
            AllowTarget::Net(
                host.parse::<IpNet>()
                    .map_err(|_| format!("invalid CIDR {host:?}"))?
                    .trunc(),
            )
        } else if let Some(suffix) = host.strip_prefix("*.") {
            match normalize_host(suffix)? {
                Host::Name(n) => AllowTarget::Suffix(n),
                Host::Ip(_) => return Err("wildcard over an IP address".into()),
            }
        } else if host.contains('*') {
            return Err("only a leading '*.' wildcard is supported".into());
        } else {
            match normalize_host(host)? {
                Host::Name(n) => AllowTarget::Exact(n),
                Host::Ip(ip) => AllowTarget::Net(IpNet::from(ip)),
            }
        };
        Ok(Self { target, port })
    }

    /// True when `port` is allowed by this entry.
    pub fn port_matches(&self, port: u16, default_ports: &[u16]) -> bool {
        match self.port {
            PortSpec::Default => default_ports.contains(&port),
            PortSpec::Any => true,
            PortSpec::One(p) => p == port,
        }
    }

    /// Whether `host` matches this entry's target (ports not considered).
    pub fn match_host(&self, host: &Host) -> HostMatch {
        match (&self.target, host) {
            (AllowTarget::Exact(e), Host::Name(n)) if e == n => HostMatch::Exact,
            (AllowTarget::Suffix(s), Host::Name(n)) => {
                match n.strip_suffix(s.as_str()).and_then(|p| p.strip_suffix('.')) {
                    Some(prefix) if !prefix.is_empty() => HostMatch::Wildcard {
                        prefix: prefix.to_string(),
                    },
                    _ => HostMatch::None,
                }
            }
            (AllowTarget::Net(net), Host::Ip(ip)) if net.contains(ip) => HostMatch::Exact,
            _ => HostMatch::None,
        }
    }
}

/// Result of [`AllowEntry::match_host`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostMatch {
    None,
    Exact,
    /// Matched `*.suffix`; `prefix` is the part left of the suffix.
    Wildcard {
        prefix: String,
    },
}

fn split_entry_port(s: &str) -> Result<(&str, Option<&str>), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let (inner, after) = rest
            .split_once(']')
            .ok_or_else(|| "unterminated '['".to_string())?;
        return match after {
            "" => Ok((inner, None)),
            _ => after
                .strip_prefix(':')
                .map(|p| (inner, Some(p)))
                .ok_or_else(|| format!("unexpected {after:?} after ']'")),
        };
    }
    match s.matches(':').count() {
        0 => Ok((s, None)),
        1 => {
            let (h, p) = s.split_once(':').expect("one colon");
            Ok((h, Some(p)))
        }
        // Bare IPv6 address / CIDR without a port.
        _ => Ok((s, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_normalization() {
        assert_eq!(
            normalize_host("API.Example.COM.").unwrap(),
            Host::Name("api.example.com".into())
        );
        assert_eq!(
            normalize_host("xn--bcher-kva.example").unwrap(),
            Host::Name("xn--bcher-kva.example".into())
        );
        assert_eq!(
            normalize_host("10.0.0.1").unwrap(),
            Host::Ip("10.0.0.1".parse().unwrap())
        );
        assert_eq!(
            normalize_host("[::1]").unwrap(),
            Host::Ip("::1".parse().unwrap())
        );
        for bad in [
            "2130706433",
            "0x7f000001",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "127.1",
            "127.0.0.01",
            "1.2.3.4.5",
            "",
            ".",
            "a..b",
            "bücher.example",
            "-a.example",
            "a b.example",
        ] {
            assert!(normalize_host(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn allow_entries() {
        let e = AllowEntry::parse("*.Mirror.corp").unwrap();
        assert_eq!(e.target, AllowTarget::Suffix("mirror.corp".into()));
        assert_eq!(e.port, PortSpec::Default);
        assert_eq!(
            e.match_host(&Host::Name("a.b.mirror.corp".into())),
            HostMatch::Wildcard {
                prefix: "a.b".into()
            }
        );
        assert_eq!(
            e.match_host(&Host::Name("mirror.corp".into())),
            HostMatch::None
        );
        assert_eq!(
            e.match_host(&Host::Name("evilmirror.corp".into())),
            HostMatch::None
        );

        let e = AllowEntry::parse("10.1.2.0/24:443").unwrap();
        assert_eq!(e.port, PortSpec::One(443));
        assert_eq!(
            e.match_host(&Host::Ip("10.1.2.9".parse().unwrap())),
            HostMatch::Exact
        );
        assert!(e.port_matches(443, &[80]));
        assert!(!e.port_matches(80, &[80]));

        let e = AllowEntry::parse("[2001:db8::/32]:*").unwrap();
        assert_eq!(e.port, PortSpec::Any);
        let e = AllowEntry::parse("2001:db8::1").unwrap();
        assert_eq!(e.port, PortSpec::Default);
        let e = AllowEntry::parse("hf.co:8443").unwrap();
        assert_eq!(e.target, AllowTarget::Exact("hf.co".into()));
        assert!(e.port_matches(8443, &[443]));

        for bad in [
            "https://x.com",
            "a.*.com",
            "*",
            "x.com:0",
            "x.com:abc",
            "10.0.0.0/33",
            "*.10.0.0.1",
        ] {
            assert!(
                AllowEntry::parse(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn validate_and_warn() {
        let mut c = EgressConfig {
            allow: vec!["ok.example".into(), "bad entry".into()],
            ..Default::default()
        };
        assert_eq!(c.validate().len(), 1);
        c.allow.pop();
        assert!(c.validate().is_empty());
        // Default any_active binding: the multi-tenant caveat (EGR-1).
        assert_eq!(c.warnings().len(), 1);
        assert!(c.warnings()[0].contains("multi-tenant"));
        c.binding = EgressBinding::Token;
        assert!(c.warnings().is_empty());
        c.default = EgressDefault::Allow;
        c.allow_private = vec!["0.0.0.0/0".parse().unwrap()];
        assert_eq!(c.warnings().len(), 2);
        c.max_tunnels_per_request = 0;
        c.max_upload_bytes_per_request = 0;
        assert_eq!(c.validate().len(), 2);
    }

    #[test]
    fn yaml_defaults() {
        let c: EgressConfig = serde_yaml::from_str("binding: token\nidle_timeout: 5m\n").unwrap();
        assert_eq!(c.binding, EgressBinding::Token);
        assert_eq!(c.idle_timeout.0, Duration::from_secs(300));
        assert_eq!(c.max_upload_bytes, 10 * 1024 * 1024);
        assert_eq!(c.default_ports, vec![80, 443]);
        assert_eq!(c.token_delivery, EgressTokenDelivery::None);
        assert_eq!(c.max_tunnels, 32);
        assert_eq!(c.max_tunnels_per_request, 4);
        assert_eq!(c.max_upload_bytes_per_request, 10 * 1024 * 1024);
        assert!(!c.deliver_token_upstream());
    }

    #[test]
    fn token_delivery() {
        let c: EgressConfig =
            serde_yaml::from_str("binding: token\ntoken_delivery: upstream_header\n").unwrap();
        assert!(c.deliver_token_upstream());
        assert!(c
            .warnings()
            .iter()
            .any(|w| w.contains("token_delivery is upstream_header")));
        assert!(serde_yaml::from_str::<EgressConfig>("token_delivery: request_id\n").is_err());
    }
}
