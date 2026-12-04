//! Browser origin control (D106) and the DNS-rebinding Host check.
//!
//! The proxy usually listens on the LAN, sometimes without API keys. A web
//! page the user visits can then
//!
//! * send cross-site `fetch()` / form POSTs to the API (CSRF: drive-by
//!   prompts and tool abuse), or
//! * rebind its own DNS name to the proxy's address and read responses
//!   (same-origin from the browser's point of view; cf. Ollama
//!   CVE-2024-28224).
//!
//! Defenses (`inbound.http.browser`):
//!
//! * `Origin` present -> must be allowlisted (`Origin: null` only when
//!   `null` is listed). Requests without `Origin` (SDKs, curl) pass.
//! * `Sec-Fetch-Site: cross-site` -> rejected unless the Origin is listed.
//! * `Host` / `:authority` of browser requests (an `Origin` or any
//!   `Sec-Fetch-Site/Mode/Dest` header) -> IP literals, `localhost`, `*.localhost`,
//!   dotless names, the machine's host names, the TLS certificate's DNS
//!   names and `allowed_hosts` pass; any other DNS name is a rebinding
//!   attempt. Names are compared ASCII-lowercased without trailing dot and
//!   port; only canonical dotted-quad / bracketed IPv6 count as IPs.
//!   Requests without a browser signal (curl, SDKs, server-to-server)
//!   skip the Host check: rebinding always comes through a browser.
//! * Preflights from listed origins get a strict CORS answer; actual
//!   responses to listed origins carry `Access-Control-Allow-Origin`.
//!
//! Everything here is pure except [`BrowserGuard::from_config`], which
//! reads the host name and the TLS certificate once at startup.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::OnceLock;

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::Response;
use shield_config::{BrowserConfig, Config, InboundAction};

/// Detector id of origin / host findings.
pub const DETECTOR: &str = "shield.origin";
/// Origin not allowlisted, or `Sec-Fetch-Site: cross-site`.
pub const RULE_CROSS_SITE: &str = "origin.cross_site";
/// `Origin: null` (sandboxed iframe, `file://`, some redirects).
pub const RULE_NULL: &str = "origin.null";
/// Host / `:authority` is a DNS name outside the allowed-hosts rule.
pub const RULE_HOST: &str = "host.rebinding";

const ALLOW_METHODS: &str = "GET, POST, OPTIONS";
const EXPOSE_HEADERS: &str = "x-request-id, retry-after";
const MAX_AGE: &str = "600";
const MAX_EVIDENCE: usize = 120;

/// A parsed Host / authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKind {
    /// Canonical dotted-quad IPv4 or (bracketed) IPv6 literal.
    Ip(IpAddr),
    /// DNS name: ASCII-lowercased, without trailing dot. Includes
    /// non-canonical numeric forms (`2130706433`, `0x7f.1`).
    Name(String),
}

/// Splits `host[:port]` / `[v6][:port]` / bare IPv6. `None` when malformed
/// (bad port, junk characters, non-ASCII). An empty port is allowed.
pub fn split_authority(raw: &str) -> Option<(HostKind, Option<u16>)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        let ip: Ipv6Addr = addr.parse().ok()?;
        let port = match after {
            "" => None,
            p => parse_port(p.strip_prefix(':')?)?,
        };
        return Some((HostKind::Ip(IpAddr::V6(ip)), port));
    }
    let (host, port) = match s.matches(':').count() {
        0 => (s, None),
        1 => {
            let (h, p) = s.split_once(':')?;
            (h, parse_port(p)?)
        }
        // Unbracketed IPv6 (not valid in Host, but be lenient for IPs only).
        _ => {
            return s
                .parse::<Ipv6Addr>()
                .ok()
                .map(|v| (HostKind::Ip(IpAddr::V6(v)), None))
        }
    };
    let lower = host.to_ascii_lowercase();
    let name = lower.strip_suffix('.').unwrap_or(&lower);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    // std's parser accepts only canonical dotted decimal (no octal, hex,
    // short or integer forms): everything else stays a name.
    if let Ok(v4) = name.parse::<Ipv4Addr>() {
        return Some((HostKind::Ip(IpAddr::V4(v4)), port));
    }
    if !name.split('.').all(valid_label) {
        return None;
    }
    Some((HostKind::Name(name.to_string()), port))
}

/// Parses a Host header value. `None` when malformed.
pub fn parse_host(raw: &str) -> Option<HostKind> {
    split_authority(raw).map(|(h, _)| h)
}

/// `Some(None)` for an empty port, `None` for an invalid one.
fn parse_port(p: &str) -> Option<Option<u16>> {
    if p.is_empty() {
        return Some(None);
    }
    if p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p.parse::<u16>().ok().map(Some)
}

fn valid_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && l.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// WHATWG "numeric" label: decimal digits, or `0x` followed by hex digits.
/// Such a dotless name is an alternate IPv4 encoding to browsers and
/// `inet_aton`, never a host name.
pub fn is_numeric_label(l: &str) -> bool {
    if let Some(hex) = l.strip_prefix("0x").or_else(|| l.strip_prefix("0X")) {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit())
}

/// Serializes an origin like browsers do: lowercase scheme and host, no
/// default port, no trailing dot, `[v6]`. `null` stays `null`. `None` when
/// it is not `scheme://host[:port]`.
pub fn normalize_origin(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("null") {
        return Some("null".into());
    }
    let (scheme, rest) = raw.split_once("://")?;
    let mut sc = scheme.chars();
    if !sc.next().is_some_and(|c| c.is_ascii_alphabetic())
        || !sc.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    if rest.contains(['/', '?', '#', '@', '\\']) {
        return None;
    }
    let scheme = scheme.to_ascii_lowercase();
    let (host, port) = split_authority(rest)?;
    let host = match host {
        HostKind::Ip(IpAddr::V6(v6)) => format!("[{v6}]"),
        HostKind::Ip(IpAddr::V4(v4)) => v4.to_string(),
        HostKind::Name(n) => n,
    };
    let default_port = match scheme.as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    };
    Some(match port {
        Some(p) if Some(p) != default_port => format!("{scheme}://{host}:{p}"),
        _ => format!("{scheme}://{host}"),
    })
}

/// Accepted Host names (IP literals are always accepted).
#[derive(Debug, Clone, Default)]
pub struct HostRule {
    exact: HashSet<String>,
    /// `.suffix` of `*.suffix` patterns.
    suffixes: Vec<String>,
    single_label: bool,
}

impl HostRule {
    pub fn new(single_label: bool) -> Self {
        Self {
            single_label,
            ..Self::default()
        }
    }

    /// Adds `name` or `*.suffix` (case, trailing dot ignored). IP and
    /// malformed entries are ignored.
    pub fn add(&mut self, pattern: &str) {
        let p = pattern.trim().to_ascii_lowercase();
        let p = p.strip_suffix('.').unwrap_or(&p);
        if let Some(suffix) = p.strip_prefix("*.") {
            if !suffix.is_empty() && suffix.split('.').all(valid_label) {
                self.suffixes.push(format!(".{suffix}"));
            }
        } else if let Some(HostKind::Name(n)) = parse_host(p) {
            self.exact.insert(n);
        }
    }

    pub fn allows(&self, host: &HostKind) -> bool {
        let n = match host {
            HostKind::Ip(_) => return true,
            HostKind::Name(n) => n.as_str(),
        };
        n == "localhost"
            || n.ends_with(".localhost")
            || self.exact.contains(n)
            || self.suffixes.iter().any(|s| n.ends_with(s.as_str()))
            || (self.single_label && !n.contains('.') && !is_numeric_label(n))
    }
}

/// A rejected request: the rule and a short, printable evidence string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub rule: &'static str,
    pub evidence: String,
}

impl Rejection {
    fn new(rule: &'static str, what: &str, value: &[u8]) -> Self {
        let v: String = String::from_utf8_lossy(value)
            .chars()
            .map(|c| if c.is_ascii_graphic() { c } else { '?' })
            .take(MAX_EVIDENCE)
            .collect();
        Self {
            rule,
            evidence: format!("{what}={v}"),
        }
    }
}

/// Compiled `inbound.http.browser` policy.
#[derive(Debug, Clone)]
pub struct BrowserGuard {
    pub action: InboundAction,
    any_origin: bool,
    allow_null: bool,
    origins: HashSet<String>,
    hosts: HostRule,
    allow_headers: HeaderValue,
}

impl BrowserGuard {
    /// Pure constructor: `extra_hosts` are added to the allowed names
    /// (machine host names, TLS certificate names).
    pub fn new<'a>(
        b: &BrowserConfig,
        extra_hosts: impl IntoIterator<Item = &'a str>,
        signed_user_header: &str,
    ) -> Self {
        let mut hosts = HostRule::new(b.allow_single_label_hosts);
        for h in &b.allowed_hosts {
            hosts.add(h);
        }
        for h in extra_hosts {
            hosts.add(h);
        }
        let mut origins = HashSet::new();
        let mut allow_null = false;
        let mut any_origin = b.allow_any_origin;
        for o in &b.allowed_origins {
            match o.as_str() {
                "*" => any_origin |= b.allow_any_origin,
                _ => match normalize_origin(o) {
                    Some(n) if n == "null" => allow_null = true,
                    Some(n) => {
                        origins.insert(n);
                    }
                    None => tracing::warn!(origin = %o, "ignoring invalid allowed origin"),
                },
            }
        }
        let user = signed_user_header.to_ascii_lowercase();
        let allow_headers = format!("authorization, content-type, {user}, {user}-signature");
        Self {
            action: b.action,
            any_origin,
            allow_null,
            origins,
            hosts,
            allow_headers: HeaderValue::from_str(&allow_headers)
                .unwrap_or(HeaderValue::from_static("authorization, content-type")),
        }
    }

    /// Builds the guard of `cfg`, adding the machine's host names and the
    /// DNS names of the TLS certificate (a browser only talks TLS to those,
    /// so they cannot be rebound).
    pub fn from_config(cfg: &Config) -> Self {
        let b = &cfg.inbound.http.browser;
        let mut extra: Vec<String> = system_hostnames().to_vec();
        if let Some(tls) = cfg.tls.as_ref().filter(|t| t.enabled) {
            extra.extend(tls_cert_names(&tls.cert));
        }
        Self::new(
            b,
            extra.iter().map(String::as_str),
            &cfg.auto_block.signed_user_header,
        )
    }

    pub fn enabled(&self) -> bool {
        self.action != InboundAction::Off
    }

    /// For browser requests ([`is_browser_request`]), the Host header(s)
    /// and the request-target authority (HTTP/2 `:authority`,
    /// absolute-form) must all be acceptable. Non-browser requests and
    /// requests without any authority pass.
    pub fn check_host(&self, uri: &Uri, headers: &HeaderMap) -> Result<(), Rejection> {
        if !is_browser_request(headers) {
            return Ok(());
        }
        if let Some(a) = uri.authority() {
            if !parse_host(a.as_str()).is_some_and(|h| self.hosts.allows(&h)) {
                return Err(Rejection::new(
                    RULE_HOST,
                    "authority",
                    a.as_str().as_bytes(),
                ));
            }
        }
        for v in headers.get_all(header::HOST) {
            let ok = v
                .to_str()
                .ok()
                .and_then(parse_host)
                .is_some_and(|h| self.hosts.allows(&h));
            if !ok {
                return Err(Rejection::new(RULE_HOST, "host", v.as_bytes()));
            }
        }
        Ok(())
    }

    /// Origin / `Sec-Fetch-Site` check. `Ok(Some(origin))`: an allowlisted
    /// origin to echo in CORS headers; `Ok(None)`: no Origin (non-browser
    /// or same-origin GET), allowed.
    pub fn check_origin(&self, headers: &HeaderMap) -> Result<Option<HeaderValue>, Rejection> {
        let mut values = headers.get_all(header::ORIGIN).iter();
        let origin = values.next();
        if let Some(extra) = values.next() {
            return Err(Rejection::new(RULE_CROSS_SITE, "origin", extra.as_bytes()));
        }
        if let Some(v) = origin {
            match v.to_str().ok().and_then(normalize_origin) {
                Some(n) if n == "null" => {
                    if !self.allow_null {
                        return Err(Rejection::new(RULE_NULL, "origin", v.as_bytes()));
                    }
                }
                Some(n) if self.any_origin || self.origins.contains(&n) => {}
                _ => return Err(Rejection::new(RULE_CROSS_SITE, "origin", v.as_bytes())),
            }
            return Ok(Some(v.clone()));
        }
        if let Some(site) = headers.get("sec-fetch-site") {
            if site.as_bytes().eq_ignore_ascii_case(b"cross-site") {
                return Err(Rejection::new(
                    RULE_CROSS_SITE,
                    "sec-fetch-site",
                    site.as_bytes(),
                ));
            }
        }
        Ok(None)
    }

    /// The allowlisted origin to echo on a response, if any.
    pub fn cors_origin(&self, headers: &HeaderMap) -> Option<HeaderValue> {
        if !self.enabled() {
            return None;
        }
        self.check_origin(headers).ok().flatten()
    }

    /// Strict preflight answer. `origin: None` (alert mode, origin not
    /// allowed) answers without CORS headers, so the browser fails it.
    pub fn preflight_response(&self, origin: Option<HeaderValue>) -> Response {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NO_CONTENT;
        if let Some(o) = origin {
            let h = resp.headers_mut();
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
            h.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static(ALLOW_METHODS),
            );
            h.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                self.allow_headers.clone(),
            );
            h.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static(MAX_AGE),
            );
        }
        resp
    }
}

/// True when the request carries a browser signal: an `Origin` header or
/// any `Sec-Fetch-Site` / `Sec-Fetch-Mode` / `Sec-Fetch-Dest` header.
/// Non-browser clients (curl, SDKs, app backends) send none of them.
///
/// Limitation: browsers send neither `Origin` nor `Sec-Fetch-*` on a
/// same-origin GET to a plain-HTTP, non-localhost origin, so a rebound
/// page can still issue such GETs (POSTs always carry `Origin`).
pub fn is_browser_request(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN)
        || ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"]
            .iter()
            .any(|h| headers.contains_key(*h))
}

/// CORS preflight: `OPTIONS` with `Origin` and
/// `Access-Control-Request-Method`.
pub fn is_preflight(method: &Method, headers: &HeaderMap) -> bool {
    method == Method::OPTIONS
        && headers.contains_key(header::ORIGIN)
        && headers.contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
}

/// Adds `Access-Control-Allow-Origin` (+ exposed headers) for an
/// allowlisted origin. `Vary: Origin` is set by the handler on every
/// response.
pub fn apply_cors(headers: &mut HeaderMap, origin: HeaderValue) {
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(EXPOSE_HEADERS),
    );
}

/// The machine's host names (read once): `$HOSTNAME`, the kernel / file
/// host name, else the `hostname` command; plus `<short>.local` (mDNS).
fn system_hostnames() -> &'static [String] {
    static NAMES: OnceLock<Vec<String>> = OnceLock::new();
    NAMES.get_or_init(|| {
        let mut raw = Vec::new();
        if let Ok(h) = std::env::var("HOSTNAME") {
            raw.push(h);
        }
        for p in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            if let Ok(s) = std::fs::read_to_string(p) {
                raw.push(s);
            }
        }
        if raw.is_empty() {
            if let Ok(o) = std::process::Command::new("hostname").output() {
                if o.status.success() {
                    raw.push(String::from_utf8_lossy(&o.stdout).into_owned());
                }
            }
        }
        let mut out = Vec::new();
        for r in raw {
            if let Some(HostKind::Name(n)) = parse_host(r.trim()) {
                if !n.contains('.') {
                    out.push(format!("{n}.local"));
                }
                out.push(n);
            }
        }
        out.sort();
        out.dedup();
        out
    })
}

/// SAN DNS names (and `*.wildcards`) of the first certificate in `path`.
fn tls_cert_names(path: &Path) -> Vec<String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::{FromDer, X509Certificate};

    let Ok(mut it) = CertificateDer::pem_file_iter(path) else {
        return Vec::new();
    };
    let Some(Ok(der)) = it.next() else {
        return Vec::new();
    };
    let Ok((_, cert)) = X509Certificate::from_der(der.as_ref()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(s) = n {
                out.push(s.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(json: &str) -> BrowserConfig {
        serde_json::from_str(json).unwrap()
    }

    fn guard(json: &str) -> BrowserGuard {
        BrowserGuard::new(&cfg(json), ["myhost", "myhost.local"], "X-Shield-User")
    }

    fn hdrs(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    /// Headers of a browser request (`Sec-Fetch-Mode: cors`) plus `pairs`.
    fn bhdrs(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = hdrs(pairs);
        h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        h
    }

    fn host_ok(g: &BrowserGuard, host: &str) -> bool {
        g.check_host(&Uri::from_static("/v1/models"), &bhdrs(&[("host", host)]))
            .is_ok()
    }

    // ------------------------------------------------------------ parsing

    #[test]
    fn parses_ip_literals() {
        for (raw, ip) in [
            ("127.0.0.1", "127.0.0.1"),
            ("127.0.0.1:8443", "127.0.0.1"),
            ("10.0.0.5.", "10.0.0.5"),
            ("[::1]", "::1"),
            ("[::1]:8443", "::1"),
            ("[fe80::1]:", "fe80::1"),
            ("::1", "::1"),
            ("[::ffff:127.0.0.1]:80", "::ffff:127.0.0.1"),
        ] {
            assert_eq!(
                parse_host(raw),
                Some(HostKind::Ip(ip.parse().unwrap())),
                "{raw}"
            );
        }
    }

    #[test]
    fn non_canonical_ipv4_encodings_are_names() {
        for raw in [
            "2130706433",
            "0x7f000001",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "127.1",
            "127.0.0.01",
            "127.000.000.001",
        ] {
            assert!(
                matches!(parse_host(raw), Some(HostKind::Name(_))),
                "{raw} must be a name"
            );
        }
        assert!(is_numeric_label("2130706433"));
        assert!(is_numeric_label("0x7f000001"));
        assert!(is_numeric_label("0X"));
        assert!(!is_numeric_label("shield"));
        assert!(!is_numeric_label("0xzz"));
        assert!(!is_numeric_label(""));
    }

    #[test]
    fn names_are_lowercased_and_stripped() {
        for raw in [
            "Example.COM",
            "example.com.",
            "EXAMPLE.com.:8443",
            "example.com:",
        ] {
            assert_eq!(
                parse_host(raw),
                Some(HostKind::Name("example.com".into())),
                "{raw}"
            );
        }
        assert_eq!(
            parse_host("XN--BCHER-KVA.example"),
            Some(HostKind::Name("xn--bcher-kva.example".into()))
        );
    }

    #[test]
    fn malformed_hosts() {
        for raw in [
            "",
            " ",
            ".",
            "a..b",
            "host:99999",
            "host:12a",
            "host:-1",
            "[::1",
            "[::1]x",
            "[zz]:80",
            "[127.0.0.1]",
            "bücher.example",
            "a b",
            "user@host",
            "host/path",
            "a:b:c",
            "a%2eexample",
        ] {
            assert_eq!(parse_host(raw), None, "{raw:?}");
        }
        let long = format!("{}.example", "a".repeat(64));
        assert_eq!(parse_host(&long), None);
    }

    #[test]
    fn origin_normalization() {
        for (raw, want) in [
            (
                "https://Chat.Example.Internal",
                "https://chat.example.internal",
            ),
            (
                "https://chat.example.internal:443",
                "https://chat.example.internal",
            ),
            ("HTTP://a.example:80", "http://a.example"),
            ("http://a.example:8080", "http://a.example:8080"),
            ("https://a.example.", "https://a.example"),
            ("http://[::1]:3000", "http://[::1]:3000"),
            ("http://[0:0::1]", "http://[::1]"),
            ("http://10.0.0.5:3000", "http://10.0.0.5:3000"),
            ("chrome-extension://abcdef", "chrome-extension://abcdef"),
            ("null", "null"),
            ("NULL", "null"),
        ] {
            assert_eq!(normalize_origin(raw).as_deref(), Some(want), "{raw}");
        }
        for raw in [
            "",
            "a.example",
            "https://",
            "https://a.example/",
            "https://a.example/x",
            "https://a.example?x",
            "https://u@a.example",
            "https://a.example:99999",
            "https://a.example\\x",
            "1x://a.example",
            "https://bücher.example",
        ] {
            assert_eq!(normalize_origin(raw), None, "{raw:?}");
        }
    }

    // ------------------------------------------------------------ host rule

    #[test]
    fn default_host_rule() {
        let g = guard("{}");
        for ok in [
            "127.0.0.1",
            "127.0.0.1:8443",
            "10.0.0.5:8443",
            "192.168.1.20",
            "[::1]:8443",
            "[fe80::1]",
            "localhost",
            "LOCALHOST:8443",
            "localhost.",
            "localhost.:8443",
            "app.localhost",
            "shield",
            "shield:8443",
            "myhost",
            "MyHost.Local.",
        ] {
            assert!(host_ok(&g, ok), "{ok} should be allowed");
        }
        for bad in [
            "evil.example",
            "evil.example:8443",
            "localhost.attacker.com",
            "localhost.attacker.com:8443",
            "127.0.0.1.attacker.com",
            "attacker.com.127.0.0.1",
            "myhost.attacker.com",
            "2130706433",
            "2130706433:8443",
            "0x7f000001",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "127.1",
            "xn--localhost-xxa.example",
            "bad host",
            "",
        ] {
            assert!(!host_ok(&g, bad), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn single_label_can_be_disabled() {
        let g = guard(r#"{"allow_single_label_hosts": false}"#);
        assert!(!host_ok(&g, "shield"));
        assert!(host_ok(&g, "localhost"));
        assert!(host_ok(&g, "myhost"), "machine host name stays allowed");
        assert!(host_ok(&g, "10.1.2.3"));
    }

    #[test]
    fn allowed_hosts_exact_and_suffix() {
        let g = guard(r#"{"allowed_hosts": ["Shield.Corp.Example.", "*.svc.example"]}"#);
        assert!(host_ok(&g, "shield.corp.example"));
        assert!(host_ok(&g, "SHIELD.CORP.EXAMPLE.:8443"));
        assert!(!host_ok(&g, "x.shield.corp.example"));
        assert!(!host_ok(&g, "shield.corp.example.evil.com"));
        assert!(host_ok(&g, "a.svc.example"));
        assert!(host_ok(&g, "a.b.svc.example:1"));
        assert!(
            !host_ok(&g, "svc.example"),
            "*.suffix does not match the apex"
        );
        assert!(!host_ok(&g, "evilsvc.example"));
        assert!(!host_ok(&g, "svc.example.evil.com"));
    }

    #[test]
    fn authority_is_checked_too() {
        let g = guard("{}");
        let uri: Uri = "http://evil.example:8443/v1/models".parse().unwrap();
        let e = g
            .check_host(&uri, &bhdrs(&[("host", "127.0.0.1")]))
            .unwrap_err();
        assert_eq!(e.rule, RULE_HOST);
        let uri: Uri = "http://127.0.0.1:8443/v1/models".parse().unwrap();
        assert!(g.check_host(&uri, &bhdrs(&[])).is_ok());
        // HTTP/2 :authority fine, Host header rebinding -> rejected.
        assert!(g
            .check_host(&uri, &bhdrs(&[("host", "evil.example")]))
            .is_err());
        // Duplicate Host headers: every one must pass.
        assert!(g
            .check_host(
                &Uri::from_static("/"),
                &bhdrs(&[("host", "127.0.0.1"), ("host", "evil.example")])
            )
            .is_err());
        // No authority at all (HTTP/1.0) passes.
        assert!(g.check_host(&Uri::from_static("/"), &bhdrs(&[])).is_ok());
    }

    #[test]
    fn host_check_only_for_browser_requests() {
        let g = guard("{}");
        let root = Uri::from_static("/v1/models");
        let host = ("host", "llm.corp.example:8080");
        // curl / SDK / backend: no browser signal -> Host not checked.
        assert!(g.check_host(&root, &hdrs(&[host])).is_ok());
        let abs: Uri = "http://llm.corp.example:8080/v1/models".parse().unwrap();
        assert!(g.check_host(&abs, &HeaderMap::new()).is_ok());
        assert!(g
            .check_host(&root, &hdrs(&[host, ("user-agent", "Mozilla/5.0")]))
            .is_ok());
        // Any browser signal -> checked.
        for signal in [
            ("origin", "https://chat.example.internal"),
            ("origin", "null"),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
        ] {
            let e = g.check_host(&root, &hdrs(&[host, signal])).unwrap_err();
            assert_eq!(e.rule, RULE_HOST, "{signal:?}");
            assert!(g
                .check_host(&root, &hdrs(&[("host", "10.0.0.5:8080"), signal]))
                .is_ok());
        }
        assert!(!is_browser_request(&hdrs(&[host])));
        assert!(is_browser_request(&hdrs(&[("Sec-Fetch-Dest", "document")])));
    }

    #[test]
    fn host_evidence_is_sanitized_and_short() {
        let g = guard("{}");
        let long = format!("{}.evil.example", "a".repeat(60));
        let e = g
            .check_host(&Uri::from_static("/"), &bhdrs(&[("host", &long)]))
            .unwrap_err();
        assert!(e.evidence.starts_with("host="));
        assert!(e.evidence.len() <= MAX_EVIDENCE + 5);
    }

    // ------------------------------------------------------------ origin

    #[test]
    fn no_origin_passes() {
        let g = guard("{}");
        assert_eq!(g.check_origin(&HeaderMap::new()), Ok(None));
        assert_eq!(
            g.check_origin(&hdrs(&[("sec-fetch-site", "same-origin")])),
            Ok(None)
        );
        assert_eq!(
            g.check_origin(&hdrs(&[("sec-fetch-site", "none")])),
            Ok(None)
        );
    }

    #[test]
    fn unlisted_origin_rejected() {
        let g = guard(r#"{"allowed_origins": ["https://chat.example.internal"]}"#);
        for o in [
            "https://evil.example",
            "http://chat.example.internal",
            "https://chat.example.internal:8443",
            "https://chat.example.internal.evil.example",
            "https://evil.chat.example.internal",
            "garbage",
            "https://chat.example.internal/",
        ] {
            let e = g.check_origin(&hdrs(&[("origin", o)])).unwrap_err();
            assert_eq!(e.rule, RULE_CROSS_SITE, "{o}");
        }
    }

    #[test]
    fn listed_origin_matches_normalized() {
        let g = guard(r#"{"allowed_origins": ["https://chat.example.internal"]}"#);
        for o in [
            "https://chat.example.internal",
            "https://CHAT.example.internal",
            "https://chat.example.internal:443",
        ] {
            let got = g.check_origin(&hdrs(&[("origin", o)])).unwrap();
            assert_eq!(got.unwrap(), o, "echo exactly what was sent");
        }
        // Listed origin may be cross-site per Sec-Fetch-Site.
        assert!(g
            .check_origin(&hdrs(&[
                ("origin", "https://chat.example.internal"),
                ("sec-fetch-site", "cross-site")
            ]))
            .is_ok());
    }

    #[test]
    fn null_origin() {
        let g = guard(r#"{"allowed_origins": ["https://a.example"]}"#);
        let e = g.check_origin(&hdrs(&[("origin", "null")])).unwrap_err();
        assert_eq!(e.rule, RULE_NULL);
        let g = guard(r#"{"allow_any_origin": true, "allowed_origins": ["*"]}"#);
        assert_eq!(
            g.check_origin(&hdrs(&[("origin", "null")]))
                .unwrap_err()
                .rule,
            RULE_NULL,
            "allow_any_origin does not admit null"
        );
        let g = guard(r#"{"allowed_origins": ["null"]}"#);
        assert_eq!(
            g.check_origin(&hdrs(&[("origin", "null")]))
                .unwrap()
                .unwrap(),
            "null"
        );
    }

    #[test]
    fn any_origin() {
        let g = guard(r#"{"allow_any_origin": true}"#);
        assert!(g
            .check_origin(&hdrs(&[("origin", "https://whatever.example")]))
            .unwrap()
            .is_some());
        assert!(g.check_origin(&hdrs(&[("origin", "junk")])).is_err());
    }

    #[test]
    fn sec_fetch_site_cross_site_without_origin() {
        let g = guard("{}");
        for v in ["cross-site", "Cross-Site"] {
            let e = g.check_origin(&hdrs(&[("sec-fetch-site", v)])).unwrap_err();
            assert_eq!(e.rule, RULE_CROSS_SITE);
        }
    }

    #[test]
    fn duplicate_origin_headers_rejected() {
        let g = guard(r#"{"allowed_origins": ["https://a.example"]}"#);
        assert!(g
            .check_origin(&hdrs(&[
                ("origin", "https://a.example"),
                ("origin", "https://evil.example")
            ]))
            .is_err());
    }

    #[test]
    fn rebinding_origin_equal_to_host_is_not_same_origin() {
        // DNS rebinding: the page's origin equals the Host it targets.
        let g = guard("{}");
        let h = hdrs(&[
            ("host", "attacker.example:8443"),
            ("origin", "http://attacker.example:8443"),
        ]);
        assert!(g.check_host(&Uri::from_static("/"), &h).is_err());
        assert!(g.check_origin(&h).is_err());
    }

    // ------------------------------------------------------------ cors

    #[test]
    fn preflight_detection_and_response() {
        let h = hdrs(&[
            ("origin", "https://a.example"),
            ("access-control-request-method", "POST"),
        ]);
        assert!(is_preflight(&Method::OPTIONS, &h));
        assert!(!is_preflight(&Method::POST, &h));
        assert!(!is_preflight(
            &Method::OPTIONS,
            &hdrs(&[("origin", "https://a.example")])
        ));

        let g = guard(r#"{"allowed_origins": ["https://a.example"]}"#);
        let r = g.preflight_response(Some(HeaderValue::from_static("https://a.example")));
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        let rh = r.headers();
        assert_eq!(rh["access-control-allow-origin"], "https://a.example");
        assert_eq!(rh["access-control-allow-methods"], "GET, POST, OPTIONS");
        assert_eq!(
            rh["access-control-allow-headers"],
            "authorization, content-type, x-shield-user, x-shield-user-signature"
        );
        assert_eq!(rh["access-control-max-age"], "600");
        assert!(!rh.contains_key("access-control-allow-credentials"));

        let r = g.preflight_response(None);
        assert!(!r.headers().contains_key("access-control-allow-origin"));
    }

    #[test]
    fn cors_origin_respects_action() {
        let h = hdrs(&[("origin", "https://a.example")]);
        let g = guard(r#"{"allowed_origins": ["https://a.example"]}"#);
        assert!(g.cors_origin(&h).is_some());
        assert!(g
            .cors_origin(&hdrs(&[("origin", "https://b.example")]))
            .is_none());
        let g = guard(r#"{"action": "off", "allowed_origins": ["https://a.example"]}"#);
        assert!(!g.enabled());
        assert!(g.cors_origin(&h).is_none());
    }

    #[test]
    fn tls_names_from_certificate() {
        let ck = rcgen::generate_simple_self_signed(vec![
            "shield.corp.example".into(),
            "*.svc.example".into(),
        ])
        .unwrap();
        let dir = std::env::temp_dir().join(format!("shield-origin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("cert.pem");
        std::fs::write(&p, ck.cert.pem()).unwrap();
        let names = tls_cert_names(&p);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(names.contains(&"shield.corp.example".to_string()));
        let g = BrowserGuard::new(
            &cfg("{}"),
            names.iter().map(String::as_str),
            "X-Shield-User",
        );
        assert!(host_ok(&g, "shield.corp.example:8443"));
        assert!(host_ok(&g, "a.svc.example"));
        assert!(!host_ok(&g, "evil.example"));
        assert!(tls_cert_names(Path::new("/nonexistent/cert.pem")).is_empty());
    }
}
