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
//! * `Host` / `:authority` of browser requests (any signal of
//!   [`browser_signal`]: `Origin`, `Sec-Fetch-*`, a `Mozilla/` user agent,
//!   `Referer`, `Cookie`, ...) -> IP literals, `localhost`, `*.localhost`,
//!   dotless names, the machine's host names, the TLS certificate's DNS
//!   names and `allowed_hosts` pass; any other DNS name is a rebinding
//!   attempt. Names are compared ASCII-lowercased without trailing dot and
//!   port; only canonical dotted-quad / bracketed IPv6 count as IPs.
//!   Requests without a browser signal (curl, SDKs, server-to-server)
//!   skip the Host check: rebinding always comes through a browser. With
//!   `strict_host` the check runs for every request.
//! * Preflights from listed origins get a strict CORS answer; actual
//!   responses to listed origins carry `Access-Control-Allow-Origin`.
//! * App origins (`allow_app_origins`, default on): a request whose single
//!   `Origin` is not a web origin ([`is_app_origin`]: `null`, `file://`,
//!   `app://`, `tauri://`, `vscode-webview://`, extensions: anything but
//!   `http(s)`/`ws(s)`) and that presents credentials gets its Origin (and,
//!   unless `strict_host`, Host) verdict deferred until authentication: a
//!   valid API key or JWT passes (and gets CORS headers), anything else is
//!   rejected as before. Desktop chat clients (Electron, Tauri) and IDE
//!   webviews send such origins. A web page cannot attach a bearer token
//!   by itself (browsers only ever add cookies / Basic credentials, which
//!   Shield does not accept), so a CSRF or rebinding page without the key
//!   gains nothing; a page that has the key could call the API directly
//!   anyway. Preflights from app origins (which never carry credentials)
//!   get a CORS answer so such clients can send the real request.
//!
//! Everything here is pure except [`BrowserGuard::from_config`], which
//! reads the host name and the TLS certificate once at startup.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::Response;
use shield_config::{BrowserConfig, Config, InboundAction};
pub use shield_core::browser::{
    is_numeric_label, parse_host, split_authority, system_hostnames, HostKind, HostRule,
};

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
/// Pseudo signal of a Host check that ran because of `strict_host`.
const STRICT: &str = "strict_host";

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

    /// Host rejection: names what made the request a browser request, so
    /// an operator can tell a false positive (add `allowed_hosts`).
    fn host(what: &str, value: &[u8], signal: &str) -> Self {
        let mut r = Self::new(RULE_HOST, what, value);
        if signal == STRICT {
            r.evidence.push_str(" [strict_host]");
        } else {
            r.evidence.push_str(" [browser signal: ");
            r.evidence.push_str(signal);
            r.evidence.push(']');
        }
        r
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
    strict_host: bool,
    allow_app_origins: bool,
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
            strict_host: b.strict_host,
            allow_app_origins: b.allow_app_origins,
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

    /// `strict_host` is set (Host rejections are never deferred).
    pub fn strict_host(&self) -> bool {
        self.strict_host
    }

    /// The request comes from an app origin ([`is_app_origin`]) and
    /// `allow_app_origins` is on: with credentials, its verdict waits for
    /// authentication. Returns the origin to echo in CORS headers.
    pub fn app_origin(&self, headers: &HeaderMap) -> Option<HeaderValue> {
        if !self.allow_app_origins {
            return None;
        }
        let mut values = headers.get_all(header::ORIGIN).iter();
        match (values.next(), values.next()) {
            (Some(v), None) if v.to_str().is_ok_and(is_app_origin) => Some(v.clone()),
            _ => None,
        }
    }

    /// For browser requests ([`browser_signal`]; every request with
    /// `strict_host`), the Host header(s) and the request-target authority
    /// (HTTP/2 `:authority`, absolute-form) must all be acceptable.
    /// Non-browser requests and requests without any authority pass.
    /// The rejection names the signal that made it a browser request.
    pub fn check_host(&self, uri: &Uri, headers: &HeaderMap) -> Result<(), Rejection> {
        let signal = match browser_signal(headers) {
            Some(s) => s,
            None if self.strict_host => STRICT,
            None => return Ok(()),
        };
        if let Some(a) = uri.authority() {
            if !self.hosts.allows_raw(a.as_str()) {
                return Err(Rejection::host("authority", a.as_str().as_bytes(), signal));
            }
        }
        for v in headers.get_all(header::HOST) {
            if !v.to_str().is_ok_and(|h| self.hosts.allows_raw(h)) {
                return Err(Rejection::host("host", v.as_bytes(), signal));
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

/// An `Origin` value that no web page served over `http(s)` can claim for
/// itself: `null` or a scheme other than `http`, `https`, `ws`, `wss`
/// (`file://`, `app://`, `tauri://`, `vscode-webview://`,
/// `chrome-extension://`...). Malformed values are not app origins.
pub fn is_app_origin(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("null") {
        return true;
    }
    let Some((scheme, _)) = raw.split_once("://") else {
        return false;
    };
    let mut sc = scheme.chars();
    let valid = sc.next().is_some_and(|c| c.is_ascii_alphabetic())
        && sc.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    valid
        && !["http", "https", "ws", "wss"]
            .iter()
            .any(|w| scheme.eq_ignore_ascii_case(w))
}

/// The first browser signal of the request, or `None` for curl, SDKs and
/// app backends. Used for the Host check only (not for the Origin check).
///
/// Browsers send neither `Origin` nor `Sec-Fetch-*` on a same-origin GET to
/// a plain-HTTP, non-localhost origin (Fetch Metadata is for secure
/// contexts only), which is exactly what a DNS-rebound page issues, so the
/// signals also include headers browsers add and non-browser clients do
/// not:
///
/// * `Origin`, `Sec-Fetch-*`;
/// * `User-Agent` starting with `Mozilla/` (Chromium and WebKit do not let
///   scripts change it; Firefox does);
/// * `Referer`, `Cookie`, `Upgrade-Insecure-Requests`, `Sec-CH-UA*`,
///   `Sec-GPC`, `DNT`;
/// * `Accept-Language` with any value other than exactly `*` (Node's
///   undici `fetch` sends `accept-language: *`).
///
/// Known residual: a Firefox page can forge `User-Agent`, suppress
/// `Referer` and send `Accept-Language: *`, so its same-origin GET carries
/// no signal; `inbound.http.browser.strict_host: true` closes that.
///
/// Allocation-free (one pass over the header map, first signal wins).
pub fn browser_signal(headers: &HeaderMap) -> Option<&'static str> {
    shield_core::browser::browser_signal(headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())))
}

/// True when the request carries a browser signal ([`browser_signal`]).
pub fn is_browser_request(headers: &HeaderMap) -> bool {
    browser_signal(headers).is_some()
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
mod app_origin_tests {
    use super::*;

    #[test]
    fn app_origins_are_non_web_schemes() {
        for app in [
            "null",
            "NULL",
            "file://",
            "app://.",
            "app://chatbox",
            "tauri://localhost",
            "vscode-webview://1a2b3c",
            "chrome-extension://abcdef",
            "capacitor://localhost",
        ] {
            assert!(is_app_origin(app), "{app}");
        }
        for web in [
            "http://evil.example",
            "https://evil.example",
            "HTTPS://evil.example",
            "ws://x",
            "wss://x",
            "evil.example",
            "",
            "1app://x",
            "ap p://x",
        ] {
            assert!(!is_app_origin(web), "{web}");
        }
    }

    #[test]
    fn guard_defers_only_a_single_app_origin_when_enabled() {
        let on = BrowserGuard::new(&BrowserConfig::default(), [], "X-Shield-User");
        let mut h = HeaderMap::new();
        h.insert(header::ORIGIN, HeaderValue::from_static("app://chatbox"));
        assert_eq!(on.app_origin(&h).unwrap(), "app://chatbox");
        h.append(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(on.app_origin(&h).is_none(), "two Origin headers");
        let mut web = HeaderMap::new();
        web.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(on.app_origin(&web).is_none());
        let off_cfg: BrowserConfig =
            serde_json::from_str(r#"{"allow_app_origins":false}"#).unwrap();
        let off = BrowserGuard::new(&off_cfg, [], "X-Shield-User");
        let mut h = HeaderMap::new();
        h.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(off.app_origin(&h).is_none());
    }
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

    /// Headers of a browser request (`Sec-Fetch-Site/Mode/Dest`) plus `pairs`.
    fn bhdrs(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = hdrs(pairs);
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        h.insert("sec-fetch-dest", HeaderValue::from_static("empty"));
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
        // SDK / curl / undici-without-Fetch-Metadata header sets.
        for sdk in [
            &[("user-agent", "curl/8.4.0"), ("accept", "*/*")][..],
            &[("user-agent", "python-httpx/0.27.0"), ("accept", "*/*")][..],
            &[
                ("user-agent", "OpenAI/Python 1.54.0"),
                ("accept", "application/json"),
                ("x-stainless-lang", "python"),
                ("authorization", "Bearer k"),
            ][..],
            &[
                ("user-agent", "node"),
                ("accept", "*/*"),
                ("accept-language", "*"),
            ][..],
        ] {
            let mut h = hdrs(sdk);
            h.insert("host", HeaderValue::from_static("llm.corp.example:8080"));
            assert!(g.check_host(&root, &h).is_ok(), "{sdk:?}");
            assert!(!is_browser_request(&h), "{sdk:?}");
        }
        // Any browser signal -> checked, and named in the evidence.
        for (name, value, label) in [
            ("origin", "https://chat.example.internal", "origin"),
            ("origin", "null", "origin"),
            ("sec-fetch-site", "same-origin", "sec-fetch-site"),
            ("sec-fetch-dest", "empty", "sec-fetch-dest"),
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101",
                "user-agent",
            ),
            ("referer", "http://llm.corp.example:8080/", "referer"),
            ("cookie", "a=b", "cookie"),
            (
                "upgrade-insecure-requests",
                "1",
                "upgrade-insecure-requests",
            ),
            ("sec-ch-ua", "\"Chromium\";v=\"130\"", "sec-ch-ua"),
            ("sec-ch-ua-platform", "\"macOS\"", "sec-ch-ua"),
            ("sec-gpc", "1", "sec-gpc"),
            ("dnt", "1", "dnt"),
            ("accept-language", "en-US,en;q=0.9", "accept-language"),
        ] {
            let signal = (name, value);
            let e = g.check_host(&root, &hdrs(&[host, signal])).unwrap_err();
            assert_eq!(e.rule, RULE_HOST, "{signal:?}");
            let want = format!("[browser signal: {label}]");
            assert!(e.evidence.ends_with(&want), "{}: {}", name, e.evidence);
            assert!(g
                .check_host(&root, &hdrs(&[("host", "10.0.0.5:8080"), signal]))
                .is_ok());
        }
        assert!(!is_browser_request(&hdrs(&[host])));
        assert!(is_browser_request(&hdrs(&[("Sec-Fetch-Dest", "document")])));
        assert_eq!(
            browser_signal(&hdrs(&[("Sec-Fetch-Dest", "document")])),
            Some("sec-fetch-dest")
        );
    }

    #[test]
    fn rebound_same_origin_get_is_caught() {
        // Chrome, plain HTTP, DNS-rebound name: no Origin, no Sec-Fetch-*.
        let g = guard("{}");
        let chrome = hdrs(&[
            ("host", "rebind.attacker.example:8443"),
            ("sec-ch-ua", "\"Chromium\";v=\"130\""),
            ("user-agent", "Mozilla/5.0 (Macintosh) Chrome/130.0.0.0"),
            ("accept", "*/*"),
            ("accept-language", "en-US,en;q=0.9"),
        ]);
        let e = g
            .check_host(&Uri::from_static("/v1/models"), &chrome)
            .unwrap_err();
        assert_eq!(e.rule, RULE_HOST);
        assert_eq!(
            e.evidence,
            "host=rebind.attacker.example:8443 [browser signal: sec-ch-ua]"
        );
        // The same page after the rebind to an IP-literal Host is fine.
        let mut ok = chrome.clone();
        ok.insert("host", HeaderValue::from_static("10.0.0.5:8443"));
        assert!(g.check_host(&Uri::from_static("/v1/models"), &ok).is_ok());
    }

    #[test]
    fn strict_host_checks_every_request() {
        let g = guard(r#"{"strict_host": true}"#);
        let root = Uri::from_static("/v1/models");
        let sdk = [("host", "llm.corp.example:8080"), ("user-agent", "curl/8")];
        let e = g.check_host(&root, &hdrs(&sdk)).unwrap_err();
        assert_eq!(e.rule, RULE_HOST);
        assert_eq!(e.evidence, "host=llm.corp.example:8080 [strict_host]");
        // A browser signal is still named when there is one.
        let e = g
            .check_host(&root, &hdrs(&[sdk[0], ("referer", "http://x/")]))
            .unwrap_err();
        assert!(e.evidence.ends_with("[browser signal: referer]"));
        let abs: Uri = "http://llm.corp.example:8080/v1/models".parse().unwrap();
        assert!(g.check_host(&abs, &HeaderMap::new()).is_err());
        // Accepted hosts and requests without authority still pass.
        for ok in ["10.0.0.5:8080", "localhost", "shield", "myhost"] {
            assert!(g.check_host(&root, &hdrs(&[("host", ok)])).is_ok(), "{ok}");
        }
        assert!(g.check_host(&root, &HeaderMap::new()).is_ok());
        // allowed_hosts opens a name for everyone.
        let g = guard(r#"{"strict_host": true, "allowed_hosts": ["llm.corp.example"]}"#);
        assert!(g.check_host(&root, &hdrs(&sdk)).is_ok());
        // Default: off.
        assert!(guard("{}").check_host(&root, &hdrs(&sdk)).is_ok());
    }

    #[test]
    fn host_evidence_is_sanitized_and_short() {
        let g = guard("{}");
        let long = format!("{}.evil.example", "a".repeat(60));
        let e = g
            .check_host(&Uri::from_static("/"), &bhdrs(&[("host", &long)]))
            .unwrap_err();
        assert!(e.evidence.starts_with("host="));
        assert!(e.evidence.ends_with("[browser signal: sec-fetch-site]"));
        assert!(e.evidence.len() <= MAX_EVIDENCE + 5 + " [browser signal: sec-fetch-site]".len());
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
