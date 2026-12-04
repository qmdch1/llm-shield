//! Browser-facing helpers shared by the proxy (D106) and the admin API:
//! Host / authority parsing, the accepted-host rule, the machine's host
//! names and the browser-signal detection.
//!
//! Pure (std only) except [`system_hostnames`], which reads the host name
//! once. Header access is through plain `(name, value)` pairs so this
//! crate needs no HTTP dependency.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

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
    // std's parser accepts only canonical dotted decimal (no octal, hex,
    // short or integer forms): everything else stays a name. Tried before
    // lowercasing so the common IP-literal Host does not allocate.
    if let Ok(v4) = host.strip_suffix('.').unwrap_or(host).parse::<Ipv4Addr>() {
        return Some((HostKind::Ip(IpAddr::V4(v4)), port));
    }
    let lower = host.to_ascii_lowercase();
    let name = lower.strip_suffix('.').unwrap_or(&lower);
    if name.is_empty() || name.len() > 253 {
        return None;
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

    /// [`HostRule::allows`] for a raw `Host` / authority value; malformed
    /// values are not allowed.
    pub fn allows_raw(&self, raw: &str) -> bool {
        parse_host(raw).is_some_and(|h| self.allows(&h))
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

/// The machine's host names (read once): `$HOSTNAME`, the kernel / file
/// host name, else the `hostname` command; plus `<short>.local` (mDNS).
pub fn system_hostnames() -> &'static [String] {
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

/// The browser signal carried by one header, if it is one.
///
/// Signals (headers browsers add and SDKs, curl and server backends do not):
///
/// * `Origin`, `Sec-Fetch-*` (Fetch Metadata; browsers send it only to
///   secure contexts, so a plain-HTTP same-origin GET has neither) except
///   a lone `Sec-Fetch-Mode`: Node's undici `fetch` (the OpenAI Node SDK,
///   LangChain.js, ...) sends `sec-fetch-mode: cors` and nothing else of
///   Fetch Metadata, while browsers always send `Sec-Fetch-Site` and
///   `Sec-Fetch-Dest` with it, so ignoring `Mode` loses no browser;
/// * `User-Agent` starting with `Mozilla/` (Chromium and WebKit do not let
///   scripts change it; Firefox does);
/// * `Referer`, `Cookie`, `Upgrade-Insecure-Requests`, `Sec-CH-UA*`,
///   `Sec-GPC`, `DNT`;
/// * `Accept-Language` with any value other than exactly `*` (Node's
///   undici `fetch` sends `accept-language: *`).
///
/// Known residual: a Firefox page can forge `User-Agent`, suppress
/// `Referer` and send `Accept-Language: *`, leaving no signal on a
/// same-origin GET; `inbound.http.browser.strict_host` closes that.
pub fn header_signal(name: &str, value: &[u8]) -> Option<&'static str> {
    let n = name.as_bytes();
    let is = |s: &str| n.eq_ignore_ascii_case(s.as_bytes());
    let starts = |p: &str| n.len() >= p.len() && n[..p.len()].eq_ignore_ascii_case(p.as_bytes());
    // Dispatch on the first letter so most headers cost one comparison.
    match n.first()?.to_ascii_lowercase() {
        b'o' if is("origin") => Some("origin"),
        b's' if starts("sec-fetch-") => {
            let rest = &n[10..];
            let eq = |s: &str| rest.eq_ignore_ascii_case(s.as_bytes());
            if eq("mode") {
                // undici `fetch` sends this alone; browsers add Site/Dest.
                return None;
            }
            Some(if eq("site") {
                "sec-fetch-site"
            } else if eq("dest") {
                "sec-fetch-dest"
            } else if eq("user") {
                "sec-fetch-user"
            } else {
                "sec-fetch-*"
            })
        }
        b's' if starts("sec-ch-ua") => Some("sec-ch-ua"),
        b's' if is("sec-gpc") => Some("sec-gpc"),
        b'u' if is("user-agent") => value
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"mozilla/"))
            .then_some("user-agent"),
        b'u' if is("upgrade-insecure-requests") => Some("upgrade-insecure-requests"),
        b'r' if is("referer") => Some("referer"),
        b'c' if is("cookie") => Some("cookie"),
        b'd' if is("dnt") => Some("dnt"),
        b'a' if is("accept-language") => (value.trim_ascii() != b"*").then_some("accept-language"),
        _ => None,
    }
}

/// First [`header_signal`] among `headers` (`(name, value)` pairs), or
/// `None` for a request that looks like curl / an SDK / a backend.
/// Allocation-free.
pub fn browser_signal<'a, I>(headers: I) -> Option<&'static str>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    headers.into_iter().find_map(|(n, v)| header_signal(n, v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(pairs: &[(&str, &str)]) -> Option<&'static str> {
        browser_signal(pairs.iter().map(|(n, v)| (*n, v.as_bytes())))
    }

    #[test]
    fn each_signal() {
        for (name, value, want) in [
            ("origin", "http://a.example", "origin"),
            ("Origin", "null", "origin"),
            ("sec-fetch-site", "same-origin", "sec-fetch-site"),
            ("sec-fetch-dest", "empty", "sec-fetch-dest"),
            ("sec-fetch-user", "?1", "sec-fetch-user"),
            ("sec-fetch-storage-access", "none", "sec-fetch-*"),
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64)",
                "user-agent",
            ),
            ("User-Agent", "mozilla/5.0", "user-agent"),
            ("referer", "http://a.example/", "referer"),
            ("cookie", "a=b", "cookie"),
            (
                "upgrade-insecure-requests",
                "1",
                "upgrade-insecure-requests",
            ),
            ("sec-ch-ua", "\"Chromium\";v=\"130\"", "sec-ch-ua"),
            ("sec-ch-ua-mobile", "?0", "sec-ch-ua"),
            ("Sec-CH-UA-Platform", "\"macOS\"", "sec-ch-ua"),
            ("sec-gpc", "1", "sec-gpc"),
            ("dnt", "1", "dnt"),
            ("accept-language", "en-US,en;q=0.9", "accept-language"),
            ("accept-language", "*;q=0.5", "accept-language"),
            ("accept-language", "", "accept-language"),
        ] {
            assert_eq!(sig(&[(name, value)]), Some(want), "{name}: {value}");
        }
    }

    #[test]
    fn non_signals() {
        for (name, value) in [
            // Node's undici fetch: Mode alone, never Site/Dest.
            ("Sec-Fetch-Mode", "cors"),
            ("user-agent", "curl/8.4.0"),
            ("user-agent", "Moz"),
            ("user-agent", "Mozilla"),
            ("user-agent", "NotMozilla/5.0"),
            ("accept-language", "*"),
            ("accept-language", " * "),
            ("accept", "*/*"),
            ("accept-encoding", "gzip, deflate"),
            ("host", "10.0.0.5:8443"),
            ("authorization", "Bearer x"),
            ("content-type", "application/json"),
            ("sec-websocket-key", "x"),
            ("sec", "x"),
            ("secure", "x"),
            ("origins", "x"),
            ("x-origin", "x"),
            ("", "x"),
        ] {
            assert_eq!(sig(&[(name, value)]), None, "{name}: {value}");
        }
        assert_eq!(sig(&[]), None);
    }

    #[test]
    fn sdk_header_sets_are_not_browsers() {
        let curl = [
            ("host", "llm.corp.example:8443"),
            ("user-agent", "curl/8.4.0"),
            ("accept", "*/*"),
        ];
        let httpx = [
            ("host", "llm.corp.example:8443"),
            ("accept", "*/*"),
            ("accept-encoding", "gzip, deflate"),
            ("connection", "keep-alive"),
            ("user-agent", "python-httpx/0.27.0"),
            ("authorization", "Bearer sk-x"),
        ];
        let openai = [
            ("host", "llm.corp.example:8443"),
            ("accept", "application/json"),
            ("accept-encoding", "gzip, deflate"),
            ("connection", "keep-alive"),
            ("content-type", "application/json"),
            ("user-agent", "OpenAI/Python 1.54.0"),
            ("x-stainless-lang", "python"),
            ("x-stainless-os", "Linux"),
            ("x-stainless-runtime", "CPython"),
            ("authorization", "Bearer sk-x"),
        ];
        // Node's undici fetch: `accept-language: *` and a lone
        // `sec-fetch-mode: cors` (no Site / Dest).
        let undici = [
            ("host", "llm.corp.example:8443"),
            ("connection", "keep-alive"),
            ("accept", "*/*"),
            ("accept-language", "*"),
            ("sec-fetch-mode", "cors"),
            ("user-agent", "node"),
            ("accept-encoding", "gzip, deflate"),
            ("authorization", "Bearer sk-x"),
        ];
        for set in [&curl[..], &httpx[..], &openai[..], &undici[..]] {
            assert_eq!(sig(set), None, "{set:?}");
        }
    }

    #[test]
    fn chrome_same_origin_get_over_http_is_a_browser() {
        // What a DNS-rebound page's `fetch('/v1/models')` sends over plain
        // HTTP: no Origin, no Sec-Fetch-*.
        let chrome = [
            ("host", "rebind.attacker.example:8443"),
            ("connection", "keep-alive"),
            ("sec-ch-ua", "\"Chromium\";v=\"130\", \"Not?A_Brand\";v=\"99\""),
            ("sec-ch-ua-mobile", "?0"),
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36",
            ),
            ("accept", "*/*"),
            ("accept-encoding", "gzip, deflate"),
            ("accept-language", "en-US,en;q=0.9"),
        ];
        assert_eq!(sig(&chrome), Some("sec-ch-ua"));
        // Safari / Firefox: user agent and language still give it away.
        assert_eq!(
            sig(&[("user-agent", "Mozilla/5.0 Gecko/20100101 Firefox/130.0")]),
            Some("user-agent")
        );
    }

    #[test]
    fn first_signal_wins_and_all_values_are_seen() {
        assert_eq!(
            sig(&[("accept-language", "*"), ("referer", "x"), ("dnt", "1")]),
            Some("referer")
        );
        // Two Accept-Language headers: the non-`*` one counts.
        assert_eq!(
            sig(&[("accept-language", "*"), ("accept-language", "de")]),
            Some("accept-language")
        );
    }

    #[test]
    fn host_rule_allows_raw() {
        let mut r = HostRule::new(true);
        r.add("shield.corp.example");
        for ok in [
            "127.0.0.1:9000",
            "[::1]:9000",
            "localhost",
            "a.localhost",
            "box",
        ] {
            assert!(r.allows_raw(ok), "{ok}");
        }
        for bad in ["evil.example", "2130706433", "", "a b"] {
            assert!(!r.allows_raw(bad), "{bad:?}");
        }
        assert!(r.allows_raw("SHIELD.corp.example."));
    }
}
