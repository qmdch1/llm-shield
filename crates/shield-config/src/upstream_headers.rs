//! `upstream.headers`: extra request headers Shield sends to the model
//! server (or a gateway in front of it, e.g. Cloudflare AI Gateway's
//! `cf-aig-authorization`).
//!
//! ```yaml
//! upstream:
//!   headers:
//!     cf-aig-authorization: { secret: "Bearer ${CF_AIG_TOKEN}" }
//!     x-team: { value: llm-platform }
//! ```
//!
//! Each entry has exactly one of `value` (shown like any other setting)
//! or `secret` (written like `upstream.api_key`: usually `${VAR}`, never
//! repeated in an error, never serialised, `<redacted>` in `Debug` and in
//! the admin API's change previews, which redact every `secret` key).
//! Header names are checked at load: hop-by-hop headers, `Host`,
//! `Content-Length`, `Transfer-Encoding` and the headers Shield sets on
//! upstream requests itself ([`RESERVED`], `x-shield-*`) are refused.
//! Client headers are never forwarded upstream, so a client cannot send
//! one of these names in place of the configured value.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// One `upstream.headers` entry.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamHeader {
    /// A value that is not a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// A secret value (e.g. `"Bearer ${CF_AIG_TOKEN}"`): never logged,
    /// never serialised.
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "crate::secret::upstream_header_secret"
    )]
    pub secret: Option<String>,
}

impl UpstreamHeader {
    /// The value sent (`value` or `secret`).
    pub fn sent_value(&self) -> Option<&str> {
        self.value.as_deref().or(self.secret.as_deref())
    }

    /// Whether the value is a secret.
    pub fn is_secret(&self) -> bool {
        self.secret.is_some()
    }
}

impl fmt::Debug for UpstreamHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("UpstreamHeader");
        if let Some(v) = &self.value {
            d.field("value", v);
        }
        if self.secret.is_some() {
            d.field("secret", &"<redacted>");
        }
        d.finish()
    }
}

/// Header names Shield refuses in `upstream.headers` (lower case):
/// hop-by-hop and framing headers, and the headers Shield sets on its
/// upstream requests (`Authorization` comes from `upstream.api_key`).
pub const RESERVED: &[&str] = &[
    // Hop-by-hop (RFC 9110 7.6.1) and HTTP/2 connection headers.
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "http2-settings",
    // Message framing and routing.
    "host",
    "content-length",
    "expect",
    // Set by Shield on every upstream request.
    "authorization",
    "x-request-id",
    "accept",
    "accept-encoding",
    "content-type",
    "content-encoding",
];

/// Most entries in `upstream.headers`.
pub const MAX_HEADERS: usize = 32;
/// Longest value, in bytes.
pub const MAX_VALUE_BYTES: usize = 8 * 1024;

/// RFC 9110 `token` characters (a header field name).
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// A field value Shield can send: visible ASCII, space and tab, no
/// leading or trailing whitespace (no CR, LF or NUL: no header injection).
fn is_field_value(v: &str) -> bool {
    !v.is_empty()
        && v.trim_matches([' ', '\t']) == v
        && v.bytes().all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
}

/// Whether `url` (`http://host...`) names a loopback or private-network
/// host (the secret-over-plain-http warning).
pub(crate) fn local_url(url: &str) -> bool {
    let Some(rest) = url.split_once("://").map(|(_, r)| r) else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private(),
        Ok(std::net::IpAddr::V6(ip)) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    }
}

/// Load-time checks of `upstream.headers`. Messages name the header,
/// never the value.
pub(crate) fn validate(headers: &BTreeMap<String, UpstreamHeader>, e: &mut Vec<String>) {
    if headers.len() > MAX_HEADERS {
        e.push(format!("upstream.headers: at most {MAX_HEADERS} entries"));
    }
    let mut seen = std::collections::HashSet::new();
    for (name, h) in headers {
        let lower = name.to_ascii_lowercase();
        if !is_token(name) {
            e.push(format!(
                "upstream.headers: {name:?} is not a valid header name"
            ));
            continue;
        }
        if !seen.insert(lower.clone()) {
            e.push(format!(
                "upstream.headers: {name:?} is listed more than once (header names ignore case)"
            ));
        }
        if RESERVED.contains(&lower.as_str()) || lower.starts_with("x-shield-") {
            let why = match lower.as_str() {
                "authorization" => "Shield sends upstream.api_key as Authorization",
                "host" | "content-length" | "transfer-encoding" | "expect" => {
                    "Shield sets the message framing itself"
                }
                "x-request-id" | "accept" | "accept-encoding" | "content-type"
                | "content-encoding" => "Shield sets it on every upstream request",
                _ if lower.starts_with("x-shield-") => "x-shield-* headers belong to Shield",
                _ => "hop-by-hop headers are not forwarded",
            };
            e.push(format!("upstream.headers: {name:?} cannot be set ({why})"));
        }
        match (&h.value, &h.secret) {
            (Some(_), Some(_)) | (None, None) => e.push(format!(
                "upstream.headers.{name}: set exactly one of value or secret"
            )),
            (Some(v), None) | (None, Some(v)) => {
                if v.len() > MAX_VALUE_BYTES {
                    e.push(format!(
                        "upstream.headers.{name}: the value is longer than {MAX_VALUE_BYTES} bytes"
                    ));
                } else if !is_field_value(v) {
                    e.push(format!(
                        "upstream.headers.{name}: the value must be non-empty printable ASCII \
                         without leading or trailing spaces (the value is not repeated here)"
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::Config;

    fn load(headers: &str) -> Result<Config, String> {
        Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1', headers: {{ {headers} }} }}\n\
                 auth: {{ keys: [ {{ id: a, key: secret }} ] }}\n"
            ),
            |v| (v == "CF_AIG_TOKEN").then(|| "tok-SECRET-1".to_string()),
        )
        .map_err(|e| e.to_string())
    }

    #[test]
    fn accepted_entries() {
        let c = load(
            "cf-aig-authorization: { secret: 'Bearer ${CF_AIG_TOKEN}' }, X-Team: { value: llm }",
        )
        .unwrap();
        let h = &c.upstream.headers;
        assert_eq!(
            h["cf-aig-authorization"].sent_value(),
            Some("Bearer tok-SECRET-1")
        );
        assert!(h["cf-aig-authorization"].is_secret());
        assert_eq!(h["X-Team"].sent_value(), Some("llm"));
        assert!(!h["X-Team"].is_secret());
    }

    #[test]
    fn refused_names_and_values() {
        for (entry, want) in [
            ("Host: { value: x }", "Host"),
            ("content-length: { value: '1' }", "content-length"),
            ("Transfer-Encoding: { value: chunked }", "Transfer-Encoding"),
            ("connection: { value: close }", "connection"),
            ("keep-alive: { value: x }", "keep-alive"),
            ("te: { value: trailers }", "te"),
            ("upgrade: { value: h2c }", "upgrade"),
            ("proxy-authorization: { secret: x }", "proxy-authorization"),
            ("Authorization: { secret: x }", "upstream.api_key"),
            ("x-request-id: { value: x }", "x-request-id"),
            ("accept-encoding: { value: gzip }", "accept-encoding"),
            ("content-type: { value: text/plain }", "content-type"),
            ("X-Shield-User: { value: x }", "x-shield-*"),
            ("'bad name': { value: x }", "not a valid header name"),
            ("x-a: { value: x }, X-A: { value: y }", "more than once"),
            ("x-a: {}", "exactly one of value or secret"),
            (
                "x-a: { value: x, secret: y }",
                "exactly one of value or secret",
            ),
            ("x-a: { value: '' }", "printable ASCII"),
            ("x-a: { secret: \"a\\r\\nx-b: c\" }", "printable ASCII"),
            ("x-a: { other: x }", "unknown field"),
        ] {
            let err = load(entry).unwrap_err();
            assert!(err.contains(want), "{entry}: {err}");
        }
    }

    #[test]
    fn secret_over_plain_http_warns() {
        let load = |url: &str| {
            Config::from_yaml_str_with(
                &format!(
                    "upstream: {{ url: '{url}', headers: {{ x-a: {{ secret: s }} }} }}\n\
                     auth: {{ keys: [ {{ id: a, key: secret }} ] }}\n"
                ),
                |_| None,
            )
            .unwrap()
        };
        let warns = |url: &str| {
            load(url)
                .warnings()
                .iter()
                .any(|w| w.contains("upstream.headers has secret values"))
        };
        assert!(warns("http://llm.example.com:8000"));
        assert!(warns("http://203.0.113.5:8000"));
        assert!(!warns("https://llm.example.com"));
        assert!(!warns("http://127.0.0.1:8000"));
        assert!(!warns("http://10.0.0.5:8000"));
        assert!(!warns("http://[::1]:8000"));
    }

    /// A secret is never repeated: not in errors, not in `Debug`, not when
    /// the configuration is serialised.
    #[test]
    fn secrets_never_repeated() {
        let err = load("x-a: { secret: \"SECRET-2\\nx\" }").unwrap_err();
        assert!(!err.contains("SECRET-2"), "{err}");
        let err = load("x-a: { secret: 12345678987 }").unwrap_err();
        assert!(!err.contains("12345678987"), "{err}");
        let c = load("cf-aig-authorization: { secret: 'Bearer ${CF_AIG_TOKEN}' }").unwrap();
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("SECRET-1"), "Debug shows the secret");
        assert!(dbg.contains("<redacted>"));
        let yaml = serde_yaml::to_string(&c).unwrap();
        assert!(!yaml.contains("SECRET-1"), "serialised secret");
    }
}
