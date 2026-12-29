//! `auth.cloudflare_access`: Cloudflare Access application tokens
//! (`Cf-Access-Jwt-Assertion`) on every request.
//!
//! ```yaml
//! auth:
//!   cloudflare_access:
//!     team_domain: example.cloudflareaccess.com
//!     audience: ["<application AUD tag>"]
//!     key: sso-users        # optional, see below
//! ```
//!
//! When set, **every** request (any path but `/healthz`, checked before
//! the route is looked up) must carry a valid
//! assertion: RS256 (the only algorithm Cloudflare Access signs with),
//! signed by a key from `https://<team_domain>/cdn-cgi/access/certs`,
//! `iss` = `https://<team_domain>`, `aud` containing one of `audience`,
//! `exp` / `nbf` within `leeway_s`. A missing or invalid assertion is
//! refused like a wrong API key (401), whatever else the request carries:
//! requests that did not come through Cloudflare (someone who reaches the
//! origin directly) are refused even with a valid API key.
//!
//! The assertion adds to `auth`, it does not replace it:
//! * without `key`, the request must also pass the usual authentication
//!   (an API key or `auth.jwt` token when `auth.required`); the
//!   assertion's identity (`email`, or `common_name` for a service token)
//!   becomes the end user, like a JWT user claim;
//! * with `key`, a request that presents no `Authorization` header is
//!   served under that API key's policy (models, tools, limits, quota,
//!   networks) as the assertion's identity, each identity with its own
//!   rate-limit bucket at the key's rate (like `auth.jwt.key`). A request
//!   that does present `Authorization` is authenticated as usual.

use serde::{Deserialize, Serialize};

/// `auth.cloudflare_access`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareAccessConfig {
    /// The Zero Trust team domain, e.g. `example.cloudflareaccess.com`
    /// (a host name: no scheme, port or path).
    pub team_domain: String,
    /// Accepted application AUD tags (the token must contain one).
    pub audience: Vec<String>,
    /// `auth.keys[].id` whose policy serves requests that carry a valid
    /// assertion and no `Authorization` header. Unset: those requests need
    /// a key or JWT as usual.
    #[serde(default)]
    pub key: Option<String>,
    /// Clock skew allowed for `exp` / `nbf`, in seconds.
    #[serde(default = "d_leeway")]
    pub leeway_s: u64,
    /// Where the signing keys are fetched. Default
    /// `https://<team_domain>/cdn-cgi/access/certs`; only an https URL on
    /// the team domain itself or a loopback address (a local mirror) is
    /// accepted. A host that reaches the internet only through an HTTP
    /// proxy fetches them through `auth.key_fetch_proxy`.
    #[serde(default)]
    pub certs_url: Option<String>,
}

fn d_leeway() -> u64 {
    30
}

/// The header Cloudflare Access adds to every request it lets through.
pub const CF_ACCESS_ASSERTION_HEADER: &str = "cf-access-jwt-assertion";

/// How often the signing keys are fetched again. Cloudflare rotates them
/// every six weeks and keeps the previous key valid for seven days; an
/// unknown `kid` triggers an earlier fetch (at most every 30 s).
const KEYS_REFRESH_S: u64 = 3600;
/// Keys older than this are not used while fetching fails (fail closed).
const KEYS_MAX_AGE_S: u64 = 24 * 3600;

impl CloudflareAccessConfig {
    /// The required `iss`: `https://<team_domain>`.
    pub fn issuer(&self) -> String {
        format!("https://{}", self.team_domain)
    }

    /// The signing keys' URL (`certs_url` or the team domain's).
    pub fn keys_url(&self) -> String {
        self.certs_url
            .clone()
            .unwrap_or_else(|| format!("https://{}/cdn-cgi/access/certs", self.team_domain))
    }

    /// The JWT verifier settings: RS256 only, keys from [`Self::keys_url`].
    /// `user_claim` is `email`; the proxy also accepts `common_name`
    /// (service tokens, whose `sub` is empty).
    pub fn verifier_config(&self) -> crate::JwtConfig {
        crate::JwtConfig {
            issuer: self.issuer(),
            audience: self.audience.clone(),
            jwks_url: Some(self.keys_url()),
            public_keys: Vec::new(),
            algorithms: vec![crate::JwtAlgorithm::RS256],
            user_claim: "email".into(),
            key: self.key.clone().unwrap_or_default(),
            leeway_s: self.leeway_s,
            jwks_refresh_s: KEYS_REFRESH_S,
            jwks_max_age_s: KEYS_MAX_AGE_S,
        }
    }
}

/// A DNS host name: dot-separated labels of letters, digits and `-`, at
/// least two labels.
fn is_host_name(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').count() >= 2
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Host of an `http(s)://host[:port]/...` URL (lower case).
fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn is_loopback(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub(crate) fn validate(cf: Option<&CloudflareAccessConfig>, key_ids: &[&str], e: &mut Vec<String>) {
    let Some(cf) = cf else { return };
    let p = "auth.cloudflare_access";
    if !is_host_name(&cf.team_domain) || cf.team_domain != cf.team_domain.to_ascii_lowercase() {
        e.push(format!(
            "{p}.team_domain must be a lower-case host name such as \
             example.cloudflareaccess.com (no https://, port or path)"
        ));
    }
    if cf.audience.is_empty() || cf.audience.iter().any(|a| a.trim().is_empty()) {
        e.push(format!(
            "{p}.audience must list at least one application AUD tag"
        ));
    }
    if let Some(k) = &cf.key {
        if !key_ids.contains(&k.as_str()) {
            e.push(format!("{p}.key {k:?} must name an entry of auth.keys"));
        }
    }
    if cf.leeway_s > 300 {
        e.push(format!("{p}.leeway_s must be <= 300"));
    }
    if let Some(u) = &cf.certs_url {
        let host = url_host(u);
        let ok = match host.as_deref() {
            Some(h) if is_loopback(h) => u.starts_with("http://") || u.starts_with("https://"),
            Some(h) => u.starts_with("https://") && h == cf.team_domain,
            None => false,
        };
        if !ok {
            e.push(format!(
                "{p}.certs_url must be an https:// URL on the team domain, or a loopback \
                 address (leave it unset to use https://<team_domain>/cdn-cgi/access/certs)"
            ));
        }
    }
}

pub(crate) fn warnings(cf: Option<&CloudflareAccessConfig>, w: &mut Vec<String>) {
    let Some(cf) = cf else { return };
    if !cf.team_domain.ends_with(".cloudflareaccess.com") {
        w.push(format!(
            "auth.cloudflare_access.team_domain {:?} is not a *.cloudflareaccess.com name: \
             the token issuer is checked against https://{}",
            cf.team_domain, cf.team_domain
        ));
    }
}

#[cfg(test)]
mod tests {
    use crate::Config;

    fn load(cf: &str) -> Result<Config, String> {
        Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\n\
                 auth: {{ keys: [ {{ id: a, key: secret }} ], cloudflare_access: {{ {cf} }} }}\n"
            ),
            |_| None,
        )
        .map_err(|e| e.to_string())
    }

    #[test]
    fn defaults_and_derived_urls() {
        let c = load("team_domain: example.cloudflareaccess.com, audience: [aud1]").unwrap();
        let cf = c.auth.cloudflare_access.as_ref().unwrap();
        assert_eq!(cf.leeway_s, 30);
        assert_eq!(cf.issuer(), "https://example.cloudflareaccess.com");
        assert_eq!(
            cf.keys_url(),
            "https://example.cloudflareaccess.com/cdn-cgi/access/certs"
        );
        let v = cf.verifier_config();
        assert_eq!(v.algorithms, vec![crate::JwtAlgorithm::RS256]);
        assert_eq!(v.audience, vec!["aud1".to_string()]);
        assert!(c.warnings().iter().all(|w| !w.contains("cloudflare")));
        let c = load(
            "team_domain: example.com, audience: [a], key: a, \
             certs_url: 'http://127.0.0.1:9/certs'",
        )
        .unwrap();
        assert!(c
            .warnings()
            .iter()
            .any(|w| w.contains("cloudflareaccess.com")));
        load(
            "team_domain: example.cloudflareaccess.com, audience: [a], \
             certs_url: 'https://example.cloudflareaccess.com/cdn-cgi/access/certs'",
        )
        .unwrap();
    }

    #[test]
    fn refused_settings() {
        for (cf, want) in [
            (
                "team_domain: 'https://example.cloudflareaccess.com', audience: [a]",
                "team_domain",
            ),
            (
                "team_domain: 'example.cloudflareaccess.com/x', audience: [a]",
                "team_domain",
            ),
            (
                "team_domain: 'Example.cloudflareaccess.com', audience: [a]",
                "team_domain",
            ),
            ("team_domain: example, audience: [a]", "team_domain"),
            (
                "team_domain: example.cloudflareaccess.com, audience: []",
                "audience",
            ),
            (
                "team_domain: example.cloudflareaccess.com, audience: ['']",
                "audience",
            ),
            (
                "team_domain: example.cloudflareaccess.com, audience: [a], key: nope",
                "auth.keys",
            ),
            (
                "team_domain: example.cloudflareaccess.com, audience: [a], leeway_s: 301",
                "leeway_s",
            ),
            (
                "team_domain: example.cloudflareaccess.com, audience: [a], \
                 certs_url: 'https://example.net/cdn-cgi/access/certs'",
                "certs_url",
            ),
            (
                "team_domain: example.cloudflareaccess.com, audience: [a], \
                 certs_url: 'http://example.cloudflareaccess.com/cdn-cgi/access/certs'",
                "certs_url",
            ),
            (
                "team_domain: example.cloudflareaccess.com, audience: [a], \
                 certs_url: 'https://u@127.0.0.1/certs'",
                "certs_url",
            ),
            (
                "team_domain: example.cloudflareaccess.com, audience: [a], other: 1",
                "unknown field",
            ),
        ] {
            let err = load(cf).unwrap_err();
            assert!(err.contains(want), "{cf}: {err}");
        }
    }
}
