//! Second factor, single sign-on and the web console of the admin API
//! (`admin.mfa`, `admin.tokens[].totp_secret_file`, `admin.jwt`,
//! `admin.console`).
//!
//! Field names below are a contract: add fields freely, do not rename or
//! remove them.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::messages::MessageLanguage;
use crate::schema::JwtAlgorithm;

/// Second factor of the admin API (`admin.mfa`). A token with a
/// `totp_secret_file` needs a time-based one-time code (RFC 6238: SHA-1,
/// 6 digits, 30 s) besides the token itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminMfaConfig {
    /// Minutes a verified code stays good for the same token from the same
    /// client address: within them the token works without a new code.
    /// 1..=1440.
    #[serde(default = "d_session_minutes")]
    pub session_minutes: u32,
    /// One second-factor session per token: a code accepted from another
    /// client address ends the token's sessions from every other address
    /// (no two places work with one administrator's token at once).
    /// Default false.
    #[serde(default)]
    pub single_session: bool,
}

impl Default for AdminMfaConfig {
    fn default() -> Self {
        Self {
            session_minutes: d_session_minutes(),
            single_session: false,
        }
    }
}

fn d_session_minutes() -> u32 {
    15
}

/// Single sign-on (`admin.jwt`): the admin API also accepts bearer tokens
/// issued by the organisation's identity provider (OIDC access or ID
/// tokens, as JWTs). The administrator signs in at the identity provider
/// (which enforces its own second factor) and uses the token it issued;
/// Shield verifies signature, issuer, audience and expiry and takes the
/// administrator's id and role from claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminJwtConfig {
    /// Required `iss` value.
    pub issuer: String,
    /// Accepted `aud` values (the token must contain at least one).
    pub audience: Vec<String>,
    /// JWKS endpoint (https, or http on loopback). Exactly one of
    /// `jwks_url` / `public_keys` must be set.
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// PEM files with SPKI public keys (`-----BEGIN PUBLIC KEY-----`), for
    /// hosts that cannot reach the identity provider.
    #[serde(default)]
    pub public_keys: Vec<PathBuf>,
    /// Accepted signature algorithms (asymmetric only).
    #[serde(default = "d_algorithms")]
    pub algorithms: Vec<JwtAlgorithm>,
    /// Claim that names the administrator (a string); written to the audit
    /// trail as `sso:<value>`.
    #[serde(default = "d_id_claim")]
    pub id_claim: String,
    /// Claim that carries the administrator's groups or roles: a string or
    /// an array of strings. A dotted path reaches into objects
    /// (`realm_access.roles`).
    #[serde(default = "d_role_claim")]
    pub role_claim: String,
    /// Which claim values give which role. A token whose claim matches no
    /// list is refused. The highest matching role wins.
    #[serde(default)]
    pub roles: AdminJwtRoles,
    /// Authentication methods the identity provider must report in the
    /// `amr` claim, e.g. `["mfa", "otp"]`: the token is refused unless
    /// `amr` contains at least one of them. Empty (default) = not checked.
    #[serde(default)]
    pub require_amr: Vec<String>,
    /// Clock skew allowed for `exp` / `nbf`, in seconds.
    #[serde(default = "d_leeway")]
    pub leeway_s: u64,
    /// JWKS cache lifetime in seconds.
    #[serde(default = "d_jwks_refresh")]
    pub jwks_refresh_s: u64,
    /// Hard age limit of JWKS keys in seconds: while refreshes fail the
    /// last keys keep being used, but only until they are this old.
    #[serde(default = "d_jwks_max_age")]
    pub jwks_max_age_s: u64,
    /// Longest accepted age of a token, in seconds since its `iat`: a
    /// token without `iat`, or issued longer ago (plus `leeway_s`), is
    /// refused whatever its `exp` says. Caps the lifetime of an
    /// administrator's token when the identity provider issues long-lived
    /// ones. `None` (default) = only `exp` limits it. 60..=86400.
    #[serde(default)]
    pub max_age_s: Option<u64>,
    /// Administrators and tokens that are refused although the identity
    /// provider's token is valid: the way to shut out a token before it
    /// expires (a leaver, a lost laptop). An entry is the value of
    /// `id_claim` (the name after `sso:` in the audit trail), or
    /// `jti:<value>` for one token by its `jti` claim. Exact match.
    /// Applied by `shield reload`. At most 10000 entries.
    #[serde(default)]
    pub revoked: Vec<String>,
}

impl AdminJwtConfig {
    /// The settings of the JWT verifier (signature, `iss`, `aud`, `exp`,
    /// `nbf`; the same verifier as `auth.jwt`) for these tokens: its user
    /// claim is `id_claim` (a top-level string claim, at most 256 bytes).
    /// `key` (an `auth.keys` id) means nothing here and is empty.
    pub fn verifier_config(&self) -> crate::JwtConfig {
        crate::JwtConfig {
            issuer: self.issuer.clone(),
            audience: self.audience.clone(),
            jwks_url: self.jwks_url.clone(),
            public_keys: self.public_keys.clone(),
            algorithms: self.algorithms.clone(),
            user_claim: self.id_claim.clone(),
            key: String::new(),
            leeway_s: self.leeway_s,
            jwks_refresh_s: self.jwks_refresh_s,
            jwks_max_age_s: self.jwks_max_age_s,
        }
    }
}

/// Claim values per admin role (`admin.jwt.roles`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminJwtRoles {
    #[serde(default)]
    pub admin: Vec<String>,
    #[serde(default)]
    pub operator: Vec<String>,
    #[serde(default)]
    pub auditor: Vec<String>,
}

fn d_algorithms() -> Vec<JwtAlgorithm> {
    vec![
        JwtAlgorithm::RS256,
        JwtAlgorithm::ES256,
        JwtAlgorithm::EdDSA,
    ]
}
fn d_id_claim() -> String {
    "sub".into()
}
fn d_role_claim() -> String {
    "roles".into()
}
fn d_leeway() -> u64 {
    60
}
fn d_jwks_refresh() -> u64 {
    300
}
fn d_jwks_max_age() -> u64 {
    24 * 3600
}

/// Web console of the admin API (`admin.console`): a browser page, served
/// by the admin listener itself, for the day-to-day work the `shield`
/// commands do (status, events, access records, blocks, the audit trail).
/// Off by default: with it off the admin API refuses every request that
/// comes from a browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConsoleConfig {
    /// Serve the console under `/console/` on the admin listener.
    #[serde(default)]
    pub enabled: bool,
    /// Language of the console. Default: `messages.language`.
    #[serde(default)]
    pub language: Option<MessageLanguage>,
    /// Minutes without keyboard, pointer or touch input after which the
    /// console signs out by itself: it forgets the token and ends the
    /// token's second-factor session on the server. 1..=720; 0 turns the
    /// idle sign-out off. Default 10.
    #[serde(default = "d_idle_minutes")]
    pub idle_minutes: u32,
    /// Text shown on the console's sign-in page before anyone signs in
    /// (an access warning, a legal notice). Shown as plain text with its
    /// line breaks; no markup. At most 2000 characters. `None` (default)
    /// = no notice.
    #[serde(default)]
    pub notice: Option<String>,
}

impl Default for AdminConsoleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            language: None,
            idle_minutes: d_idle_minutes(),
            notice: None,
        }
    }
}

fn d_idle_minutes() -> u32 {
    10
}

/// Token management and configuration editing through the admin API and
/// the console (`admin.manage`). Off by default: the lists and settings
/// can be read, every change is refused with 403 `management_disabled`.
/// On, each change still needs a request that passed a second factor (a
/// token with `totp_secret_file`, or single sign-on with
/// `admin.jwt.require_amr`); a request without one is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminManageConfig {
    /// Allow `POST /admin/tokens...` and `POST /admin/config`. Needs a
    /// restart.
    #[serde(default)]
    pub enabled: bool,
}

impl crate::schema::AdminConfig {
    /// Some identity can pass a second factor: an admin token with
    /// `totp_secret_file`, or single sign-on with `admin.jwt.require_amr`.
    pub fn second_factor_configured(&self) -> bool {
        self.tokens.iter().any(|t| t.totp_secret_file.is_some())
            || self.jwt.as_ref().is_some_and(|j| !j.require_amr.is_empty())
    }
}

/// Largest `admin.console.notice`, in characters.
pub const CONSOLE_NOTICE_MAX_CHARS: usize = 2000;
/// Largest `admin.jwt.revoked` list.
pub const JWT_REVOKED_MAX: usize = 10_000;

/// Configuration errors of `admin.mfa`, `admin.jwt` and `admin.console`.
pub(crate) fn validate(
    mfa: &AdminMfaConfig,
    jwt: Option<&AdminJwtConfig>,
    console: &AdminConsoleConfig,
    errors: &mut Vec<String>,
) {
    if !(1..=1440).contains(&mfa.session_minutes) {
        errors.push("admin.mfa.session_minutes must be 1..=1440".into());
    }
    if console.idle_minutes > 720 {
        errors.push("admin.console.idle_minutes must be 0 (off) or 1..=720".into());
    }
    if let Some(n) = &console.notice {
        if n.chars().count() > CONSOLE_NOTICE_MAX_CHARS {
            errors.push(format!(
                "admin.console.notice must be at most {CONSOLE_NOTICE_MAX_CHARS} characters"
            ));
        }
        // Line breaks and tabs are kept; anything else that does not print
        // (other controls, bidi overrides) has no place in a notice.
        if n.chars().any(|c| {
            (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        }) {
            errors.push(
                "admin.console.notice must not hold control or bidi override characters".into(),
            );
        }
    }
    let Some(j) = jwt else { return };
    if j.max_age_s.is_some_and(|s| !(60..=86_400).contains(&s)) {
        errors.push("admin.jwt.max_age_s must be 60..=86400".into());
    }
    if j.revoked.len() > JWT_REVOKED_MAX {
        errors.push(format!(
            "admin.jwt.revoked must list at most {JWT_REVOKED_MAX} entries"
        ));
    }
    if j.revoked.iter().any(|v| {
        let v = v.trim();
        v.is_empty() || v == "jti:" || v.chars().count() > 256
    }) {
        errors.push(
            "admin.jwt.revoked: entries must be an id claim value or jti:<value>, \
             not empty and at most 256 characters"
                .into(),
        );
    }
    // Entries are trimmed and then matched exactly: with the id claim value
    // (the audit trail shows it as `sso:<value>`) or, after `jti:`, with the
    // token's `jti`. These forms never match, so the token stays usable.
    for v in &j.revoked {
        let v = v.trim();
        if let Some(jti) = v.strip_prefix("jti:") {
            if !jti.is_empty() && jti.trim() != jti {
                errors.push(format!(
                    "admin.jwt.revoked entry {v:?}: write jti:<value> without spaces after the \
                     colon, or it never matches"
                ));
            }
        } else if let Some(id) = v.strip_prefix("sso:") {
            errors.push(format!(
                "admin.jwt.revoked entry {v:?}: write the id claim value without the sso: \
                 prefix of the audit trail ({:?}), or it never matches",
                id.trim()
            ));
        }
    }
    if j.issuer.trim().is_empty() {
        errors.push("admin.jwt.issuer must not be empty".into());
    }
    if j.audience.is_empty() || j.audience.iter().any(|a| a.trim().is_empty()) {
        errors.push("admin.jwt.audience must list at least one non-empty value".into());
    }
    match (&j.jwks_url, j.public_keys.is_empty()) {
        (Some(_), false) | (None, true) => {
            errors.push("admin.jwt needs exactly one of jwks_url and public_keys".into())
        }
        (Some(u), true) if !(u.starts_with("https://") || loopback_http(u)) => {
            errors.push(format!(
                "admin.jwt.jwks_url must be https:// (http only on loopback; {})",
                crate::validate::url_scheme_hint(u)
            ))
        }
        _ => {}
    }
    if j.leeway_s > 600 {
        errors.push("admin.jwt.leeway_s must be <= 600".into());
    }
    if j.jwks_refresh_s < 30 {
        errors.push("admin.jwt.jwks_refresh_s must be >= 30".into());
    }
    if j.jwks_max_age_s < j.jwks_refresh_s {
        errors.push("admin.jwt.jwks_max_age_s must be >= jwks_refresh_s".into());
    }
    let r = &j.roles;
    if r.admin
        .iter()
        .chain(&r.operator)
        .chain(&r.auditor)
        .any(|v| v.trim().is_empty())
    {
        errors.push("admin.jwt.roles: claim values must not be empty".into());
    }
    if j.require_amr.iter().any(|v| v.trim().is_empty()) {
        errors.push("admin.jwt.require_amr: values must not be empty".into());
    }
    if j.algorithms.is_empty() {
        errors.push("admin.jwt.algorithms must not be empty".into());
    }
    if j.id_claim.trim().is_empty() || j.role_claim.trim().is_empty() {
        errors.push("admin.jwt.id_claim and admin.jwt.role_claim must not be empty".into());
    }
    if j.roles.admin.is_empty() && j.roles.operator.is_empty() && j.roles.auditor.is_empty() {
        errors.push(
            "admin.jwt.roles must map at least one claim value to a role \
             (admin, operator or auditor): otherwise no token is ever accepted"
                .into(),
        );
    }
}

/// `http://` with a loopback host (`localhost`, `*.localhost`, a loopback
/// IP literal).
fn loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    }
    .to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use crate::Config;

    fn load(extra: &str) -> Result<Config, crate::ConfigError> {
        Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n{extra}"
            ),
            |_| None,
        )
    }

    #[test]
    fn defaults_change_nothing() {
        let c = load("").unwrap();
        assert_eq!(c.admin.mfa.session_minutes, 15);
        assert!(c.admin.jwt.is_none());
        assert!(!c.admin.console.enabled);
        assert!(!c.admin.mfa.single_session);
        assert_eq!(c.admin.console.idle_minutes, 10);
        assert!(c.admin.console.notice.is_none());
        assert!(c.auth.keys.iter().all(|k| k.allowed_ips.is_empty()));
        assert!(c.admin.tokens.iter().all(|t| t.totp_secret_file.is_none()));
    }

    #[test]
    fn sections_parse_and_are_validated() {
        let c = load(
            "admin:\n  mfa: { session_minutes: 30 }\n  console: { enabled: true, language: ko }\n  \
             tokens:\n    - { id: kim, sha256: 'abababababababababababababababababababababababababababababababab', totp_secret_file: /etc/shield/secrets/kim.totp }\n  \
             jwt:\n    issuer: https://sso.corp.local/realms/corp\n    audience: [llm-shield-admin]\n    \
             jwks_url: https://sso.corp.local/realms/corp/protocol/openid-connect/certs\n    \
             id_claim: preferred_username\n    role_claim: realm_access.roles\n    \
             roles: { admin: [shield-admin], operator: [shield-ops], auditor: [shield-audit] }\n    \
             require_amr: [mfa, otp]\n",
        )
        .unwrap();
        assert_eq!(c.admin.mfa.session_minutes, 30);
        assert!(c.admin.console.enabled);
        assert!(c.admin.tokens[0].totp_secret_file.is_some());
        let j = c.admin.jwt.unwrap();
        assert_eq!(j.id_claim, "preferred_username");
        assert_eq!(j.roles.operator, ["shield-ops"]);
        assert_eq!(j.require_amr, ["mfa", "otp"]);

        for (bad, want) in [
            ("admin: { mfa: { session_minutes: 0 } }\n", "session_minutes"),
            (
                "admin: { jwt: { issuer: i, audience: [a], roles: { admin: [x] } } }\n",
                "exactly one of jwks_url and public_keys",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [a], jwks_url: 'https://x/jwks' } }\n",
                "admin.jwt.roles",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [], jwks_url: 'https://x/jwks', roles: { admin: [x] } } }\n",
                "admin.jwt.audience",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [a], jwks_url: 'http://sso.corp/jwks', roles: { admin: [x] } } }\n",
                "admin.jwt.jwks_url must be https://",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [a], jwks_url: 'https://x/jwks', roles: { admin: [x] }, leeway_s: 601 } }\n",
                "leeway_s",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [a], jwks_url: 'https://x/jwks', roles: { admin: [x] }, jwks_refresh_s: 10 } }\n",
                "jwks_refresh_s must be >= 30",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [a], jwks_url: 'https://x/jwks', roles: { admin: [x] }, jwks_refresh_s: 600, jwks_max_age_s: 300 } }\n",
                "jwks_max_age_s",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [a], jwks_url: 'https://x/jwks', roles: { admin: [x, ''] } } }\n",
                "claim values must not be empty",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [a], jwks_url: 'https://x/jwks', roles: { admin: [x] }, require_amr: [' '] } }\n",
                "require_amr",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [a], jwks_url: 'https://x/jwks', roles: { admin: [x] }, max_age_s: 30 } }\n",
                "max_age_s must be 60..=86400",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [a], jwks_url: 'https://x/jwks', roles: { admin: [x] }, revoked: ['jti:'] } }\n",
                "admin.jwt.revoked",
            ),
            (
                "admin: { jwt: { issuer: i, audience: [a], jwks_url: 'https://x/jwks', roles: { admin: [x] }, revoked: [''] } }\n",
                "admin.jwt.revoked",
            ),
            ("admin: { console: { idle_minutes: 721 } }\n", "idle_minutes"),
            (
                "admin: { console: { notice: \"a\\u202Eb\" } }\n",
                "admin.console.notice must not hold",
            ),
        ] {
            let err = load(bad).unwrap_err().to_string();
            assert!(err.contains(want), "{bad}: {err}");
        }
        // http on loopback is accepted.
        for url in [
            "http://127.0.0.1:8080/jwks",
            "http://localhost/jwks",
            "http://[::1]:9000/jwks",
        ] {
            let c = load(&format!(
                "admin: {{ jwt: {{ issuer: i, audience: [a], jwks_url: '{url}', roles: {{ admin: [x] }} }} }}\n"
            ));
            assert!(c.is_ok(), "{url}: {:?}", c.err());
        }
    }

    #[test]
    fn verifier_config_uses_the_id_claim_as_user_claim() {
        let c = load(
            "admin:\n  jwt:\n    issuer: https://sso\n    audience: [shield]\n    \
             public_keys: [/etc/shield/sso.pem]\n    id_claim: email\n    \
             roles: { auditor: [audit] }\n    leeway_s: 30\n",
        )
        .unwrap();
        let v = c.admin.jwt.unwrap().verifier_config();
        assert_eq!(v.issuer, "https://sso");
        assert_eq!(v.audience, ["shield"]);
        assert_eq!(v.user_claim, "email");
        assert_eq!(v.public_keys.len(), 1);
        assert!(v.jwks_url.is_none());
        assert_eq!(v.leeway_s, 30);
        assert_eq!(v.jwks_refresh_s, 300);
        assert_eq!(v.jwks_max_age_s, 86400);
        assert_eq!(v.algorithms.len(), 3);
    }
}
