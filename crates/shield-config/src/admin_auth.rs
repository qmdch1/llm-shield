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
}

impl Default for AdminMfaConfig {
    fn default() -> Self {
        Self {
            session_minutes: d_session_minutes(),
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
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConsoleConfig {
    /// Serve the console under `/console/` on the admin listener.
    #[serde(default)]
    pub enabled: bool,
    /// Language of the console. Default: `messages.language`.
    #[serde(default)]
    pub language: Option<MessageLanguage>,
}

/// Configuration errors of `admin.mfa`, `admin.jwt` and `admin.console`.
pub(crate) fn validate(
    mfa: &AdminMfaConfig,
    jwt: Option<&AdminJwtConfig>,
    errors: &mut Vec<String>,
) {
    if !(1..=1440).contains(&mfa.session_minutes) {
        errors.push("admin.mfa.session_minutes must be 1..=1440".into());
    }
    let Some(j) = jwt else { return };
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
        _ => {}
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
        ] {
            let err = load(bad).unwrap_err().to_string();
            assert!(err.contains(want), "{bad}: {err}");
        }
    }
}
